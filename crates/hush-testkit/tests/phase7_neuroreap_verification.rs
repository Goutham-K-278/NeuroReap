//! Phase 7 (`NeuroReap`: Predictive Warm-Ring, Tri-Plane I/O Priority,
//! Input & Frame-Pacing Shield, and I/O-Chatter Hog Detection) adversarial verification suite.

use std::collections::BTreeSet;
use std::error::Error;

use hush_core::actuator::{apply_t2_group_with_options, FaultInjector, T2Options};
use hush_core::checkpoint::{decode_checkpoint, encode_ledger_checkpoint};
use hush_core::config::{load_config_with_lkg, parse_config_toml};
use hush_core::governor::{AudioProbe, AudioProbeError, GovernorEngine};
use hush_core::grace::{PowerContext, GRACE_AC_MS};
use hush_core::ledger::{LedgerSlot, SharedLedger};
use hush_core::os_api::OsError;
use hush_core::policy::{
    EligibilityContext, ProcessStructuralInfo, StructuralFlags, SystemStandDown,
};
use hush_core::process_tree::{ProcessSnapshotEntry, ProcessTable};
use hush_core::sampler::{
    CpuSampler, ProcessCpuSample, SamplerMode, SystemCpuCounters, HOG_SUSTAINED_MS,
};
use hush_core::shield::INPUT_BURST_WINDOW_MS;
use hush_core::status::SharedStatusRegion;
use hush_core::types::{
    CreationTime, IoPriority, MemoryPriority, Pid, PriorityClass, ProcessAttributes,
    ProcessIdentity, QosState,
};
use hush_core::warm_ring::WarmRing;
use hush_testkit::fake_os::FakeOsApi;

struct SilentProbe;
impl AudioProbe for SilentProbe {
    fn probe_audible_pids(&self) -> Result<BTreeSet<Pid>, AudioProbeError> {
        Ok(BTreeSet::new())
    }
}

fn normal_attrs() -> ProcessAttributes {
    ProcessAttributes::default()
}

#[allow(clippy::unnecessary_wraps)]
fn ok_structural(_id: ProcessIdentity) -> Result<ProcessStructuralInfo, OsError> {
    Ok(ProcessStructuralInfo {
        flags: StructuralFlags::NONE,
        attributes: normal_attrs(),
    })
}

fn make_entry(pid: u32, ctime: u64, image_name: &str) -> ProcessSnapshotEntry {
    ProcessSnapshotEntry {
        identity: ProcessIdentity {
            pid: Pid(pid),
            ctime: CreationTime(ctime),
        },
        ppid: Pid(1),
        session_id: 1,
        image_name: String::from(image_name),
        has_visible_top_level_window: true,
        is_same_user: true,
        job_id: None,
        owner_window_pid: None,
    }
}

fn default_ctx(fg_set: BTreeSet<Pid>) -> EligibilityContext {
    EligibilityContext {
        agent_session_id: 1,
        agent_is_elevated: false,
        stand_down: SystemStandDown::default(),
        foreground_set: fg_set,
        audible_pids: BTreeSet::new(),
        audio_probe_failed: false,
        wip_exempt_pids: BTreeSet::new(),
        user_ignore_names: BTreeSet::new(),
        i_know_what_i_am_doing: false,
    }
}

#[test]
fn warm_ring_protects_mru_apps_from_memory_demotion_and_evicts_oldest() {
    let os = FakeOsApi::new(Pid(999));
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();

    let e1 = make_entry(101, 1001, "app1.exe");
    let e2 = make_entry(102, 1002, "app2.exe");
    let e3 = make_entry(103, 1003, "app3.exe");
    for e in [&e1, &e2, &e3] {
        os.spawn_process(e.identity.pid, e.identity.ctime, &e.image_name);
    }
    let table = ProcessTable::from_snapshot(&[e1.clone(), e2.clone(), e3.clone()]);

    let mut engine = GovernorEngine::start(&os, &status, Pid(998), false, false);
    engine.configure_neuroreap(2, true, true);

    // Focus 101 -> 102 -> 103: Warm-Ring (size 2) holds {102, 103}, evicting 101.
    let _ = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(101));
    os.advance_ms(1_000);
    let _ = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(102));
    os.advance_ms(1_000);
    let _ = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(103));

    assert!(!engine.is_warm_ring_member(e1.identity));
    assert!(engine.is_warm_ring_member(e2.identity));
    assert!(engine.is_warm_ring_member(e3.identity));

    // Background 101 and 102 while 103 stays foreground past grace.
    let fg = BTreeSet::from([Pid(103)]);
    let ctx = default_ctx(fg);
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        ctx.clone(),
        PowerContext::default(),
        &SilentProbe,
        false,
        ok_structural,
    );
    os.advance_ms(GRACE_AC_MS + 1_000);
    let rep = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        ctx,
        PowerContext::default(),
        &SilentProbe,
        false,
        ok_structural,
    );
    assert_eq!(rep.demoted_groups, 2);

    // Evicted 101 gets full EcoQoS + MemoryPriority::Low + IoPriority::Low.
    assert_eq!(
        os.inspect_attributes(Pid(101)),
        Some(ProcessAttributes {
            priority: PriorityClass::Normal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Low,
            io_priority: IoPriority::Low,
        })
    );
    // Warm-Ring member 102 gets EcoQoS + IoPriority::Low but keeps MemoryPriority::Normal!
    assert_eq!(
        os.inspect_attributes(Pid(102)),
        Some(ProcessAttributes {
            priority: PriorityClass::Normal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Normal,
            io_priority: IoPriority::Low,
        })
    );

    // Direct WarmRing unit boundary checks: capacity=0 & retain_live.
    let mut ring = WarmRing::new(2);
    ring.touch(e1.identity, 10);
    ring.touch(e2.identity, 20);
    assert_eq!(ring.candidates_mru(), vec![e2.identity, e1.identity]);
    ring.retain_live(&BTreeSet::from([e2.identity]));
    assert!(!ring.is_warm(e1.identity));
    assert!(ring.is_warm(e2.identity));
    ring.set_capacity(0);
    assert_eq!(ring.candidates_mru(), Vec::new());
}

#[test]
fn io_priority_write_ahead_ve001_isolation_checkpoint_v2_and_unsupported_fallback(
) -> Result<(), Box<dyn Error>> {
    assert_eq!(core::mem::size_of::<LedgerSlot>(), 64);

    let os = FakeOsApi::new(Pid(999));
    let ledger = SharedLedger::new_boxed();
    let id1 = ProcessIdentity {
        pid: Pid(201),
        ctime: CreationTime(2001),
    };
    let id2 = ProcessIdentity {
        pid: Pid(202),
        ctime: CreationTime(2002),
    };
    os.spawn_process(id1.pid, id1.ctime, "worker1.exe");
    os.spawn_process(id2.pid, id2.ctime, "worker2.exe");

    // 1. Apply T2 + IoPriority::Low on id1; inject Unsupported on id2 to verify graceful fallback.
    let s1 = apply_t2_group_with_options(
        &ledger,
        &os,
        &[id1],
        T2Options {
            protect_memory: false,
            lower_io_priority: true,
        },
        FaultInjector::disabled(),
    )?;
    assert_eq!(s1.len(), 1);
    assert_eq!(
        os.inspect_attributes(id1.pid).map(|a| a.io_priority),
        Some(IoPriority::Low)
    );

    // Checkpoint v2 round-trip preserves io_orig / io_applied.
    let raw_ckpt = encode_ledger_checkpoint(&ledger);
    let decoded = decode_checkpoint(&raw_ckpt)?;
    assert_eq!(decoded.slots.len(), 1);
    assert_eq!(decoded.slots[0].io_orig, Some(IoPriority::Normal));
    assert_eq!(decoded.slots[0].io_applied, Some(IoPriority::Low));

    // External tool changes id1 IoPriority to High -> VE-001 preserves foreign IoPriority::High
    // while restoring QoS + MemoryPriority cleanly.
    os.external_set_io_priority(id1.pid, IoPriority::High);
    let replay = ledger.replay_all(&os)?;
    assert_eq!(replay.restored_attributes, 2);
    assert_eq!(replay.foreign_owned_attributes, 1);
    assert_eq!(
        os.inspect_attributes(id1.pid),
        Some(ProcessAttributes {
            priority: PriorityClass::Normal,
            qos: QosState::SYSTEM_MANAGED,
            memory_priority: MemoryPriority::Normal,
            io_priority: IoPriority::High,
        })
    );

    // 2. Unsupported IoPriority on id2 still admits EcoQoS + MemoryPriority::Low cleanly.
    os.fail_next_io_priority(OsError::Unsupported("ntdll restricted"));
    let s2 = apply_t2_group_with_options(
        &ledger,
        &os,
        &[id2],
        T2Options {
            protect_memory: false,
            lower_io_priority: true,
        },
        FaultInjector::disabled(),
    )?;
    assert_eq!(s2.len(), 1);
    assert_eq!(
        os.inspect_attributes(id2.pid),
        Some(ProcessAttributes {
            priority: PriorityClass::Normal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Low,
            io_priority: IoPriority::Normal,
        })
    );
    Ok(())
}

#[test]
fn input_shield_and_config_sections_work_cleanly() -> Result<(), Box<dyn Error>> {
    let os = FakeOsApi::new(Pid(999));
    let status = SharedStatusRegion::new_boxed();
    let mut engine = GovernorEngine::start(&os, &status, Pid(998), false, false);

    assert!(engine.should_defer_for_input_burst(0));
    assert!(engine.should_defer_for_input_burst(INPUT_BURST_WINDOW_MS - 1));
    assert!(!engine.should_defer_for_input_burst(INPUT_BURST_WINDOW_MS));

    engine.configure_neuroreap(4, false, false);
    assert!(!engine.should_defer_for_input_burst(0));

    let cfg_raw = "schema_version = 2\n[warm_ring]\nsize = 5\n[input_shield]\nenabled = false\nio_lane_enabled = false\n";
    let cfg = parse_config_toml(cfg_raw)?;
    assert_eq!(cfg.warm_ring_size, 5);
    assert!(!cfg.input_shield_enabled);
    assert!(!cfg.io_lane_enabled);
    let round_trip = parse_config_toml(&cfg.to_canonical_toml())?;
    assert_eq!(cfg, round_trip);

    // Invalid warm_ring.size (> 8) is rejected cleanly.
    assert!(parse_config_toml("schema_version = 2\n[warm_ring]\nsize = 9\n").is_err());

    // Missing LKG path still loads defaults cleanly.
    let missing = load_config_with_lkg(
        std::path::Path::new("/nonexistent_neuroreap_cfg.toml"),
        std::path::Path::new("/nonexistent_neuroreap_lkg.toml"),
    );
    assert_eq!(missing.config.warm_ring_size, 3);
    assert!(missing.config.input_shield_enabled);
    assert!(missing.config.io_lane_enabled);
    Ok(())
}

#[test]
fn sampler_catches_sustained_io_chatter_hog_even_at_low_cpu() {
    let mut sampler = CpuSampler::default();
    let hog_id = ProcessIdentity {
        pid: Pid(500),
        ctime: CreationTime(5000),
    };

    // Drive system into Contention2s (> 70% for 2 samples).
    let _ = sampler.record_system_sample(
        SystemCpuCounters {
            idle_100ns: 100,
            kernel_100ns: 100,
            user_100ns: 0,
        },
        1_000,
    );
    let _ = sampler.record_system_sample(
        SystemCpuCounters {
            idle_100ns: 200,
            kernel_100ns: 200,
            user_100ns: 900,
        },
        3_000,
    );
    let tr = sampler.record_system_sample(
        SystemCpuCounters {
            idle_100ns: 300,
            kernel_100ns: 300,
            user_100ns: 1_800,
        },
        5_000,
    );
    assert_eq!(tr.mode, SamplerMode::Contention2s);

    // Feed 1% CPU but 600 I/O ops/sec (1,200 ops per 2s tick) across >= 8s.
    let mut io_ops = 0u64;
    let mut cpu = 0u64;
    for step in 0..6 {
        let now_ms = 5_000 + step * 2_000;
        if step > 0 {
            io_ops += 1_200; // 600 ops/sec >= 500 threshold
            cpu += 200_000; // ~1% CPU
        }
        sampler.record_process_samples(
            &[ProcessCpuSample {
                identity: hog_id,
                cpu_time_100ns: cpu,
                io_ops_total: io_ops,
            }],
            4,
            now_ms,
        );
    }

    let hogs = sampler.sustained_hogs(5_000 + HOG_SUSTAINED_MS + 2_000);
    assert_eq!(hogs, vec![hog_id]);
}
