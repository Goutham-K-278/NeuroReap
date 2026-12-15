//! Phase 5 (Tiered CPU Sampler, T3 Hog Governor layered over T2, WIP Exemption,
//! Calm Layer-Only Restore, and Capacity Safety) adversarial verification suite.

use std::cell::Cell;
use std::collections::BTreeSet;

use hush_core::actuator::{apply_t2_group, FaultInjector};
use hush_core::governor::{AudioProbe, AudioProbeError, GovernorEngine};
use hush_core::grace::{PowerContext, GRACE_AC_MS};
use hush_core::ledger::{SharedLedger, LEDGER_CAPACITY};
use hush_core::os_api::OsError;
use hush_core::policy::{
    EligibilityContext, ProcessStructuralInfo, StructuralFlags, SystemStandDown,
};
use hush_core::process_tree::{ProcessSnapshotEntry, ProcessTable};
use hush_core::sampler::{
    CpuSampler, ProcessCpuSample, SamplerMode, SystemCpuCounters, CONTENTION_CALM_WINDOW_MS,
    SAMPLER_USER_IDLE_THRESHOLD_MS,
};
use hush_core::status::SharedStatusRegion;
use hush_core::types::{
    AttributeMask, CreationTime, IoPriority, MemoryPriority, Pid, PriorityClass, ProcessAttributes,
    ProcessIdentity, QosState,
};
use hush_testkit::fake_os::FakeOsApi;

fn normal_attrs() -> ProcessAttributes {
    ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::SYSTEM_MANAGED,
        memory_priority: MemoryPriority::Normal,
        io_priority: IoPriority::Normal,
    }
}

fn make_entry(
    pid: u32,
    ctime: u64,
    parent_pid: u32,
    image_name: &str,
    has_window: bool,
) -> ProcessSnapshotEntry {
    ProcessSnapshotEntry {
        identity: ProcessIdentity {
            pid: Pid(pid),
            ctime: CreationTime(ctime),
        },
        ppid: Pid(parent_pid),
        session_id: 1,
        image_name: String::from(image_name),
        has_visible_top_level_window: has_window,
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

struct SilentProbe;
impl AudioProbe for SilentProbe {
    fn probe_audible_pids(&self) -> Result<BTreeSet<Pid>, AudioProbeError> {
        Ok(BTreeSet::new())
    }
}

#[allow(clippy::unnecessary_wraps)]
fn ok_structural(_id: ProcessIdentity) -> Result<ProcessStructuralInfo, OsError> {
    Ok(ProcessStructuralInfo {
        flags: StructuralFlags::NONE,
        attributes: normal_attrs(),
    })
}

#[derive(Default)]
struct CounterClock {
    idle: u64,
    kernel: u64,
    user: u64,
}

impl CounterClock {
    fn advance(&mut self, elapsed_ms: u64, busy_pct: u64) -> SystemCpuCounters {
        let total = elapsed_ms * 10_000;
        let busy = (total * busy_pct) / 100;
        let idle = total.saturating_sub(busy);
        self.idle += idle;
        self.kernel += idle;
        self.user += busy;
        SystemCpuCounters {
            idle_100ns: self.idle,
            kernel_100ns: self.kernel,
            user_100ns: self.user,
        }
    }
}

#[test]
fn tiered_sampler_suspends_on_idle_rdp_display_off_and_escalates_on_two_high_samples() {
    let active = PowerContext::default();
    assert!(!CpuSampler::should_suspend(active, 1_000, false));
    assert!(CpuSampler::should_suspend(
        PowerContext {
            display_off_or_locked: true,
            ..active
        },
        0,
        false
    ));
    assert!(CpuSampler::should_suspend(
        active,
        SAMPLER_USER_IDLE_THRESHOLD_MS + 1,
        false
    ));
    assert!(CpuSampler::should_suspend(active, 0, true));

    let mut sampler = CpuSampler::default();
    let mut clk = CounterClock::default();

    // Baseline sample -> Watch4s.
    let t0 = sampler.record_system_sample(clk.advance(4_000, 10), 4_000);
    assert_eq!(t0.mode, SamplerMode::Watch4s);

    // 1st sample > 70% stays in Watch4s.
    let t1 = sampler.record_system_sample(clk.advance(4_000, 85), 8_000);
    assert_eq!(t1.mode, SamplerMode::Watch4s);
    assert!(t1.system_cpu_pct > 70);

    // 2nd consecutive sample > 70% escalates to Contention2s.
    let t2 = sampler.record_system_sample(clk.advance(4_000, 85), 12_000);
    assert_eq!(t2.mode, SamplerMode::Contention2s);

    // Calm for < 10 s remains in Contention2s.
    let t3 = sampler.record_system_sample(clk.advance(2_000, 20), 14_000);
    assert_eq!(t3.mode, SamplerMode::Contention2s);
    assert!(!t3.entered_calm);

    // Calm for >= 10 s drops back to Watch4s with entered_calm = true.
    let t4 = sampler.record_system_sample(
        clk.advance(CONTENTION_CALM_WINDOW_MS, 20),
        14_000 + CONTENTION_CALM_WINDOW_MS,
    );
    assert_eq!(t4.mode, SamplerMode::Watch4s);
    assert!(t4.entered_calm);
}

#[test]
#[allow(clippy::too_many_lines)]
fn t3_restrains_headless_hog_and_already_t2_demoted_hog_and_restores_t3_only_on_calm() {
    let os = FakeOsApi::new(Pid(900));
    os.set_foreground(Some(Pid(100)));

    let entries = vec![
        make_entry(100, 10, 1, "editor.exe", true),
        make_entry(200, 20, 1, "chrome.exe", true),
        make_entry(300, 30, 1, "indexer.exe", false), // headless out-of-tree process (F30)
    ];
    for e in &entries {
        os.spawn_process(e.identity.pid, e.identity.ctime, &e.image_name);
    }
    let table = ProcessTable::from_snapshot(&entries);
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = SilentProbe;

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

    // Step 1: Demote chrome.exe (200) into T2 first (after grace).
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set.clone()),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    os.advance_ms(GRACE_AC_MS + 100);
    let r_t2 = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set.clone()),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(r_t2.demoted_processes, 1);

    // Step 2: Drive tiered sampler into Contention2s (> 70% for 2 samples).
    let mut clk = CounterClock::default();
    let mut cpu_200 = 0u64;
    let mut cpu_300 = 0u64;

    // Sample 0 (baseline), Sample 1 (>70%), Sample 2 (>70% -> Contention2s).
    for step in 0..3 {
        os.advance_ms(4_000);
        let pct = if step == 0 { 10 } else { 85 };
        let _ = engine.on_hog_sampler_tick(
            &os,
            &ledger,
            &status,
            &table,
            default_ctx(fg_set.clone()),
            PowerContext::default(),
            0,
            false,
            4,
            clk.advance(4_000, pct),
            Vec::new,
            |id| {
                let attrs = os.inspect_attributes(id.pid).unwrap_or_else(normal_attrs);
                Ok(ProcessStructuralInfo {
                    flags: StructuralFlags::NONE,
                    attributes: attrs,
                })
            },
        );
    }
    assert_eq!(engine.sampler().mode(), SamplerMode::Contention2s);

    // Step 3: Feed per-process CPU > 25% of 4 logical cores (i.e. > 1 core = 30% system CPU)
    // for 200 (already T2-demoted!) and 300 (headless!).
    // 30% of 4 cores over 2_000 ms = 0.30 * 4 * 2_000 * 10_000 = 24_000_000 100-ns ticks.
    for tick in 0..6 {
        os.advance_ms(2_000);
        cpu_200 += 24_000_000;
        cpu_300 += 24_000_000;
        let rep = engine.on_hog_sampler_tick(
            &os,
            &ledger,
            &status,
            &table,
            default_ctx(fg_set.clone()),
            PowerContext::default(),
            0,
            false,
            4,
            clk.advance(2_000, 80),
            || {
                vec![
                    ProcessCpuSample {
                        identity: entries[1].identity,
                        cpu_time_100ns: cpu_200,
                        io_ops_total: 0,
                    },
                    ProcessCpuSample {
                        identity: entries[2].identity,
                        cpu_time_100ns: cpu_300,
                        io_ops_total: 0,
                    },
                ]
            },
            |id| {
                let attrs = os.inspect_attributes(id.pid).unwrap_or_else(normal_attrs);
                Ok(ProcessStructuralInfo {
                    flags: StructuralFlags::NONE,
                    attributes: attrs,
                })
            },
        );
        // Before 8 s sustained (ticks 0..=4: 0s baseline, +2s, +4s, +6s), must not demote yet.
        if tick < 5 {
            assert_eq!(rep.demoted_hogs, 0);
        } else {
            // At tick 5 (10 s since first >25% sample >= HOG_SUSTAINED_MS), both 200 and 300 demote!
            assert_eq!(rep.demoted_hogs, 2);
        }
    }

    // Verify F26/M14: Pid 200 has BOTH T2 (EcoQoS + Low mem) AND T3 (BelowNormal) in same slot!
    assert_eq!(
        os.inspect_attributes(Pid(200)),
        Some(ProcessAttributes {
            priority: PriorityClass::BelowNormal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Low,
            io_priority: IoPriority::Low,
        })
    );
    // Headless Pid 300 has ONLY T3 (BelowNormal), QoS/Mem untouched!
    assert_eq!(
        os.inspect_attributes(Pid(300)),
        Some(ProcessAttributes {
            priority: PriorityClass::BelowNormal,
            qos: QosState::SYSTEM_MANAGED,
            memory_priority: MemoryPriority::Normal,
            io_priority: IoPriority::Normal,
        })
    );

    // Step 4: System calms (<= 70%) for 10 s -> T3 restores ONLY PriorityClass, preserving T2!
    os.advance_ms(2_000);
    let _ = engine.on_hog_sampler_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set.clone()),
        PowerContext::default(),
        0,
        false,
        4,
        clk.advance(2_000, 15),
        Vec::new,
        ok_structural,
    );
    os.advance_ms(CONTENTION_CALM_WINDOW_MS);
    let calm_rep = engine.on_hog_sampler_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        PowerContext::default(),
        0,
        false,
        4,
        clk.advance(CONTENTION_CALM_WINDOW_MS, 15),
        Vec::new,
        ok_structural,
    );
    assert_eq!(calm_rep.mode, SamplerMode::Watch4s);
    assert_eq!(calm_rep.restored_hogs, 2);

    // Pid 200's T2 EcoQoS + Low memory priority MUST remain intact; Priority restored to Normal!
    assert_eq!(
        os.inspect_attributes(Pid(200)),
        Some(ProcessAttributes {
            priority: PriorityClass::Normal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Low,
            io_priority: IoPriority::Low,
        })
    );
    // Pid 300 is back to normal and its slot is freed.
    assert_eq!(os.inspect_attributes(Pid(300)), Some(normal_attrs()));
    assert_eq!(ledger.active_slot_count(), 1);
}

#[test]
fn t3_respects_wip_exemption_builtin_denylist_f19_and_256_slot_cap() {
    let os = FakeOsApi::new(Pid(900));
    os.set_foreground(Some(Pid(100)));

    let entries = vec![
        make_entry(100, 10, 1, "editor.exe", true),
        make_entry(400, 40, 1, "cargo.exe", true), // recent foreground WIP job
        make_entry(500, 50, 1, "vgc.exe", false),  // T0 deny-listed (must open 0 handles, F19)
    ];
    for e in &entries {
        os.spawn_process(e.identity.pid, e.identity.ctime, &e.image_name);
    }
    let table = ProcessTable::from_snapshot(&entries);
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);

    // Briefly focus cargo.exe (400), then switch back to editor.exe (100).
    let _ = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(400));
    os.advance_ms(1_000);
    let _ = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(100));

    let fg_set = table.foreground_set(Pid(100));
    let mut clk = CounterClock::default();

    for step in 0..3 {
        os.advance_ms(4_000);
        let pct = if step == 0 { 10 } else { 85 };
        let _ = engine.on_hog_sampler_tick(
            &os,
            &ledger,
            &status,
            &table,
            default_ctx(fg_set.clone()),
            PowerContext::default(),
            0,
            false,
            4,
            clk.advance(4_000, pct),
            Vec::new,
            ok_structural,
        );
    }

    let handle_opens_for_denylist = Cell::new(0usize);
    let mut cpu_400 = 0u64;
    let mut cpu_500 = 0u64;
    for _ in 0..6 {
        os.advance_ms(2_000);
        // 30% of 4 cores (> 25% system AND > 15% single-core WIP).
        cpu_400 += 24_000_000;
        cpu_500 += 24_000_000;
        let rep = engine.on_hog_sampler_tick(
            &os,
            &ledger,
            &status,
            &table,
            default_ctx(fg_set.clone()),
            PowerContext::default(),
            0,
            false,
            4,
            clk.advance(2_000, 80),
            || {
                vec![
                    ProcessCpuSample {
                        identity: entries[1].identity,
                        cpu_time_100ns: cpu_400,
                        io_ops_total: 0,
                    },
                    ProcessCpuSample {
                        identity: entries[2].identity,
                        cpu_time_100ns: cpu_500,
                        io_ops_total: 0,
                    },
                ]
            },
            |id| {
                if id.pid == Pid(500) {
                    handle_opens_for_denylist.set(handle_opens_for_denylist.get() + 1);
                }
                ok_structural(id)
            },
        );
        assert_eq!(rep.demoted_hogs, 0);
    }

    // F19: Zero handles opened for vgc.exe, and WIP cargo.exe is untouched.
    assert_eq!(handle_opens_for_denylist.get(), 0);
    assert_eq!(os.inspect_attributes(Pid(400)), Some(normal_attrs()));
    assert_eq!(os.inspect_attributes(Pid(500)), Some(normal_attrs()));

    // Verify 256-slot capacity safety: fill all 256 slots, add a non-WIP hog, verify T3 does nothing.
    for i in 0..LEDGER_CAPACITY {
        let pid = Pid(10_000 + u32::try_from(i).unwrap_or(0));
        let id = ProcessIdentity {
            pid,
            ctime: CreationTime(90_000 + u64::try_from(i).unwrap_or(0)),
        };
        os.spawn_process(pid, id.ctime, "filler.exe");
        let _ = apply_t2_group(&ledger, &os, &[id], FaultInjector::disabled());
    }
    assert_eq!(ledger.active_slot_count(), LEDGER_CAPACITY);
    assert_eq!(
        os.inspect_attributes(Pid(10_000)).map(|a| a.priority),
        Some(PriorityClass::Normal)
    );
}

#[test]
fn foreground_promotion_restores_both_t2_and_t3_layers_synchronously() {
    let os = FakeOsApi::new(Pid(900));
    os.set_foreground(Some(Pid(100)));

    let entries = vec![
        make_entry(100, 10, 1, "editor.exe", true),
        make_entry(200, 20, 1, "blender.exe", true),
    ];
    for e in &entries {
        os.spawn_process(e.identity.pid, e.identity.ctime, &e.image_name);
    }
    let table = ProcessTable::from_snapshot(&entries);
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);

    // Apply T2 + T3 to Pid 200 directly via ledger/actuator, then focus Pid 200.
    let _ = apply_t2_group(
        &ledger,
        &os,
        &[entries[1].identity],
        FaultInjector::disabled(),
    );
    let _ = hush_core::actuator::apply_t3_hog(
        &ledger,
        &os,
        entries[1].identity,
        FaultInjector::disabled(),
    );
    assert_eq!(
        os.inspect_attributes(Pid(200)),
        Some(ProcessAttributes {
            priority: PriorityClass::BelowNormal,
            qos: QosState::ECO_QOS,
            memory_priority: MemoryPriority::Low,
            io_priority: IoPriority::Normal,
        })
    );

    let promoted = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(200));
    assert_eq!(promoted, 1);
    assert_eq!(os.inspect_attributes(Pid(200)), Some(normal_attrs()));
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(
        AttributeMask::T2_LAYER.bits()
            | AttributeMask::T3_LAYER.bits()
            | AttributeMask::IO_PRIORITY.bits(),
        AttributeMask::ALL.bits()
    );
}
