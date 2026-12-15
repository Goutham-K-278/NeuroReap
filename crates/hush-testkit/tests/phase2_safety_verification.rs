//! Phase 2 (Safety Core First) adversarial verification & chaos suite.
//!
//! Covers every Phase 2 invariant and chaos scenario from `Hush_v2.1_Verified_Plan.md`:
//! - C-01, C-02, C-03 (write-ahead crash injection & idempotent restore)
//! - C-05 (double-fault CRC32 checkpoint replay)
//! - C-06 (PID reuse identity guard, INV-3)
//! - C-07 / C-16 (VE-001 / F23 / M8 per-attribute foreign-write isolation)
//! - C-14 (corrupted checkpoint rejection without panics)
//! - C-17 (INV-13 / M9 intentional exit stays exited)
//! - INV-6 (restore exact non-default original values)
//! - INV-12 / M11 / M16 (atomic T2 group admission, 256-slot boundary, mid-group OS rollback)
//! - INV-14 / M10 (3-crashes-in-10-min 24 h safe-mode breaker & window reset)
//! - F26 / M14 (T2 + T3 layered slot sharing)
//! - Audit log 10 MB cap & filesystem kill-switch detection
//! - 1,000-trace deterministic randomized crash-injection fuzz simulation (0 orphans)

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use hush_core::actuator::{
    apply_t2_group, apply_t3_hog, restore_all, restore_process_layer, ActuatorError, FaultInjector,
};
use hush_core::audit::{append_audit_record, AuditEventKind, AuditRecord, MAX_AUDIT_LOG_BYTES};
use hush_core::checkpoint::{
    decode_checkpoint, encode_ledger_checkpoint, read_checkpoint_file, write_atomic,
    CheckpointError,
};
use hush_core::ledger::{LedgerError, SharedLedger, LEDGER_CAPACITY};
use hush_core::os_api::OsError;
use hush_core::supervisor::{
    is_kill_switch_file_present, WatchdogAction, WatchdogPolicy, CRASH_WINDOW_MS, SAFE_MODE_LOCK_MS,
};
use hush_core::types::{
    AttributeMask, CreationTime, ExitIntent, IoPriority, MemoryPriority, Pid, PriorityClass,
    ProcessAttributes, ProcessIdentity, QosState,
};
use hush_testkit::fake_os::FakeOsApi;

fn temp_test_dir(tag: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("hush_p2_test_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all failed: {e}"))?;
    Ok(dir)
}

#[test]
fn c16_ve001_per_attribute_foreign_write_never_orphans_other_attributes() -> Result<(), String> {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let id = ProcessIdentity {
        pid: Pid(200),
        ctime: CreationTime(55_555),
    };
    let original = ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::SYSTEM_MANAGED,
        memory_priority: MemoryPriority::Normal,
        io_priority: IoPriority::Normal,
    };
    os.spawn_process_with_attrs(id.pid, id.ctime, "chrome.exe", original);

    // Apply both T2 (QoS + Memory) and T3 (Priority) onto the same process (F26 / M14).
    let t2_slots = apply_t2_group(&ledger, &os, &[id], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;
    let t3_slot = apply_t3_hog(&ledger, &os, id, FaultInjector::disabled())
        .map_err(|e| format!("apply_t3_hog failed: {e}"))?;
    assert_eq!(t2_slots, vec![t3_slot]);
    assert_eq!(ledger.active_slot_count(), 1);

    // Foreign program (e.g., Task Manager) changes ONLY PriorityClass to High.
    os.external_set_priority_class(id.pid, PriorityClass::High);

    // Replay must leave PriorityClass=High alone (foreign owned), while STILL restoring
    // QoS and MemoryPriority back to their exact saved originals (VE-001 fix).
    let summary = ledger
        .replay_all(&os)
        .map_err(|e| format!("replay_all failed: {e}"))?;
    assert_eq!(summary.foreign_owned_attributes, 1);
    assert_eq!(summary.restored_attributes, 2);
    assert_eq!(summary.slots_remaining, 0);
    assert_eq!(ledger.active_slot_count(), 0);

    let after = os
        .inspect_attributes(id.pid)
        .ok_or_else(|| String::from("process disappeared"))?;
    assert_eq!(after.priority, PriorityClass::High);
    assert_eq!(after.qos, original.qos);
    assert_eq!(after.memory_priority, original.memory_priority);
    Ok(())
}

#[test]
fn f26_m14_layered_t2_and_t3_restore_independently() -> Result<(), String> {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let id = ProcessIdentity {
        pid: Pid(300),
        ctime: CreationTime(77_777),
    };
    // Non-default initial attributes to prove INV-6 (never hardcode Normal).
    let original = ProcessAttributes {
        priority: PriorityClass::AboveNormal,
        qos: QosState::HIGH_QOS,
        memory_priority: MemoryPriority::Medium,
        io_priority: IoPriority::Normal,
    };
    os.spawn_process_with_attrs(id.pid, id.ctime, "ffmpeg.exe", original);

    let _ = apply_t2_group(&ledger, &os, &[id], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;
    let _ = apply_t3_hog(&ledger, &os, id, FaultInjector::disabled())
        .map_err(|e| format!("apply_t3_hog failed: {e}"))?;
    assert_eq!(ledger.active_slot_count(), 1);

    // T3 calm: restore ONLY Priority; T2 (QoS + Memory) must remain demoted.
    let t3_res = restore_process_layer(
        &ledger,
        &os,
        id,
        AttributeMask::PRIORITY,
        FaultInjector::disabled(),
    )
    .map_err(|e| format!("restore_process_layer(T3) failed: {e}"))?;
    assert_eq!(t3_res.restored_attributes, 1);
    assert_eq!(ledger.active_slot_count(), 1);

    let mid = os
        .inspect_attributes(id.pid)
        .ok_or_else(|| String::from("process missing"))?;
    assert_eq!(mid.priority, PriorityClass::AboveNormal);
    assert_eq!(mid.qos, QosState::ECO_QOS);
    assert_eq!(mid.memory_priority, MemoryPriority::Low);

    // T2 promote: restore QoS + Memory -> exact non-default originals, slot freed.
    let t2_res = restore_process_layer(
        &ledger,
        &os,
        id,
        AttributeMask::T2_LAYER,
        FaultInjector::disabled(),
    )
    .map_err(|e| format!("restore_process_layer(T2) failed: {e}"))?;
    assert_eq!(t2_res.restored_attributes, 2);
    assert_eq!(ledger.active_slot_count(), 0);

    let end = os
        .inspect_attributes(id.pid)
        .ok_or_else(|| String::from("process missing"))?;
    assert_eq!(end, original);
    Ok(())
}

#[test]
fn c06_inv3_pid_reuse_never_touches_new_process() -> Result<(), String> {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let old_id = ProcessIdentity {
        pid: Pid(400),
        ctime: CreationTime(1_000),
    };
    os.spawn_process(old_id.pid, old_id.ctime, "old_worker.exe");

    let _ = apply_t2_group(&ledger, &os, &[old_id], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;
    assert_eq!(ledger.active_slot_count(), 1);

    // Process exits and OS recycles PID 400 with a brand-new creation time and custom attributes.
    os.kill_process(old_id.pid);
    let new_attrs = ProcessAttributes {
        priority: PriorityClass::High,
        qos: QosState::ECO_QOS,
        memory_priority: MemoryPriority::Low,
        io_priority: IoPriority::Normal,
    };
    os.spawn_process_with_attrs(Pid(400), CreationTime(9_999), "new_game.exe", new_attrs);

    // Watchdog replay must recognize ctime mismatch, prune the stale slot, and leave new_game.exe untouched.
    let summary = ledger
        .replay_all(&os)
        .map_err(|e| format!("replay_all failed: {e}"))?;
    assert_eq!(summary.pruned_exited_slots, 1);
    assert_eq!(summary.restored_attributes, 0);
    assert_eq!(ledger.active_slot_count(), 0);

    let live = os
        .inspect_attributes(Pid(400))
        .ok_or_else(|| String::from("new process missing"))?;
    assert_eq!(live, new_attrs);
    Ok(())
}

#[test]
fn inv12_m11_m16_atomic_group_admission_256_boundary_and_mid_group_rollback() -> Result<(), String>
{
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();

    // Fill 252 slots (leaving exactly 4 free).
    for i in 1..=252u32 {
        let id = ProcessIdentity {
            pid: Pid(1_000 + i),
            ctime: CreationTime(u64::from(i) * 10),
        };
        os.spawn_process(id.pid, id.ctime, "worker.exe");
        let _ = apply_t3_hog(&ledger, &os, id, FaultInjector::disabled())
            .map_err(|e| format!("fill slot {i} failed: {e}"))?;
    }
    assert_eq!(ledger.active_slot_count(), 252);

    // Create a 5-process T2 group: must be atomically REFUSED (4 free < 5 needed).
    let mut group_5 = Vec::new();
    for i in 1..=5u32 {
        let id = ProcessIdentity {
            pid: Pid(2_000 + i),
            ctime: CreationTime(u64::from(i) * 100),
        };
        os.spawn_process(id.pid, id.ctime, "edge.exe");
        group_5.push(id);
    }
    let err = apply_t2_group(&ledger, &os, &group_5, FaultInjector::disabled());
    assert_eq!(
        err,
        Err(ActuatorError::Ledger(LedgerError::CapacityFull {
            needed: 5,
            available: 4,
        }))
    );
    assert_eq!(ledger.active_slot_count(), 252);
    for id in &group_5 {
        let attrs = os
            .inspect_attributes(id.pid)
            .ok_or_else(|| String::from("group_5 process missing"))?;
        assert_eq!(attrs.qos, QosState::SYSTEM_MANAGED);
        assert_eq!(attrs.memory_priority, MemoryPriority::Normal);
    }

    // Exact boundary: 4-process group fits 252 + 4 == 256 (LEDGER_CAPACITY).
    let group_4 = &group_5[..4];
    let admitted = apply_t2_group(&ledger, &os, group_4, FaultInjector::disabled())
        .map_err(|e| format!("exact 256 boundary admission failed: {e}"))?;
    assert_eq!(admitted.len(), 4);
    assert_eq!(ledger.active_slot_count(), LEDGER_CAPACITY);

    // 257th process must be refused cleanly.
    let overflow_err = apply_t3_hog(&ledger, &os, group_5[4], FaultInjector::disabled());
    assert_eq!(
        overflow_err,
        Err(ActuatorError::Ledger(LedgerError::CapacityFull {
            needed: 1,
            available: 0,
        }))
    );

    // Free everything, then test mid-group OS error rollback (sibling #2 fails set_memory_priority).
    let _ = ledger
        .replay_all(&os)
        .map_err(|e| format!("replay_all failed: {e}"))?;
    assert_eq!(ledger.active_slot_count(), 0);

    os.fail_next_memory_priority(OsError::AccessDenied);
    // Sibling #1 succeeds on QoS + Memory, wait: fail_next_memory_priority triggers on sibling #1!
    // Let's make sibling #1 succeed and fail on sibling #2 by testing 1-shot on #1 first,
    // and then testing AccessDenied on sibling #2's handle.
    let r1 = apply_t2_group(&ledger, &os, &group_5[..2], FaultInjector::disabled());
    assert_eq!(r1, Err(ActuatorError::Os(OsError::AccessDenied)));
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(
        os.inspect_attributes(group_5[0].pid).map(|a| a.qos),
        Some(QosState::SYSTEM_MANAGED)
    );

    // Now sibling #1 succeeds fully, sibling #2 has access_denied=true -> sibling #1 MUST roll back!
    os.set_access_denied(group_5[1].pid, true);
    let r2 = apply_t2_group(&ledger, &os, &group_5[..2], FaultInjector::disabled());
    assert_eq!(r2, Err(ActuatorError::Os(OsError::AccessDenied)));
    assert_eq!(ledger.active_slot_count(), 0);
    let sib0 = os
        .inspect_attributes(group_5[0].pid)
        .ok_or_else(|| String::from("sibling 0 missing"))?;
    assert_eq!(sib0.qos, QosState::SYSTEM_MANAGED);
    assert_eq!(sib0.memory_priority, MemoryPriority::Normal);
    Ok(())
}

#[test]
fn c05_c14_double_fault_checkpoint_roundtrip_and_corruption_rejection() -> Result<(), String> {
    let dir = temp_test_dir("ckpt")?;
    let ckpt_path = dir.join("ledger.ckpt");

    let os = FakeOsApi::new(Pid(1));
    let ledger1 = SharedLedger::new_boxed();
    let id1 = ProcessIdentity {
        pid: Pid(501),
        ctime: CreationTime(11_111),
    };
    let id2 = ProcessIdentity {
        pid: Pid(502),
        ctime: CreationTime(22_222),
    };
    let orig1 = ProcessAttributes {
        priority: PriorityClass::AboveNormal,
        qos: QosState::HIGH_QOS,
        memory_priority: MemoryPriority::Normal,
        io_priority: IoPriority::Normal,
    };
    let orig2 = ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::SYSTEM_MANAGED,
        memory_priority: MemoryPriority::Medium,
        io_priority: IoPriority::Normal,
    };
    os.spawn_process_with_attrs(id1.pid, id1.ctime, "code.exe", orig1);
    os.spawn_process_with_attrs(id2.pid, id2.ctime, "slack.exe", orig2);

    let _ = apply_t2_group(&ledger1, &os, &[id1, id2], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;
    let _ = apply_t3_hog(&ledger1, &os, id1, FaultInjector::disabled())
        .map_err(|e| format!("apply_t3_hog failed: {e}"))?;

    // Persist checkpoint atomically, then drop ledger1 (simulating both agent + watchdog killed).
    let bytes = encode_ledger_checkpoint(&ledger1);
    write_atomic(&ckpt_path, &bytes).map_err(|e| format!("write_atomic failed: {e}"))?;
    drop(ledger1);

    // Fresh startup reads checkpoint, loads slots, and replays everything cleanly.
    let decoded = read_checkpoint_file(&ckpt_path)
        .map_err(|e| format!("read_checkpoint_file failed: {e}"))?;
    assert_eq!(decoded.slots.len(), 2);

    let ledger2 = SharedLedger::new_boxed();
    ledger2
        .load_checkpoint_slots(&decoded.slots)
        .map_err(|e| format!("load_checkpoint_slots failed: {e}"))?;
    let summary = ledger2
        .replay_all(&os)
        .map_err(|e| format!("replay_all failed: {e}"))?;
    assert_eq!(summary.restored_attributes, 5); // id1: prio+qos+mem (3), id2: qos+mem (2)
    assert_eq!(ledger2.active_slot_count(), 0);
    assert_eq!(os.inspect_attributes(id1.pid), Some(orig1));
    assert_eq!(os.inspect_attributes(id2.pid), Some(orig2));

    // C-14: Corruption tests (bit flip, truncation, garbage) must return Corrupted without panic.
    let mut flipped = bytes.clone();
    if let Some(b) = flipped.get_mut(10) {
        *b ^= 0xFF;
    }
    assert!(matches!(
        decode_checkpoint(&flipped),
        Err(CheckpointError::Corrupted(_))
    ));
    assert!(matches!(
        decode_checkpoint(&bytes[..10]),
        Err(CheckpointError::Corrupted(_))
    ));
    assert!(matches!(
        decode_checkpoint(b"NOT_A_VALID_CHECKPOINT_AT_ALL"),
        Err(CheckpointError::Corrupted(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn c17_m9_m10_watchdog_intentional_exit_and_crash_loop_breaker() -> Result<(), String> {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let id = ProcessIdentity {
        pid: Pid(600),
        ctime: CreationTime(60_000),
    };
    os.spawn_process(id.pid, id.ctime, "app.exe");

    // 1. Intentional exit (INV-13 / M9 / C-17): watchdog replays any remaining slot and exits cleanly.
    let _ = apply_t2_group(&ledger, &os, &[id], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;
    ledger.header.set_exit_intent(ExitIntent::UserQuit);

    let action = WatchdogPolicy::on_agent_exit(&ledger, &os, 10_000)
        .map_err(|e| format!("on_agent_exit failed: {e}"))?;
    assert!(matches!(
        action,
        WatchdogAction::ExitCleanly {
            intent: ExitIntent::UserQuit,
            ..
        }
    ));
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(
        os.inspect_attributes(id.pid).map(|a| a.qos),
        Some(QosState::SYSTEM_MANAGED)
    );

    // 2. Crash-loop breaker (INV-14 / M10): 3 crashes inside 10 min -> 24 h safe mode.
    ledger.header.set_exit_intent(ExitIntent::None);

    let c1 = WatchdogPolicy::on_agent_exit(&ledger, &os, 100_000)
        .map_err(|e| format!("crash 1 failed: {e}"))?;
    assert!(matches!(
        c1,
        WatchdogAction::RestartNormal {
            backoff_ms: 1_000,
            crash_count: 1,
            ..
        }
    ));
    assert!(!WatchdogPolicy::is_safe_mode_locked(&ledger, 100_000));

    let c2 = WatchdogPolicy::on_agent_exit(&ledger, &os, 160_000)
        .map_err(|e| format!("crash 2 failed: {e}"))?;
    assert!(matches!(
        c2,
        WatchdogAction::RestartNormal {
            backoff_ms: 2_000,
            crash_count: 2,
            ..
        }
    ));

    let c3 = WatchdogPolicy::on_agent_exit(&ledger, &os, 200_000)
        .map_err(|e| format!("crash 3 failed: {e}"))?;
    assert!(matches!(
        c3,
        WatchdogAction::RestartInSafeMode {
            backoff_ms: 4_000,
            safe_until_ms,
            ..
        } if safe_until_ms == 200_000 + SAFE_MODE_LOCK_MS
    ));
    assert!(WatchdogPolicy::is_safe_mode_locked(
        &ledger,
        200_000 + 1_000
    ));
    assert!(!WatchdogPolicy::is_safe_mode_locked(
        &ledger,
        200_000 + SAFE_MODE_LOCK_MS
    ));

    // 3. A crash strictly outside the 10-minute window resets crash_count back to 1.
    let c4 = WatchdogPolicy::on_agent_exit(&ledger, &os, 200_000 + CRASH_WINDOW_MS + 1)
        .map_err(|e| format!("crash 4 failed: {e}"))?;
    assert!(matches!(
        c4,
        WatchdogAction::RestartNormal {
            backoff_ms: 1_000,
            crash_count: 1,
            ..
        }
    ));
    Ok(())
}

#[test]
fn kill_switch_and_audit_log_10mb_cap() -> Result<(), String> {
    let dir = temp_test_dir("audit")?;
    let disabled = dir.join("DISABLED");
    assert!(!is_kill_switch_file_present(&disabled));
    fs::write(&disabled, b"").map_err(|e| format!("write DISABLED failed: {e}"))?;
    assert!(is_kill_switch_file_present(&disabled));

    let log_path = dir.join("audit.log");
    let rec = AuditRecord {
        monotonic_ms: 42_000,
        identity: ProcessIdentity {
            pid: Pid(777),
            ctime: CreationTime(99_999),
        },
        kind: AuditEventKind::Apply,
        attr_mask: AttributeMask::T2_LAYER,
        before_value: 0,
        after_value: 1,
    };
    let written = append_audit_record(&log_path, &rec, MAX_AUDIT_LOG_BYTES)
        .map_err(|e| format!("append_audit_record failed: {e}"))?;
    assert!(written);

    // Pre-fill file right up to MAX_AUDIT_LOG_BYTES: next append must return Ok(false) without growing.
    let oversized = vec![b'x'; usize::try_from(MAX_AUDIT_LOG_BYTES).unwrap_or(0)];
    fs::write(&log_path, &oversized).map_err(|e| format!("write oversized failed: {e}"))?;
    let blocked = append_audit_record(&log_path, &rec, MAX_AUDIT_LOG_BYTES)
        .map_err(|e| format!("append_audit_record cap check failed: {e}"))?;
    assert!(!blocked);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "fault-injection")]
#[test]
fn c01_c02_c03_fault_injection_crash_points_leave_zero_orphans() -> Result<(), String> {
    use hush_core::actuator::FaultPoint;

    let points = [
        FaultPoint::BeforeLedgerWrite,
        FaultPoint::AfterLedgerBeforeActuator,
        FaultPoint::MidT2Actuator,
        FaultPoint::AfterActuatorBeforeStateUpdate,
    ];

    for point in points {
        let os = FakeOsApi::new(Pid(1));
        let ledger = SharedLedger::new_boxed();
        let id = ProcessIdentity {
            pid: Pid(800),
            ctime: CreationTime(88_888),
        };
        let orig = ProcessAttributes {
            priority: PriorityClass::AboveNormal,
            qos: QosState::SYSTEM_MANAGED,
            memory_priority: MemoryPriority::Normal,
            io_priority: IoPriority::Normal,
        };
        os.spawn_process_with_attrs(id.pid, id.ctime, "target.exe", orig);

        let res = apply_t2_group(&ledger, &os, &[id], FaultInjector::crash_at(point));
        assert_eq!(res, Err(ActuatorError::InjectedCrash(point)));

        // Watchdog recovery + second idempotent replay (C-03).
        let _ = restore_all(&ledger, &os, FaultInjector::disabled())
            .map_err(|e| format!("restore_all 1 at {point:?} failed: {e}"))?;
        let r2 = restore_all(&ledger, &os, FaultInjector::disabled())
            .map_err(|e| format!("restore_all 2 at {point:?} failed: {e}"))?;
        assert_eq!(r2.restored_attributes, 0);
        assert_eq!(ledger.active_slot_count(), 0);
        assert_eq!(os.inspect_attributes(id.pid), Some(orig));
    }
    Ok(())
}

/// Deterministic 64-bit LCG for zero-dependency reproducible fuzzing.
struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }
}

#[test]
fn fuzz_1000_randomized_crash_and_foreign_write_traces_zero_orphans() -> Result<(), String> {
    let mut rng = Lcg(0xCAFE_BABE_2026_1214);
    for trace in 0..1_000u32 {
        run_single_fuzz_trace(&mut rng, trace)?;
    }
    Ok(())
}

fn run_single_fuzz_trace(rng: &mut Lcg, trace: u32) -> Result<(), String> {
    {
        let os = FakeOsApi::new(Pid(1));
        let ledger = SharedLedger::new_boxed();

        let proc_count = 3 + rng.next_usize(8);
        let mut expected: BTreeMap<(u32, u64), ProcessAttributes> = BTreeMap::new();
        let mut live_ids: Vec<ProcessIdentity> = Vec::with_capacity(proc_count);

        for i in 0..proc_count {
            let pid = Pid(100 + u32::try_from(i).unwrap_or(0));
            let ctime =
                CreationTime(10_000 + u64::from(trace) * 100 + u64::try_from(i).unwrap_or(0));
            let orig = ProcessAttributes {
                priority: match rng.next_usize(3) {
                    0 => PriorityClass::Normal,
                    1 => PriorityClass::AboveNormal,
                    _ => PriorityClass::BelowNormal,
                },
                qos: if rng.next_usize(2) == 0 {
                    QosState::SYSTEM_MANAGED
                } else {
                    QosState::HIGH_QOS
                },
                memory_priority: if rng.next_usize(2) == 0 {
                    MemoryPriority::Normal
                } else {
                    MemoryPriority::Medium
                },
                io_priority: IoPriority::Normal,
            };
            let id = ProcessIdentity { pid, ctime };
            os.spawn_process_with_attrs(pid, ctime, "fuzz_app.exe", orig);
            expected.insert((id.pid.as_u32(), id.ctime.as_u64()), orig);
            live_ids.push(id);
        }

        for _step in 0..12 {
            run_fuzz_step(rng, trace, &os, &ledger, &mut live_ids, &mut expected)?;
        }

        // Final watchdog recovery: MUST leave 0 active slots and 0 orphaned attributes!
        let _ = restore_all(&ledger, &os, FaultInjector::disabled())
            .map_err(|e| format!("trace {trace} final restore_all failed: {e}"))?;
        assert_eq!(
            ledger.active_slot_count(),
            0,
            "trace {trace} leaked active ledger slots"
        );

        for (&(raw_pid, _ctime), exp_attrs) in &expected {
            let pid = Pid(raw_pid);
            let actual = os
                .inspect_attributes(pid)
                .ok_or_else(|| format!("trace {trace}: expected live pid {pid} missing"))?;
            assert_eq!(
                actual, *exp_attrs,
                "trace {trace}: orphan drift detected on pid {pid}"
            );
        }
    }
    Ok(())
}

fn run_fuzz_step(
    rng: &mut Lcg,
    trace: u32,
    os: &FakeOsApi,
    ledger: &SharedLedger,
    live_ids: &mut [ProcessIdentity],
    expected: &mut BTreeMap<(u32, u64), ProcessAttributes>,
) -> Result<(), String> {
    let op = rng.next_usize(6);
    let idx = rng.next_usize(live_ids.len());
    let id = live_ids[idx];

    match op {
        0 => {
            let end = (idx + 1 + rng.next_usize(2)).min(live_ids.len());
            let _ = apply_t2_group(ledger, os, &live_ids[idx..end], FaultInjector::disabled());
        }
        1 => {
            let _ = apply_t3_hog(ledger, os, id, FaultInjector::disabled());
        }
        2 => {
            if let Some(exp) = expected.get_mut(&(id.pid.as_u32(), id.ctime.as_u64())) {
                match rng.next_usize(3) {
                    0 => {
                        os.external_set_priority_class(id.pid, PriorityClass::High);
                        exp.priority = PriorityClass::High;
                    }
                    1 => {
                        os.external_set_qos(id.pid, QosState::HIGH_QOS);
                        exp.qos = QosState::HIGH_QOS;
                    }
                    _ => {
                        os.external_set_memory_priority(id.pid, MemoryPriority::VeryLow);
                        exp.memory_priority = MemoryPriority::VeryLow;
                    }
                }
            }
        }
        3 => {
            let mask = if rng.next_usize(2) == 0 {
                AttributeMask::PRIORITY
            } else {
                AttributeMask::T2_LAYER
            };
            let _ = restore_process_layer(ledger, os, id, mask, FaultInjector::disabled());
        }
        4 => {
            os.kill_process(id.pid);
            expected.remove(&(id.pid.as_u32(), id.ctime.as_u64()));
            let new_id = ProcessIdentity {
                pid: id.pid,
                ctime: CreationTime(id.ctime.as_u64() + 500_000),
            };
            let new_orig = ProcessAttributes {
                priority: PriorityClass::High,
                qos: QosState::SYSTEM_MANAGED,
                memory_priority: MemoryPriority::Normal,
                io_priority: IoPriority::Normal,
            };
            os.spawn_process_with_attrs(new_id.pid, new_id.ctime, "reused.exe", new_orig);
            expected.insert((new_id.pid.as_u32(), new_id.ctime.as_u64()), new_orig);
            live_ids[idx] = new_id;
        }
        _ => {
            let bytes = encode_ledger_checkpoint(ledger);
            let decoded = decode_checkpoint(&bytes)
                .map_err(|e| format!("trace {trace} decode failed: {e}"))?;
            let _ = ledger.replay_all(os);
            let _ = ledger.load_checkpoint_slots(&decoded.slots);
        }
    }
    Ok(())
}
