//! Comprehensive Phase 1 verification test suite for Hush v2.1.
//!
//! Exercises domain boundaries, seqlock concurrency, untrusted shared-memory corruption,
//! CLI hostile inputs, and `SkeletonEngine` invariants (INV-7, INV-13, INV-14, F8, F42).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

use hush_core::cli::{parse_args, Command};
use hush_core::os_api::OsError;
use hush_core::ring::{DecisionInput, DecisionRing, DECISION_RING_CAPACITY, MAX_IMAGE_NAME_BYTES};
use hush_core::skeleton::SkeletonEngine;
use hush_core::status::{SharedStatusRegion, StatusBlock, StatusSnapshot};
use hush_core::types::{
    fnv1a_64_lowercase, AgentMode, AttributeMask, CreationTime, DecisionAction, DecisionReason,
    ExitIntent, IoPriority, MemoryPriority, MemoryStats, Pid, PriorityClass, QosState,
    SafeModeReason, CEILING_PRIVATE_BYTES, CEILING_PRIVATE_WS_BYTES, TARGET_PRIVATE_BYTES,
    TARGET_PRIVATE_WS_BYTES,
};
use hush_testkit::fake_os::FakeOsApi;

#[test]
fn closed_enums_reject_invalid_discriminants() {
    assert_eq!(
        PriorityClass::from_raw(0x0000_0020),
        Some(PriorityClass::Normal)
    );
    assert_eq!(
        PriorityClass::from_raw(0x0000_4000),
        Some(PriorityClass::BelowNormal)
    );
    assert_eq!(PriorityClass::from_raw(0), None);
    assert_eq!(PriorityClass::from_raw(0xFFFF_FFFF), None);

    for raw in 1..=5 {
        assert!(MemoryPriority::from_raw(raw).is_some());
    }
    assert_eq!(MemoryPriority::from_raw(0), None);
    assert_eq!(MemoryPriority::from_raw(6), None);

    for raw in 0..=3 {
        assert!(IoPriority::from_raw(raw).is_some());
    }
    assert_eq!(IoPriority::from_raw(4), None);

    for bits in 0..=15 {
        assert!(AttributeMask::from_bits_strict(bits).is_some());
    }
    assert_eq!(AttributeMask::from_bits_strict(16), None);
    assert_eq!(AttributeMask::from_bits_strict(0xFF), None);

    assert_eq!(ExitIntent::from_raw(0), Some(ExitIntent::None));
    assert_eq!(ExitIntent::from_raw(3), Some(ExitIntent::EndSession));
    assert_eq!(ExitIntent::from_raw(4), None);

    assert_eq!(AgentMode::from_raw(5), Some(AgentMode::SafeMode));
    assert_eq!(AgentMode::from_raw(6), None);
    assert_eq!(
        SafeModeReason::from_raw(9),
        Some(SafeModeReason::WatchdogHandshakeTimeout)
    );
    assert_eq!(SafeModeReason::from_raw(10), None);
    assert_eq!(
        DecisionAction::from_raw(8),
        Some(DecisionAction::CleanShutdown)
    );
    assert_eq!(DecisionAction::from_raw(9), None);
    assert_eq!(
        DecisionReason::from_raw(16),
        Some(DecisionReason::ContentionCalm)
    );
    assert_eq!(DecisionReason::from_raw(17), None);
}

#[test]
fn qos_normalization_and_memory_budget_boundaries() {
    let dirty = QosState {
        control_mask: 0xFFFF_FFFF,
        state_mask: 0xFFFF_FFFE,
    };
    let clean = dirty.normalized_execution_speed();
    assert_eq!(clean.control_mask, 1);
    assert_eq!(clean.state_mask, 0);
    assert!(!clean.is_system_managed());
    assert!(QosState::SYSTEM_MANAGED.is_system_managed());

    let at_target = MemoryStats {
        private_bytes: TARGET_PRIVATE_BYTES,
        private_working_set_bytes: TARGET_PRIVATE_WS_BYTES,
    };
    assert!(at_target.within_target());
    assert!(at_target.within_ceiling());

    let over_target = MemoryStats {
        private_bytes: TARGET_PRIVATE_BYTES + 1,
        private_working_set_bytes: TARGET_PRIVATE_WS_BYTES,
    };
    assert!(!over_target.within_target());
    assert!(over_target.within_ceiling());

    let at_ceiling = MemoryStats {
        private_bytes: CEILING_PRIVATE_BYTES,
        private_working_set_bytes: CEILING_PRIVATE_WS_BYTES,
    };
    assert!(at_ceiling.within_ceiling());

    let over_ws_ceiling = MemoryStats {
        private_bytes: TARGET_PRIVATE_BYTES,
        private_working_set_bytes: CEILING_PRIVATE_WS_BYTES + 1,
    };
    assert!(!over_ws_ceiling.within_ceiling());

    let over_private_ceiling = MemoryStats {
        private_bytes: CEILING_PRIVATE_BYTES + 1,
        private_working_set_bytes: TARGET_PRIVATE_WS_BYTES,
    };
    assert!(!over_private_ceiling.within_ceiling());

    assert_eq!(
        fnv1a_64_lowercase("Notepad.EXE"),
        fnv1a_64_lowercase("notepad.exe")
    );
}

#[test]
fn decision_ring_wraparound_and_utf8_truncation() {
    let ring = DecisionRing::new_boxed();
    assert_eq!(ring.read_recent(10).len(), 0);

    // Push 600 entries (> 256 capacity) to test exact wrap-around.
    for i in 0..600u64 {
        ring.push(DecisionInput {
            monotonic_ms: i * 10,
            pid: Pid(u32::try_from(i + 1).unwrap_or(1)),
            ctime: CreationTime(1000 + i),
            image_name: "notepad.exe",
            action: DecisionAction::ObservedForeground,
            reason: DecisionReason::ForegroundEvent,
            attr_mask: AttributeMask::T2_LAYER,
            signals: 0xAA,
            before_value: 1,
            after_value: 2,
        });
    }

    let recent = ring.read_recent(DECISION_RING_CAPACITY + 50);
    assert_eq!(recent.len(), DECISION_RING_CAPACITY);
    // Newest entry must be i = 599 (pid 600), oldest retained must be i = 344 (pid 345).
    assert_eq!(recent[0].pid, Pid(600));
    assert_eq!(recent[0].monotonic_ms, 5990);
    assert_eq!(recent[DECISION_RING_CAPACITY - 1].pid, Pid(345));

    // Multi-byte UTF-8 boundary: 62 ASCII bytes + 4-byte emoji = 66 bytes -> must truncate to 62 bytes cleanly.
    let mut long_utf8 = "a".repeat(62);
    long_utf8.push('🚀');
    ring.push(DecisionInput {
        monotonic_ms: 9999,
        pid: Pid(777),
        ctime: CreationTime(777),
        image_name: &long_utf8,
        action: DecisionAction::ObservedForeground,
        reason: DecisionReason::ForegroundEvent,
        attr_mask: AttributeMask::EMPTY,
        signals: 0,
        before_value: 0,
        after_value: 0,
    });
    let latest = ring.read_recent(1);
    assert_eq!(latest.len(), 1);
    assert_eq!(latest[0].image_name_len, 62);
    assert!(latest[0].image_name_len <= MAX_IMAGE_NAME_BYTES);
    assert_eq!(latest[0].image_name_str(), &"a".repeat(62));
}

#[test]
fn decision_ring_rejects_corrupted_untrusted_memory() {
    let ring = DecisionRing::new_boxed();
    ring.push(DecisionInput {
        monotonic_ms: 42,
        pid: Pid(10),
        ctime: CreationTime(100),
        image_name: "code.exe",
        action: DecisionAction::ObservedForeground,
        reason: DecisionReason::ForegroundEvent,
        attr_mask: AttributeMask::EMPTY,
        signals: 0,
        before_value: 0,
        after_value: 0,
    });
    assert!(ring.read_slot(0).is_some());

    // 1. Odd seq (writer mid-flight) -> None
    ring.records[0].seq.store(3, Ordering::Release);
    assert!(ring.read_slot(0).is_none());

    // 2. Restore even seq, corrupt action discriminant to 0xFF -> None
    ring.records[0].seq.store(4, Ordering::Release);
    ring.records[0]
        .action_and_meta
        .store(0x0000_00FF, Ordering::Release);
    assert!(ring.read_slot(0).is_none());

    // 3. Corrupt name length to 255 (> 64) -> None
    ring.records[0]
        .action_and_meta
        .store(0xFF00_0000, Ordering::Release);
    assert!(ring.read_slot(0).is_none());

    // 4. Corrupt UTF-8 bytes in image_name_words with valid length 4 -> None
    ring.records[0]
        .action_and_meta
        .store(0x0400_0000, Ordering::Release);
    ring.records[0].image_name_words[0].store(0xFFFF_FFFF_FFFF_FFFF, Ordering::Release);
    assert!(ring.read_slot(0).is_none());
}

#[test]
fn decision_ring_seqlock_concurrent_no_torn_reads() {
    let ring = Arc::new(DecisionRing::new_boxed());
    let writer_ring = Arc::clone(&ring);

    let writer = thread::spawn(move || {
        for i in 1..=5_000u64 {
            writer_ring.push(DecisionInput {
                monotonic_ms: i,
                pid: Pid(u32::try_from(i).unwrap_or(1)),
                ctime: CreationTime(i * 100),
                image_name: "worker.exe",
                action: DecisionAction::ObservedForeground,
                reason: DecisionReason::ForegroundEvent,
                attr_mask: AttributeMask::EMPTY,
                signals: 0,
                before_value: 0,
                after_value: 0,
            });
        }
    });

    let mut readers = Vec::new();
    for _ in 0..2 {
        let reader_ring = Arc::clone(&ring);
        readers.push(thread::spawn(move || {
            for _ in 0..1_000 {
                for snap in reader_ring.read_recent(8) {
                    // Every valid snapshot MUST be internally consistent (no torn fields).
                    assert_eq!(u64::from(snap.pid.as_u32()), snap.monotonic_ms);
                    assert_eq!(snap.ctime.as_u64(), snap.monotonic_ms * 100);
                    assert_eq!(snap.image_name_str(), "worker.exe");
                }
            }
        }));
    }

    assert!(writer.join().is_ok());
    for reader in readers {
        assert!(reader.join().is_ok());
    }
}

#[test]
fn status_block_validates_untrusted_shared_memory() {
    let block = StatusBlock::new();
    let expected = StatusSnapshot {
        agent_pid: Pid(1234),
        watchdog_pid: Pid(5678),
        mode: AgentMode::ObserveOnly,
        safe_mode_reason: SafeModeReason::None,
        exit_intent: ExitIntent::None,
        active_slots: 12,
        foreground_pid: Pid(99),
        crash_count: 1,
        demotions_total: 10,
        restores_total: 8,
        repaired_orphans_total: 0,
        hook_misses_total: 2,
        probe_timeouts_total: 0,
        memory: MemoryStats {
            private_bytes: 2_000_000,
            private_working_set_bytes: 1_500_000,
        },
        uptime_ms: 45_000,
    };
    block.write_snapshot(&expected);
    assert_eq!(block.read_snapshot(), Some(expected));

    // Corrupt magic
    block.magic.store(0xDEAD_BEEF, Ordering::Release);
    assert_eq!(block.read_snapshot(), None);
    block.write_snapshot(&expected);

    // Corrupt active_slots beyond 256 ceiling
    block.active_slots.store(257, Ordering::Release);
    assert_eq!(block.read_snapshot(), None);
    block.write_snapshot(&expected);

    // Odd seq (in-flight write)
    block.seq.store(5, Ordering::Release);
    assert_eq!(block.read_snapshot(), None);
}

#[test]
fn cli_parser_accepts_valid_commands_and_rejects_hostile_args() {
    assert_eq!(parse_args::<_, &str>([]), Ok(Command::Help));
    assert_eq!(parse_args(["--help"]), Ok(Command::Help));
    assert_eq!(parse_args(["--version"]), Ok(Command::Version));
    assert_eq!(
        parse_args(["run"]),
        Ok(Command::Run {
            observe_only: false
        })
    );
    assert_eq!(
        parse_args(["run", "--observe-only"]),
        Ok(Command::Run { observe_only: true })
    );
    assert_eq!(
        parse_args(["watch", "--agent-pid", "4242"]),
        Ok(Command::Watch { agent_pid: 4242 })
    );
    assert_eq!(
        parse_args(["doctor", "--mem"]),
        Ok(Command::Doctor { mem_only: true })
    );
    assert_eq!(
        parse_args(["explain", "notepad.exe"]),
        Ok(Command::Explain {
            target: String::from("notepad.exe")
        })
    );
    assert_eq!(
        parse_args(["uninstall", "--restore"]),
        Ok(Command::Uninstall { restore: true })
    );
    assert_eq!(
        parse_args(["bundle", "--redact"]),
        Ok(Command::Bundle { redact: true })
    );

    // Hostile / invalid inputs
    assert!(parse_args(["watch", "--agent-pid", "0"]).is_err());
    assert!(parse_args(["watch", "--agent-pid", "-5"]).is_err());
    assert!(parse_args(["watch", "--agent-pid", "999999999999999"]).is_err());
    assert!(parse_args(["explain"]).is_err());
    assert!(parse_args(["explain", "   "]).is_err());
    assert!(parse_args(["explain", "a", "b"]).is_err());
    assert!(parse_args(["status", "--extra"]).is_err());
    assert!(parse_args(["unknown-cmd"]).is_err());
}

#[test]
fn skeleton_engine_enforces_safe_mode_hook_misses_memory_ceiling_and_clean_exit() {
    // 1. Squatting detection (F42) -> immediate SafeMode
    let os = FakeOsApi::new(Pid(100));
    let region = SharedStatusRegion::new_boxed();
    let engine = SkeletonEngine::start(&os, &region, Pid(101), true);
    assert_eq!(engine.status().mode, AgentMode::SafeMode);
    assert_eq!(
        engine.status().safe_mode_reason,
        SafeModeReason::LedgerNameSquatting
    );

    // 2. Self-test failure -> immediate SafeMode
    os.set_self_test_fail(true);
    let region2 = SharedStatusRegion::new_boxed();
    let engine2 = SkeletonEngine::start(&os, &region2, Pid(101), false);
    assert_eq!(engine2.status().mode, AgentMode::SafeMode);
    assert_eq!(
        engine2.status().safe_mode_reason,
        SafeModeReason::SelfTestFailed
    );

    // 3. Normal startup + foreground observation + INV-7 self-exclusion
    os.set_self_test_fail(false);
    os.spawn_process(Pid(200), CreationTime(2000), "notepad.exe");
    os.spawn_process(Pid(300), CreationTime(3000), "code.exe");
    let region3 = SharedStatusRegion::new_boxed();
    let mut engine3 = SkeletonEngine::start(&os, &region3, Pid(101), false);
    assert_eq!(engine3.status().mode, AgentMode::ObserveOnly);

    // Self-focus and PID 0 are ignored (INV-7)
    engine3.on_foreground_changed(&os, &region3, Pid(100));
    engine3.on_foreground_changed(&os, &region3, Pid(0));
    assert_eq!(region3.ring.read_recent(10).len(), 0);

    // Real foreground change recorded once; duplicate ignored
    engine3.on_foreground_changed(&os, &region3, Pid(200));
    engine3.on_foreground_changed(&os, &region3, Pid(200));
    assert_eq!(region3.ring.read_recent(10).len(), 1);
    assert_eq!(engine3.status().foreground_pid, Pid(200));

    // 4. Three reconcile-tick hook misses within 10 min -> SafeMode(HookMissThreshold)
    os.set_foreground(Some(Pid(300)));
    os.advance_ms(15_000);
    engine3.on_reconcile_tick(&os, &region3);
    assert_eq!(engine3.status().hook_misses_total, 1);
    assert_eq!(engine3.status().mode, AgentMode::ObserveOnly);

    os.set_foreground(Some(Pid(200)));
    os.advance_ms(15_000);
    engine3.on_reconcile_tick(&os, &region3);
    assert_eq!(engine3.status().hook_misses_total, 2);
    assert_eq!(engine3.status().mode, AgentMode::ObserveOnly);

    os.set_foreground(Some(Pid(300)));
    os.advance_ms(15_000);
    engine3.on_reconcile_tick(&os, &region3);
    assert_eq!(engine3.status().hook_misses_total, 3);
    assert_eq!(engine3.status().mode, AgentMode::SafeMode);
    assert_eq!(
        engine3.status().safe_mode_reason,
        SafeModeReason::HookMissThreshold
    );

    // 5. Memory ceiling exceeded -> SafeMode(MemoryCeilingExceeded)
    let region4 = SharedStatusRegion::new_boxed();
    let mut engine4 = SkeletonEngine::start(&os, &region4, Pid(101), false);
    os.set_memory_stats(MemoryStats {
        private_bytes: TARGET_PRIVATE_BYTES,
        private_working_set_bytes: CEILING_PRIVATE_WS_BYTES + 1,
    });
    engine4.on_reconcile_tick(&os, &region4);
    assert_eq!(engine4.status().mode, AgentMode::SafeMode);
    assert_eq!(
        engine4.status().safe_mode_reason,
        SafeModeReason::MemoryCeilingExceeded
    );

    // 6. Clean exit protocol (INV-13): rejects ExitIntent::None, idempotent on repeat
    assert!(matches!(
        engine4.prepare_clean_exit(&os, &region4, ExitIntent::None),
        Err(OsError::InvalidState(_))
    ));
    let count_before_exit = region4.ring.read_recent(20).len();
    assert!(engine4
        .prepare_clean_exit(&os, &region4, ExitIntent::UserQuit)
        .is_ok());
    assert_eq!(engine4.status().exit_intent, ExitIntent::UserQuit);
    assert_eq!(region4.ring.read_recent(20).len(), count_before_exit + 1);
    // Second call (e.g. WM_QUERYENDSESSION then WM_ENDSESSION) is idempotent
    assert!(engine4
        .prepare_clean_exit(&os, &region4, ExitIntent::EndSession)
        .is_ok());
    assert_eq!(region4.ring.read_recent(20).len(), count_before_exit + 1);
}

#[test]
fn hook_misses_spread_beyond_ten_minute_window_do_not_trip_safe_mode() {
    let os = FakeOsApi::new(Pid(100));
    os.spawn_process(Pid(200), CreationTime(2000), "notepad.exe");
    os.spawn_process(Pid(300), CreationTime(3000), "code.exe");
    let region = SharedStatusRegion::new_boxed();
    let mut engine = SkeletonEngine::start(&os, &region, Pid(101), false);

    // Miss 1 at t = 1 s
    os.set_foreground(Some(Pid(200)));
    engine.on_reconcile_tick(&os, &region);
    assert_eq!(engine.status().mode, AgentMode::ObserveOnly);

    // Miss 2 at t = 7 min (420 s)
    os.advance_ms(7 * 60 * 1_000);
    os.set_foreground(Some(Pid(300)));
    engine.on_reconcile_tick(&os, &region);
    assert_eq!(engine.status().mode, AgentMode::ObserveOnly);

    // Miss 3 at t = 14 min (840 s) -> Miss 1 has expired outside the 10-min window
    os.advance_ms(7 * 60 * 1_000);
    os.set_foreground(Some(Pid(200)));
    engine.on_reconcile_tick(&os, &region);
    assert_eq!(engine.status().hook_misses_total, 3);
    assert_eq!(engine.status().mode, AgentMode::ObserveOnly);
}

#[test]
fn fake_os_enforces_inv3_pid_reuse_protection() {
    use hush_core::os_api::OsApi;
    let os = FakeOsApi::new(Pid(100));
    os.spawn_process(Pid(500), CreationTime(1111), "old.exe");
    let old_id = hush_core::types::ProcessIdentity {
        pid: Pid(500),
        ctime: CreationTime(1111),
    };
    assert_eq!(os.process_identity(Pid(500)), Ok(old_id));

    // Process exits and OS reuses PID 500 with a new creation time
    os.kill_process(Pid(500));
    os.spawn_process(Pid(500), CreationTime(2222), "new.exe");

    assert_eq!(
        os.set_qos(old_id, QosState::ECO_QOS),
        Err(OsError::ProcessExited)
    );
    assert_eq!(
        os.set_memory_priority(old_id, MemoryPriority::Low),
        Err(OsError::ProcessExited)
    );
    assert_eq!(
        os.set_priority_class(old_id, PriorityClass::BelowNormal),
        Err(OsError::ProcessExited)
    );
}
