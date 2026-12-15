//! Phase 4 (Active T2 Throttler MVP, Synchronous Foreground Promotion, Audio Probe Fail-Safe,
//! Stand-Down Auto-Restore, Pause/Resume, and Memory Ceiling Safe Mode) adversarial tests.

use std::cell::Cell;
use std::collections::BTreeSet;

use hush_core::governor::{
    AudioProbe, AudioProbeError, GovernorEngine, AUDIO_PROBE_CADENCE_DISPLAY_OFF_MS,
    AUDIO_PROBE_CADENCE_DISPLAY_ON_MS,
};
use hush_core::grace::{PowerContext, GRACE_AC_MS};
use hush_core::ledger::SharedLedger;
use hush_core::os_api::OsError;
use hush_core::policy::{
    EligibilityContext, ProcessStructuralInfo, StructuralFlags, SystemStandDown,
};
use hush_core::process_tree::{ProcessSnapshotEntry, ProcessTable};
use hush_core::status::SharedStatusRegion;
use hush_core::types::{
    AgentMode, CreationTime, ExitIntent, IoPriority, MemoryPriority, MemoryStats, Pid,
    PriorityClass, ProcessAttributes, ProcessIdentity, QosState, SafeModeReason,
    CEILING_PRIVATE_WS_BYTES,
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

struct FakeAudioProbe {
    call_count: Cell<usize>,
    next_result: std::cell::RefCell<Result<BTreeSet<Pid>, AudioProbeError>>,
}

impl FakeAudioProbe {
    fn silent() -> Self {
        Self {
            call_count: Cell::new(0),
            next_result: std::cell::RefCell::new(Ok(BTreeSet::new())),
        }
    }

    fn set_audible(&self, pids: &[Pid]) {
        let set: BTreeSet<Pid> = pids.iter().copied().collect();
        *self.next_result.borrow_mut() = Ok(set);
    }

    fn set_error(&self, err: AudioProbeError) {
        *self.next_result.borrow_mut() = Err(err);
    }

    fn calls(&self) -> usize {
        self.call_count.get()
    }
}

impl AudioProbe for FakeAudioProbe {
    fn probe_audible_pids(&self) -> Result<BTreeSet<Pid>, AudioProbeError> {
        self.call_count.set(self.call_count.get() + 1);
        self.next_result.borrow().clone()
    }
}

fn setup_two_app_os() -> (FakeOsApi, ProcessTable) {
    let os = FakeOsApi::new(Pid(900));
    os.set_foreground(Some(Pid(100)));

    let entries = vec![
        make_entry(100, 10, 1, "notepad.exe", true),
        make_entry(200, 20, 1, "chrome.exe", true),
        make_entry(201, 21, 200, "chrome.exe", false),
    ];
    for e in &entries {
        os.spawn_process(e.identity.pid, e.identity.ctime, &e.image_name);
    }
    let table = ProcessTable::from_snapshot(&entries);
    (os, table)
}

#[allow(clippy::unnecessary_wraps)]
fn ok_structural(_id: ProcessIdentity) -> Result<ProcessStructuralInfo, OsError> {
    Ok(ProcessStructuralInfo {
        flags: StructuralFlags::NONE,
        attributes: normal_attrs(),
    })
}

#[test]
fn grace_gated_t2_sibling_group_admission_applies_ecoqos_and_low_mem_priority() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    assert_eq!(engine.mode(), AgentMode::Balanced);

    let fg_set = table.foreground_set(Pid(100));

    // Tick 1 at t=1_000: grace timer starts; nothing demoted yet.
    let r1 = engine.on_reconcile_tick(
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
    assert_eq!(r1.demoted_groups, 0);
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(probe.calls(), 0);

    // Tick 2 after AC grace elapses: whole sibling group (200 + 201) is demoted atomically.
    os.advance_ms(GRACE_AC_MS + 100);
    let r2 = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(r2.demoted_groups, 1);
    assert_eq!(r2.demoted_processes, 2);
    assert_eq!(ledger.active_slot_count(), 2);
    assert!(probe.calls() >= 1);

    let expected_t2 = ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::ECO_QOS,
        memory_priority: MemoryPriority::Low,
        io_priority: IoPriority::Low,
    };
    assert_eq!(os.inspect_attributes(Pid(200)), Some(expected_t2));
    assert_eq!(os.inspect_attributes(Pid(201)), Some(expected_t2));

    // Foreground app must remain completely untouched.
    assert_eq!(os.inspect_attributes(Pid(100)), Some(normal_attrs()));
}

#[test]
fn synchronous_foreground_promotion_restores_entire_tree_immediately() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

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
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(ledger.active_slot_count(), 2);

    // User focuses child PID 201: whole tree (200 + 201) must restore synchronously.
    let promoted = engine.on_foreground_changed(&os, &ledger, &status, &table, Pid(201));
    assert_eq!(promoted, 2);
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(os.inspect_attributes(Pid(200)), Some(normal_attrs()));
    assert_eq!(os.inspect_attributes(Pid(201)), Some(normal_attrs()));
}

#[test]
fn audio_probe_restores_audible_process_and_trips_safe_mode_after_3_failures() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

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
    assert_eq!(ledger.active_slot_count(), 2);

    // Advance past 30 s guard cadence and report Pid(201) as audible -> immediate restore.
    probe.set_audible(&[Pid(201)]);
    os.advance_ms(AUDIO_PROBE_CADENCE_DISPLAY_ON_MS);
    let r_audible = engine.on_reconcile_tick(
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
    assert_eq!(r_audible.restored_audible_processes, 1);
    assert_eq!(os.inspect_attributes(Pid(201)), Some(normal_attrs()));

    // Simulate 3 audio probe timeouts within 10 minutes -> must enter SafeMode & restore all.
    probe.set_error(AudioProbeError::TimedOut);
    for _ in 0..3 {
        os.advance_ms(AUDIO_PROBE_CADENCE_DISPLAY_ON_MS);
        let r_fail = engine.on_reconcile_tick(
            &os,
            &ledger,
            &status,
            &table,
            default_ctx(fg_set.clone()),
            PowerContext::default(),
            &probe,
            true,
            ok_structural,
        );
        assert!(r_fail.audio_probe_failed);
    }

    assert_eq!(engine.mode(), AgentMode::SafeMode);
    assert_eq!(
        engine.status_snapshot().safe_mode_reason,
        SafeModeReason::AudioProbeFailures
    );
    assert_eq!(ledger.active_slot_count(), 0);
}

#[test]
fn fullscreen_stand_down_immediately_restores_all_throttled_slots() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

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
    assert_eq!(ledger.active_slot_count(), 2);

    // Fullscreen game starts -> stand-down restores all active slots immediately.
    let mut stand_down_ctx = default_ctx(fg_set);
    stand_down_ctx.stand_down = SystemStandDown {
        fullscreen_or_d3d: true,
        presentation_mode: false,
        paused: false,
    };
    os.advance_ms(2_000);
    let r_sd = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        stand_down_ctx,
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    assert!(r_sd.promoted_processes > 0);
    assert_eq!(ledger.active_slot_count(), 0);
    assert_eq!(os.inspect_attributes(Pid(200)), Some(normal_attrs()));
    assert_eq!(os.inspect_attributes(Pid(201)), Some(normal_attrs()));
}

#[test]
fn pause_resume_restore_all_and_clean_exit_lifecycle() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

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
    assert_eq!(ledger.active_slot_count(), 2);

    // Pause restores all slots and prevents re-throttling.
    engine.pause(&os, &ledger, &status);
    assert_eq!(engine.mode(), AgentMode::Paused);
    assert_eq!(ledger.active_slot_count(), 0);

    os.advance_ms(60_000);
    let r_paused = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(r_paused.demoted_groups, 0);
    assert_eq!(ledger.active_slot_count(), 0);

    // Resume returns to Balanced and allows future demotion after grace.
    engine.resume(&os, &ledger, &status);
    assert_eq!(engine.mode(), AgentMode::Balanced);

    // Clean exit records exit intent and leaves 0 active slots.
    engine.prepare_clean_exit(&os, &ledger, &status, ExitIntent::UserQuit);
    assert_eq!(engine.status_snapshot().exit_intent, ExitIntent::UserQuit);
    assert_eq!(ledger.header.exit_intent(), Some(ExitIntent::UserQuit));
    assert_eq!(ledger.active_slot_count(), 0);
}

#[test]
fn memory_ceiling_exceeded_trips_safe_mode_and_restores_all() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));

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
    assert_eq!(ledger.active_slot_count(), 2);

    // Exceed M1 hard memory ceiling -> must trip SafeMode and restore all slots.
    os.set_memory_stats(MemoryStats {
        private_bytes: CEILING_PRIVATE_WS_BYTES + 4 * 1024 * 1024,
        private_working_set_bytes: CEILING_PRIVATE_WS_BYTES + 1024,
    });
    os.advance_ms(2_000);
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        PowerContext::default(),
        &probe,
        false,
        ok_structural,
    );

    assert_eq!(engine.mode(), AgentMode::SafeMode);
    assert_eq!(
        engine.status_snapshot().safe_mode_reason,
        SafeModeReason::MemoryCeilingExceeded
    );
    assert_eq!(ledger.active_slot_count(), 0);
}

#[test]
fn display_off_immediate_grace_and_60s_guard_probe_cadence() {
    let (os, table) = setup_two_app_os();
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let probe = FakeAudioProbe::silent();

    let mut engine = GovernorEngine::start(&os, &status, Pid(999), false, false);
    let fg_set = table.foreground_set(Pid(100));
    let display_off = PowerContext {
        on_battery: false,
        battery_saver: false,
        display_off_or_locked: true,
        battery_percent: 100,
    };

    // With display off (0 s grace), first tick immediately demotes background group + runs 1 probe.
    let r1 = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set.clone()),
        display_off,
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(r1.demoted_groups, 1);
    assert_eq!(probe.calls(), 1);

    // At +35 s (< 60 s display-off cadence), guard probe does NOT fire again.
    os.advance_ms(35_000);
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set.clone()),
        display_off,
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(probe.calls(), 1);

    // At +60 s from first probe, guard probe fires again.
    os.advance_ms(AUDIO_PROBE_CADENCE_DISPLAY_OFF_MS - 35_000);
    let _ = engine.on_reconcile_tick(
        &os,
        &ledger,
        &status,
        &table,
        default_ctx(fg_set),
        display_off,
        &probe,
        false,
        ok_structural,
    );
    assert_eq!(probe.calls(), 2);
}
