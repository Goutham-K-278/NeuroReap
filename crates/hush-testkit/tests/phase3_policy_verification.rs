//! Phase 3 (Observe-Only Agent, T1 Protection, T2 Eligibility Ladder, Process Tree & Grace)
//! adversarial verification suite.

use std::cell::Cell;
use std::collections::BTreeSet;

use hush_core::actuator::{apply_t2_group, FaultInjector};
use hush_core::grace::{
    GraceTracker, PowerContext, GRACE_AC_MS, GRACE_BATTERY_MS, GRACE_BATTERY_SAVER_MS,
    GRACE_DISPLAY_OFF_MS,
};
use hush_core::ledger::SharedLedger;
use hush_core::observer::{explain_target, run_observe_pass, ObserveTiming};
use hush_core::policy::{
    evaluate_t2_eligibility, is_builtin_denied, DenyReason, EligibilityContext, EligibilityVerdict,
    ProcessStructuralInfo, StructuralFlags, SystemStandDown, BUILTIN_DENY_LIST,
};
use hush_core::process_tree::{ProcessSnapshotEntry, ProcessTable};
use hush_core::status::SharedStatusRegion;
use hush_core::types::{
    CreationTime, DecisionAction, IoPriority, MemoryPriority, Pid, PriorityClass,
    ProcessAttributes, ProcessIdentity, QosState,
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

fn default_ctx() -> EligibilityContext {
    EligibilityContext {
        agent_session_id: 1,
        agent_is_elevated: false,
        stand_down: SystemStandDown::default(),
        foreground_set: BTreeSet::new(),
        audible_pids: BTreeSet::new(),
        audio_probe_failed: false,
        wip_exempt_pids: BTreeSet::new(),
        user_ignore_names: BTreeSet::new(),
        i_know_what_i_am_doing: false,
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

#[test]
fn builtin_deny_list_is_strictly_sorted_lowercase_and_covers_critical_t0_apps() {
    for window in BUILTIN_DENY_LIST.windows(2) {
        assert!(
            window[0] < window[1],
            "BUILTIN_DENY_LIST not strictly sorted at {:?} >= {:?}",
            window[0],
            window[1]
        );
    }
    for &entry in BUILTIN_DENY_LIST {
        assert_eq!(entry, entry.to_ascii_lowercase());
    }

    for must_deny in [
        "vgc.exe",
        "VGC.EXE",
        "EasyAntiCheat.exe",
        "BEService.exe",
        "MsMpEng.exe",
        "dwm.exe",
        "explorer.exe",
        "audiodg.exe",
        "obs64.exe",
        "hush.exe",
        "hush",
    ] {
        assert!(is_builtin_denied(must_deny), "{must_deny} must be denied");
    }
    assert!(!is_builtin_denied("chrome.exe"));
    assert!(!is_builtin_denied("notepad.exe"));
}

#[test]
fn f19_cheap_checks_first_zero_handles_opened_for_steps_1_to_4() {
    let ledger = SharedLedger::new_boxed();
    let entries = [
        make_entry(100, 1_000, 0, "vgc.exe", true),
        make_entry(200, 1_000, 0, "rust-analyzer.exe", false),
        ProcessSnapshotEntry {
            session_id: 0,
            ..make_entry(300, 1_000, 0, "service_worker.exe", true)
        },
        make_entry(400, 1_000, 0, "chrome.exe", true),
    ];
    let table = ProcessTable::from_snapshot(&entries);
    let handle_opens = Cell::new(0u32);

    let inspect = |_id: ProcessIdentity| {
        handle_opens.set(handle_opens.get() + 1);
        Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: normal_attrs(),
        })
    };

    // Step 1: Fullscreen stand-down blocks chrome.exe with 0 handle opens.
    let mut ctx_sd = default_ctx();
    ctx_sd.stand_down.fullscreen_or_d3d = true;
    assert_eq!(
        evaluate_t2_eligibility(&entries[3], &table, &ctx_sd, &ledger, inspect),
        EligibilityVerdict::Denied(DenyReason::Step1SystemStandDown)
    );

    // Step 2: Session 0 blocks service_worker.exe with 0 handle opens.
    let ctx = default_ctx();
    assert_eq!(
        evaluate_t2_eligibility(&entries[2], &table, &ctx, &ledger, inspect),
        EligibilityVerdict::Denied(DenyReason::Step2SessionOrUser)
    );

    // Step 3: Built-in deny-list blocks anti-cheat vgc.exe with 0 handle opens.
    assert_eq!(
        evaluate_t2_eligibility(&entries[0], &table, &ctx, &ledger, inspect),
        EligibilityVerdict::Denied(DenyReason::Step3BuiltinDenyList)
    );

    // Step 4: Headless out-of-tree rust-analyzer.exe blocked (F30) with 0 handle opens.
    assert_eq!(
        evaluate_t2_eligibility(&entries[1], &table, &ctx, &ledger, inspect),
        EligibilityVerdict::Denied(DenyReason::Step4NotT2WindowTree)
    );

    assert_eq!(
        handle_opens.get(),
        0,
        "Steps 1 to 4 MUST NEVER open a process handle (F19)"
    );
}

#[test]
fn all_10_steps_of_eligibility_ladder_deny_at_exact_step() {
    let ledger = SharedLedger::new_boxed();
    let app = make_entry(500, 2_000, 0, "spotify.exe", true);
    let table = ProcessTable::from_snapshot(std::slice::from_ref(&app));

    let normal_inspect = |_| {
        Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: normal_attrs(),
        })
    };

    // Step 5: UWP/immersive (F5) and elevated process blocked.
    let ctx = default_ctx();
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, |_| Ok(ProcessStructuralInfo {
            flags: StructuralFlags::IMMERSIVE_UWP,
            attributes: normal_attrs(),
        })),
        EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection)
    );
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, |_| Ok(ProcessStructuralInfo {
            flags: StructuralFlags::ELEVATED,
            attributes: normal_attrs(),
        })),
        EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection)
    );

    // Step 6: Explicit HighQoS or raised PriorityClass blocked.
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, |_| Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: ProcessAttributes {
                qos: QosState::HIGH_QOS,
                ..normal_attrs()
            },
        })),
        EligibilityVerdict::Denied(DenyReason::Step6ExplicitChoice)
    );

    // Step 7: Foreground set blocked.
    let mut ctx_fg = default_ctx();
    ctx_fg.foreground_set.insert(Pid(500));
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx_fg, &ledger, normal_inspect),
        EligibilityVerdict::Denied(DenyReason::Step7ForegroundSet)
    );

    // Step 8: Audible OR audio probe failure (INV-10 fail-safe) blocked.
    let mut ctx_audio = default_ctx();
    ctx_audio.audible_pids.insert(Pid(500));
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx_audio, &ledger, normal_inspect),
        EligibilityVerdict::Denied(DenyReason::Step8AudibleOrProbeFailed)
    );
    let mut ctx_probe_fail = default_ctx();
    ctx_probe_fail.audio_probe_failed = true;
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx_probe_fail, &ledger, normal_inspect),
        EligibilityVerdict::Denied(DenyReason::Step8AudibleOrProbeFailed)
    );

    // Step 9: Work-in-progress blocked.
    let mut ctx_wip = default_ctx();
    ctx_wip.wip_exempt_pids.insert(Pid(500));
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx_wip, &ledger, normal_inspect),
        EligibilityVerdict::Denied(DenyReason::Step9WorkInProgress)
    );

    // Step 10: User ignore list blocked.
    let mut ctx_ignore = default_ctx();
    ctx_ignore
        .user_ignore_names
        .insert(String::from("spotify.exe"));
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx_ignore, &ledger, normal_inspect),
        EligibilityVerdict::Denied(DenyReason::Step10UserIgnore)
    );

    // Clean eligible background app passes all 10 steps!
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, normal_inspect),
        EligibilityVerdict::EligibleT2
    );
}

#[test]
fn f23_f26_ownership_aware_step6_allows_hush_owned_and_blocks_foreign() -> Result<(), String> {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let app = make_entry(600, 3_000, 0, "chrome.exe", true);
    let table = ProcessTable::from_snapshot(std::slice::from_ref(&app));
    let ctx = default_ctx();

    os.spawn_process_with_attrs(
        app.identity.pid,
        app.identity.ctime,
        "chrome.exe",
        normal_attrs(),
    );
    let _ = apply_t2_group(&ledger, &os, &[app.identity], FaultInjector::disabled())
        .map_err(|e| format!("apply_t2_group failed: {e}"))?;

    // Process currently has EcoQoS applied by Hush -> Step 6 MUST pass because Hush owns QoS (F26).
    let live_attrs = os
        .inspect_attributes(app.identity.pid)
        .ok_or_else(|| String::from("missing attrs"))?;
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, |_| Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: live_attrs,
        })),
        EligibilityVerdict::EligibleT2
    );

    // Foreign program overwrites QoS to HighQoS -> ownership transferred, Step 6 MUST deny!
    os.external_set_qos(app.identity.pid, QosState::HIGH_QOS);
    let foreign_attrs = os
        .inspect_attributes(app.identity.pid)
        .ok_or_else(|| String::from("missing attrs"))?;
    assert_eq!(
        evaluate_t2_eligibility(&app, &table, &ctx, &ledger, |_| Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: foreign_attrs,
        })),
        EligibilityVerdict::Denied(DenyReason::Step6ExplicitChoice)
    );
    Ok(())
}

#[test]
fn process_tree_blocks_recycled_ppid_zero_ctime_and_cycles_and_resolves_fg_set() {
    let entries = [
        // Normal browser root + renderer child
        make_entry(10, 1_000, 0, "chrome.exe", true),
        make_entry(11, 1_500, 10, "chrome.exe", false),
        // Recycled PPID: parent 20 was created AFTER child 21 (9_000 > 2_000) -> MUST NOT link!
        make_entry(20, 9_000, 0, "new_parent.exe", true),
        make_entry(21, 2_000, 20, "orphan_daemon.exe", false),
        // Unknown creation time (ctime == 0) -> MUST NOT link!
        make_entry(30, 0, 0, "unknown_parent.exe", true),
        make_entry(31, 3_000, 30, "child_of_zero.exe", false),
        // Pathological mutual cycle (40 <-> 41 with equal ctime) -> bounded termination!
        make_entry(40, 4_000, 41, "cycle_a.exe", false),
        make_entry(41, 4_000, 40, "cycle_b.exe", false),
        // Foreground app with same-job sibling and modal owner window
        ProcessSnapshotEntry {
            job_id: Some(777),
            ..make_entry(50, 5_000, 0, "ide.exe", true)
        },
        ProcessSnapshotEntry {
            job_id: Some(777),
            ..make_entry(51, 5_100, 0, "ide_lsp.exe", false)
        },
        ProcessSnapshotEntry {
            owner_window_pid: Some(Pid(50)),
            ..make_entry(52, 5_200, 0, "ide_dialog.exe", true)
        },
    ];

    let table = ProcessTable::from_snapshot(&entries);

    // Validated tree membership
    assert_eq!(table.validated_parent(Pid(11)), Some(Pid(10)));
    assert_eq!(table.root_window_ancestor(Pid(11)), Some(Pid(10)));
    assert_eq!(table.t2_sibling_group(Pid(10)).len(), 2);

    // Recycled PPID & ctime==0 rejected
    assert_eq!(table.validated_parent(Pid(21)), None);
    assert!(!table.is_t2_population(Pid(21)));
    assert_eq!(table.validated_parent(Pid(31)), None);
    assert!(!table.is_t2_population(Pid(31)));

    // Cycle terminates cleanly
    assert_eq!(table.root_window_ancestor(Pid(40)), None);

    // Foreground set includes dialog (52), its owner (50), and same-job LSP (51), but NOT chrome (10/11).
    let fg = table.foreground_set(Pid(52));
    assert!(fg.contains(&Pid(52)));
    assert!(fg.contains(&Pid(50)));
    assert!(fg.contains(&Pid(51)));
    assert!(!fg.contains(&Pid(10)));
    assert!(!fg.contains(&Pid(11)));
}

#[test]
fn adaptive_grace_alt_tab_storm_and_wip_exemption() {
    let mut grace = GraceTracker::default();
    let ac = PowerContext {
        on_battery: false,
        battery_saver: false,
        display_off_or_locked: false,
        battery_percent: 100,
    };
    let batt = PowerContext {
        on_battery: true,
        battery_saver: false,
        display_off_or_locked: false,
        battery_percent: 60,
    };
    let saver = PowerContext {
        on_battery: true,
        battery_saver: true,
        display_off_or_locked: false,
        battery_percent: 35,
    };
    let off = PowerContext {
        on_battery: true,
        battery_saver: false,
        display_off_or_locked: true,
        battery_percent: 60,
    };

    assert_eq!(grace.effective_grace_ms(ac, 1_000), GRACE_AC_MS);
    assert_eq!(grace.effective_grace_ms(batt, 1_000), GRACE_BATTERY_MS);
    assert_eq!(
        grace.effective_grace_ms(saver, 1_000),
        GRACE_BATTERY_SAVER_MS
    );
    assert_eq!(grace.effective_grace_ms(off, 1_000), GRACE_DISPLAY_OFF_MS);

    // 5 foreground switches inside 10 s -> Alt-Tab storm doubles grace (except display-off = 0 s).
    for i in 0..5u64 {
        let prev = Some(Pid(100 + u32::try_from(i % 2).unwrap_or(0)));
        let next = Some(Pid(100 + u32::try_from((i + 1) % 2).unwrap_or(0)));
        grace.record_foreground_switch(prev, next, 10_000 + i * 1_000);
    }
    assert!(grace.is_alt_tab_storm(15_000));
    assert_eq!(grace.effective_grace_ms(ac, 15_000), GRACE_AC_MS * 2);
    assert_eq!(grace.effective_grace_ms(batt, 15_000), GRACE_BATTERY_MS * 2);
    assert_eq!(grace.effective_grace_ms(off, 15_000), 0);

    // Storm clears cleanly after > 10 s without switches.
    assert!(!grace.is_alt_tab_storm(30_000));
    assert_eq!(grace.effective_grace_ms(ac, 30_000), GRACE_AC_MS);

    // WIP exemption: Pid(100) was foreground at 14_000 ms, using 25% CPU -> exempt on AC/normal battery.
    assert!(grace.is_work_in_progress_exempt(Pid(100), 25, ac, 60_000));
    assert!(!grace.is_work_in_progress_exempt(Pid(100), 15, ac, 60_000)); // must be > 15%
    let low_batt = PowerContext {
        on_battery: true,
        battery_percent: 15,
        ..batt
    };
    assert!(!grace.is_work_in_progress_exempt(Pid(100), 40, low_batt, 60_000));
}

#[test]
fn observe_pass_and_explain_target_record_would_demote_with_zero_os_writes() {
    let os = FakeOsApi::new(Pid(1));
    let ledger = SharedLedger::new_boxed();
    let status = SharedStatusRegion::new_boxed();
    let mut grace = GraceTracker::default();

    let entries = [
        make_entry(100, 1_000, 0, "chrome.exe", true),
        make_entry(101, 1_100, 100, "chrome.exe", false),
        make_entry(200, 1_000, 0, "vgc.exe", true),
    ];
    for e in &entries {
        os.spawn_process_with_attrs(
            e.identity.pid,
            e.identity.ctime,
            &e.image_name,
            normal_attrs(),
        );
    }
    let table = ProcessTable::from_snapshot(&entries);
    let ctx = default_ctx();
    let ac = PowerContext::default();
    let ok_struct = |_| {
        Ok(ProcessStructuralInfo {
            flags: StructuralFlags::NONE,
            attributes: normal_attrs(),
        })
    };

    // First observe pass at t=10_000: chrome.exe starts waiting for 45 s grace.
    let r1 = run_observe_pass(
        &table,
        &ctx,
        ObserveTiming {
            power: ac,
            now_ms: 10_000,
        },
        &mut grace,
        &ledger,
        &status,
        ok_struct,
    );
    assert_eq!(r1.waiting_for_grace_groups, 1);
    assert_eq!(r1.would_demote_groups, 0);

    // Second observe pass at t=60_000 (50 s elapsed >= 45 s): chrome.exe group recorded as WouldDemote.
    let r2 = run_observe_pass(
        &table,
        &ctx,
        ObserveTiming {
            power: ac,
            now_ms: 60_000,
        },
        &mut grace,
        &ledger,
        &status,
        ok_struct,
    );
    assert_eq!(r2.would_demote_groups, 1);
    assert_eq!(r2.would_demote_processes, 2);
    assert_eq!(ledger.active_slot_count(), 0); // Observe-only NEVER mutates ledger or OS!
    assert_eq!(os.inspect_attributes(Pid(100)), Some(normal_attrs()));

    let recent = status.ring.read_recent(10);
    assert!(recent
        .iter()
        .any(|d| d.action == DecisionAction::WouldDemote && d.pid == Pid(100)));

    // `hush explain chrome` matches both chrome processes by stem and explains them clearly.
    let explained = explain_target(
        "chrome",
        &table,
        &ctx,
        ObserveTiming {
            power: ac,
            now_ms: 60_000,
        },
        &grace,
        &ledger,
        ok_struct,
    );
    assert_eq!(explained.len(), 2);
    assert!(explained[0].summary_line.contains("ELIGIBLE (T2)"));

    let explained_ac = explain_target(
        "200",
        &table,
        &ctx,
        ObserveTiming {
            power: ac,
            now_ms: 60_000,
        },
        &grace,
        &ledger,
        ok_struct,
    );
    assert_eq!(explained_ac.len(), 1);
    assert!(explained_ac[0].summary_line.contains("PROTECTED"));
    assert!(explained_ac[0].summary_line.contains("Step 3"));
}
