//! Phase 3 Observe-Only Policy Engine & `hush explain <pid|name>` driver (§9 P3).
//!
//! Runs the full 10-step §5.2 eligibility ladder, process-tree sibling grouping, and
//! adaptive §5.3 grace timers without calling any mutating OS actuator, recording
//! readable "would-demote" and "skipped" verdicts into the 256-entry `DecisionRing`.

use std::collections::BTreeSet;

use crate::grace::{GraceTracker, PowerContext};
use crate::ledger::SharedLedger;
use crate::os_api::OsError;
use crate::policy::{
    evaluate_t2_eligibility, DenyReason, EligibilityContext, EligibilityVerdict,
    ProcessStructuralInfo,
};
use crate::process_tree::{ProcessSnapshotEntry, ProcessTable};
use crate::ring::DecisionInput;
use crate::status::SharedStatusRegion;
use crate::types::{AttributeMask, DecisionAction, DecisionReason, Pid, ProcessIdentity};

/// Timing and power context passed to observe-only passes and `explain_target`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserveTiming {
    pub power: PowerContext,
    pub now_ms: u64,
}

/// Summary produced by one observe-only policy pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservePassReport {
    pub evaluated_processes: usize,
    pub would_demote_groups: usize,
    pub would_demote_processes: usize,
    pub denied_processes: usize,
    pub waiting_for_grace_groups: usize,
}

/// Detailed explanation for a single process returned by `explain_target` (`hush explain`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessExplanation {
    pub identity: ProcessIdentity,
    pub image_name: String,
    pub t2_root_window_pid: Option<Pid>,
    pub verdict: EligibilityVerdict,
    pub grace_elapsed: bool,
    pub summary_line: String,
}

/// Maps a §5.2 `DenyReason` onto the compact `DecisionReason` stored in `DecisionRing`.
pub const fn deny_to_decision_reason(reason: DenyReason) -> DecisionReason {
    match reason {
        DenyReason::Step1SystemStandDown => DecisionReason::FullscreenStandDown,
        DenyReason::Step2SessionOrUser | DenyReason::Step5StructuralProtection => {
            DecisionReason::AccessDenied
        }
        DenyReason::Step3BuiltinDenyList | DenyReason::Step10UserIgnore => {
            DecisionReason::DenyListed
        }
        DenyReason::Step4NotT2WindowTree => DecisionReason::HeadlessOutOfTree,
        DenyReason::Step6ExplicitChoice => DecisionReason::ExplicitChoiceByApp,
        DenyReason::Step7ForegroundSet => DecisionReason::ForegroundEvent,
        DenyReason::Step8AudibleOrProbeFailed => DecisionReason::AudibleOrMedia,
        DenyReason::Step9WorkInProgress => DecisionReason::WorkInProgress,
    }
}

/// Evaluates all background T2 window trees in observe-only mode (ZERO OS actuator writes)
/// and records would-act / skipped verdicts into `status_region.ring`.
pub fn run_observe_pass<F>(
    table: &ProcessTable,
    ctx: &EligibilityContext,
    timing: ObserveTiming,
    grace: &mut GraceTracker,
    ledger: &SharedLedger,
    status_region: &SharedStatusRegion,
    mut inspect_structural: F,
) -> ObservePassReport
where
    F: FnMut(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
{
    let mut report = ObservePassReport::default();

    // Prune dead PIDs from grace tracking maps.
    grace.retain_live_pids(|pid| table.get(pid).is_some());

    // Identify unique visible-window roots outside the foreground set.
    let mut candidate_roots: BTreeSet<Pid> = BTreeSet::new();
    for entry in table.iter() {
        if let Some(root) = table.root_window_ancestor(entry.identity.pid) {
            if !ctx.foreground_set.contains(&root) {
                candidate_roots.insert(root);
            }
        }
    }

    for root_pid in candidate_roots {
        grace.observe_background_root(root_pid, timing.now_ms);
        let group = table.t2_sibling_group(root_pid);
        let mut eligible_members: Vec<&ProcessSnapshotEntry> = Vec::new();

        for id in &group {
            let Some(entry) = table.get(id.pid) else {
                continue;
            };
            report.evaluated_processes += 1;
            match evaluate_t2_eligibility(entry, table, ctx, ledger, &mut inspect_structural) {
                EligibilityVerdict::EligibleT2 => {
                    eligible_members.push(entry);
                }
                EligibilityVerdict::Denied(reason) => {
                    report.denied_processes += 1;
                    status_region.ring.push(DecisionInput {
                        monotonic_ms: timing.now_ms,
                        pid: entry.identity.pid,
                        ctime: entry.identity.ctime,
                        image_name: &entry.image_name,
                        action: DecisionAction::Skipped,
                        reason: deny_to_decision_reason(reason),
                        attr_mask: AttributeMask::EMPTY,
                        signals: 0,
                        before_value: 0,
                        after_value: 0,
                    });
                }
            }
        }

        if eligible_members.is_empty() {
            continue;
        }

        if !grace.is_grace_elapsed(root_pid, timing.power, timing.now_ms) {
            report.waiting_for_grace_groups += 1;
            continue;
        }

        // Atomic group capacity preview (INV-12): would this group fit in the 256-slot ledger?
        let member_ids: Vec<ProcessIdentity> =
            eligible_members.iter().map(|e| e.identity).collect();
        if ledger.check_group_capacity(&member_ids).is_err() {
            for entry in &eligible_members {
                report.denied_processes += 1;
                status_region.ring.push(DecisionInput {
                    monotonic_ms: timing.now_ms,
                    pid: entry.identity.pid,
                    ctime: entry.identity.ctime,
                    image_name: &entry.image_name,
                    action: DecisionAction::Skipped,
                    reason: DecisionReason::LedgerCapacityFull,
                    attr_mask: AttributeMask::EMPTY,
                    signals: 0,
                    before_value: 0,
                    after_value: 0,
                });
            }
            continue;
        }

        report.would_demote_groups += 1;
        for entry in &eligible_members {
            report.would_demote_processes += 1;
            status_region.ring.push(DecisionInput {
                monotonic_ms: timing.now_ms,
                pid: entry.identity.pid,
                ctime: entry.identity.ctime,
                image_name: &entry.image_name,
                action: DecisionAction::WouldDemote,
                reason: DecisionReason::GracePeriodElapsed,
                attr_mask: AttributeMask::T2_LAYER,
                signals: 0,
                before_value: 0,
                after_value: 0,
            });
        }
    }

    report
}

/// Evaluates `hush explain <pid|name>` against the live snapshot and returns clear,
/// step-by-step explanations for every matching process.
pub fn explain_target<F>(
    query: &str,
    table: &ProcessTable,
    ctx: &EligibilityContext,
    timing: ObserveTiming,
    grace: &GraceTracker,
    ledger: &SharedLedger,
    mut inspect_structural: F,
) -> Vec<ProcessExplanation>
where
    F: FnMut(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
{
    let trimmed = query.trim();
    let parsed_pid = trimmed.parse::<u32>().ok().map(Pid);
    let lower_query = trimmed.to_ascii_lowercase();

    let mut matches: Vec<&ProcessSnapshotEntry> = Vec::new();
    for entry in table.iter() {
        let is_match = if let Some(pid) = parsed_pid {
            entry.identity.pid == pid
        } else {
            let img = entry.image_name.to_ascii_lowercase();
            img == lower_query || img.strip_suffix(".exe") == Some(lower_query.as_str())
        };
        if is_match {
            matches.push(entry);
        }
    }

    let mut explanations = Vec::with_capacity(matches.len());
    for entry in matches {
        let root_pid = table.root_window_ancestor(entry.identity.pid);
        let verdict = evaluate_t2_eligibility(entry, table, ctx, ledger, &mut inspect_structural);
        let grace_elapsed =
            root_pid.is_some_and(|r| grace.is_grace_elapsed(r, timing.power, timing.now_ms));

        let summary_line = match verdict {
            EligibilityVerdict::EligibleT2 => {
                if grace_elapsed {
                    format!(
                        "ELIGIBLE (T2): would demote pid={} ({}) to EcoQoS + Low MemoryPriority (grace elapsed)",
                        entry.identity.pid, entry.image_name
                    )
                } else {
                    format!(
                        "ELIGIBLE (T2, waiting for grace): pid={} ({}) passes all 10 checks",
                        entry.identity.pid, entry.image_name
                    )
                }
            }
            EligibilityVerdict::Denied(reason) => format!(
                "PROTECTED: pid={} ({}) blocked at {}",
                entry.identity.pid,
                entry.image_name,
                reason.explanation()
            ),
        };

        explanations.push(ProcessExplanation {
            identity: entry.identity,
            image_name: entry.image_name.clone(),
            t2_root_window_pid: root_pid,
            verdict,
            grace_elapsed,
            summary_line,
        });
    }

    explanations
}
