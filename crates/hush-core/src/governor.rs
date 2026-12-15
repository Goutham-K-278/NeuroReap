//! Phase 4 Active T2 Throttler Engine (`GovernorEngine`, §4.4, §5.2, §5.3, §6.4).
//!
//! Pure, `#![forbid(unsafe_code)]` state machine driving:
//! - Synchronous foreground promotion (restore entire foreground tree immediately on focus).
//! - Lazy, grace-gated T2 group demotion (`EcoQoS` + `MemoryPriority::Low`) via `SharedLedger`.
//! - Mandatory `AudioProbe` before demotion and periodic guard probing while slots are active,
//!   treating probe failures/timeouts as audible (INV-10) and tripping `SafeMode` after
//!   3 probe failures in 10 minutes (§6.4).
//! - Clean `Pause`, `Resume`, `RestoreAll`, and `ExitIntent` lifecycle transitions.

use std::collections::BTreeSet;

use crate::actuator::{
    apply_t2_group_with_options, apply_t3_hog, restore_process_layer, FaultInjector, T2Options,
};
use crate::grace::{GraceTracker, PowerContext};
use crate::ledger::SharedLedger;
use crate::os_api::{OsApi, OsError};
use crate::policy::{
    evaluate_t2_eligibility, evaluate_t3_eligibility, EligibilityContext, EligibilityVerdict,
    ProcessStructuralInfo, T3EligibilityVerdict,
};
use crate::process_tree::{ProcessSnapshotEntry, ProcessTable};
use crate::ring::DecisionInput;
use crate::sampler::{CpuSampler, ProcessCpuSample, SamplerMode, SystemCpuCounters};
use crate::shield::InputShield;
use crate::status::{SharedStatusRegion, StatusSnapshot};
use crate::types::{
    AgentMode, AttributeMask, CreationTime, DecisionAction, DecisionReason, ExitIntent, Pid,
    ProcessIdentity, SafeModeReason,
};
use crate::warm_ring::WarmRing;

/// Number of audio probe failures/timeouts within 10 minutes before entering safe mode (§6.4).
pub const AUDIO_PROBE_SAFE_MODE_THRESHOLD: u32 = 3;

/// Sliding window for audio probe failures (10 minutes in milliseconds).
pub const AUDIO_PROBE_WINDOW_MS: u64 = 10 * 60 * 1_000;

/// Audio probe cadence while any ledger slot is active (30 s display-on, 60 s display-off, §4.4).
pub const AUDIO_PROBE_CADENCE_DISPLAY_ON_MS: u64 = 30_000;
pub const AUDIO_PROBE_CADENCE_DISPLAY_OFF_MS: u64 = 60_000;

/// Abstraction over the out-of-process `probe-audio` worker role (§4.4, INV-10).
pub trait AudioProbe {
    /// Returns the set of PIDs currently producing audio (or `Err` on timeout / failure).
    fn probe_audible_pids(&self) -> Result<BTreeSet<Pid>, AudioProbeError>;
}

/// Typed error returned when `probe-audio` times out (250 ms) or fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioProbeError {
    TimedOut,
    Failed,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProbeFailureWindow {
    timestamps_ms: [u64; AUDIO_PROBE_SAFE_MODE_THRESHOLD as usize],
    count: usize,
    cursor: usize,
}

impl ProbeFailureWindow {
    fn record_and_count(&mut self, now_ms: u64) -> u32 {
        self.timestamps_ms[self.cursor] = now_ms;
        self.cursor = (self.cursor + 1) % self.timestamps_ms.len();
        if self.count < self.timestamps_ms.len() {
            self.count += 1;
        }
        let cutoff = now_ms.saturating_sub(AUDIO_PROBE_WINDOW_MS);
        let mut recent = 0u32;
        for &ts in self.timestamps_ms.iter().take(self.count) {
            if ts >= cutoff {
                recent += 1;
            }
        }
        recent
    }
}

/// Summary of one active governor reconcile pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub demoted_groups: usize,
    pub demoted_processes: usize,
    pub promoted_processes: usize,
    pub restored_audible_processes: usize,
    pub audio_probed: bool,
    pub audio_probe_failed: bool,
}

/// Summary of one tiered CPU sampler + T3 hog-governor pass (§4.5, §5.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HogSampleReport {
    pub mode: SamplerMode,
    pub system_cpu_pct: u8,
    pub demoted_hogs: usize,
    pub restored_hogs: usize,
}

/// Active T2 + T3 Governor Engine (§4.4, §4.5, §5.2–§5.4).
#[derive(Debug)]
pub struct GovernorEngine {
    start_ms: u64,
    snapshot: StatusSnapshot,
    grace: GraceTracker,
    sampler: CpuSampler,
    warm_ring: WarmRing,
    shield: InputShield,
    io_lane_enabled: bool,
    last_fg_root: Option<Pid>,
    last_audio_probe_ms: Option<u64>,
    cached_audible_pids: BTreeSet<Pid>,
    probe_failures: ProbeFailureWindow,
}

impl GovernorEngine {
    /// Starts the governor in `Balanced` (or `ObserveOnly` / `SafeMode` when requested or
    /// when squatting / self-test fails).
    pub fn start(
        os: &dyn OsApi,
        status_region: &SharedStatusRegion,
        watchdog_pid: Pid,
        observe_only: bool,
        squatting_detected: bool,
    ) -> Self {
        let now_ms = os.monotonic_ms();
        let self_pid = os.current_pid();
        let memory = os.current_memory_stats().unwrap_or_default();

        let (mode, safe_mode_reason) = if squatting_detected {
            (AgentMode::SafeMode, SafeModeReason::LedgerNameSquatting)
        } else if os.self_test_own_qos_roundtrip().is_err() {
            (AgentMode::SafeMode, SafeModeReason::SelfTestFailed)
        } else if observe_only {
            (AgentMode::ObserveOnly, SafeModeReason::None)
        } else {
            (AgentMode::Balanced, SafeModeReason::None)
        };

        let snapshot = StatusSnapshot {
            agent_pid: self_pid,
            watchdog_pid,
            mode,
            safe_mode_reason,
            exit_intent: ExitIntent::None,
            active_slots: 0,
            foreground_pid: os.foreground_pid().unwrap_or(Pid(0)),
            crash_count: 0,
            demotions_total: 0,
            restores_total: 0,
            repaired_orphans_total: 0,
            hook_misses_total: 0,
            probe_timeouts_total: 0,
            memory,
            uptime_ms: 0,
        };

        let engine = Self {
            start_ms: now_ms,
            snapshot,
            grace: GraceTracker::default(),
            sampler: CpuSampler::default(),
            warm_ring: WarmRing::default(),
            shield: InputShield::default(),
            io_lane_enabled: true,
            last_fg_root: None,
            last_audio_probe_ms: None,
            cached_audible_pids: BTreeSet::new(),
            probe_failures: ProbeFailureWindow::default(),
        };

        status_region.status.write_snapshot(&engine.snapshot);
        if mode == AgentMode::SafeMode {
            status_region.ring.push(DecisionInput {
                monotonic_ms: now_ms,
                pid: self_pid,
                ctime: CreationTime(0),
                image_name: "hush.exe",
                action: DecisionAction::SafeModeEntered,
                reason: DecisionReason::SafeModeActive,
                attr_mask: AttributeMask::EMPTY,
                signals: u32::from(safe_mode_reason as u8),
                before_value: 0,
                after_value: 0,
            });
        }
        engine
    }

    pub const fn mode(&self) -> AgentMode {
        self.snapshot.mode
    }

    pub const fn sampler(&self) -> &CpuSampler {
        &self.sampler
    }

    pub const fn status_snapshot(&self) -> StatusSnapshot {
        self.snapshot
    }

    /// Configures `NeuroReap` responsiveness features (Warm-Ring, Input Shield, I/O Lane).
    pub fn configure_neuroreap(
        &mut self,
        warm_ring_size: usize,
        input_shield_enabled: bool,
        io_lane_enabled: bool,
    ) {
        self.warm_ring.set_capacity(warm_ring_size);
        self.shield.enabled = input_shield_enabled;
        self.io_lane_enabled = io_lane_enabled;
    }

    /// Returns `true` when non-urgent background work should yield to an active user input burst.
    pub const fn should_defer_for_input_burst(&self, last_input_age_ms: u64) -> bool {
        self.shield.should_defer_background_work(last_input_age_ms)
    }

    /// Returns `true` if `identity` is currently protected in the MRU Warm-Ring.
    pub fn is_warm_ring_member(&self, identity: ProcessIdentity) -> bool {
        self.warm_ring.is_warm(identity)
    }

    /// Synchronously promotes the new foreground window and its entire validated tree/job (§5.3).
    pub fn on_foreground_changed(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        table: &ProcessTable,
        fg_pid: Pid,
    ) -> usize {
        let now_ms = os.monotonic_ms();
        let new_root = table.root_window_ancestor(fg_pid).unwrap_or(fg_pid);
        self.grace
            .record_foreground_switch(self.last_fg_root, Some(new_root), now_ms);
        self.last_fg_root = Some(new_root);
        if let Some(root_entry) = table.get(new_root) {
            self.warm_ring.touch(root_entry.identity, now_ms);
        }

        let fg_set = table.foreground_set(fg_pid);
        let mut promoted = 0usize;

        for &pid in &fg_set {
            if let Some(entry) = table.get(pid) {
                if let Ok(summary) = restore_process_layer(
                    ledger,
                    os,
                    entry.identity,
                    AttributeMask::ALL,
                    FaultInjector::disabled(),
                ) {
                    if summary.restored_attributes > 0 {
                        promoted += 1;
                        self.snapshot.restores_total =
                            self.snapshot.restores_total.saturating_add(1);
                        status_region.ring.push(DecisionInput {
                            monotonic_ms: now_ms,
                            pid: entry.identity.pid,
                            ctime: entry.identity.ctime,
                            image_name: &entry.image_name,
                            action: DecisionAction::Restored,
                            reason: DecisionReason::ForegroundEvent,
                            attr_mask: AttributeMask::ALL,
                            signals: 0,
                            before_value: 0,
                            after_value: 0,
                        });
                    }
                }
            }
        }

        self.snapshot.foreground_pid = fg_pid;
        self.sync_status(os, ledger, status_region, now_ms);
        promoted
    }

    /// Pauses actuation and immediately restores all active ledger slots (§4.3).
    pub fn pause(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
    ) {
        let now_ms = os.monotonic_ms();
        if let Ok(summary) = ledger.replay_all(os) {
            self.snapshot.restores_total = self
                .snapshot
                .restores_total
                .saturating_add(u64::from(summary.restored_attributes));
        }
        if self.snapshot.mode != AgentMode::SafeMode {
            self.snapshot.mode = AgentMode::Paused;
        }
        self.sync_status(os, ledger, status_region, now_ms);
    }

    /// Resumes active T2 governance from `Paused` (never overrides `SafeMode` or `ObserveOnly`).
    pub fn resume(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
    ) {
        let now_ms = os.monotonic_ms();
        if self.snapshot.mode == AgentMode::Paused {
            self.snapshot.mode = AgentMode::Balanced;
        }
        self.sync_status(os, ledger, status_region, now_ms);
    }

    /// Restores every active ledger slot immediately (tray "Restore all" or clean exit).
    pub fn restore_all_now(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
    ) {
        let now_ms = os.monotonic_ms();
        if let Ok(summary) = ledger.replay_all(os) {
            self.snapshot.restores_total = self
                .snapshot
                .restores_total
                .saturating_add(u64::from(summary.restored_attributes));
        }
        self.sync_status(os, ledger, status_region, now_ms);
    }

    /// Cleanly restores all processes and records `exit_intent` in both ledger and status (§4.3).
    pub fn prepare_clean_exit(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        intent: ExitIntent,
    ) {
        let now_ms = os.monotonic_ms();
        let _ = ledger.replay_all(os);
        if ledger.active_slot_count() == 0 {
            ledger.header.set_exit_intent(intent);
        }
        self.snapshot.exit_intent = intent;
        self.sync_status(os, ledger, status_region, now_ms);
    }

    /// Runs one active reconcile pass: prunes/restores newly-audible or stand-down processes,
    /// probes audio on admission or cadence, and admits eligible background T2 sibling groups.
    #[allow(clippy::too_many_arguments)]
    pub fn on_reconcile_tick<F>(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        table: &ProcessTable,
        mut ctx: EligibilityContext,
        power: PowerContext,
        audio_probe: &dyn AudioProbe,
        force_audio_probe: bool,
        mut inspect_structural: F,
    ) -> ReconcileReport
    where
        F: FnMut(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
    {
        let now_ms = os.monotonic_ms();
        let mut report = ReconcileReport::default();

        // Check self-memory ceiling (M1 hard ceiling = 6 MB Private WS / 8 MB Private Bytes).
        if let Ok(mem) = os.current_memory_stats() {
            self.snapshot.memory = mem;
            if !mem.within_ceiling() && self.snapshot.mode != AgentMode::SafeMode {
                self.enter_safe_mode(
                    os,
                    ledger,
                    status_region,
                    SafeModeReason::MemoryCeilingExceeded,
                );
                return report;
            }
        }

        // Prune dead PIDs from grace and Warm-Ring tracking maps.
        self.grace.retain_live_pids(|pid| table.get(pid).is_some());
        let live_ids: BTreeSet<ProcessIdentity> = table.iter().map(|e| e.identity).collect();
        self.warm_ring.retain_live(&live_ids);

        // If paused, observe-only, or in safe mode: never mutate OS attributes on tick.
        if matches!(
            self.snapshot.mode,
            AgentMode::Paused | AgentMode::ObserveOnly | AgentMode::SafeMode
        ) {
            self.sync_status(os, ledger, status_region, now_ms);
            return report;
        }

        // System stand-down active (fullscreen/game/presentation): immediately restore all!
        if ctx.stand_down.is_active() && ledger.active_slot_count() > 0 {
            if let Ok(summary) = ledger.replay_all(os) {
                report.promoted_processes = summary.restored_attributes as usize;
                self.snapshot.restores_total = self
                    .snapshot
                    .restores_total
                    .saturating_add(u64::from(summary.restored_attributes));
            }
            self.sync_status(os, ledger, status_region, now_ms);
            return report;
        }

        // Decide whether to run audio probe now (guard tick cadence or forced transition).
        let cadence = if power.display_off_or_locked {
            AUDIO_PROBE_CADENCE_DISPLAY_OFF_MS
        } else {
            AUDIO_PROBE_CADENCE_DISPLAY_ON_MS
        };
        let due_for_guard_probe = ledger.active_slot_count() > 0
            && self
                .last_audio_probe_ms
                .is_none_or(|prev| now_ms.saturating_sub(prev) >= cadence);

        if force_audio_probe || due_for_guard_probe {
            self.run_audio_probe(os, ledger, status_region, audio_probe, now_ms, &mut report);
            if self.snapshot.mode == AgentMode::SafeMode {
                return report;
            }
        }

        self.restore_audible_slots(os, ledger, &mut report);
        self.admit_background_roots(
            os,
            ledger,
            status_region,
            table,
            &mut ctx,
            power,
            audio_probe,
            now_ms,
            &mut report,
            &mut inspect_structural,
        );

        self.sync_status(os, ledger, status_region, now_ms);
        report
    }

    /// Runs one tiered CPU sampler tick (§4.5) and drives T3 hog restraint / calm restore (§5.4).
    ///
    /// `collect_process_samples` is called ONLY when the sampler is in `Contention2s` mode
    /// (> 70% total CPU for 2 consecutive samples).
    #[allow(clippy::too_many_arguments)]
    pub fn on_hog_sampler_tick<S, F>(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        table: &ProcessTable,
        mut ctx: EligibilityContext,
        power: PowerContext,
        user_idle_ms: u64,
        is_rdp: bool,
        logical_cpus: u32,
        system_counters: SystemCpuCounters,
        mut collect_process_samples: S,
        mut inspect_structural: F,
    ) -> HogSampleReport
    where
        S: FnMut() -> Vec<ProcessCpuSample>,
        F: FnMut(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
    {
        let now_ms = os.monotonic_ms();

        if CpuSampler::should_suspend(power, user_idle_ms, is_rdp)
            || self.snapshot.mode != AgentMode::Balanced
            || ctx.stand_down.is_active()
        {
            self.sampler.suspend();
            let restored_hogs =
                if self.snapshot.mode == AgentMode::Balanced && ctx.stand_down.is_active() {
                    self.restore_all_t3_layer(os, ledger, status_region, now_ms)
                } else {
                    0
                };
            return HogSampleReport {
                mode: self.sampler.mode(),
                system_cpu_pct: 0,
                demoted_hogs: 0,
                restored_hogs,
            };
        }

        let transition = self.sampler.record_system_sample(system_counters, now_ms);
        let mut restored_hogs = 0usize;
        let mut demoted_hogs = 0usize;

        if transition.entered_calm {
            restored_hogs = self.restore_all_t3_layer(os, ledger, status_region, now_ms);
        } else if transition.mode == SamplerMode::Contention2s {
            let samples = collect_process_samples();
            self.sampler
                .record_process_samples(&samples, logical_cpus, now_ms);

            ctx.audible_pids.clone_from(&self.cached_audible_pids);
            for pid in self
                .sampler
                .wip_exempt_pids(table, &self.grace, power, now_ms)
            {
                ctx.wip_exempt_pids.insert(pid);
            }

            for hog_id in self.sampler.sustained_hogs(now_ms) {
                let already_t3 = ledger
                    .find_slot(hog_id)
                    .and_then(|idx| ledger.slots.get(idx))
                    .and_then(crate::ledger::LedgerSlot::read_snapshot)
                    .is_some_and(|s| s.mask.contains(AttributeMask::T3_LAYER));
                if already_t3 {
                    continue;
                }

                let Some(entry) = table.get(hog_id.pid) else {
                    continue;
                };
                if entry.identity != hog_id {
                    continue;
                }

                if evaluate_t3_eligibility(entry, &ctx, ledger, &mut inspect_structural)
                    != T3EligibilityVerdict::EligibleT3
                {
                    continue;
                }

                if apply_t3_hog(ledger, os, hog_id, FaultInjector::disabled()).is_ok() {
                    demoted_hogs += 1;
                    self.snapshot.demotions_total = self.snapshot.demotions_total.saturating_add(1);
                    status_region.ring.push(DecisionInput {
                        monotonic_ms: now_ms,
                        pid: entry.identity.pid,
                        ctime: entry.identity.ctime,
                        image_name: &entry.image_name,
                        action: DecisionAction::Demoted,
                        reason: DecisionReason::CpuContentionHog,
                        attr_mask: AttributeMask::T3_LAYER,
                        signals: u32::from(self.sampler.process_cpu_pct(hog_id)),
                        before_value: 0,
                        after_value: 1,
                    });
                }
            }
        }

        if demoted_hogs > 0 || restored_hogs > 0 {
            self.sync_status(os, ledger, status_region, now_ms);
        }

        HogSampleReport {
            mode: transition.mode,
            system_cpu_pct: transition.system_cpu_pct,
            demoted_hogs,
            restored_hogs,
        }
    }

    fn restore_all_t3_layer(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        now_ms: u64,
    ) -> usize {
        let mut restored = 0usize;
        for slot in &ledger.slots {
            if let Some(snap) = slot.read_snapshot() {
                if !snap.mask.contains(AttributeMask::T3_LAYER) {
                    continue;
                }
                if let Ok(summary) = restore_process_layer(
                    ledger,
                    os,
                    snap.identity,
                    AttributeMask::T3_LAYER,
                    FaultInjector::disabled(),
                ) {
                    if summary.restored_attributes > 0 {
                        restored += 1;
                        self.snapshot.restores_total =
                            self.snapshot.restores_total.saturating_add(1);
                        status_region.ring.push(DecisionInput {
                            monotonic_ms: now_ms,
                            pid: snap.identity.pid,
                            ctime: snap.identity.ctime,
                            image_name: "process",
                            action: DecisionAction::Restored,
                            reason: DecisionReason::ContentionCalm,
                            attr_mask: AttributeMask::T3_LAYER,
                            signals: 0,
                            before_value: 1,
                            after_value: 0,
                        });
                    }
                }
            }
        }
        restored
    }

    fn restore_audible_slots(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        report: &mut ReconcileReport,
    ) {
        for slot in &ledger.slots {
            if let Some(snap) = slot.read_snapshot() {
                if self.cached_audible_pids.contains(&snap.identity.pid) {
                    if let Ok(summary) = restore_process_layer(
                        ledger,
                        os,
                        snap.identity,
                        AttributeMask::ALL,
                        FaultInjector::disabled(),
                    ) {
                        if summary.restored_attributes > 0 {
                            report.restored_audible_processes += 1;
                            self.snapshot.restores_total =
                                self.snapshot.restores_total.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_background_roots<F>(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        table: &ProcessTable,
        ctx: &mut EligibilityContext,
        power: PowerContext,
        audio_probe: &dyn AudioProbe,
        now_ms: u64,
        report: &mut ReconcileReport,
        inspect_structural: &mut F,
    ) where
        F: FnMut(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
    {
        let mut candidate_roots: BTreeSet<Pid> = BTreeSet::new();
        for entry in table.iter() {
            if let Some(root) = table.root_window_ancestor(entry.identity.pid) {
                if !ctx.foreground_set.contains(&root) {
                    candidate_roots.insert(root);
                }
            }
        }

        ctx.audible_pids.clone_from(&self.cached_audible_pids);
        ctx.audio_probe_failed = report.audio_probe_failed;
        for pid in self
            .sampler
            .wip_exempt_pids(table, &self.grace, power, now_ms)
        {
            ctx.wip_exempt_pids.insert(pid);
        }

        for root_pid in candidate_roots {
            self.grace.observe_background_root(root_pid, now_ms);
            if !self.grace.is_grace_elapsed(root_pid, power, now_ms) {
                continue;
            }

            let group = table.t2_sibling_group(root_pid);
            let mut pending_entries: Vec<&ProcessSnapshotEntry> = Vec::new();
            for id in &group {
                let Some(entry) = table.get(id.pid) else {
                    continue;
                };
                let already_t2 = ledger
                    .find_slot(entry.identity)
                    .and_then(|idx| ledger.slots.get(idx))
                    .and_then(crate::ledger::LedgerSlot::read_snapshot)
                    .is_some_and(|s| s.mask.contains(AttributeMask::QOS));
                if !already_t2 {
                    pending_entries.push(entry);
                }
            }

            if pending_entries.is_empty() {
                continue;
            }

            if !report.audio_probed {
                self.run_audio_probe(os, ledger, status_region, audio_probe, now_ms, report);
                if self.snapshot.mode == AgentMode::SafeMode {
                    return;
                }
                ctx.audible_pids.clone_from(&self.cached_audible_pids);
                ctx.audio_probe_failed = report.audio_probe_failed;
            }
            if ctx.audio_probe_failed {
                break;
            }

            let mut admit_entries: Vec<&ProcessSnapshotEntry> = Vec::new();
            for entry in pending_entries {
                if evaluate_t2_eligibility(entry, table, ctx, ledger, &mut *inspect_structural)
                    == EligibilityVerdict::EligibleT2
                {
                    admit_entries.push(entry);
                }
            }

            if admit_entries.is_empty() {
                continue;
            }

            let protect_memory = table
                .get(root_pid)
                .is_some_and(|e| self.warm_ring.is_warm(e.identity));
            let t2_opts = T2Options {
                protect_memory,
                lower_io_priority: self.io_lane_enabled,
            };
            let ids: Vec<ProcessIdentity> = admit_entries.iter().map(|e| e.identity).collect();
            if let Ok(slots) =
                apply_t2_group_with_options(ledger, os, &ids, t2_opts, FaultInjector::disabled())
            {
                report.demoted_groups += 1;
                report.demoted_processes += slots.len();
                self.snapshot.demotions_total = self
                    .snapshot
                    .demotions_total
                    .saturating_add(u64::try_from(slots.len()).unwrap_or(0));

                for entry in admit_entries {
                    status_region.ring.push(DecisionInput {
                        monotonic_ms: now_ms,
                        pid: entry.identity.pid,
                        ctime: entry.identity.ctime,
                        image_name: &entry.image_name,
                        action: DecisionAction::Demoted,
                        reason: DecisionReason::GracePeriodElapsed,
                        attr_mask: AttributeMask::T2_LAYER,
                        signals: 0,
                        before_value: 0,
                        after_value: 1,
                    });
                }
            }
        }
    }

    fn run_audio_probe(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        audio_probe: &dyn AudioProbe,
        now_ms: u64,
        report: &mut ReconcileReport,
    ) {
        report.audio_probed = true;
        self.last_audio_probe_ms = Some(now_ms);
        if let Ok(pids) = audio_probe.probe_audible_pids() {
            self.cached_audible_pids = pids;
            report.audio_probe_failed = false;
        } else {
            report.audio_probe_failed = true;
            self.snapshot.probe_timeouts_total =
                self.snapshot.probe_timeouts_total.saturating_add(1);
            let recent = self.probe_failures.record_and_count(now_ms);
            if recent >= AUDIO_PROBE_SAFE_MODE_THRESHOLD {
                self.enter_safe_mode(
                    os,
                    ledger,
                    status_region,
                    SafeModeReason::AudioProbeFailures,
                );
            }
        }
    }

    fn enter_safe_mode(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        reason: SafeModeReason,
    ) {
        let now_ms = os.monotonic_ms();
        let _ = ledger.replay_all(os);
        self.snapshot.mode = AgentMode::SafeMode;
        self.snapshot.safe_mode_reason = reason;
        status_region.ring.push(DecisionInput {
            monotonic_ms: now_ms,
            pid: self.snapshot.agent_pid,
            ctime: CreationTime(0),
            image_name: "hush.exe",
            action: DecisionAction::SafeModeEntered,
            reason: DecisionReason::SafeModeActive,
            attr_mask: AttributeMask::EMPTY,
            signals: u32::from(reason as u8),
            before_value: 0,
            after_value: 0,
        });
        self.sync_status(os, ledger, status_region, now_ms);
    }

    fn sync_status(
        &mut self,
        os: &dyn OsApi,
        ledger: &SharedLedger,
        status_region: &SharedStatusRegion,
        now_ms: u64,
    ) {
        self.snapshot.active_slots = u32::try_from(ledger.active_slot_count()).unwrap_or(256);
        self.snapshot.uptime_ms = now_ms.saturating_sub(self.start_ms);
        if let Ok(mem) = os.current_memory_stats() {
            self.snapshot.memory = mem;
        }
        status_region.status.write_snapshot(&self.snapshot);
    }
}
