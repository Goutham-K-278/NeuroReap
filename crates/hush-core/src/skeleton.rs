//! Phase 1 walking-skeleton engine: observes foreground transitions, runs reconcile ticks,
//! enforces the self-memory ceiling, and records clean exit intent into shared status memory.
//!
//! Pure state machine operating strictly through `OsApi` and `SharedStatusRegion`,
//! with zero Win32 calls and zero heap growth on the hot path.

use crate::os_api::{OsApi, OsError};
use crate::ring::DecisionInput;
use crate::status::{SharedStatusRegion, StatusSnapshot};
use crate::types::{
    AgentMode, AttributeMask, CreationTime, DecisionAction, DecisionReason, ExitIntent, Pid,
    SafeModeReason,
};

/// Reconcile-tick mismatch threshold within a 10-minute window before entering safe mode (§6.4).
pub const HOOK_MISS_SAFE_MODE_THRESHOLD: u32 = 3;

/// Sliding window for hook-miss counting (10 minutes in milliseconds).
pub const HOOK_MISS_WINDOW_MS: u64 = 10 * 60 * 1000;

/// Fixed-size ring buffer of recent hook-miss timestamps (INV-8: bounded capacity).
#[derive(Debug, Clone, Copy, Default)]
struct HookMissWindow {
    timestamps_ms: [u64; HOOK_MISS_SAFE_MODE_THRESHOLD as usize],
    count: usize,
    cursor: usize,
}

impl HookMissWindow {
    /// Records a hook miss at `now_ms` and returns the number of misses inside the 10-minute window.
    fn record_and_count(&mut self, now_ms: u64) -> u32 {
        self.timestamps_ms[self.cursor] = now_ms;
        self.cursor = (self.cursor + 1) % self.timestamps_ms.len();
        if self.count < self.timestamps_ms.len() {
            self.count += 1;
        }

        let cutoff = now_ms.saturating_sub(HOOK_MISS_WINDOW_MS);
        let mut recent = 0u32;
        for &ts in self.timestamps_ms.iter().take(self.count) {
            if ts >= cutoff {
                recent += 1;
            }
        }
        recent
    }
}

/// Phase 1 walking-skeleton engine driving `StatusBlock` and `DecisionRing`.
#[derive(Debug)]
pub struct SkeletonEngine {
    start_ms: u64,
    snapshot: StatusSnapshot,
    hook_misses: HookMissWindow,
}

impl SkeletonEngine {
    /// Initializes the engine, runs the startup self-test, and publishes initial status.
    ///
    /// If `squatting_detected` is true (F42) or the `QoS` self-test fails (§4.3),
    /// the engine immediately starts in `SafeMode` (INV-14) rather than crashing.
    pub fn start(
        os: &dyn OsApi,
        region: &SharedStatusRegion,
        watchdog_pid: Pid,
        squatting_detected: bool,
    ) -> Self {
        let now_ms = os.monotonic_ms();
        let self_pid = os.current_pid();
        let memory = os.current_memory_stats().unwrap_or_default();

        let (mode, safe_mode_reason) = if squatting_detected {
            (AgentMode::SafeMode, SafeModeReason::LedgerNameSquatting)
        } else if os.self_test_own_qos_roundtrip().is_err() {
            (AgentMode::SafeMode, SafeModeReason::SelfTestFailed)
        } else {
            (AgentMode::ObserveOnly, SafeModeReason::None)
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
            hook_misses: HookMissWindow::default(),
        };

        region.status.write_snapshot(&engine.snapshot);
        if mode == AgentMode::SafeMode {
            region.ring.push(DecisionInput {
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

    /// Returns the engine's current status snapshot.
    pub const fn status(&self) -> &StatusSnapshot {
        &self.snapshot
    }

    /// Handles a `EVENT_SYSTEM_FOREGROUND` notification from the `WinEvent` hook.
    pub fn on_foreground_changed(
        &mut self,
        os: &dyn OsApi,
        region: &SharedStatusRegion,
        new_pid: Pid,
    ) {
        // Ignore zero PIDs and self-focus (INV-7: Hush is never a target).
        if new_pid.as_u32() == 0 || new_pid == self.snapshot.agent_pid {
            return;
        }
        if new_pid == self.snapshot.foreground_pid {
            return;
        }

        let now_ms = os.monotonic_ms();
        let ctime = os
            .process_identity(new_pid)
            .map_or(CreationTime(0), |id| id.ctime);
        let image_name = os
            .process_image_name(new_pid)
            .unwrap_or_else(|_| String::from("<unknown>"));

        self.snapshot.foreground_pid = new_pid;
        self.snapshot.uptime_ms = now_ms.saturating_sub(self.start_ms);

        region.ring.push(DecisionInput {
            monotonic_ms: now_ms,
            pid: new_pid,
            ctime,
            image_name: &image_name,
            action: DecisionAction::ObservedForeground,
            reason: DecisionReason::ForegroundEvent,
            attr_mask: AttributeMask::EMPTY,
            signals: 0,
            before_value: 0,
            after_value: 0,
        });
        region.status.write_snapshot(&self.snapshot);
    }

    /// Runs the 15-second reconcile tick (§4.4):
    /// 1. Cross-checks `GetForegroundWindow()` against believed foreground PID (F8).
    /// 2. Checks own Private WS / Private Bytes against the 6 MB / 8 MB ceiling (M1, §6.4).
    /// 3. Publishes fresh uptime and memory telemetry.
    pub fn on_reconcile_tick(&mut self, os: &dyn OsApi, region: &SharedStatusRegion) {
        let now_ms = os.monotonic_ms();
        self.snapshot.uptime_ms = now_ms.saturating_sub(self.start_ms);

        // Step 1: Detect missed foreground events (F8).
        if let Some(actual_fg) = os.foreground_pid() {
            let is_valid_other = actual_fg.as_u32() != 0 && actual_fg != self.snapshot.agent_pid;
            if is_valid_other && actual_fg != self.snapshot.foreground_pid {
                self.snapshot.foreground_pid = actual_fg;
                self.snapshot.hook_misses_total = self.snapshot.hook_misses_total.saturating_add(1);

                let ctime = os
                    .process_identity(actual_fg)
                    .map_or(CreationTime(0), |id| id.ctime);
                let image_name = os
                    .process_image_name(actual_fg)
                    .unwrap_or_else(|_| String::from("<unknown>"));

                region.ring.push(DecisionInput {
                    monotonic_ms: now_ms,
                    pid: actual_fg,
                    ctime,
                    image_name: &image_name,
                    action: DecisionAction::ReconcileTick,
                    reason: DecisionReason::ReconcileMismatch,
                    attr_mask: AttributeMask::EMPTY,
                    signals: 0,
                    before_value: 0,
                    after_value: 0,
                });

                let recent_misses = self.hook_misses.record_and_count(now_ms);
                if recent_misses >= HOOK_MISS_SAFE_MODE_THRESHOLD {
                    self.enter_safe_mode(now_ms, SafeModeReason::HookMissThreshold, region);
                }
            }
        }

        // Step 2: Self-check memory budget against hard ceiling (M1, §6.4).
        if let Ok(memory) = os.current_memory_stats() {
            self.snapshot.memory = memory;
            if !memory.within_ceiling() {
                self.enter_safe_mode(now_ms, SafeModeReason::MemoryCeilingExceeded, region);
            }
        }

        region.status.write_snapshot(&self.snapshot);
    }

    /// Marks intentional exit (`UserQuit`, `StopOrUpgrade`, or `EndSession`) only when
    /// no ledger slots remain active (F27, INV-13).
    pub fn prepare_clean_exit(
        &mut self,
        os: &dyn OsApi,
        region: &SharedStatusRegion,
        intent: ExitIntent,
    ) -> Result<(), OsError> {
        if !intent.is_intentional() {
            return Err(OsError::InvalidState(String::from(
                "prepare_clean_exit requires a non-None ExitIntent",
            )));
        }
        if self.snapshot.exit_intent.is_intentional() {
            return Ok(());
        }
        if self.snapshot.active_slots != 0 {
            return Err(OsError::InvalidState(format!(
                "cannot set exit_intent while {} ledger slots are still active",
                self.snapshot.active_slots
            )));
        }

        let now_ms = os.monotonic_ms();
        self.snapshot.exit_intent = intent;
        self.snapshot.uptime_ms = now_ms.saturating_sub(self.start_ms);

        region.ring.push(DecisionInput {
            monotonic_ms: now_ms,
            pid: self.snapshot.agent_pid,
            ctime: CreationTime(0),
            image_name: "hush.exe",
            action: DecisionAction::CleanShutdown,
            reason: DecisionReason::UserQuit,
            attr_mask: AttributeMask::EMPTY,
            signals: intent as u32,
            before_value: 0,
            after_value: 0,
        });
        region.status.write_snapshot(&self.snapshot);
        Ok(())
    }

    fn enter_safe_mode(
        &mut self,
        now_ms: u64,
        reason: SafeModeReason,
        region: &SharedStatusRegion,
    ) {
        if self.snapshot.mode == AgentMode::SafeMode {
            return;
        }
        self.snapshot.mode = AgentMode::SafeMode;
        self.snapshot.safe_mode_reason = reason;
        region.ring.push(DecisionInput {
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
    }
}
