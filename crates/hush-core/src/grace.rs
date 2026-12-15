//! Adaptive grace periods, Alt-Tab storm detection, and work-in-progress exemption (§5.3).
//!
//! Enforces "promote instantly, demote lazily":
//! - AC power, active user: 45 s
//! - Battery: 20 s
//! - Battery saver on: 10 s
//! - Display off or session locked: 0 s
//! - Alt-Tab storm (> 4 foreground switches in 10 s): 2x grace multiplier

use std::collections::BTreeMap;

use crate::types::Pid;

pub const GRACE_AC_MS: u64 = 45_000;
pub const GRACE_BATTERY_MS: u64 = 20_000;
pub const GRACE_BATTERY_SAVER_MS: u64 = 10_000;
pub const GRACE_DISPLAY_OFF_MS: u64 = 0;

/// Alt-Tab storm window (10 seconds) and switch count threshold (> 4 switches).
pub const ALT_TAB_WINDOW_MS: u64 = 10_000;
pub const ALT_TAB_STORM_THRESHOLD: usize = 4;

/// Work-in-progress exemption constants (§5.3).
pub const WIP_RECENT_FG_WINDOW_MS: u64 = 10 * 60 * 1_000;
pub const WIP_CPU_THRESHOLD_PCT: u8 = 15;
pub const WIP_LOW_BATTERY_OVERRIDE_PCT: u8 = 20;

/// Current power and display context for adaptive grace computation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PowerContext {
    pub on_battery: bool,
    pub battery_saver: bool,
    pub display_off_or_locked: bool,
    /// Remaining battery charge percentage (0..=100; ignored when `!on_battery`).
    pub battery_percent: u8,
}

/// Tracks foreground-switch cadence (Alt-Tab storms) and per-root background entry times.
#[derive(Debug, Default)]
pub struct GraceTracker {
    /// Fixed-size ring of recent foreground switch timestamps (monotonic ms).
    switch_ring: [u64; 8],
    switch_cursor: usize,
    switch_count: usize,
    /// Timestamp when each root window PID last entered the background.
    background_since_ms: BTreeMap<Pid, u64>,
    /// Timestamp when each root window PID was last in the foreground (for WIP exemption).
    last_foreground_ms: BTreeMap<Pid, u64>,
}

impl GraceTracker {
    /// Records a foreground switch event at `now_ms`.
    pub fn record_foreground_switch(
        &mut self,
        prev_fg_root: Option<Pid>,
        new_fg_root: Option<Pid>,
        now_ms: u64,
    ) {
        if prev_fg_root == new_fg_root {
            return;
        }

        self.switch_ring[self.switch_cursor] = now_ms;
        self.switch_cursor = (self.switch_cursor + 1) % self.switch_ring.len();
        self.switch_count = (self.switch_count + 1).min(self.switch_ring.len());

        if let Some(prev) = prev_fg_root {
            self.background_since_ms.insert(prev, now_ms);
            self.last_foreground_ms.insert(prev, now_ms);
        }
        if let Some(next) = new_fg_root {
            self.background_since_ms.remove(&next);
            self.last_foreground_ms.insert(next, now_ms);
        }
    }

    /// Marks a newly discovered background window root if it is not already tracked.
    pub fn observe_background_root(&mut self, root_pid: Pid, now_ms: u64) {
        self.background_since_ms.entry(root_pid).or_insert(now_ms);
    }

    /// Removes dead PIDs from internal maps so memory stays bounded.
    pub fn retain_live_pids(&mut self, is_live: impl Fn(Pid) -> bool) {
        self.background_since_ms.retain(|&pid, _| is_live(pid));
        self.last_foreground_ms.retain(|&pid, _| is_live(pid));
    }

    /// Returns `true` if more than 4 foreground switches occurred in the last 10 seconds.
    pub fn is_alt_tab_storm(&self, now_ms: u64) -> bool {
        let mut recent = 0usize;
        for &ts in self.switch_ring.iter().take(self.switch_count) {
            if now_ms.saturating_sub(ts) <= ALT_TAB_WINDOW_MS {
                recent += 1;
            }
        }
        recent > ALT_TAB_STORM_THRESHOLD
    }

    /// Computes the active grace period in milliseconds for `power` at `now_ms`.
    pub fn effective_grace_ms(&self, power: PowerContext, now_ms: u64) -> u64 {
        if power.display_off_or_locked {
            return GRACE_DISPLAY_OFF_MS;
        }
        let base = if power.battery_saver {
            GRACE_BATTERY_SAVER_MS
        } else if power.on_battery {
            GRACE_BATTERY_MS
        } else {
            GRACE_AC_MS
        };
        if self.is_alt_tab_storm(now_ms) {
            base.saturating_mul(2)
        } else {
            base
        }
    }

    /// Returns `true` if `root_pid` has remained in the background for at least `effective_grace_ms`.
    pub fn is_grace_elapsed(&self, root_pid: Pid, power: PowerContext, now_ms: u64) -> bool {
        let Some(&since) = self.background_since_ms.get(&root_pid) else {
            return false;
        };
        let grace = self.effective_grace_ms(power, now_ms);
        now_ms.saturating_sub(since) >= grace
    }

    /// Returns `true` if `root_pid` qualifies for the §5.3 work-in-progress exemption:
    /// foreground within the last 10 minutes AND > 15% of one core over 30 s,
    /// unless battery is below 20%.
    pub fn is_work_in_progress_exempt(
        &self,
        root_pid: Pid,
        cpu_30s_pct: u8,
        power: PowerContext,
        now_ms: u64,
    ) -> bool {
        if power.on_battery && power.battery_percent < WIP_LOW_BATTERY_OVERRIDE_PCT {
            return false;
        }
        if cpu_30s_pct <= WIP_CPU_THRESHOLD_PCT {
            return false;
        }
        self.last_foreground_ms
            .get(&root_pid)
            .is_some_and(|&last_fg| now_ms.saturating_sub(last_fg) <= WIP_RECENT_FG_WINDOW_MS)
    }
}
