//! Input & Frame-Pacing Shield ("Liquid Scroll" window) for `NeuroReap`.
//!
//! During active user input bursts (typing, scrolling, dragging within 750 ms),
//! non-urgent background reconcile ticks are deferred so the governor itself
//! never steals CPU cycles or triggers page/handle churn mid-frame.
//! Foreground promotions and fullscreen stand-downs are NEVER deferred.

/// Active input burst window in milliseconds.
pub const INPUT_BURST_WINDOW_MS: u64 = 750;

/// Evaluates whether the user is currently in an active input burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputShield {
    pub enabled: bool,
    pub burst_window_ms: u64,
}

impl Default for InputShield {
    fn default() -> Self {
        Self {
            enabled: true,
            burst_window_ms: INPUT_BURST_WINDOW_MS,
        }
    }
}

impl InputShield {
    /// Returns `true` when non-urgent background reconcile/demotion work should yield
    /// to keep UI scrolling, typing, and window dragging completely jitter-free.
    pub const fn should_defer_background_work(self, last_input_age_ms: u64) -> bool {
        self.enabled && last_input_age_ms < self.burst_window_ms
    }
}
