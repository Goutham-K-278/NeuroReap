//! Watchdog supervision policy, crash-loop breaker, and kill-switch checks (§6.3, §6.5).
//!
//! Enforces:
//! - INV-13 (M9): Intentional exit (`exit_intent != None`) stays exited; watchdog does NOT respawn.
//! - INV-14 (M10): 3 crashes within 10 minutes trips the 24-hour safe-mode breaker in the ledger header.
//! - §6.5: `%LOCALAPPDATA%\Hush\DISABLED` kill switch always triggers restore + observe-only.

use core::sync::atomic::Ordering;
use std::path::Path;

use crate::ledger::{LedgerError, ReplaySummary, SharedLedger};
use crate::os_api::OsApi;
use crate::types::{ExitIntent, SafeModeReason};

/// Crash-loop threshold: 3 crashes inside 10 minutes triggers 24 h safe mode (§6.3).
pub const CRASH_LOOP_THRESHOLD: u32 = 3;

/// Sliding window for crash-loop detection (10 minutes in milliseconds).
pub const CRASH_WINDOW_MS: u64 = 10 * 60 * 1_000;

/// Safe-mode lock duration after a crash loop (24 hours in milliseconds).
pub const SAFE_MODE_LOCK_MS: u64 = 24 * 60 * 60 * 1_000;

/// Maximum exponential restart backoff (30 seconds).
const MAX_BACKOFF_MS: u64 = 30_000;

/// Decision returned by `WatchdogPolicy::on_agent_exit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    /// Agent exited intentionally (Quit, `hush stop`, or `WM_ENDSESSION`); watchdog exits too.
    ExitCleanly {
        intent: ExitIntent,
        replay: ReplaySummary,
    },
    /// Agent crashed; ledger replayed; restart normally after `backoff_ms`.
    RestartNormal {
        backoff_ms: u64,
        crash_count: u32,
        replay: ReplaySummary,
    },
    /// Crash-loop breaker tripped (3+ crashes in 10 min); restart in observe-only safe mode.
    RestartInSafeMode {
        backoff_ms: u64,
        safe_until_ms: u64,
        replay: ReplaySummary,
    },
}

/// Pure, testable watchdog supervision policy operating on `SharedLedger` (§6.3).
#[derive(Debug, Default, Clone, Copy)]
pub struct WatchdogPolicy;

impl WatchdogPolicy {
    /// Evaluates an agent exit event, performs idempotent ledger replay if needed, updates
    /// crash counters in the ledger header, and returns the exact next action.
    pub fn on_agent_exit(
        ledger: &SharedLedger,
        os: &dyn OsApi,
        now_ms: u64,
    ) -> Result<WatchdogAction, LedgerError> {
        let intent = ledger.header.exit_intent().unwrap_or(ExitIntent::None);

        // Always verify/replay any remaining slots so no orphan can survive any exit path.
        let replay = if ledger.active_slot_count() > 0 {
            ledger.replay_all(os)?
        } else {
            ReplaySummary::default()
        };

        // INV-13: Intentional exit stays exited; watchdog exits too.
        if intent.is_intentional() {
            return Ok(WatchdogAction::ExitCleanly { intent, replay });
        }

        // Unintentional exit (crash/kill): update sliding-window crash counter in header.
        let window_start = ledger.header.crash_window_start_ms.load(Ordering::Acquire);
        let prev_count = ledger.header.crash_count.load(Ordering::Acquire);

        let (new_window_start, new_count) =
            if prev_count == 0 || now_ms.saturating_sub(window_start) > CRASH_WINDOW_MS {
                (now_ms, 1)
            } else {
                (window_start, prev_count.saturating_add(1))
            };

        ledger
            .header
            .crash_window_start_ms
            .store(new_window_start, Ordering::Relaxed);
        ledger
            .header
            .crash_count
            .store(new_count, Ordering::Release);

        // Exponential backoff: 1s, 2s, 4s, ... capped at 30s.
        let shift = new_count.saturating_sub(1).min(5);
        let backoff_ms = (1_000u64 << shift).min(MAX_BACKOFF_MS);

        if new_count >= CRASH_LOOP_THRESHOLD {
            let safe_until_ms = now_ms.saturating_add(SAFE_MODE_LOCK_MS);
            ledger
                .header
                .safe_until_ms
                .store(safe_until_ms, Ordering::Relaxed);
            ledger.header.last_safe_reason.store(
                u32::from(SafeModeReason::CrashLoop as u8),
                Ordering::Release,
            );
            return Ok(WatchdogAction::RestartInSafeMode {
                backoff_ms,
                safe_until_ms,
                replay,
            });
        }

        Ok(WatchdogAction::RestartNormal {
            backoff_ms,
            crash_count: new_count,
            replay,
        })
    }

    /// Returns `true` if the ledger header's crash-loop safe-mode lock is still active at `now_ms`.
    pub fn is_safe_mode_locked(ledger: &SharedLedger, now_ms: u64) -> bool {
        let safe_until = ledger.header.safe_until_ms.load(Ordering::Acquire);
        safe_until > 0 && now_ms < safe_until
    }
}

/// Checks whether the filesystem kill-switch file (`%LOCALAPPDATA%\Hush\DISABLED`) exists (§6.5).
pub fn is_kill_switch_file_present(disabled_file_path: &Path) -> bool {
    disabled_file_path.exists()
}
