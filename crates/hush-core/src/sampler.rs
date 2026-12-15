//! Tiered CPU sampler (§4.5) and per-process CPU/WIP tracking (§5.3, §5.4).
//!
//! Design invariants:
//! - Zero timer when display is off, session locked, user idle > 5 min, or on RDP.
//! - Watch mode polls `GetSystemTimes` every 4 s (~microseconds); escalates to 2 s
//!   process sampling only after 2 consecutive samples > 70% total CPU.
//! - De-escalates back to `Watch4s` and signals `entered_calm = true` after 10 s <= 70%.
//! - All per-process tracking maps are bounded at `MAX_TRACKED_PROCESSES` (512, INV-8).

use std::collections::{BTreeMap, BTreeSet};

use crate::grace::{GraceTracker, PowerContext};
use crate::process_tree::ProcessTable;
use crate::types::{Pid, ProcessIdentity};

/// Watch-mode `GetSystemTimes` cadence when machine is active (4 s, tolerance 1 s).
pub const SAMPLER_WATCH_INTERVAL_MS: u64 = 4_000;

/// Contention-mode process snapshot cadence (2 s).
pub const SAMPLER_CONTENTION_INTERVAL_MS: u64 = 2_000;

/// User idle threshold after which the CPU sampler suspends (5 minutes).
pub const SAMPLER_USER_IDLE_THRESHOLD_MS: u64 = 5 * 60 * 1_000;

/// System CPU threshold (%) that triggers contention escalation (> 70%).
pub const CONTENTION_SYSTEM_CPU_PCT: u8 = 70;

/// Consecutive high-CPU samples required before entering `Contention2s`.
pub const CONTENTION_SAMPLES_REQUIRED: u8 = 2;

/// Continuous calm duration (<= 70%) required to exit `Contention2s` (10 s).
pub const CONTENTION_CALM_WINDOW_MS: u64 = 10_000;

/// Per-process total CPU threshold (%) to qualify as a hog (> 25%).
pub const HOG_PROCESS_CPU_PCT: u8 = 25;

/// Continuous duration above `HOG_PROCESS_CPU_PCT` required before T3 demotion (8 s).
pub const HOG_SUSTAINED_MS: u64 = 8_000;

/// Rolling window for §5.3 work-in-progress single-core CPU averaging (30 s).
pub const WIP_WINDOW_MS: u64 = 30_000;
pub const IO_CHATTER_OPS_PER_SEC: u64 = 500;

/// Hard upper bound on tracked process entries (INV-8, §4.6).
pub const MAX_TRACKED_PROCESSES: usize = 512;

/// Cumulative 100-nanosecond system CPU counters from Win32 `GetSystemTimes()`.
///
/// Note: Win32 `kernel_100ns` includes `idle_100ns`, so busy time is
/// `(kernel_100ns + user_100ns) - idle_100ns`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemCpuCounters {
    pub idle_100ns: u64,
    pub kernel_100ns: u64,
    pub user_100ns: u64,
}

/// Cumulative kernel + user 100-nanosecond CPU time for a verified process identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessCpuSample {
    pub identity: ProcessIdentity,
    pub cpu_time_100ns: u64,
    pub io_ops_total: u64,
}

/// Operating mode of the tiered CPU sampler (§4.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SamplerMode {
    #[default]
    Disabled,
    Watch4s,
    Contention2s,
}

/// Result of feeding one `SystemCpuCounters` sample into `CpuSampler`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SamplerTransition {
    pub mode: SamplerMode,
    pub system_cpu_pct: u8,
    pub entered_calm: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct ProcessHistory {
    last_cpu_100ns: u64,
    last_io_ops: u64,
    last_sample_ms: u64,
    above_hog_since_ms: Option<u64>,
    io_chatter_since_ms: Option<u64>,
    last_system_pct: u8,
    /// Fixed-capacity ring of `(timestamp_ms, single_core_pct)` for 30 s WIP averaging.
    wip_ring: [(u64, u8); 16],
    wip_cursor: usize,
    wip_len: usize,
}

impl ProcessHistory {
    fn push_wip_sample(&mut self, now_ms: u64, single_core_pct: u8) {
        self.wip_ring[self.wip_cursor] = (now_ms, single_core_pct);
        self.wip_cursor = (self.wip_cursor + 1) % self.wip_ring.len();
        if self.wip_len < self.wip_ring.len() {
            self.wip_len += 1;
        }
    }

    fn rolling_wip_pct(&self, now_ms: u64) -> u8 {
        let cutoff = now_ms.saturating_sub(WIP_WINDOW_MS);
        let mut sum: u64 = 0;
        let mut count: u64 = 0;
        for &(ts, pct) in self.wip_ring.iter().take(self.wip_len) {
            if ts >= cutoff {
                sum += u64::from(pct);
                count += 1;
            }
        }
        sum.checked_div(count)
            .map_or(0, |avg| u8::try_from(avg.min(100)).unwrap_or(100))
    }
}

/// Tiered CPU sampler and bounded per-process hog / WIP history tracker.
#[derive(Debug, Default)]
pub struct CpuSampler {
    mode: SamplerMode,
    prev_system: Option<SystemCpuCounters>,
    consecutive_high: u8,
    calm_since_ms: Option<u64>,
    processes: BTreeMap<ProcessIdentity, ProcessHistory>,
}

impl CpuSampler {
    /// Returns `true` when the CPU sampler timer must be turned off (§4.5).
    pub const fn should_suspend(power: PowerContext, user_idle_ms: u64, is_rdp: bool) -> bool {
        power.display_off_or_locked || user_idle_ms > SAMPLER_USER_IDLE_THRESHOLD_MS || is_rdp
    }

    /// Returns the current sampler operating mode.
    pub const fn mode(&self) -> SamplerMode {
        self.mode
    }

    /// Suspends the sampler and clears stale baseline counters.
    pub fn suspend(&mut self) {
        self.mode = SamplerMode::Disabled;
        self.prev_system = None;
        self.consecutive_high = 0;
        self.calm_since_ms = None;
    }

    /// Feeds a `GetSystemTimes()` counter snapshot and updates `SamplerMode` (§4.5).
    pub fn record_system_sample(
        &mut self,
        counters: SystemCpuCounters,
        now_ms: u64,
    ) -> SamplerTransition {
        if self.mode == SamplerMode::Disabled {
            self.mode = SamplerMode::Watch4s;
        }

        let Some(prev) = self.prev_system else {
            self.prev_system = Some(counters);
            return SamplerTransition {
                mode: self.mode,
                system_cpu_pct: 0,
                entered_calm: false,
            };
        };

        let delta_idle = counters.idle_100ns.saturating_sub(prev.idle_100ns);
        let delta_kernel = counters.kernel_100ns.saturating_sub(prev.kernel_100ns);
        let delta_user = counters.user_100ns.saturating_sub(prev.user_100ns);
        let delta_total = delta_kernel.saturating_add(delta_user);
        self.prev_system = Some(counters);

        let system_cpu_pct = if delta_total == 0 {
            0
        } else {
            let busy = delta_total.saturating_sub(delta_idle);
            u8::try_from(((busy.saturating_mul(100)) / delta_total).min(100)).unwrap_or(100)
        };

        let mut entered_calm = false;
        if system_cpu_pct > CONTENTION_SYSTEM_CPU_PCT {
            self.consecutive_high = self.consecutive_high.saturating_add(1);
            self.calm_since_ms = None;
            if self.consecutive_high >= CONTENTION_SAMPLES_REQUIRED {
                self.mode = SamplerMode::Contention2s;
            }
        } else {
            self.consecutive_high = 0;
            if self.mode == SamplerMode::Contention2s {
                let calm_start = *self.calm_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(calm_start) >= CONTENTION_CALM_WINDOW_MS {
                    self.mode = SamplerMode::Watch4s;
                    self.calm_since_ms = None;
                    entered_calm = true;
                }
            }
        }

        SamplerTransition {
            mode: self.mode,
            system_cpu_pct,
            entered_calm,
        }
    }

    /// Feeds per-process cumulative CPU times and updates sustained-hog & 30 s WIP state.
    pub fn record_process_samples(
        &mut self,
        samples: &[ProcessCpuSample],
        logical_cpus: u32,
        now_ms: u64,
    ) {
        let cpus = u64::from(logical_cpus.max(1));
        let mut live_ids: BTreeSet<ProcessIdentity> = BTreeSet::new();

        for sample in samples {
            if live_ids.len() >= MAX_TRACKED_PROCESSES
                && !self.processes.contains_key(&sample.identity)
            {
                continue;
            }
            live_ids.insert(sample.identity);

            match self.processes.get_mut(&sample.identity) {
                Some(hist) => {
                    let elapsed_ms = now_ms.saturating_sub(hist.last_sample_ms);
                    if elapsed_ms > 0 {
                        let delta_100ns = sample.cpu_time_100ns.saturating_sub(hist.last_cpu_100ns);
                        // 1 ms = 10_000 x 100-ns ticks.
                        let single_core_cap = elapsed_ms.saturating_mul(10_000);
                        let all_core_cap = single_core_cap.saturating_mul(cpus);

                        let single_core_pct = u8::try_from(
                            ((delta_100ns.saturating_mul(100)) / single_core_cap).min(100),
                        )
                        .unwrap_or(100);
                        let system_pct = u8::try_from(
                            ((delta_100ns.saturating_mul(100)) / all_core_cap).min(100),
                        )
                        .unwrap_or(100);

                        hist.last_system_pct = system_pct;
                        hist.push_wip_sample(now_ms, single_core_pct);
                        if system_pct > HOG_PROCESS_CPU_PCT {
                            let _ = hist.above_hog_since_ms.get_or_insert(now_ms);
                        } else {
                            hist.above_hog_since_ms = None;
                        }

                        let delta_io = sample.io_ops_total.saturating_sub(hist.last_io_ops);
                        let io_ops_per_sec = delta_io.saturating_mul(1_000) / elapsed_ms;
                        if io_ops_per_sec >= IO_CHATTER_OPS_PER_SEC {
                            let _ = hist.io_chatter_since_ms.get_or_insert(now_ms);
                        } else {
                            hist.io_chatter_since_ms = None;
                        }
                    }
                    hist.last_cpu_100ns = sample.cpu_time_100ns;
                    hist.last_io_ops = sample.io_ops_total;
                    hist.last_sample_ms = now_ms;
                }
                None => {
                    if self.processes.len() < MAX_TRACKED_PROCESSES {
                        self.processes.insert(
                            sample.identity,
                            ProcessHistory {
                                last_cpu_100ns: sample.cpu_time_100ns,
                                last_io_ops: sample.io_ops_total,
                                last_sample_ms: now_ms,
                                above_hog_since_ms: None,
                                io_chatter_since_ms: None,
                                last_system_pct: 0,
                                wip_ring: [(0, 0); 16],
                                wip_cursor: 0,
                                wip_len: 0,
                            },
                        );
                    }
                }
            }
        }

        // Prune exited processes immediately (INV-8).
        self.processes.retain(|id, _| live_ids.contains(id));
    }

    /// Returns all processes exceeding `HOG_PROCESS_CPU_PCT` (25%) for >= 8 s (§5.4).
    pub fn sustained_hogs(&self, now_ms: u64) -> Vec<ProcessIdentity> {
        let mut hogs = Vec::new();
        for (&id, hist) in &self.processes {
            let cpu_hog = hist
                .above_hog_since_ms
                .is_some_and(|since| now_ms.saturating_sub(since) >= HOG_SUSTAINED_MS);
            let io_hog = hist
                .io_chatter_since_ms
                .is_some_and(|since| now_ms.saturating_sub(since) >= HOG_SUSTAINED_MS);
            if cpu_hog || io_hog {
                hogs.push(id);
            }
        }
        hogs
    }

    /// Returns the last measured system-normalized CPU % for `identity`.
    pub fn process_cpu_pct(&self, identity: ProcessIdentity) -> u8 {
        self.processes
            .get(&identity)
            .map_or(0, |h| h.last_system_pct)
    }

    /// Returns the 30 s rolling single-core CPU % for `identity` (§5.3 WIP check).
    pub fn rolling_30s_single_core_pct(&self, identity: ProcessIdentity, now_ms: u64) -> u8 {
        self.processes
            .get(&identity)
            .map_or(0, |h| h.rolling_wip_pct(now_ms))
    }

    /// Computes the set of PIDs exempt under §5.3 Work-In-Progress protection:
    /// root was foreground within 10 min AND tree used > 15% of one core over 30 s
    /// (unless battery < 20%).
    pub fn wip_exempt_pids(
        &self,
        table: &ProcessTable,
        grace: &GraceTracker,
        power: PowerContext,
        now_ms: u64,
    ) -> BTreeSet<Pid> {
        let mut exempt = BTreeSet::new();
        for entry in table.iter() {
            let pid = entry.identity.pid;
            let Some(root) = table.root_window_ancestor(pid) else {
                continue;
            };
            let single_core_pct = self.rolling_30s_single_core_pct(entry.identity, now_ms);
            if grace.is_work_in_progress_exempt(root, single_core_pct, power, now_ms) {
                for member in table.t2_sibling_group(root) {
                    exempt.insert(member.pid);
                }
            }
        }
        exempt
    }
}
