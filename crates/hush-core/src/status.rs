//! Shared-memory status block and combined 40 KB status+ring region (`Local\HushStatus-<hash>`).
//!
//! Uses a seqlock on the status header and strict magic/version/enum validation so
//! CLI commands (`hush status`, `hush explain`) safely read live agent telemetry
//! with zero IPC sockets or pipes (§4.1, F35, §11).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::ring::DecisionRing;
use crate::types::{AgentMode, ExitIntent, MemoryStats, Pid, SafeModeReason};

/// ASCII `"HUSH"` magic marker in little-endian (`0x4853_5548`).
pub const SHARED_STATUS_MAGIC: u32 = u32::from_le_bytes(*b"HUSH");

/// Shared-memory status layout schema version.
pub const SHARED_STATUS_VERSION: u32 = 1;

/// Maximum seqlock read retries for the status block.
const MAX_STATUS_RETRIES: usize = 3;

/// Seqlock-protected operational counters and state published by the agent.
#[repr(C)]
#[derive(Debug)]
pub struct StatusBlock {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    pub seq: AtomicU32,
    pub agent_pid: AtomicU32,
    pub watchdog_pid: AtomicU32,
    pub mode_and_reason: AtomicU32,
    pub exit_intent: AtomicU32,
    pub active_slots: AtomicU32,
    pub foreground_pid: AtomicU32,
    pub crash_count: AtomicU32,
    pub demotions_total: AtomicU64,
    pub restores_total: AtomicU64,
    pub repaired_orphans_total: AtomicU64,
    pub hook_misses_total: AtomicU64,
    pub probe_timeouts_total: AtomicU64,
    pub private_bytes: AtomicU64,
    pub private_ws_bytes: AtomicU64,
    pub uptime_ms: AtomicU64,
}

impl StatusBlock {
    /// Creates an initialized `StatusBlock` with valid magic and version.
    pub const fn new() -> Self {
        Self {
            magic: AtomicU32::new(SHARED_STATUS_MAGIC),
            version: AtomicU32::new(SHARED_STATUS_VERSION),
            seq: AtomicU32::new(2),
            agent_pid: AtomicU32::new(0),
            watchdog_pid: AtomicU32::new(0),
            mode_and_reason: AtomicU32::new(0),
            exit_intent: AtomicU32::new(0),
            active_slots: AtomicU32::new(0),
            foreground_pid: AtomicU32::new(0),
            crash_count: AtomicU32::new(0),
            demotions_total: AtomicU64::new(0),
            restores_total: AtomicU64::new(0),
            repaired_orphans_total: AtomicU64::new(0),
            hook_misses_total: AtomicU64::new(0),
            probe_timeouts_total: AtomicU64::new(0),
            private_bytes: AtomicU64::new(0),
            private_ws_bytes: AtomicU64::new(0),
            uptime_ms: AtomicU64::new(0),
        }
    }

    /// Publishes an updated snapshot into the status block using the seqlock protocol.
    pub fn write_snapshot(&self, snapshot: &StatusSnapshot) {
        let prev = self.seq.load(Ordering::Relaxed);
        let odd = if (prev & 1) == 0 {
            prev.wrapping_add(1)
        } else {
            prev.wrapping_add(2)
        };
        self.seq.store(odd, Ordering::Release);

        self.magic.store(SHARED_STATUS_MAGIC, Ordering::Relaxed);
        self.version.store(SHARED_STATUS_VERSION, Ordering::Relaxed);
        self.agent_pid
            .store(snapshot.agent_pid.as_u32(), Ordering::Relaxed);
        self.watchdog_pid
            .store(snapshot.watchdog_pid.as_u32(), Ordering::Relaxed);

        let packed_mode =
            u32::from(snapshot.mode as u8) | (u32::from(snapshot.safe_mode_reason as u8) << 8);
        self.mode_and_reason.store(packed_mode, Ordering::Relaxed);
        self.exit_intent
            .store(snapshot.exit_intent as u32, Ordering::Relaxed);
        self.active_slots
            .store(snapshot.active_slots, Ordering::Relaxed);
        self.foreground_pid
            .store(snapshot.foreground_pid.as_u32(), Ordering::Relaxed);
        self.crash_count
            .store(snapshot.crash_count, Ordering::Relaxed);
        self.demotions_total
            .store(snapshot.demotions_total, Ordering::Relaxed);
        self.restores_total
            .store(snapshot.restores_total, Ordering::Relaxed);
        self.repaired_orphans_total
            .store(snapshot.repaired_orphans_total, Ordering::Relaxed);
        self.hook_misses_total
            .store(snapshot.hook_misses_total, Ordering::Relaxed);
        self.probe_timeouts_total
            .store(snapshot.probe_timeouts_total, Ordering::Relaxed);
        self.private_bytes
            .store(snapshot.memory.private_bytes, Ordering::Relaxed);
        self.private_ws_bytes
            .store(snapshot.memory.private_working_set_bytes, Ordering::Relaxed);
        self.uptime_ms.store(snapshot.uptime_ms, Ordering::Relaxed);

        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    /// Reads and validates a consistent snapshot from the status block.
    ///
    /// Returns `None` if magic/version mismatch, enum discriminants are invalid,
    /// or the block remained mid-write across 3 retries.
    pub fn read_snapshot(&self) -> Option<StatusSnapshot> {
        for _attempt in 0..MAX_STATUS_RETRIES {
            let seq_before = self.seq.load(Ordering::Acquire);
            if seq_before == 0 || (seq_before & 1) == 1 {
                continue;
            }

            let magic = self.magic.load(Ordering::Relaxed);
            let version = self.version.load(Ordering::Relaxed);
            if magic != SHARED_STATUS_MAGIC || version != SHARED_STATUS_VERSION {
                return None;
            }

            let agent_pid = Pid(self.agent_pid.load(Ordering::Relaxed));
            let watchdog_pid = Pid(self.watchdog_pid.load(Ordering::Relaxed));
            let packed_mode = self.mode_and_reason.load(Ordering::Relaxed);
            let exit_intent_raw = self.exit_intent.load(Ordering::Relaxed);
            let active_slots = self.active_slots.load(Ordering::Relaxed);
            let foreground_pid = Pid(self.foreground_pid.load(Ordering::Relaxed));
            let crash_count = self.crash_count.load(Ordering::Relaxed);
            let demotions_total = self.demotions_total.load(Ordering::Relaxed);
            let restores_total = self.restores_total.load(Ordering::Relaxed);
            let repaired_orphans_total = self.repaired_orphans_total.load(Ordering::Relaxed);
            let hook_misses_total = self.hook_misses_total.load(Ordering::Relaxed);
            let probe_timeouts_total = self.probe_timeouts_total.load(Ordering::Relaxed);
            let private_bytes = self.private_bytes.load(Ordering::Relaxed);
            let private_working_set_bytes = self.private_ws_bytes.load(Ordering::Relaxed);
            let uptime_ms = self.uptime_ms.load(Ordering::Relaxed);

            core::sync::atomic::fence(Ordering::Acquire);
            let seq_after = self.seq.load(Ordering::Relaxed);
            if seq_before != seq_after {
                continue;
            }

            // Validate every untrusted enum and upper bound before returning.
            let mode = AgentMode::from_raw((packed_mode & 0xFF) as u8)?;
            let safe_mode_reason = SafeModeReason::from_raw(((packed_mode >> 8) & 0xFF) as u8)?;
            let exit_intent = ExitIntent::from_raw(exit_intent_raw)?;
            if active_slots > 256 {
                return None;
            }

            return Some(StatusSnapshot {
                agent_pid,
                watchdog_pid,
                mode,
                safe_mode_reason,
                exit_intent,
                active_slots,
                foreground_pid,
                crash_count,
                demotions_total,
                restores_total,
                repaired_orphans_total,
                hook_misses_total,
                probe_timeouts_total,
                memory: MemoryStats {
                    private_bytes,
                    private_working_set_bytes,
                },
                uptime_ms,
            });
        }

        None
    }
}

impl Default for StatusBlock {
    fn default() -> Self {
        Self::new()
    }
}

/// Plain, validated snapshot of the agent's current status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub agent_pid: Pid,
    pub watchdog_pid: Pid,
    pub mode: AgentMode,
    pub safe_mode_reason: SafeModeReason,
    pub exit_intent: ExitIntent,
    pub active_slots: u32,
    pub foreground_pid: Pid,
    pub crash_count: u32,
    pub demotions_total: u64,
    pub restores_total: u64,
    pub repaired_orphans_total: u64,
    pub hook_misses_total: u64,
    pub probe_timeouts_total: u64,
    pub memory: MemoryStats,
    pub uptime_ms: u64,
}

impl Default for StatusSnapshot {
    fn default() -> Self {
        Self {
            agent_pid: Pid(0),
            watchdog_pid: Pid(0),
            mode: AgentMode::ObserveOnly,
            safe_mode_reason: SafeModeReason::None,
            exit_intent: ExitIntent::None,
            active_slots: 0,
            foreground_pid: Pid(0),
            crash_count: 0,
            demotions_total: 0,
            restores_total: 0,
            repaired_orphans_total: 0,
            hook_misses_total: 0,
            probe_timeouts_total: 0,
            memory: MemoryStats::default(),
            uptime_ms: 0,
        }
    }
}

/// Combined shared-memory region mapped as `Local\HushStatus-<sid-hash>` (budget <= 40 KB, §4.6).
#[repr(C)]
#[derive(Debug)]
pub struct SharedStatusRegion {
    pub status: StatusBlock,
    pub ring: DecisionRing,
}

impl SharedStatusRegion {
    /// Allocates a fresh zero-initialized region on the heap (avoids a 33 KB stack frame).
    pub fn new_boxed() -> Box<Self> {
        Box::new(Self {
            status: StatusBlock::new(),
            ring: *DecisionRing::new_boxed(),
        })
    }

    /// Initializes an already zero-filled OS shared-memory mapping in place with zero stack copy.
    pub fn init_in_place(&self) {
        self.status
            .magic
            .store(SHARED_STATUS_MAGIC, Ordering::Relaxed);
        self.status
            .version
            .store(SHARED_STATUS_VERSION, Ordering::Relaxed);
        self.status.seq.store(2, Ordering::Release);
        self.ring.init_in_place();
    }
}
