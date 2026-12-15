//! 256-slot per-attribute write-ahead shared-memory ledger (`Local\HushLedger-<sid-hash>`).
//!
//! Enforces Tier 3 safety invariants:
//! - INV-1: Write-ahead per attribute (seqlock odd -> write -> even BEFORE OS actuator).
//! - INV-3: Every replay checks `(pid, ctime)` identity so recycled PIDs are never touched.
//! - INV-5 & INV-11: Per-attribute compare-then-restore; a foreign write to one attribute
//!   transfers ownership of that attribute only and never orphans Hush's other attributes (F23).
//! - INV-6: Always restores the captured original value, never a hardcoded default.
//! - INV-8: Fixed 256-slot capacity; slots are freed when `mask == 0` or process exited.
//! - INV-12: Atomic group admission for T2 sibling trees (all admitted or all refused).
//! - F26 / M14: T2 (`QoS` + Memory) and T3 (Priority) share one slot without clobbering each other.

use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::os_api::{OsApi, OsError};
use crate::types::{
    AttributeMask, CreationTime, ExitIntent, IoPriority, MemoryPriority, Pid, PriorityClass,
    ProcessAttributes, ProcessIdentity, QosState, SafeModeReason,
};

/// ASCII `"HSHL"` magic marker for the shared-memory ledger header.
pub const LEDGER_MAGIC: u32 = u32::from_le_bytes(*b"HSHL");

/// Ledger binary layout schema version.
pub const LEDGER_VERSION: u32 = 1;

/// Fixed maximum number of concurrently tracked processes (§6.2, INV-8).
pub const LEDGER_CAPACITY: usize = 256;

/// Maximum seqlock read retries when inspecting a slot from another process.
const MAX_SLOT_READ_RETRIES: usize = 3;

/// Typed errors returned by ledger operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// All 256 slots are occupied or fewer free slots exist than a T2 group requires (INV-12).
    CapacityFull { needed: usize, available: usize },
    /// Another role (agent or watchdog) is already executing recovery replay (§6.3).
    RecoveryAlreadyInProgress,
    /// Slot index out of bounds or invalid mask requested.
    InvalidRequest(&'static str),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityFull { needed, available } => {
                write!(
                    f,
                    "ledger capacity full: needed {needed} free slots, only {available} available"
                )
            }
            Self::RecoveryAlreadyInProgress => {
                write!(f, "ledger recovery is already in progress in the peer role")
            }
            Self::InvalidRequest(msg) => write!(f, "invalid ledger request: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}

/// Shared-memory ledger header (exact 64 bytes, `#[repr(C)]`, §6.2 & §6.3).
#[repr(C)]
#[derive(Debug)]
pub struct LedgerHeader {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    pub agent_generation: AtomicU32,
    pub recovering: AtomicU32,
    pub exit_intent: AtomicU32,
    pub crash_count: AtomicU32,
    pub crash_window_start_ms: AtomicU64,
    pub safe_until_ms: AtomicU64,
    pub last_safe_reason: AtomicU32,
    reserved: [AtomicU32; 5],
}

impl LedgerHeader {
    /// Creates an initialized ledger header with valid magic and version.
    pub const fn new() -> Self {
        Self {
            magic: AtomicU32::new(LEDGER_MAGIC),
            version: AtomicU32::new(LEDGER_VERSION),
            agent_generation: AtomicU32::new(1),
            recovering: AtomicU32::new(0),
            exit_intent: AtomicU32::new(0),
            crash_count: AtomicU32::new(0),
            crash_window_start_ms: AtomicU64::new(0),
            safe_until_ms: AtomicU64::new(0),
            last_safe_reason: AtomicU32::new(0),
            reserved: [
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
            ],
        }
    }

    /// Initializes an already zeroed OS shared-memory header in place.
    pub fn init_in_place(&self) {
        self.magic.store(LEDGER_MAGIC, Ordering::Relaxed);
        self.version.store(LEDGER_VERSION, Ordering::Relaxed);
        self.agent_generation.store(1, Ordering::Relaxed);
        self.recovering.store(0, Ordering::Relaxed);
        self.exit_intent.store(0, Ordering::Relaxed);
        self.crash_count.store(0, Ordering::Relaxed);
        self.crash_window_start_ms.store(0, Ordering::Relaxed);
        self.safe_until_ms.store(0, Ordering::Relaxed);
        self.last_safe_reason.store(0, Ordering::Release);
    }

    /// Validates magic and schema version before trusting shared-memory contents (§11).
    pub fn is_valid(&self) -> bool {
        self.magic.load(Ordering::Acquire) == LEDGER_MAGIC
            && self.version.load(Ordering::Acquire) == LEDGER_VERSION
    }

    /// Reads the validated `ExitIntent` from the header (`None` if corrupted).
    pub fn exit_intent(&self) -> Option<ExitIntent> {
        ExitIntent::from_raw(self.exit_intent.load(Ordering::Acquire))
    }

    /// Writes `ExitIntent` into the header with release ordering.
    pub fn set_exit_intent(&self, intent: ExitIntent) {
        self.exit_intent.store(intent as u32, Ordering::Release);
    }

    /// Clears crash-loop safe-mode lock (`hush reset-safe-mode`, §6.3).
    pub fn reset_safe_mode(&self) {
        self.crash_count.store(0, Ordering::Relaxed);
        self.crash_window_start_ms.store(0, Ordering::Relaxed);
        self.safe_until_ms.store(0, Ordering::Relaxed);
        self.last_safe_reason
            .store(u32::from(SafeModeReason::None as u8), Ordering::Release);
    }
}

impl Default for LedgerHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// Single 64-byte per-attribute undo slot inside the shared-memory ledger (§6.2).
///
/// T2 owns `qos_*` and `mem_*` (mask bits 1 and 2); T3 owns `prio_*` (mask bit 0).
#[repr(C)]
#[derive(Debug)]
pub struct LedgerSlot {
    pub seq: AtomicU32,
    pub pid: AtomicU32,
    pub ctime: AtomicU64,
    pub mask: AtomicU32,
    pub prio_orig: AtomicU32,
    pub prio_applied: AtomicU32,
    pub qos_orig_control: AtomicU32,
    pub qos_orig_state: AtomicU32,
    pub qos_applied_control: AtomicU32,
    pub qos_applied_state: AtomicU32,
    pub mem_orig: AtomicU32,
    pub mem_applied: AtomicU32,
    pub io_orig: AtomicU32,
    pub io_applied: AtomicU32,
    pad: [AtomicU32; 1],
}

impl LedgerSlot {
    /// Creates a free (`seq = 0`) zero-initialized slot.
    pub const fn zeroed() -> Self {
        Self {
            seq: AtomicU32::new(0),
            pid: AtomicU32::new(0),
            ctime: AtomicU64::new(0),
            mask: AtomicU32::new(0),
            prio_orig: AtomicU32::new(0),
            prio_applied: AtomicU32::new(0),
            qos_orig_control: AtomicU32::new(0),
            qos_orig_state: AtomicU32::new(0),
            qos_applied_control: AtomicU32::new(0),
            qos_applied_state: AtomicU32::new(0),
            mem_orig: AtomicU32::new(0),
            mem_applied: AtomicU32::new(0),
            io_orig: AtomicU32::new(0),
            io_applied: AtomicU32::new(0),
            pad: [AtomicU32::new(0)],
        }
    }

    /// Reads and validates a snapshot of this slot using the seqlock protocol.
    ///
    /// Returns `None` if free (`seq == 0`), torn/in-flight (`seq` odd), or corrupted.
    pub fn read_snapshot(&self) -> Option<SlotSnapshot> {
        for _attempt in 0..MAX_SLOT_READ_RETRIES {
            let seq_before = self.seq.load(Ordering::Acquire);
            if seq_before == 0 {
                return None;
            }
            if (seq_before & 1) == 1 {
                continue;
            }

            let pid = Pid(self.pid.load(Ordering::Relaxed));
            let ctime = CreationTime(self.ctime.load(Ordering::Relaxed));
            let mask_raw = self.mask.load(Ordering::Relaxed);
            let prio_orig_raw = self.prio_orig.load(Ordering::Relaxed);
            let prio_applied_raw = self.prio_applied.load(Ordering::Relaxed);
            let qos_orig_control = self.qos_orig_control.load(Ordering::Relaxed);
            let qos_orig_state = self.qos_orig_state.load(Ordering::Relaxed);
            let qos_applied_control = self.qos_applied_control.load(Ordering::Relaxed);
            let qos_applied_state = self.qos_applied_state.load(Ordering::Relaxed);
            let mem_orig_raw = self.mem_orig.load(Ordering::Relaxed);
            let mem_applied_raw = self.mem_applied.load(Ordering::Relaxed);
            let io_orig_raw = self.io_orig.load(Ordering::Relaxed);
            let io_applied_raw = self.io_applied.load(Ordering::Relaxed);

            core::sync::atomic::fence(Ordering::Acquire);
            let seq_after = self.seq.load(Ordering::Relaxed);
            if seq_before != seq_after {
                continue;
            }

            let mask_u8 = u8::try_from(mask_raw).ok()?;
            let mask = AttributeMask::from_bits_strict(mask_u8)?;
            if mask.is_empty() || pid.as_u32() == 0 {
                return None;
            }

            let prio_orig = if mask.contains(AttributeMask::PRIORITY) {
                Some(PriorityClass::from_raw(prio_orig_raw)?)
            } else {
                None
            };
            let prio_applied = if mask.contains(AttributeMask::PRIORITY) {
                Some(PriorityClass::from_raw(prio_applied_raw)?)
            } else {
                None
            };

            let mem_orig = if mask.contains(AttributeMask::MEMORY) {
                Some(MemoryPriority::from_raw(mem_orig_raw)?)
            } else {
                None
            };
            let mem_applied = if mask.contains(AttributeMask::MEMORY) {
                Some(MemoryPriority::from_raw(mem_applied_raw)?)
            } else {
                None
            };

            let io_orig = if mask.contains(AttributeMask::IO_PRIORITY) {
                Some(IoPriority::from_raw(io_orig_raw)?)
            } else {
                None
            };
            let io_applied = if mask.contains(AttributeMask::IO_PRIORITY) {
                Some(IoPriority::from_raw(io_applied_raw)?)
            } else {
                None
            };

            return Some(SlotSnapshot {
                identity: ProcessIdentity { pid, ctime },
                mask,
                prio_orig,
                prio_applied,
                qos_orig: QosState {
                    control_mask: qos_orig_control,
                    state_mask: qos_orig_state,
                },
                qos_applied: QosState {
                    control_mask: qos_applied_control,
                    state_mask: qos_applied_state,
                },
                mem_orig,
                mem_applied,
                io_orig,
                io_applied,
            });
        }

        None
    }

    /// Clears the slot back to free (`seq = 0`, `mask = 0`) using seqlock discipline.
    fn clear(&self) {
        let prev = self.seq.load(Ordering::Relaxed);
        let odd = next_odd_seq(prev);
        self.seq.store(odd, Ordering::Release);
        self.mask.store(0, Ordering::Relaxed);
        self.pid.store(0, Ordering::Relaxed);
        self.ctime.store(0, Ordering::Relaxed);
        self.prio_orig.store(0, Ordering::Relaxed);
        self.prio_applied.store(0, Ordering::Relaxed);
        self.qos_orig_control.store(0, Ordering::Relaxed);
        self.qos_orig_state.store(0, Ordering::Relaxed);
        self.qos_applied_control.store(0, Ordering::Relaxed);
        self.qos_applied_state.store(0, Ordering::Relaxed);
        self.mem_orig.store(0, Ordering::Relaxed);
        self.mem_applied.store(0, Ordering::Relaxed);
        self.io_orig.store(0, Ordering::Relaxed);
        self.io_applied.store(0, Ordering::Relaxed);
        // Publish `seq = 0` to mark slot free (INV-8).
        self.seq.store(0, Ordering::Release);
    }
}

/// Validated, plain snapshot of one active ledger slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotSnapshot {
    pub identity: ProcessIdentity,
    pub mask: AttributeMask,
    pub prio_orig: Option<PriorityClass>,
    pub prio_applied: Option<PriorityClass>,
    pub qos_orig: QosState,
    pub qos_applied: QosState,
    pub mem_orig: Option<MemoryPriority>,
    pub mem_applied: Option<MemoryPriority>,
    pub io_orig: Option<IoPriority>,
    pub io_applied: Option<IoPriority>,
}

/// Outcome summary of an idempotent replay pass (`replay_all` or `replay_slot_layer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplaySummary {
    pub restored_attributes: u32,
    pub foreign_owned_attributes: u32,
    pub pruned_exited_slots: u32,
    pub error_count: u32,
    pub slots_remaining: usize,
}

/// Complete shared-memory ledger (`64 B header + 256 * 64 B slots = 16,448 B`).
#[repr(C)]
#[derive(Debug)]
pub struct SharedLedger {
    pub header: LedgerHeader,
    pub slots: [LedgerSlot; LEDGER_CAPACITY],
}

/// RAII guard holding the header's `recovering` CAS flag (§6.3).
struct RecoveryLockGuard<'a>(&'a SharedLedger);

impl Drop for RecoveryLockGuard<'_> {
    fn drop(&mut self) {
        self.0.header.recovering.store(0, Ordering::Release);
    }
}

impl SharedLedger {
    /// Allocates a fresh zero-initialized ledger on the heap (avoids a 16 KB stack frame).
    #[allow(clippy::large_stack_arrays)]
    pub fn new_boxed() -> Box<Self> {
        let slots: [LedgerSlot; LEDGER_CAPACITY] = core::array::from_fn(|_| LedgerSlot::zeroed());
        Box::new(Self {
            header: LedgerHeader::new(),
            slots,
        })
    }

    /// Initializes an already zero-filled OS shared-memory mapping in place.
    pub fn init_in_place(&self) {
        self.header.init_in_place();
    }

    /// Returns the number of currently occupied (non-free) slots.
    pub fn active_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.seq.load(Ordering::Acquire) != 0)
            .count()
    }

    /// Returns the number of free slots available for admission.
    pub fn free_slot_count(&self) -> usize {
        LEDGER_CAPACITY.saturating_sub(self.active_slot_count())
    }

    /// Finds an existing active slot matching `identity` (`pid` AND `ctime`, INV-3).
    pub fn find_slot(&self, identity: ProcessIdentity) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(snap) = slot.read_snapshot() {
                if snap.identity == identity {
                    return Some(idx);
                }
            }
        }
        None
    }

    /// Checks whether a T2 group of `identities` can be admitted atomically (INV-12, M11, M16).
    ///
    /// Processes already holding a slot do not consume an additional slot.
    pub fn check_group_capacity(&self, identities: &[ProcessIdentity]) -> Result<(), LedgerError> {
        let mut needed = 0usize;
        for &id in identities {
            if self.find_slot(id).is_none() {
                needed += 1;
            }
        }
        let available = self.free_slot_count();
        if needed > available {
            Err(LedgerError::CapacityFull { needed, available })
        } else {
            Ok(())
        }
    }

    /// Records a write-ahead undo entry for the requested `layer_mask` BEFORE the actuator writes (INV-1).
    ///
    /// Layers share one slot cleanly (F26 / M14): writing T3 (`PRIORITY`) preserves existing
    /// T2 (`QOS | MEMORY`) fields and vice versa.
    pub fn record_write_ahead(
        &self,
        identity: ProcessIdentity,
        layer_mask: AttributeMask,
        orig: ProcessAttributes,
        applied: ProcessAttributes,
    ) -> Result<usize, LedgerError> {
        if layer_mask.is_empty() || identity.pid.as_u32() == 0 {
            return Err(LedgerError::InvalidRequest(
                "layer_mask must be non-empty and pid must be non-zero",
            ));
        }

        // Reuse existing slot for this exact (pid, ctime) or claim a free slot.
        let slot_index = if let Some(existing) = self.find_slot(identity) {
            existing
        } else {
            self.slots
                .iter()
                .position(|s| s.seq.load(Ordering::Acquire) == 0)
                .ok_or(LedgerError::CapacityFull {
                    needed: 1,
                    available: 0,
                })?
        };

        let slot = &self.slots[slot_index];
        let prev_seq = slot.seq.load(Ordering::Relaxed);
        let prev_mask = if prev_seq == 0 {
            AttributeMask::EMPTY
        } else {
            u8::try_from(slot.mask.load(Ordering::Relaxed))
                .ok()
                .and_then(AttributeMask::from_bits_strict)
                .unwrap_or(AttributeMask::EMPTY)
        };

        // Seqlock write: odd -> mutate ONLY this layer's fields -> even.
        let odd_seq = next_odd_seq(prev_seq);
        slot.seq.store(odd_seq, Ordering::Release);

        slot.pid.store(identity.pid.as_u32(), Ordering::Relaxed);
        slot.ctime.store(identity.ctime.as_u64(), Ordering::Relaxed);

        if layer_mask.contains(AttributeMask::PRIORITY) {
            let prev_applied = slot.prio_applied.load(Ordering::Relaxed);
            if !prev_mask.contains(AttributeMask::PRIORITY)
                || orig.priority.to_raw() != prev_applied
            {
                slot.prio_orig
                    .store(orig.priority.to_raw(), Ordering::Relaxed);
            }
            slot.prio_applied
                .store(applied.priority.to_raw(), Ordering::Relaxed);
        }
        if layer_mask.contains(AttributeMask::QOS) {
            let orig_qos = orig.qos.normalized_execution_speed();
            let app_qos = applied.qos.normalized_execution_speed();
            let prev_app_ctrl = slot.qos_applied_control.load(Ordering::Relaxed);
            let prev_app_state = slot.qos_applied_state.load(Ordering::Relaxed);
            if !prev_mask.contains(AttributeMask::QOS)
                || orig_qos.control_mask != prev_app_ctrl
                || orig_qos.state_mask != prev_app_state
            {
                slot.qos_orig_control
                    .store(orig_qos.control_mask, Ordering::Relaxed);
                slot.qos_orig_state
                    .store(orig_qos.state_mask, Ordering::Relaxed);
            }
            slot.qos_applied_control
                .store(app_qos.control_mask, Ordering::Relaxed);
            slot.qos_applied_state
                .store(app_qos.state_mask, Ordering::Relaxed);
        }
        if layer_mask.contains(AttributeMask::MEMORY) {
            let prev_applied = slot.mem_applied.load(Ordering::Relaxed);
            if !prev_mask.contains(AttributeMask::MEMORY)
                || orig.memory_priority.to_raw() != prev_applied
            {
                slot.mem_orig
                    .store(orig.memory_priority.to_raw(), Ordering::Relaxed);
            }
            slot.mem_applied
                .store(applied.memory_priority.to_raw(), Ordering::Relaxed);
        }
        if layer_mask.contains(AttributeMask::IO_PRIORITY) {
            let prev_applied = slot.io_applied.load(Ordering::Relaxed);
            if !prev_mask.contains(AttributeMask::IO_PRIORITY)
                || orig.io_priority.to_raw() != prev_applied
            {
                slot.io_orig
                    .store(orig.io_priority.to_raw(), Ordering::Relaxed);
            }
            slot.io_applied
                .store(applied.io_priority.to_raw(), Ordering::Relaxed);
        }

        let new_mask = prev_mask.union(layer_mask);
        slot.mask
            .store(u32::from(new_mask.bits()), Ordering::Relaxed);

        // Publish valid even sequence number before returning to the actuator.
        slot.seq.store(odd_seq.wrapping_add(1), Ordering::Release);
        Ok(slot_index)
    }

    /// Replays and restores ONLY the specified `layer_mask` for a single slot (idempotent, INV-11).
    ///
    /// Frees the slot automatically once all mask bits are cleared (INV-8) or if the process exited (INV-3).
    pub fn replay_slot_layer(
        &self,
        slot_index: usize,
        layer_mask: AttributeMask,
        os: &dyn OsApi,
    ) -> ReplaySummary {
        let mut summary = ReplaySummary::default();
        let Some(slot) = self.slots.get(slot_index) else {
            return summary;
        };
        let Some(snap) = slot.read_snapshot() else {
            return summary;
        };

        let target_bits = AttributeMask::from_bits_strict(snap.mask.bits() & layer_mask.bits())
            .unwrap_or(AttributeMask::EMPTY);
        if target_bits.is_empty() {
            summary.slots_remaining = self.active_slot_count();
            return summary;
        }

        // Capture current live attributes bound strictly to (pid, ctime) (INV-3).
        let current = match os.capture_attributes(snap.identity) {
            Ok(attrs) => attrs,
            Err(OsError::ProcessExited) => {
                slot.clear();
                summary.pruned_exited_slots = 1;
                summary.slots_remaining = self.active_slot_count();
                return summary;
            }
            Err(_) => {
                summary.error_count = 1;
                summary.slots_remaining = self.active_slot_count();
                return summary;
            }
        };

        let mut remaining_mask = snap.mask;

        let attr_checks = evaluate_slot_attrs(&snap, current, target_bits, os);

        for (attr_bit, outcome) in attr_checks {
            match outcome {
                AttrReplayOutcome::Skipped => {}
                AttrReplayOutcome::Restored => {
                    summary.restored_attributes += 1;
                    remaining_mask = remaining_mask.without(attr_bit);
                }
                AttrReplayOutcome::ForeignOwned => {
                    summary.foreign_owned_attributes += 1;
                    remaining_mask = remaining_mask.without(attr_bit);
                }
                AttrReplayOutcome::Exited => {
                    slot.clear();
                    summary.pruned_exited_slots = 1;
                    summary.slots_remaining = self.active_slot_count();
                    return summary;
                }
                AttrReplayOutcome::Error => summary.error_count += 1,
            }
        }

        // Update or free the slot cleanly.
        if remaining_mask.is_empty() {
            slot.clear();
        } else if remaining_mask != snap.mask {
            let prev_seq = slot.seq.load(Ordering::Relaxed);
            let odd = next_odd_seq(prev_seq);
            slot.seq.store(odd, Ordering::Release);
            slot.mask
                .store(u32::from(remaining_mask.bits()), Ordering::Relaxed);
            slot.seq.store(odd.wrapping_add(1), Ordering::Release);
        }

        summary.slots_remaining = self.active_slot_count();
        summary
    }

    /// Replays all active slots across the entire ledger, guarded by the header `recovering` CAS (§6.3).
    ///
    /// Safe to run from the watchdog after an agent crash, on agent startup reconcile,
    /// on Pause, on `SafeMode` entry, or on clean Quit.
    pub fn replay_all(&self, os: &dyn OsApi) -> Result<ReplaySummary, LedgerError> {
        if self
            .header
            .recovering
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(LedgerError::RecoveryAlreadyInProgress);
        }
        let _guard = RecoveryLockGuard(self);

        let mut total = ReplaySummary::default();
        for idx in 0..LEDGER_CAPACITY {
            let slot_summary = self.replay_slot_layer(idx, AttributeMask::ALL, os);
            total.restored_attributes += slot_summary.restored_attributes;
            total.foreign_owned_attributes += slot_summary.foreign_owned_attributes;
            total.pruned_exited_slots += slot_summary.pruned_exited_slots;
            total.error_count += slot_summary.error_count;
        }
        total.slots_remaining = self.active_slot_count();
        Ok(total)
    }

    /// Collects validated snapshots of all currently active slots (for checkpointing).
    pub fn snapshot_active_slots(&self) -> Vec<SlotSnapshot> {
        let mut out = Vec::new();
        for slot in &self.slots {
            if let Some(snap) = slot.read_snapshot() {
                out.push(snap);
            }
        }
        out
    }

    /// Loads validated checkpoint slots into a fresh ledger for double-fault startup recovery (§6.2).
    pub fn load_checkpoint_slots(&self, slots: &[SlotSnapshot]) -> Result<usize, LedgerError> {
        if slots.len() > LEDGER_CAPACITY {
            return Err(LedgerError::CapacityFull {
                needed: slots.len(),
                available: LEDGER_CAPACITY,
            });
        }

        let mut loaded = 0usize;
        for snap in slots {
            let orig = ProcessAttributes {
                priority: snap.prio_orig.unwrap_or(PriorityClass::Normal),
                qos: snap.qos_orig,
                memory_priority: snap.mem_orig.unwrap_or(MemoryPriority::Normal),
                io_priority: snap.io_orig.unwrap_or(IoPriority::Normal),
            };
            let applied = ProcessAttributes {
                priority: snap.prio_applied.unwrap_or(PriorityClass::Normal),
                qos: snap.qos_applied,
                memory_priority: snap.mem_applied.unwrap_or(MemoryPriority::Normal),
                io_priority: snap.io_applied.unwrap_or(IoPriority::Normal),
            };
            self.record_write_ahead(snap.identity, snap.mask, orig, applied)?;
            loaded += 1;
        }
        Ok(loaded)
    }
}

/// Computes the next odd non-zero sequence number, skipping 0 on wrap-around.
const fn next_odd_seq(prev: u32) -> u32 {
    let candidate = if (prev & 1) == 0 {
        prev.wrapping_add(1)
    } else {
        prev.wrapping_add(2)
    };
    if candidate == 0 {
        1
    } else {
        candidate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrReplayOutcome {
    Skipped,
    Restored,
    ForeignOwned,
    Exited,
    Error,
}

const fn map_restore_result(result: &Result<(), OsError>) -> AttrReplayOutcome {
    match result {
        Ok(()) => AttrReplayOutcome::Restored,
        Err(OsError::ProcessExited) => AttrReplayOutcome::Exited,
        Err(_) => AttrReplayOutcome::Error,
    }
}

fn replay_optional_attr<T: Copy + PartialEq>(
    current: T,
    orig: Option<T>,
    applied: Option<T>,
    restore: impl FnOnce(T) -> Result<(), OsError>,
) -> AttrReplayOutcome {
    let (Some(orig_val), Some(applied_val)) = (orig, applied) else {
        return AttrReplayOutcome::Error;
    };
    if current == applied_val {
        map_restore_result(&restore(orig_val))
    } else {
        AttrReplayOutcome::ForeignOwned
    }
}

fn evaluate_slot_attrs(
    snap: &SlotSnapshot,
    current: ProcessAttributes,
    target_bits: AttributeMask,
    os: &dyn OsApi,
) -> [(AttributeMask, AttrReplayOutcome); 4] {
    let prio = if target_bits.contains(AttributeMask::PRIORITY) {
        replay_optional_attr(
            current.priority,
            snap.prio_orig,
            snap.prio_applied,
            |orig| os.set_priority_class(snap.identity, orig),
        )
    } else {
        AttrReplayOutcome::Skipped
    };
    let qos = if target_bits.contains(AttributeMask::QOS) {
        if current.qos.normalized_execution_speed() == snap.qos_applied.normalized_execution_speed()
        {
            map_restore_result(&os.set_qos(snap.identity, snap.qos_orig))
        } else {
            AttrReplayOutcome::ForeignOwned
        }
    } else {
        AttrReplayOutcome::Skipped
    };
    let mem = if target_bits.contains(AttributeMask::MEMORY) {
        replay_optional_attr(
            current.memory_priority,
            snap.mem_orig,
            snap.mem_applied,
            |orig| os.set_memory_priority(snap.identity, orig),
        )
    } else {
        AttrReplayOutcome::Skipped
    };
    let io = if target_bits.contains(AttributeMask::IO_PRIORITY) {
        replay_optional_attr(current.io_priority, snap.io_orig, snap.io_applied, |orig| {
            os.set_io_priority(snap.identity, orig)
        })
    } else {
        AttrReplayOutcome::Skipped
    };
    [
        (AttributeMask::PRIORITY, prio),
        (AttributeMask::QOS, qos),
        (AttributeMask::MEMORY, mem),
        (AttributeMask::IO_PRIORITY, io),
    ]
}
