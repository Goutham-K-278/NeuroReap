//! Safe write-ahead actuator wrapping `SharedLedger` + `OsApi`.
//!
//! Guarantees INV-1 (ledger updated BEFORE any OS attribute write), INV-12 (atomic T2
//! group admission and rollback on OS failure), automatic per-attribute rollback on partial
//! failure, and optional chaos fault-injection points compiled strictly under
//! `--features fault-injection`.

use core::fmt;

use crate::ledger::{LedgerError, ReplaySummary, SharedLedger};
use crate::os_api::{OsApi, OsError};
use crate::types::{
    AttributeMask, IoPriority, MemoryPriority, PriorityClass, ProcessAttributes, ProcessIdentity,
    QosState,
};

/// Named crash/fault-injection points for Phase 2 chaos testing (§9 P2 item 4, C-01 to C-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// Right before writing the ledger slot.
    BeforeLedgerWrite,
    /// After writing the ledger slot, before calling the first OS actuator (C-01).
    AfterLedgerBeforeActuator,
    /// After writing `EcoQoS`, before writing `MemoryPriority` (partial T2 failure / rollback).
    MidT2Actuator,
    /// After OS actuator succeeds, before caller updates engine state (C-02).
    AfterActuatorBeforeStateUpdate,
    /// Mid-way through a restore pass (C-03).
    MidRestore,
}

/// Typed error returned by the safe actuator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActuatorError {
    Ledger(LedgerError),
    Os(OsError),
    /// Triggered only when `--features fault-injection` simulates an abrupt process crash.
    InjectedCrash(FaultPoint),
}

impl fmt::Display for ActuatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ledger(err) => write!(f, "ledger error: {err}"),
            Self::Os(err) => write!(f, "OS actuator error: {err}"),
            Self::InjectedCrash(point) => write!(f, "simulated crash at {point:?}"),
        }
    }
}

impl std::error::Error for ActuatorError {}

impl From<LedgerError> for ActuatorError {
    fn from(value: LedgerError) -> Self {
        Self::Ledger(value)
    }
}

impl From<OsError> for ActuatorError {
    fn from(value: OsError) -> Self {
        Self::Os(value)
    }
}

/// Optional fault-injection hook (always a zero-cost no-op unless `--features fault-injection`).
#[derive(Debug, Default, Clone, Copy)]
pub struct FaultInjector {
    #[cfg(feature = "fault-injection")]
    crash_at: Option<FaultPoint>,
}

impl FaultInjector {
    /// Creates a disabled fault injector (normal production behavior).
    pub const fn disabled() -> Self {
        Self {
            #[cfg(feature = "fault-injection")]
            crash_at: None,
        }
    }

    /// Configures a simulated crash at `point` (available only in test/chaos builds).
    #[cfg(feature = "fault-injection")]
    pub const fn crash_at(point: FaultPoint) -> Self {
        Self {
            crash_at: Some(point),
        }
    }

    #[cfg(feature = "fault-injection")]
    fn check(self, point: FaultPoint) -> Result<(), ActuatorError> {
        if self.crash_at == Some(point) {
            return Err(ActuatorError::InjectedCrash(point));
        }
        Ok(())
    }

    #[cfg(not(feature = "fault-injection"))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    const fn check(self, _point: FaultPoint) -> Result<(), ActuatorError> {
        Ok(())
    }
}

/// Options controlling `NeuroReap`'s per-process T2 demotion behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct T2Options {
    /// When `true` (process is in the Warm-Ring), keep `MemoryPriority` untouched.
    pub protect_memory: bool,
    /// When `true`, also lower `ProcessIoPriority` to `IoPriority::Low` (best-effort).
    pub lower_io_priority: bool,
}

fn rollback_t2_slots(ledger: &SharedLedger, os: &dyn OsApi, slots: &[usize]) {
    for &slot_idx in slots {
        let _ = ledger.replay_slot_layer(slot_idx, AttributeMask::T2_IO_LAYER, os);
    }
}

/// Applies T2 demotion (`EcoQoS` + `MemoryPriority::Low`) atomically to a sibling group (INV-12).
///
/// Steps:
/// 1. Verify free ledger capacity for all group members that do not already hold a slot.
/// 2. For each member: capture original attributes -> write-ahead to ledger (`T2_LAYER`) ->
///    apply `EcoQoS` -> apply `MemoryPriority::Low`.
/// 3. If any real OS call fails mid-group, immediately roll back all previously-applied members
///    via `replay_slot_layer` so no partial group change is left behind.
pub fn apply_t2_group(
    ledger: &SharedLedger,
    os: &dyn OsApi,
    identities: &[ProcessIdentity],
    injector: FaultInjector,
) -> Result<Vec<usize>, ActuatorError> {
    apply_t2_group_with_options(ledger, os, identities, T2Options::default(), injector)
}

/// Applies T2 demotion with `NeuroReap` Warm-Ring memory protection and optional I/O lane lowering.
pub fn apply_t2_group_with_options(
    ledger: &SharedLedger,
    os: &dyn OsApi,
    identities: &[ProcessIdentity],
    options: T2Options,
    injector: FaultInjector,
) -> Result<Vec<usize>, ActuatorError> {
    if identities.is_empty() {
        return Ok(Vec::new());
    }

    // Step 1: Atomic group admission check (INV-12, M11, M16).
    ledger.check_group_capacity(identities)?;

    let core_mask = if options.protect_memory {
        AttributeMask::QOS
    } else {
        AttributeMask::T2_LAYER
    };

    let mut slots = Vec::with_capacity(identities.len());
    for &identity in identities {
        let orig = match os.capture_attributes(identity) {
            Ok(attrs) => attrs,
            Err(err) => {
                rollback_t2_slots(ledger, os, &slots);
                return Err(ActuatorError::Os(err));
            }
        };
        let target_mem = if options.protect_memory {
            orig.memory_priority
        } else {
            MemoryPriority::Low
        };
        let applied = ProcessAttributes {
            priority: orig.priority,
            qos: QosState::ECO_QOS,
            memory_priority: target_mem,
            io_priority: orig.io_priority,
        };

        injector.check(FaultPoint::BeforeLedgerWrite)?;
        let slot_index = match ledger.record_write_ahead(identity, core_mask, orig, applied) {
            Ok(idx) => idx,
            Err(err) => {
                rollback_t2_slots(ledger, os, &slots);
                return Err(ActuatorError::Ledger(err));
            }
        };

        injector.check(FaultPoint::AfterLedgerBeforeActuator)?;
        if let Err(err) = os.set_qos(identity, QosState::ECO_QOS) {
            let _ = ledger.replay_slot_layer(slot_index, core_mask, os);
            rollback_t2_slots(ledger, os, &slots);
            return Err(ActuatorError::Os(err));
        }

        if !options.protect_memory {
            injector.check(FaultPoint::MidT2Actuator)?;
            if let Err(err) = os.set_memory_priority(identity, MemoryPriority::Low) {
                let _ = ledger.replay_slot_layer(slot_index, core_mask, os);
                rollback_t2_slots(ledger, os, &slots);
                return Err(ActuatorError::Os(err));
            }
        }

        // Best-effort I/O lane lowering (INV-1 write-ahead before OS call; graceful skip if unsupported).
        if options.lower_io_priority && orig.io_priority > IoPriority::Low {
            let mut io_applied = applied;
            io_applied.io_priority = IoPriority::Low;
            if ledger
                .record_write_ahead(identity, AttributeMask::IO_PRIORITY, orig, io_applied)
                .is_ok()
                && os.set_io_priority(identity, IoPriority::Low).is_err()
            {
                let _ = ledger.replay_slot_layer(slot_index, AttributeMask::IO_PRIORITY, os);
            }
        }

        injector.check(FaultPoint::AfterActuatorBeforeStateUpdate)?;
        slots.push(slot_index);
    }

    Ok(slots)
}

/// Applies T3 hog restraint (`PriorityClass::BelowNormal`) on one process (F26, M14).
///
/// Shares the existing slot if T2 already demoted this process without touching T2's fields.
pub fn apply_t3_hog(
    ledger: &SharedLedger,
    os: &dyn OsApi,
    identity: ProcessIdentity,
    injector: FaultInjector,
) -> Result<usize, ActuatorError> {
    let orig = os.capture_attributes(identity)?;
    let applied = ProcessAttributes {
        priority: PriorityClass::BelowNormal,
        qos: orig.qos,
        memory_priority: orig.memory_priority,
        io_priority: orig.io_priority,
    };

    injector.check(FaultPoint::BeforeLedgerWrite)?;
    let slot_index = ledger.record_write_ahead(identity, AttributeMask::PRIORITY, orig, applied)?;

    injector.check(FaultPoint::AfterLedgerBeforeActuator)?;
    if let Err(err) = os.set_priority_class(identity, PriorityClass::BelowNormal) {
        let _ = ledger.replay_slot_layer(slot_index, AttributeMask::PRIORITY, os);
        return Err(ActuatorError::Os(err));
    }

    injector.check(FaultPoint::AfterActuatorBeforeStateUpdate)?;
    Ok(slot_index)
}

/// Restores only the specified `layer_mask` for one process (e.g., T3 calm restore or full promotion).
pub fn restore_process_layer(
    ledger: &SharedLedger,
    os: &dyn OsApi,
    identity: ProcessIdentity,
    layer_mask: AttributeMask,
    injector: FaultInjector,
) -> Result<ReplaySummary, ActuatorError> {
    let Some(slot_index) = ledger.find_slot(identity) else {
        return Ok(ReplaySummary {
            slots_remaining: ledger.active_slot_count(),
            ..ReplaySummary::default()
        });
    };
    injector.check(FaultPoint::MidRestore)?;
    Ok(ledger.replay_slot_layer(slot_index, layer_mask, os))
}

/// Restores all active ledger slots idempotently (Quit, Pause, `SafeMode`, Watchdog recovery).
pub fn restore_all(
    ledger: &SharedLedger,
    os: &dyn OsApi,
    injector: FaultInjector,
) -> Result<ReplaySummary, ActuatorError> {
    injector.check(FaultPoint::MidRestore)?;
    Ok(ledger.replay_all(os)?)
}
