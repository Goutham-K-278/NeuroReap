//! Minimal OS abstraction boundary (`OsApi`) separating pure policy from Win32 FFI.
//!
//! All `unsafe` Win32 calls live strictly inside `hush-os`; `hush-core` and
//! `hush-testkit` interact only through this safe, typed interface.

use core::fmt;

use crate::types::{
    IoPriority, MemoryPriority, MemoryStats, Pid, PriorityClass, ProcessAttributes,
    ProcessIdentity, QosState,
};

/// Typed errors returned by OS operations so callers never parse raw error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsError {
    /// Target process refused access (e.g., elevated, protected, or anti-cheat).
    AccessDenied,
    /// Target process exited before or during the operation.
    ProcessExited,
    /// Requested object (mapping, event, process) does not exist.
    NotFound,
    /// Named object already existed when create-or-fail was required (F42 squatting).
    AlreadyExists,
    /// Timed out waiting on a handshake or helper process.
    Timeout,
    /// Operation is unsupported on this OS build or non-Windows host.
    Unsupported(&'static str),
    /// Returned value from the OS was outside the closed, valid enum range.
    InvalidState(String),
    /// Generic OS failure carrying the raw Win32/errno code and context.
    System { code: u32, context: &'static str },
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "access denied by OS"),
            Self::ProcessExited => write!(f, "target process has already exited"),
            Self::NotFound => write!(f, "OS object not found"),
            Self::AlreadyExists => write!(f, "OS object already exists (possible squatting)"),
            Self::Timeout => write!(f, "timed out waiting on OS object"),
            Self::Unsupported(detail) => write!(f, "unsupported on this platform: {detail}"),
            Self::InvalidState(detail) => write!(f, "invalid OS state: {detail}"),
            Self::System { code, context } => {
                write!(f, "OS call `{context}` failed with code {code}")
            }
        }
    }
}

impl std::error::Error for OsError {}

/// Safe, minimal OS boundary (~15 operations) implemented by `hush-os` on Windows
/// and `hush-testkit::FakeOsApi` in tests.
pub trait OsApi {
    /// Returns the current process ID.
    fn current_pid(&self) -> Pid;

    /// Returns a monotonic timestamp in milliseconds (immune to wall-clock jumps, P-25).
    fn monotonic_ms(&self) -> u64;

    /// Returns the current process's Private Bytes and Private Working Set (M1).
    fn current_memory_stats(&self) -> Result<MemoryStats, OsError>;

    /// Performs the single allowed post-initialization working-set trim (§4.6).
    fn trim_own_working_set_once(&self) -> Result<(), OsError>;

    /// Returns the currently active foreground window's owning PID, if any.
    fn foreground_pid(&self) -> Option<Pid>;

    /// Queries the `(Pid, CreationTime)` identity of a running process (INV-3).
    fn process_identity(&self, pid: Pid) -> Result<ProcessIdentity, OsError>;

    /// Returns the lowercase image filename (e.g. `notepad.exe`) for a PID, if accessible.
    fn process_image_name(&self, pid: Pid) -> Result<String, OsError>;

    /// Captures `(PriorityClass, QosState, MemoryPriority)` for a verified process identity.
    fn capture_attributes(&self, identity: ProcessIdentity) -> Result<ProcessAttributes, OsError>;

    /// Writes `ProcessPowerThrottling` (`EXECUTION_SPEED`) for a verified process identity.
    fn set_qos(&self, identity: ProcessIdentity, qos: QosState) -> Result<(), OsError>;

    /// Writes `ProcessMemoryPriority` for a verified process identity.
    fn set_memory_priority(
        &self,
        identity: ProcessIdentity,
        memory_priority: MemoryPriority,
    ) -> Result<(), OsError>;

    /// Writes `PriorityClass` for a verified process identity.
    fn set_priority_class(
        &self,
        identity: ProcessIdentity,
        priority: PriorityClass,
    ) -> Result<(), OsError>;

    /// Writes `ProcessIoPriority` (`IO_PRIORITY_HINT`) for a verified process identity.
    fn set_io_priority(
        &self,
        identity: ProcessIdentity,
        io_priority: IoPriority,
    ) -> Result<(), OsError>;

    /// Runs the startup `QoS` read/write round-trip self-test on the current process (§4.3).
    fn self_test_own_qos_roundtrip(&self) -> Result<(), OsError>;
}
