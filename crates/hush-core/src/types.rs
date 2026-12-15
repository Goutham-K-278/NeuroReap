//! Core domain types, closed attribute enums, and invariants for Hush.
//!
//! All types here are OS-independent and strictly validated at boundaries so
//! untrusted shared-memory reads or malformed inputs can never produce invalid states.

use core::fmt;

/// Win32 `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` bit (`0x1`, verified against `windows-sys` 0.61.2).
pub const POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;

/// Win32 `PROCESS_POWER_THROTTLING_CURRENT_VERSION` (`1`).
pub const POWER_THROTTLING_CURRENT_VERSION: u32 = 1;

/// Target steady-state memory limits from §1.2 (M1).
pub const TARGET_PRIVATE_WS_BYTES: u64 = 3 * 1024 * 1024;
pub const TARGET_PRIVATE_BYTES: u64 = 4 * 1024 * 1024;
pub const CEILING_PRIVATE_WS_BYTES: u64 = 6 * 1024 * 1024;
pub const CEILING_PRIVATE_BYTES: u64 = 8 * 1024 * 1024;

/// A Windows process identifier (PID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u32);

impl Pid {
    /// Returns the raw `u32` PID value.
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Pid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Process creation timestamp as a 64-bit Windows `FILETIME` (100-ns intervals since 1601-01-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CreationTime(pub u64);

impl CreationTime {
    /// Returns the raw 64-bit `FILETIME` value.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Unique process identity bound to both PID and creation time (INV-3).
///
/// PID reuse can never alias two distinct processes because creation time must also match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessIdentity {
    pub pid: Pid,
    pub ctime: CreationTime,
}

/// Closed set of Windows process priority classes (§11: replay only accepts closed-set values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum PriorityClass {
    Idle = 0x0000_0040,
    BelowNormal = 0x0000_4000,
    Normal = 0x0000_0020,
    AboveNormal = 0x0000_8000,
    High = 0x0000_0080,
    Realtime = 0x0000_0100,
}

impl PriorityClass {
    /// Converts a raw Win32 priority class DWORD into a validated `PriorityClass`.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0x0000_0040 => Some(Self::Idle),
            0x0000_4000 => Some(Self::BelowNormal),
            0x0000_0020 => Some(Self::Normal),
            0x0000_8000 => Some(Self::AboveNormal),
            0x0000_0080 => Some(Self::High),
            0x0000_0100 => Some(Self::Realtime),
            _ => None,
        }
    }

    /// Returns the Win32 DWORD representation.
    pub const fn to_raw(self) -> u32 {
        self as u32
    }
}

/// Power throttling (`ProcessPowerThrottling`) control and state masks for `EXECUTION_SPEED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct QosState {
    pub control_mask: u32,
    pub state_mask: u32,
}

impl QosState {
    /// System-managed `QoS`: `ControlMask` bit for `EXECUTION_SPEED` is clear (E3).
    pub const SYSTEM_MANAGED: Self = Self {
        control_mask: 0,
        state_mask: 0,
    };

    /// Explicit `EcoQoS` (`LowQoS` on Windows 10): both control and state bits set (E2).
    pub const ECO_QOS: Self = Self {
        control_mask: POWER_THROTTLING_EXECUTION_SPEED,
        state_mask: POWER_THROTTLING_EXECUTION_SPEED,
    };

    /// Explicit `HighQoS`: control bit set, state bit clear.
    pub const HIGH_QOS: Self = Self {
        control_mask: POWER_THROTTLING_EXECUTION_SPEED,
        state_mask: 0,
    };

    /// Masks down to only the `EXECUTION_SPEED` bit so unrelated throttling flags are untouched.
    #[must_use]
    pub const fn normalized_execution_speed(self) -> Self {
        Self {
            control_mask: self.control_mask & POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: self.state_mask & POWER_THROTTLING_EXECUTION_SPEED,
        }
    }

    /// Returns `true` when the OS manages execution speed (explicit-choice rule, §5.2 step 6).
    pub const fn is_system_managed(self) -> bool {
        (self.control_mask & POWER_THROTTLING_EXECUTION_SPEED) == 0
    }
}

/// Closed set of Windows memory priorities (`ProcessMemoryPriority`, 1 = Very Low .. 5 = Normal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum MemoryPriority {
    VeryLow = 1,
    Low = 2,
    Medium = 3,
    BelowNormal = 4,
    Normal = 5,
}

impl MemoryPriority {
    /// Converts a raw Win32 `MEMORY_PRIORITY_*` value into a validated enum variant.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::VeryLow),
            2 => Some(Self::Low),
            3 => Some(Self::Medium),
            4 => Some(Self::BelowNormal),
            5 => Some(Self::Normal),
            _ => None,
        }
    }

    /// Returns the Win32 `ULONG` representation.
    pub const fn to_raw(self) -> u32 {
        self as u32
    }
}

/// Closed set of Windows I/O priorities (`ProcessIoPriority` / `IO_PRIORITY_HINT`, 0..=3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u32)]
pub enum IoPriority {
    VeryLow = 0,
    Low = 1,
    #[default]
    Normal = 2,
    High = 3,
}

impl IoPriority {
    /// Converts a raw NT `IO_PRIORITY_HINT` value into a validated enum variant.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::VeryLow),
            1 => Some(Self::Low),
            2 => Some(Self::Normal),
            3 => Some(Self::High),
            _ => None,
        }
    }

    /// Returns the raw NT `ULONG` representation.
    pub const fn to_raw(self) -> u32 {
        self as u32
    }
}

/// Captured scheduling attributes for a single process (used for capture, compare, and restore).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessAttributes {
    pub priority: PriorityClass,
    pub qos: QosState,
    pub memory_priority: MemoryPriority,
    pub io_priority: IoPriority,
}

impl Default for ProcessAttributes {
    fn default() -> Self {
        Self {
            priority: PriorityClass::Normal,
            qos: QosState::SYSTEM_MANAGED,
            memory_priority: MemoryPriority::Normal,
            io_priority: IoPriority::Normal,
        }
    }
}

/// Per-attribute ownership bitmask for ledger slots (INV-11, §6.2).
///
/// Bit 0 = priority class (T3), Bit 1 = `QoS` (T2), Bit 2 = memory priority (T2),
/// Bit 3 = I/O priority (`NeuroReap` Tri-Plane I/O lane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AttributeMask(u8);

impl AttributeMask {
    pub const EMPTY: Self = Self(0);
    pub const PRIORITY: Self = Self(1 << 0);
    pub const QOS: Self = Self(1 << 1);
    pub const MEMORY: Self = Self(1 << 2);
    pub const IO_PRIORITY: Self = Self(1 << 3);
    pub const T2_LAYER: Self = Self((1 << 1) | (1 << 2));
    pub const T2_IO_LAYER: Self = Self((1 << 1) | (1 << 2) | (1 << 3));
    pub const WARM_RING_T2: Self = Self((1 << 1) | (1 << 3));
    pub const T3_LAYER: Self = Self(1 << 0);
    pub const ALL: Self = Self((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3));

    /// Constructs a mask from raw bits, rejecting any unknown upper bits.
    pub const fn from_bits_strict(bits: u8) -> Option<Self> {
        if (bits & !Self::ALL.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// Explicit exit-intent code written to the ledger header before a clean agent exit (F27, INV-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ExitIntent {
    /// No intentional exit: an agent exit with `None` is treated as a crash by the watchdog.
    #[default]
    None = 0,
    /// User selected Quit from the tray menu.
    UserQuit = 1,
    /// `hush stop`, `hush uninstall --restore`, or upgrade stop.
    StopOrUpgrade = 2,
    /// Windows logoff or shutdown (`WM_QUERYENDSESSION` / `WM_ENDSESSION`).
    EndSession = 3,
}

impl ExitIntent {
    /// Converts a raw `u32` from shared memory into a validated `ExitIntent`.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::UserQuit),
            2 => Some(Self::StopOrUpgrade),
            3 => Some(Self::EndSession),
            _ => None,
        }
    }

    pub const fn is_intentional(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Active operating mode of the Hush agent (§5.7, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum AgentMode {
    #[default]
    ObserveOnly = 0,
    Balanced = 1,
    BatterySaver = 2,
    Performance = 3,
    Paused = 4,
    SafeMode = 5,
}

impl AgentMode {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ObserveOnly),
            1 => Some(Self::Balanced),
            2 => Some(Self::BatterySaver),
            3 => Some(Self::Performance),
            4 => Some(Self::Paused),
            5 => Some(Self::SafeMode),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe-only",
            Self::Balanced => "balanced",
            Self::BatterySaver => "battery-saver",
            Self::Performance => "performance",
            Self::Paused => "paused",
            Self::SafeMode => "safe-mode",
        }
    }
}

/// Reason the agent entered safe mode (INV-14, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SafeModeReason {
    #[default]
    None = 0,
    CrashLoop = 1,
    SelfTestFailed = 2,
    HookMissThreshold = 3,
    RepeatedApiErrors = 4,
    AudioProbeFailures = 5,
    LedgerNameSquatting = 6,
    MemoryCeilingExceeded = 7,
    InvalidConfig = 8,
    WatchdogHandshakeTimeout = 9,
}

impl SafeModeReason {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::CrashLoop),
            2 => Some(Self::SelfTestFailed),
            3 => Some(Self::HookMissThreshold),
            4 => Some(Self::RepeatedApiErrors),
            5 => Some(Self::AudioProbeFailures),
            6 => Some(Self::LedgerNameSquatting),
            7 => Some(Self::MemoryCeilingExceeded),
            8 => Some(Self::InvalidConfig),
            9 => Some(Self::WatchdogHandshakeTimeout),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CrashLoop => "crash-loop breaker tripped (3 crashes in 10 min)",
            Self::SelfTestFailed => "startup API self-test failed",
            Self::HookMissThreshold => "foreground hook missed 3+ events in 10 min",
            Self::RepeatedApiErrors => "repeated unexpected OS API errors",
            Self::AudioProbeFailures => "audio probe failed or timed out 3+ times in 10 min",
            Self::LedgerNameSquatting => "shared ledger object already existed on fresh start",
            Self::MemoryCeilingExceeded => "agent private working set exceeded 6 MB ceiling",
            Self::InvalidConfig => "config.toml invalid with no last-known-good fallback",
            Self::WatchdogHandshakeTimeout => "watchdog did not signal Ready within 5 s",
        }
    }
}

/// Action recorded in the in-memory decision ring (§12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DecisionAction {
    #[default]
    ObservedForeground = 0,
    WouldDemote = 1,
    Demoted = 2,
    Restored = 3,
    HogRestrained = 4,
    Skipped = 5,
    SafeModeEntered = 6,
    ReconcileTick = 7,
    CleanShutdown = 8,
}

impl DecisionAction {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ObservedForeground),
            1 => Some(Self::WouldDemote),
            2 => Some(Self::Demoted),
            3 => Some(Self::Restored),
            4 => Some(Self::HogRestrained),
            5 => Some(Self::Skipped),
            6 => Some(Self::SafeModeEntered),
            7 => Some(Self::ReconcileTick),
            8 => Some(Self::CleanShutdown),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ObservedForeground => "foreground",
            Self::WouldDemote => "would-demote",
            Self::Demoted => "demoted",
            Self::Restored => "restored",
            Self::HogRestrained => "hog-restrained",
            Self::Skipped => "skipped",
            Self::SafeModeEntered => "safe-mode",
            Self::ReconcileTick => "reconcile",
            Self::CleanShutdown => "shutdown",
        }
    }
}

/// Reason code explaining a decision ring entry (`hush explain`, §12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DecisionReason {
    #[default]
    None = 0,
    ForegroundEvent = 1,
    ReconcileMismatch = 2,
    ExplicitChoiceByApp = 3,
    AudibleOrMedia = 4,
    FullscreenStandDown = 5,
    DenyListed = 6,
    HeadlessOutOfTree = 7,
    WorkInProgress = 8,
    GracePeriodElapsed = 9,
    UserQuit = 10,
    LedgerCapacityFull = 11,
    AccessDenied = 12,
    ProcessExited = 13,
    SafeModeActive = 14,
    CpuContentionHog = 15,
    ContentionCalm = 16,
}

impl DecisionReason {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::ForegroundEvent),
            2 => Some(Self::ReconcileMismatch),
            3 => Some(Self::ExplicitChoiceByApp),
            4 => Some(Self::AudibleOrMedia),
            5 => Some(Self::FullscreenStandDown),
            6 => Some(Self::DenyListed),
            7 => Some(Self::HeadlessOutOfTree),
            8 => Some(Self::WorkInProgress),
            9 => Some(Self::GracePeriodElapsed),
            10 => Some(Self::UserQuit),
            11 => Some(Self::LedgerCapacityFull),
            12 => Some(Self::AccessDenied),
            13 => Some(Self::ProcessExited),
            14 => Some(Self::SafeModeActive),
            15 => Some(Self::CpuContentionHog),
            16 => Some(Self::ContentionCalm),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ForegroundEvent => "foreground window changed",
            Self::ReconcileMismatch => "reconcile tick corrected state",
            Self::ExplicitChoiceByApp => "explicit QoS or priority set by app",
            Self::AudibleOrMedia => "process is audible or using media",
            Self::FullscreenStandDown => "fullscreen or game stand-down active",
            Self::DenyListed => "matched built-in or user deny-list",
            Self::HeadlessOutOfTree => "headless process outside window-owning tree",
            Self::WorkInProgress => "recent active work-in-progress job",
            Self::GracePeriodElapsed => "background grace period elapsed",
            Self::UserQuit => "intentional quit requested",
            Self::LedgerCapacityFull => "256-slot ledger capacity reached",
            Self::AccessDenied => "insufficient rights to open process",
            Self::ProcessExited => "process exited before action",
            Self::SafeModeActive => "agent is in safe mode (observe-only)",
            Self::CpuContentionHog => "sustained CPU hog during contention (T3)",
            Self::ContentionCalm => "system CPU contention calmed (T3 restore)",
        }
    }
}

/// Measured process memory counters for `hush doctor --mem` (M1, §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryStats {
    /// Committed private bytes (`PrivateUsage`).
    pub private_bytes: u64,
    /// Resident private working set (`Working Set - Private`), NOT shared working set.
    pub private_working_set_bytes: u64,
}

impl MemoryStats {
    /// Returns `true` if both metrics are within the hard CI ceilings (6 MB Private WS, 8 MB Private Bytes).
    pub const fn within_ceiling(self) -> bool {
        self.private_working_set_bytes <= CEILING_PRIVATE_WS_BYTES
            && self.private_bytes <= CEILING_PRIVATE_BYTES
    }

    /// Returns `true` if both metrics meet the strict steady-state targets (3 MB / 4 MB).
    pub const fn within_target(self) -> bool {
        self.private_working_set_bytes <= TARGET_PRIVATE_WS_BYTES
            && self.private_bytes <= TARGET_PRIVATE_BYTES
    }
}

/// Computes a deterministic 64-bit FNV-1a hash of an ASCII-lowercased string.
///
/// Used for privacy-safe image hashing in the decision ring and per-session object names.
pub fn fnv1a_64_lowercase(input: &str) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = OFFSET_BASIS;
    for byte in input.bytes() {
        let lowered = byte.to_ascii_lowercase();
        hash ^= u64::from(lowered);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}
