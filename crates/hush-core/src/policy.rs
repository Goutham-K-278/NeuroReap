//! Full 10-step default-deny eligibility ladder (§5.2) and zero-allocation built-in deny-list.
//!
//! Security & safety guarantees:
//! - Cheap checks first, handle last (F19): Steps 1 to 4 run strictly on snapshot data with
//!   ZERO OS handle opens, guaranteeing anti-cheat and protected processes are never touched.
//! - F30: Headless out-of-tree processes are never T2 candidates.
//! - F23 / F26: Step 6 ownership-aware explicit-choice check consults `SharedLedger` per attribute.
//! - INV-10: Audio probe failure counts as audible (fails safe: blocks T2 demotion).

use std::collections::BTreeSet;

use crate::ledger::{LedgerSlot, SharedLedger};
use crate::os_api::OsError;
use crate::process_tree::{ProcessSnapshotEntry, ProcessTable};
use crate::types::{AttributeMask, Pid, PriorityClass, ProcessAttributes, ProcessIdentity};

/// Built-in T0 never-touch deny-list (§5.2 Step 3).
///
/// MUST remain strictly sorted in ASCII lowercase so `is_builtin_denied` runs in O(log N)
/// with zero heap allocations. Verified by unit tests.
pub const BUILTIN_DENY_LIST: &[&str] = &[
    "anydesk.exe",
    "applicationframehost.exe",
    "audiodg.exe",
    "bedaisy.exe",
    "beservice.exe",
    "conhost.exe",
    "csrss.exe",
    "ctfmon.exe",
    "dwm.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "epicgameslauncher.exe",
    "equalizerapo.exe",
    "explorer.exe",
    "faceitclient.exe",
    "fontdrvhost.exe",
    "hush",
    "hush.exe",
    "lsass.exe",
    "magnify.exe",
    "mpdefendercoreservice.exe",
    "msmpeng.exe",
    "mstsc.exe",
    "narrator.exe",
    "nissrv.exe",
    "nvda.exe",
    "obs64.exe",
    "openvpn.exe",
    "osk.exe",
    "riotclientservices.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "securityhealthservice.exe",
    "services.exe",
    "shellexperiencehost.exe",
    "sihost.exe",
    "smartscreen.exe",
    "smss.exe",
    "startmenuexperiencehost.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "svchost.exe",
    "tailscaled.exe",
    "taskhostw.exe",
    "teamviewer.exe",
    "textinputhost.exe",
    "vgc.exe",
    "vgtray.exe",
    "voicemeeter.exe",
    "voicemeeterpro.exe",
    "wininit.exe",
    "winlogon.exe",
    "wireguard.exe",
];

/// Returns `true` if `image_name` (case-insensitive) is on the built-in T0 deny-list.
pub fn is_builtin_denied(image_name: &str) -> bool {
    let lower = image_name.to_ascii_lowercase();
    BUILTIN_DENY_LIST.binary_search(&lower.as_str()).is_ok()
}

/// System-wide stand-down flags checked at §5.2 Step 1 before inspecting any process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemStandDown {
    pub fullscreen_or_d3d: bool,
    pub presentation_mode: bool,
    pub paused: bool,
}

impl SystemStandDown {
    pub const fn is_active(self) -> bool {
        self.fullscreen_or_d3d || self.presentation_mode || self.paused
    }
}

/// Bitflags for handle-backed structural protections queried at §5.2 Step 5 (F19).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuralFlags(u8);

impl StructuralFlags {
    pub const NONE: Self = Self(0);
    pub const CRITICAL: Self = Self(1 << 0);
    pub const PROTECTED_PPL: Self = Self(1 << 1);
    pub const ELEVATED: Self = Self(1 << 2);
    pub const IMMERSIVE_UWP: Self = Self(1 << 3);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Handle-backed structural properties queried ONLY AFTER Steps 1 to 4 pass (F19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessStructuralInfo {
    pub flags: StructuralFlags,
    pub attributes: ProcessAttributes,
}

/// Context passed into the 10-step §5.2 eligibility evaluator.
#[derive(Debug, Clone)]
pub struct EligibilityContext {
    pub agent_session_id: u32,
    pub agent_is_elevated: bool,
    pub stand_down: SystemStandDown,
    pub foreground_set: BTreeSet<Pid>,
    /// PIDs currently producing active audio (or using mic/camera).
    pub audible_pids: BTreeSet<Pid>,
    /// INV-10: If the audio probe failed or timed out, ALL processes count as audible.
    pub audio_probe_failed: bool,
    /// PIDs currently exempt under the work-in-progress rule (§5.3).
    pub wip_exempt_pids: BTreeSet<Pid>,
    /// Lowercase executable names ignored by the user (`config.toml` ignore list).
    pub user_ignore_names: BTreeSet<String>,
    /// Explicit opt-in required to override T0 safety rules (§5.2 Step 10).
    pub i_know_what_i_am_doing: bool,
}

/// Exact step and reason a process was denied by the §5.2 ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// Step 1: System stand-down (fullscreen/D3D, presentation mode, or paused).
    Step1SystemStandDown,
    /// Step 2: Session 0, different session, or different user/service.
    Step2SessionOrUser,
    /// Step 3: On built-in T0 deny-list (shell, AV, anti-cheat, input, audio, or Hush itself).
    Step3BuiltinDenyList,
    /// Step 4: Headless process outside any visible top-level window tree (F30).
    Step4NotT2WindowTree,
    /// Step 5: Structural protection (critical, PPL, elevated, UWP/immersive, or handle error).
    Step5StructuralProtection,
    /// Step 6: Explicit choice (`HighQoS`, raised priority, or foreign-controlled `QoS`).
    Step6ExplicitChoice,
    /// Step 7: Member of the active foreground set.
    Step7ForegroundSet,
    /// Step 8: Actively playing audio (or audio probe failed, INV-10).
    Step8AudibleOrProbeFailed,
    /// Step 9: Work-in-progress exemption (§5.3).
    Step9WorkInProgress,
    /// Step 10: Matched user's `ignore` list.
    Step10UserIgnore,
}

impl DenyReason {
    /// Returns the §5.2 ladder step number (1..=10).
    pub const fn step_number(self) -> u8 {
        match self {
            Self::Step1SystemStandDown => 1,
            Self::Step2SessionOrUser => 2,
            Self::Step3BuiltinDenyList => 3,
            Self::Step4NotT2WindowTree => 4,
            Self::Step5StructuralProtection => 5,
            Self::Step6ExplicitChoice => 6,
            Self::Step7ForegroundSet => 7,
            Self::Step8AudibleOrProbeFailed => 8,
            Self::Step9WorkInProgress => 9,
            Self::Step10UserIgnore => 10,
        }
    }

    /// Human-readable explanation printed by `hush explain <pid|name>`.
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::Step1SystemStandDown => {
                "Step 1: System stand-down active (fullscreen/D3D, presentation mode, or paused)"
            }
            Self::Step2SessionOrUser => {
                "Step 2: Different user, different session, or Session 0 service"
            }
            Self::Step3BuiltinDenyList => {
                "Step 3: Built-in T0 deny-list (shell, input, security, anti-cheat, audio, or Hush)"
            }
            Self::Step4NotT2WindowTree => {
                "Step 4: Headless process outside any visible top-level window tree (F30)"
            }
            Self::Step5StructuralProtection => {
                "Step 5: Critical, protected (PPL), elevated, UWP/immersive, or inaccessible handle"
            }
            Self::Step6ExplicitChoice => {
                "Step 6: Explicit priority or QoS choice owned by app or user (not default/Hush)"
            }
            Self::Step7ForegroundSet => "Step 7: Active foreground process or foreground tree/job",
            Self::Step8AudibleOrProbeFailed => {
                "Step 8: Playing audio or audio probe unavailable (INV-10 fail-safe)"
            }
            Self::Step9WorkInProgress => {
                "Step 9: Recent foreground work-in-progress job (>15% CPU in 30s)"
            }
            Self::Step10UserIgnore => "Step 10: Matched user ignore rule",
        }
    }
}

/// Final verdict returned by the §5.2 eligibility ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EligibilityVerdict {
    /// Process passed all 10 checks and is eligible for T2 (`EcoQoS` + `MemoryPriority::Low`).
    EligibleT2,
    /// Process was denied at the specified step (first "no" stops evaluation).
    Denied(DenyReason),
}

/// Evaluates §5.2 Steps 1 to 10 for T2 background demotion in strict "cheap first, handle last" order.
///
/// The `inspect_structural` closure is NEVER called if Steps 1 to 4 deny the process (F19).
pub fn evaluate_t2_eligibility<F>(
    entry: &ProcessSnapshotEntry,
    table: &ProcessTable,
    ctx: &EligibilityContext,
    ledger: &SharedLedger,
    inspect_structural: F,
) -> EligibilityVerdict
where
    F: FnOnce(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
{
    // Step 1: System-level stand-down (no handle).
    if ctx.stand_down.is_active() {
        return EligibilityVerdict::Denied(DenyReason::Step1SystemStandDown);
    }

    // Step 2: Session and user ownership (no handle).
    if entry.session_id == 0 || entry.session_id != ctx.agent_session_id || !entry.is_same_user {
        return EligibilityVerdict::Denied(DenyReason::Step2SessionOrUser);
    }

    // Step 3: Name deny-list (no handle, F19).
    if is_builtin_denied(&entry.image_name) && !ctx.i_know_what_i_am_doing {
        return EligibilityVerdict::Denied(DenyReason::Step3BuiltinDenyList);
    }

    // Step 4: T2 population rule (visible top-level window or validated descendant, F30, no handle).
    if !table.is_t2_population(entry.identity.pid) {
        return EligibilityVerdict::Denied(DenyReason::Step4NotT2WindowTree);
    }

    // Step 5: Structural check (ONLY NOW open a limited process handle).
    let Ok(structural) = inspect_structural(entry.identity) else {
        return EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection);
    };
    if structural.flags.contains(StructuralFlags::CRITICAL)
        || structural.flags.contains(StructuralFlags::PROTECTED_PPL)
        || structural.flags.contains(StructuralFlags::IMMERSIVE_UWP)
        || (structural.flags.contains(StructuralFlags::ELEVATED) && !ctx.agent_is_elevated)
    {
        return EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection);
    }

    // Step 6: Per-attribute explicit-choice rule (F23, F26).
    // T2 requires QoS control clear (or owned by Hush) AND priority Normal (or owned by Hush).
    if !passes_explicit_choice_rule(entry.identity, structural.attributes, ledger) {
        return EligibilityVerdict::Denied(DenyReason::Step6ExplicitChoice);
    }

    // Step 7: Not in foreground set.
    if ctx.foreground_set.contains(&entry.identity.pid) {
        return EligibilityVerdict::Denied(DenyReason::Step7ForegroundSet);
    }

    // Step 8: Not audible (INV-10: probe failure counts as audible).
    if ctx.audio_probe_failed || ctx.audible_pids.contains(&entry.identity.pid) {
        return EligibilityVerdict::Denied(DenyReason::Step8AudibleOrProbeFailed);
    }

    // Step 9: Not work-in-progress (§5.3).
    if ctx.wip_exempt_pids.contains(&entry.identity.pid) {
        return EligibilityVerdict::Denied(DenyReason::Step9WorkInProgress);
    }

    // Step 10: Not on user's ignore list.
    let lower_name = entry.image_name.to_ascii_lowercase();
    if ctx.user_ignore_names.contains(&lower_name) {
        return EligibilityVerdict::Denied(DenyReason::Step10UserIgnore);
    }

    EligibilityVerdict::EligibleT2
}

/// Checks §5.2 Step 6 (ownership-aware explicit-choice rule, F23 & F26).
///
/// Both `QoS` and `PriorityClass` must be either at their OS default (`is_system_managed` / `Normal`)
/// OR currently owned by Hush in `SharedLedger` (meaning the ledger tracks that attribute and the
/// live value still matches what Hush applied).
pub fn passes_explicit_choice_rule(
    identity: ProcessIdentity,
    attrs: ProcessAttributes,
    ledger: &SharedLedger,
) -> bool {
    let slot_snap = ledger
        .find_slot(identity)
        .and_then(|idx| ledger.slots.get(idx))
        .and_then(LedgerSlot::read_snapshot);

    let qos_owned_by_hush = slot_snap.as_ref().is_some_and(|snap| {
        snap.mask.contains(AttributeMask::QOS)
            && attrs.qos.normalized_execution_speed()
                == snap.qos_applied.normalized_execution_speed()
    });
    let qos_ok = attrs.qos.is_system_managed() || qos_owned_by_hush;

    let prio_owned_by_hush = slot_snap.as_ref().is_some_and(|snap| {
        snap.mask.contains(AttributeMask::PRIORITY) && snap.prio_applied == Some(attrs.priority)
    });
    let prio_ok = attrs.priority == PriorityClass::Normal || prio_owned_by_hush;

    qos_ok && prio_ok
}

/// Final verdict returned by the §5.4 T3 hog eligibility ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum T3EligibilityVerdict {
    /// Process passed T3 checks and is eligible for one-step `BelowNormal` priority restraint.
    EligibleT3,
    /// Process was denied at the specified step.
    Denied(DenyReason),
}

/// Evaluates §5.4 hog-governor eligibility (layered over T2, including headless processes).
///
/// Differences from `evaluate_t2_eligibility`:
/// - Skips Step 4 (`T2 population` window-tree check) so headless background hogs can be restrained
///   under CPU contention (F30, §5.4).
/// - Uses ownership-aware Step 6 (`passes_explicit_choice_rule`, F26) so processes already T2-demoted
///   by Hush (`EcoQoS` owned in ledger) remain eligible for T3 priority restraint.
/// - Still enforces F19 (zero OS handle opens on Steps 1..3), Step 5, Step 7, Step 8 (audio),
///   Step 9 (WIP exemption), and Step 10 (user ignore).
pub fn evaluate_t3_eligibility<F>(
    entry: &ProcessSnapshotEntry,
    ctx: &EligibilityContext,
    ledger: &SharedLedger,
    inspect_structural: F,
) -> T3EligibilityVerdict
where
    F: FnOnce(ProcessIdentity) -> Result<ProcessStructuralInfo, OsError>,
{
    if ctx.stand_down.is_active() {
        return T3EligibilityVerdict::Denied(DenyReason::Step1SystemStandDown);
    }

    if entry.session_id == 0 || entry.session_id != ctx.agent_session_id || !entry.is_same_user {
        return T3EligibilityVerdict::Denied(DenyReason::Step2SessionOrUser);
    }

    if is_builtin_denied(&entry.image_name) && !ctx.i_know_what_i_am_doing {
        return T3EligibilityVerdict::Denied(DenyReason::Step3BuiltinDenyList);
    }

    let Ok(structural) = inspect_structural(entry.identity) else {
        return T3EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection);
    };
    if structural.flags.contains(StructuralFlags::CRITICAL)
        || structural.flags.contains(StructuralFlags::PROTECTED_PPL)
        || structural.flags.contains(StructuralFlags::IMMERSIVE_UWP)
        || (structural.flags.contains(StructuralFlags::ELEVATED) && !ctx.agent_is_elevated)
    {
        return T3EligibilityVerdict::Denied(DenyReason::Step5StructuralProtection);
    }

    if !passes_explicit_choice_rule(entry.identity, structural.attributes, ledger) {
        return T3EligibilityVerdict::Denied(DenyReason::Step6ExplicitChoice);
    }

    if ctx.foreground_set.contains(&entry.identity.pid) {
        return T3EligibilityVerdict::Denied(DenyReason::Step7ForegroundSet);
    }

    if ctx.audio_probe_failed || ctx.audible_pids.contains(&entry.identity.pid) {
        return T3EligibilityVerdict::Denied(DenyReason::Step8AudibleOrProbeFailed);
    }

    if ctx.wip_exempt_pids.contains(&entry.identity.pid) {
        return T3EligibilityVerdict::Denied(DenyReason::Step9WorkInProgress);
    }

    let lower_name = entry.image_name.to_ascii_lowercase();
    if ctx.user_ignore_names.contains(&lower_name) {
        return T3EligibilityVerdict::Denied(DenyReason::Step10UserIgnore);
    }

    T3EligibilityVerdict::EligibleT3
}
