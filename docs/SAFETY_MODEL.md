# Hush v2.1 Safety Model

This document defines the safety architecture, invariant catalog (`INV-1` through `INV-14`), priority-tier boundaries (`T0` through `T3`), and crash-recovery mechanisms implemented in Hush v2.1.

## 1. Core Design Principle

Hush is a **non-destructive, fully reversible** user-mode Windows resource governor. It never terminates processes, never injects DLLs, never installs kernel drivers, and never writes permanent OS settings outside its own per-user `%LOCALAPPDATA%\Hush\` data directory and optional `HKCU\...\Run\Hush` autostart entry.

## 2. Process Tiers (`T0` - `T3`)

| Tier | Description | Hush Action |
|---|---|---|
| **T0** | Critical OS, security, audio, input, accessibility, anti-cheat, virtualization, and Hush itself | **Hard Deny.** Zero handles opened (`F19` cheap checks first); never modified. |
| **T1** | Active foreground window tree, audible media/calls, Work-in-Progress (WIP) tasks, and user-pinned `ignore` rules | **Exempt / Immediate Restore.** Foreground promotion runs synchronously on focus change. |
| **T2** | Idle background GUI apps (and their sibling/child group) past adaptive grace period | **Demote:** `EcoQoS` (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`) + `MemoryPriority::Low` (`MEMORY_PRIORITY_LOW`). |
| **T3** | Sustained CPU hogs (`> 25%` total CPU for `>= 8 s`) during system contention (`> 70%` CPU for 2 consecutive samples) | **Restrain:** `PriorityClass::BelowNormal`, layered over T2 if already demoted (`F26`/`M14`). Restored independently when contention calms. |

## 3. Safety Invariants (`INV-1` - `INV-14`)

- **INV-1 (Write-Ahead Ledger):** Before mutating any process attribute, `hush-core::ledger::SharedLedger` records the target `(pid, ctime)`, `original` attributes, `applied` attributes, and `attribute_mask` in a 256-slot (16,448 B) shared-memory table using per-slot seqlock sequence numbers.
- **INV-2 (Per-Attribute Compare-Before-Restore / VE-001):** On restore, Hush re-reads live OS attributes. If a specific attribute was modified externally by another tool or the app itself (`live != applied`), Hush leaves that attribute untouched and restores only attributes it still owns.
- **INV-3 (PID Reuse Protection):** Every process handle opened in `hush-os` verifies `GetProcessTimes` creation time (`ctime`) against the expected `CreationTime` before any read or write. Mismatches return `OsError::PidReused` and abort immediately.
- **INV-4 (Foreground Promotion First):** `EVENT_SYSTEM_FOREGROUND` restores the newly focused process and its entire tree synchronously before any background evaluation runs.
- **INV-5 (Atomic Clean Exit & Pause):** `hush stop`, `hush pause`, tray `Quit`, and `Restore All Now` restore all ledger slots cleanly before exiting or entering `Paused` state.
- **INV-6 (Watchdog Ownership):** The `watch` supervisor waits on the `agent` process handle (`WaitForSingleObject`). On unexpected agent exit, the watchdog maps the shared-memory ledger + double-fault checkpoint and restores every tracked process.
- **INV-7 (Bounded Self-Footprint):** Agent private working set is monitored against `[budget].private_ws_ceiling_mb` (default 6 MB). Exceeding the ceiling triggers `SafeMode::MemoryCeiling`, restores all tracked processes, and halts throttling.
- **INV-8 (Hard Capacity Caps):** Ledger is fixed at 256 slots; `CpuSampler` history is capped at 512 processes; `config.toml` is capped at 64 KiB and 128 `[[rule]]` entries; `orphan_audit.tsv` is capped at 10 MB.
- **INV-9 (Zero-Dependency Policy):** Only `windows-sys = "=0.61.2"` is linked. Zero `serde`, zero `regex`, zero async runtime, and zero networking primitives exist anywhere in the workspace.
- **INV-10 (Audio Probe Fail-Safe):** Audio detection runs out-of-process (`hush probe-audio`) with a hard 250 ms kill timeout. If a probe fails or times out, Hush skips demotion for that cycle; 3 failures in 10 minutes trip `SafeMode::AudioProbeFailures` and restore all throttled processes.
- **INV-11 (Full-Screen / Presentation Stand-Down):** When `SHQueryUserNotificationState` reports fullscreen D3D, presentation mode, or quiet time, Hush immediately restores all throttled processes and stands down.
- **INV-12 (Atomic T2 Sibling Group Admission):** Admitting a background GUI app and its siblings/children is all-or-nothing. If any member fails or capacity is reached mid-group, already-applied group members roll back immediately (`M11`/`M16`).
- **INV-13 (Clean vs. Crash Exit Distinction):** Intentional exits set an explicit `IntentionalExit` flag in shared status memory so the watchdog never treats `hush stop` as a crash.
- **INV-14 (Crash-Loop Circuit Breaker):** 3 unexpected agent crashes within 10 minutes trip persistent 24-hour `SafeMode` (`safe_mode_until_ms`), preventing crash-restart loops until `hush reset-safe-mode` or cooldown expiry.

## 4. Double-Fault & Config Recovery

- **Ledger Checkpoint (`ledger.ckpt`):** Every ledger mutation persists an atomic temp-file + rename snapshot protected by IEEE 802.3 CRC32 (`checkpoint.rs`). If both `agent` and `watch` die simultaneously (for example, power loss or forced termination), the next startup recovers and cleans up tracked entries and logs any unrecoverable drift to `orphan_audit.tsv`.
- **Config LKG (`config.lkg.toml`):** Valid `config.toml` loads write an atomic canonical snapshot to `config.lkg.toml`. Corrupt or future-schema edits to `config.toml` automatically fall back to `LastKnownGood`, or to built-in defaults if both are invalid.
