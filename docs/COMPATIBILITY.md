# Hush v2.1 Compatibility & Built-In Deny-List (§10.6)

## 1. Platform & Build Compatibility

| Target / Environment | Status | Notes |
|---|---|---|
| **Windows 11 / Windows 10 (22H2+)** (`x86_64`) | Primary Target (Win32 APIs verified via `x86_64-pc-windows-gnu` clippy) | Supports `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` (`EcoQoS`), `MEMORY_PRIORITY_LOW`, `SetWinEventHook`, `SetCoalescableTimer`, `SHQueryUserNotificationState`, and out-of-process WASAPI COM audio probe. |
| **Linux Host (CI / Unit / Integration Sandbox)** | Verified (41/41 default tests, 42/42 fault-injection tests) | Exercises `hush-core` state machines, `FakeOsApi` deterministic kernel simulation, CLI subcommands (`bench`, `audit`, `bundle`), and `lab/test_s1_lab.py`. |
| **Remote Desktop (RDP)** | Supported (Auto-Suspended Sampler) | `CpuSampler` automatically suspends periodic CPU polling when `GetSystemMetrics(SM_REMOTESESSION) != 0`. |

## 2. Built-In T0 Deny-List Categories (`hush-core::policy::BUILTIN_DENY_LIST`)

All built-in deny-list entries are strictly lowercase, lexicographically sorted for `O(log N)` binary search, and checked **before** opening any OS process handle (`F19`).

| Category | Examples | Reason |
|---|---|---|
| **Windows Core & Session** | `csrss.exe`, `dwm.exe`, `lsass.exe`, `services.exe`, `smss.exe`, `svchost.exe`, `wininit.exe`, `winlogon.exe` | System stability and desktop compositor (`T0`). |
| **Audio & Media Engines** | `audiodg.exe`, `voicemeeter.exe`, `obs64.exe` | Prevents audio crackle or stream frame drops. |
| **Security & Anti-Cheat** | `msmpeng.exe`, `vgtray.exe`, `easyanticheat.exe`, `beservice.exe` | Avoids false tamper alerts and kernel-driver conflicts. |
| **Input, Shell & Accessibility** | `explorer.exe`, `searchhost.exe`, `sihost.exe`, `startmenuexperiencehost.exe`, `textinputhost.exe`, `nvda.exe` | Preserves instant shell, IME, and screen-reader responsiveness. |
| **Virtualization & Dev Tooling** | `vmmem`, `wsl.exe`, `dockerd.exe`, `devenv.exe` | Prevents stalling guest VMs or active build servers. |
| **Hush Self-Protection** | `hush.exe`, `hush` | Prevents self-throttling. |

## 3. Known Edge Cases & Mitigations

- **UWP / Packaged Apps:** Handled via `IsImmersiveProcess` and `ApplicationFrameHost.exe` child resolution in `hush-os::snapshot`.
- **Elevated (Administrator) Processes:** Non-elevated Hush skips elevated targets at Step 2 (`PrivilegeMismatch`) without opening `PROCESS_SET_INFORMATION` handles.
- **Games & Fullscreen Presentations:** Automatically triggers `StandDown` via `SHQueryUserNotificationState`, restoring all throttled slots immediately (`INV-11`).
- **Active Compiles / Renders in Background:** Protected by the 30-second rolling single-core Work-In-Progress (`WIP`) heuristic (`>= 15%` CPU) when battery is above 20% (`§5.3`).
