# Phase 4 Verification Report: Active T2 Throttler MVP (v0.1)

**Date:** 2026-12-14  
**Status:** Verified on Linux host + `x86_64-pc-windows-gnu` cross-compile; Windows live runtime checks remain unexecuted in this Linux sandbox.

## 1. Scope Implemented
1. **Active T2 Throttler (`hush-core::governor::GovernorEngine`):**
   - Synchronous foreground promotion (`on_foreground_changed`): restores the entire validated foreground window tree immediately on focus change.
   - Grace-gated T2 sibling group admission (`EcoQoS` + `MemoryPriority::Low`) via `apply_t2_group` and `SharedLedger`.
   - Fullscreen/D3D/presentation stand-down auto-restore (`replay_all` immediately on active stand-down).
   - M1 memory ceiling enforcement (`SafeModeReason::MemoryCeilingExceeded` + immediate restore of all slots).
   - `pause`, `resume`, `restore_all_now`, and `prepare_clean_exit` lifecycle transitions.
   - `AudioProbe` trait with 30 s display-on / 60 s display-off guard cadence, INV-10 fail-safe (failures/timeouts block demotion), and §6.4 3-failures-in-10-min `SafeModeReason::AudioProbeFailures` breaker.
2. **Out-of-Process WASAPI Probe (`hush-os::audio`):**
   - `hush probe-audio` isolates `ole32`/`mmdevapi` COM inside a short-lived worker so `hush run` stays within the M1 3 MB / 4 MB memory budget.
   - `Win32AudioProbe` enforces a 250 ms hard kill timeout (`child.kill()` + `child.wait()`).
3. **Tray, IPC, Install/Uninstall & Bounded Stop (`hush-os::window`, `install.rs`, `process.rs`, `hush-agent`):**
   - Added `Pause / Resume` and `Restore All Now` tray menu items and `CmdPause` / `CmdResume` named events.
   - Added `hush install` and `hush uninstall [--restore]` for per-user `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Hush` (never deletes user config).
   - Added `wait_for_process_exit_timeout(..., 5_000)` for F27 non-hanging `hush stop`.

## 2. Adversarial Audit & Bugs Fixed During Phase 4
- **Redundant Audio Probe on Already-Demoted Groups:** `phase4_throttler_verification::display_off_immediate_grace_and_60s_guard_probe_cadence` caught that `admit_background_roots` invoked `run_audio_probe` on every tick even when every process in a background group already held `AttributeMask::T2_LAYER`. Fixed by filtering for unthrottled pending processes before triggering an admission audio probe.
- **Unbounded Wait in `hush stop` (F27):** `wait_for_process_exit` used `INFINITE`; added `wait_for_process_exit_timeout(pid, 5_000)` so `hush stop` and `hush uninstall --restore` never hang if a process stalls.
- **HRTB Trait Method Pointers in `window.rs`:** Replaced `with_handler(EventHandler::...)` with closures `with_handler(|h| h.<method>())` to satisfy `for<'a> FnOnce(&'a mut dyn EventHandler)`.

## 3. Verification Matrix
| Check | Result | Scope |
| :--- | :--- | :--- |
| `cargo fmt --all --check` | PASS | All workspace crates |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | Strict pedantic lints, zero warnings |
| `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS | Fault-injection build |
| `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS | Full Windows FFI (`audio.rs`, `install.rs`, `window.rs`, `process.rs`, `main.rs`) |
| `cargo test --workspace --locked` | PASS (32/32) | 10 P1 + 8 P2 + 7 P3 + 7 P4 tests |
| `cargo test --workspace --features hush-testkit/fault-injection` | PASS (33/33) | Includes C-01..C-03 crash injection |
| `cargo build --release --locked --bin hush` | PASS (307 KB) | Zero-bloat release binary |
| `python3 lab/test_s1_lab.py` | PASS (5/5) | S1 restore invariants |
| Zero-network grep (`std::net\|reqwest\|ureq\|hyper\|tokio`) | PASS (0 matches) | `crates/` |

## 4. Unverified on Windows (Run on Target Windows 10/11 Host)
Live Win32 execution (`probe-audio` COM vtables, `SetProcessInformation(ProcessPowerThrottling)`, `HKCU\...\Run` registry write/delete, tray menu, and M1 working-set check) could not run in this Linux sandbox. Run on Windows:
```powershell
cargo build --release --locked --bin hush
.\target\release\hush.exe doctor --mem
.\target\release\hush.exe probe-audio
.\target\release\hush.exe run
.\target\release\hush.exe status
.\target\release\hush.exe pause
.\target\release\hush.exe resume
.\target\release\hush.exe stop
.\target\release\hush.exe install
.\target\release\hush.exe uninstall --restore
```
