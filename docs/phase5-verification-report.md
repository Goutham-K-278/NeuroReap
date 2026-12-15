# Phase 5 Verification Report: Hog Governor (T3) & Tiered CPU Sampler (v0.5)

**Date:** 2026-12-14  
**Status:** Verified on Linux host + `x86_64-pc-windows-gnu` cross-compile; Windows live runtime benchmarks remain unexecuted in this Linux sandbox.

## 1. Scope Implemented
1. **Tiered CPU Sampler (`hush-core::sampler`, `hush-os::sampler`, `window.rs`):**
   - Zero timer (`KillTimer`) when display off, session locked, user idle > 5 min (`GetLastInputInfo`), or on RDP (`SM_REMOTESESSION`).
   - `Watch4s`: `SetCoalescableTimer` (4 s, 1 s tolerance) polling `GetSystemTimes()` only (~microseconds, zero process snapshots).
   - `Contention2s`: Escalates after 2 consecutive samples > 70% total CPU to 2 s process CPU sampling (`GetProcessTimes` with INV-3 creation-time verification); de-escalates and restores T3 after 10 s <= 70%.
2. **T3 Hog Governor Layered Over T2 (`hush-core::policy::evaluate_t3_eligibility`, `governor.rs`):**
   - Evaluates §5.4 eligibility (includes headless out-of-tree hogs per F30 and already T2-demoted processes per F26/M15; enforces F19 zero-handle Steps 1..3, foreground, audio INV-10, WIP, and user ignore).
   - Steps `PriorityClass` down one notch (`Normal` -> `BelowNormal`) after > 25% total CPU for >= 8 s, sharing the existing 256-slot `SharedLedger` (does nothing at capacity).
   - Restores ONLY `AttributeMask::T3_LAYER` on calm (preserving T2 `EcoQoS` + `MemoryPriority::Low` per F26/M14) and restores all layers synchronously on foreground promotion.
3. **Work-In-Progress (WIP) Exemption (§5.3):**
   - Merges 30 s rolling single-core CPU > 15% + foreground-within-10-min exemption into both T2 admission and T3 hog evaluation (overridden when on battery < 20%).

## 2. Verification Matrix
| Check | Result | Scope |
| :--- | :--- | :--- |
| `cargo fmt --all --check` | PASS | All workspace crates |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | Strict pedantic lints, zero warnings |
| `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS | Fault-injection build |
| `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS | Full Windows FFI (`sampler.rs`, `window.rs`, `main.rs`) |
| `cargo test --workspace --locked` | PASS (36/36) | 10 P1 + 8 P2 + 7 P3 + 7 P4 + 4 P5 tests |
| `cargo test --workspace --features hush-testkit/fault-injection` | PASS (37/37) | Includes C-01..C-03 crash injection |
| `cargo build --release --locked --bin hush` | PASS | Release binary (`opt-level = "z"`, `lto = "fat"`) |
| `python3 lab/test_s1_lab.py` | PASS (5/5) | S1 restore invariants |
| Zero-network grep (`std::net\|reqwest\|ureq\|hyper\|tokio`) | PASS (0 matches) | `crates/` |

## 3. Unverified on Windows (Run on Target Windows 10/11 Host)
Live Win32 CPU contention & long-job wall-time benchmark (§5.4: background encode/compile <= +10% wall time while foreground responsiveness improves) could not run in this Linux sandbox. Run on Windows:
```powershell
cargo build --release --locked --bin hush
.\target\release\hush.exe run
.\target\release\hush.exe status
```
