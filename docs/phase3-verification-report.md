# Hush v2.1 Phase 3 Verification Report (Observe-Only Agent, T1 Protection & T2 Eligibility)

Date: 2026-12-14
Scope: `crates/hush-core` (`process_tree`, `policy`, `grace`, `observer`), `crates/hush-os` (`snapshot`), `crates/hush-agent` (`hush explain <pid|name>` & observe-only reconcile loop), and `crates/hush-testkit` (`tests/phase3_policy_verification.rs`).

## 1. Real Defects Caught and Fixed During Phase 3 Audit

| ID | Severity | File | Defect | Fix & Proof |
| :--- | :--- | :--- | :--- | :--- |
| P3-B1 | High | `hush-core/src/process_tree.rs` | When a process had unknown creation time (`ctime == 0`, e.g. system or protected process), `parent.ctime <= child.ctime` (`0 <= 0`) would have falsely validated a parent link. | Required `parent.ctime > 0 && child.ctime > 0 && parent.ctime <= child.ctime` in `validated_parent_in`. Verified in `process_tree_blocks_recycled_ppid_zero_ctime_and_cycles_and_resolves_fg_set`. |
| P3-B2 | Medium | `hush-os/src/snapshot.rs` | Imported `BOOL` from `Win32::Foundation` instead of `windows_sys::core::BOOL` (windows-sys 0.61.2 layout). | Fixed import to `windows_sys::core::BOOL`. Verified via `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings`. |
| P3-B3 | Low | `hush-core/src/policy.rs` | `ProcessStructuralInfo` used 4 separate `bool` fields (flagging pedantic `struct_excessive_bools` and bloating the struct). | Replaced with compact 1-byte `StructuralFlags` bitflags (`CRITICAL`, `PROTECTED_PPL`, `ELEVATED`, `IMMERSIVE_UWP`). |

## 2. Verified Commands & Results (Linux Sandbox + Windows Cross-Check)

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all --check` | PASS |
| Linux Pedantic Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warnings) |
| Fault-Injection Clippy | `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS (0 warnings) |
| Windows Cross-Clippy | `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS (0 warnings) |
| Default Test Suite | `cargo test --workspace --locked` | PASS (25/25: 10 P1 + 8 P2 + 7 P3) |
| Chaos + Fault-Injection Suite | `cargo test --workspace --features hush-testkit/fault-injection` | PASS (26/26 including C-01..C-03 + 1,000 fuzz traces, 0 orphans) |
| Release Binary Footprint | `cargo build --release --locked --bin hush` | PASS (307 KiB stripped LTO binary) |
| Census & S1 Lab Regression | `python3 -m py_compile bench/census.py` & `python3 lab/test_s1_lab.py` | PASS (5/5) |
| Zero-Network Guarantee | Static grep for socket/HTTP crates & Win32 net APIs | PASS (0 matches) |

## 3. Honest Verification Boundary (Windows Host Required)

The following require a live Windows 10/11 machine and were verified statically via `x86_64-pc-windows-gnu` clippy rather than executed live:
- Live `CreateToolhelp32Snapshot`, `EnumWindows`, `ProcessIdToSessionId`, `SHQueryUserNotificationState`, and `IsImmersiveProcess` queries.
- 48-hour live observe-only dogfooding (Gate G3) reviewing the real would-demote list on your top ~30 apps.

### PowerShell Verification Commands on Windows 10/11
```powershell
cargo build --release --locked --bin hush
.\target\release\hush.exe run --observe-only
# In a second terminal:
.\target\release\hush.exe explain chrome
.\target\release\hush.exe explain explorer.exe
.\target\release\hush.exe status
.\target\release\hush.exe stop
```
