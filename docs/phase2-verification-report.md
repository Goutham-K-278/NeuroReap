# Hush v2.1 Phase 2 Verification Report (Safety Core First)

Date: 2026-12-14
Scope: `crates/hush-core` (`ledger`, `actuator`, `checkpoint`, `supervisor`, `audit`), `crates/hush-os` (`MappedLedgerRegion`, `wait_for_process_exit`, `spawn_self_role`), `crates/hush-agent` (real watchdog, ledger mapping, startup checkpoint reconcile, `reset-safe-mode`), `bench/census.py`, and `crates/hush-testkit` (Phase 2 chaos & 1,000-trace fuzz suite).

## 1. Real Defects Caught and Fixed During Phase 2 Audit

| ID | Severity | File | Defect | Fix & Proof |
| :--- | :--- | :--- | :--- | :--- |
| P2-B1 | Critical | `hush-core/src/ledger.rs` | Calling `record_write_ahead` a second time on an already-demoted attribute overwrote `*_orig` with the demoted value, permanently losing the true original (caught by 1,000-trace fuzzer on Trace 11). | Preserve `*_orig` whenever `prev_mask` already tracks the attribute and `orig == prev_applied`; update `*_orig` only if a foreign program changed the attribute in the meantime. Verified across 1,000 randomized traces (0 orphans). |
| P2-B2 | Critical | `hush-core/src/checkpoint.rs` | `SLOT_BYTES` was `52` while `encode_checkpoint` serialized `48` bytes per slot, causing every non-empty checkpoint to fail decode with payload length mismatch. | Fixed `SLOT_BYTES = 48`. Verified in `c05_c14_double_fault_checkpoint_roundtrip_and_corruption_rejection` and 1,000-trace fuzzing. |
| P2-B3 | High | `hush-core/src/actuator.rs` | Mid-group OS failure in `apply_t2_group` rolled back only the failing sibling, leaving earlier siblings demoted. | Added `rollback_t2_slots` to restore every previously-applied sibling on real OS/ledger errors while keeping raw crash state for `FaultInjector::InjectedCrash`. Verified in `inv12_m11_m16_atomic_group_admission_256_boundary_and_mid_group_rollback`. |
| P2-B4 | High | `hush-agent/src/main.rs` | Holding `MappedLedgerRegion` open while respawning `hush run` would trigger `ERROR_ALREADY_EXISTS` (false-positive F42 squatting safe mode) in the new agent. | Persist CRC32 checkpoint and explicitly `drop(mapped_ledger)` before backoff sleep and `spawn_self_role`. Verified via Windows cross-clippy review. |
| P2-B5 | Medium | `hush-core/src/ledger.rs` | Corrupted slot with `PRIORITY` or `MEMORY` bit set but missing discriminant silently skipped `error_count`. | Extracted `replay_optional_attr` returning `AttrReplayOutcome::Error` cleanly. Verified under pedantic clippy and replay tests. |

## 2. Verified Commands & Results (Linux Sandbox + Windows Cross-Check)

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all --check` | PASS |
| Linux Pedantic Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warnings) |
| Fault-Injection Clippy | `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS (0 warnings) |
| Windows Cross-Clippy | `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS (0 warnings) |
| Default Test Suite | `cargo test --workspace --locked` | PASS (18/18: 10 Phase 1 + 8 Phase 2) |
| Chaos + Fault-Injection Suite | `cargo test --workspace --features hush-testkit/fault-injection` | PASS (19/19 including C-01/C-02/C-03 + 1,000 fuzz traces, 0 orphans) |
| Release Binary Footprint | `cargo build --release --locked --bin hush` | PASS (307 KiB stripped LTO binary) |
| Census Tool Verification | `python3 -m py_compile bench/census.py` + `diff` test | PASS (0-drift, recycled-PID, and drift-fail exit 1 verified) |
| S1 Lab Regression | `python3 lab/test_s1_lab.py` | PASS (5/5) |
| Zero-Network Guarantee | Static grep for socket/HTTP crates & Win32 net APIs | PASS (0 matches) |

## 3. Honest Verification Boundary (Windows Host Required)

The following require a live Windows 10/11 machine and were verified statically via `x86_64-pc-windows-gnu` clippy rather than executed live:
- Live `TerminateProcess` crash recovery between real `hush.exe run` and `hush.exe watch` processes.
- Live `bench/census.py snapshot` against real Win32 processes (`CreateToolhelp32Snapshot`, `GetProcessInformation`).
- Live `%LOCALAPPDATA%\Hush\ledger.ckpt` double-fault recovery and `hush.exe reset-safe-mode`.

### PowerShell Verification Commands on Windows 10/11
```powershell
cargo build --release --locked --bin hush
python bench/census.py snapshot --out before.json
.\target\release\hush.exe doctor --mem
.\target\release\hush.exe run --observe-only
# In a second terminal:
.\target\release\hush.exe status
.\target\release\hush.exe stop
python bench/census.py snapshot --out after.json
python bench/census.py diff --before before.json --after after.json
```
