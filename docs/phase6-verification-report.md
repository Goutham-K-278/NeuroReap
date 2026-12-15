# Phase 6 Verification Report (Hardening, Release Candidate & Docs)

**Date:** 2026-12-14  
**Scope:** Phase 6 (`hush-core::config`, `hush-core::bundle`, `hush-agent` CLI completion for `audit`/`bench`/`bundle` + config wiring, adversarial Phase 6 verification suite, safety/runbook/compatibility documentation, and release binary build).

## 1. Automated Verification Executed

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all --check` | PASS (0 diffs) |
| Lint (Default) | `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warnings) |
| Lint (Fault Injection) | `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS (0 warnings) |
| Windows FFI Cross-Check | `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS (0 warnings) |
| Test Suite (Default) | `cargo test --workspace --locked` | PASS (41/41 tests across Phases 1-6) |
| Test Suite (Fault Injection) | `cargo test --workspace --features hush-testkit/fault-injection` | PASS (42/42 tests across Phases 1-6) |
| Release Build | `cargo build --release --locked --bin hush` | PASS (`sha256: b3e5ee5efef960f16c2f9f419c0bb7f33f17902c2b6f0410aa130f15e8780b3c`) |
| Live CLI Smoke: `bench` | `./target/release/hush bench` | PASS (`10,000 ledger write+clear: 129 us`, `10,000 policy evals: 1404 us`) |
| Live CLI Smoke: `audit` | `./target/release/hush audit` | PASS (`CLEAN (no orphan audit records on disk)`) |
| Live CLI Smoke: `bundle --redact` | `HOME=/tmp/hush_smoke ./target/release/hush bundle --redact` + Python `zipfile.ZipFile.testzip()` | PASS (`testzip: None`, entries: `['doctor.txt', 'config.canonical.toml']`) |
| Lab & Census Tooling | `python3 lab/test_s1_lab.py` & `python3 bench/census.py --help` | PASS (5/5 lab tests ok) |
| Zero-Network & Dependency Audit | `cargo tree --depth 1` & `grep` for `TcpStream\|UdpSocket\|reqwest\|hyper\|std::net` | PASS (only `windows-sys = "=0.61.2"`, 0 network primitives) |

## 2. Phase 6 Test Coverage (`crates/hush-testkit/tests/phase6_hardening_verification.rs`)

1. `valid_full_config_and_canonical_round_trip`: Verifies full-section `config.toml` parsing, `[[rule]]` array parsing, inline tables, comments, `user_ignore_names()`, and lossless `to_canonical_toml()` round-trip.
2. `hostile_and_malformed_configs_are_rejected_without_panics`: Verifies `> 64 KiB` cap (`ConfigError::TooLarge`), unknown future `schema_version = 99` (`ConfigError::UnsupportedSchema`), missing schema, out-of-range numeric bounds across all sections, invalid syntax, and `> 128` rule cap.
3. `lkg_fallback_recovers_from_primary_corruption_and_double_corruption`: Verifies `Default -> Primary (writes config.lkg.toml) -> LastKnownGood (on primary corruption) -> Default (on double corruption)`.
4. `glob_match_is_case_insensitive_and_non_backtracking`: Verifies `*`/`?` case-insensitive matching and non-exponential behavior on repeated wildcards.
5. `stored_zip_and_redaction_are_valid_and_deterministic`: Verifies ZIP local header, EOCD, CRC32 integrity, atomic file write, and deterministic case-insensitive `redact_process_name`.

## 3. Unverified Runtime Boundary (Windows Host Required)

Because this workspace runs inside a Linux sandbox, live Win32 execution (compiling `hush.exe` on Windows and running live WinEvent hooks, `EcoQoS` / `MemoryPriority` transitions, WASAPI `probe-audio`, tray icon interactions, and `bench/census.py` live diffing) has **not** been executed here. All Win32 API signatures, constants, and struct layouts are statically verified by `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings`.

### Recommended Windows Host Verification Commands
```powershell
cargo test --workspace --locked
cargo build --release --locked --bin hush
.\target\release\hush.exe doctor
.\target\release\hush.exe bench
.\target\release\hush.exe bundle --redact
python bench\census.py snapshot --out before.json
# Run .\target\release\hush.exe watch, switch windows, then .\target\release\hush.exe stop
python bench\census.py snapshot --out after.json
python bench\census.py diff before.json after.json
```
