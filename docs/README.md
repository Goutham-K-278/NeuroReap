# Hush v2.1 (Phase 1: Rust Walking Skeleton)

Tiny, hard-to-break Windows resource governor engineered in Rust. Phase 1 delivers the verified four-crate workspace, pure zero-dependency core, Win32 FFI foundation, walking-skeleton agent (`hush run`), stub watchdog (`hush watch`), live status reader (`hush status`), and memory-budget diagnostic (`hush doctor --mem`).

## Project Layout

```text
hush/
├─ Cargo.toml                 # Workspace root, strict lints, pinned windows-sys 0.61.2, release footprint profile
├─ Cargo.lock                 # Committed lockfile (--locked builds)
├─ rust-toolchain.toml        # Pinned stable Rust + clippy + rustfmt
├─ deny.toml                  # Supply-chain policy (MIT/Apache-2.0, zero network/async/bloat bans)
├─ CHANGELOG.md
├─ LICENSE-MIT / LICENSE-APACHE
├─ crates/
│  ├─ hush-core/              # Pure domain types, 32 KB seqlock DecisionRing, StatusBlock, CLI parser, OsApi, SkeletonEngine (#![forbid(unsafe_code)])
│  ├─ hush-os/                # SOLE crate with unsafe Win32 FFI: DLL hardening, RAII handles, mutex/DACL shared memory, top-level tray window, SetWinEventHook, SetCoalescableTimer
│  ├─ hush-agent/             # Single binary `hush.exe` wiring run | watch | status | stop | doctor
│  └─ hush-testkit/           # Deterministic FakeOsApi + Phase 1 adversarial verification tests
├─ lab/                       # Spike S1 lab script + fake-kernel32 tests
├─ bench/                     # Reserved for Phase 2+ synthetic victims and A/B harness
└─ docs/                      # Plan, README, deps freeze, evidence log, code-exp.md, verification report
```

## Build, Test, and Run Commands

### On Linux / macOS (Pure Core + Windows Cross-Check)

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings
cargo test --workspace --locked
python3 lab/test_s1_lab.py
```

### On Windows 10 22H2 / Windows 11 (x64)

```powershell
# 1. Build optimized release binary (opt-level=z, fat LTO, panic=abort, strip)
cargo build --release --locked --bin hush

# 2. Run diagnostics and check Private Bytes / Private WS against the M1 budget
.\target\release\hush.exe doctor
.\target\release\hush.exe doctor --mem

# 3. Start the Phase 1 walking-skeleton observer (hidden top-level window + tray icon)
.\target\release\hush.exe run

# 4. In another terminal: inspect live shared-memory status and stop cleanly
.\target\release\hush.exe status
.\target\release\hush.exe stop

# 5. Measure resident memory independently via Windows PDH counters (Gate G1)
Get-Counter '\Process(hush*)\Working Set - Private','\Process(hush*)\Private Bytes'
```

## What Is Deliberately Excluded

No kernel driver, no elevated service, no network sockets or telemetry, no async runtime, no WebView, no "RAM cleaning" or periodic working-set trimming, and no process freezing in v1.0.
