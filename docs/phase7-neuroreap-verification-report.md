# Phase 7 Verification Report: NeuroReap v1.0 (Tri-Plane I/O, Warm-Ring, Input Shield & I/O-Chatter Governor)

**Date:** 2026-12-14  
**Scope:** NeuroReap responsiveness engine built on top of the Hush v2.1 safety core, plus full `verification-engineer` line-by-line audit.

## 1. Automated Verification Executed

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all --check` | PASS (0 diffs) |
| Lint (Default) | `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warnings) |
| Lint (Fault Injection) | `cargo clippy --workspace --all-targets --features hush-testkit/fault-injection -- -D warnings` | PASS (0 warnings) |
| Windows FFI Cross-Check | `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | PASS (0 warnings) |
| Test Suite (Default) | `cargo test --workspace --locked` | PASS (**45/45 tests** across Phases 1-7) |
| Test Suite (Fault Injection) | `cargo test --workspace --features hush-testkit/fault-injection` | PASS (**46/46 tests** across Phases 1-7) |
| Release Build | `cargo build --release --locked --bin neuroreap` | PASS (`sha256: 4259c65d6c09e0f1167c37e7afc5a04f995a9957f13d0291e4efda84c06bb0d8`) |
| Live CLI Smoke (`bench`, `audit`, `bundle --redact`) | `./target/release/neuroreap bench`, `audit`, `bundle --redact` + Python `zipfile.ZipFile.testzip()` | PASS (`151 us` / 10k ledger cycles; `1,330 us` / 10k policy evals; `testzip: None`) |
| Static Safety Audit | `grep` for `unsafe` outside `hush-os`, `unwrap`/`expect`/`panic!`/`todo!`, and network primitives | PASS (0 violations) |

## 2. Defects Found & Fixed During Verification

1. **Missed `WarmRing::touch` wire-up in `GovernorEngine::on_foreground_changed`:** Caught by `warm_ring_protects_mru_apps_from_memory_demotion_and_evicts_oldest`; fixed so every foreground switch updates MRU Warm-Ring membership.
2. **Missed `io_chatter_since_ms` check in `CpuSampler::sustained_hogs`:** Caught by `sampler_catches_sustained_io_chatter_hog_even_at_low_cpu`; fixed so sustained I/O thrashers (`>= 500 ops/sec` for `>= 8 s`) are flagged even at low CPU%.
3. **Warm-Ring T2 Re-Admission Loop Prevention (`governor.rs`):** Updated `admit_background_roots` to check `AttributeMask::QOS` rather than `AttributeMask::T2_LAYER` so Warm-Ring members (which intentionally keep `MemoryPriority::Normal`) are not re-evaluated on every tick.

## 3. Unverified Runtime Boundary (Windows Host Required)

Live Windows 10/11 execution (`neuroreap.exe` runtime hooks, `NtQueryInformationProcess`/`NtSetInformationProcess(ProcessIoPriority = 33)`, `GetProcessIoCounters`, `EcoQoS` / `MemoryPriority` transitions, WASAPI `probe-audio`, and `bench/census.py` live diffing) has **not** been executed here because this sandbox runs on Linux. All Win32/NT FFI bindings are statically verified via `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings`.
