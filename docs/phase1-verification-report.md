# Phase 1 Bug Analysis & Verification Report

**Date:** 14 Dec 2026
**Scope:** Phase 1 Rust walking skeleton (`hush-core`, `hush-os`, `hush-agent`, `hush-testkit`, `lab/s1_lab.py`)
**Depth Mode:** Standard + Adversarial Security/Concurrency Audit (Linux execution + Windows cross-target type/clippy verification)
**Ship-Risk Signal (for Phase 1 Gate G1):** **READY FOR WINDOWS HARDWARE GATE G1** (0 open defects in audited pure logic and FFI types; real Windows runtime execution pending on user's Windows 10/11 machine).

## Summary of Defects Caught & Resolved During Phase 1 Audit

Every defect below was discovered during the `@bug-analyzer` (6-pass) and `@verification-engineer` sweeps of our own Phase 1 implementation and fixed before handoff:

| ID | Sev | Location | Defect Found | Status |
|---|---|---|---|---|
| P1-B1 | **S1** | `hush-agent/src/main.rs`, `hush-os/src/window.rs` | `hush stop` signaled `Local\HushCmdStop-<hash>`, but `run_agent` never created that event and `GetMessageW` did not wait on named events; `hush stop` would always fail with `NotFound`. | **Fixed** (`MsgWaitForMultipleObjectsEx` + `PeekMessageW` waiting on `CmdStop`, setting `ExitIntent::StopOrUpgrade`) |
| P1-B2 | **S2** | `hush-os/src/process.rs` | `current_memory_stats` returned total `WorkingSetSize` instead of exact `PrivateWorkingSetSize`, over-reporting resident memory by including shared system DLLs. | **Fixed** (uses `PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize` with `EX` fallback) |
| P1-B3 | **S2** | `hush-os/src/window.rs` | `NOTIFYICONDATAW` omitted `NIF_ICON` / `hIcon` (risking invisible tray slot on Win11) and omitted `PostMessageW(hwnd, WM_NULL, 0, 0)` after `TrackPopupMenu` (sticky popup menu bug, KB135788). | **Fixed** (`NIF_ICON` + `LoadIconW(IDI_APPLICATION)` + `WM_NULL` post) |
| P1-B4 | **S2** | `hush-core/src/ring.rs`, `status.rs`, `hush-os/src/instance.rs` | `SharedStatusRegion::new()` constructed a 33 KB struct on the main thread stack before copying to shared memory, wasting stack commit. | **Fixed** (`init_in_place()` directly initializes OS zero-filled shared pages with 0 stack copy) |
| P1-B5 | **S3** | `hush-os/src/window.rs` | Null `SetWinEventHook` or failed `SetCoalescableTimer` were silently ignored instead of failing loudly. | **Fixed** (returns `Err(OsError::System)` immediately) |
| P1-B6 | **S3** | `hush-core/src/skeleton.rs`, `ring.rs` | Duplicate `prepare_clean_exit` (e.g., `WM_QUERYENDSESSION` + `WM_ENDSESSION`) pushed duplicate `CleanShutdown` ring entries; `read_slot` retried 3 times on empty `seq == 0` slots. | **Fixed** (idempotent `prepare_clean_exit` + immediate `None` on `seq == 0`; covered by tests) |

## Coverage Ledger

- **Verified [RAN]:** `hush-core` (`types`, `ring`, `status`, `cli`, `os_api`, `skeleton`), `hush-testkit` (`fake_os`, 10 integration/concurrency/corruption tests), `hush-agent` CLI smoke tests (`--version`, `doctor`, invalid exit code 2), `lab/test_s1_lab.py` (5/5), zero-network grep, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release` (292 KiB stripped Linux binary).
- **Static Type & Lint Verified [READ + COMPILED]:** `hush-os` and Windows `hush-agent` compiled and linted with `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` against real `windows-sys 0.61.2` (0 warnings, 0 errors).
- **Not Verified (Environment Blocker - No Windows Host in Sandbox):** Live Win32 runtime behavior (`SetWinEventHook` delivery, `TaskbarCreated` icon restore, `SetCoalescableTimer` inside modal `TrackPopupMenu`, `PROCESS_MEMORY_COUNTERS_EX2` actual Private WS numbers against the 3 MB / 6 MB Gate G1 budget, `hush stop` end-to-end process termination). Exact PowerShell verification commands are listed in `docs/README.md` and `docs/evidence.md`.
