# Changelog

All notable changes to Hush are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [Unreleased]

### Phase 1 - Rust Walking Skeleton & Foundation
- Initialized four-crate Rust workspace (`hush-core`, `hush-os`, `hush-agent`, `hush-testkit`) with pinned `windows-sys = "=0.61.2"` and strict clippy lints.
- Implemented core domain types, per-attribute ownership masks, exit-intent protocol enum, and bounded shared-memory structures (`StatusBlock` and 256 x 128 B seqlock `DecisionRing`).
- Implemented zero-dependency CLI parser for all Hush subcommands (`run`, `watch`, `probe-audio`, `status`, `explain`, `pause`, `resume`, `stop`, `doctor`, `audit`, `bench`, `reset-safe-mode`, `install`, `uninstall`, `bundle`).
- Implemented `hush-os` Win32 FFI layer behind safe `OsApi` trait: DLL search-order hardening, per-session single-instance mutex, create-or-fail shared memory with current-user + SYSTEM DACL, hidden top-level window for `TaskbarCreated` / power / session / `WM_TIMER` (`SetCoalescableTimer`), tray icon with Quit menu, `SetWinEventHook` foreground observer, and real Private Bytes + Private Working Set memory measurement (`hush doctor --mem`).
- Implemented `hush-agent` walking skeleton wiring `run`, `watch` (exit-intent stub), `status`, and `doctor --mem`.
- Added deterministic `FakeOsApi` testkit and comprehensive unit, boundary, seqlock concurrency, and adversarial tests.

## [Phase 2 - Safety Core First] - 2026-12-14
### Added
- `hush-core::ledger`: 256-slot seqlock shared-memory undo ledger (`SharedLedger`, 16,448 B) with per-attribute compare-then-restore (VE-001/F23/M8), layered T2+T3 slot sharing (F26/M14), and atomic T2 group admission (INV-12/M11/M16).
- `hush-core::actuator`: write-ahead safe actuator with mid-group rollback and compile-time-gated `FaultInjector` (`--features fault-injection`).
- `hush-core::checkpoint`: zero-dependency IEEE 802.3 CRC32 double-fault checkpoint codec + atomic writer (C-05/C-14).
- `hush-core::supervisor`: `WatchdogPolicy` (INV-13 intentional exit, INV-14 3-crashes-in-10-min 24 h safe-mode breaker) and `DISABLED` kill-switch helper.
- `hush-core::audit`: 10 MB size-capped TSV orphan audit log.
- `hush-os`: `MappedLedgerRegion`, `wait_for_process_exit`, and `spawn_self_role` (`CREATE_NO_WINDOW`).
- `hush-agent`: real watchdog supervisor, ledger mapping, startup checkpoint reconciliation, and `hush reset-safe-mode`.
- `bench/census.py`: independent M5 orphan-audit census tool.
- `hush-testkit`: Phase 2 chaos & 1,000-trace randomized fuzz suite (19/19 tests green, 0 orphans).

## [Phase 3 - Observe-Only Agent & T2 Eligibility] - 2026-12-14
### Added
- `hush-core::process_tree`: creation-time-validated `ProcessTable`, T2 window-tree grouping (F30), cycle/recycled-PPID safety, and §5.2 Step 7 foreground-set resolution.
- `hush-core::policy`: 10-step §5.2 default-deny eligibility ladder, sorted zero-allocation `BUILTIN_DENY_LIST`, `StructuralFlags`, F19 zero-handle guarantee for Steps 1 to 4, and F23/F26 ownership-aware Step 6 check.
- `hush-core::grace`: adaptive grace periods (AC 45 s, Battery 20 s, Battery Saver 10 s, Display Off 0 s), Alt-Tab storm 2x extension, and §5.3 WIP exemption.
- `hush-core::observer`: observe-only `run_observe_pass` (`DecisionRing` logging with zero OS writes) and `explain_target`.
- `hush-os::snapshot` & `hush-agent`: Win32 process snapshot, visible window enumeration, `SHQueryUserNotificationState` stand-down, `IsImmersiveProcess`, and `hush explain <pid|name>`.
- `hush-testkit`: 7 Phase 3 verification tests (26/26 workspace tests green).

## [Phase 4 - Active T2 Throttler MVP v0.1] - 2026-12-14
### Added
- `hush-core::governor`: `GovernorEngine` with synchronous foreground promotion, grace-gated T2 sibling group admission (`EcoQoS` + `MemoryPriority::Low`), stand-down auto-restore, M1 memory ceiling breaker, `pause`/`resume`/`restore_all_now`/`prepare_clean_exit`, and `AudioProbe` INV-10 fail-safe + 3-in-10-min `SafeMode` breaker.
- `hush-os::audio`: out-of-process WASAPI COM `hush probe-audio` worker and `Win32AudioProbe` with 250 ms kill timeout.
- `hush-os::install`: per-user `HKCU\...\Run\Hush` autostart `install` and `uninstall`.
- `hush-os::window` & `hush-os::process`: `Pause / Resume` and `Restore All Now` tray menu actions, `CmdPause`/`CmdResume` wait handles, and 5 s bounded `wait_for_process_exit_timeout` for `hush stop` (F27).
- `hush-agent`: wired active `GovernorEngine`, `probe-audio`, `pause`, `resume`, bounded `stop`, `install`, and `uninstall [--restore]`.
- `hush-testkit`: 7 Phase 4 adversarial verification tests (32/32 default tests, 33/33 fault-injection tests green).

## [Phase 5 - Hog Governor T3 & Tiered CPU Sampler v0.5] - 2026-12-14
### Added
- `hush-core::sampler`: `CpuSampler` with zero-timer suspend (display off, locked, user idle > 5 min, RDP), 4 s `GetSystemTimes` watch mode, 2-sample > 70% contention escalation, 10 s calm de-escalation, > 25% for 8 s sustained hog detection, and 30 s rolling single-core WIP exemption tracking.
- `hush-core::policy`: `T3EligibilityVerdict` and `evaluate_t3_eligibility` (headless-inclusive, F26/M15 ownership-aware over T2, F19 zero-handle Steps 1..3).
- `hush-core::governor`: `on_hog_sampler_tick` and `restore_all_t3_layer` (layer-only calm restore preserving T2 attributes per F26/M14).
- `hush-os::sampler`, `window.rs`, & `hush-agent`: Win32 `GetSystemTimes`, `GetLastInputInfo`, `SM_REMOTESESSION`, `GetSystemInfo`, INV-3 verified `GetProcessTimes`, dynamic `SAMPLER_TIMER_ID` coalescable timer, and `on_sampler_tick` wiring.
- `hush-testkit`: 4 Phase 5 verification tests (36/36 default tests, 37/37 fault-injection tests green).

## [Phase 6 - Hardening, Config, Bundles, Docs & Release Candidate] - 2026-12-14
### Added
- `hush-core::config`: zero-dependency `config.toml` parser & validator (64 KiB cap, `schema_version = 2`, 5 `ProfileMode` presets, numeric bounds, up to 128 `[[rule]]` entries), iterative `glob_match`, canonical serializer, and atomic `config.lkg.toml` fallback (`load_config_with_lkg`).
- `hush-core::bundle`: zero-dependency stored ZIP archive writer (`encode_stored_zip`, `write_bundle_zip`) and deterministic FNV-1a `redact_process_name` for `hush bundle --redact`.
- `hush-agent`: wired `load_config_with_lkg` into `run_agent` and implemented `hush audit`, `hush bench`, and `hush bundle [--redact]`.
- `docs/SAFETY_MODEL.md`, `docs/RUNBOOKS.md`, `docs/COMPATIBILITY.md`, `docs/phase6-verification-report.md`, and updated `docs/code-exp.md`.
- `hush-testkit`: 5 Phase 6 adversarial verification tests (41/41 default tests, 42/42 fault-injection tests green).

## [NeuroReap v1.0] - 2026-12-14
### Added
- `hush-core::warm_ring`: Predictive MRU Warm-Ring keeping top-N (default 3) recently focused apps at `MemoryPriority::Normal` to prevent Alt-Tab swap stutter.
- `hush-core::shield`: `InputShield` yielding background reconcile ticks during active 750 ms typing/scrolling/dragging bursts.
- `hush-core::types`, `ledger`, `checkpoint`, `actuator`, & `hush-os::process`: Tri-Plane `IoPriority` (`ProcessIoPriority = 33` via `ntdll.dll` with INV-3 verification and graceful fallback) tracked in the 64-byte seqlock `LedgerSlot` and `checkpoint` v2.
- `hush-core::sampler` & `hush-os::sampler`: `GetProcessIoCounters` I/O-chatter detection (`>= 500 ops/sec` sustained) alongside 25% CPU hog detection.
- `hush-agent`: `neuroreap` binary target with `[warm_ring]` and `[input_shield]` config support.
- `hush-testkit`: 4 Phase 7 NeuroReap adversarial tests (45/45 default tests, 46/46 fault-injection tests green).
