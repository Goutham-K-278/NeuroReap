# Code Explanation Ledger (`docs/code-exp.md`)

Per-file plain-English architecture, data flow, and logic reference updated for every file created in Phase 1 (14 Dec 2026).

---

### `Cargo.toml` [created - 2026-12-14]
-> Purpose: Workspace root defining the 4 crates, strict workspace lints, pinned `windows-sys 0.61.2`, and minimal-footprint release profile.
-> What I did: Configured workspace members, denied `unwrap_used`/`expect_used`/`panic`/`unsafe_code` globally, pinned `windows-sys = "=0.61.2"` with exact Win32 features, and set `opt-level = "z"`, `lto = "fat"`, `panic = "abort"`, `strip = true`.
-> Packages/imports used: `windows-sys = "=0.61.2"` (Windows target only).
-> Connected to / integrated with:
   - governs -> `crates/hush-core`, `crates/hush-os`, `crates/hush-agent`, `crates/hush-testkit`
-> Flow:
   `cargo build/test/clippy` -> resolves workspace members -> enforces lints and pinned lockfile
-> Logic & syntax explained:
   - `unsafe_code = "forbid"` at workspace level guarantees no crate outside `hush-os` can accidentally introduce `unsafe` blocks.

### `crates/hush-core/src/types.rs` [created - 2026-12-14]
-> Purpose: Pure OS-independent domain primitives, closed-set scheduling enums, ownership bitmasks, and M1 memory budget constants.
-> What I did: Implemented `Pid`, `CreationTime`, `ProcessIdentity`, `PriorityClass`, `QosState`, `MemoryPriority`, `ProcessAttributes`, `AttributeMask`, `ExitIntent`, `AgentMode`, `SafeModeReason`, `DecisionAction`, `DecisionReason`, `MemoryStats`, and `fnv1a_64_lowercase`.
-> Packages/imports used: none external (`core::fmt` only).
-> Connected to / integrated with:
   - imported by -> all modules in `hush-core`, `hush-os`, `hush-agent`, `hush-testkit`
-> Flow:
   Raw OS / shared-memory integer -> `from_raw()` closed-set validator -> typed enum or `None` (rejected)
-> Logic & syntax explained:
   - Closed-set `from_raw` constructors reject arbitrary integers from corrupted shared memory (§11).
   - `QosState::normalized_execution_speed()` masks to bit 0 (`EXECUTION_SPEED`) so unrelated OS power-throttling bits are never clobbered.

### `crates/hush-core/src/ring.rs` [created - 2026-12-14]
-> Purpose: Fixed-capacity 256 x 128 B seqlock-protected `DecisionRing` for zero-allocation hot-path logging and cross-process CLI reads.
-> What I did: Implemented `DecisionRecord` (exact 128 B `#[repr(C)]`), `DecisionRing::push` (seqlock odd->write->even), `read_slot` (max 3 retries + full field validation), `read_recent`, and UTF-8 safe prefix truncation.
-> Packages/imports used: none external (`core::sync::atomic`).
-> Connected to / integrated with:
   - embedded in -> `status.rs::SharedStatusRegion`
   - written by -> `skeleton.rs::SkeletonEngine`
   - read by -> `hush-agent` (`hush status`)
-> Flow:
   `push(input)` -> `seq = odd` (Release) -> write atomics + UTF-8 prefix -> `seq = even` (Release) -> `head += 1`
   `read_slot(idx)` -> check `seq` (0 -> None, odd -> retry) -> copy fields -> Acquire fence -> re-check `seq` -> validate enums & UTF-8 -> `Some(DecisionSnapshot)`
-> Logic & syntax explained:
   - `encode_utf8_prefix` copies whole `char`s up to 64 bytes so multi-byte characters are never split mid-sequence.
   - `DecisionRing::new_boxed()` avoids placing a 32 KB array on the call stack; `init_in_place()` initializes OS shared memory with zero stack copy.

### `crates/hush-core/src/status.rs` [created - 2026-12-14]
-> Purpose: Seqlock-protected `StatusBlock` and combined `SharedStatusRegion` (`<= 40 KB`) mapped into Windows shared memory.
-> What I did: Implemented `StatusBlock::write_snapshot`, `read_snapshot` (validating `"HUSH"` magic, version 1, enum ranges, and `active_slots <= 256`), and `SharedStatusRegion::init_in_place`.
-> Packages/imports used: none external (`core::sync::atomic`).
-> Connected to / integrated with:
   - mapped by -> `hush-os/src/instance.rs::MappedStatusRegion`
   - updated by -> `skeleton.rs::SkeletonEngine`
-> Flow:
   Agent updates `StatusSnapshot` -> `write_snapshot` seqlock -> CLI maps read-only -> `read_snapshot` validates magic/version/enums
-> Logic & syntax explained:
   - Treating shared memory as untrusted input ensures a corrupted or forged mapping returns `None` rather than panicking or producing invalid enum values.

### `crates/hush-core/src/cli.rs` [created - 2026-12-14]
-> Purpose: Hand-written zero-dependency CLI parser for all 15 Hush subcommands and flags.
-> What I did: Implemented `Command`, `CliError`, `parse_args`, per-subcommand validators, and `usage_text`.
-> Packages/imports used: none external.
-> Connected to / integrated with:
   - called by -> `hush-agent/src/main.rs`
-> Flow:
   `env::args().skip(1)` -> `parse_args` -> `Ok(Command)` or `Err(CliError)` (exit code 2 with next-step hint)
-> Logic & syntax explained:
   - Rejects PID 0, negative numbers, empty targets, and unexpected extra arguments explicitly rather than silently ignoring them.

### `crates/hush-core/src/os_api.rs` [created - 2026-12-14]
-> Purpose: Minimal safe OS boundary trait (`OsApi`) and typed `OsError` enum decoupling pure logic from Win32 FFI.
-> What I did: Defined 12 safe OS methods (clock, memory stats, foreground PID, process identity, attribute capture/set, self-test) and structured error variants.
-> Packages/imports used: none external.
-> Connected to / integrated with:
   - implemented by -> `hush-os::Win32OsApi`, `hush-os::UnsupportedOsApi`, `hush-testkit::FakeOsApi`
   - consumed by -> `hush-core::skeleton::SkeletonEngine`, `hush-agent`
-> Flow:
   Engine/CLI -> `&dyn OsApi` -> real Win32 FFI on Windows OR deterministic fake in tests
-> Logic & syntax explained:
   - `capture_attributes` and `set_*` require `ProcessIdentity { pid, ctime }` instead of bare `Pid`, enforcing INV-3 at the type-system boundary.

### `crates/hush-core/src/skeleton.rs` [created - 2026-12-14]
-> Purpose: Phase 1 walking-skeleton state machine observing foreground changes, running 15 s reconcile ticks, enforcing memory ceilings, and recording clean exit intent.
-> What I did: Implemented `SkeletonEngine::start`, `on_foreground_changed`, `on_reconcile_tick`, `prepare_clean_exit`, and bounded 3-slot `HookMissWindow`.
-> Packages/imports used: none external.
-> Connected to / integrated with:
   - calls -> `OsApi`, `SharedStatusRegion`
   - driven by -> `hush-agent/src/main.rs` (`AgentLoopHandler`)
-> Flow:
   Start -> squatting/self-test check -> ObserveOnly or SafeMode
   Foreground event -> ignore self/PID 0 -> record in ring + update status
   Reconcile tick -> check foreground mismatch (3 misses in 10 min -> SafeMode) + check memory ceiling (> 6 MB WS / 8 MB Private -> SafeMode)
   Clean exit -> verify 0 active slots -> idempotently record `ExitIntent` + `CleanShutdown`
-> Logic & syntax explained:
   - `HookMissWindow` is a fixed 3-element ring buffer (zero heap allocation, INV-8) that counts only misses within `now_ms - 600_000`.
   - `prepare_clean_exit` is idempotent so Windows sending `WM_QUERYENDSESSION` followed by `WM_ENDSESSION` writes only one shutdown record.

### `crates/hush-core/src/lib.rs` [created - 2026-12-14]
-> Purpose: Crate root for `hush-core` with compile-time layout size assertions.
-> What I did: Exported all modules and added `const` assertions guaranteeing `DecisionRecord == 128 B`, `DecisionRing == 32,832 B`, and `SharedStatusRegion <= 40 KiB`.
-> Packages/imports used: none external.
-> Connected to / integrated with:
   - imported by -> `hush-os`, `hush-agent`, `hush-testkit`
-> Flow:
   Compile time -> evaluates size assertions -> fails build immediately if any struct exceeds the §4.6 memory budget.
-> Logic & syntax explained:
   - Compile-time `const _: () = { assert!(...); };` prevents silent ABI or memory-budget regressions.

### `crates/hush-os/src/dll_hardening.rs` [created - 2026-12-14]
-> Purpose: Early Win32 DLL search-order hardening preventing DLL planting (§11).
-> What I did: Wrapped `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` behind a safe cross-platform function.
-> Packages/imports used: `windows-sys` (Windows only).
-> Connected to / integrated with:
   - called first in -> `hush-agent/src/main.rs::main`
-> Flow:
   `main()` -> `harden_dll_search_order()` -> restricts DLL loading to System32
-> Logic & syntax explained:
   - No-op on non-Windows hosts so CLI tests work cleanly on Linux.

### `crates/hush-os/src/handle.rs` [created - 2026-12-14]
-> Purpose: RAII `OwnedHandle` wrapper guaranteeing Win32 `HANDLE` cleanup on every return and error path.
-> What I did: Implemented `OwnedHandle::from_raw` (rejecting null and `INVALID_HANDLE_VALUE`), `as_raw`, and `Drop` calling `CloseHandle`.
-> Packages/imports used: `windows-sys` (Windows only).
-> Connected to / integrated with:
   - used by -> `hush-os/src/instance.rs`, `hush-os/src/process.rs`
-> Flow:
   Win32 open/create -> `OwnedHandle::from_raw` -> used safely -> `CloseHandle` on `Drop`
-> Logic & syntax explained:
   - Eliminates handle leaks across all early `?` error returns.

### `crates/hush-os/src/instance.rs` [created - 2026-12-14]
-> Purpose: Per-session single-instance mutex, owner+SYSTEM DACL shared-memory mapping with create-or-fail squatting detection, and named command/handshake events.
-> What I did: Implemented `session_object_name`, `OwnedSecurityDescriptor` (`D:(A;;GA;;;OW)(A;;GA;;;SY)`), `SingleInstanceGuard`, `MappedStatusRegion`, and `NamedEvent`.
-> Packages/imports used: `windows-sys` (Windows only), `hush-core`.
-> Connected to / integrated with:
   - used by -> `hush-agent/src/main.rs`, `hush-os/src/window.rs`
-> Flow:
   `CreateMutexW` (single instance) -> `CreateFileMappingW` (check `ERROR_ALREADY_EXISTS` for squatting) -> `MapViewOfFile` -> `init_in_place()`
-> Logic & syntax explained:
   - `GetLastError()` is captured immediately after `CreateMutexW` / `CreateFileMappingW` before any other Win32 call can overwrite the thread-local error code.
   - `OwnedSecurityDescriptor` frees the SDDL buffer with `LocalFree` on `Drop`.

### `crates/hush-os/src/process.rs` [created - 2026-12-14]
-> Purpose: Win32 `OsApi` implementation for process identity, scheduling attribute capture/set, QoS round-trip self-test, and exact Private Working Set measurement.
-> What I did: Implemented `Win32OsApi` with `open_verified` (INV-3 creation-time check on every open handle), `PROCESS_MEMORY_COUNTERS_EX2.PrivateWorkingSetSize` (with `EX` fallback), `SetProcessWorkingSetSize(-1, -1)`, and `self_test_own_qos_roundtrip`.
-> Packages/imports used: `windows-sys` (Windows only), `hush-core`.
-> Connected to / integrated with:
   - implements -> `hush_core::os_api::OsApi`
   - used by -> `hush-agent/src/main.rs`
-> Flow:
   Actuator call -> `OpenProcess` -> `GetProcessTimes` == `identity.ctime` -> read/write attribute -> close handle on `Drop`
-> Logic & syntax explained:
   - `self_test_own_qos_roundtrip` always restores the original QoS state even if the read-back check fails.
   - Uses `&raw mut` / `&raw const` for all Win32 out-pointers to satisfy strict Rust aliasing rules.

### `crates/hush-os/src/window.rs` [created - 2026-12-14]
-> Purpose: Hidden top-level window, visible tray icon with Quit menu, `SetWinEventHook`, `SetCoalescableTimer`, and `MsgWaitForMultipleObjectsEx` event pump.
-> What I did: Implemented `create_hidden_top_level_window`, `run_agent_message_loop`, RAII guards (`WindowGuard`, `LoopStateGuard`, `TrayGuard`, `HookGuard`, `TimerGuard`), `TaskbarCreated` icon recovery, `WM_QUERYENDSESSION`/`WM_ENDSESSION`, `WM_POWERBROADCAST`, and `CmdStop` event wake-up.
-> Packages/imports used: `windows-sys` (Windows only), `hush-core`.
-> Connected to / integrated with:
   - driven by -> `hush-agent/src/main.rs`
-> Flow:
   Create top-level window -> add tray icon (`NIF_ICON | NIF_MESSAGE | NIF_TIP`) -> install `SetWinEventHook` + `SetCoalescableTimer` -> loop on `MsgWaitForMultipleObjectsEx([stop_event])` + `PeekMessageW` -> clean RAII teardown
-> Logic & syntax explained:
   - Top-level hidden window (null parent, not `HWND_MESSAGE`) receives `TaskbarCreated` broadcasts after `explorer.exe` restarts (F9).
   - `SetCoalescableTimer` delivers `WM_TIMER` even while `TrackPopupMenu` holds a modal message loop (F36).
   - `PostMessageW(hwnd, WM_NULL, 0, 0)` after `TrackPopupMenu` ensures clicking outside the menu dismisses it per Win32 KB135788.

### `crates/hush-os/src/lib.rs` [created - 2026-12-14]
-> Purpose: Crate root for `hush-os` exporting `Win32OsApi` on Windows and an honest `UnsupportedOsApi` on non-Windows hosts.
-> What I did: Wired module exports and implemented `UnsupportedOsApi` for Linux CI compilation and CLI smoke tests.
-> Packages/imports used: `hush-core`, `windows-sys` (Windows only).
-> Connected to / integrated with:
   - imported by -> `hush-agent`
-> Flow:
   Compile target `windows` -> `Win32OsApi`; other targets -> `UnsupportedOsApi`.
-> Logic & syntax explained:
   - Keeps `unsafe_code` strictly isolated to `hush-os` while letting the entire workspace build and test on Linux.

### `crates/hush-agent/src/main.rs` [created - 2026-12-14]
-> Purpose: Single-binary `hush.exe` entry point dispatching `run`, `watch` (stub), `status`, `stop`, `doctor [--mem]`, `--help`, and `--version`.
-> What I did: Wired `harden_dll_search_order()`, zero-dependency CLI parsing, `AgentLoopHandler`, single-instance mutex, create-or-fail status mapping, `CmdStop` event, and post-init working-set trim.
-> Packages/imports used: `hush-core`, `hush-os` (zero external crates directly).
-> Connected to / integrated with:
   - calls -> `hush_core::cli`, `hush_core::skeleton`, `hush_os::*`
-> Flow:
   `main()` -> DLL hardening -> `parse_args` -> `dispatch` -> exit code 0 (ok), 1 (runtime error), or 2 (CLI usage error)
-> Logic & syntax explained:
   - Uses `ExitCode` and structured error printing with zero `unwrap()`/`expect()`/`panic!()`.

### `crates/hush-testkit/src/fake_os.rs` & `tests/phase1_verification.rs` [created - 2026-12-14]
-> Purpose: Deterministic `FakeOsApi` and 10 adversarial verification tests covering boundaries, seqlock concurrency, untrusted memory corruption, CLI hostile inputs, INV-3 PID reuse, INV-7, INV-13, INV-14, F8, and F42.
-> What I did: Built `FakeOsApi` with process table, monotonic clock, memory override, self-test fault injection, and creation-time enforcement; wrote 10 verification tests.
-> Packages/imports used: `hush-core`, `hush-testkit`.
-> Connected to / integrated with:
   - exercises -> `hush-core` (`types`, `ring`, `status`, `cli`, `skeleton`, `os_api`)
-> Flow:
   `cargo test --workspace --locked` -> executes all 10 integration tests (including 5,000-iteration multi-threaded seqlock stress test)
-> Logic & syntax explained:
   - Zero `unwrap()`/`expect()` even inside tests; enforces workspace clippy pedantic rules across test targets too.

---

## Phase 2: Safety Core First

### `crates/hush-core/src/ledger.rs`
- **Role:** Fixed-capacity 256-slot shared-memory undo ledger (`SharedLedger`: 64-byte `LedgerHeader` + 256 x 64-byte `LedgerSlot` = 16,448 bytes).
- **How it works:** Every write uses a per-slot seqlock (odd -> write -> even) BEFORE any OS actuator call (INV-1). T2 (`QOS | MEMORY`) and T3 (`PRIORITY`) share one slot without clobbering each other (F26/M14). Re-demoting an already-tracked attribute preserves the true original unless a foreign program modified the live value in the meantime. `replay_slot_layer` compares each attribute independently against what Hush applied (INV-5/INV-11/VE-001) and restores only attributes Hush still owns, freeing the slot once `mask == 0` or the process exits (INV-3/INV-8).

### `crates/hush-core/src/actuator.rs`
- **Role:** Write-ahead safe actuator (`apply_t2_group`, `apply_t3_hog`, `restore_process_layer`, `restore_all`) with compile-time-gated `FaultInjector` (`--features fault-injection`).
- **How it works:** Enforces atomic T2 group admission (`check_group_capacity`, INV-12) before modifying any sibling, records the ledger entry before calling `OsApi`, and rolls back all previously-applied siblings via `rollback_t2_slots` if any real OS call fails mid-group.

### `crates/hush-core/src/checkpoint.rs`
- **Role:** Double-fault CRC32 checkpoint (`ledger.ckpt`) using a zero-dependency IEEE 802.3 CRC32 codec and atomic `.ckpt.tmp` + `sync_all` + rename writes.
- **How it works:** Persists `safe_until_ms`, `crash_count`, and all active 48-byte `SlotSnapshot` records. `decode_checkpoint` strictly validates magic, version, CRC32, slot count (<= 256), and enum discriminants, returning `CheckpointError::Corrupted` without panicking on truncated or bit-flipped files (C-14).

### `crates/hush-core/src/supervisor.rs`
- **Role:** Pure watchdog supervision policy (`WatchdogPolicy::on_agent_exit`) and `%LOCALAPPDATA%\Hush\DISABLED` kill-switch helper.
- **How it works:** Replays any remaining active slots on agent exit. If `exit_intent` is intentional (Quit, `hush stop`, `WM_ENDSESSION`), returns `ExitCleanly` so the watchdog exits too (INV-13/M9). Otherwise increments the 10-minute sliding-window crash counter, applies exponential backoff (1s..30s), and trips a 24-hour `SafeMode` lock on the 3rd crash (INV-14/M10).

### `crates/hush-core/src/audit.rs`
- **Role:** 10 MB size-capped append-only TSV orphan audit log (`append_audit_record`, `AuditRecord`, `AuditEventKind`).

### `crates/hush-os/src/instance.rs` & `crates/hush-os/src/process.rs`
- **Role:** Added `MappedLedgerRegion` (`create_or_detect_squatting`, `open_readwrite`), `wait_for_process_exit` (`OpenProcess(SYNCHRONIZE)` + `WaitForSingleObject(INFINITE)`), and `spawn_self_role` (`CREATE_NO_WINDOW`).

### `crates/hush-agent/src/main.rs`
- **Role:** Wired `MappedLedgerRegion`, startup CRC32 checkpoint reconciliation, `DISABLED` kill-switch check, real `hush watch --agent-pid <pid>` supervisor (explicitly dropping `MappedLedgerRegion` before respawn to avoid false-positive squatting), and `hush reset-safe-mode`.

### `bench/census.py`
- **Role:** Zero-dependency independent Windows orphan-audit census script (`snapshot` and cross-platform `diff` keyed by `(pid, creation_time)`).

### `crates/hush-testkit/src/fake_os.rs` & `crates/hush-testkit/tests/phase2_safety_verification.rs`
- **Role:** Added custom initial attributes, external single-attribute mutation helpers, and one-shot OS error injection to `FakeOsApi`, plus full Phase 2 chaos tests (C-01..C-03, C-05..C-07, C-14, C-16, C-17, INV-3/6/8/11/12/13/14, F26) and a 1,000-trace deterministic randomized fuzz suite proving 0 orphans.

---

## Phase 3: Observe-Only Agent, T1 Protection & T2 Eligibility Ladder

### `crates/hush-core/src/process_tree.rs`
- **Role:** Creation-time-validated `ProcessTable`, T2 visible-window tree grouping (F30), and §5.2 Step 7 foreground-set resolver.
- **How it works:** Rejects recycled PPIDs (`parent.ctime > child.ctime`), unknown creation times (`ctime == 0`), and mutual cycles (bounded at depth 64). Computes `foreground_set` from `fg_pid ∪ validated_ancestors ∪ validated_descendants ∪ same_job ∪ owner_window_chain`, omitting v2.0's over-broad signer/directory heuristic.

### `crates/hush-core/src/policy.rs`
- **Role:** Full 10-step §5.2 default-deny eligibility ladder (`evaluate_t2_eligibility`), sorted `BUILTIN_DENY_LIST` (O(log N) zero-allocation `binary_search`), `StructuralFlags`, and F23/F26 ownership-aware Step 6 explicit-choice check (`passes_explicit_choice_rule`).
- **How it works:** Evaluates Steps 1 to 4 purely on snapshot data and calls `inspect_structural` ONLY IF Steps 1 to 4 pass, guaranteeing zero OS handle opens on anti-cheat, protected, or headless out-of-tree processes (F19).

### `crates/hush-core/src/grace.rs`
- **Role:** Adaptive grace tracker (`GraceTracker`: AC 45 s, Battery 20 s, Battery Saver 10 s, Display Off 0 s), Alt-Tab storm detector (> 4 foreground switches in 10 s -> 2x grace), and §5.3 work-in-progress exemption.

### `crates/hush-core/src/observer.rs`
- **Role:** Observe-only policy pass (`run_observe_pass`) that records `WouldDemote` and `Skipped` entries into `DecisionRing` with zero OS writes, plus `explain_target` powering `hush explain <pid|name>`.

### `crates/hush-os/src/snapshot.rs` & `crates/hush-agent/src/main.rs`
- **Role:** Added Windows `take_process_snapshot`, `query_system_stand_down`, `current_session_id`, and `inspect_process_structural`; wired `hush explain <pid|name>` and observe-only reconcile passes into `hush-agent`.

### `crates/hush-testkit/tests/phase3_policy_verification.rs`
- **Role:** 7 adversarial Phase 3 tests proving sorted deny-list invariants, F19 zero-handle stand-down, all 10 eligibility steps, F23/F26 ownership awareness, recycled-PPID/cycle resistance, Alt-Tab storm grace doubling, and zero-write observe-only + `explain_target`.

---

## Phase 4: Active T2 Throttler MVP (v0.1)

### `crates/hush-core/src/governor.rs`
- **Role:** Pure `#![forbid(unsafe_code)]` active T2 throttler state machine (`GovernorEngine`, `AudioProbe`, `ReconcileReport`).
- **How it works:** Drives synchronous foreground promotion (`on_foreground_changed`), grace-gated T2 sibling group admission (`EcoQoS` + `MemoryPriority::Low`) via `apply_t2_group`, stand-down auto-restore (fullscreen/D3D/presentation), M1 hard memory ceiling enforcement (`SafeModeReason::MemoryCeilingExceeded`), `pause`/`resume`/`restore_all_now`/`prepare_clean_exit` lifecycle transitions, and mandatory audio probing (`AudioProbe` trait) with INV-10 fail-safe ("treat failure/timeout as all audible") and 3-failures-in-10-min `SafeModeReason::AudioProbeFailures` breaker. Skips audio probing on ticks where no new unthrottled processes are pending admission and the 30 s / 60 s guard cadence has not elapsed.

### `crates/hush-os/src/audio.rs`
- **Role:** Out-of-process WASAPI COM audio probe (`Win32AudioProbe` + `probe_active_audio_pids_com`).
- **How it works:** Spawns `hush.exe probe-audio` with `CREATE_NO_WINDOW` and a strict 250 ms kill timeout (`child.kill()` + `child.wait()`) so `ole32`/`mmdevapi` never enter the resident `hush run` working set. The worker initializes MTA COM and walks `IMMDeviceEnumerator` (`eRender`, `eConsole` and `eCommunications`) -> `IAudioSessionManager2` -> `IAudioSessionEnumerator` -> `IAudioSessionControl2` (`AudioSessionStateActive`) with RAII `ComGuard` release.

### `crates/hush-os/src/install.rs`
- **Role:** Per-user autostart registry integration (`install_hkcu_run`, `uninstall_hkcu_run`).
- **How it works:** Writes `"<exe_path>" run` to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Hush` using RAII `OwnedRegKey` cleanup and removes it cleanly without touching user configuration files.

### `crates/hush-os/src/window.rs` & `crates/hush-os/src/process.rs`
- **Role:** Extended tray context menu (`Pause / Resume`, `Restore All Now`, `Quit`), `MsgWaitForMultipleObjectsEx` wait handles (`[CmdStop, CmdPause, CmdResume]`), and bounded `wait_for_process_exit_timeout(pid, 5_000)` for F27 non-hanging `hush stop`.

### `crates/hush-agent/src/main.rs`
- **Role:** Wired `GovernorEngine`, `Win32AudioProbe`, `CmdPause`/`CmdResume` events, `probe-audio`, `pause`, `resume`, bounded `stop`, `install`, and `uninstall [--restore]`.

### `crates/hush-testkit/tests/phase4_throttler_verification.rs`
- **Role:** 7 adversarial Phase 4 integration tests covering grace-gated T2 group admission, synchronous child-to-tree foreground promotion, audio probe restore + 3-failure SafeMode breaker, fullscreen stand-down auto-restore, pause/resume/clean-exit lifecycle, M1 memory ceiling SafeMode, and Display-Off 0 s grace + 60 s guard probe cadence.

---

## Phase 5: Hog Governor (T3) & Tiered CPU Sampler (v0.5)

### `crates/hush-core/src/sampler.rs`
- **Role:** Pure `#![forbid(unsafe_code)]` tiered CPU sampler (§4.5) and bounded per-process hog / 30 s WIP history tracker (§5.3, §5.4).
- **How it works:** Suspends when display is off, session locked, user idle > 5 min, or on RDP (`should_suspend`). In `Watch4s` mode, polls `GetSystemTimes` counters only (~microseconds); escalates to `Contention2s` only after 2 consecutive samples > 70% total CPU, and de-escalates back to `Watch4s` (`entered_calm = true`) after 10 s <= 70%. Tracks up to 512 processes (INV-8) for sustained hogs (> 25% total CPU for >= 8 s) and 30 s rolling single-core CPU % for §5.3 WIP exemption.

### `crates/hush-core/src/policy.rs` & `crates/hush-core/src/types.rs`
- **Role:** Added `T3EligibilityVerdict`, `evaluate_t3_eligibility`, `AttributeMask::T3_LAYER`, `Ord` on `ProcessIdentity`, and `DecisionReason::{CpuContentionHog, ContentionCalm}`.
- **How it works:** Evaluates §5.4 hog eligibility (skipping Step 4 so headless out-of-tree hogs are eligible under contention, using ownership-aware Step 6 so T2-demoted processes remain eligible per F26/M15, while preserving F19 zero-handle checks on Steps 1..3 and WIP/audio/foreground/ignore protections).

### `crates/hush-core/src/governor.rs`
- **Role:** Integrated `CpuSampler`, `on_hog_sampler_tick`, `restore_all_t3_layer`, and WIP-exempt merging into `GovernorEngine`.
- **How it works:** Calls `collect_process_samples` lazily only in `Contention2s`, applies `BelowNormal` via `apply_t3_hog` (leaving T2 attributes intact in the same slot), and restores ONLY `AttributeMask::T3_LAYER` when contention calms (F26/M14) or on stand-down.

### `crates/hush-os/src/sampler.rs`, `window.rs`, & `crates/hush-agent/src/main.rs`
- **Role:** Win32 FFI (`GetSystemTimes`, `GetLastInputInfo`, `SM_REMOTESESSION`, `GetSystemInfo`, INV-3 verified `GetProcessTimes`), dynamic `SAMPLER_TIMER_ID` (`SetCoalescableTimer` 4 s / 2 s / `KillTimer` when suspended), and `AgentLoopHandler::on_sampler_tick`.

### `crates/hush-testkit/tests/phase5_hog_governor_verification.rs`
- **Role:** 4 adversarial Phase 5 integration tests covering tiered sampler suspension/escalation/calm hysteresis, headless + T2-layered T3 restraint with calm layer-only restore, WIP/F19/256-slot capacity safety, and synchronous foreground multi-layer restore.

---

## Phase 6: Hardening, Config Parser, Profiles, Diagnostic Bundle & Release Candidate (v1.0-rc)

### `crates/hush-core/src/config.rs`
- **Role:** Zero-dependency `config.toml` parser, schema/bounds validator, `ProfileMode` model (`Balanced`, `Observe`, `Battery`, `Performance`, `Presentation`), non-backtracking `glob_match`, and atomic last-known-good (`config.lkg.toml`) fallback (`load_config_with_lkg`).
- **How it works:** Enforces `MAX_CONFIG_BYTES = 64 KiB`, `SUPPORTED_SCHEMA_VERSION = 2`, strict numeric bounds across `[general]`, `[demote]`, `[hog_governor]`, `[work_in_progress]`, `[audio_probe]`, `[ticks]`, `[budget]`, and up to 128 `[[rule]]` entries. Valid primary loads atomically write `config.lkg.toml`; corrupt primary configs fall back cleanly to `LastKnownGood` or `Default`.

### `crates/hush-core/src/bundle.rs`
- **Role:** Zero-dependency diagnostic ZIP bundle exporter (`encode_stored_zip`, `write_bundle_zip`) and deterministic FNV-1a process name redactor (`redact_process_name`).
- **How it works:** Writes standard method-0 stored ZIP archives reusing `checkpoint::crc32_ieee` with local file headers, central directory headers, and EOCD record, wrapped in atomic temp-file + rename persistence.

### `crates/hush-agent/src/main.rs`
- **Role:** Wired `load_config_with_lkg` into `run_agent` (honoring `ProfileMode::Observe`, `user_ignore_names()`, and `i_know_what_i_am_doing`) and implemented `run_audit()`, `run_bench()`, and `run_bundle(redact)` so every CLI subcommand is complete with zero placeholder stubs.

### `crates/hush-testkit/tests/phase6_hardening_verification.rs`
- **Role:** 5 adversarial Phase 6 integration tests verifying full-section `config.toml` + `[[rule]]` canonical round-tripping, hostile/oversized/future-schema/out-of-bounds config rejection, `config.lkg.toml` double-corruption fallback, non-backtracking glob matching, and stored ZIP + redaction integrity.

---

## Phase 7: NeuroReap v1.0 (Predictive Warm-Ring, Tri-Plane I/O Priority, Input Shield & I/O-Chatter Catcher)

### `crates/hush-core/src/warm_ring.rs`
- **Role:** Bounded MRU tracker (`WarmRing`, default size 3, max 8) keeping the user's most recently focused apps at `MemoryPriority::Normal` even when backgrounded past grace, eliminating cold-start Alt-Tab page-fault stutter.

### `crates/hush-core/src/shield.rs`
- **Role:** `InputShield` (`INPUT_BURST_WINDOW_MS = 750`) yielding non-urgent background reconcile ticks during active typing, scrolling, or window-dragging bursts while keeping foreground promotions and stand-downs immediate.

### `crates/hush-core/src/types.rs`, `os_api.rs`, `ledger.rs`, `checkpoint.rs`, & `actuator.rs`
- **Role:** Added `IoPriority` (`VeryLow`, `Low`, `Normal`, `High`), `AttributeMask::IO_PRIORITY` (bit 3), `io_orig`/`io_applied` in the 64-byte `LedgerSlot` (reusing 2 padding `AtomicU32`s), `CHECKPOINT_VERSION = 2` (`SLOT_BYTES = 56`), VE-001 per-attribute compare-then-restore for `IO_PRIORITY`, and `T2Options` (`protect_memory`, best-effort `lower_io_priority` with graceful `Unsupported`/`AccessDenied` fallback).

### `crates/hush-core/src/sampler.rs`, `config.rs`, `governor.rs`, `hush-os/src/process.rs`, `hush-os/src/sampler.rs`, & `hush-agent/`
- **Role:** Added `GetProcessIoCounters` I/O-chatter detection (`IO_CHATTER_OPS_PER_SEC = 500`), dynamic `ntdll.dll` `ProcessIoPriority = 33` with INV-3 identity verification, `[warm_ring]` / `[input_shield]` config sections, `neuroreap` binary target, and `GovernorEngine` integration.

### `crates/hush-testkit/tests/phase7_neuroreap_verification.rs`
- **Role:** 4 adversarial Phase 7 tests verifying Warm-Ring MRU protection/eviction, I/O priority write-ahead + VE-001 isolation + checkpoint v2 + unsupported fallback, Input Shield deferral, and low-CPU I/O-chatter hog detection.
