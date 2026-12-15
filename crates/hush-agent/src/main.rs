//! `hush`: single-binary entry point for the Hush Windows resource governor (Phase 4 Throttler MVP).
//!
//! Security & footprint discipline:
//! - Calls `hush_os::harden_dll_search_order()` before any other OS interaction (§11).
//! - Contains zero `unsafe` code (`#![forbid(unsafe_code)]` via workspace lints).
//! - Zero network code, zero async runtime, zero `clap` or regex dependencies (§4.6).

use std::path::PathBuf;
use std::process::ExitCode;

use hush_core::checkpoint::{
    encode_checkpoint, read_checkpoint_file, write_atomic, CheckpointData,
};
use hush_core::cli::{parse_args, usage_text, Command};
use hush_core::os_api::OsApi;
use hush_core::types::{
    CEILING_PRIVATE_BYTES, CEILING_PRIVATE_WS_BYTES, TARGET_PRIVATE_BYTES, TARGET_PRIVATE_WS_BYTES,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    // Step 1: Lock down DLL search order before any Win32 subsystem loads DLLs (§11).
    hush_os::harden_dll_search_order();

    // Step 2: Hand-parse CLI arguments without pulling in heavy parser dependencies (§4.6).
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_args(&raw_args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    // Step 3: Dispatch to the requested role or CLI subcommand.
    match dispatch(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(command: Command) -> Result<(), String> {
    match command {
        Command::Help => {
            print!("{}", usage_text());
            Ok(())
        }
        Command::Version => {
            println!("hush {VERSION}");
            Ok(())
        }
        Command::Doctor { mem_only } => run_doctor(mem_only),
        Command::Run { observe_only } => run_agent(observe_only),
        Command::Watch { agent_pid } => run_watchdog(agent_pid),
        Command::ProbeAudio => run_probe_audio(),
        Command::Status => run_status(),
        Command::Pause => run_pause(),
        Command::Resume => run_resume(),
        Command::Stop => run_stop(),
        Command::ResetSafeMode => run_reset_safe_mode(),
        Command::Explain { target } => run_explain(&target),
        Command::Audit => run_audit(),
        Command::Bench => run_bench(),
        Command::Install => run_install(),
        Command::Uninstall { restore } => run_uninstall(restore),
        Command::Bundle { redact } => run_bundle(redact),
    }
}

/// Resolves the per-user Hush state directory (`%LOCALAPPDATA%\Hush` on Windows).
fn hush_data_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("Hush");
    }
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg_data).join("hush");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("hush");
    }
    PathBuf::from(".hush")
}

/// Derives a deterministic per-user session scope seed for Local namespace objects.
#[cfg(windows)]
fn session_scope_seed() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| String::from("default-user"));
    format!("hush-v2.1-session-{user}")
}

fn format_kib(bytes: u64) -> String {
    let whole_kib = bytes / 1024;
    let tenths_mib = (bytes * 10) / (1024 * 1024);
    format!(
        "{whole_kib} KiB ({}.{} MiB)",
        tenths_mib / 10,
        tenths_mib % 10
    )
}

fn run_doctor(mem_only: bool) -> Result<(), String> {
    #[cfg(windows)]
    let os = hush_os::Win32OsApi;
    #[cfg(not(windows))]
    let os = hush_os::UnsupportedOsApi;

    let mem_result = os.current_memory_stats();
    if mem_only {
        match mem_result {
            Ok(stats) => {
                println!(
                    "Private Bytes      : {} (target <= {}, ceiling <= {})",
                    format_kib(stats.private_bytes),
                    format_kib(TARGET_PRIVATE_BYTES),
                    format_kib(CEILING_PRIVATE_BYTES)
                );
                println!(
                    "Private Working Set: {} (target <= {}, ceiling <= {})",
                    format_kib(stats.private_working_set_bytes),
                    format_kib(TARGET_PRIVATE_WS_BYTES),
                    format_kib(CEILING_PRIVATE_WS_BYTES)
                );
                println!(
                    "Budget Verdict     : {}",
                    if stats.within_target() {
                        "PASS (within strict target)"
                    } else if stats.within_ceiling() {
                        "WARN (above target, within hard ceiling)"
                    } else {
                        "FAIL (exceeded hard ceiling)"
                    }
                );
                if !stats.within_ceiling() {
                    return Err(String::from("memory usage exceeded hard CI ceiling"));
                }
                return Ok(());
            }
            Err(err) => {
                return Err(format!("could not read process memory counters: {err}"));
            }
        }
    }

    println!("Hush Doctor (v{VERSION})");
    println!("  PID             : {}", os.current_pid());
    println!("  OS target       : {}", std::env::consts::OS);
    println!("  Arch            : {}", std::env::consts::ARCH);
    match os.self_test_own_qos_roundtrip() {
        Ok(()) => println!("  QoS self-test   : PASS (EcoQoS round-trip verified)"),
        Err(err) => println!("  QoS self-test   : SKIP/FAIL ({err})"),
    }
    match mem_result {
        Ok(stats) => {
            println!("  Private Bytes   : {}", format_kib(stats.private_bytes));
            println!(
                "  Private WS      : {}",
                format_kib(stats.private_working_set_bytes)
            );
        }
        Err(err) => println!("  Memory stats    : UNAVAILABLE ({err})"),
    }
    Ok(())
}

/// Clears any crash-loop safe-mode lock in both live shared memory (Windows) and `ledger.ckpt`.
fn run_reset_safe_mode() -> Result<(), String> {
    let ckpt_path = hush_data_dir().join("ledger.ckpt");

    #[cfg(windows)]
    {
        use core::sync::atomic::Ordering;
        use hush_os::{session_object_name, MappedLedgerRegion};

        let seed = session_scope_seed();
        let ledger_name = session_object_name("Ledger", &seed);
        if let Ok(mapped) = MappedLedgerRegion::open_readwrite(&ledger_name) {
            mapped
                .region()
                .header
                .safe_until_ms
                .store(0, Ordering::Release);
            mapped
                .region()
                .header
                .crash_count
                .store(0, Ordering::Release);
            mapped
                .region()
                .header
                .last_safe_reason
                .store(0, Ordering::Release);
        }
    }

    let preserved_slots = if ckpt_path.exists() {
        read_checkpoint_file(&ckpt_path)
            .map(|existing| existing.slots)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let clean = CheckpointData {
        safe_until_ms: 0,
        crash_count: 0,
        slots: preserved_slots,
    };
    if ckpt_path.exists() {
        write_atomic(&ckpt_path, &encode_checkpoint(&clean))
            .map_err(|err| format!("failed to clear safe-mode checkpoint: {err}"))?;
    }

    println!("Safe-mode lock cleared.");
    Ok(())
}

#[cfg(windows)]
struct AgentLoopHandler<'a> {
    os: &'a hush_os::Win32OsApi,
    mapped_status: &'a hush_os::MappedStatusRegion,
    mapped_ledger: &'a hush_os::MappedLedgerRegion,
    ckpt_path: PathBuf,
    engine: hush_core::governor::GovernorEngine,
    audio_probe: hush_os::Win32AudioProbe,
    user_ignore_names: std::collections::BTreeSet<String>,
    i_know_what_i_am_doing: bool,
}

#[cfg(windows)]
impl AgentLoopHandler<'_> {
    fn build_eligibility_context(
        &self,
        table: &hush_core::process_tree::ProcessTable,
    ) -> hush_core::policy::EligibilityContext {
        let fg_set = self
            .os
            .foreground_pid()
            .map(|p| table.foreground_set(p))
            .unwrap_or_default();
        hush_core::policy::EligibilityContext {
            agent_session_id: hush_os::current_session_id(),
            agent_is_elevated: false,
            stand_down: hush_os::query_system_stand_down(false),
            foreground_set: fg_set,
            audible_pids: std::collections::BTreeSet::new(),
            audio_probe_failed: false,
            wip_exempt_pids: std::collections::BTreeSet::new(),
            user_ignore_names: self.user_ignore_names.clone(),
            i_know_what_i_am_doing: self.i_know_what_i_am_doing,
        }
    }

    fn run_tick(&mut self, force_audio_probe: bool) {
        if let Ok(snap) = hush_os::take_process_snapshot() {
            let table = hush_core::process_tree::ProcessTable::from_snapshot(&snap);
            let ctx = self.build_eligibility_context(&table);
            let _ = self.engine.on_reconcile_tick(
                self.os,
                self.mapped_ledger.region(),
                self.mapped_status.region(),
                &table,
                ctx,
                hush_core::grace::PowerContext::default(),
                &self.audio_probe,
                force_audio_probe,
                |id| hush_os::inspect_process_structural(self.os, id),
            );
        }
    }
}

#[cfg(windows)]
impl hush_os::EventHandler for AgentLoopHandler<'_> {
    fn on_foreground(&mut self, pid: hush_core::types::Pid) {
        let snap = hush_os::take_process_snapshot().unwrap_or_default();
        let table = hush_core::process_tree::ProcessTable::from_snapshot(&snap);
        let _ = self.engine.on_foreground_changed(
            self.os,
            self.mapped_ledger.region(),
            self.mapped_status.region(),
            &table,
            pid,
        );
    }

    fn on_reconcile_tick(&mut self) {
        let user_idle_ms = hush_os::query_user_idle_ms();
        if self.engine.should_defer_for_input_burst(user_idle_ms) {
            return;
        }
        self.run_tick(false);
    }

    fn on_sampler_tick(&mut self) -> hush_core::sampler::SamplerMode {
        let Ok(counters) = hush_os::query_system_cpu_counters() else {
            return self.engine.sampler().mode();
        };
        let power = hush_core::grace::PowerContext::default();
        let user_idle_ms = hush_os::query_user_idle_ms();
        let is_rdp = hush_os::is_rdp_session();
        let logical_cpus = hush_os::logical_cpu_count();

        let snap = if self.engine.sampler().mode() == hush_core::sampler::SamplerMode::Contention2s
        {
            hush_os::take_process_snapshot().unwrap_or_default()
        } else {
            Vec::new()
        };
        let table = hush_core::process_tree::ProcessTable::from_snapshot(&snap);
        let ctx = self.build_eligibility_context(&table);

        let report = self.engine.on_hog_sampler_tick(
            self.os,
            self.mapped_ledger.region(),
            self.mapped_status.region(),
            &table,
            ctx,
            power,
            user_idle_ms,
            is_rdp,
            logical_cpus,
            counters,
            || hush_os::snapshot_process_cpu_times(&snap),
            |id| hush_os::inspect_process_structural(self.os, id),
        );
        report.mode
    }

    fn on_power_resume(&mut self) {
        self.run_tick(true);
    }

    fn on_pause_toggle(&mut self) {
        if self.engine.mode() == hush_core::types::AgentMode::Paused {
            self.engine.resume(
                self.os,
                self.mapped_ledger.region(),
                self.mapped_status.region(),
            );
        } else {
            self.engine.pause(
                self.os,
                self.mapped_ledger.region(),
                self.mapped_status.region(),
            );
        }
    }

    fn on_pause_requested(&mut self) {
        self.engine.pause(
            self.os,
            self.mapped_ledger.region(),
            self.mapped_status.region(),
        );
    }

    fn on_resume_requested(&mut self) {
        self.engine.resume(
            self.os,
            self.mapped_ledger.region(),
            self.mapped_status.region(),
        );
    }

    fn on_restore_all(&mut self) {
        self.engine.restore_all_now(
            self.os,
            self.mapped_ledger.region(),
            self.mapped_status.region(),
        );
    }

    fn on_exit_requested(&mut self, intent: hush_core::types::ExitIntent) {
        let ledger = self.mapped_ledger.region();
        self.engine
            .prepare_clean_exit(self.os, ledger, self.mapped_status.region(), intent);
        let bytes = hush_core::checkpoint::encode_ledger_checkpoint(ledger);
        let _ = write_atomic(&self.ckpt_path, &bytes);
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_lines)]
fn run_agent(observe_only: bool) -> Result<(), String> {
    use core::sync::atomic::Ordering;
    use hush_core::checkpoint::encode_ledger_checkpoint;
    use hush_core::governor::GovernorEngine;
    use hush_core::supervisor::{is_kill_switch_file_present, WatchdogPolicy};
    use hush_core::types::Pid;
    use hush_os::{
        run_agent_message_loop, session_object_name, spawn_self_role, MappedLedgerRegion,
        MappedStatusRegion, NamedEvent, SingleInstanceGuard, Win32AudioProbe, Win32OsApi,
    };

    let data_dir = hush_data_dir();
    let ckpt_path = data_dir.join("ledger.ckpt");
    let disabled_path = data_dir.join("DISABLED");

    let seed = session_scope_seed();
    let mutex_name = session_object_name("Mutex", &seed);
    let status_name = session_object_name("Status", &seed);
    let ledger_name = session_object_name("Ledger", &seed);
    let ready_name = session_object_name("Ready", &seed);
    let stop_name = session_object_name("CmdStop", &seed);
    let pause_name = session_object_name("CmdPause", &seed);
    let resume_name = session_object_name("CmdResume", &seed);

    // Step 1: Enforce single instance per user session (F10).
    let _instance_guard = SingleInstanceGuard::acquire(&mutex_name)
        .map_err(|err| format!("cannot acquire single-instance mutex `{mutex_name}`: {err}"))?;

    // Step 2: Create shared status + ledger mappings with create-or-fail squatting checks (F42).
    let mapped_status = MappedStatusRegion::create_or_detect_squatting(&status_name)
        .map_err(|err| format!("cannot create shared status region `{status_name}`: {err}"))?;
    let mapped_ledger = MappedLedgerRegion::create_or_detect_squatting(&ledger_name)
        .map_err(|err| format!("cannot create shared ledger region `{ledger_name}`: {err}"))?;

    // Step 3: Create startup handshake and named control-command events (§4.1, §4.3, §6.3).
    let ready_event = NamedEvent::create(&ready_name)
        .map_err(|err| format!("cannot create Ready event `{ready_name}`: {err}"))?;
    let stop_event = NamedEvent::create(&stop_name)
        .map_err(|err| format!("cannot create CmdStop event `{stop_name}`: {err}"))?;
    let pause_event = NamedEvent::create(&pause_name)
        .map_err(|err| format!("cannot create CmdPause event `{pause_name}`: {err}"))?;
    let resume_event = NamedEvent::create(&resume_name)
        .map_err(|err| format!("cannot create CmdResume event `{resume_name}`: {err}"))?;

    let os = Win32OsApi;
    let ledger = mapped_ledger.region();
    let mut force_safe_mode = mapped_status.squatting_detected
        || mapped_ledger.squatting_detected
        || is_kill_switch_file_present(&disabled_path);

    // Step 4: Startup checkpoint reconcile for double-fault recovery (C-05, C-14).
    if ckpt_path.exists() {
        match read_checkpoint_file(&ckpt_path) {
            Ok(ckpt) => {
                ledger
                    .header
                    .safe_until_ms
                    .store(ckpt.safe_until_ms, Ordering::Relaxed);
                ledger
                    .header
                    .crash_count
                    .store(ckpt.crash_count, Ordering::Release);
                if !ckpt.slots.is_empty() {
                    if ledger.load_checkpoint_slots(&ckpt.slots).is_ok() {
                        let _ = ledger.replay_all(&os);
                        let _ = write_atomic(&ckpt_path, &encode_ledger_checkpoint(ledger));
                    } else {
                        force_safe_mode = true;
                    }
                }
                if WatchdogPolicy::is_safe_mode_locked(ledger, os.monotonic_ms()) {
                    force_safe_mode = true;
                }
            }
            Err(_) => {
                // Corrupted checkpoint: enter safe mode cleanly without crashing (C-14).
                force_safe_mode = true;
            }
        }
    }

    // Step 5: Spawn watchdog role and wait up to 2 s for Ready handshake (§6.3).
    let pid_str = os.current_pid().as_u32().to_string();
    let watchdog_pid = match spawn_self_role(&["watch", "--agent-pid", &pid_str]) {
        Ok(wpid) => {
            let _ = ready_event.wait_timeout(2_000);
            wpid
        }
        Err(_) => Pid(0),
    };

    let cfg_outcome = hush_core::config::load_config_with_lkg(
        &data_dir.join("config.toml"),
        &data_dir.join("config.lkg.toml"),
    );
    let effective_observe_only =
        observe_only || cfg_outcome.config.mode == hush_core::config::ProfileMode::Observe;
    let user_ignore_names = cfg_outcome.config.user_ignore_names();
    let i_know_what_i_am_doing = cfg_outcome.config.i_know_what_i_am_doing;

    let mut engine = GovernorEngine::start(
        &os,
        mapped_status.region(),
        watchdog_pid,
        effective_observe_only,
        force_safe_mode,
    );
    engine.configure_neuroreap(
        cfg_outcome.config.warm_ring_size,
        cfg_outcome.config.input_shield_enabled,
        cfg_outcome.config.io_lane_enabled,
    );

    // Step 6: Single allowed post-init working-set trim (§4.6).
    let _ = os.trim_own_working_set_once();

    let mut handler = AgentLoopHandler {
        os: &os,
        mapped_status: &mapped_status,
        mapped_ledger: &mapped_ledger,
        ckpt_path,
        engine,
        audio_probe: Win32AudioProbe,
        user_ignore_names,
        i_know_what_i_am_doing,
    };

    run_agent_message_loop(&stop_event, &pause_event, &resume_event, &mut handler)
        .map_err(|err| format!("agent loop failed: {err}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn run_agent(_observe_only: bool) -> Result<(), String> {
    Err(String::from(
        "`hush run` requires Windows 10/11 (Win32 message loop, tray icon, and SetWinEventHook).",
    ))
}

#[cfg(windows)]
fn run_probe_audio() -> Result<(), String> {
    let pids = hush_os::probe_active_audio_pids_com()
        .map_err(|err| format!("WASAPI audio probe failed: {err}"))?;
    for pid in pids {
        println!("{}", pid.as_u32());
    }
    Ok(())
}

#[cfg(not(windows))]
fn run_probe_audio() -> Result<(), String> {
    Err(String::from(
        "`hush probe-audio` uses Windows WASAPI COM interfaces and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_watchdog(agent_pid: u32) -> Result<(), String> {
    use std::time::Duration;

    use hush_core::checkpoint::encode_ledger_checkpoint;
    use hush_core::supervisor::{WatchdogAction, WatchdogPolicy};
    use hush_core::types::Pid;
    use hush_os::{
        session_object_name, spawn_self_role, wait_for_process_exit, MappedLedgerRegion,
        NamedEvent, Win32OsApi,
    };

    let ckpt_path = hush_data_dir().join("ledger.ckpt");
    let seed = session_scope_seed();
    let ledger_name = session_object_name("Ledger", &seed);
    let ready_name = session_object_name("Ready", &seed);

    let mapped_ledger = MappedLedgerRegion::open_readwrite(&ledger_name)
        .map_err(|err| format!("watchdog could not open ledger region: {err}"))?;
    let ready = NamedEvent::open_for_signal(&ready_name)
        .map_err(|err| format!("watchdog could not open Ready event: {err}"))?;
    ready
        .signal()
        .map_err(|err| format!("watchdog failed to signal Ready event: {err}"))?;

    // Block zero-CPU until the supervised agent exits or crashes.
    wait_for_process_exit(Pid(agent_pid))
        .map_err(|err| format!("watchdog failed waiting on agent PID {agent_pid}: {err}"))?;

    let os = Win32OsApi;
    let action = WatchdogPolicy::on_agent_exit(mapped_ledger.region(), &os, os.monotonic_ms())
        .map_err(|err| format!("watchdog ledger replay failed: {err}"))?;

    // Persist updated crash count / safe-mode lock before dropping the mapping (C-05).
    let bytes = encode_ledger_checkpoint(mapped_ledger.region());
    let _ = write_atomic(&ckpt_path, &bytes);

    // Release our shared-memory handle BEFORE respawning so the fresh agent does not
    // observe ERROR_ALREADY_EXISTS and falsely trigger F42 squatting detection.
    drop(mapped_ledger);

    match action {
        WatchdogAction::ExitCleanly { .. } => Ok(()),
        WatchdogAction::RestartNormal { backoff_ms, .. } => {
            std::thread::sleep(Duration::from_millis(backoff_ms));
            spawn_self_role(&["run"])
                .map_err(|err| format!("watchdog failed to respawn agent: {err}"))?;
            Ok(())
        }
        WatchdogAction::RestartInSafeMode { backoff_ms, .. } => {
            std::thread::sleep(Duration::from_millis(backoff_ms));
            spawn_self_role(&["run", "--observe-only"])
                .map_err(|err| format!("watchdog failed to respawn agent in safe mode: {err}"))?;
            Ok(())
        }
    }
}

#[cfg(not(windows))]
fn run_watchdog(agent_pid: u32) -> Result<(), String> {
    Err(format!(
        "`hush watch --agent-pid {agent_pid}` requires Windows 10/11."
    ))
}

#[cfg(windows)]
fn run_status() -> Result<(), String> {
    use hush_os::{session_object_name, MappedStatusRegion};

    let seed = session_scope_seed();
    let status_name = session_object_name("Status", &seed);
    let mapped = MappedStatusRegion::open_readonly(&status_name)
        .map_err(|err| format!("Hush agent does not appear to be running ({err})"))?;

    let Some(snap) = mapped.region().status.read_snapshot() else {
        return Err(String::from(
            "shared status region failed validation or was contended across 3 retries",
        ));
    };

    println!("Hush Status");
    println!("  Agent PID     : {}", snap.agent_pid);
    println!("  Mode          : {}", snap.mode.label());
    if snap.mode == hush_core::types::AgentMode::SafeMode {
        println!("  Safe reason   : {}", snap.safe_mode_reason.label());
    }
    println!("  Active slots  : {}/256", snap.active_slots);
    println!("  Foreground PID: {}", snap.foreground_pid);
    println!("  Hook misses   : {}", snap.hook_misses_total);
    println!(
        "  Private Bytes : {}",
        format_kib(snap.memory.private_bytes)
    );
    println!(
        "  Private WS    : {}",
        format_kib(snap.memory.private_working_set_bytes)
    );

    let recent = mapped.region().ring.read_recent(5);
    if !recent.is_empty() {
        println!("  Recent events :");
        for entry in recent {
            println!(
                "    [{} ms] {} pid={} ({}) - {}",
                entry.monotonic_ms,
                entry.action.label(),
                entry.pid,
                entry.image_name_str(),
                entry.reason.label()
            );
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn run_status() -> Result<(), String> {
    Err(String::from(
        "`hush status` reads Windows shared memory and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_pause() -> Result<(), String> {
    use hush_os::{session_object_name, NamedEvent};

    let seed = session_scope_seed();
    let pause_name = session_object_name("CmdPause", &seed);
    let event = NamedEvent::open_for_signal(&pause_name)
        .map_err(|err| format!("Hush agent is not running or pause event unavailable ({err})"))?;
    event
        .signal()
        .map_err(|err| format!("failed to signal pause event: {err}"))?;
    println!("Pause signal sent to Hush agent (all managed processes restored).");
    Ok(())
}

#[cfg(not(windows))]
fn run_pause() -> Result<(), String> {
    Err(String::from(
        "`hush pause` signals Windows named events and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_resume() -> Result<(), String> {
    use hush_os::{session_object_name, NamedEvent};

    let seed = session_scope_seed();
    let resume_name = session_object_name("CmdResume", &seed);
    let event = NamedEvent::open_for_signal(&resume_name)
        .map_err(|err| format!("Hush agent is not running or resume event unavailable ({err})"))?;
    event
        .signal()
        .map_err(|err| format!("failed to signal resume event: {err}"))?;
    println!("Resume signal sent to Hush agent.");
    Ok(())
}

#[cfg(not(windows))]
fn run_resume() -> Result<(), String> {
    Err(String::from(
        "`hush resume` signals Windows named events and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_stop() -> Result<(), String> {
    use hush_core::types::Pid;
    use hush_os::{
        session_object_name, wait_for_process_exit_timeout, MappedStatusRegion, NamedEvent,
    };

    let seed = session_scope_seed();
    let status_name = session_object_name("Status", &seed);
    let (agent_pid, watchdog_pid) = MappedStatusRegion::open_readonly(&status_name)
        .ok()
        .and_then(|mapped| mapped.region().status.read_snapshot())
        .map_or((Pid(0), Pid(0)), |snap| (snap.agent_pid, snap.watchdog_pid));

    let stop_name = session_object_name("CmdStop", &seed);
    let event = NamedEvent::open_for_signal(&stop_name)
        .map_err(|err| format!("Hush agent is not running or stop event unavailable ({err})"))?;
    event
        .signal()
        .map_err(|err| format!("failed to signal stop event: {err}"))?;

    // Wait up to 5 seconds for both agent and watchdog to exit cleanly (F27).
    if agent_pid != Pid(0) {
        let _ = wait_for_process_exit_timeout(agent_pid, 5_000);
    }
    if watchdog_pid != Pid(0) {
        let _ = wait_for_process_exit_timeout(watchdog_pid, 5_000);
    }

    println!("Hush agent stopped cleanly.");
    Ok(())
}

#[cfg(not(windows))]
fn run_stop() -> Result<(), String> {
    Err(String::from(
        "`hush stop` signals Windows named events and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_install() -> Result<(), String> {
    let value = hush_os::install_hkcu_run()
        .map_err(|err| format!("failed to install HKCU Run autostart entry: {err}"))?;
    println!(
        "Installed Hush autostart entry in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run: {value}"
    );
    Ok(())
}

#[cfg(not(windows))]
fn run_install() -> Result<(), String> {
    Err(String::from(
        "`hush install` writes to the Windows HKCU Run registry key and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_uninstall(restore: bool) -> Result<(), String> {
    if restore {
        // Best-effort clean stop & restore if the agent is currently running (F27).
        let _ = run_stop();
    }
    hush_os::uninstall_hkcu_run()
        .map_err(|err| format!("failed to remove HKCU Run autostart entry: {err}"))?;
    let ckpt_path = hush_data_dir().join("ledger.ckpt");
    if ckpt_path.exists() {
        let _ = std::fs::remove_file(&ckpt_path);
    }
    println!("Uninstalled Hush autostart entry (user configuration preserved).");
    Ok(())
}

#[cfg(not(windows))]
fn run_uninstall(_restore: bool) -> Result<(), String> {
    Err(String::from(
        "`hush uninstall` modifies the Windows HKCU Run registry key and requires Windows 10/11.",
    ))
}

#[cfg(windows)]
fn run_explain(target: &str) -> Result<(), String> {
    use std::collections::BTreeSet;

    use hush_core::grace::{GraceTracker, PowerContext};
    use hush_core::ledger::SharedLedger;
    use hush_core::observer::{explain_target, ObserveTiming};
    use hush_core::policy::EligibilityContext;
    use hush_core::process_tree::ProcessTable;
    use hush_os::{
        current_session_id, inspect_process_structural, query_system_stand_down,
        session_object_name, take_process_snapshot, MappedLedgerRegion, Win32OsApi,
    };

    let os = Win32OsApi;
    let snap = take_process_snapshot()
        .map_err(|err| format!("failed to snapshot running processes: {err}"))?;
    let table = ProcessTable::from_snapshot(&snap);
    let fg_set = os
        .foreground_pid()
        .map(|p| table.foreground_set(p))
        .unwrap_or_default();

    let ctx = EligibilityContext {
        agent_session_id: current_session_id(),
        agent_is_elevated: false,
        stand_down: query_system_stand_down(false),
        foreground_set: fg_set,
        audible_pids: BTreeSet::new(),
        audio_probe_failed: false,
        wip_exempt_pids: BTreeSet::new(),
        user_ignore_names: BTreeSet::new(),
        i_know_what_i_am_doing: false,
    };
    let timing = ObserveTiming {
        power: PowerContext::default(),
        now_ms: os.monotonic_ms(),
    };
    let grace = GraceTracker::default();

    let seed = session_scope_seed();
    let ledger_name = session_object_name("Ledger", &seed);
    let live_ledger = MappedLedgerRegion::open_readwrite(&ledger_name).ok();
    let fallback_ledger = SharedLedger::new_boxed();
    let ledger_ref: &SharedLedger = live_ledger
        .as_ref()
        .map_or(&fallback_ledger, MappedLedgerRegion::region);

    let results = explain_target(target, &table, &ctx, timing, &grace, ledger_ref, |id| {
        inspect_process_structural(&os, id)
    });

    if results.is_empty() {
        return Err(format!("no running process matched `{target}`"));
    }
    for item in results {
        println!("{}", item.summary_line);
    }
    Ok(())
}

#[cfg(not(windows))]
fn run_explain(target: &str) -> Result<(), String> {
    Err(format!(
        "`hush explain {target}` inspects live Windows processes and requires Windows 10/11."
    ))
}

fn run_audit() -> Result<(), String> {
    let audit_path = hush_data_dir().join("orphan_audit.tsv");
    println!("Hush Orphan Audit");
    println!("  Log path: {}", audit_path.display());

    #[cfg(windows)]
    {
        use hush_os::{session_object_name, MappedLedgerRegion};
        let seed = session_scope_seed();
        let ledger_name = session_object_name("Ledger", &seed);
        if let Ok(mapped) = MappedLedgerRegion::open_readwrite(&ledger_name) {
            println!(
                "  Live ledger active slots: {}/256",
                mapped.region().active_slot_count()
            );
        }
    }

    if !audit_path.exists() {
        println!("  Status  : CLEAN (no orphan audit records on disk)");
        return Ok(());
    }

    let raw = std::fs::read_to_string(&audit_path)
        .map_err(|err| format!("failed to read audit log: {err}"))?;
    let lines: Vec<&str> = raw.lines().collect();
    println!("  Records : {}", lines.len());
    for line in lines.iter().rev().take(20).rev() {
        println!("    {line}");
    }
    Ok(())
}

fn run_bench() -> Result<(), String> {
    use std::collections::BTreeSet;
    use std::time::Instant;

    use hush_core::ledger::SharedLedger;
    use hush_core::policy::{
        evaluate_t2_eligibility, EligibilityContext, ProcessStructuralInfo, StructuralFlags,
        SystemStandDown,
    };
    use hush_core::process_tree::{ProcessSnapshotEntry, ProcessTable};
    use hush_core::types::{
        CreationTime, IoPriority, MemoryPriority, Pid, PriorityClass, ProcessAttributes,
        ProcessIdentity, QosState,
    };

    let ledger = SharedLedger::new_boxed();
    let id = ProcessIdentity {
        pid: Pid(4242),
        ctime: CreationTime(123_456),
    };
    let attrs = ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::SYSTEM_MANAGED,
        memory_priority: MemoryPriority::Normal,
        io_priority: IoPriority::Normal,
    };

    let applied = ProcessAttributes {
        priority: PriorityClass::Normal,
        qos: QosState::ECO_QOS,
        memory_priority: MemoryPriority::Low,
        io_priority: IoPriority::Normal,
    };
    let t0 = Instant::now();
    for _ in 0..10_000u32 {
        let _ = ledger
            .record_write_ahead(
                id,
                hush_core::types::AttributeMask::T2_LAYER,
                attrs,
                applied,
            )
            .map_err(|err| format!("bench ledger error: {err}"))?;
        let _ = ledger.find_slot(id);
    }
    ledger.init_in_place();
    let ledger_us = t0.elapsed().as_micros();

    let entries = vec![
        ProcessSnapshotEntry {
            identity: Pid(100).into_identity(10),
            ppid: Pid(1),
            session_id: 1,
            image_name: String::from("editor.exe"),
            has_visible_top_level_window: true,
            is_same_user: true,
            job_id: None,
            owner_window_pid: None,
        },
        ProcessSnapshotEntry {
            identity: id,
            ppid: Pid(1),
            session_id: 1,
            image_name: String::from("browser.exe"),
            has_visible_top_level_window: true,
            is_same_user: true,
            job_id: None,
            owner_window_pid: None,
        },
    ];
    let table = ProcessTable::from_snapshot(&entries);
    let ctx = EligibilityContext {
        agent_session_id: 1,
        agent_is_elevated: false,
        stand_down: SystemStandDown::default(),
        foreground_set: table.foreground_set(Pid(100)),
        audible_pids: BTreeSet::new(),
        audio_probe_failed: false,
        wip_exempt_pids: BTreeSet::new(),
        user_ignore_names: BTreeSet::new(),
        i_know_what_i_am_doing: false,
    };

    let t1 = Instant::now();
    if let Some(target) = table.get(id.pid) {
        for _ in 0..10_000u32 {
            let _ = evaluate_t2_eligibility(target, &table, &ctx, &ledger, |_| {
                Ok(ProcessStructuralInfo {
                    flags: StructuralFlags::NONE,
                    attributes: attrs,
                })
            });
        }
    }
    let policy_us = t1.elapsed().as_micros();

    println!("Hush Micro-Benchmark");
    println!("  10,000 ledger write+clear cycles : {ledger_us} us");
    println!("  10,000 policy ladder evaluations : {policy_us} us");
    Ok(())
}

trait PidExt {
    fn into_identity(self, ctime: u64) -> hush_core::types::ProcessIdentity;
}
impl PidExt for hush_core::types::Pid {
    fn into_identity(self, ctime: u64) -> hush_core::types::ProcessIdentity {
        hush_core::types::ProcessIdentity {
            pid: self,
            ctime: hush_core::types::CreationTime(ctime),
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_bundle(redact: bool) -> Result<(), String> {
    use core::fmt::Write;
    use hush_core::bundle::{redact_process_name, write_bundle_zip, BundleEntry};
    use hush_core::config::load_config_with_lkg;

    let data_dir = hush_data_dir();
    std::fs::create_dir_all(&data_dir)
        .map_err(|err| format!("failed to create Hush data directory: {err}"))?;

    let mut entries = Vec::new();

    let mut doctor_txt = String::new();
    let _ = writeln!(doctor_txt, "Hush Version: {VERSION}");
    let _ = writeln!(doctor_txt, "OS: {}", std::env::consts::OS);
    let _ = writeln!(doctor_txt, "Arch: {}", std::env::consts::ARCH);
    let _ = writeln!(doctor_txt, "Redacted: {redact}");
    entries.push(BundleEntry {
        name: String::from("doctor.txt"),
        data: doctor_txt.into_bytes(),
    });

    let cfg_outcome = load_config_with_lkg(
        &data_dir.join("config.toml"),
        &data_dir.join("config.lkg.toml"),
    );
    let mut cfg = cfg_outcome.config;
    if redact {
        for rule in &mut cfg.rules {
            rule.image = redact_process_name(&rule.image);
            if rule.signer.is_some() {
                rule.signer = Some(String::from("redacted-signer"));
            }
        }
    }
    entries.push(BundleEntry {
        name: String::from("config.canonical.toml"),
        data: cfg.to_canonical_toml().into_bytes(),
    });

    #[cfg(windows)]
    {
        use hush_os::{session_object_name, MappedStatusRegion};
        let seed = session_scope_seed();
        let status_name = session_object_name("Status", &seed);
        if let Ok(mapped) = MappedStatusRegion::open_readonly(&status_name) {
            if let Some(snap) = mapped.region().status.read_snapshot() {
                let mut status_txt = String::new();
                let _ = writeln!(status_txt, "agent_pid={}", snap.agent_pid);
                let _ = writeln!(status_txt, "mode={}", snap.mode.label());
                let _ = writeln!(status_txt, "active_slots={}", snap.active_slots);
                let _ = writeln!(status_txt, "demotions_total={}", snap.demotions_total);
                let _ = writeln!(status_txt, "restores_total={}", snap.restores_total);
                entries.push(BundleEntry {
                    name: String::from("status.txt"),
                    data: status_txt.into_bytes(),
                });
            }

            let mut ring_tsv = String::from("monotonic_ms\taction\tpid\timage\treason\n");
            for item in mapped.region().ring.read_recent(256) {
                let name = if redact {
                    redact_process_name(item.image_name_str())
                } else {
                    item.image_name_str().to_owned()
                };
                let _ = writeln!(
                    ring_tsv,
                    "{}\t{}\t{}\t{}\t{}",
                    item.monotonic_ms,
                    item.action.label(),
                    item.pid,
                    name,
                    item.reason.label()
                );
            }
            entries.push(BundleEntry {
                name: String::from("decision_ring.tsv"),
                data: ring_tsv.into_bytes(),
            });
        }
    }

    let audit_path = data_dir.join("orphan_audit.tsv");
    if audit_path.exists() {
        if let Ok(raw) = std::fs::read_to_string(&audit_path) {
            let mut filtered = String::new();
            for line in raw
                .lines()
                .rev()
                .take(200)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                if redact {
                    filtered.push_str("[redacted-audit-line]\n");
                } else {
                    filtered.push_str(line);
                    filtered.push('\n');
                }
            }
            entries.push(BundleEntry {
                name: String::from("orphan_audit.tsv"),
                data: filtered.into_bytes(),
            });
        }
    }

    let bundle_path = data_dir.join(if redact {
        "hush-bundle-redacted.zip"
    } else {
        "hush-bundle.zip"
    });
    write_bundle_zip(&bundle_path, &entries)
        .map_err(|err| format!("failed to write diagnostic bundle: {err}"))?;
    println!("Exported diagnostic bundle: {}", bundle_path.display());
    Ok(())
}
