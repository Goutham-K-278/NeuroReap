//! Zero-dependency CLI argument parser for `hush.exe` (§4.1, §4.6).
//!
//! Hand-parsed intentionally instead of pulling in `clap` to keep the binary
//! and resident memory footprint minimal.

use core::fmt;

/// Parsed top-level command for `hush.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Start the resident background agent.
    Run {
        /// Optional flag to force observe-only mode from the CLI.
        observe_only: bool,
    },
    /// Start the watchdog role supervising a specific agent PID.
    Watch { agent_pid: u32 },
    /// Run the short-lived COM audio probe and print audible PIDs.
    ProbeAudio,
    /// Print current agent status and counters from shared memory.
    Status,
    /// Explain recent decisions for a given PID or image name.
    Explain { target: String },
    /// Pause actuation and restore all managed processes.
    Pause,
    /// Resume actuation after a pause.
    Resume,
    /// Cleanly stop both the agent and watchdog (waits for exit).
    Stop,
    /// Run diagnostic self-tests and optional memory-budget report.
    Doctor { mem_only: bool },
    /// Inspect orphan-audit records.
    Audit,
    /// Run local benchmark helpers.
    Bench,
    /// Clear the 24-hour crash-loop safe-mode lock.
    ResetSafeMode,
    /// Register per-user HKCU Run autostart entry.
    Install,
    /// Remove autostart entry and optionally restore all processes first.
    Uninstall { restore: bool },
    /// Export diagnostic bundle with optional process-name redaction.
    Bundle { redact: bool },
    /// Print CLI usage help.
    Help,
    /// Print version information.
    Version,
}

/// Structured CLI parse error with a clear, actionable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub message: String,
}

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} Run `hush --help` to see valid commands.",
            self.message
        )
    }
}

impl std::error::Error for CliError {}

/// Parses CLI arguments (excluding `argv[0]`, the program name).
pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let tokens: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let Some(first) = tokens.first().map(String::as_str) else {
        return Ok(Command::Help);
    };
    let rest = &tokens[1..];

    match first {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "run" => parse_run(rest),
        "watch" => parse_watch(rest),
        "probe-audio" => ensure_no_extra_args("probe-audio", rest, Command::ProbeAudio),
        "status" => ensure_no_extra_args("status", rest, Command::Status),
        "explain" => parse_explain(rest),
        "pause" => ensure_no_extra_args("pause", rest, Command::Pause),
        "resume" => ensure_no_extra_args("resume", rest, Command::Resume),
        "stop" => ensure_no_extra_args("stop", rest, Command::Stop),
        "doctor" => parse_doctor(rest),
        "audit" => ensure_no_extra_args("audit", rest, Command::Audit),
        "bench" => ensure_no_extra_args("bench", rest, Command::Bench),
        "reset-safe-mode" => ensure_no_extra_args("reset-safe-mode", rest, Command::ResetSafeMode),
        "install" => ensure_no_extra_args("install", rest, Command::Install),
        "uninstall" => parse_uninstall(rest),
        "bundle" => parse_bundle(rest),
        unknown => Err(CliError::new(format!("Unknown command `{unknown}`."))),
    }
}

fn ensure_no_extra_args(name: &str, rest: &[String], cmd: Command) -> Result<Command, CliError> {
    if let Some(extra) = rest.first() {
        return Err(CliError::new(format!(
            "`{name}` does not accept argument `{extra}`."
        )));
    }
    Ok(cmd)
}

fn parse_run(rest: &[String]) -> Result<Command, CliError> {
    let mut observe_only = false;
    for flag in rest {
        match flag.as_str() {
            "--observe-only" => observe_only = true,
            other => {
                return Err(CliError::new(format!(
                    "Unknown flag `{other}` for `run`. Expected `--observe-only`."
                )));
            }
        }
    }
    Ok(Command::Run { observe_only })
}

fn parse_watch(rest: &[String]) -> Result<Command, CliError> {
    if rest.len() != 2 || rest[0] != "--agent-pid" {
        return Err(CliError::new(
            "`watch` requires `--agent-pid <pid>` (positive integer).",
        ));
    }
    let agent_pid: u32 = rest[1].parse().map_err(|_| {
        CliError::new(format!(
            "Invalid PID `{}` for `watch --agent-pid`: must be a positive integer.",
            rest[1]
        ))
    })?;
    if agent_pid == 0 {
        return Err(CliError::new(
            "Invalid PID `0` for `watch --agent-pid`: PID must be greater than zero.",
        ));
    }
    Ok(Command::Watch { agent_pid })
}

fn parse_explain(rest: &[String]) -> Result<Command, CliError> {
    let Some(target) = rest.first() else {
        return Err(CliError::new(
            "`explain` requires a target PID or process name (e.g., `hush explain notepad.exe`).",
        ));
    };
    if rest.len() > 1 {
        return Err(CliError::new(format!(
            "`explain` expects exactly one target, got extra argument `{}`.",
            rest[1]
        )));
    }
    if target.trim().is_empty() {
        return Err(CliError::new("`explain` target cannot be empty."));
    }
    Ok(Command::Explain {
        target: target.clone(),
    })
}

fn parse_doctor(rest: &[String]) -> Result<Command, CliError> {
    let mut mem_only = false;
    for flag in rest {
        match flag.as_str() {
            "--mem" => mem_only = true,
            other => {
                return Err(CliError::new(format!(
                    "Unknown flag `{other}` for `doctor`. Expected `--mem`."
                )));
            }
        }
    }
    Ok(Command::Doctor { mem_only })
}

fn parse_uninstall(rest: &[String]) -> Result<Command, CliError> {
    let mut restore = false;
    for flag in rest {
        match flag.as_str() {
            "--restore" => restore = true,
            other => {
                return Err(CliError::new(format!(
                    "Unknown flag `{other}` for `uninstall`. Expected `--restore`."
                )));
            }
        }
    }
    Ok(Command::Uninstall { restore })
}

fn parse_bundle(rest: &[String]) -> Result<Command, CliError> {
    let mut redact = false;
    for flag in rest {
        match flag.as_str() {
            "--redact" => redact = true,
            other => {
                return Err(CliError::new(format!(
                    "Unknown flag `{other}` for `bundle`. Expected `--redact`."
                )));
            }
        }
    }
    Ok(Command::Bundle { redact })
}

/// Returns concise, user-facing usage text for `hush --help`.
pub const fn usage_text() -> &'static str {
    "Hush - tiny, hard-to-break Windows resource governor\n\
\n\
USAGE:\n\
    hush <COMMAND> [OPTIONS]\n\
\n\
COMMANDS:\n\
    run [--observe-only]      Start the resident background agent\n\
    watch --agent-pid <PID>   Run the watchdog role for an agent process\n\
    probe-audio               List audible process IDs and exit\n\
    status                    Show live agent mode, slots, counters, and memory\n\
    explain <PID|NAME>        Explain recent decisions for a process\n\
    pause                     Restore all managed processes and pause actuation\n\
    resume                    Resume actuation after pause\n\
    stop                      Restore all processes and cleanly stop agent + watchdog\n\
    doctor [--mem]            Run self-tests and check Private Bytes / Private WS budget\n\
    audit                     Inspect orphan-audit state\n\
    bench                     Run local benchmark helpers\n\
    reset-safe-mode           Clear the crash-loop safe-mode lock\n\
    install                   Register per-user logon autostart (HKCU Run)\n\
    uninstall [--restore]     Remove autostart (and restore all processes first)\n\
    bundle [--redact]         Export diagnostics for bug reports\n\
    --help, -h                Show this help message\n\
    --version, -V             Show version information\n"
}
