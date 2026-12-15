//! Zero-dependency `config.toml` parser, validator, profile model, and last-known-good
//! fallback (§5.7, §11, §12.5).
//!
//! Intentionally avoids `serde` and `toml` crates to keep direct dependencies minimal
//! and eliminate proc-macro build weight while enforcing strict size & schema bounds.

use core::fmt;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::checkpoint::write_atomic;

/// Hard upper bound on `config.toml` size (64 KiB, §11).
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Supported `schema_version` in this release (§5.7, §12.5).
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// Operating profile selected in `[general].mode` (§5.7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProfileMode {
    #[default]
    Balanced,
    Observe,
    Battery,
    Performance,
    Presentation,
}

impl ProfileMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "balanced" => Some(Self::Balanced),
            "observe" | "observe_only" | "observe-only" => Some(Self::Observe),
            "battery" | "battery_saver" | "battery-saver" => Some(Self::Battery),
            "performance" | "game" => Some(Self::Performance),
            "presentation" | "focus" => Some(Self::Presentation),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Observe => "observe",
            Self::Battery => "battery",
            Self::Performance => "performance",
            Self::Presentation => "presentation",
        }
    }
}

/// User-defined `[[rule]]` entry (§5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRule {
    pub image: String,
    pub signer: Option<String>,
    pub action: String,
}

/// Validated runtime configuration for Hush v2.1.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct HushConfig {
    pub schema_version: u32,
    pub mode: ProfileMode,
    pub stand_down_on_fullscreen: bool,
    pub i_know_what_i_am_doing: bool,
    pub demote_enabled: bool,
    pub grace_ac_sec: u32,
    pub grace_battery_sec: u32,
    pub grace_saver_sec: u32,
    pub grace_locked_sec: u32,
    pub hog_enabled: bool,
    pub hog_cpu_percent: u8,
    pub hog_sustained_seconds: u32,
    pub hog_restore_calm_seconds: u32,
    pub wip_foreground_within_minutes: u32,
    pub wip_cpu_percent_30s: u8,
    pub wip_exempt_unless_battery_below: u8,
    pub audio_probe_display_on_sec: u32,
    pub audio_probe_display_off_sec: u32,
    pub audio_probe_kill_after_ms: u32,
    pub reconcile_seconds: u32,
    pub guard_seconds: u32,
    pub private_ws_ceiling_mb: u32,
    pub warm_ring_size: usize,
    pub input_shield_enabled: bool,
    pub io_lane_enabled: bool,
    pub rules: Vec<UserRule>,
}

impl Default for HushConfig {
    fn default() -> Self {
        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            mode: ProfileMode::Balanced,
            stand_down_on_fullscreen: true,
            i_know_what_i_am_doing: false,
            demote_enabled: true,
            grace_ac_sec: 45,
            grace_battery_sec: 20,
            grace_saver_sec: 10,
            grace_locked_sec: 0,
            hog_enabled: true,
            hog_cpu_percent: 25,
            hog_sustained_seconds: 8,
            hog_restore_calm_seconds: 10,
            wip_foreground_within_minutes: 10,
            wip_cpu_percent_30s: 15,
            wip_exempt_unless_battery_below: 20,
            audio_probe_display_on_sec: 30,
            audio_probe_display_off_sec: 60,
            audio_probe_kill_after_ms: 250,
            reconcile_seconds: 15,
            guard_seconds: 60,
            private_ws_ceiling_mb: 6,
            warm_ring_size: 3,
            input_shield_enabled: true,
            io_lane_enabled: true,
            rules: Vec::new(),
        }
    }
}

impl HushConfig {
    /// Returns the lowercase set of `ignore` image names/patterns for `EligibilityContext`.
    pub fn user_ignore_names(&self) -> BTreeSet<String> {
        self.rules
            .iter()
            .filter(|r| r.action.eq_ignore_ascii_case("ignore"))
            .map(|r| r.image.to_ascii_lowercase())
            .collect()
    }

    /// Serializes a clean canonical TOML snapshot for last-known-good (`config.lkg.toml`).
    pub fn to_canonical_toml(&self) -> String {
        use core::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "schema_version = {}", self.schema_version);
        let _ = writeln!(out, "\n[general]");
        let _ = writeln!(out, "mode = \"{}\"", self.mode.as_str());
        let _ = writeln!(
            out,
            "stand_down_on_fullscreen = {}",
            self.stand_down_on_fullscreen
        );
        let _ = writeln!(
            out,
            "i_know_what_i_am_doing = {}",
            self.i_know_what_i_am_doing
        );
        let _ = writeln!(out, "\n[demote]");
        let _ = writeln!(out, "enabled = {}", self.demote_enabled);
        let _ = writeln!(
            out,
            "grace_seconds = {{ ac = {}, battery = {}, saver = {}, locked = {} }}",
            self.grace_ac_sec, self.grace_battery_sec, self.grace_saver_sec, self.grace_locked_sec
        );
        let _ = writeln!(out, "\n[hog_governor]");
        let _ = writeln!(out, "enabled = {}", self.hog_enabled);
        let _ = writeln!(out, "cpu_percent = {}", self.hog_cpu_percent);
        let _ = writeln!(out, "sustained_seconds = {}", self.hog_sustained_seconds);
        let _ = writeln!(
            out,
            "restore_after_calm_seconds = {}",
            self.hog_restore_calm_seconds
        );
        let _ = writeln!(out, "\n[work_in_progress]");
        let _ = writeln!(
            out,
            "foreground_within_minutes = {}",
            self.wip_foreground_within_minutes
        );
        let _ = writeln!(out, "cpu_percent_30s = {}", self.wip_cpu_percent_30s);
        let _ = writeln!(
            out,
            "exempt_unless_battery_below = {}",
            self.wip_exempt_unless_battery_below
        );
        let _ = writeln!(out, "\n[audio_probe]");
        let _ = writeln!(
            out,
            "interval_seconds = {{ display_on = {}, display_off = {} }}",
            self.audio_probe_display_on_sec, self.audio_probe_display_off_sec
        );
        let _ = writeln!(out, "kill_after_ms = {}", self.audio_probe_kill_after_ms);
        let _ = writeln!(out, "\n[ticks]");
        let _ = writeln!(out, "reconcile_seconds = {}", self.reconcile_seconds);
        let _ = writeln!(out, "guard_seconds = {}", self.guard_seconds);
        let _ = writeln!(out, "\n[budget]");
        let _ = writeln!(
            out,
            "private_ws_ceiling_mb = {}",
            self.private_ws_ceiling_mb
        );
        let _ = writeln!(out, "\n[warm_ring]");
        let _ = writeln!(out, "size = {}", self.warm_ring_size);
        let _ = writeln!(out, "\n[input_shield]");
        let _ = writeln!(out, "enabled = {}", self.input_shield_enabled);
        let _ = writeln!(out, "io_lane_enabled = {}", self.io_lane_enabled);
        for rule in &self.rules {
            let _ = writeln!(out, "\n[[rule]]");
            if let Some(signer) = &rule.signer {
                let _ = writeln!(
                    out,
                    "match = {{ image = \"{}\", signer = \"{}\" }}",
                    escape_toml_str(&rule.image),
                    escape_toml_str(signer)
                );
            } else {
                let _ = writeln!(
                    out,
                    "match = {{ image = \"{}\" }}",
                    escape_toml_str(&rule.image)
                );
            }
            let _ = writeln!(out, "action = \"{}\"", escape_toml_str(&rule.action));
        }
        out
    }
}

fn escape_toml_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Structured configuration parse/validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    TooLarge { bytes: usize, max: usize },
    UnsupportedSchema(u32),
    Syntax { line: usize, message: String },
    InvalidValue { field: &'static str, detail: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { bytes, max } => {
                write!(f, "config file too large ({bytes} bytes > {max} bytes)")
            }
            Self::UnsupportedSchema(v) => write!(
                f,
                "unsupported config schema_version {v} (expected {SUPPORTED_SCHEMA_VERSION})"
            ),
            Self::Syntax { line, message } => {
                write!(f, "config syntax error on line {line}: {message}")
            }
            Self::InvalidValue { field, detail } => {
                write!(f, "invalid config value for `{field}`: {detail}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Source used to load the active configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLoadSource {
    Primary,
    LastKnownGood,
    Default,
}

/// Outcome of loading `config.toml` with automatic last-known-good fallback (§12.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoadResult {
    pub config: HushConfig,
    pub source: ConfigLoadSource,
    pub warning: Option<String>,
}

/// Loads `config_path` with size cap, validation, and automatic `lkg_path` fallback.
pub fn load_config_with_lkg(config_path: &Path, lkg_path: &Path) -> ConfigLoadResult {
    if config_path.exists() {
        match read_bounded_config(config_path) {
            Ok(cfg) => {
                let _ = write_atomic(lkg_path, cfg.to_canonical_toml().as_bytes());
                return ConfigLoadResult {
                    config: cfg,
                    source: ConfigLoadSource::Primary,
                    warning: None,
                };
            }
            Err(primary_err) => {
                if lkg_path.exists() {
                    if let Ok(lkg_cfg) = read_bounded_config(lkg_path) {
                        return ConfigLoadResult {
                            config: lkg_cfg,
                            source: ConfigLoadSource::LastKnownGood,
                            warning: Some(format!(
                                "primary config invalid ({primary_err}); loaded last-known-good"
                            )),
                        };
                    }
                }
                return ConfigLoadResult {
                    config: HushConfig::default(),
                    source: ConfigLoadSource::Default,
                    warning: Some(format!(
                        "primary config invalid ({primary_err}); using built-in defaults"
                    )),
                };
            }
        }
    }

    ConfigLoadResult {
        config: HushConfig::default(),
        source: ConfigLoadSource::Default,
        warning: None,
    }
}

fn read_bounded_config(path: &Path) -> Result<HushConfig, ConfigError> {
    let meta = fs::metadata(path).map_err(|err| ConfigError::InvalidValue {
        field: "config_path",
        detail: err.to_string(),
    })?;
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            bytes: len,
            max: MAX_CONFIG_BYTES,
        });
    }
    let raw = fs::read_to_string(path).map_err(|err| ConfigError::InvalidValue {
        field: "config_path",
        detail: err.to_string(),
    })?;
    parse_config_toml(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    General,
    Demote,
    HogGovernor,
    WorkInProgress,
    AudioProbe,
    Ticks,
    Budget,
    WarmRing,
    InputShield,
    Rule,
}

/// Parses and validates a `config.toml` document with zero external dependencies.
#[allow(clippy::too_many_lines)]
pub fn parse_config_toml(input: &str) -> Result<HushConfig, ConfigError> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            bytes: input.len(),
            max: MAX_CONFIG_BYTES,
        });
    }

    let mut cfg = HushConfig::default();
    let mut section = Section::Root;
    let mut seen_schema = false;
    let mut current_rule: Option<UserRule> = None;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line == "[[rule]]" {
            if let Some(rule) = current_rule.take() {
                validate_and_push_rule(&mut cfg, rule)?;
            }
            section = Section::Rule;
            current_rule = Some(UserRule {
                image: String::new(),
                signer: None,
                action: String::from("ignore"),
            });
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            if let Some(rule) = current_rule.take() {
                validate_and_push_rule(&mut cfg, rule)?;
            }
            let header = line[1..line.len() - 1].trim();
            section = match header {
                "general" => Section::General,
                "demote" => Section::Demote,
                "hog_governor" => Section::HogGovernor,
                "work_in_progress" => Section::WorkInProgress,
                "audio_probe" => Section::AudioProbe,
                "ticks" => Section::Ticks,
                "budget" => Section::Budget,
                "warm_ring" => Section::WarmRing,
                "input_shield" => Section::InputShield,
                other => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown section `[{other}]`"),
                    });
                }
            };
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(ConfigError::Syntax {
                line: line_no,
                message: String::from("expected `key = value`"),
            });
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        match section {
            Section::Root => {
                if key == "schema_version" {
                    let ver = parse_u32(val, "schema_version", line_no)?;
                    if ver != SUPPORTED_SCHEMA_VERSION {
                        return Err(ConfigError::UnsupportedSchema(ver));
                    }
                    cfg.schema_version = ver;
                    seen_schema = true;
                } else {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unexpected root key `{key}`"),
                    });
                }
            }
            Section::General => match key {
                "mode" => {
                    let s = parse_quoted_str(val, line_no)?;
                    cfg.mode = ProfileMode::parse(&s).ok_or_else(|| ConfigError::InvalidValue {
                        field: "general.mode",
                        detail: format!("unknown profile `{s}`"),
                    })?;
                }
                "stand_down_on_fullscreen" => {
                    cfg.stand_down_on_fullscreen = parse_bool(val, line_no)?;
                }
                "i_know_what_i_am_doing" => {
                    cfg.i_know_what_i_am_doing = parse_bool(val, line_no)?;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [general]"),
                    });
                }
            },
            Section::Demote => match key {
                "enabled" => cfg.demote_enabled = parse_bool(val, line_no)?,
                "grace_seconds" => {
                    for (k, v) in parse_inline_table(val, line_no)? {
                        let sec = parse_u32(&v, "demote.grace_seconds", line_no)?;
                        if sec > 3_600 {
                            return Err(ConfigError::InvalidValue {
                                field: "demote.grace_seconds",
                                detail: String::from("must be <= 3600 seconds"),
                            });
                        }
                        match k.as_str() {
                            "ac" => cfg.grace_ac_sec = sec,
                            "battery" => cfg.grace_battery_sec = sec,
                            "saver" => cfg.grace_saver_sec = sec,
                            "locked" => cfg.grace_locked_sec = sec,
                            other => {
                                return Err(ConfigError::Syntax {
                                    line: line_no,
                                    message: format!("unknown grace_seconds key `{other}`"),
                                });
                            }
                        }
                    }
                }
                "apply" | "population" => {}
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [demote]"),
                    });
                }
            },
            Section::HogGovernor => match key {
                "enabled" => cfg.hog_enabled = parse_bool(val, line_no)?,
                "cpu_percent" => {
                    let pct = parse_u32(val, "hog_governor.cpu_percent", line_no)?;
                    if !(5..=100).contains(&pct) {
                        return Err(ConfigError::InvalidValue {
                            field: "hog_governor.cpu_percent",
                            detail: String::from("must be in 5..=100"),
                        });
                    }
                    cfg.hog_cpu_percent = u8::try_from(pct).unwrap_or(25);
                }
                "sustained_seconds" => {
                    let s = parse_u32(val, "hog_governor.sustained_seconds", line_no)?;
                    if !(1..=600).contains(&s) {
                        return Err(ConfigError::InvalidValue {
                            field: "hog_governor.sustained_seconds",
                            detail: String::from("must be in 1..=600"),
                        });
                    }
                    cfg.hog_sustained_seconds = s;
                }
                "restore_after_calm_seconds" => {
                    let s = parse_u32(val, "hog_governor.restore_after_calm_seconds", line_no)?;
                    if !(1..=600).contains(&s) {
                        return Err(ConfigError::InvalidValue {
                            field: "hog_governor.restore_after_calm_seconds",
                            detail: String::from("must be in 1..=600"),
                        });
                    }
                    cfg.hog_restore_calm_seconds = s;
                }
                "action" => {
                    let _ = parse_quoted_str(val, line_no)?;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [hog_governor]"),
                    });
                }
            },
            Section::WorkInProgress => match key {
                "foreground_within_minutes" => {
                    cfg.wip_foreground_within_minutes =
                        parse_u32(val, "work_in_progress.foreground_within_minutes", line_no)?;
                }
                "cpu_percent_30s" => {
                    let pct = parse_u32(val, "work_in_progress.cpu_percent_30s", line_no)?;
                    if !(1..=100).contains(&pct) {
                        return Err(ConfigError::InvalidValue {
                            field: "work_in_progress.cpu_percent_30s",
                            detail: String::from("must be in 1..=100"),
                        });
                    }
                    cfg.wip_cpu_percent_30s = u8::try_from(pct).unwrap_or(15);
                }
                "exempt_unless_battery_below" => {
                    let pct =
                        parse_u32(val, "work_in_progress.exempt_unless_battery_below", line_no)?;
                    if pct > 100 {
                        return Err(ConfigError::InvalidValue {
                            field: "work_in_progress.exempt_unless_battery_below",
                            detail: String::from("must be <= 100"),
                        });
                    }
                    cfg.wip_exempt_unless_battery_below = u8::try_from(pct).unwrap_or(20);
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [work_in_progress]"),
                    });
                }
            },
            Section::AudioProbe => match key {
                "mode" => {
                    let _ = parse_quoted_str(val, line_no)?;
                }
                "interval_seconds" => {
                    for (k, v) in parse_inline_table(val, line_no)? {
                        let sec = parse_u32(&v, "audio_probe.interval_seconds", line_no)?;
                        if !(5..=3_600).contains(&sec) {
                            return Err(ConfigError::InvalidValue {
                                field: "audio_probe.interval_seconds",
                                detail: String::from("must be in 5..=3600"),
                            });
                        }
                        match k.as_str() {
                            "display_on" => cfg.audio_probe_display_on_sec = sec,
                            "display_off" => cfg.audio_probe_display_off_sec = sec,
                            other => {
                                return Err(ConfigError::Syntax {
                                    line: line_no,
                                    message: format!("unknown interval_seconds key `{other}`"),
                                });
                            }
                        }
                    }
                }
                "kill_after_ms" => {
                    let ms = parse_u32(val, "audio_probe.kill_after_ms", line_no)?;
                    if !(50..=5_000).contains(&ms) {
                        return Err(ConfigError::InvalidValue {
                            field: "audio_probe.kill_after_ms",
                            detail: String::from("must be in 50..=5000"),
                        });
                    }
                    cfg.audio_probe_kill_after_ms = ms;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [audio_probe]"),
                    });
                }
            },
            Section::Ticks => match key {
                "reconcile_seconds" => {
                    let s = parse_u32(val, "ticks.reconcile_seconds", line_no)?;
                    if !(5..=300).contains(&s) {
                        return Err(ConfigError::InvalidValue {
                            field: "ticks.reconcile_seconds",
                            detail: String::from("must be in 5..=300"),
                        });
                    }
                    cfg.reconcile_seconds = s;
                }
                "guard_seconds" => {
                    let s = parse_u32(val, "ticks.guard_seconds", line_no)?;
                    if !(10..=600).contains(&s) {
                        return Err(ConfigError::InvalidValue {
                            field: "ticks.guard_seconds",
                            detail: String::from("must be in 10..=600"),
                        });
                    }
                    cfg.guard_seconds = s;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [ticks]"),
                    });
                }
            },
            Section::Budget => match key {
                "private_ws_ceiling_mb" => {
                    let mb = parse_u32(val, "budget.private_ws_ceiling_mb", line_no)?;
                    if !(1..=64).contains(&mb) {
                        return Err(ConfigError::InvalidValue {
                            field: "budget.private_ws_ceiling_mb",
                            detail: String::from("must be in 1..=64"),
                        });
                    }
                    cfg.private_ws_ceiling_mb = mb;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [budget]"),
                    });
                }
            },
            Section::WarmRing => match key {
                "size" => {
                    let sz = parse_u32(val, "warm_ring.size", line_no)?;
                    if sz > 8 {
                        return Err(ConfigError::InvalidValue {
                            field: "warm_ring.size",
                            detail: String::from("must be in 0..=8"),
                        });
                    }
                    cfg.warm_ring_size = sz as usize;
                }
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [warm_ring]"),
                    });
                }
            },
            Section::InputShield => match key {
                "enabled" => cfg.input_shield_enabled = parse_bool(val, line_no)?,
                "io_lane_enabled" => cfg.io_lane_enabled = parse_bool(val, line_no)?,
                _ => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: format!("unknown key `{key}` in [input_shield]"),
                    });
                }
            },
            Section::Rule => {
                let Some(rule) = current_rule.as_mut() else {
                    continue;
                };
                match key {
                    "match" => {
                        for (k, v) in parse_inline_table(val, line_no)? {
                            let s = parse_quoted_str(&v, line_no)?;
                            match k.as_str() {
                                "image" => rule.image = s,
                                "signer" => rule.signer = Some(s),
                                other => {
                                    return Err(ConfigError::Syntax {
                                        line: line_no,
                                        message: format!("unknown rule match key `{other}`"),
                                    });
                                }
                            }
                        }
                    }
                    "action" => {
                        let act = parse_quoted_str(val, line_no)?;
                        if !matches!(act.as_str(), "ignore" | "demote") {
                            return Err(ConfigError::InvalidValue {
                                field: "rule.action",
                                detail: format!("unsupported rule action `{act}`"),
                            });
                        }
                        rule.action = act;
                    }
                    _ => {
                        return Err(ConfigError::Syntax {
                            line: line_no,
                            message: format!("unknown key `{key}` in [[rule]]"),
                        });
                    }
                }
            }
        }
    }

    if let Some(rule) = current_rule.take() {
        validate_and_push_rule(&mut cfg, rule)?;
    }

    if !seen_schema {
        return Err(ConfigError::InvalidValue {
            field: "schema_version",
            detail: String::from("missing required `schema_version = 2`"),
        });
    }

    Ok(cfg)
}

fn validate_and_push_rule(cfg: &mut HushConfig, rule: UserRule) -> Result<(), ConfigError> {
    if rule.image.trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "rule.match.image",
            detail: String::from("rule image pattern cannot be empty"),
        });
    }
    if cfg.rules.len() >= 128 {
        return Err(ConfigError::InvalidValue {
            field: "rule",
            detail: String::from("maximum 128 user rules supported"),
        });
    }
    cfg.rules.push(rule);
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_str(raw: &str, line_no: usize) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return Err(ConfigError::Syntax {
            line: line_no,
            message: format!("expected quoted string, got `{trimmed}`"),
        });
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    Ok(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

fn parse_bool(raw: &str, line_no: usize) -> Result<bool, ConfigError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ConfigError::Syntax {
            line: line_no,
            message: format!("expected boolean, got `{other}`"),
        }),
    }
}

fn parse_u32(raw: &str, field: &'static str, line_no: usize) -> Result<u32, ConfigError> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| ConfigError::InvalidValue {
            field,
            detail: format!(
                "line {line_no}: expected unsigned integer, got `{}`",
                raw.trim()
            ),
        })
}

fn parse_inline_table(raw: &str, line_no: usize) -> Result<Vec<(String, String)>, ConfigError> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err(ConfigError::Syntax {
            line: line_no,
            message: format!("expected inline table `{{ ... }}`, got `{trimmed}`"),
        });
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                items.push(inner[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    items.push(inner[start..].trim());

    let mut pairs = Vec::with_capacity(items.len());
    for item in items {
        if item.is_empty() {
            continue;
        }
        let Some((k, v)) = item.split_once('=') else {
            return Err(ConfigError::Syntax {
                line: line_no,
                message: format!("expected `key = value` inside inline table, got `{item}`"),
            });
        };
        pairs.push((k.trim().to_owned(), v.trim().to_owned()));
    }
    Ok(pairs)
}

/// Zero-dependency case-insensitive glob matcher supporting `*` and `?` (§4.6).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
