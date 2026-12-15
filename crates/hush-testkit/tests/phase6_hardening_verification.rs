//! Phase 6 (Zero-Dependency `config.toml` Parser, Profiles, LKG Fallback,
//! Glob Matching, and Diagnostic ZIP Bundle + Redaction) adversarial verification suite.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hush_core::bundle::{encode_stored_zip, redact_process_name, write_bundle_zip, BundleEntry};
use hush_core::checkpoint::crc32_ieee;
use hush_core::config::{
    glob_match, load_config_with_lkg, parse_config_toml, ConfigError, ConfigLoadSource, HushConfig,
    ProfileMode, MAX_CONFIG_BYTES, SUPPORTED_SCHEMA_VERSION,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn valid_full_config_and_canonical_round_trip() -> Result<(), Box<dyn Error>> {
    let raw = r#"
schema_version = 2 # top comment

[general]
mode = "battery" # inline comment
stand_down_on_fullscreen = false
i_know_what_i_am_doing = true

[demote]
enabled = true
grace_seconds = { ac = 60, battery = 15, saver = 5, locked = 0 }

[hog_governor]
enabled = true
cpu_percent = 30
sustained_seconds = 12
restore_after_calm_seconds = 20

[work_in_progress]
foreground_within_minutes = 15
cpu_percent_30s = 20
exempt_unless_battery_below = 15

[audio_probe]
interval_seconds = { display_on = 45, display_off = 90 }
kill_after_ms = 300

[ticks]
reconcile_seconds = 20
guard_seconds = 90

[budget]
private_ws_ceiling_mb = 8

[[rule]]
match = { image = "MyGame*.exe", signer = "Example \\ Studio" }
action = "ignore"

[[rule]]
match = { image = "noisy_updater.exe" }
action = "demote"
"#;

    let parsed = parse_config_toml(raw)?;
    assert_eq!(parsed.schema_version, SUPPORTED_SCHEMA_VERSION);
    assert_eq!(parsed.mode, ProfileMode::Battery);
    assert!(!parsed.stand_down_on_fullscreen);
    assert!(parsed.i_know_what_i_am_doing);
    assert_eq!(parsed.grace_ac_sec, 60);
    assert_eq!(parsed.grace_battery_sec, 15);
    assert_eq!(parsed.grace_saver_sec, 5);
    assert_eq!(parsed.grace_locked_sec, 0);
    assert_eq!(parsed.hog_cpu_percent, 30);
    assert_eq!(parsed.hog_sustained_seconds, 12);
    assert_eq!(parsed.hog_restore_calm_seconds, 20);
    assert_eq!(parsed.wip_foreground_within_minutes, 15);
    assert_eq!(parsed.wip_cpu_percent_30s, 20);
    assert_eq!(parsed.wip_exempt_unless_battery_below, 15);
    assert_eq!(parsed.audio_probe_display_on_sec, 45);
    assert_eq!(parsed.audio_probe_display_off_sec, 90);
    assert_eq!(parsed.audio_probe_kill_after_ms, 300);
    assert_eq!(parsed.reconcile_seconds, 20);
    assert_eq!(parsed.guard_seconds, 90);
    assert_eq!(parsed.private_ws_ceiling_mb, 8);
    assert_eq!(parsed.rules.len(), 2);
    assert_eq!(parsed.rules[0].signer.as_deref(), Some("Example \\ Studio"));

    let ignores = parsed.user_ignore_names();
    assert!(ignores.contains("mygame*.exe"));
    assert!(!ignores.contains("noisy_updater.exe"));

    let canonical = parsed.to_canonical_toml();
    let reparsed = parse_config_toml(&canonical)?;
    assert_eq!(parsed, reparsed);
    Ok(())
}

#[test]
fn hostile_and_malformed_configs_are_rejected_without_panics() {
    // 1. Over 64 KiB cap.
    let huge = format!("schema_version = 2\n{}", "# padding\n".repeat(7_000));
    assert!(huge.len() > MAX_CONFIG_BYTES);
    assert!(matches!(
        parse_config_toml(&huge),
        Err(ConfigError::TooLarge { .. })
    ));

    // 2. Unsupported future schema version.
    let future = "schema_version = 99\n";
    assert_eq!(
        parse_config_toml(future),
        Err(ConfigError::UnsupportedSchema(99))
    );

    // 3. Missing schema_version.
    assert!(matches!(
        parse_config_toml("[general]\nmode = \"balanced\"\n"),
        Err(ConfigError::InvalidValue {
            field: "schema_version",
            ..
        })
    ));

    // 4. Out-of-range numeric bounds.
    let bad_bounds = [
        "schema_version = 2\n[hog_governor]\ncpu_percent = 4\n",
        "schema_version = 2\n[hog_governor]\ncpu_percent = 101\n",
        "schema_version = 2\n[hog_governor]\nsustained_seconds = 0\n",
        "schema_version = 2\n[hog_governor]\nrestore_after_calm_seconds = 601\n",
        "schema_version = 2\n[demote]\ngrace_seconds = { ac = 3601 }\n",
        "schema_version = 2\n[work_in_progress]\ncpu_percent_30s = 0\n",
        "schema_version = 2\n[work_in_progress]\nexempt_unless_battery_below = 101\n",
        "schema_version = 2\n[audio_probe]\ninterval_seconds = { display_on = 4 }\n",
        "schema_version = 2\n[audio_probe]\nkill_after_ms = 10\n",
        "schema_version = 2\n[ticks]\nreconcile_seconds = 2\n",
        "schema_version = 2\n[ticks]\nguard_seconds = 5\n",
        "schema_version = 2\n[budget]\nprivate_ws_ceiling_mb = 0\n",
        "schema_version = 2\n[budget]\nprivate_ws_ceiling_mb = 65\n",
    ];
    for case in bad_bounds {
        assert!(
            matches!(
                parse_config_toml(case),
                Err(ConfigError::InvalidValue { .. })
            ),
            "expected InvalidValue for:\n{case}"
        );
    }

    // 5. Malformed syntax, unknown keys/sections, bad rule action, >128 rules.
    let syntax_cases = [
        "schema_version = 2\n[unknown]\nx = 1\n",
        "schema_version = 2\n[general]\nmode = \"turbo\"\n",
        "schema_version = 2\n[general]\nstand_down_on_fullscreen = maybe\n",
        "schema_version = 2\nnot_a_kv_line\n",
        "schema_version = 2\n[demote]\ngrace_seconds = [1, 2]\n",
        "schema_version = 2\n[[rule]]\nmatch = { image = \"\" }\naction = \"ignore\"\n",
        "schema_version = 2\n[[rule]]\nmatch = { image = \"a.exe\" }\naction = \"kill\"\n",
    ];
    for case in syntax_cases {
        assert!(
            parse_config_toml(case).is_err(),
            "expected error for:\n{case}"
        );
    }

    let too_many_rules = format!(
        "schema_version = 2\n{}",
        "[[rule]]\nmatch = { image = \"app.exe\" }\naction = \"ignore\"\n".repeat(129)
    );
    assert!(matches!(
        parse_config_toml(&too_many_rules),
        Err(ConfigError::InvalidValue { field: "rule", .. })
    ));
}

#[test]
fn lkg_fallback_recovers_from_primary_corruption_and_double_corruption(
) -> Result<(), Box<dyn Error>> {
    let dir = TempDirGuard::new("hush_lkg")?;
    let primary = dir.path.join("config.toml");
    let lkg = dir.path.join("config.lkg.toml");

    // 1. Missing primary -> Default without warning.
    let res_missing = load_config_with_lkg(&primary, &lkg);
    assert_eq!(res_missing.source, ConfigLoadSource::Default);
    assert_eq!(res_missing.config, HushConfig::default());
    assert!(res_missing.warning.is_none());

    // 2. Valid primary -> Primary and writes canonical config.lkg.toml.
    fs::write(
        &primary,
        "schema_version = 2\n[general]\nmode = \"observe\"\n[budget]\nprivate_ws_ceiling_mb = 12\n",
    )?;
    let res_primary = load_config_with_lkg(&primary, &lkg);
    assert_eq!(res_primary.source, ConfigLoadSource::Primary);
    assert_eq!(res_primary.config.mode, ProfileMode::Observe);
    assert_eq!(res_primary.config.private_ws_ceiling_mb, 12);
    assert!(lkg.exists());

    // 3. Corrupt primary -> falls back to LastKnownGood preserving previous valid values.
    fs::write(&primary, "schema_version = 999\nbroken syntax")?;
    let res_lkg = load_config_with_lkg(&primary, &lkg);
    assert_eq!(res_lkg.source, ConfigLoadSource::LastKnownGood);
    assert_eq!(res_lkg.config.mode, ProfileMode::Observe);
    assert_eq!(res_lkg.config.private_ws_ceiling_mb, 12);
    assert!(res_lkg.warning.is_some());

    // 4. Corrupt both primary and LKG -> falls back cleanly to Default.
    fs::write(&lkg, "corrupt lkg")?;
    let res_default = load_config_with_lkg(&primary, &lkg);
    assert_eq!(res_default.source, ConfigLoadSource::Default);
    assert_eq!(res_default.config, HushConfig::default());
    assert!(res_default.warning.is_some());
    Ok(())
}

#[test]
fn glob_match_is_case_insensitive_and_non_backtracking() {
    assert!(glob_match("chrome*.exe", "CHROME_helper.EXE"));
    assert!(glob_match("app_?.exe", "app_1.exe"));
    assert!(!glob_match("app_?.exe", "app_12.exe"));
    assert!(glob_match("Exact.exe", "exact.exe"));

    // Pathological repeated wildcards must finish instantaneously without exponential blowup.
    let pattern = format!("{}z", "*a".repeat(30));
    let text = "a".repeat(80);
    assert!(!glob_match(&pattern, &text));
}

#[test]
fn stored_zip_and_redaction_are_valid_and_deterministic() -> Result<(), Box<dyn Error>> {
    let t1 = redact_process_name("Slack.exe");
    let t2 = redact_process_name("slack.exe");
    assert_eq!(t1, t2);
    assert!(t1.starts_with("redacted-"));
    assert!(!t1.to_ascii_lowercase().contains("slack"));

    let entries = vec![
        BundleEntry {
            name: String::from("status.txt"),
            data: b"state=Running\n".to_vec(),
        },
        BundleEntry {
            name: String::from("audit.tsv"),
            data: format!("1000\t123\t{t1}\tT2\n").into_bytes(),
        },
    ];

    let zip_bytes = encode_stored_zip(&entries)?;
    assert_eq!(&zip_bytes[0..4], &0x0403_4b50u32.to_le_bytes());

    // Verify EOCD at tail (no comment -> last 22 bytes).
    let eocd_start = zip_bytes.len() - 22;
    assert_eq!(
        &zip_bytes[eocd_start..eocd_start + 4],
        &0x0605_4b50u32.to_le_bytes()
    );
    let total_entries =
        u16::from_le_bytes([zip_bytes[eocd_start + 10], zip_bytes[eocd_start + 11]]);
    assert_eq!(total_entries, 2);

    // Verify CRC32 stored in first local file header at offset 14..18.
    let stored_crc =
        u32::from_le_bytes([zip_bytes[14], zip_bytes[15], zip_bytes[16], zip_bytes[17]]);
    assert_eq!(stored_crc, crc32_ieee(&entries[0].data));

    // Verify atomic file write on disk.
    let dir = TempDirGuard::new("hush_zip")?;
    let dest = dir.path.join("hush-bundle.zip");
    write_bundle_zip(&dest, &entries)?;
    assert_eq!(fs::read(&dest)?, zip_bytes);
    Ok(())
}
