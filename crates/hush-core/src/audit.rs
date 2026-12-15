//! Size-capped append-only orphan audit log (`hush audit`, §10.6, F28).
//!
//! Records every `apply`, `restore`, `owner_changed`, and `exited` event in tab-separated
//! lines so `bench/census.py` can prove 0 unexplained orphan candidates during 72 h soaks.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::types::{AttributeMask, ProcessIdentity};

/// Hard 10 MB cap on the audit log file (§10.6, INV-8).
pub const MAX_AUDIT_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// Event kind written to the orphan audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEventKind {
    Apply,
    Restore,
    OwnerChanged,
    ProcessExited,
}

impl AuditEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Restore => "restore",
            Self::OwnerChanged => "owner_changed",
            Self::ProcessExited => "process_exited",
        }
    }
}

/// Single structured audit record matching §10.6 columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    pub monotonic_ms: u64,
    pub identity: ProcessIdentity,
    pub kind: AuditEventKind,
    pub attr_mask: AttributeMask,
    pub before_value: u32,
    pub after_value: u32,
}

impl AuditRecord {
    /// Formats one deterministic tab-separated line.
    pub fn format_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t0x{:02x}\t{}\t{}\n",
            self.monotonic_ms,
            self.identity.pid.as_u32(),
            self.identity.ctime.as_u64(),
            self.kind.as_str(),
            self.attr_mask.bits(),
            self.before_value,
            self.after_value
        )
    }
}

/// Appends one `AuditRecord` to `path`, refusing to exceed `max_bytes` (default 10 MB).
///
/// Returns `Ok(true)` if written, `Ok(false)` if capped, or `Err` on I/O failure.
pub fn append_audit_record(
    path: &Path,
    record: &AuditRecord,
    max_bytes: u64,
) -> Result<bool, String> {
    let line = record.format_line();
    let current_size = fs::metadata(path).map_or(0, |m| m.len());
    if current_size.saturating_add(line.len() as u64) > max_bytes {
        return Ok(false);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    Ok(true)
}
