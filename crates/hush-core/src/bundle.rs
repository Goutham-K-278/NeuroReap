//! Zero-dependency diagnostic bundle exporter (`hush bundle [--redact]`, §12.1, §11).
//!
//! Writes a standard stored ZIP archive (method 0, IEEE 802.3 CRC32) without
//! pulling in external `zip` or `flate2` crates. When `redact = true`, all process
//! names are replaced with deterministic `redacted-<fnv1a>` tokens so no private
//! app list leaves the user's machine.

use std::io;
use std::path::Path;

use crate::checkpoint::{crc32_ieee, write_atomic};

/// One file entry to include in a diagnostic ZIP bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleEntry {
    pub name: String,
    pub data: Vec<u8>,
}

/// Deterministic 64-bit FNV-1a redaction token for process names (`--redact`).
pub fn redact_process_name(name: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in name.as_bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("redacted-{hash:08x}")
}

/// Encodes `entries` as a valid standard stored (uncompressed) ZIP archive.
pub fn encode_stored_zip(entries: &[BundleEntry]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry name too long"))?;
        let data_len = u32::try_from(entry.data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip entry too large"))?;
        let local_offset = u32::try_from(out.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip archive too large"))?;
        let crc = crc32_ieee(&entry.data);

        // Local file header (30 bytes + filename).
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 = stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&entry.data);

        // Central directory file header (46 bytes + filename).
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // method 0 = stored
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip archive too large"))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "central dir too large"))?;
    let count = u16::try_from(entries.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many zip entries"))?;

    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes).
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

/// Atomically writes a diagnostic ZIP bundle to `dest`.
pub fn write_bundle_zip(dest: &Path, entries: &[BundleEntry]) -> io::Result<()> {
    let bytes = encode_stored_zip(entries)?;
    write_atomic(dest, &bytes).map_err(|err| io::Error::other(err.to_string()))
}
