//! Double-fault CRC32 checkpoint (`ledger.ckpt`, §6.2, C-05, C-14).
//!
//! Persists active undo slots plus `safe_until_ms` and `crash_count` atomically to disk
//! so even if BOTH the agent and watchdog are killed simultaneously, the next start
//! reconciles safely with full identity checks (INV-3) and CRC32 corruption rejection (C-14).

use core::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::ledger::{SharedLedger, SlotSnapshot, LEDGER_CAPACITY};
use crate::types::{
    AttributeMask, CreationTime, IoPriority, MemoryPriority, Pid, PriorityClass, ProcessIdentity,
    QosState,
};

const CHECKPOINT_MAGIC: [u8; 4] = *b"HCKP";
const CHECKPOINT_VERSION: u32 = 2;
const HEADER_BYTES: usize = 24;
const SLOT_BYTES: usize = 56;
const CRC_BYTES: usize = 4;

/// Decoded, integrity-verified checkpoint data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointData {
    pub safe_until_ms: u64,
    pub crash_count: u32,
    pub slots: Vec<SlotSnapshot>,
}

/// Structured checkpoint serialization or integrity error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    Corrupted(&'static str),
    Io(String),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupted(reason) => write!(f, "corrupted checkpoint: {reason}"),
            Self::Io(msg) => write!(f, "checkpoint I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CheckpointError {}

/// Computes standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`) with zero external crates.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    !crc
}

/// Encodes the live ledger state (active slots + crash/safe-mode metadata) with a trailing CRC32.
pub fn encode_ledger_checkpoint(ledger: &SharedLedger) -> Vec<u8> {
    let slots = ledger.snapshot_active_slots();
    let safe_until_ms = ledger
        .header
        .safe_until_ms
        .load(core::sync::atomic::Ordering::Acquire);
    let crash_count = ledger
        .header
        .crash_count
        .load(core::sync::atomic::Ordering::Acquire);

    let data = CheckpointData {
        safe_until_ms,
        crash_count,
        slots,
    };
    encode_checkpoint(&data)
}

/// Encodes `CheckpointData` into a deterministic little-endian byte buffer with CRC32.
pub fn encode_checkpoint(data: &CheckpointData) -> Vec<u8> {
    let slot_count = data.slots.len().min(LEDGER_CAPACITY);
    let total_len = HEADER_BYTES + slot_count * SLOT_BYTES + CRC_BYTES;
    let mut buf = Vec::with_capacity(total_len);

    buf.extend_from_slice(&CHECKPOINT_MAGIC);
    buf.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
    buf.extend_from_slice(&data.safe_until_ms.to_le_bytes());
    buf.extend_from_slice(&data.crash_count.to_le_bytes());
    let slot_count_u32 = u32::try_from(slot_count).unwrap_or(0);
    buf.extend_from_slice(&slot_count_u32.to_le_bytes());

    for slot in data.slots.iter().take(slot_count) {
        buf.extend_from_slice(&slot.identity.pid.as_u32().to_le_bytes());
        buf.extend_from_slice(&slot.identity.ctime.as_u64().to_le_bytes());
        buf.extend_from_slice(&u32::from(slot.mask.bits()).to_le_bytes());
        buf.extend_from_slice(
            &slot
                .prio_orig
                .map_or(0, PriorityClass::to_raw)
                .to_le_bytes(),
        );
        buf.extend_from_slice(
            &slot
                .prio_applied
                .map_or(0, PriorityClass::to_raw)
                .to_le_bytes(),
        );
        buf.extend_from_slice(&slot.qos_orig.control_mask.to_le_bytes());
        buf.extend_from_slice(&slot.qos_orig.state_mask.to_le_bytes());
        buf.extend_from_slice(&slot.qos_applied.control_mask.to_le_bytes());
        buf.extend_from_slice(&slot.qos_applied.state_mask.to_le_bytes());
        buf.extend_from_slice(
            &slot
                .mem_orig
                .map_or(0, MemoryPriority::to_raw)
                .to_le_bytes(),
        );
        buf.extend_from_slice(
            &slot
                .mem_applied
                .map_or(0, MemoryPriority::to_raw)
                .to_le_bytes(),
        );
        buf.extend_from_slice(&slot.io_orig.map_or(0, IoPriority::to_raw).to_le_bytes());
        buf.extend_from_slice(&slot.io_applied.map_or(0, IoPriority::to_raw).to_le_bytes());
    }

    let crc = crc32_ieee(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

/// Decodes and strictly validates a checkpoint byte buffer (C-14: never panics on garbage).
#[allow(clippy::too_many_lines)]
pub fn decode_checkpoint(bytes: &[u8]) -> Result<CheckpointData, CheckpointError> {
    if bytes.len() < HEADER_BYTES + CRC_BYTES {
        return Err(CheckpointError::Corrupted("file shorter than header + CRC"));
    }

    let (payload, crc_tail) = bytes.split_at(bytes.len() - CRC_BYTES);
    let expected_crc = read_u32_le(crc_tail, 0)?;
    let actual_crc = crc32_ieee(payload);
    if expected_crc != actual_crc {
        return Err(CheckpointError::Corrupted("CRC32 mismatch"));
    }

    if payload.get(0..4) != Some(&CHECKPOINT_MAGIC) {
        return Err(CheckpointError::Corrupted("invalid checkpoint magic"));
    }
    let version = read_u32_le(payload, 4)?;
    if version != CHECKPOINT_VERSION {
        return Err(CheckpointError::Corrupted("unsupported checkpoint version"));
    }

    let safe_until_ms = read_u64_le(payload, 8)?;
    let crash_count = read_u32_le(payload, 16)?;
    let slot_count = usize::try_from(read_u32_le(payload, 20)?)
        .map_err(|_| CheckpointError::Corrupted("slot count overflow"))?;
    if slot_count > LEDGER_CAPACITY {
        return Err(CheckpointError::Corrupted("slot count exceeds 256"));
    }

    let expected_payload_len = HEADER_BYTES + slot_count * SLOT_BYTES;
    if payload.len() != expected_payload_len {
        return Err(CheckpointError::Corrupted("payload length mismatch"));
    }

    let mut slots = Vec::with_capacity(slot_count);
    for i in 0..slot_count {
        let off = HEADER_BYTES + i * SLOT_BYTES;
        let pid = Pid(read_u32_le(payload, off)?);
        let ctime = CreationTime(read_u64_le(payload, off + 4)?);
        let mask_raw = read_u32_le(payload, off + 12)?;
        let mask_u8 =
            u8::try_from(mask_raw).map_err(|_| CheckpointError::Corrupted("invalid mask"))?;
        let mask = AttributeMask::from_bits_strict(mask_u8)
            .ok_or(CheckpointError::Corrupted("unknown mask bits"))?;
        if mask.is_empty() || pid.as_u32() == 0 {
            return Err(CheckpointError::Corrupted("empty mask or zero PID"));
        }

        let prio_orig = if mask.contains(AttributeMask::PRIORITY) {
            Some(
                PriorityClass::from_raw(read_u32_le(payload, off + 16)?)
                    .ok_or(CheckpointError::Corrupted("invalid prio_orig"))?,
            )
        } else {
            None
        };
        let prio_applied = if mask.contains(AttributeMask::PRIORITY) {
            Some(
                PriorityClass::from_raw(read_u32_le(payload, off + 20)?)
                    .ok_or(CheckpointError::Corrupted("invalid prio_applied"))?,
            )
        } else {
            None
        };

        let qos_orig = QosState {
            control_mask: read_u32_le(payload, off + 24)?,
            state_mask: read_u32_le(payload, off + 28)?,
        };
        let qos_applied = QosState {
            control_mask: read_u32_le(payload, off + 32)?,
            state_mask: read_u32_le(payload, off + 36)?,
        };

        let mem_orig = if mask.contains(AttributeMask::MEMORY) {
            Some(
                MemoryPriority::from_raw(read_u32_le(payload, off + 40)?)
                    .ok_or(CheckpointError::Corrupted("invalid mem_orig"))?,
            )
        } else {
            None
        };
        let mem_applied = if mask.contains(AttributeMask::MEMORY) {
            Some(
                MemoryPriority::from_raw(read_u32_le(payload, off + 44)?)
                    .ok_or(CheckpointError::Corrupted("invalid mem_applied"))?,
            )
        } else {
            None
        };
        let io_orig = if mask.contains(AttributeMask::IO_PRIORITY) {
            Some(
                IoPriority::from_raw(read_u32_le(payload, off + 48)?)
                    .ok_or(CheckpointError::Corrupted("invalid io_orig"))?,
            )
        } else {
            None
        };
        let io_applied = if mask.contains(AttributeMask::IO_PRIORITY) {
            Some(
                IoPriority::from_raw(read_u32_le(payload, off + 52)?)
                    .ok_or(CheckpointError::Corrupted("invalid io_applied"))?,
            )
        } else {
            None
        };

        slots.push(SlotSnapshot {
            identity: ProcessIdentity { pid, ctime },
            mask,
            prio_orig,
            prio_applied,
            qos_orig,
            qos_applied,
            mem_orig,
            mem_applied,
            io_orig,
            io_applied,
        });
    }

    Ok(CheckpointData {
        safe_until_ms,
        crash_count,
        slots,
    })
}

/// Writes `bytes` atomically via a sibling `.tmp` file, `sync_all`, and rename (§6.2).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CheckpointError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| CheckpointError::Io(e.to_string()))?;
        }
    }

    let tmp_path = path.with_extension("ckpt.tmp");
    {
        let mut file = File::create(&tmp_path).map_err(|e| CheckpointError::Io(e.to_string()))?;
        file.write_all(bytes)
            .map_err(|e| CheckpointError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| CheckpointError::Io(e.to_string()))?;
    }

    fs::rename(&tmp_path, path).map_err(|e| CheckpointError::Io(e.to_string()))?;
    Ok(())
}

/// Reads and validates a checkpoint file from disk.
pub fn read_checkpoint_file(path: &Path) -> Result<CheckpointData, CheckpointError> {
    let bytes = fs::read(path).map_err(|e| CheckpointError::Io(e.to_string()))?;
    decode_checkpoint(&bytes)
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, CheckpointError> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or(CheckpointError::Corrupted("unexpected EOF reading u32"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| CheckpointError::Corrupted("u32 slice length mismatch"))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, CheckpointError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or(CheckpointError::Corrupted("unexpected EOF reading u64"))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| CheckpointError::Corrupted("u64 slice length mismatch"))?;
    Ok(u64::from_le_bytes(arr))
}
