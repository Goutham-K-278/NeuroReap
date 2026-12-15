//! Fixed-capacity, seqlock-protected decision ring (256 x 128 B = 32 KB).
//!
//! Designed for zero heap allocations on hot paths (INV-8) and lock-free
//! cross-process reads by `hush status` and `hush explain` (F35).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::types::{
    fnv1a_64_lowercase, AttributeMask, CreationTime, DecisionAction, DecisionReason, Pid,
};

/// Fixed number of slots in the decision ring (§4.1, §12.1).
pub const DECISION_RING_CAPACITY: usize = 256;

/// Maximum UTF-8 bytes stored for an image name inside a 128-byte record.
pub const MAX_IMAGE_NAME_BYTES: usize = 64;

/// Maximum seqlock read retries before treating a slot as torn/contended (F35).
const MAX_SEQLOCK_RETRIES: usize = 3;

/// Single 128-byte record inside the shared-memory decision ring.
///
/// Write protocol (seqlock):
/// 1. Increment `seq` to an odd number (`Release` fence via `AcqRel`).
/// 2. Write payload fields via atomic/plain stores while writer is single-threaded.
/// 3. Increment `seq` to an even number (`Release`).
///
/// Readers check `seq` before and after copying; if odd or changed, retry up to 3 times.
#[repr(C)]
#[derive(Debug)]
pub struct DecisionRecord {
    pub seq: AtomicU32,
    pub pid: AtomicU32,
    pub monotonic_ms: AtomicU64,
    pub ctime: AtomicU64,
    pub image_hash: AtomicU64,
    pub action_and_meta: AtomicU32,
    pub signals: AtomicU32,
    pub before_value: AtomicU32,
    pub after_value: AtomicU32,
    pub reserved: [AtomicU32; 4],
    pub image_name_words: [AtomicU64; 8],
}

impl DecisionRecord {
    /// Creates a zero-initialized record (`seq = 0`, never written).
    pub const fn zeroed() -> Self {
        Self {
            seq: AtomicU32::new(0),
            pid: AtomicU32::new(0),
            monotonic_ms: AtomicU64::new(0),
            ctime: AtomicU64::new(0),
            image_hash: AtomicU64::new(0),
            action_and_meta: AtomicU32::new(0),
            signals: AtomicU32::new(0),
            before_value: AtomicU32::new(0),
            after_value: AtomicU32::new(0),
            reserved: [
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
                AtomicU32::new(0),
            ],
            image_name_words: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        }
    }
}

/// Plain, validated snapshot of one decision record returned to readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionSnapshot {
    pub monotonic_ms: u64,
    pub pid: Pid,
    pub ctime: CreationTime,
    pub image_hash: u64,
    pub action: DecisionAction,
    pub reason: DecisionReason,
    pub attr_mask: AttributeMask,
    pub signals: u32,
    pub before_value: u32,
    pub after_value: u32,
    pub image_name_len: usize,
    pub image_name: [u8; MAX_IMAGE_NAME_BYTES],
}

impl DecisionSnapshot {
    /// Returns the stored image name prefix as a valid UTF-8 `&str`.
    pub fn image_name_str(&self) -> &str {
        let clamped_len = self.image_name_len.min(MAX_IMAGE_NAME_BYTES);
        core::str::from_utf8(&self.image_name[..clamped_len]).unwrap_or("<invalid-utf8>")
    }
}

/// Input parameters for recording a new decision in the ring.
#[derive(Debug, Clone, Copy)]
pub struct DecisionInput<'a> {
    pub monotonic_ms: u64,
    pub pid: Pid,
    pub ctime: CreationTime,
    pub image_name: &'a str,
    pub action: DecisionAction,
    pub reason: DecisionReason,
    pub attr_mask: AttributeMask,
    pub signals: u32,
    pub before_value: u32,
    pub after_value: u32,
}

/// Fixed-capacity 256-entry decision ring (`256 * 128 B = 32 KB` + 64 B header).
#[repr(C)]
#[derive(Debug)]
pub struct DecisionRing {
    pub head: AtomicU64,
    _pad: [u8; 56],
    pub records: [DecisionRecord; DECISION_RING_CAPACITY],
}

impl DecisionRing {
    /// Creates an empty, zero-initialized decision ring.
    #[allow(clippy::large_stack_arrays)]
    pub fn new_boxed() -> Box<Self> {
        let records: [DecisionRecord; DECISION_RING_CAPACITY] =
            core::array::from_fn(|_| DecisionRecord::zeroed());
        Box::new(Self {
            head: AtomicU64::new(0),
            _pad: [0u8; 56],
            records,
        })
    }

    /// Resets the ring header in place (used on fresh zeroed OS shared-memory pages).
    pub fn init_in_place(&self) {
        self.head.store(0, Ordering::Release);
    }

    /// Appends one decision record using the seqlock protocol.
    ///
    /// Intended for the single main thread of the agent (§4.2).
    pub fn push(&self, input: DecisionInput<'_>) {
        // Step 1: Select the next slot index modulo 256.
        let write_index = self.head.load(Ordering::Relaxed);
        let slot_index =
            usize::try_from(write_index % (DECISION_RING_CAPACITY as u64)).unwrap_or(0);
        let slot = &self.records[slot_index];

        // Step 2: Transition seq to an odd number to mark the record as in-flight.
        let prev_seq = slot.seq.load(Ordering::Relaxed);
        let odd_seq = if (prev_seq & 1) == 0 {
            prev_seq.wrapping_add(1)
        } else {
            prev_seq.wrapping_add(2)
        };
        slot.seq.store(odd_seq, Ordering::Release);

        // Step 3: Encode UTF-8 image name safely without splitting multi-byte codepoints.
        let (encoded_name, name_len) = encode_utf8_prefix(input.image_name);
        let packed_meta = pack_meta(input.action, input.reason, input.attr_mask, name_len);

        slot.pid.store(input.pid.as_u32(), Ordering::Relaxed);
        slot.monotonic_ms
            .store(input.monotonic_ms, Ordering::Relaxed);
        slot.ctime.store(input.ctime.as_u64(), Ordering::Relaxed);
        slot.image_hash
            .store(fnv1a_64_lowercase(input.image_name), Ordering::Relaxed);
        slot.action_and_meta.store(packed_meta, Ordering::Relaxed);
        slot.signals.store(input.signals, Ordering::Relaxed);
        slot.before_value
            .store(input.before_value, Ordering::Relaxed);
        slot.after_value.store(input.after_value, Ordering::Relaxed);

        for (word_index, chunk) in encoded_name.chunks_exact(8).enumerate() {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            slot.image_name_words[word_index].store(word, Ordering::Relaxed);
        }

        // Step 4: Publish the completed record with an even seq, then advance head.
        slot.seq.store(odd_seq.wrapping_add(1), Ordering::Release);
        self.head
            .store(write_index.wrapping_add(1), Ordering::Release);
    }

    /// Reads a single slot consistently using the seqlock protocol, validating all fields.
    ///
    /// Returns `None` if the slot is empty (`seq == 0`), torn after 3 retries, or contains
    /// invalid enum/length values (untrusted shared-memory defense, §11).
    pub fn read_slot(&self, slot_index: usize) -> Option<DecisionSnapshot> {
        let slot = self.records.get(slot_index)?;

        for _attempt in 0..MAX_SEQLOCK_RETRIES {
            let seq_before = slot.seq.load(Ordering::Acquire);
            if seq_before == 0 {
                return None;
            }
            if (seq_before & 1) == 1 {
                continue;
            }

            let pid = Pid(slot.pid.load(Ordering::Relaxed));
            let monotonic_ms = slot.monotonic_ms.load(Ordering::Relaxed);
            let ctime = CreationTime(slot.ctime.load(Ordering::Relaxed));
            let image_hash = slot.image_hash.load(Ordering::Relaxed);
            let packed_meta = slot.action_and_meta.load(Ordering::Relaxed);
            let signals = slot.signals.load(Ordering::Relaxed);
            let before_value = slot.before_value.load(Ordering::Relaxed);
            let after_value = slot.after_value.load(Ordering::Relaxed);

            let mut image_name = [0u8; MAX_IMAGE_NAME_BYTES];
            for (word_index, atomic_word) in slot.image_name_words.iter().enumerate() {
                let bytes = atomic_word.load(Ordering::Relaxed).to_le_bytes();
                let start = word_index * 8;
                image_name[start..start + 8].copy_from_slice(&bytes);
            }

            core::sync::atomic::fence(Ordering::Acquire);
            let seq_after = slot.seq.load(Ordering::Relaxed);
            if seq_before != seq_after {
                continue;
            }

            // Validate every untrusted field before returning.
            let (action, reason, attr_mask, name_len) = unpack_meta(packed_meta)?;
            if core::str::from_utf8(&image_name[..name_len]).is_err() {
                return None;
            }

            return Some(DecisionSnapshot {
                monotonic_ms,
                pid,
                ctime,
                image_hash,
                action,
                reason,
                attr_mask,
                signals,
                before_value,
                after_value,
                image_name_len: name_len,
                image_name,
            });
        }

        None
    }

    /// Reads up to `max_entries` most recent valid records in newest-first order.
    pub fn read_recent(&self, max_entries: usize) -> Vec<DecisionSnapshot> {
        let head = self.head.load(Ordering::Acquire);
        let available = usize::try_from(head.min(DECISION_RING_CAPACITY as u64))
            .unwrap_or(DECISION_RING_CAPACITY);
        let count = max_entries.min(available);
        let mut results = Vec::with_capacity(count);

        for offset in 1..=count {
            let entry_number = head.wrapping_sub(offset as u64);
            let slot_index =
                usize::try_from(entry_number % (DECISION_RING_CAPACITY as u64)).unwrap_or(0);
            if let Some(snapshot) = self.read_slot(slot_index) {
                results.push(snapshot);
            }
        }

        results
    }
}

/// Packs `(action, reason, attr_mask, name_len)` into one `u32`.
const fn pack_meta(
    action: DecisionAction,
    reason: DecisionReason,
    attr_mask: AttributeMask,
    name_len: u8,
) -> u32 {
    (action as u32)
        | ((reason as u32) << 8)
        | ((attr_mask.bits() as u32) << 16)
        | ((name_len as u32) << 24)
}

/// Unpacks and strictly validates `(action, reason, attr_mask, name_len)` from untrusted memory.
fn unpack_meta(packed: u32) -> Option<(DecisionAction, DecisionReason, AttributeMask, usize)> {
    let action_raw = (packed & 0xFF) as u8;
    let reason_raw = ((packed >> 8) & 0xFF) as u8;
    let mask_raw = ((packed >> 16) & 0xFF) as u8;
    let len_raw = ((packed >> 24) & 0xFF) as usize;

    if len_raw > MAX_IMAGE_NAME_BYTES {
        return None;
    }

    let action = DecisionAction::from_raw(action_raw)?;
    let reason = DecisionReason::from_raw(reason_raw)?;
    let attr_mask = AttributeMask::from_bits_strict(mask_raw)?;

    Some((action, reason, attr_mask, len_raw))
}

/// Copies the longest valid UTF-8 prefix of `input` that fits in `MAX_IMAGE_NAME_BYTES`.
fn encode_utf8_prefix(input: &str) -> ([u8; MAX_IMAGE_NAME_BYTES], u8) {
    let mut buffer = [0u8; MAX_IMAGE_NAME_BYTES];
    let mut len = 0usize;

    for ch in input.chars() {
        let char_len = ch.len_utf8();
        if len + char_len > MAX_IMAGE_NAME_BYTES {
            break;
        }
        ch.encode_utf8(&mut buffer[len..len + char_len]);
        len += char_len;
    }

    // `len` is guaranteed <= MAX_IMAGE_NAME_BYTES (64), which fits in u8.
    let len_u8 = u8::try_from(len).unwrap_or(0);
    (buffer, len_u8)
}
