//! Predictive Warm-Ring MRU memory protection for `NeuroReap`.
//!
//! Keeps the user's top-N most recently focused apps at `MemoryPriority::Normal`
//! even when backgrounded past grace, eliminating cold-start page-fault stutter
//! on Alt-Tab switches while allowing CPU `EcoQoS` and I/O lane prioritization.

use std::collections::BTreeSet;

use crate::types::ProcessIdentity;

/// Default number of recently focused process roots kept warm in RAM.
pub const DEFAULT_WARM_RING_SIZE: usize = 3;

/// Hard upper bound on Warm-Ring size so memory protection cannot cover the whole OS.
pub const MAX_WARM_RING_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WarmEntry {
    identity: ProcessIdentity,
    last_active_ms: u64,
}

/// Bounded MRU tracker of recently focused process identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmRing {
    capacity: usize,
    entries: Vec<WarmEntry>,
}

impl Default for WarmRing {
    fn default() -> Self {
        Self::new(DEFAULT_WARM_RING_SIZE)
    }
}

impl WarmRing {
    /// Creates a new Warm-Ring clamped to `0..=MAX_WARM_RING_SIZE`.
    pub fn new(capacity: usize) -> Self {
        let clamped = capacity.min(MAX_WARM_RING_SIZE);
        Self {
            capacity: clamped,
            entries: Vec::with_capacity(clamped),
        }
    }

    /// Returns the configured maximum number of warm entries.
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Updates the configured Warm-Ring capacity, evicting oldest entries if shrunk.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.min(MAX_WARM_RING_SIZE);
        if self.entries.len() > self.capacity {
            self.entries
                .sort_by_key(|e| core::cmp::Reverse(e.last_active_ms));
            self.entries.truncate(self.capacity);
        }
    }

    /// Marks `identity` as most recently active at `now_ms`.
    pub fn touch(&mut self, identity: ProcessIdentity, now_ms: u64) {
        if self.capacity == 0 || identity.pid.as_u32() == 0 {
            return;
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.identity == identity) {
            existing.last_active_ms = now_ms;
            return;
        }
        if self.entries.len() >= self.capacity {
            if let Some((oldest_idx, _)) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_active_ms)
            {
                self.entries.swap_remove(oldest_idx);
            }
        }
        self.entries.push(WarmEntry {
            identity,
            last_active_ms: now_ms,
        });
    }

    /// Returns `true` if `identity` is currently protected in the Warm-Ring.
    pub fn is_warm(&self, identity: ProcessIdentity) -> bool {
        self.entries.iter().any(|e| e.identity == identity)
    }

    /// Removes identities that are no longer alive in the latest process snapshot.
    pub fn retain_live(&mut self, live_identities: &BTreeSet<ProcessIdentity>) {
        self.entries
            .retain(|e| live_identities.contains(&e.identity));
    }

    /// Returns current Warm-Ring identities ordered from most recent to oldest.
    pub fn candidates_mru(&self) -> Vec<ProcessIdentity> {
        let mut sorted = self.entries.clone();
        sorted.sort_by_key(|e| core::cmp::Reverse(e.last_active_ms));
        sorted.into_iter().map(|e| e.identity).collect()
    }
}
