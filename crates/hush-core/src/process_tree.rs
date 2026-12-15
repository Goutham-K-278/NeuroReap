//! Creation-time-validated process table, T2 window-tree grouping, and foreground-set resolution.
//!
//! Enforces:
//! - F30: T2 population is strictly processes that own a visible top-level window OR descend
//!   via a creation-time-validated parent chain from one (headless out-of-tree daemons excluded).
//! - §5.2 Step 7: Foreground set = `fg_pid ∪ validated_tree ∪ same_job ∪ owner_window_ancestors`
//!   (v2.0's over-broad "same signer + install directory" clause is intentionally omitted).
//! - Cycle & recycled-PPID safety: parent links require `parent.ctime <= child.ctime` and
//!   walks are bounded by `MAX_TREE_DEPTH = 64` with explicit cycle detection.

use std::collections::{BTreeMap, BTreeSet};

use crate::types::{Pid, ProcessIdentity};

/// Hard depth cap for parent-chain walks to prevent pathological recursion or cycles.
const MAX_TREE_DEPTH: usize = 64;

/// Snapshot-level metadata for a single running process (collected WITHOUT opening handles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSnapshotEntry {
    pub identity: ProcessIdentity,
    pub ppid: Pid,
    pub session_id: u32,
    /// Lowercase executable basename (e.g. `chrome.exe`).
    pub image_name: String,
    /// `true` if this process owns at least one visible top-level desktop window.
    pub has_visible_top_level_window: bool,
    /// `true` if this process runs as the same user as the Hush agent (snapshot/session check).
    pub is_same_user: bool,
    /// Optional Windows Job Object identifier if known.
    pub job_id: Option<u64>,
    /// Optional owner/ancestor window PID (e.g., modal dialog or UWP host relationship).
    pub owner_window_pid: Option<Pid>,
}

/// Immutable process table constructed from a single OS snapshot.
#[derive(Debug, Clone, Default)]
pub struct ProcessTable {
    entries: BTreeMap<Pid, ProcessSnapshotEntry>,
    /// Precomputed validated children map (`parent_pid -> sorted child PIDs`).
    children: BTreeMap<Pid, Vec<Pid>>,
}

impl ProcessTable {
    /// Builds a validated `ProcessTable` from a slice of snapshot entries.
    pub fn from_snapshot(snapshot: &[ProcessSnapshotEntry]) -> Self {
        let mut entries = BTreeMap::new();
        for entry in snapshot {
            entries.insert(entry.identity.pid, entry.clone());
        }

        let mut children: BTreeMap<Pid, Vec<Pid>> = BTreeMap::new();
        for entry in entries.values() {
            if let Some(parent_pid) = validated_parent_in(&entries, entry) {
                children
                    .entry(parent_pid)
                    .or_default()
                    .push(entry.identity.pid);
            }
        }
        for kids in children.values_mut() {
            kids.sort_unstable();
        }

        Self { entries, children }
    }

    /// Returns the snapshot entry for `pid`, if present.
    pub fn get(&self, pid: Pid) -> Option<&ProcessSnapshotEntry> {
        self.entries.get(&pid)
    }

    /// Iterates over all snapshot entries in deterministic PID order.
    pub fn iter(&self) -> impl Iterator<Item = &ProcessSnapshotEntry> {
        self.entries.values()
    }

    /// Returns the number of processes in the snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the snapshot contains no processes.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the creation-time-validated parent PID of `pid`, or `None` if orphaned or recycled.
    pub fn validated_parent(&self, pid: Pid) -> Option<Pid> {
        let entry = self.entries.get(&pid)?;
        validated_parent_in(&self.entries, entry)
    }

    /// Returns the highest visible-window-owning ancestor (or `pid` itself if it owns a visible
    /// top-level window) along a creation-time-validated parent chain (F30).
    ///
    /// Returns `None` for headless processes that do not descend from any visible window owner.
    pub fn root_window_ancestor(&self, pid: Pid) -> Option<Pid> {
        let mut cursor = pid;
        let mut best_window_owner: Option<Pid> = None;
        let mut visited = BTreeSet::new();

        for _ in 0..MAX_TREE_DEPTH {
            if !visited.insert(cursor) {
                break;
            }
            let entry = self.entries.get(&cursor)?;
            if entry.has_visible_top_level_window {
                best_window_owner = Some(cursor);
            }
            let Some(parent) = self.validated_parent(cursor) else {
                break;
            };
            cursor = parent;
        }

        best_window_owner
    }

    /// Returns `true` if `pid` belongs to the T2 population (owns or descends from a visible
    /// top-level window, F30).
    pub fn is_t2_population(&self, pid: Pid) -> bool {
        self.root_window_ancestor(pid).is_some()
    }

    /// Collects the complete validated descendant tree rooted at `root_pid` (including `root_pid`).
    pub fn t2_sibling_group(&self, root_pid: Pid) -> Vec<ProcessIdentity> {
        let mut result = Vec::new();
        let mut stack = vec![root_pid];
        let mut visited = BTreeSet::new();

        while let Some(pid) = stack.pop() {
            if !visited.insert(pid) {
                continue;
            }
            if let Some(entry) = self.entries.get(&pid) {
                result.push(entry.identity);
            }
            if let Some(kids) = self.children.get(&pid) {
                for &kid in kids {
                    if !visited.contains(&kid) {
                        stack.push(kid);
                    }
                }
            }
        }

        result.sort_by_key(|id| id.pid);
        result
    }

    /// Computes the exact §5.2 Step 7 foreground set for `fg_pid`:
    /// `fg_pid ∪ validated_window_tree ∪ same_job_object ∪ owner_window_ancestors`.
    ///
    /// Explicitly omits v2.0's over-broad "same signer + install directory" heuristic.
    pub fn foreground_set(&self, fg_pid: Pid) -> BTreeSet<Pid> {
        let mut fg = BTreeSet::new();
        let Some(fg_entry) = self.entries.get(&fg_pid) else {
            return fg;
        };

        // 1. Walk validated ancestors up to the top visible-window root (or immediate root).
        let mut seeds = vec![fg_pid];
        if let Some(root) = self.root_window_ancestor(fg_pid) {
            seeds.push(root);
        }

        // 2. Follow owner/ancestor window chain (e.g. modal dialog owned by parent window).
        let mut owner_cursor = fg_entry.owner_window_pid;
        let mut owner_hops = 0usize;
        while let Some(owner_pid) = owner_cursor {
            if owner_hops >= MAX_TREE_DEPTH || !fg.insert(owner_pid) {
                break;
            }
            seeds.push(owner_pid);
            owner_cursor = self
                .entries
                .get(&owner_pid)
                .and_then(|e| e.owner_window_pid);
            owner_hops += 1;
        }

        // 3. Include validated parent chain of fg_pid.
        let mut p_cursor = fg_pid;
        let mut p_visited = BTreeSet::new();
        for _ in 0..MAX_TREE_DEPTH {
            if !p_visited.insert(p_cursor) {
                break;
            }
            fg.insert(p_cursor);
            let Some(parent) = self.validated_parent(p_cursor) else {
                break;
            };
            p_cursor = parent;
        }

        // 4. Include full validated descendant subtrees of all foreground seeds.
        for seed in seeds {
            for member in self.t2_sibling_group(seed) {
                fg.insert(member.pid);
            }
        }

        // 5. Include any process sharing the same non-empty Job Object as any foreground member.
        let fg_jobs: BTreeSet<u64> = fg
            .iter()
            .filter_map(|pid| self.entries.get(pid).and_then(|e| e.job_id))
            .collect();
        if !fg_jobs.is_empty() {
            for entry in self.entries.values() {
                if let Some(jid) = entry.job_id {
                    if fg_jobs.contains(&jid) {
                        fg.insert(entry.identity.pid);
                    }
                }
            }
        }

        fg
    }
}

/// Validates that `entry.ppid` exists, is not self, and was created at or before `entry` (prevents
/// recycled-PPID aliasing on Windows).
fn validated_parent_in(
    entries: &BTreeMap<Pid, ProcessSnapshotEntry>,
    entry: &ProcessSnapshotEntry,
) -> Option<Pid> {
    if entry.ppid.as_u32() == 0 || entry.ppid == entry.identity.pid {
        return None;
    }
    let parent = entries.get(&entry.ppid)?;
    if parent.identity.ctime.as_u64() > 0
        && entry.identity.ctime.as_u64() > 0
        && parent.identity.ctime <= entry.identity.ctime
    {
        Some(entry.ppid)
    } else {
        None
    }
}
