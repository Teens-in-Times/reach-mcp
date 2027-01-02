//! 16-shard LRU store encapsulating all snapshot shard hashing, locking, and byte accounting.

use super::digest::DigestKey;
use super::lru::{BoundedLru, FileStamp, paths_match_for_invalidation};
use super::snapshot::{CachedSnapshot, SnapshotData};
use crate::util::lock_reset_on_poison;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

const NUM_SHARDS: usize = 16;
pub(super) const MAX_ENTRIES: usize = 64;
const MAX_SHARD_ENTRIES: usize = 8;
const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Allow at least two full `1 MiB` versions (`v1` + `v2` + `CachedSnapshot` metadata) of the same
/// file to coexist in one path shard for `since_sha256`/auto-diff while enforcing the `8 MiB`
/// global ceiling via lock-free clock-hand trimming across shards.
const MAX_SHARD_BYTES: usize = 2 * 1024 * 1024 + 65_536;

struct SnapshotKey {
    owner: String,
    path: PathBuf,
    sha256: DigestKey,
}

struct SnapshotEntry {
    snap: Arc<CachedSnapshot>,
    stamp: Option<FileStamp>,
}

#[derive(Default)]
struct SnapshotShard {
    entries: BoundedLru<SnapshotKey, SnapshotEntry, MAX_SHARD_ENTRIES, MAX_SHARD_BYTES>,
}

/// Encapsulated 16-way hash-sharded snapshot cache.
/// Guarantees at most one shard mutex is ever locked at a time.
#[derive(Default)]
pub(super) struct ShardedSnapshotStore {
    shards: [Mutex<SnapshotShard>; NUM_SHARDS],
    total_entry_bytes: AtomicUsize,
    total_entries: AtomicUsize,
    evict_cursor: AtomicUsize,
}

impl ShardedSnapshotStore {
    /// Insert or update a snapshot in its path shard while clearing stale freshness stamps.
    pub(super) fn upsert(
        &self,
        owner: &str,
        key_path: &Path,
        sha: &DigestKey,
        snap: Arc<CachedSnapshot>,
        stamp: Option<FileStamp>,
        clear_other_versions: bool,
    ) {
        let target_idx = shard_index(key_path);
        {
            let mut shard = lock_reset_on_poison(&self.shards[target_idx]);
            let before_bytes = shard.entries.total_bytes;
            let before_len = shard.entries.items.len();
            for (k, entry) in &mut shard.entries.items {
                if paths_match_for_invalidation(&k.path, key_path)
                    && (!clear_other_versions || k.path != key_path || &k.sha256 != sha)
                {
                    entry.stamp = None;
                }
            }
            let _ = shard.entries.upsert(
                |k| k.owner == owner && k.path == key_path && &k.sha256 == sha,
                || SnapshotKey {
                    owner: owner.to_owned(),
                    path: key_path.to_path_buf(),
                    sha256: sha.clone(),
                },
                SnapshotEntry { snap, stamp },
                |entry| entry.snap.mem_bytes(),
            );
            let after_bytes = shard.entries.total_bytes;
            let after_len = shard.entries.items.len();
            if after_bytes >= before_bytes {
                self.total_entry_bytes
                    .fetch_add(after_bytes - before_bytes, Ordering::Relaxed);
            } else {
                Self::sub_atomic(&self.total_entry_bytes, before_bytes - after_bytes);
            }
            if after_len >= before_len {
                self.total_entries
                    .fetch_add(after_len - before_len, Ordering::Relaxed);
            } else {
                Self::sub_atomic(&self.total_entries, before_len - after_len);
            }
        }
        self.trim_global_budget(target_idx);
    }

    /// Enforce `MAX_TOTAL_BYTES` (`8 MiB`) and `MAX_ENTRIES` (`64`) across all shards using
    /// single-shard clock-hand eviction (never locking more than one shard mutex at a time).
    fn trim_global_budget(&self, protect_idx: usize) {
        for step in 0..(NUM_SHARDS * MAX_SHARD_ENTRIES) {
            let over_bytes = self.total_entry_bytes.load(Ordering::Relaxed) > MAX_TOTAL_BYTES;
            let over_count = self.total_entries.load(Ordering::Relaxed) > MAX_ENTRIES;
            if !over_bytes && !over_count {
                break;
            }
            let idx = self.evict_cursor.fetch_add(1, Ordering::Relaxed) & (NUM_SHARDS - 1);
            if idx == protect_idx && step < NUM_SHARDS {
                continue;
            }
            let mut shard = lock_reset_on_poison(&self.shards[idx]);
            let min_keep = if idx == protect_idx { 2 } else { 0 };
            if shard.entries.items.len() <= min_keep {
                continue;
            }
            if let Some((_, evicted)) = shard.entries.items.pop_front() {
                let cost = evicted.snap.mem_bytes();
                shard.entries.total_bytes = shard.entries.total_bytes.saturating_sub(cost);
                Self::sub_atomic(&self.total_entry_bytes, cost);
                Self::sub_atomic(&self.total_entries, 1);
            }
        }
    }

    /// Look up the most-recent snapshot for `(owner, key_path)` matching `stamp`.
    pub(super) fn get_fresh(
        &self,
        owner: &str,
        key_path: &Path,
        stamp: FileStamp,
    ) -> Option<Arc<CachedSnapshot>> {
        let shard = lock_reset_on_poison(&self.shards[shard_index(key_path)]);
        let (_, entry) = shard
            .entries
            .items
            .iter()
            .rev()
            .find(|(k, _)| k.owner == owner && k.path == key_path)?;
        if entry.stamp == Some(stamp) {
            Some(Arc::clone(&entry.snap))
        } else {
            None
        }
    }

    /// Look up the most-recent snapshot for `(owner, key_path)` matching a lowercase hex prefix.
    pub(super) fn get_prefix(
        &self,
        owner: &str,
        key_path: &Path,
        lower_hex_prefix: &str,
    ) -> Option<(String, SnapshotData)> {
        let shard = lock_reset_on_poison(&self.shards[shard_index(key_path)]);
        shard
            .entries
            .items
            .iter()
            .rev()
            .find(|(k, _)| {
                k.owner == owner
                    && k.path == key_path
                    && k.sha256.matches_hex_prefix(lower_hex_prefix)
            })
            .map(|(k, e)| (k.sha256.to_hex_string(), e.snap.bytes.clone()))
    }

    /// Clear freshness stamps across all owners for `key_path` while preserving bytes for diffs.
    pub(super) fn invalidate_fresh(&self, key_path: &Path) {
        let mut shard = lock_reset_on_poison(&self.shards[shard_index(key_path)]);
        for (k, entry) in &mut shard.entries.items {
            if paths_match_for_invalidation(&k.path, key_path) {
                entry.stamp = None;
            }
        }
    }

    /// Remove all cached snapshots belonging to `owner` across all shards.
    pub(super) fn evict_owner(&self, owner: &str) {
        for shard_lock in &self.shards {
            let mut shard = lock_reset_on_poison(shard_lock);
            let mut freed = 0usize;
            let mut removed_count = 0usize;
            shard.entries.items.retain(|(k, entry)| {
                if k.owner == owner {
                    freed = freed.saturating_add(entry.snap.mem_bytes());
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
            shard.entries.total_bytes = shard.entries.total_bytes.saturating_sub(freed);
            if freed > 0 {
                Self::sub_atomic(&self.total_entry_bytes, freed);
            }
            if removed_count > 0 {
                Self::sub_atomic(&self.total_entries, removed_count);
            }
        }
    }

    fn sub_atomic(counter: &AtomicUsize, amount: usize) {
        let mut cur = counter.load(Ordering::Relaxed);
        while let Err(next) = counter.compare_exchange_weak(
            cur,
            cur.saturating_sub(amount),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }

    /// Collect `(path, snapshot, has_stamp)` tuples currently resident for `owner` within `deadline`.
    pub(super) fn collect_owner_snapshots_until(
        &self,
        owner: &str,
        deadline: std::time::Instant,
    ) -> Vec<(PathBuf, Arc<CachedSnapshot>, bool)> {
        let mut out = Vec::new();
        for shard_lock in &self.shards {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let shard = lock_reset_on_poison(shard_lock);
            for (idx, (k, entry)) in shard.entries.items.iter().rev().enumerate() {
                if (idx & 31) == 31 && std::time::Instant::now() >= deadline {
                    return out;
                }
                if k.owner == owner {
                    out.push((
                        k.path.clone(),
                        Arc::clone(&entry.snap),
                        entry.stamp.is_some(),
                    ));
                }
            }
        }
        out
    }

    /// Collect all canonical paths currently resident in any shard for `owner`.
    pub(super) fn collect_live_paths(&self, owner: &str) -> HashSet<PathBuf> {
        let mut live = HashSet::new();
        for shard_lock in &self.shards {
            let shard = lock_reset_on_poison(shard_lock);
            for (k, _) in &shard.entries.items {
                if k.owner == owner {
                    live.insert(k.path.clone());
                }
            }
        }
        live
    }

    #[cfg(test)]
    pub(super) fn reset_all(&self) {
        for shard_lock in &self.shards {
            *lock_reset_on_poison(shard_lock) = SnapshotShard::default();
        }
        self.total_entry_bytes.store(0, Ordering::Release);
        self.total_entries.store(0, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn debug_byte_totals(&self) -> (usize, usize, usize) {
        let mut tracked = 0usize;
        let mut actual = 0usize;
        for shard_lock in &self.shards {
            let shard = lock_reset_on_poison(shard_lock);
            tracked = tracked.saturating_add(shard.entries.total_bytes);
            actual = actual.saturating_add(
                shard
                    .entries
                    .items
                    .iter()
                    .map(|(_, e)| e.snap.mem_bytes())
                    .sum::<usize>(),
            );
        }
        (
            tracked,
            actual,
            self.total_entry_bytes.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(super) fn has_owner(&self, owner: &str) -> bool {
        self.shards.iter().any(|shard_lock| {
            let shard = lock_reset_on_poison(shard_lock);
            shard.entries.items.iter().any(|(k, _)| k.owner == owner)
        })
    }
}

/// Deterministic FNV-1a shard index for a normalized cache path.
#[inline]
fn shard_index(path: &Path) -> usize {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for &b in path.as_os_str().as_encoded_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    (h as usize) & (NUM_SHARDS - 1)
}
