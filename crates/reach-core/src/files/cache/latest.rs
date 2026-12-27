//! Principal-isolated OCC `latest` SHA-256 baseline store backed by `RwLock` + atomic sequence.

use super::digest::DigestKey;
use super::lru::{normalize_cache_path, paths_match_for_invalidation};
use super::persist::{PERSIST_MAX_PER_OWNER, PERSIST_TTL_SECS, PersistedEntry};
use crate::util::now_secs;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicU64, Ordering},
    },
};

pub(super) const MAX_OWNERS: usize = 64;
pub(super) const MAX_LATEST_PER_OWNER: usize = 512;

struct LatestEntry {
    sha256: DigestKey,
    prev_sha256: Option<DigestKey>,
    seq: u64,
    updated_unix: u64,
}

struct OwnerLatest {
    entries: HashMap<PathBuf, LatestEntry>,
    last_active: AtomicU64,
}

#[derive(Default)]
struct LatestState {
    owners: HashMap<String, OwnerLatest>,
}

/// Encapsulated `RwLock`-backed per-owner OCC baseline store.
/// Concurrent reads never contend on a write lock: owner recency updates use `AtomicU64`.
#[derive(Default)]
pub(super) struct LatestStore {
    state: RwLock<LatestState>,
    seq: AtomicU64,
}

impl LatestStore {
    /// Build a `LatestStore` pre-populated from validated persisted owner entries.
    pub(super) fn from_persisted(owners: BTreeMap<String, Vec<PersistedEntry>>) -> Self {
        let mut state = LatestState::default();
        let mut seq = 0u64;
        let cutoff = now_secs().saturating_sub(PERSIST_TTL_SECS);
        for (owner, mut entries) in owners.into_iter().take(MAX_OWNERS) {
            entries.retain(|e| {
                e.updated_unix >= cutoff
                    && !e.path.is_empty()
                    && e.sha256.len() == 64
                    && e.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            });
            entries.sort_by_key(|e| e.updated_unix);
            if entries.len() > PERSIST_MAX_PER_OWNER {
                let drop_n = entries.len() - PERSIST_MAX_PER_OWNER;
                entries.drain(..drop_n);
            }
            if entries.is_empty() {
                continue;
            }
            let mut owner_entries = HashMap::with_capacity(entries.len());
            let mut last_seq = 0u64;
            for entry in entries {
                seq = seq.saturating_add(1);
                last_seq = seq;
                owner_entries.insert(
                    normalize_cache_path(Path::new(&entry.path)),
                    LatestEntry {
                        sha256: DigestKey::from_digest_str(&entry.sha256),
                        prev_sha256: None,
                        seq,
                        updated_unix: entry.updated_unix,
                    },
                );
            }
            state.owners.insert(
                owner,
                OwnerLatest {
                    entries: owner_entries,
                    last_active: AtomicU64::new(last_seq),
                },
            );
        }
        Self {
            state: RwLock::new(state),
            seq: AtomicU64::new(seq),
        }
    }

    pub(super) fn get_latest(&self, owner: &str, key_path: &Path) -> Option<String> {
        let st = rwlock_read_reset_on_poison(&self.state);
        let owner_latest = st.owners.get(owner)?;
        let sha = owner_latest.entries.get(key_path)?.sha256.to_hex_string();
        owner_latest
            .last_active
            .store(self.next_seq(), Ordering::Relaxed);
        Some(sha)
    }

    pub(super) fn get_prev(&self, owner: &str, key_path: &Path) -> Option<String> {
        let st = rwlock_read_reset_on_poison(&self.state);
        let owner_latest = st.owners.get(owner)?;
        let prev = owner_latest
            .entries
            .get(key_path)?
            .prev_sha256
            .as_ref()?
            .to_hex_string();
        owner_latest
            .last_active
            .store(self.next_seq(), Ordering::Relaxed);
        Some(prev)
    }

    pub(super) fn clear_prev(&self, owner: &str, key_path: &Path) {
        let mut st = rwlock_write_reset_on_poison(&self.state);
        if let Some(entry) = st
            .owners
            .get_mut(owner)
            .and_then(|o| o.entries.get_mut(key_path))
        {
            entry.prev_sha256 = None;
        }
    }

    pub(super) fn touch_owner(&self, owner: &str) {
        let st = rwlock_read_reset_on_poison(&self.state);
        if let Some(owner_latest) = st.owners.get(owner) {
            owner_latest
                .last_active
                .store(self.next_seq(), Ordering::Relaxed);
        }
    }

    pub(super) fn needs_live_paths(&self, owner: &str, key_path: &Path) -> bool {
        let st = rwlock_read_reset_on_poison(&self.state);
        st.owners.get(owner).is_some_and(|o| {
            o.entries.len() >= MAX_LATEST_PER_OWNER && !o.entries.contains_key(key_path)
        })
    }

    /// Upsert `owner`'s latest SHA-256 and return an evicted owner id (if `MAX_OWNERS` overflowed).
    pub(super) fn record(
        &self,
        owner: &str,
        key_path: PathBuf,
        sha256: DigestKey,
        record_prev: bool,
        live_paths: &HashSet<PathBuf>,
    ) -> Option<String> {
        let seq = self.next_seq();
        let mut st = rwlock_write_reset_on_poison(&self.state);
        let mut evicted = None;
        if !st.owners.contains_key(owner) && st.owners.len() >= MAX_OWNERS {
            let victim = st
                .owners
                .iter()
                .min_by_key(|(_, o)| o.last_active.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            if let Some(v) = victim {
                st.owners.remove(&v);
                evicted = Some(v);
            }
        }
        let owner_latest = st
            .owners
            .entry(owner.to_owned())
            .or_insert_with(|| OwnerLatest {
                entries: HashMap::new(),
                last_active: AtomicU64::new(seq),
            });
        owner_latest.last_active.store(seq, Ordering::Relaxed);
        if owner_latest.entries.len() >= MAX_LATEST_PER_OWNER
            && !owner_latest.entries.contains_key(&key_path)
        {
            let victim = owner_latest
                .entries
                .iter()
                .filter(|(p, _)| !live_paths.contains(*p))
                .min_by_key(|(_, e)| e.seq)
                .or_else(|| owner_latest.entries.iter().min_by_key(|(_, e)| e.seq))
                .map(|(p, _)| p.clone());
            if let Some(v) = victim {
                owner_latest.entries.remove(&v);
            }
        }
        let prev_sha256 = if record_prev {
            if let Some(old) = owner_latest.entries.get(&key_path) {
                if old.sha256 != sha256 {
                    Some(old.sha256.clone())
                } else {
                    old.prev_sha256.clone()
                }
            } else {
                None
            }
        } else {
            None
        };
        owner_latest.entries.insert(
            key_path,
            LatestEntry {
                sha256,
                prev_sha256,
                seq,
                updated_unix: now_secs(),
            },
        );
        evicted
    }

    pub(super) fn remove_owner_path(&self, owner: &str, key_path: &Path) {
        let mut st = rwlock_write_reset_on_poison(&self.state);
        let remove_owner = if let Some(owner_latest) = st.owners.get_mut(owner) {
            owner_latest
                .entries
                .retain(|p, _| !paths_match_for_invalidation(p, key_path));
            owner_latest.entries.is_empty()
        } else {
            false
        };
        if remove_owner {
            st.owners.remove(owner);
        }
    }

    /// Snapshot active entries under a short read lock for lock-free disk serialization.
    pub(super) fn snapshot_for_persist(&self) -> BTreeMap<String, Vec<PersistedEntry>> {
        let cutoff = now_secs().saturating_sub(PERSIST_TTL_SECS);
        let st = rwlock_read_reset_on_poison(&self.state);
        let mut owners = BTreeMap::new();
        for (owner, owner_latest) in &st.owners {
            let mut entries: Vec<(u64, PersistedEntry)> = owner_latest
                .entries
                .iter()
                .filter(|(_, e)| e.updated_unix >= cutoff)
                .map(|(p, e)| {
                    (
                        e.seq,
                        PersistedEntry {
                            path: p.to_string_lossy().into_owned(),
                            sha256: e.sha256.to_hex_string(),
                            updated_unix: e.updated_unix,
                        },
                    )
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            entries.sort_by_key(|(seq, _)| *seq);
            if entries.len() > PERSIST_MAX_PER_OWNER {
                let drop_n = entries.len() - PERSIST_MAX_PER_OWNER;
                entries.drain(..drop_n);
            }
            owners.insert(owner.clone(), entries.into_iter().map(|(_, e)| e).collect());
        }
        owners
    }

    #[inline]
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[cfg(test)]
    pub(super) fn reset_all(&self) {
        *rwlock_write_reset_on_poison(&self.state) = LatestState::default();
        self.seq.store(0, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn owner_count(&self) -> usize {
        rwlock_read_reset_on_poison(&self.state).owners.len()
    }

    #[cfg(test)]
    pub(super) fn contains_owner(&self, owner: &str) -> bool {
        rwlock_read_reset_on_poison(&self.state)
            .owners
            .contains_key(owner)
    }
}

fn rwlock_read_reset_on_poison<T: Default>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(g) => g,
        Err(poisoned) => {
            drop(poisoned);
            if let Err(p) = lock.write() {
                let mut wg = p.into_inner();
                *wg = T::default();
                lock.clear_poison();
            }
            match lock.read() {
                Ok(g) => g,
                Err(p) => {
                    lock.clear_poison();
                    p.into_inner()
                }
            }
        }
    }
}

fn rwlock_write_reset_on_poison<T: Default>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(g) => g,
        Err(poisoned) => {
            let mut g = poisoned.into_inner();
            *g = T::default();
            lock.clear_poison();
            g
        }
    }
}
