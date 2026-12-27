//! Cross-reconnect persistent principal-scoped OCC read-hash cache (`<state_dir>/read-cache.json`).
//! Stores ONLY `(principal, canonical_path) -> (sha256, updated_unix)` — zero file contents.

use super::latest::LatestStore;
use crate::auth::create_owner_only_temp_file;
use crate::util::lock_or_recover;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

pub(super) const PERSIST_MAX_PER_OWNER: usize = 512;
pub(super) const PERSIST_TTL_SECS: u64 = 24 * 3600;
const PERSIST_DEBOUNCE_SECS: u64 = 2;
const PERSIST_DIRTY_BATCH: usize = 32;
const CACHE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Default)]
struct PersistedReadCache {
    version: u32,
    owners: BTreeMap<String, Vec<PersistedEntry>>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct PersistedEntry {
    pub(super) path: String,
    pub(super) sha256: String,
    pub(super) updated_unix: u64,
}

struct PersistState {
    path: PathBuf,
    last_flush: Instant,
}

/// Encapsulated persistence coordinator using atomic dirty batching and serialized disk writes.
#[derive(Default)]
pub(super) struct PersistCoordinator {
    enabled: bool,
    dirty_count: AtomicUsize,
    state: Mutex<Option<PersistState>>,
    /// Serializes `snapshot_for_persist()` + `write_cache_atomic()` so an older snapshot can
    /// never overwrite a newer flush. Never held while taking `self.state`.
    flush_lock: Mutex<()>,
}

impl PersistCoordinator {
    /// Load an existing read-cache file (degrading gracefully if missing/corrupt) and return
    /// both the initialized `LatestStore` and its backing `PersistCoordinator`.
    pub(super) fn open(path: PathBuf) -> (LatestStore, Self) {
        let latest = if let Ok(bytes) = fs::read(&path)
            && let Ok(parsed) = serde_json::from_slice::<PersistedReadCache>(&bytes)
            && parsed.version == CACHE_VERSION
        {
            LatestStore::from_persisted(parsed.owners)
        } else {
            LatestStore::default()
        };
        let coord = Self {
            enabled: true,
            dirty_count: AtomicUsize::new(0),
            state: Mutex::new(Some(PersistState {
                path,
                last_flush: Instant::now(),
            })),
            flush_lock: Mutex::new(()),
        };
        (latest, coord)
    }

    /// Record a mutation and flush if the dirty batch or debounce window elapsed.
    pub(super) fn mark_dirty_and_maybe_flush(&self, latest: &LatestStore) {
        if !self.enabled {
            return;
        }
        let dirty = self.dirty_count.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(path) = self.take_flush_path(dirty >= PERSIST_DIRTY_BATCH) {
            self.write_snapshot_serialized(&path, latest);
        }
    }

    /// Flush dirty read-hash entries to disk if any (atomic temp+rename).
    /// Never holds entry, outline, or latest locks during JSON serialization or disk I/O.
    pub(super) fn flush_if_dirty(&self, latest: &LatestStore) {
        if !self.enabled || self.dirty_count.load(Ordering::Acquire) == 0 {
            return;
        }
        if let Some(path) = self.take_flush_path(true) {
            self.write_snapshot_serialized(&path, latest);
        }
    }

    fn write_snapshot_serialized(&self, path: &Path, latest: &LatestStore) {
        let _flush_guard = lock_or_recover(&self.flush_lock);
        let snapshot = PersistedReadCache {
            version: CACHE_VERSION,
            owners: latest.snapshot_for_persist(),
        };
        let _ = write_cache_atomic(path, &snapshot);
    }

    #[cfg(test)]
    pub(super) fn reset_dirty(&self) {
        self.dirty_count.store(0, Ordering::Release);
    }

    fn take_flush_path(&self, force: bool) -> Option<PathBuf> {
        let mut guard = lock_or_recover(&self.state);
        let persist = guard.as_mut()?;
        if !force && persist.last_flush.elapsed().as_secs() < PERSIST_DEBOUNCE_SECS {
            return None;
        }
        if self.dirty_count.swap(0, Ordering::AcqRel) == 0 {
            return None;
        }
        persist.last_flush = Instant::now();
        Some(persist.path.clone())
    }
}

fn write_cache_atomic(path: &Path, data: &PersistedReadCache) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tmp =
        create_owner_only_temp_file(parent).map_err(|e| std::io::Error::other(e.to_string()))?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
