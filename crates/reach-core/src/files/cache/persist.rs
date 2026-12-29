//! Cross-reconnect persistent principal-scoped OCC read-hash cache (`<state_dir>/read-cache.json`).
//! Stores ONLY `(principal, canonical_path) -> (sha256, updated_unix)` — zero file contents.
//!
//! Hot-path `mark_dirty_and_maybe_flush` is strictly non-blocking: JSON serialization +
//! `sync_all()` + atomic temp-file persist execute on a single coalescing background flush thread,
//! while `flush_if_dirty()` and `Drop` wait synchronously until the current dirty generation has
//! settled (preserving `BUG-05` failed-flush `dirty_count` recovery).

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
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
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

struct FlushState {
    requested_gen: u64,
    completed_gen: u64,
    in_flight: bool,
    has_persisted: bool,
    last_failed: bool,
    stop: bool,
    last_flush: Instant,
}

struct PersistShared {
    path: PathBuf,
    dirty_count: AtomicUsize,
    state: Mutex<FlushState>,
    wake_cv: Condvar,
    done_cv: Condvar,
    /// Serializes `snapshot_for_persist()` + `write_cache_atomic()` so an older snapshot can
    /// never overwrite a newer flush. Never held while taking `self.state`.
    flush_lock: Mutex<()>,
}

impl PersistShared {
    fn execute_one_flush(&self, latest: &LatestStore) -> Option<bool> {
        let taken = self.dirty_count.swap(0, Ordering::AcqRel);
        if taken == 0 {
            return None;
        }
        let res = {
            let _flush_guard = lock_or_recover(&self.flush_lock);
            let snapshot = PersistedReadCache {
                version: CACHE_VERSION,
                owners: latest.snapshot_for_persist(),
            };
            write_cache_atomic(&self.path, &snapshot)
        };
        match res {
            Ok(()) => {
                let mut st = lock_or_recover(&self.state);
                st.last_flush = Instant::now();
                st.has_persisted = true;
                st.last_failed = false;
                Some(true)
            }
            Err(_) => {
                self.dirty_count.fetch_add(taken, Ordering::AcqRel);
                lock_or_recover(&self.state).last_failed = true;
                Some(false)
            }
        }
    }
}

fn run_persist_worker(shared: Arc<PersistShared>, latest: Arc<LatestStore>) {
    loop {
        let target_gen = {
            let mut st = lock_or_recover(&shared.state);
            while !st.stop && st.completed_gen >= st.requested_gen {
                st = match shared.wake_cv.wait(st) {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
            }
            if st.stop && st.completed_gen >= st.requested_gen {
                break;
            }
            st.in_flight = true;
            st.requested_gen
        };

        let _ = shared.execute_one_flush(&latest);

        let mut st = lock_or_recover(&shared.state);
        st.in_flight = false;
        if target_gen > st.completed_gen {
            st.completed_gen = target_gen;
        }
        shared.done_cv.notify_all();
        if st.stop && st.completed_gen >= st.requested_gen {
            break;
        }
    }
}

/// Encapsulated persistence coordinator using atomic dirty batching and background coalesced writes.
#[derive(Default)]
pub(super) struct PersistCoordinator {
    shared: Option<Arc<PersistShared>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl PersistCoordinator {
    /// Load an existing read-cache file (degrading gracefully if missing/corrupt) and return
    /// both the initialized `Arc<LatestStore>` and its backing `PersistCoordinator`.
    pub(super) fn open(path: PathBuf) -> (Arc<LatestStore>, Self) {
        let existing_bytes = fs::read(&path).ok();
        let has_persisted = existing_bytes.is_some();
        let latest = Arc::new(
            if let Some(bytes) = existing_bytes
                && let Ok(parsed) = serde_json::from_slice::<PersistedReadCache>(&bytes)
                && parsed.version == CACHE_VERSION
            {
                LatestStore::from_persisted(parsed.owners)
            } else {
                LatestStore::default()
            },
        );
        let shared = Arc::new(PersistShared {
            path,
            dirty_count: AtomicUsize::new(0),
            state: Mutex::new(FlushState {
                requested_gen: 0,
                completed_gen: 0,
                in_flight: false,
                has_persisted,
                last_failed: false,
                stop: false,
                last_flush: Instant::now(),
            }),
            wake_cv: Condvar::new(),
            done_cv: Condvar::new(),
            flush_lock: Mutex::new(()),
        });
        let worker_shared = Arc::clone(&shared);
        let worker_latest = Arc::clone(&latest);
        let jh = thread::Builder::new()
            .name("reach-read-cache-flush".into())
            .spawn(move || run_persist_worker(worker_shared, worker_latest))
            .ok();
        let coord = Self {
            shared: Some(shared),
            worker: Mutex::new(jh),
        };
        (latest, coord)
    }

    #[cfg(test)]
    pub(super) fn dirty_count(&self) -> usize {
        let Some(ref shared) = self.shared else {
            return 0;
        };
        {
            let mut st = lock_or_recover(&shared.state);
            while st.in_flight || st.completed_gen < st.requested_gen {
                if lock_or_recover(&self.worker).is_none() {
                    break;
                }
                st = match shared.done_cv.wait(st) {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
            }
        }
        shared.dirty_count.load(Ordering::Acquire)
    }

    /// Record a mutation and signal the background flush thread (non-blocking) on healthy hot paths
    /// whenever the dirty batch or debounce window elapsed. If the previous flush failed (`BUG-05`
    /// recovery mode), synchronously drains via `flush_if_dirty` so immediate post-recovery retries
    /// are guaranteed on disk before returning.
    pub(super) fn mark_dirty_and_maybe_flush(&self, latest: &LatestStore) {
        let Some(ref shared) = self.shared else {
            return;
        };
        let dirty = shared.dirty_count.fetch_add(1, Ordering::AcqRel) + 1;
        let has_worker = lock_or_recover(&self.worker).is_some();
        {
            let mut st = lock_or_recover(&shared.state);
            let should_wake = dirty >= PERSIST_DIRTY_BATCH
                || st.last_failed
                || st.last_flush.elapsed().as_secs() >= PERSIST_DEBOUNCE_SECS;
            if !should_wake {
                return;
            }
            if has_worker && !st.stop && !st.last_failed && (st.in_flight || st.has_persisted) {
                st.requested_gen = st.requested_gen.wrapping_add(1);
                shared.wake_cv.notify_one();
                return;
            }
        }
        self.flush_if_dirty(latest);
    }

    /// Synchronously flush any dirty read-hash entries to disk and wait for any in-flight
    /// background flush to settle before returning.
    pub(super) fn flush_if_dirty(&self, latest: &LatestStore) {
        let Some(ref shared) = self.shared else {
            return;
        };
        let has_worker = lock_or_recover(&self.worker).is_some();
        if has_worker {
            let mut st = lock_or_recover(&shared.state);
            let has_dirty = shared.dirty_count.load(Ordering::Acquire) > 0;
            if !has_dirty && !st.in_flight && st.completed_gen >= st.requested_gen {
                return;
            }
            if !st.stop {
                let target = if has_dirty {
                    st.requested_gen = st.requested_gen.wrapping_add(1);
                    shared.wake_cv.notify_one();
                    st.requested_gen
                } else {
                    if st.completed_gen < st.requested_gen && !st.in_flight {
                        shared.wake_cv.notify_one();
                    }
                    st.requested_gen
                };
                while st.completed_gen < target || st.in_flight {
                    st = match shared.done_cv.wait(st) {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                }
                return;
            }
        }
        if shared.dirty_count.load(Ordering::Acquire) > 0 {
            shared.execute_one_flush(latest);
        }
    }

    #[cfg(test)]
    pub(super) fn reset_dirty(&self) {
        if let Some(ref shared) = self.shared {
            shared.dirty_count.store(0, Ordering::Release);
        }
    }
}

impl Drop for PersistCoordinator {
    fn drop(&mut self) {
        if let Some(ref shared) = self.shared {
            let mut st = lock_or_recover(&shared.state);
            if shared.dirty_count.load(Ordering::Acquire) > 0 {
                st.requested_gen = st.requested_gen.wrapping_add(1);
            }
            st.stop = true;
            shared.wake_cv.notify_all();
        }
        if let Some(jh) = lock_or_recover(&self.worker).take() {
            let _ = jh.join();
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug05_failed_atomic_flush_restores_dirty_count_and_retries_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("read-cache.json");
        let (latest, coord) = PersistCoordinator::open(cache_path.clone());

        // Point target `read-cache.json` at an existing directory so `tmp.persist(path)` fails.
        fs::create_dir(&cache_path).expect("create obstructing directory");

        // Trigger batch flush (>= PERSIST_DIRTY_BATCH = 32) and explicit flush_if_dirty:
        // neither may lose `dirty_count` when `write_cache_atomic` fails!
        for _ in 0..PERSIST_DIRTY_BATCH {
            coord.mark_dirty_and_maybe_flush(&latest);
        }
        assert_eq!(coord.dirty_count(), PERSIST_DIRTY_BATCH);

        coord.flush_if_dirty(&latest);
        assert_eq!(
            coord.dirty_count(),
            PERSIST_DIRTY_BATCH,
            "failed flush must preserve dirty_count for subsequent retry"
        );

        // Remove obstructing directory and retry flush: dirty_count clears to 0 and file persists.
        fs::remove_dir(&cache_path).expect("remove obstructing directory");
        coord.flush_if_dirty(&latest);
        assert_eq!(coord.dirty_count(), 0);
        assert!(cache_path.is_file());
    }
}
