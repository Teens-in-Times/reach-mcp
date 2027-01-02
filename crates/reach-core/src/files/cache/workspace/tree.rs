// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Workspace directory tree cache (`TreeRecord`) and panic-safe Singleflight (`TreeBuildGuard`).

use super::{
    MAX_CACHED_TREE_ENTRIES, MAX_CACHED_TREES, SINGLEFLIGHT_WAIT_SECS, key_overlaps_invalidation,
};
use crate::util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover};
use std::{
    any::Any,
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const SINGLEFLIGHT_POLL_STEP: Duration = Duration::from_millis(100);
const MAX_SINGLEFLIGHT_ROUNDS: usize = 2;

/// Lookup key identifying an equivalence class of workspace tree traversals.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TreeKey {
    pub root: String,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
}

/// Cached regular-file entry discovered during a canonical workspace walk.
#[derive(Debug, Clone)]
pub struct CachedFileEntry {
    pub abs_path: PathBuf,
    pub rel_path: PathBuf,
    pub bytes: Option<u64>,
    pub mtime_unix: Option<u64>,
}

/// Snapshot token captured before starting a cold directory walk (`begin_watched_walk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkToken {
    pub watcher_id: u64,
    pub walk_tree_epoch: u64,
    pub store_tree_epoch: u64,
}

/// Cached directory walk result for a workspace root, with reserved W2-B trigram index slot.
pub struct TreeRecord {
    pub key: TreeKey,
    pub root: PathBuf,
    pub entries: Arc<Vec<CachedFileEntry>>,
    pub skipped: usize,
    pub dirty: Arc<AtomicBool>,
    pub meta_dirty: AtomicBool,
    pub watcher_id: u64,
    pub watcher_epoch: u64,
    /// Reserved extension slot for W2-B `WorkspaceTrigramIndex`.
    pub trigram_index: RwLock<Option<Arc<dyn Any + Send + Sync>>>,
    #[cfg(not(windows))]
    pub(crate) unix_snapshot: Option<super::watcher_unix::UnixTreeSnapshot>,
}

impl TreeRecord {
    /// Atomically publish a W2-B trigram index only if the tree is still clean and its watcher
    /// epochs remain unchanged under the write lock (closing the build-to-publish TOCTOU window).
    pub fn set_trigram_index_if_unchanged(
        &self,
        expected_watcher_id: u64,
        still_unchanged: impl FnOnce() -> bool,
        index: Arc<dyn Any + Send + Sync>,
    ) -> bool {
        let mut slot = rwlock_write_or_recover(&self.trigram_index);
        if self.dirty.load(Ordering::Acquire)
            || self.watcher_id != expected_watcher_id
            || !still_unchanged()
        {
            return false;
        }
        *slot = Some(index);
        true
    }
}

pub(crate) struct InFlightSignal {
    done: Mutex<bool>,
    cv: Condvar,
}

impl InFlightSignal {
    pub(crate) fn new() -> Self {
        Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub(crate) fn complete(&self) {
        let mut done = lock_or_recover(&self.done);
        *done = true;
        self.cv.notify_all();
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn wait_timeout(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut done = lock_or_recover(&self.done);
        while !*done {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem = deadline.saturating_duration_since(now);
            let (next, _) = match self.cv.wait_timeout(done, rem) {
                Ok(pair) => pair,
                Err(p) => p.into_inner(),
            };
            done = next;
        }
    }
}

/// RAII Singleflight leader guard. Always removes the in-flight slot and wakes all waiting
/// followers on `Drop` — whether the leader completes normally, returns an error, or panics.
pub struct TreeBuildGuard<'a> {
    store: &'a TreeStore,
    key: TreeKey,
    signal: Arc<InFlightSignal>,
}

impl Drop for TreeBuildGuard<'_> {
    fn drop(&mut self) {
        {
            let mut inflight = lock_or_recover(&self.store.in_flight);
            if inflight
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.signal))
            {
                inflight.remove(&self.key);
            }
        }
        self.signal.complete();
    }
}

/// Result of `get_or_lead_tree` Singleflight coordination.
pub enum TreeLookup<'a> {
    /// Warm cached `TreeRecord` ready for immediate reuse.
    Hit(Arc<TreeRecord>),
    /// Caller won Singleflight leadership and should perform the cold walk, then call `put_tree`.
    Lead(TreeBuildGuard<'a>),
    /// Cache disabled, timed out, cancelled, or follower retry limit reached; walk directly.
    Bypass,
}

#[derive(Default)]
struct TreeMap {
    records: hashlink::LinkedHashMap<TreeKey, Arc<TreeRecord>>,
    store_epoch: u64,
}

impl TreeMap {
    fn remove_key(&mut self, key: &TreeKey) {
        if let Some(rec) = self.records.remove(key) {
            rec.dirty.store(true, Ordering::Release);
        }
    }
}

pub(crate) struct TreeStore {
    map: RwLock<TreeMap>,
    in_flight: Mutex<HashMap<TreeKey, Arc<InFlightSignal>>>,
    pub(crate) hits: AtomicU64,
    pub(crate) misses: AtomicU64,
    pub(crate) singleflight_waits: AtomicU64,
}

impl Default for TreeStore {
    fn default() -> Self {
        Self {
            map: RwLock::new(TreeMap::default()),
            in_flight: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            singleflight_waits: AtomicU64::new(0),
        }
    }
}

impl TreeStore {
    pub(crate) fn current_store_epoch(&self) -> u64 {
        rwlock_read_or_recover(&self.map).store_epoch
    }

    /// Look up a cached `TreeRecord` and verify its platform freshness predicate.
    pub(crate) fn get_tree(
        &self,
        key: &TreeKey,
        is_fresh: &dyn Fn(&TreeRecord) -> bool,
    ) -> Option<Arc<TreeRecord>> {
        let candidate = {
            let guard = rwlock_read_or_recover(&self.map);
            guard.records.get(key).cloned()
        }?;
        if candidate.dirty.load(Ordering::Acquire) || !is_fresh(&candidate) {
            let mut guard = rwlock_write_or_recover(&self.map);
            if guard
                .records
                .get(key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &candidate))
            {
                guard.remove_key(key);
            }
            return None;
        }
        Some(candidate)
    }

    /// Coordinate concurrent cold walks on `key`: one thread leads while concurrent callers wait
    /// up to `SINGLEFLIGHT_WAIT_SECS` (polling `abort_flag` every 100ms).
    pub(crate) fn get_or_lead_tree<'a>(
        &'a self,
        key: &TreeKey,
        abort_flag: Option<&AtomicBool>,
        is_fresh: &dyn Fn(&TreeRecord) -> bool,
    ) -> TreeLookup<'a> {
        enum InflightSlot {
            RetryUnlocked,
            Wait(Arc<InFlightSignal>),
            Lead(Arc<InFlightSignal>),
        }

        let wait_deadline = Instant::now() + Duration::from_secs(SINGLEFLIGHT_WAIT_SECS);
        for _ in 0..=MAX_SINGLEFLIGHT_ROUNDS {
            if abort_flag.is_some_and(|a| a.load(Ordering::Relaxed)) {
                return TreeLookup::Bypass;
            }
            if let Some(rec) = self.get_tree(key, is_fresh) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return TreeLookup::Hit(rec);
            }

            let slot = {
                let mut inflight = lock_or_recover(&self.in_flight);
                // O(1) memory-only check: if a leader committed `put_tree` right after our
                // unlocked `get_tree` check, drop `in_flight` before running `is_fresh` syscalls.
                if rwlock_read_or_recover(&self.map).records.contains_key(key) {
                    InflightSlot::RetryUnlocked
                } else if let Some(existing) = inflight.get(key) {
                    InflightSlot::Wait(Arc::clone(existing))
                } else {
                    let sig = Arc::new(InFlightSignal::new());
                    inflight.insert(key.clone(), Arc::clone(&sig));
                    InflightSlot::Lead(sig)
                }
            };

            let wait_signal = match slot {
                InflightSlot::RetryUnlocked => {
                    if let Some(rec) = self.get_tree(key, is_fresh) {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return TreeLookup::Hit(rec);
                    }
                    continue;
                }
                InflightSlot::Lead(sig) => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return TreeLookup::Lead(TreeBuildGuard {
                        store: self,
                        key: key.clone(),
                        signal: sig,
                    });
                }
                InflightSlot::Wait(sig) => Some(sig),
            };

            if let Some(sig) = wait_signal {
                self.singleflight_waits.fetch_add(1, Ordering::Relaxed);
                let mut done = lock_or_recover(&sig.done);
                while !*done {
                    if abort_flag.is_some_and(|a| a.load(Ordering::Relaxed)) {
                        return TreeLookup::Bypass;
                    }
                    let now = Instant::now();
                    if now >= wait_deadline {
                        return TreeLookup::Bypass;
                    }
                    let step =
                        SINGLEFLIGHT_POLL_STEP.min(wait_deadline.saturating_duration_since(now));
                    let (next_guard, _) = match sig.cv.wait_timeout(done, step) {
                        Ok(pair) => pair,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    done = next_guard;
                }
            }
        }
        TreeLookup::Bypass
    }

    /// Atomically publish a newly walked `TreeRecord` only if:
    /// 1. `record.entries.len() <= MAX_CACHED_TREE_ENTRIES`,
    /// 2. No structural `invalidate_tree` / `invalidate_all` occurred since `token.store_tree_epoch`, and
    /// 3. `watcher_still_valid(token.watcher_id, token.walk_tree_epoch)` holds while holding `map.write()`.
    pub(crate) fn put_tree(
        &self,
        token: WalkToken,
        record: Arc<TreeRecord>,
        watcher_still_valid: impl FnOnce(u64, u64) -> bool,
    ) -> bool {
        if record.entries.len() > MAX_CACHED_TREE_ENTRIES {
            return false;
        }
        let mut guard = rwlock_write_or_recover(&self.map);
        if guard.store_epoch != token.store_tree_epoch {
            return false;
        }
        if !watcher_still_valid(token.watcher_id, token.walk_tree_epoch) {
            return false;
        }
        let key = record.key.clone();
        if !guard.records.contains_key(&key) {
            while guard.records.len() >= MAX_CACHED_TREES {
                let Some((_, rec)) = guard.records.pop_front() else {
                    break;
                };
                rec.dirty.store(true, Ordering::Release);
            }
        }
        guard.records.insert(key, record);
        true
    }

    /// Mark `meta_dirty = true` on any cached tree whose root is an ancestor of `file_key`
    /// (preserving the file list for `grep` while letting `glob` refresh matched file sizes/mtimes).
    pub(crate) fn mark_file_meta_dirty(&self, file_key: &str) {
        let guard = rwlock_read_or_recover(&self.map);
        for (k, rec) in &guard.records {
            if key_overlaps_invalidation(&k.root, file_key) {
                rec.meta_dirty.store(true, Ordering::Release);
            }
        }
    }

    /// Structurally invalidate any cached tree whose root overlaps `dir_or_path_key`
    /// (either `dir_or_path_key` is inside `tree.root`, or `tree.root` is inside `dir_or_path_key`),
    /// and bump `store_epoch` so concurrent in-flight walks cannot backfill stale snapshots.
    pub(crate) fn invalidate_overlapping(&self, dir_or_path_key: &str) {
        let mut guard = rwlock_write_or_recover(&self.map);
        guard.store_epoch = guard.store_epoch.wrapping_add(1);
        let to_remove: Vec<TreeKey> = guard
            .records
            .keys()
            .filter(|k| key_overlaps_invalidation(&k.root, dir_or_path_key))
            .cloned()
            .collect();
        for k in to_remove {
            guard.remove_key(&k);
        }
    }

    /// Invalidate all cached trees associated with `watcher_id`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn invalidate_by_watcher(&self, watcher_id: u64) {
        let mut guard = rwlock_write_or_recover(&self.map);
        let to_remove: Vec<TreeKey> = guard
            .records
            .iter()
            .filter(|(_, rec)| rec.watcher_id == watcher_id)
            .map(|(k, _)| k.clone())
            .collect();
        if to_remove.is_empty() {
            return;
        }
        guard.store_epoch = guard.store_epoch.wrapping_add(1);
        for k in to_remove {
            guard.remove_key(&k);
        }
    }

    pub(crate) fn clear(&self) {
        let mut guard = rwlock_write_or_recover(&self.map);
        guard.store_epoch = guard.store_epoch.wrapping_add(1);
        for rec in guard.records.values() {
            rec.dirty.store(true, Ordering::Release);
        }
        guard.records.clear();
    }

    pub(crate) fn cached_count(&self) -> usize {
        rwlock_read_or_recover(&self.map).records.len()
    }

    /// Zero-syscall peek of a non-dirty cached `TreeRecord` whose root equals or encloses `root_key`.
    pub(crate) fn peek_covering_tree(&self, root_key: &str) -> Option<Arc<TreeRecord>> {
        let guard = rwlock_read_or_recover(&self.map);
        guard
            .records
            .values()
            .rev()
            .find(|rec| {
                !rec.dirty.load(Ordering::Acquire)
                    && !rec.key.no_ignore
                    && rec.key.max_depth.is_none()
                    && super::key_matches_or_inside(&rec.key.root, root_key)
            })
            .cloned()
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn has_no_ignore_tree(&self) -> bool {
        rwlock_read_or_recover(&self.map)
            .records
            .keys()
            .any(|k| k.no_ignore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_record(key: TreeKey, entry_count: usize, watcher_id: u64) -> Arc<TreeRecord> {
        let entries: Vec<CachedFileEntry> = (0..entry_count)
            .map(|i| CachedFileEntry {
                abs_path: PathBuf::from(format!("/ws/f_{i}.rs")),
                rel_path: PathBuf::from(format!("f_{i}.rs")),
                bytes: Some(10),
                mtime_unix: Some(1),
            })
            .collect();
        Arc::new(TreeRecord {
            root: PathBuf::from(&key.root),
            key,
            entries: Arc::new(entries),
            skipped: 0,
            dirty: Arc::new(AtomicBool::new(false)),
            meta_dirty: AtomicBool::new(false),
            watcher_id,
            watcher_epoch: 1,
            trigram_index: RwLock::new(None),
            #[cfg(not(windows))]
            unix_snapshot: None,
        })
    }

    #[test]
    fn tree_store_enforces_24_fifo_cap_250k_entry_cap_and_key_field_isolation() {
        let store = TreeStore::default();

        // 1. TreeKey isolates `hidden`, `no_ignore`, and `max_depth`.
        let k_base = TreeKey {
            root: "/ws".to_owned(),
            hidden: true,
            no_ignore: false,
            max_depth: None,
        };
        let k_ignored = TreeKey {
            no_ignore: true,
            ..k_base.clone()
        };
        let k_no_hidden = TreeKey {
            hidden: false,
            ..k_base.clone()
        };
        let k_depth = TreeKey {
            max_depth: Some(2),
            ..k_base.clone()
        };
        for k in [&k_base, &k_ignored, &k_no_hidden, &k_depth] {
            let tok = WalkToken {
                watcher_id: 1,
                walk_tree_epoch: 1,
                store_tree_epoch: store.current_store_epoch(),
            };
            assert!(store.put_tree(tok, dummy_record(k.clone(), 1, 1), |_, _| true));
        }
        assert_eq!(store.cached_count(), 4);
        assert!(store.get_tree(&k_base, &|_| true).is_some());
        assert!(store.get_tree(&k_ignored, &|_| true).is_some());
        assert!(store.get_tree(&k_no_hidden, &|_| true).is_some());
        assert!(store.get_tree(&k_depth, &|_| true).is_some());

        // 2. Exceeding MAX_CACHED_TREE_ENTRIES (250_001) is rejected cleanly without crashing.
        let tok_huge = WalkToken {
            watcher_id: 1,
            walk_tree_epoch: 1,
            store_tree_epoch: store.current_store_epoch(),
        };
        let k_huge = TreeKey {
            root: "/ws_huge".to_owned(),
            hidden: true,
            no_ignore: false,
            max_depth: None,
        };
        assert!(!store.put_tree(
            tok_huge,
            dummy_record(k_huge.clone(), MAX_CACHED_TREE_ENTRIES + 1, 1),
            |_, _| true
        ));
        assert!(store.get_tree(&k_huge, &|_| true).is_none());

        // 3. Inserting 30 distinct roots enforces MAX_CACHED_TREES = 24 FIFO eviction & marks evicted dirty.
        store.clear();
        let mut first_rec = None;
        for i in 0..30 {
            let k = TreeKey {
                root: format!("/ws_{i}"),
                hidden: true,
                no_ignore: false,
                max_depth: None,
            };
            let rec = dummy_record(k, 2, 1);
            if i == 0 {
                first_rec = Some(Arc::clone(&rec));
            }
            let tok = WalkToken {
                watcher_id: 1,
                walk_tree_epoch: 1,
                store_tree_epoch: store.current_store_epoch(),
            };
            assert!(store.put_tree(tok, rec, |_, _| true));
            assert!(store.cached_count() <= MAX_CACHED_TREES);
        }
        assert_eq!(store.cached_count(), MAX_CACHED_TREES);
        assert!(
            first_rec.expect("first_rec").dirty.load(Ordering::Acquire),
            "FIFO-evicted TreeRecord must be marked dirty"
        );
    }

    #[test]
    fn set_trigram_index_if_unchanged_rejects_dirty_or_mismatched_epoch() {
        let k = TreeKey {
            root: "/ws".to_owned(),
            hidden: true,
            no_ignore: false,
            max_depth: None,
        };
        let rec = dummy_record(k, 3, 9);
        // Wrong watcher_id -> rejected.
        assert!(!rec.set_trigram_index_if_unchanged(10, || true, Arc::new(123u32)));
        // Callback reports epoch changed -> rejected.
        assert!(!rec.set_trigram_index_if_unchanged(9, || false, Arc::new(123u32)));
        // Clean & unchanged -> accepted!
        assert!(rec.set_trigram_index_if_unchanged(9, || true, Arc::new(456u32)));
        // Once marked dirty -> subsequent publish rejected!
        rec.dirty.store(true, Ordering::Release);
        assert!(!rec.set_trigram_index_if_unchanged(9, || true, Arc::new(789u32)));
    }

    #[test]
    fn singleflight_follower_bypasses_promptly_when_abort_flag_flips_mid_wait() {
        let store = Arc::new(TreeStore::default());
        let key = TreeKey {
            root: "/ws_cancel".to_owned(),
            hidden: true,
            no_ignore: false,
            max_depth: None,
        };
        let (lead_ready_tx, lead_ready_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);

        let store_lead = Arc::clone(&store);
        let key_lead = key.clone();
        let leader = std::thread::spawn(move || {
            let lookup = store_lead.get_or_lead_tree(&key_lead, None, &|_| true);
            assert!(matches!(lookup, TreeLookup::Lead(_)));
            let _ = lead_ready_tx.send(());
            let _ = release_rx.recv();
            drop(lookup);
        });

        lead_ready_rx.recv().expect("leader acquired slot");
        let abort = Arc::new(AtomicBool::new(false));
        let abort_flipper = Arc::clone(&abort);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            abort_flipper.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        let follower = store.get_or_lead_tree(&key, Some(&abort), &|_| true);
        assert!(matches!(follower, TreeLookup::Bypass));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "mid-wait abort_flag flip must wake follower within ~100ms poll window"
        );

        let _ = release_tx.send(());
        leader.join().expect("leader join");
    }
}
