// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Instance-scoped 64 MiB 16-shard Saturating-CLOCK workspace cache, Singleflight tree cache,
//! and Win32 `ReadDirectoryChangesW` (`DirectoryId` + `Ping` barrier) / Unix metadata validator.

pub mod clock_lru;

pub(crate) type CachedTextWithSha = (Arc<str>, Arc<str>, Option<Arc<Path>>);
mod paths;
pub mod tree;
#[cfg(not(windows))]
pub mod watcher_unix;
#[cfg(windows)]
pub mod watcher_win;
#[cfg(windows)]
mod win_fs;

#[cfg(not(windows))]
use watcher_unix as watcher;
#[cfg(windows)]
use watcher_win as watcher;

#[allow(unused_imports)]
pub use clock_lru::{FileMetaStamp, FileUniqueId, SearchReadResult};
#[cfg(windows)]
pub(crate) use paths::is_ignore_control_name;
pub(crate) use paths::with_lru_key;
pub use paths::{
    canonical_key_with_case, env_disables_workspace_cache, is_ignore_control_path,
    key_matches_or_inside, key_overlaps_invalidation, normalize_path_key,
};
pub use tree::{CachedFileEntry, TreeKey, TreeLookup, TreeRecord, WalkToken};
pub use watcher::{DirWatcher, DirectoryId, query_directory_id};

use crate::util::{rwlock_read_or_recover, rwlock_write_or_recover};
use clock_lru::{ContentShard, UpsertSpec, shard_index};
use paths::{compute_outside_ignore_signature, read_into_vec, read_uncached_two_stage};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tree::TreeStore;
use watcher::WatcherRegistry;

/// 64 MiB total content budget across 16 shards (4 MiB per shard).
pub const MAX_CACHE_CONTENT_BYTES: usize = 64 * 1024 * 1024;
/// 512 KiB maximum single-file text payload cached in `ContentShard`.
pub const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;
/// Maximum file entries stored in a single `TreeRecord`.
pub const MAX_CACHED_TREE_ENTRIES: usize = 250_000;
/// Maximum concurrently active Win32 `DirWatcher` instances per `WorkspaceCache` (FIFO eviction).
pub const MAX_WATCHED_ROOTS: usize = 8;
/// Maximum `TreeRecord` instances retained per `WorkspaceCache`.
pub const MAX_CACHED_TREES: usize = 24;
/// Maximum outside-ancestor ignore signatures tracked before bounded FIFO eviction.
pub const MAX_OUTSIDE_IGNORE_SIGS: usize = 1_024;
/// Number of cache-line-aligned content shards (power of two).
pub const CACHE_SHARD_COUNT: usize = 16;
/// Saturating-CLOCK reference counter maximum (`0..=3`).
pub const MAX_CLOCK_REF: u8 = 3;
/// Budget slot cost of a negative-cached binary sentinel (0 bytes of body stored).
pub const BINARY_SENTINEL_COST_BYTES: usize = 256;
/// `u32` length of the 64 KiB 4-byte-aligned `ReadDirectoryChangesW` notification buffer.
pub const WATCHER_BUF_U32_LEN: usize = 16 * 1024;
/// Maximum duration (ms) to wait on the Win32 `Ping` barrier before degrading to disk validation.
pub const WATCHER_PING_TIMEOUT_MS: u64 = 5;
/// Maximum duration (s) a concurrent caller waits on an in-flight Singleflight cold tree walk.
pub const SINGLEFLIGHT_WAIT_SECS: u64 = 5;

/// Snapshot of runtime cache statistics for diagnostics and verification tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkspaceCacheStats {
    pub enabled: bool,
    pub content_hits: u64,
    pub content_misses: u64,
    pub content_body_bytes: usize,
    pub content_budget_bytes: usize,
    pub content_entries: usize,
    pub binary_sentinels: usize,
    pub tree_hits: u64,
    pub tree_misses: u64,
    pub cached_trees: usize,
    pub singleflight_waits: u64,
    pub watched_roots: usize,
}

/// Per-search trust context resolved once per `glob` / `grep` invocation.
#[derive(Clone)]
pub struct SearchTrust {
    pub case_sensitive: bool,
    pub verified_watcher: Option<Arc<DirWatcher>>,
}

pub(crate) struct WorkspaceInner {
    enabled: AtomicBool,
    pub(crate) shards: Box<[ContentShard; CACHE_SHARD_COUNT]>,
    pub(crate) trees: TreeStore,
    pub(crate) watchers: WatcherRegistry,
    outside_ignore_sigs: RwLock<hashlink::LinkedHashMap<String, u64>>,
}

impl WorkspaceInner {
    pub(crate) fn new(enabled: bool, max_total_bytes: usize) -> Self {
        let per_shard = (max_total_bytes / CACHE_SHARD_COUNT).max(BINARY_SENTINEL_COST_BYTES);
        let shards = Box::new(std::array::from_fn(|_| {
            ContentShard::with_max_bytes(per_shard)
        }));
        Self {
            enabled: AtomicBool::new(enabled),
            shards,
            trees: TreeStore::default(),
            watchers: WatcherRegistry::default(),
            outside_ignore_sigs: RwLock::new(hashlink::LinkedHashMap::new()),
        }
    }

    pub(crate) fn purge_exact_key(&self, key: &str) {
        self.shards[shard_index(key)].invalidate_key(key);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    #[inline]
    pub(crate) fn contains_exact_key(&self, key: &str) -> bool {
        self.shards[shard_index(key)].contains_key(key)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    #[inline]
    pub(crate) fn any_tracked_file_ids(&self) -> bool {
        self.shards
            .iter()
            .any(|shard| shard.tracked_file_id_count() > 0)
    }

    pub(crate) fn purge_prefix_key(&self, prefix: &str) {
        for shard in self.shards.iter() {
            shard.invalidate_prefix(prefix);
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn purge_file_id(&self, file_id: FileUniqueId) {
        if file_id.is_none() {
            return;
        }
        for shard in self.shards.iter() {
            shard.invalidate_file_id(file_id);
        }
    }
}

/// Instance-scoped workspace directory-tree & 64 MiB 16-shard Saturating-CLOCK file cache.
/// Owned per `Hand` instance — zero global mutable static caches.
///
/// Teardown invariant: `WatcherRegistry::drop` inside `WorkspaceInner` stops and joins all
/// active `DirWatcher` threads strictly when the final `Arc<WorkspaceInner>` reference drops
/// (so cloning and dropping temporary `WorkspaceCache` handles never terminates live watchers).
#[derive(Clone)]
pub struct WorkspaceCache {
    inner: Arc<WorkspaceInner>,
}

impl Default for WorkspaceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceCache {
    pub const MAX_CONTENT_BYTES: usize = MAX_CACHE_CONTENT_BYTES;
    pub const MAX_SINGLE_FILE_BYTES: usize = MAX_SINGLE_CACHED_FILE_BYTES;
    pub const MAX_TREE_ENTRIES: usize = MAX_CACHED_TREE_ENTRIES;
    pub const MAX_ROOT_WATCHERS: usize = MAX_WATCHED_ROOTS;
    pub const MAX_TREES: usize = MAX_CACHED_TREES;
    pub const SHARD_COUNT: usize = CACHE_SHARD_COUNT;
    pub const CLOCK_REF_MAX: u8 = MAX_CLOCK_REF;
    pub const BINARY_SENTINEL_BYTES: usize = BINARY_SENTINEL_COST_BYTES;
    pub const WATCHER_BUF_U32: usize = WATCHER_BUF_U32_LEN;
    pub const PING_TIMEOUT_MS: u64 = WATCHER_PING_TIMEOUT_MS;
    pub const SINGLEFLIGHT_TIMEOUT_SECS: u64 = SINGLEFLIGHT_WAIT_SECS;

    /// Construct a new instance-scoped `WorkspaceCache`, honoring `REACH_NO_WORKSPACE_CACHE`.
    pub fn new() -> Self {
        Self::with_enabled(!env_disables_workspace_cache())
    }

    /// Construct a `WorkspaceCache` with an explicit initial enabled flag.
    pub fn with_enabled(enabled: bool) -> Self {
        Self {
            inner: Arc::new(WorkspaceInner::new(enabled, MAX_CACHE_CONTENT_BYTES)),
        }
    }

    /// Construct a `WorkspaceCache` with a custom total content byte budget across 16 shards
    /// (useful for deterministic eviction stress tests without allocating 128 MiB on disk).
    pub fn with_max_bytes(max_total_bytes: usize) -> Self {
        Self {
            inner: Arc::new(WorkspaceInner::new(
                !env_disables_workspace_cache(),
                max_total_bytes,
            )),
        }
    }

    /// Construct a disabled passthrough `WorkspaceCache`.
    pub fn disabled() -> Self {
        Self::with_enabled(false)
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::Relaxed) && !env_disables_workspace_cache()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.inner.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.invalidate_all();
            self.inner.watchers.shutdown_all();
        }
    }

    /// Query the live `DirectoryId(volume_serial, file_id)` of `dir` without following symlinks/junctions.
    pub fn probe_directory_id(dir: &Path) -> Option<DirectoryId> {
        query_directory_id(dir)
    }

    /// Construct a `CachedFileEntry` for `root.join(rel)` reading its current size/mtime if present.
    pub fn make_file_entry(root: &Path, rel: &str) -> CachedFileEntry {
        let abs = root.join(rel);
        let (bytes, mtime_unix) = match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                (Some(meta.len()), mtime)
            }
            Err(_) => (None, None),
        };
        CachedFileEntry {
            abs_path: abs,
            rel_path: PathBuf::from(rel),
            bytes,
            mtime_unix,
        }
    }

    /// Return the hard-link count of an open regular `File` (`> 1` indicates hard-linked aliases).
    pub fn file_link_count(file: &fs::File) -> u32 {
        watcher::file_link_count(file)
    }

    /// Resolve per-search trust mode, verify parent/outside `.gitignore` signature stability,
    /// and (on Windows) verify or start `DirWatcher` + `<= 5ms` `Ping` barrier.
    pub fn prepare_search_root(&self, canon_root: &Path) -> SearchTrust {
        if !self.is_enabled() {
            return SearchTrust {
                case_sensitive: true,
                verified_watcher: None,
            };
        }
        let is_dir = canon_root.is_dir();
        let case_sensitive = if is_dir {
            self.inner.watchers.is_case_sensitive_dir(canon_root)
        } else {
            self.inner.watchers.is_case_sensitive_file(canon_root)
        };
        if is_dir {
            self.sync_outside_ignore_rules(canon_root, case_sensitive);
            // `ensure_watched` already verified `matches_root` on the returned watcher;
            // `current_after_root_verified` runs the `<= 5ms` Ping barrier without a duplicate
            // Win32 `CreateFileW` directory-ID check.
            if let Some(dw) =
                self.inner
                    .watchers
                    .ensure_watched(canon_root, case_sensitive, &self.inner)
                && dw.current_after_root_verified()
            {
                return SearchTrust {
                    case_sensitive,
                    verified_watcher: Some(dw),
                };
            }
        } else if let Some(parent) = canon_root.parent() {
            let root_key = normalize_path_key(parent, case_sensitive);
            if let Some(dw) = self.inner.watchers.find_covering(&root_key)
                && dw.current()
            {
                return SearchTrust {
                    case_sensitive,
                    verified_watcher: Some(dw),
                };
            }
        }
        SearchTrust {
            case_sensitive,
            verified_watcher: None,
        }
    }

    /// Compare outside ancestor `.gitignore` / `.ignore` / `.git/info/exclude` signatures against
    /// the last recorded signature for `canon_root`, invalidating cached trees if changed or evicted.
    pub fn sync_outside_ignore_rules(&self, canon_root: &Path, case_sensitive: bool) -> bool {
        let root_key = normalize_path_key(canon_root, case_sensitive);
        let sig = compute_outside_ignore_signature(canon_root);
        if rwlock_read_or_recover(&self.inner.outside_ignore_sigs)
            .get(&root_key)
            .copied()
            == Some(sig)
        {
            return false;
        }

        let mut store = rwlock_write_or_recover(&self.inner.outside_ignore_sigs);
        let prev = store.get(&root_key).copied();
        if prev == Some(sig) {
            return false;
        }
        let mut evicted_keys: Vec<String> = Vec::new();
        if prev.is_none() {
            while store.len() >= MAX_OUTSIDE_IGNORE_SIGS {
                let Some((oldest_key, _)) = store.pop_front() else {
                    break;
                };
                evicted_keys.push(oldest_key);
            }
        }
        store.insert(root_key.clone(), sig);
        store.to_back(&root_key);

        // Invalidate TreeStore while holding `outside_ignore_sigs` write lock (`outside_ignore_sigs`
        // -> `trees.map` strict lock order) so concurrent readers never observe an updated
        // signature paired with a pre-invalidation tree snapshot.
        for evicted_root_key in &evicted_keys {
            self.inner.trees.invalidate_overlapping(evicted_root_key);
        }
        if prev.is_some() {
            self.inner.trees.invalidate_overlapping(&root_key);
            return true;
        }
        false
    }

    /// Capture a pre-walk epoch token before performing a cold directory walk.
    pub fn begin_watched_walk(&self, canon_root: &Path) -> WalkToken {
        let store_tree_epoch = self.inner.trees.current_store_epoch();
        if self.is_enabled() && canon_root.is_dir() {
            let case_sensitive = self.inner.watchers.is_case_sensitive_dir(canon_root);
            if let Some(dw) =
                self.inner
                    .watchers
                    .ensure_watched(canon_root, case_sensitive, &self.inner)
            {
                return WalkToken {
                    watcher_id: dw.id(),
                    walk_tree_epoch: dw.tree_epoch(),
                    store_tree_epoch,
                };
            }
        }
        WalkToken {
            watcher_id: 0,
            walk_tree_epoch: 0,
            store_tree_epoch,
        }
    }

    fn is_tree_record_fresh(&self, rec: &TreeRecord, trust: &SearchTrust) -> bool {
        if rec.dirty.load(Ordering::Acquire) {
            return false;
        }
        #[cfg(windows)]
        {
            if rec.watcher_id == 0 {
                return false;
            }
            match trust.verified_watcher.as_ref() {
                Some(dw) => {
                    dw.id() == rec.watcher_id
                        && dw.is_active()
                        && dw.tree_epoch() == rec.watcher_epoch
                }
                None => false,
            }
        }
        #[cfg(not(windows))]
        {
            let _ = trust;
            rec.unix_snapshot
                .as_ref()
                .is_some_and(watcher_unix::UnixTreeSnapshot::is_fresh)
        }
    }

    /// Read-only lookup of an already-cached fresh `TreeRecord` without triggering a build.
    pub fn get_fresh_tree(&self, key: &TreeKey, trust: &SearchTrust) -> Option<Arc<TreeRecord>> {
        if !self.is_enabled() {
            return None;
        }
        let rec = self
            .inner
            .trees
            .get_tree(key, &|r| self.is_tree_record_fresh(r, trust))?;
        self.inner.trees.hits.fetch_add(1, Ordering::Relaxed);
        Some(rec)
    }

    /// Coordinate Singleflight tree lookup/build for `key`.
    pub fn get_or_lead_tree<'a>(
        &'a self,
        key: &TreeKey,
        trust: &SearchTrust,
        abort_flag: Option<&AtomicBool>,
    ) -> TreeLookup<'a> {
        if !self.is_enabled() {
            return TreeLookup::Bypass;
        }
        #[cfg(windows)]
        if trust.verified_watcher.is_none() {
            return TreeLookup::Bypass;
        }
        self.inner.trees.get_or_lead_tree(key, abort_flag, &|rec| {
            self.is_tree_record_fresh(rec, trust)
        })
    }

    /// Publish a freshly walked `TreeRecord` if no structural mutation or watcher epoch drift
    /// occurred since `token` was captured by `begin_watched_walk`.
    pub fn put_tree(&self, token: WalkToken, record: Arc<TreeRecord>) -> bool {
        if !self.is_enabled() {
            return false;
        }
        self.inner.trees.put_tree(token, record, |wid, w_epoch| {
            #[cfg(windows)]
            {
                if wid == 0 {
                    return false;
                }
                self.inner
                    .watchers
                    .find_by_id(wid)
                    .is_some_and(|dw| dw.is_active() && dw.tree_epoch() == w_epoch)
            }
            #[cfg(not(windows))]
            {
                wid == 0 && w_epoch == 0
            }
        })
    }

    /// High-level Singleflight tree helper executing `walk_fn` only on the elected leader thread
    /// and publishing the resulting `CachedFileEntry` list under epoch verification.
    pub fn singleflight_tree_entries(
        &self,
        canon_root: &Path,
        no_ignore: bool,
        abort_flag: Option<&AtomicBool>,
        walk_fn: impl FnOnce() -> Vec<CachedFileEntry>,
    ) -> Arc<Vec<CachedFileEntry>> {
        let trust = self.prepare_search_root(canon_root);
        let key = TreeKey {
            root: normalize_path_key(canon_root, trust.case_sensitive),
            hidden: true,
            no_ignore,
            max_depth: None,
        };
        match self.get_or_lead_tree(&key, &trust, abort_flag) {
            TreeLookup::Hit(rec) => Arc::clone(&rec.entries),
            TreeLookup::Lead(_guard) => {
                let token = self.begin_watched_walk(canon_root);
                let entries = Arc::new(walk_fn());
                let _ =
                    self.commit_walk_entries(canon_root, no_ignore, token, Arc::clone(&entries), 0);
                entries
            }
            TreeLookup::Bypass => Arc::new(walk_fn()),
        }
    }

    /// Build and attempt to commit a `TreeRecord` from `entries` using `token`.
    /// Returns `false` if `token` is stale (e.g. `invalidate_tree` fired mid-walk).
    pub fn commit_walk_entries(
        &self,
        canon_root: &Path,
        no_ignore: bool,
        token: WalkToken,
        entries: Arc<Vec<CachedFileEntry>>,
        skipped: usize,
    ) -> bool {
        if entries.len() > MAX_CACHED_TREE_ENTRIES {
            return false;
        }
        let case_sensitive = self.inner.watchers.is_case_sensitive(canon_root);
        let key = TreeKey {
            root: normalize_path_key(canon_root, case_sensitive),
            hidden: true,
            no_ignore,
            max_depth: None,
        };
        #[cfg(not(windows))]
        let Some(unix_snapshot) = paths::build_unix_tree_snapshot(canon_root, !no_ignore) else {
            return false;
        };
        let rec = Arc::new(TreeRecord {
            key,
            root: canon_root.to_path_buf(),
            entries,
            skipped,
            dirty: Arc::new(AtomicBool::new(false)),
            meta_dirty: AtomicBool::new(false),
            watcher_id: token.watcher_id,
            watcher_epoch: token.walk_tree_epoch,
            trigram_index: RwLock::new(None),
            #[cfg(not(windows))]
            unix_snapshot: Some(unix_snapshot),
        });
        self.put_tree(token, rec)
    }

    /// Read a file for `grep` through the 16-shard Saturating-CLOCK cache (or two-stage binary
    /// probing disk fallback when missed, `> 512 KiB`, hard-linked, or cache disabled).
    pub fn read_for_search(
        &self,
        path: &Path,
        hint_len: Option<u64>,
        max_file_bytes: u64,
        binary_probe_bytes: usize,
        trust: &SearchTrust,
    ) -> SearchReadResult {
        if hint_len.is_some_and(|l| l > max_file_bytes) {
            return SearchReadResult::SkipUnreadable;
        }
        if !self.is_enabled() {
            return read_uncached_two_stage(path, hint_len, max_file_bytes, binary_probe_bytes);
        }

        // Honor NTFS per-subdirectory case sensitivity (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`) even
        // when the workspace root itself is case-insensitive (O(1) transitive parent lookup, 0 `is_dir` syscalls).
        let effective_cs = trust.case_sensitive || self.inner.watchers.is_case_sensitive_file(path);

        // 1. Barrier-verified Windows zero-syscall fast path.
        if let Some(ref dw) = trust.verified_watcher {
            let wid = dw.id();
            let epoch = dw.reset_epoch();
            let hit = with_lru_key(path, effective_cs, |key| {
                self.inner.shards[shard_index(key)].get_watched(key, wid, epoch)
            });
            if let Some(res) = hit {
                return res;
            }
        } else if let Some((stamp, links)) = watcher::stamp_and_links_from_path(path) {
            // 2. Metadata-revalidated path (Unix, unwatched path, or degraded Windows).
            if stamp.size > max_file_bytes {
                with_lru_key(path, effective_cs, |key| {
                    self.inner.shards[shard_index(key)].invalidate_key(key);
                });
                return SearchReadResult::SkipUnreadable;
            }
            if links == 1 {
                if stamp.size <= MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                    let hit = with_lru_key(path, effective_cs, |key| {
                        self.inner.shards[shard_index(key)].get_revalidated(path, key, stamp)
                    });
                    if let Some(res) = hit {
                        return res;
                    }
                } else {
                    let bin_hit = with_lru_key(path, effective_cs, |key| {
                        self.inner.shards[shard_index(key)].get_revalidated(path, key, stamp)
                    });
                    if matches!(bin_hit, Some(SearchReadResult::SkipBinary)) {
                        return SearchReadResult::SkipBinary;
                    }
                }
            } else {
                with_lru_key(path, effective_cs, |key| {
                    self.inner.shards[shard_index(key)].invalidate_key(key);
                });
            }
        } else {
            with_lru_key(path, effective_cs, |key| {
                self.inner.shards[shard_index(key)].invalidate_key(key);
            });
            return SearchReadResult::SkipUnreadable;
        }

        // 3. Cache miss -> two-stage disk read + epoch-guarded upsert.
        let key = normalize_path_key(path, effective_cs);
        let s_idx = shard_index(&key);
        let shard = &self.inner.shards[s_idx];
        shard.record_miss();
        let pre_inv_seq = shard.observe_invalidation_seq();
        let pre_dw = trust
            .verified_watcher
            .as_ref()
            .map(|dw| (dw.id(), dw.snapshot_epochs()));

        let Ok(mut file) = crate::changes::open_regular_read(path, true) else {
            shard.invalidate_key(&key);
            return SearchReadResult::SkipUnreadable;
        };
        let Some((stamp, links)) = watcher::stamp_and_links_from_file(&file) else {
            shard.invalidate_key(&key);
            return SearchReadResult::SkipUnreadable;
        };
        if stamp.size > max_file_bytes {
            shard.invalidate_key(&key);
            return SearchReadResult::SkipUnreadable;
        }

        let probe_target = (stamp.size as usize)
            .saturating_add(1)
            .min(binary_probe_bytes)
            .max(1);
        let mut buf = Vec::with_capacity(probe_target);
        let Some(hit_eof) = read_into_vec(&mut file, &mut buf, probe_target) else {
            shard.invalidate_key(&key);
            return SearchReadResult::SkipUnreadable;
        };

        let upsert_watched_verified = |is_binary: bool, text: Option<Arc<str>>| {
            let tag = match pre_dw {
                Some((wid, (pre_reset, pre_mut))) => trust
                    .verified_watcher
                    .as_ref()
                    .filter(|dw| dw.id() == wid && dw.is_unchanged(pre_reset, pre_mut))
                    .map(|_| (wid, pre_reset)),
                None => Some((0, 0)),
            };
            let Some((wid, c_epoch)) = tag else {
                shard.invalidate_key(&key);
                return;
            };
            if !shard.upsert_guarded(
                pre_inv_seq,
                UpsertSpec {
                    key: &key,
                    stamp,
                    watcher_id: wid,
                    content_epoch: c_epoch,
                    is_binary,
                    text,
                    orig_path: Some(path),
                },
            ) {
                // Evict any prior stale entry if a concurrent shard invalidation rejected this upsert.
                shard.invalidate_key(&key);
                return;
            }
            if let Some((wid_chk, (pre_reset, pre_mut))) = pre_dw
                && trust
                    .verified_watcher
                    .as_ref()
                    .is_none_or(|dw| dw.id() != wid_chk || !dw.is_unchanged(pre_reset, pre_mut))
            {
                // Dekker SeqCst fence: if a watcher mutation (e.g. hard-link creation) committed
                // concurrently with `upsert_guarded`, evict immediately so no stale body survives.
                shard.invalidate_key(&key);
            }
        };

        let probe_utf8_len = if hit_eof {
            buf.len()
        } else {
            crate::util::trim_incomplete_utf8_tail(&buf).len()
        };
        let probe_is_utf8 = memchr::memchr(0, &buf).is_none()
            && std::str::from_utf8(&buf[..probe_utf8_len]).is_ok();

        if !probe_is_utf8 {
            if !crate::util::encoding::is_non_utf8_search_candidate(&buf) {
                if memchr::memchr(0, &buf).is_some()
                    || crate::util::encoding::has_forbidden_binary_control(&buf)
                {
                    if links == 1 {
                        upsert_watched_verified(true, None);
                    } else {
                        shard.invalidate_key(&key);
                    }
                    return SearchReadResult::SkipBinary;
                }
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
            if !hit_eof {
                let full_target = (stamp.size as usize)
                    .saturating_add(1)
                    .min(max_file_bytes as usize + 1);
                if read_into_vec(&mut file, &mut buf, full_target).is_none() {
                    shard.invalidate_key(&key);
                    return SearchReadResult::SkipUnreadable;
                }
                if buf.len() == full_target
                    && file
                        .take((max_file_bytes + 1).saturating_sub(buf.len() as u64))
                        .read_to_end(&mut buf)
                        .is_err()
                {
                    shard.invalidate_key(&key);
                    return SearchReadResult::SkipUnreadable;
                }
            }
            if (buf.len() as u64) > max_file_bytes {
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
            shard.invalidate_key(&key);
            return SearchReadResult::Uncached(buf);
        }

        if !hit_eof {
            let probe_len = buf.len();
            let full_target = (stamp.size as usize)
                .saturating_add(1)
                .min(max_file_bytes as usize + 1);
            if read_into_vec(&mut file, &mut buf, full_target).is_none() {
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
            if buf.len() == full_target
                && file
                    .take((max_file_bytes + 1).saturating_sub(buf.len() as u64))
                    .read_to_end(&mut buf)
                    .is_err()
            {
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
            if (buf.len() as u64) > max_file_bytes {
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
            if memchr::memchr(0, &buf[probe_len..]).is_some() {
                if links == 1 {
                    upsert_watched_verified(true, None);
                } else {
                    shard.invalidate_key(&key);
                }
                return SearchReadResult::SkipBinary;
            }
            if std::str::from_utf8(&buf[probe_utf8_len..]).is_err() {
                if crate::util::encoding::is_non_utf8_search_candidate(&buf) {
                    shard.invalidate_key(&key);
                    return SearchReadResult::Uncached(buf);
                }
                if crate::util::encoding::has_forbidden_binary_control(&buf) {
                    if links == 1 {
                        upsert_watched_verified(true, None);
                    } else {
                        shard.invalidate_key(&key);
                    }
                    return SearchReadResult::SkipBinary;
                }
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            }
        } else if (buf.len() as u64) > max_file_bytes {
            shard.invalidate_key(&key);
            return SearchReadResult::SkipUnreadable;
        }

        if links == 1 && buf.len() <= MAX_SINGLE_CACHED_FILE_BYTES {
            let Ok(text_str) = String::from_utf8(buf) else {
                shard.invalidate_key(&key);
                return SearchReadResult::SkipUnreadable;
            };
            let shared: Arc<str> = Arc::from(text_str);
            upsert_watched_verified(false, Some(Arc::clone(&shared)));
            SearchReadResult::Text(shared)
        } else {
            shard.invalidate_key(&key);
            SearchReadResult::Uncached(buf)
        }
    }

    /// Convenience wrapper probing a single file under `root` through `read_for_search`.
    /// Returns `Ok(Some(bytes))` for text, `Ok(None)` for binary sentinel skip, and `Err`
    /// for unreadable/oversized/non-UTF-8 files.
    pub fn read_file_under_root(
        &self,
        root: &Path,
        file: &Path,
    ) -> std::io::Result<Option<Arc<Vec<u8>>>> {
        let trust = self.prepare_search_root(root);
        match self.read_for_search(file, None, 4 * 1024 * 1024, 8 * 1024, &trust) {
            SearchReadResult::Text(s) => Ok(Some(Arc::new(s.as_bytes().to_vec()))),
            SearchReadResult::Uncached(b) => Ok(Some(Arc::new(b))),
            SearchReadResult::SkipBinary => Ok(None),
            SearchReadResult::SkipUnreadable => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unreadable, oversized, or non-UTF-8 file",
            )),
        }
    }

    /// Invalidate cached content for a single file path (and mark overlapping tree metadata dirty;
    /// if `path` is `.gitignore`/`.ignore`/`.git/info/exclude`, also invalidates overlapping trees).
    pub fn invalidate_path(&self, path: &Path) {
        self.invalidate_file_mutation(path, false);
    }

    /// Invalidate cached state after a file write/edit/delete/apply_patch commit.
    pub fn invalidate_file_mutation(&self, path: &Path, created_or_deleted: bool) {
        let structural = created_or_deleted || is_ignore_control_path(path);
        for cs in [false, true] {
            if !cfg!(windows) && !cs && !cfg!(target_os = "macos") {
                continue;
            }
            let raw_k = normalize_path_key(path, cs);
            let canon_k = canonical_key_with_case(path, cs);
            self.inner.watchers.bump_covering_epochs(&raw_k, structural);
            if canon_k != raw_k {
                self.inner
                    .watchers
                    .bump_covering_epochs(&canon_k, structural);
            }
            self.inner.purge_exact_key(&raw_k);
            if canon_k != raw_k {
                self.inner.purge_exact_key(&canon_k);
            }
            if structural {
                self.inner.trees.invalidate_overlapping(&raw_k);
                if canon_k != raw_k {
                    self.inner.trees.invalidate_overlapping(&canon_k);
                }
            } else {
                self.inner.trees.mark_file_meta_dirty(&raw_k);
                if canon_k != raw_k {
                    self.inner.trees.mark_file_meta_dirty(&canon_k);
                }
            }
        }
    }

    /// Invalidate an entire directory subtree (both `TreeRecord`s and all cached file entries
    /// whose paths match or reside under `dir_or_path`).
    pub fn invalidate_tree(&self, dir_or_path: &Path) {
        for cs in [false, true] {
            if !cfg!(windows) && !cs && !cfg!(target_os = "macos") {
                continue;
            }
            let raw_k = normalize_path_key(dir_or_path, cs);
            let canon_k = canonical_key_with_case(dir_or_path, cs);
            self.inner.watchers.bump_covering_epochs(&raw_k, true);
            if canon_k != raw_k {
                self.inner.watchers.bump_covering_epochs(&canon_k, true);
            }
            self.inner.purge_prefix_key(&raw_k);
            self.inner.trees.invalidate_overlapping(&raw_k);
            if canon_k != raw_k {
                self.inner.purge_prefix_key(&canon_k);
                self.inner.trees.invalidate_overlapping(&canon_k);
            }
        }
    }

    /// Evict all cached trees and file contents across all 16 shards.
    pub fn invalidate_all(&self) {
        for shard in self.inner.shards.iter() {
            shard.clear();
        }
        self.inner.trees.clear();
        self.inner.watchers.clear_case_cache();
        rwlock_write_or_recover(&self.inner.outside_ignore_sigs).clear();
    }

    /// Zero-syscall peek of an already-cached UTF-8 text entry for passive `edit` impact scanning.
    pub(crate) fn peek_cached_text(&self, path: &Path) -> Option<Arc<str>> {
        if !self.is_enabled() {
            return None;
        }
        let cs = !cfg!(any(windows, target_os = "macos"));
        with_lru_key(path, cs, |key| {
            self.inner.shards[shard_index(key)].peek_text_by_key(key)
        })
    }

    /// Freshness-validated peek of `(text, lazy_sha256, canonical_orig_path)` for `grep` post-processing (`T-2`).
    /// Uses zero-syscall `(watcher_id, content_epoch)` validation when a barrier-verified watcher
    /// is active, and `FileMetaStamp` revalidation otherwise — never serving stale text or SHA-256.
    pub(crate) fn peek_cached_text_and_sha256(
        &self,
        path: &Path,
        trust: &SearchTrust,
    ) -> Option<CachedTextWithSha> {
        if !self.is_enabled() {
            return None;
        }
        let effective_cs = trust.case_sensitive || self.inner.watchers.is_case_sensitive_file(path);
        if let Some(ref dw) = trust.verified_watcher {
            let wid = dw.id();
            let epoch = dw.reset_epoch();
            with_lru_key(path, effective_cs, |key| {
                self.inner.shards[shard_index(key)]
                    .peek_text_and_sha256_watched_by_key(key, wid, epoch)
            })
        } else if let Some((stamp, links)) = watcher::stamp_and_links_from_path(path)
            && links == 1
        {
            with_lru_key(path, effective_cs, |key| {
                self.inner.shards[shard_index(key)]
                    .get_revalidated_text_and_sha256(path, key, stamp)
            })
        } else {
            None
        }
    }

    /// Zero-syscall peek of a cached non-dirty `TreeRecord` covering `root` without watcher I/O.
    pub(crate) fn peek_cached_tree_entries(
        &self,
        root: &Path,
    ) -> Option<Arc<Vec<CachedFileEntry>>> {
        if !self.is_enabled() {
            return None;
        }
        let cs = !cfg!(any(windows, target_os = "macos"));
        let root_key = normalize_path_key(root, cs);
        self.inner
            .trees
            .peek_covering_tree(&root_key)
            .map(|rec| Arc::clone(&rec.entries))
    }

    /// Iterate cached non-binary UTF-8 text entries across all 16 shards within `deadline`
    /// (releasing each shard read lock before invoking `visit`). Stops early when `deadline`
    /// expires or `visit` returns `false`.
    pub(crate) fn for_each_cached_text_until(
        &self,
        deadline: std::time::Instant,
        mut accept_path: impl FnMut(&Path) -> bool,
        mut visit: impl FnMut(Option<&Path>, &str, &Arc<str>) -> bool,
    ) {
        if !self.is_enabled() {
            return;
        }
        for shard in self.inner.shards.iter() {
            if !shard.for_each_text_until(deadline, &mut accept_path, &mut visit) {
                return;
            }
        }
    }

    /// Return aggregated hit/miss/byte/entry metrics across all 16 shards, trees, and watchers.
    pub fn stats(&self) -> WorkspaceCacheStats {
        let mut stats = WorkspaceCacheStats {
            enabled: self.is_enabled(),
            tree_hits: self.inner.trees.hits.load(Ordering::Relaxed),
            tree_misses: self.inner.trees.misses.load(Ordering::Relaxed),
            cached_trees: self.inner.trees.cached_count(),
            singleflight_waits: self.inner.trees.singleflight_waits.load(Ordering::Relaxed),
            watched_roots: self.inner.watchers.watched_count(),
            ..WorkspaceCacheStats::default()
        };
        for shard in self.inner.shards.iter() {
            let (body, budget, entries, bins, hits, misses) = shard.shard_metrics();
            stats.content_body_bytes = stats.content_body_bytes.saturating_add(body);
            stats.content_budget_bytes = stats.content_budget_bytes.saturating_add(budget);
            stats.content_entries = stats.content_entries.saturating_add(entries);
            stats.binary_sentinels = stats.binary_sentinels.saturating_add(bins);
            stats.content_hits = stats.content_hits.saturating_add(hits);
            stats.content_misses = stats.content_misses.saturating_add(misses);
        }
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug04_outside_ignore_eviction_invalidates_evicted_root_and_preserves_remaining_1023() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canon base");
        let parent_gitignore = base.join(".gitignore");
        fs::write(&parent_gitignore, "*.tmp\n").expect("write initial .gitignore");

        let mut roots = Vec::with_capacity(MAX_OUTSIDE_IGNORE_SIGS + 1);
        for i in 0..=MAX_OUTSIDE_IGNORE_SIGS {
            let sub = base.join(format!("sub_{i:04}"));
            fs::create_dir(&sub).expect("mkdir sub");
            fs::write(sub.join("a.rs"), "fn a() {}\n").expect("write a.rs");
            fs::write(sub.join("secret.gen"), "secret\n").expect("write secret.gen");
            roots.push(sub);
        }

        let cache = WorkspaceCache::with_enabled(true);

        // Cache tree for root 0 and root 1 before flooding 1,023 additional sub-roots.
        let walk0 = cache.singleflight_tree_entries(&roots[0], false, None, || {
            vec![
                WorkspaceCache::make_file_entry(&roots[0], "a.rs"),
                WorkspaceCache::make_file_entry(&roots[0], "secret.gen"),
            ]
        });
        assert_eq!(walk0.len(), 2);
        let walk1 = cache.singleflight_tree_entries(&roots[1], false, None, || {
            vec![
                WorkspaceCache::make_file_entry(&roots[1], "a.rs"),
                WorkspaceCache::make_file_entry(&roots[1], "secret.gen"),
            ]
        });
        assert_eq!(walk1.len(), 2);
        assert_eq!(cache.stats().cached_trees, 2);

        // Insert sub_0002 .. sub_1024 (bringing total outside_ignore_sigs inserts to 1,025).
        // Evicting sub_0000 on insert #1,025 must immediately invalidate sub_0000's cached tree,
        // while sub_0001's signature remains intact without wiping the entire map!
        let cs = cache.inner.watchers.is_case_sensitive(&base);
        for root in roots.iter().skip(2) {
            cache.sync_outside_ignore_rules(root, cs);
        }
        assert_eq!(
            rwlock_read_or_recover(&cache.inner.outside_ignore_sigs).len(),
            MAX_OUTSIDE_IGNORE_SIGS
        );
        assert_eq!(
            cache.stats().cached_trees,
            1,
            "evicting root 0 from outside_ignore_sigs must invalidate root 0's cached tree"
        );

        // Modify parent .gitignore, then re-access root 0 and root 1: BOTH must rebuild from disk!
        fs::write(&parent_gitignore, "*.tmp\n*.gen\n").expect("update parent .gitignore");

        let mut rebuilt0 = false;
        let entries0 = cache.singleflight_tree_entries(&roots[0], false, None, || {
            rebuilt0 = true;
            vec![WorkspaceCache::make_file_entry(&roots[0], "a.rs")]
        });
        assert!(
            rebuilt0,
            "evicted root 0 must rebuild after .gitignore edit"
        );
        assert_eq!(entries0.len(), 1);

        let mut rebuilt1 = false;
        let entries1 = cache.singleflight_tree_entries(&roots[1], false, None, || {
            rebuilt1 = true;
            vec![WorkspaceCache::make_file_entry(&roots[1], "a.rs")]
        });
        assert!(
            rebuilt1,
            "retained root 1 must detect parent .gitignore signature change and rebuild"
        );
        assert_eq!(entries1.len(), 1);
    }
}
