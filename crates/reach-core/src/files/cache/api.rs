//! Public `SnapshotCache` API methods delegating to encapsulated stores.

use super::SnapshotCache;
use super::digest::DigestKey;
use super::lru::{FileStamp, normalize_cache_path};
use super::persist::PersistCoordinator;
use super::sharded::ShardedSnapshotStore;
use super::snapshot::{CachedSnapshot, SnapshotData};
use crate::outline::ParsedOutline;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

impl SnapshotCache {
    #[cfg(test)]
    pub(in crate::files) const MAX_ENTRIES: usize = super::sharded::MAX_ENTRIES;
    #[cfg(test)]
    pub(super) const MAX_OWNERS: usize = super::latest::MAX_OWNERS;
    #[cfg(test)]
    pub(in crate::files) const MAX_LATEST_PER_OWNER: usize = super::latest::MAX_LATEST_PER_OWNER;
    pub(super) const MAX_OUTLINES: usize = 64;
    pub(super) const MAX_OUTLINE_SINGLE_BYTES: usize = 512 * 1024;
    pub(super) const MAX_OUTLINE_BYTES: usize = 4 * 1024 * 1024;
    pub(crate) const MAX_SINGLE_FILE: usize = 1024 * 1024;
    const RACY_MTIME_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

    pub fn open_persistent(path: PathBuf) -> Self {
        let (latest, persist) = PersistCoordinator::open(path);
        Self {
            entries: ShardedSnapshotStore::default(),
            latest,
            outlines: Mutex::default(),
            workspace: OnceLock::new(),
            persist,
            #[cfg(test)]
            inner: Mutex::new(()),
        }
    }

    pub fn flush_if_dirty(&self) {
        self.persist.flush_if_dirty(&self.latest);
    }

    pub fn is_valid_prefix(prefix: &str) -> bool {
        let t = prefix.trim();
        (crate::changes::SHORT_HASH_LEN..=64).contains(&t.len())
            && t.bytes().all(|b| b.is_ascii_hexdigit())
    }

    pub(crate) fn is_non_racy_at(
        read_start: std::time::SystemTime,
        modified: std::time::SystemTime,
    ) -> bool {
        read_start
            .duration_since(modified)
            .is_ok_and(|age| age >= Self::RACY_MTIME_WINDOW)
    }

    pub(crate) fn is_non_racy(modified: std::time::SystemTime) -> bool {
        Self::is_non_racy_at(std::time::SystemTime::now(), modified)
    }

    pub fn insert_snapshot_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        snap: Arc<CachedSnapshot>,
    ) {
        self.check_test_poison();
        if snap.bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let stamp = snap.stamp;
        let sha_key = DigestKey::from_digest_str(&snap.sha256);
        let key_path = normalize_cache_path(canon_path);
        self.entries
            .upsert(owner, &key_path, &sha_key, snap, stamp, true);
        self.record_latest_and_flush(owner, key_path, sha_key, false);
    }

    pub fn latest_sha256_canonical(&self, owner: &str, canon_path: &Path) -> Option<String> {
        self.check_test_poison();
        self.latest
            .get_latest(owner, &normalize_cache_path(canon_path))
    }

    pub fn prev_sha256_canonical(&self, owner: &str, canon_path: &Path) -> Option<String> {
        self.check_test_poison();
        self.latest
            .get_prev(owner, &normalize_cache_path(canon_path))
    }

    pub fn clear_prev_sha256_canonical(&self, owner: &str, canon_path: &Path) {
        self.check_test_poison();
        self.latest
            .clear_prev(owner, &normalize_cache_path(canon_path));
    }

    /// Deadline-bounded zero-syscall snapshot of current owned in-memory files.
    pub(crate) fn collect_current_owner_snapshots_until(
        &self,
        owner: &str,
        deadline: std::time::Instant,
    ) -> Vec<(PathBuf, Arc<CachedSnapshot>)> {
        let raw = self.entries.collect_owner_snapshots_until(owner, deadline);
        let mut seen = HashSet::with_capacity(raw.len());
        let mut out = Vec::new();
        for (idx, (path, snap, has_stamp)) in raw.into_iter().enumerate() {
            if (idx & 31) == 31 && std::time::Instant::now() >= deadline {
                break;
            }
            if seen.contains(&path) {
                continue;
            }
            let is_latest = match self.latest.get_latest(owner, &path) {
                Some(lat) => lat == snap.sha256,
                None => has_stamp,
            };
            if is_latest {
                seen.insert(path.clone());
                out.push((path, snap));
            }
        }
        out
    }

    pub fn invalidate_owner_path(&self, owner: &str, canon_path: &Path) {
        self.check_test_poison();
        let key_path = normalize_cache_path(&canonicalize_best_effort(canon_path));
        self.latest.remove_owner_path(owner, &key_path);
        self.entries.invalidate_fresh(&key_path);
        self.persist.mark_dirty_and_maybe_flush(&self.latest);
    }

    pub fn record_written_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        sha256: &str,
        bytes: Vec<u8>,
    ) {
        self.check_test_poison();
        let key_path = normalize_cache_path(canon_path);
        let sha_key = DigestKey::from_digest_str(sha256);
        if bytes.len() <= Self::MAX_SINGLE_FILE {
            let snap = Arc::new(CachedSnapshot::from_raw_bytes(
                bytes,
                sha256.to_owned(),
                None,
            ));
            self.entries
                .upsert(owner, &key_path, &sha_key, snap, None, false);
        } else {
            self.entries.invalidate_fresh(&key_path);
        }
        self.record_latest_and_flush(owner, key_path, sha_key, true);
    }

    pub fn record_written(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        let canon = canonicalize_best_effort(path);
        self.record_written_canonical(owner, &canon, sha256, bytes);
    }

    pub fn record_written_sha256(&self, owner: &str, path: &Path, sha256: &str) {
        self.check_test_poison();
        let key_path = normalize_cache_path(&canonicalize_best_effort(path));
        let sha_key = DigestKey::from_digest_str(sha256);
        self.entries.invalidate_fresh(&key_path);
        self.record_latest_and_flush(owner, key_path, sha_key, false);
    }

    pub fn record_observed_sha256_canonical(&self, owner: &str, canon_path: &Path, sha256: &str) {
        self.check_test_poison();
        let key_path = normalize_cache_path(canon_path);
        self.record_latest_and_flush(owner, key_path, DigestKey::from_digest_str(sha256), false);
    }

    pub fn invalidate_fresh(&self, _owner: &str, path: &Path) {
        self.check_test_poison();
        let key_path = normalize_cache_path(&canonicalize_best_effort(path));
        self.entries.invalidate_fresh(&key_path);
    }

    pub fn get_fresh_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        stamp: FileStamp,
    ) -> Option<Arc<CachedSnapshot>> {
        self.check_test_poison();
        if !Self::is_non_racy(stamp.modified) {
            return None;
        }
        let snap = self
            .entries
            .get_fresh(owner, &normalize_cache_path(canon_path), stamp)?;
        self.latest.touch_owner(owner);
        Some(snap)
    }

    pub fn get_prefix_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        prefix: &str,
    ) -> Option<(String, SnapshotData)> {
        self.check_test_poison();
        let trimmed = prefix.trim();
        if !Self::is_valid_prefix(trimmed) {
            return None;
        }
        let needle = trimmed.to_ascii_lowercase();
        let found = self
            .entries
            .get_prefix(owner, &normalize_cache_path(canon_path), &needle)?;
        self.latest.touch_owner(owner);
        Some(found)
    }

    pub fn get_outline(
        &self,
        canon_path: &Path,
        sha256: &str,
        lang_key: &str,
    ) -> Option<Arc<ParsedOutline>> {
        self.check_test_poison();
        let key = (
            normalize_cache_path(canon_path),
            DigestKey::from_digest_str(sha256),
            lang_key.to_owned(),
        );
        let mut outlines = crate::util::lock_reset_on_poison(&self.outlines);
        outlines.get(&key)
    }

    pub fn insert_outline(
        &self,
        canon_path: &Path,
        sha256: &str,
        lang_key: &str,
        outline: Arc<ParsedOutline>,
    ) {
        self.check_test_poison();
        let cost = outline.mem_bytes();
        if cost > Self::MAX_OUTLINE_SINGLE_BYTES {
            return;
        }
        let key = (
            normalize_cache_path(canon_path),
            DigestKey::from_digest_str(sha256),
            lang_key.to_owned(),
        );
        let mut outlines = crate::util::lock_reset_on_poison(&self.outlines);
        outlines.upsert(key, outline, cost);
    }

    #[cfg(test)]
    pub fn insert(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        self.insert_with_stamp(owner, path, sha256, bytes, None);
    }

    #[cfg(test)]
    pub fn insert_with_stamp(
        &self,
        owner: &str,
        path: &Path,
        sha256: &str,
        bytes: Vec<u8>,
        stamp: Option<FileStamp>,
    ) {
        if bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let stamp = stamp.filter(|s| Self::is_non_racy(s.modified));
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let snap = Arc::new(CachedSnapshot::from_raw_bytes(
            bytes,
            sha256.to_owned(),
            stamp,
        ));
        self.insert_snapshot_canonical(owner, &canon, snap);
    }

    #[cfg(test)]
    pub fn insert_canonical(&self, owner: &str, canon_path: &Path, sha256: &str, bytes: Vec<u8>) {
        if bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let snap = Arc::new(CachedSnapshot::from_raw_bytes(
            bytes,
            sha256.to_owned(),
            None,
        ));
        self.insert_snapshot_canonical(owner, canon_path, snap);
    }

    #[cfg(test)]
    pub fn record_read_sha256_canonical(&self, owner: &str, canon_path: &Path, sha256: &str) {
        self.record_observed_sha256_canonical(owner, canon_path, sha256);
    }

    fn record_latest_and_flush(
        &self,
        owner: &str,
        key_path: PathBuf,
        sha_key: DigestKey,
        record_prev: bool,
    ) {
        let live_paths = if self.latest.needs_live_paths(owner, &key_path) {
            self.entries.collect_live_paths(owner)
        } else {
            HashSet::new()
        };
        if let Some(evicted) =
            self.latest
                .record(owner, key_path, sha_key, record_prev, &live_paths)
        {
            self.entries.evict_owner(&evicted);
        }
        self.persist.mark_dirty_and_maybe_flush(&self.latest);
    }

    #[cfg(test)]
    #[inline]
    fn check_test_poison(&self) {
        if self.inner.is_poisoned() {
            self.inner.clear_poison();
            self.entries.reset_all();
            self.latest.reset_all();
            crate::util::lock_reset_on_poison(&self.outlines).reset_entries();
            self.persist.reset_dirty();
        }
    }

    #[cfg(not(test))]
    #[inline]
    fn check_test_poison(&self) {}
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            canon_parent.join(name)
        } else {
            path.to_path_buf()
        }
    })
}
