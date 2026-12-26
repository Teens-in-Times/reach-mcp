mod persist;
use super::{Encoding, LineEndings};
use crate::error::Failure;
use crate::outline::ParsedOutline;
use crate::util::hash;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

mod lru;
#[cfg(test)]
mod tests;

pub use lru::FileStamp;
use lru::{BoundedLru, normalize_cache_path, paths_match_for_invalidation};

/// Pre-analyzed UTF-8 text snapshot shared zero-copy across warm reads, paginated slicing,
/// conditional `since_sha256` diffs, and edit-conflict diffs.
#[derive(Debug)]
pub struct CachedSnapshot {
    pub bytes: Arc<[u8]>,
    pub sha256: String,
    pub stamp: Option<FileStamp>,
    pub encoding: Encoding,
    pub line_endings: LineEndings,
    pub total_lines: usize,
    /// Byte offsets (relative to `body_text` after optional UTF-8 BOM) for each 1-based line start.
    pub line_offsets: Vec<u32>,
}

impl CachedSnapshot {
    fn analyze_utf8(bytes: &[u8]) -> Result<(Encoding, LineEndings, usize, Vec<u32>), Failure> {
        let full_text = crate::changes::text(bytes)?;
        let (encoding, body_text) = if let Some(stripped) = full_text.strip_prefix('\u{feff}') {
            (Encoding::Utf8Bom, stripped)
        } else {
            (Encoding::Utf8, full_text)
        };
        let body_bytes = body_text.as_bytes();
        let mut lf = 0usize;
        let mut crlf = 0usize;
        let mut lone_cr = 0usize;
        let mut line_offsets = Vec::new();
        if !bytes.is_empty() {
            line_offsets.push(0u32);
        }
        let mut i = 0usize;
        while let Some(rel) = memchr::memchr2(b'\r', b'\n', &body_bytes[i..]) {
            let pos = i + rel;
            if body_bytes[pos] == b'\r' {
                if body_bytes.get(pos + 1) == Some(&b'\n') {
                    crlf += 1;
                    i = pos + 2;
                    if i < body_bytes.len() {
                        line_offsets.push(i as u32);
                    }
                } else {
                    lone_cr += 1;
                    i = pos + 1;
                }
            } else {
                lf += 1;
                i = pos + 1;
                if i < body_bytes.len() {
                    line_offsets.push(i as u32);
                }
            }
        }
        let total_lines = line_offsets.len();
        Ok((
            encoding,
            LineEndings { lf, crlf, lone_cr },
            total_lines,
            line_offsets,
        ))
    }

    /// Analyze raw UTF-8 bytes in a single SIMD pass (encoding + line endings + line start offsets).
    pub fn from_utf8_bytes(
        bytes: Vec<u8>,
        precomputed_sha: Option<String>,
        stamp: Option<FileStamp>,
    ) -> Result<Self, Failure> {
        let (encoding, line_endings, total_lines, line_offsets) = Self::analyze_utf8(&bytes)?;
        let sha256 = precomputed_sha.unwrap_or_else(|| hash(&bytes));
        Ok(Self {
            bytes: Arc::from(bytes),
            sha256,
            stamp,
            encoding,
            line_endings,
            total_lines,
            line_offsets,
        })
    }

    fn from_raw_bytes(bytes: Vec<u8>, sha256: String, stamp: Option<FileStamp>) -> Self {
        if let Ok((encoding, line_endings, total_lines, line_offsets)) = Self::analyze_utf8(&bytes)
        {
            return Self {
                bytes: Arc::from(bytes),
                sha256,
                stamp,
                encoding,
                line_endings,
                total_lines,
                line_offsets,
            };
        }
        Self {
            bytes: Arc::from(bytes),
            sha256,
            stamp: None,
            encoding: Encoding::Utf8,
            line_endings: LineEndings {
                lf: 0,
                crlf: 0,
                lone_cr: 0,
            },
            total_lines: 0,
            line_offsets: Vec::new(),
        }
    }

    pub fn mem_bytes(&self) -> usize {
        self.bytes.len()
            + self.sha256.capacity()
            + self.line_offsets.capacity() * std::mem::size_of::<u32>()
            + 128
    }
}

/// Bounded in-memory snapshot LRU owned by each `Hand` instance for warm/paginated reads,
/// conditional diff-reads (`since_sha256`), and edit-conflict diffs. Entries are strictly scoped
/// by `(owner, canonical_path, sha256)` so one principal can never read another principal's
/// snapshots or diff against an unrelated file.
#[derive(Default)]
pub struct SnapshotCache {
    pub(super) inner: Mutex<SnapshotState>,
}
struct SnapshotKey {
    owner: String,
    path: PathBuf,
    sha256: String,
}
struct SnapshotEntry {
    snap: Arc<CachedSnapshot>,
    stamp: Option<FileStamp>,
}
struct LatestEntry {
    sha256: String,
    prev_sha256: Option<String>,
    seq: u64,
    updated_unix: u64,
}
#[derive(Default)]
pub(super) struct SnapshotState {
    entries: BoundedLru<
        SnapshotKey,
        SnapshotEntry,
        { SnapshotCache::MAX_ENTRIES },
        { SnapshotCache::MAX_TOTAL_BYTES },
    >,
    /// Most-recent `(sha256, prev_sha256, monotonic_seq)` read or written per `owner -> normalized_canon_path`.
    /// Strictly isolated by `owner` (`principal.id`) for automatic implicit OCC protection and auto-diff.
    latest: std::collections::HashMap<String, std::collections::HashMap<PathBuf, LatestEntry>>,
    owner_last_active: std::collections::HashMap<String, u64>,
    latest_seq: u64,
    persist: Option<persist::PersistState>,
    outlines: BoundedLru<
        (PathBuf, String, String),
        Arc<ParsedOutline>,
        { SnapshotCache::MAX_OUTLINES },
        { SnapshotCache::MAX_OUTLINE_BYTES },
    >,
}
impl SnapshotState {
    fn next_seq(&mut self) -> u64 {
        self.latest_seq = self.latest_seq.saturating_add(1);
        self.latest_seq
    }

    fn touch_owner_locked(&mut self, owner: &str, seq: u64) {
        if let Some(last) = self.owner_last_active.get_mut(owner) {
            *last = seq;
        } else {
            self.owner_last_active.insert(owner.to_owned(), seq);
        }
    }

    fn invalidate_fresh_locked(&mut self, key_path: &Path) {
        for (k, entry) in &mut self.entries.items {
            if paths_match_for_invalidation(&k.path, key_path) {
                entry.stamp = None;
            }
        }
    }

    fn set_latest_locked(
        &mut self,
        owner: &str,
        key_path: PathBuf,
        sha256: String,
        record_prev: bool,
    ) {
        let seq = self.next_seq();
        if !self.latest.contains_key(owner) && self.latest.len() >= SnapshotCache::MAX_OWNERS {
            let victim = self
                .latest
                .keys()
                .min_by_key(|o| self.owner_last_active.get(*o).copied().unwrap_or(0))
                .cloned();
            if let Some(v) = victim {
                self.latest.remove(&v);
                self.owner_last_active.remove(&v);
                let mut freed_bytes = 0usize;
                self.entries.items.retain(|(k, entry)| {
                    if k.owner == v {
                        freed_bytes = freed_bytes.saturating_add(entry.snap.mem_bytes());
                        false
                    } else {
                        true
                    }
                });
                self.entries.total_bytes = self.entries.total_bytes.saturating_sub(freed_bytes);
            }
        }
        self.touch_owner_locked(owner, seq);
        let owner_map = self.latest.entry(owner.to_owned()).or_default();
        if owner_map.len() >= SnapshotCache::MAX_LATEST_PER_OWNER
            && !owner_map.contains_key(&key_path)
        {
            // Evict a single oldest inactive entry first (falling back to the oldest entry
            // overall) so large-file (>1 MiB) OCC baselines are not wiped out in bulk.
            let live_paths: std::collections::HashSet<&Path> = self
                .entries
                .items
                .iter()
                .filter(|(k, _)| k.owner == owner)
                .map(|(k, _)| k.path.as_path())
                .collect();
            let victim = owner_map
                .iter()
                .filter(|(p, _)| !live_paths.contains(p.as_path()))
                .min_by_key(|(_, e)| e.seq)
                .or_else(|| owner_map.iter().min_by_key(|(_, e)| e.seq))
                .map(|(p, _)| p.clone());
            if let Some(v) = victim {
                owner_map.remove(&v);
            }
        }
        let prev_sha256 = if record_prev {
            if let Some(old) = owner_map.get(&key_path) {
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
        owner_map.insert(
            key_path,
            LatestEntry {
                sha256,
                prev_sha256,
                seq,
                updated_unix: crate::util::now_secs(),
            },
        );
    }

    fn remove_owner_latest_locked(&mut self, owner: &str, key_path: &Path) {
        let remove_owner = if let Some(owner_map) = self.latest.get_mut(owner) {
            owner_map.retain(|p, _| !paths_match_for_invalidation(p, key_path));
            owner_map.is_empty()
        } else {
            false
        };
        if remove_owner {
            self.latest.remove(owner);
            self.owner_last_active.remove(owner);
        }
    }
}
impl SnapshotCache {
    pub(super) const MAX_ENTRIES: usize = 64;
    pub(super) const MAX_OWNERS: usize = 64;
    pub(super) const MAX_LATEST_PER_OWNER: usize = 512;
    const MAX_OUTLINES: usize = 64;
    const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
    const MAX_OUTLINE_SINGLE_BYTES: usize = 512 * 1024;
    const MAX_OUTLINE_BYTES: usize = 4 * 1024 * 1024;
    pub(crate) const MAX_SINGLE_FILE: usize = 1024 * 1024;
    /// Guard against coarse filesystem mtime ticks (~15.6 ms on Windows NTFS): only trust
    /// `(len, modified)` cache hits when `modified` is strictly older than this window.
    const RACY_MTIME_WINDOW: std::time::Duration = std::time::Duration::from_secs(2);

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

    pub fn insert_snapshot_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        snap: Arc<CachedSnapshot>,
    ) {
        if snap.bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let stamp = snap.stamp;
        let sha256 = snap.sha256.clone();
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        // Clear freshness stamps on older versions of this path across ALL owners while preserving their bytes for diffs.
        // On macOS, match case-insensitively on invalidation ONLY so case-insensitive APFS aliases
        // are invalidated without poisoning case-sensitive APFS lookup keys.
        for (k, entry) in &mut st.entries.items {
            if paths_match_for_invalidation(&k.path, &key_path)
                && (k.path != key_path || k.sha256 != sha256)
            {
                entry.stamp = None;
            }
        }
        let _ = st.entries.upsert(
            |k| k.owner == owner && k.path == key_path && k.sha256 == sha256,
            || SnapshotKey {
                owner: owner.to_owned(),
                path: key_path.clone(),
                sha256: sha256.clone(),
            },
            SnapshotEntry { snap, stamp },
            |entry| entry.snap.mem_bytes(),
        );
        st.set_latest_locked(owner, key_path, sha256, false);
        let flush = persist::maybe_take_flush_snapshot(&mut st);
        drop(st);
        Self::flush_snapshot_opt(flush);
    }

    /// Return the most-recent full 64-hex SHA-256 read or written by `owner` for `canon_path`.
    /// Strictly isolated by `owner` (`principal.id`); never returns another principal's snapshot.
    pub fn latest_sha256_canonical(&self, owner: &str, canon_path: &Path) -> Option<String> {
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        let sha = st.latest.get(owner)?.get(&key_path)?.sha256.clone();
        let seq = st.next_seq();
        st.touch_owner_locked(owner, seq);
        Some(sha)
    }

    /// Return the previous distinct full 64-hex SHA-256 read or written by `owner` for `canon_path`.
    /// Strictly isolated by `owner` (`principal.id`); never returns another principal's snapshot.
    pub fn prev_sha256_canonical(&self, owner: &str, canon_path: &Path) -> Option<String> {
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        let prev = st.latest.get(owner)?.get(&key_path)?.prev_sha256.clone()?;
        let seq = st.next_seq();
        st.touch_owner_locked(owner, seq);
        Some(prev)
    }

    /// Clear `owner`'s pending `prev_sha256` for `canon_path` once the caller has read or diffed
    /// the latest version, so a subsequent consecutive `read(diff: true)` reports `unchanged`.
    pub fn clear_prev_sha256_canonical(&self, owner: &str, canon_path: &Path) {
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        if let Some(entry) = st.latest.get_mut(owner).and_then(|m| m.get_mut(&key_path)) {
            entry.prev_sha256 = None;
        }
    }

    /// Remove `owner`'s latest SHA-256 record for `canon_path` (e.g. after deletion or failed
    /// rollback) while clearing global freshness stamps across all owners. Never touches other
    /// owners' latest records so concurrent principals still detect external modifications.
    pub fn invalidate_owner_path(&self, owner: &str, canon_path: &Path) {
        let canon = canonicalize_best_effort(canon_path);
        let key_path = normalize_cache_path(&canon);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.remove_owner_latest_locked(owner, &key_path);
        st.invalidate_fresh_locked(&key_path);
        let flush = persist::maybe_take_flush_snapshot(&mut st);
        drop(st);
        Self::flush_snapshot_opt(flush);
    }

    /// Record a committed write by `owner` at `canon_path`: updates `owner`'s cached snapshot and
    /// latest SHA-256 so sequential edits by the same principal do not self-conflict, clears
    /// global freshness stamps across all owners, and leaves other owners' latest records intact.
    pub fn record_written_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        sha256: &str,
        bytes: Vec<u8>,
    ) {
        let key_path = normalize_cache_path(canon_path);
        if bytes.len() <= Self::MAX_SINGLE_FILE {
            let snap = Arc::new(CachedSnapshot::from_raw_bytes(
                bytes,
                sha256.to_owned(),
                None,
            ));
            let sha = snap.sha256.clone();
            let mut st = crate::util::lock_reset_on_poison(&self.inner);
            st.invalidate_fresh_locked(&key_path);
            let _ = st.entries.upsert(
                |k| k.owner == owner && k.path == key_path && k.sha256 == sha,
                || SnapshotKey {
                    owner: owner.to_owned(),
                    path: key_path.clone(),
                    sha256: sha.clone(),
                },
                SnapshotEntry { snap, stamp: None },
                |entry| entry.snap.mem_bytes(),
            );
            st.set_latest_locked(owner, key_path, sha, true);
            let flush = persist::maybe_take_flush_snapshot(&mut st);
            drop(st);
            Self::flush_snapshot_opt(flush);
        } else {
            let mut st = crate::util::lock_reset_on_poison(&self.inner);
            st.invalidate_fresh_locked(&key_path);
            st.set_latest_locked(owner, key_path, sha256.to_owned(), true);
            let flush = persist::maybe_take_flush_snapshot(&mut st);
            drop(st);
            Self::flush_snapshot_opt(flush);
        }
    }

    /// Record a committed write by `owner` at `path` (canonicalizing best-effort).
    pub fn record_written(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        let canon = canonicalize_best_effort(path);
        self.record_written_canonical(owner, &canon, sha256, bytes);
    }

    /// Record only the new SHA-256 for a large (`> MAX_SINGLE_FILE`) committed write by `owner`
    /// without cloning large file bytes into `entries`, while invalidating global freshness stamps.
    fn flush_snapshot_opt(snap: Option<(PathBuf, persist::PersistedReadCache)>) {
        if let Some((path, data)) = snap {
            let _ = persist::write_cache_atomic(&path, &data);
        }
    }

    pub fn record_written_sha256(&self, owner: &str, path: &Path, sha256: &str) {
        let canon = canonicalize_best_effort(path);
        let key_path = normalize_cache_path(&canon);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.invalidate_fresh_locked(&key_path);
        st.set_latest_locked(owner, key_path, sha256.to_owned(), false);
        let flush = persist::maybe_take_flush_snapshot(&mut st);
        drop(st);
        Self::flush_snapshot_opt(flush);
    }

    /// Record a sha256 observation directly from a canonical path (e.g. from `grep`).
    pub fn record_observed_sha256_canonical(&self, owner: &str, canon_path: &Path, sha256: &str) {
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.set_latest_locked(owner, key_path, sha256.to_owned(), false);
        let flush = persist::maybe_take_flush_snapshot(&mut st);
        drop(st);
        Self::flush_snapshot_opt(flush);
    }

    /// Record a sha256 observation directly from a canonical path.
    #[cfg(test)]
    pub fn record_read_sha256_canonical(&self, owner: &str, canon_path: &Path, sha256: &str) {
        self.record_observed_sha256_canonical(owner, canon_path, sha256);
    }

    /// Clear freshness stamps for `path` across all owners after a file deletion or mutation
    /// so subsequent reads never serve stale cached contents while retaining older bytes for diffs.
    pub fn invalidate_fresh(&self, _owner: &str, path: &Path) {
        let canon = canonicalize_best_effort(path);
        let key_path = normalize_cache_path(&canon);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.invalidate_fresh_locked(&key_path);
    }

    /// Return the most-recent cached snapshot for `(owner, canon_path)` if its `FileStamp`
    /// matches and is outside the racy-mtime window.
    pub fn get_fresh_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        stamp: FileStamp,
    ) -> Option<Arc<CachedSnapshot>> {
        if !Self::is_non_racy(stamp.modified) {
            return None;
        }
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        let snap = {
            let (_, entry) = st
                .entries
                .items
                .iter()
                .rev()
                .find(|(k, _)| k.owner == owner && k.path == key_path)?;
            if entry.stamp == Some(stamp) {
                Arc::clone(&entry.snap)
            } else {
                return None;
            }
        };
        if st.latest.contains_key(owner) {
            let seq = st.next_seq();
            st.touch_owner_locked(owner, seq);
        }
        Some(snap)
    }

    pub fn get_prefix_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        prefix: &str,
    ) -> Option<(String, Arc<[u8]>)> {
        let trimmed = prefix.trim();
        if !Self::is_valid_prefix(trimmed) {
            return None;
        }
        let needle = trimmed.to_ascii_lowercase();
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        let found = st
            .entries
            .items
            .iter()
            .rev()
            .find(|(k, _)| k.owner == owner && k.path == key_path && k.sha256.starts_with(&needle))
            .map(|(k, e)| (k.sha256.clone(), Arc::clone(&e.snap.bytes)))?;
        if st.latest.contains_key(owner) {
            let seq = st.next_seq();
            st.touch_owner_locked(owner, seq);
        }
        Some(found)
    }

    pub fn get_outline(
        &self,
        canon_path: &Path,
        sha256: &str,
        lang_key: &str,
    ) -> Option<Arc<ParsedOutline>> {
        let key_path = normalize_cache_path(canon_path);
        let st = crate::util::lock_reset_on_poison(&self.inner);
        st.outlines
            .items
            .iter()
            .rev()
            .find(|((p, h, l), _)| p == &key_path && h == sha256 && l == lang_key)
            .map(|(_, o)| Arc::clone(o))
    }

    pub fn insert_outline(
        &self,
        canon_path: &Path,
        sha256: &str,
        lang_key: &str,
        outline: Arc<ParsedOutline>,
    ) {
        if outline.mem_bytes() > Self::MAX_OUTLINE_SINGLE_BYTES {
            return;
        }
        let key_path = normalize_cache_path(canon_path);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.outlines.upsert(
            |(p, h, l)| p == &key_path && h == sha256 && l == lang_key,
            || (key_path.clone(), sha256.to_owned(), lang_key.to_owned()),
            outline,
            |o| o.mem_bytes(),
        );
    }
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
