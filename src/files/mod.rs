//! File reading, editing, snapshot caching, and parallel workspace search.
mod edit;
mod read;
mod search;
#[cfg(test)]
mod tests;

pub use edit::{plan_delete, plan_edit, plan_rename, plan_write};
pub use read::{read_many, read_many_with_cache, read_one, read_one_with_cache};
pub use search::{Search, SearchMatch, SearchResult, search};

use crate::error::Failure;
use crate::outline::ParsedOutline;
use crate::util::{is_false, is_zero};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Vendored/build trees that are never descended, in both sequential and parallel walks.
pub(super) const PRUNED_DIRECTORIES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".next",
];

pub(super) fn is_pruned_dir(name: &str) -> bool {
    if cfg!(windows) {
        PRUNED_DIRECTORIES
            .iter()
            .any(|d| d.eq_ignore_ascii_case(name))
    } else {
        PRUNED_DIRECTORIES.contains(&name)
    }
}
pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn resolve(cwd: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_owned()
    } else {
        cwd.join(p)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    #[default]
    Utf8,
    Utf8Bom,
}
impl Encoding {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Utf8)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEndingKind {
    Crlf,
    Mixed,
    LoneCr,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineEndings {
    pub lf: usize,
    pub crlf: usize,
    pub lone_cr: usize,
}
impl LineEndings {
    pub fn of(s: &str) -> Self {
        let bytes = s.as_bytes();
        let mut lf = 0usize;
        let mut crlf = 0usize;
        let mut lone_cr = 0usize;
        let mut i = 0;
        while let Some(rel) = memchr::memchr2(b'\r', b'\n', &bytes[i..]) {
            let pos = i + rel;
            if bytes[pos] == b'\r' {
                if bytes.get(pos + 1) == Some(&b'\n') {
                    crlf += 1;
                    i = pos + 2;
                } else {
                    lone_cr += 1;
                    i = pos + 1;
                }
            } else {
                lf += 1;
                i = pos + 1;
            }
        }
        Self { lf, crlf, lone_cr }
    }
    /// Compact wire representation: `None` for pure LF (or no line endings), otherwise `Crlf | Mixed | LoneCr`.
    pub fn compact(&self) -> Option<LineEndingKind> {
        match (self.lf > 0, self.crlf > 0, self.lone_cr > 0) {
            (false, true, false) => Some(LineEndingKind::Crlf),
            (false, false, true) => Some(LineEndingKind::LoneCr),
            (true, true, _) | (true, false, true) | (false, true, true) => {
                Some(LineEndingKind::Mixed)
            }
            (true, false, false) | (false, false, false) => None,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextFile {
    pub path: PathBuf,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Encoding::is_default")]
    pub encoding: Encoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_endings: Option<LineEndingKind>,
    pub total_lines: usize,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub long_lines_truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryEntry {
    pub name: String,
    pub directory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Directory {
    pub path: PathBuf,
    pub entries: Vec<DirectoryEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathFailure {
    pub path: PathBuf,
    pub error: Failure,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnchangedFile {
    pub path: PathBuf,
    pub sha256: String,
    pub total_lines: usize,
    pub unchanged: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffFile {
    pub path: PathBuf,
    pub from_sha256: String,
    pub sha256: String,
    pub total_lines: usize,
    #[serde(default, skip_serializing)]
    pub added_lines: usize,
    #[serde(default, skip_serializing)]
    pub removed_lines: usize,
    pub diff: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineSymbol {
    pub kind: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub depth: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineFile {
    pub path: PathBuf,
    pub sha256: String,
    pub language: String,
    pub total_lines: usize,
    pub symbols: Vec<OutlineSymbol>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataFile {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: usize,
    #[serde(default, skip_serializing_if = "Encoding::is_default")]
    pub encoding: Encoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_endings: Option<LineEndingKind>,
    pub total_lines: usize,
    pub metadata_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReadEntry {
    Metadata(MetadataFile),
    Unchanged(UnchangedFile),
    Diff(DiffFile),
    Outline(OutlineFile),
    Text(TextFile),
    Directory(Directory),
    Image(crate::image::Image),
    Error(PathFailure),
}

/// Metadata freshness stamp for `SnapshotCache`. Includes Unix `(dev, ino, ctime)` so
/// in-place inode swaps or metadata-only updates cannot serve stale cached snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified: std::time::SystemTime,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
}

impl FileStamp {
    pub fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                modified,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                modified,
            })
        }
    }
}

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
    /// Analyze raw UTF-8 bytes in a single SIMD pass (encoding + line endings + line start offsets).
    pub fn from_utf8_bytes(
        bytes: Vec<u8>,
        precomputed_sha: Option<String>,
        stamp: Option<FileStamp>,
    ) -> Result<Self, Failure> {
        let full_text = crate::changes::text(&bytes)?;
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
        let sha256 = precomputed_sha.unwrap_or_else(|| hash(&bytes));
        Ok(Self {
            bytes: Arc::from(bytes),
            sha256,
            stamp,
            encoding,
            line_endings: LineEndings { lf, crlf, lone_cr },
            total_lines,
            line_offsets,
        })
    }

    fn from_raw_bytes(bytes: Vec<u8>, sha256: String, stamp: Option<FileStamp>) -> Self {
        if let Ok(snap) = Self::from_utf8_bytes(bytes.clone(), Some(sha256.clone()), stamp) {
            return snap;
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
        self.bytes.len() + self.line_offsets.len() * std::mem::size_of::<u32>()
    }
}

/// Bounded in-memory snapshot LRU owned by each `Hand` instance for warm/paginated reads,
/// conditional diff-reads (`since_sha256`), and edit-conflict diffs. Entries are strictly scoped
/// by `(owner, canonical_path, sha256)` so one principal can never read another principal's
/// snapshots or diff against an unrelated file.
#[derive(Default)]
pub struct SnapshotCache {
    inner: Mutex<SnapshotState>,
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
struct BoundedLru<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize> {
    items: std::collections::VecDeque<(K, V)>,
    total_bytes: usize,
}
impl<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize> Default
    for BoundedLru<K, V, MAX_ENTRIES, MAX_BYTES>
{
    fn default() -> Self {
        Self {
            items: std::collections::VecDeque::new(),
            total_bytes: 0,
        }
    }
}
impl<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize>
    BoundedLru<K, V, MAX_ENTRIES, MAX_BYTES>
{
    fn upsert(
        &mut self,
        matches_key: impl Fn(&K) -> bool,
        make_key: impl FnOnce() -> K,
        value: V,
        cost_of: impl Fn(&V) -> usize,
    ) -> Vec<K> {
        let mut evicted_keys = Vec::new();
        let cost = cost_of(&value);
        if let Some(pos) = self.items.iter().position(|(k, _)| matches_key(k)) {
            if let Some((k, old)) = self.items.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(cost_of(&old));
                self.total_bytes += cost;
                self.items.push_back((k, value));
            }
            return evicted_keys;
        }
        while self.items.len() >= MAX_ENTRIES
            || (self.total_bytes + cost > MAX_BYTES && !self.items.is_empty())
        {
            if let Some((evicted_key, evicted)) = self.items.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(cost_of(&evicted));
                evicted_keys.push(evicted_key);
            }
        }
        self.total_bytes += cost;
        self.items.push_back((make_key(), value));
        evicted_keys
    }
}
#[derive(Default)]
struct SnapshotState {
    entries: BoundedLru<
        SnapshotKey,
        SnapshotEntry,
        { SnapshotCache::MAX_ENTRIES },
        { SnapshotCache::MAX_TOTAL_BYTES },
    >,
    /// Most-recent `(64-hex SHA-256, monotonic_seq)` read or written per `owner -> normalized_canon_path`.
    /// Strictly isolated by `owner` (`principal.id`) for automatic implicit OCC protection.
    latest: std::collections::HashMap<String, std::collections::HashMap<PathBuf, (String, u64)>>,
    latest_seq: u64,
    outlines: BoundedLru<
        (PathBuf, String, String),
        Arc<ParsedOutline>,
        { SnapshotCache::MAX_OUTLINES },
        { SnapshotCache::MAX_OUTLINE_BYTES },
    >,
}
impl SnapshotState {
    fn invalidate_fresh_locked(&mut self, key_path: &Path) {
        for (k, entry) in &mut self.entries.items {
            if paths_match_for_invalidation(&k.path, key_path) {
                entry.stamp = None;
            }
        }
    }

    fn set_latest_locked(&mut self, owner: &str, key_path: PathBuf, sha256: String) {
        self.latest_seq = self.latest_seq.saturating_add(1);
        let seq = self.latest_seq;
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
                .min_by_key(|(_, (_, s))| *s)
                .or_else(|| owner_map.iter().min_by_key(|(_, (_, s))| *s))
                .map(|(p, _)| p.clone());
            if let Some(v) = victim {
                owner_map.remove(&v);
            }
        }
        owner_map.insert(key_path, (sha256, seq));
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
        }
    }

    fn reconcile_evicted_locked(&mut self, evicted: Vec<SnapshotKey>) {
        for ev in evicted {
            let is_current_latest = self
                .latest
                .get(&ev.owner)
                .and_then(|m| m.get(&ev.path))
                .is_some_and(|(cur, _)| cur == &ev.sha256);
            if !is_current_latest {
                continue;
            }
            let replacement = self
                .entries
                .items
                .iter()
                .rev()
                .find(|(k, _)| k.owner == ev.owner && k.path == ev.path)
                .map(|(k, _)| k.sha256.clone());
            if let Some(next_sha) = replacement {
                self.latest_seq = self.latest_seq.saturating_add(1);
                let seq = self.latest_seq;
                if let Some(owner_map) = self.latest.get_mut(&ev.owner) {
                    owner_map.insert(ev.path, (next_sha, seq));
                }
            } else {
                let remove_owner = if let Some(owner_map) = self.latest.get_mut(&ev.owner) {
                    owner_map.remove(&ev.path);
                    owner_map.is_empty()
                } else {
                    false
                };
                if remove_owner {
                    self.latest.remove(&ev.owner);
                }
            }
        }
    }
}
impl SnapshotCache {
    const MAX_ENTRIES: usize = 64;
    const MAX_LATEST_PER_OWNER: usize = 256;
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

    pub fn insert(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        self.insert_with_stamp(owner, path, sha256, bytes, None);
    }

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
        let evicted = st.entries.upsert(
            |k| k.owner == owner && k.path == key_path && k.sha256 == sha256,
            || SnapshotKey {
                owner: owner.to_owned(),
                path: key_path.clone(),
                sha256: sha256.clone(),
            },
            SnapshotEntry { snap, stamp },
            |entry| entry.snap.mem_bytes(),
        );
        st.reconcile_evicted_locked(evicted);
        st.set_latest_locked(owner, key_path, sha256);
    }

    /// Return the most-recent full 64-hex SHA-256 read or written by `owner` for `canon_path`.
    /// Strictly isolated by `owner` (`principal.id`); never returns another principal's snapshot.
    pub fn latest_sha256_canonical(&self, owner: &str, canon_path: &Path) -> Option<String> {
        let key_path = normalize_cache_path(canon_path);
        let st = crate::util::lock_reset_on_poison(&self.inner);
        st.latest
            .get(owner)?
            .get(&key_path)
            .map(|(sha, _)| sha.clone())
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
            let evicted = st.entries.upsert(
                |k| k.owner == owner && k.path == key_path && k.sha256 == sha,
                || SnapshotKey {
                    owner: owner.to_owned(),
                    path: key_path.clone(),
                    sha256: sha.clone(),
                },
                SnapshotEntry { snap, stamp: None },
                |entry| entry.snap.mem_bytes(),
            );
            st.reconcile_evicted_locked(evicted);
            st.set_latest_locked(owner, key_path, sha);
        } else {
            let mut st = crate::util::lock_reset_on_poison(&self.inner);
            st.invalidate_fresh_locked(&key_path);
            st.set_latest_locked(owner, key_path, sha256.to_owned());
        }
    }

    /// Record a committed write by `owner` at `path` (canonicalizing best-effort).
    pub fn record_written(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        let canon = canonicalize_best_effort(path);
        self.record_written_canonical(owner, &canon, sha256, bytes);
    }

    /// Record only the new SHA-256 for a large (`> MAX_SINGLE_FILE`) committed write by `owner`
    /// without cloning large file bytes into `entries`, while invalidating global freshness stamps.
    pub fn record_written_sha256(&self, owner: &str, path: &Path, sha256: &str) {
        let canon = canonicalize_best_effort(path);
        let key_path = normalize_cache_path(&canon);
        let mut st = crate::util::lock_reset_on_poison(&self.inner);
        st.invalidate_fresh_locked(&key_path);
        st.set_latest_locked(owner, key_path, sha256.to_owned());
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
        let st = crate::util::lock_reset_on_poison(&self.inner);
        let (_, entry) = st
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

    pub fn get_prefix(
        &self,
        owner: &str,
        path: &Path,
        prefix: &str,
    ) -> Option<(String, Arc<[u8]>)> {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.get_prefix_canonical(owner, &canon, prefix)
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
        let st = crate::util::lock_reset_on_poison(&self.inner);
        st.entries
            .items
            .iter()
            .rev()
            .find(|(k, _)| k.owner == owner && k.path == key_path && k.sha256.starts_with(&needle))
            .map(|(k, e)| (k.sha256.clone(), Arc::clone(&e.snap.bytes)))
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

#[cfg(windows)]
fn normalize_cache_path(p: &Path) -> PathBuf {
    PathBuf::from(
        crate::policy::clean_path(p)
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase(),
    )
}
#[cfg(not(windows))]
fn normalize_cache_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}

#[cfg(target_os = "macos")]
fn paths_match_for_invalidation(a: &Path, b: &Path) -> bool {
    a == b || a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

#[cfg(not(target_os = "macos"))]
fn paths_match_for_invalidation(a: &Path, b: &Path) -> bool {
    a == b
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadBatch {
    pub files: Vec<ReadEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct LexicalPath {
    prefix: Option<String>,
    rooted: bool,
    segs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct WireCwd {
    orig: LexicalPath,
    canon: Option<LexicalPath>,
}

impl WireCwd {
    pub(crate) fn new(cwd: &Path) -> Self {
        let orig = split_lexical(&crate::policy::clean_path(cwd));
        let canon = std::fs::canonicalize(cwd)
            .ok()
            .map(|c| split_lexical(&crate::policy::clean_path(&c)));
        Self { orig, canon }
    }
}

pub(crate) fn split_lexical(path: &Path) -> LexicalPath {
    use std::path::Component;
    let mut prefix = None;
    let mut rooted = false;
    let mut segs = Vec::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => {
                #[cfg_attr(not(windows), allow(unused_mut))]
                let mut s = p.as_os_str().to_string_lossy().into_owned();
                #[cfg(windows)]
                {
                    if s.contains('/') {
                        s = s.replace('/', "\\");
                    }
                    if let Some(rest) = s.strip_prefix("\\\\?\\") {
                        s = if rest
                            .get(..4)
                            .is_some_and(|h| h.eq_ignore_ascii_case("unc\\"))
                        {
                            format!("\\\\{}", &rest[4..])
                        } else {
                            rest.to_owned()
                        };
                    }
                }
                prefix = Some(s);
            }
            Component::RootDir => {
                rooted = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if segs.last().is_some_and(|s| s != "..") {
                    segs.pop();
                } else if !rooted {
                    segs.push("..".to_owned());
                }
            }
            Component::Normal(s) => {
                segs.push(s.to_string_lossy().into_owned());
            }
        }
    }
    LexicalPath {
        prefix,
        rooted,
        segs,
    }
}

fn rel_posix_lex(base: &LexicalPath, target: &LexicalPath) -> Option<String> {
    if base.rooted != target.rooted {
        return None;
    }
    let same_seg = |a: &str, b: &str| {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let same_prefix = match (base.prefix.as_deref(), target.prefix.as_deref()) {
        (Some(a), Some(b)) => same_seg(a, b),
        (None, None) => true,
        _ => false,
    };
    if !same_prefix || target.segs.len() < base.segs.len() {
        return None;
    }
    if !base
        .segs
        .iter()
        .zip(target.segs.iter())
        .all(|(a, b)| same_seg(a, b))
    {
        return None;
    }
    let rest = &target.segs[base.segs.len()..];
    if rest.is_empty() {
        Some(".".to_string())
    } else {
        Some(rest.join("/"))
    }
}

/// Walk up `path` to canonicalize its longest existing ancestor (e.g. a deleted leaf under a symlink).
fn canonicalize_longest_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur: &Path = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while let Some(name) = cur.file_name() {
        let parent = cur.parent()?;
        if parent.as_os_str().is_empty() {
            break;
        }
        tail.push(name);
        if let Ok(mut canon_ancestor) = std::fs::canonicalize(parent) {
            for seg in tail.iter().rev() {
                canon_ancestor.push(seg);
            }
            return Some(canon_ancestor);
        }
        cur = parent;
    }
    None
}

pub(crate) fn rel_posix_pre(cwd: &WireCwd, path: &Path) -> Option<String> {
    if let Some(canon_cwd) = &cwd.canon
        && let Ok(canon_path) = std::fs::canonicalize(path)
    {
        let canon_target = split_lexical(&crate::policy::clean_path(&canon_path));
        if let Some(rel) = rel_posix_lex(canon_cwd, &canon_target) {
            return Some(rel);
        }
    }
    let cleaned_path = crate::policy::clean_path(path);
    let orig_target = split_lexical(&cleaned_path);
    if let Some(rel) = rel_posix_lex(&cwd.orig, &orig_target) {
        return Some(rel);
    }
    let canon_cwd = cwd.canon.as_ref()?;
    if let Some(rel) = rel_posix_lex(canon_cwd, &orig_target) {
        return Some(rel);
    }
    let canon_ancestor = canonicalize_longest_ancestor(&cleaned_path)?;
    let ancestor_target = split_lexical(&crate::policy::clean_path(&canon_ancestor));
    rel_posix_lex(canon_cwd, &ancestor_target)
}

/// Format `path` for wire output: POSIX relative path (with `/` separators) when inside `cwd`,
/// or cleaned absolute path when outside `cwd`.
pub(crate) fn wire_path_pre(cwd: &WireCwd, path: &Path) -> PathBuf {
    match rel_posix_pre(cwd, path) {
        Some(rel) => PathBuf::from(rel),
        None => crate::policy::clean_path(path),
    }
}

/// Zero-syscall variant of [`wire_path_pre`] for paths that are already canonicalized
/// (e.g. walk entries under a `policy.check_canonical` root with `follow_links(false)`).
pub(crate) fn wire_path_canonical_pre(cwd: &WireCwd, canonical_path: &Path) -> PathBuf {
    let cleaned = crate::policy::clean_path(canonical_path);
    let target = split_lexical(&cleaned);
    if let Some(canon_cwd) = &cwd.canon
        && let Some(rel) = rel_posix_lex(canon_cwd, &target)
    {
        return PathBuf::from(rel);
    }
    if let Some(rel) = rel_posix_lex(&cwd.orig, &target) {
        return PathBuf::from(rel);
    }
    cleaned
}

/// Format `path` for wire output relative to `cwd` (POSIX `/` separators inside `cwd`, absolute outside).
pub fn wire_path(cwd: &Path, path: &Path) -> PathBuf {
    let wire_cwd = WireCwd::new(cwd);
    wire_path_pre(&wire_cwd, path)
}

#[cfg(test)]
mod wire_path_tests {
    use super::*;

    #[test]
    fn relative_path_never_matches_absolute_cwd() {
        let cwd = Path::new("/tmp/ws");
        let rel = Path::new("tmp/ws/src/main.rs");
        assert_eq!(wire_path(cwd, rel), PathBuf::from("tmp/ws/src/main.rs"));
    }

    #[cfg(unix)]
    #[test]
    fn wire_path_handles_symlinked_workspace_and_missing_leaf() {
        let root = tempfile::tempdir().unwrap();
        let real_ws = root.path().join("real_ws");
        let src_dir = real_ws.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let main_rs = src_dir.join("main.rs");
        std::fs::write(
            &main_rs,
            "fn main() {}
",
        )
        .unwrap();

        let sym_ws = root.path().join("sym_ws");
        std::os::unix::fs::symlink(&real_ws, &sym_ws).unwrap();

        assert_eq!(
            wire_path(&real_ws, &sym_ws.join("src/main.rs")),
            PathBuf::from("src/main.rs")
        );
        assert_eq!(wire_path(&sym_ws, &main_rs), PathBuf::from("src/main.rs"));
        assert_eq!(
            wire_path(&sym_ws, &sym_ws.join("src/missing.rs")),
            PathBuf::from("src/missing.rs")
        );

        let outside = root.path().join("other.rs");
        std::fs::write(&outside, "x").unwrap();
        assert_eq!(
            wire_path(&real_ws, &outside),
            crate::policy::clean_path(&outside)
        );

        // Deleted / non-existent leaf under symlinked workspace still resolves relative to real_ws.
        assert_eq!(
            wire_path(&real_ws, &sym_ws.join("src/deleted.rs")),
            PathBuf::from("src/deleted.rs")
        );
        assert_eq!(
            wire_path(&real_ws, &sym_ws.join("missing_dir/nested/deleted.rs")),
            PathBuf::from("missing_dir/nested/deleted.rs")
        );
    }

    #[test]
    fn split_lexical_preserves_leading_parent_dir_components() {
        let lp = split_lexical(Path::new("../foo/bar"));
        assert!(!lp.rooted);
        assert_eq!(lp.segs, vec!["..", "foo", "bar"]);

        let lp2 = split_lexical(Path::new("../../a/../b"));
        assert_eq!(lp2.segs, vec!["..", "..", "b"]);

        let cwd = Path::new("/tmp/ws");
        assert_eq!(wire_path(cwd, Path::new("../foo")), PathBuf::from("../foo"));
    }
}

#[cfg(test)]
mod snapshot_cache_tests {
    use super::*;

    #[test]
    fn snapshot_cache_resets_cleanly_after_mutex_poison() {
        let cache = Arc::new(SnapshotCache::default());
        let p = PathBuf::from("/tmp/poison_test.txt");
        let sha = hash(b"before");
        cache.insert_canonical("owner", &p, &sha, b"before".to_vec());
        assert_eq!(cache.latest_sha256_canonical("owner", &p), Some(sha));

        let poisoned = Arc::clone(&cache);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.inner.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert!(cache.latest_sha256_canonical("owner", &p).is_none());
        let sha2 = hash(b"after");
        cache.insert_canonical("owner", &p, &sha2, b"after".to_vec());
        assert_eq!(cache.latest_sha256_canonical("owner", &p), Some(sha2));
    }

    #[test]
    fn latest_eviction_preserves_recent_large_file_occ_baseline() {
        let cache = SnapshotCache::default();
        let owner = "owner";
        let oldest = PathBuf::from("/tmp/occ_0.txt");
        for i in 0..(SnapshotCache::MAX_LATEST_PER_OWNER - 1) {
            let p = PathBuf::from(format!("/tmp/occ_{i}.txt"));
            let sha = hash(format!("v{i}").as_bytes());
            cache.record_written_sha256(owner, &p, &sha);
        }
        let large_path = PathBuf::from("/tmp/large_file.bin");
        let large_sha = hash(b"large-file-content");
        cache.record_written_sha256(owner, &large_path, &large_sha);

        // Exceed MAX_LATEST_PER_OWNER by 1 to trigger gentle eviction.
        let extra = PathBuf::from("/tmp/occ_extra.txt");
        let extra_sha = hash(b"extra");
        cache.record_written_sha256(owner, &extra, &extra_sha);

        assert_eq!(
            cache.latest_sha256_canonical(owner, &large_path),
            Some(large_sha),
            "recently recorded large-file OCC baseline must survive gentle eviction"
        );
        assert_eq!(
            cache.latest_sha256_canonical(owner, &extra),
            Some(extra_sha)
        );
        assert!(
            cache.latest_sha256_canonical(owner, &oldest).is_none(),
            "oldest inactive entry should be evicted first"
        );
    }
}
