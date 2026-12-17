//! File reading, editing, snapshot caching, and parallel workspace search.
mod edit;
mod read;
mod search;
#[cfg(test)]
mod tests;

pub use edit::{plan_delete, plan_edit, plan_rename, plan_write};
pub use read::{read, read_with_cache};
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
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Utf8,
    Utf8Bom,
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
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextFile {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub sha256: String,
    pub encoding: Encoding,
    pub line_endings: LineEndings,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub entries: Vec<DirectoryEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathFailure {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub error: Failure,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnchangedFile {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub sha256: String,
    pub total_lines: usize,
    pub unchanged: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffFile {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub from_sha256: String,
    pub sha256: String,
    pub total_lines: usize,
    pub added_lines: usize,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rel_path: Option<String>,
    pub sha256: String,
    pub bytes: usize,
    pub encoding: Encoding,
    pub line_endings: LineEndings,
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

/// Bounded in-memory snapshot LRU owned by each `Hand` instance for conditional diff-reads
/// (`since_sha256`) and edit-conflict diffs. Entries are strictly scoped by
/// `(owner, canonical_path, sha256)` so one principal can never read another principal's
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
#[derive(Default)]
struct SnapshotState {
    entries: std::collections::VecDeque<(SnapshotKey, Vec<u8>)>,
    total_bytes: usize,
    outlines: std::collections::VecDeque<((PathBuf, String), Arc<ParsedOutline>)>,
}
impl SnapshotCache {
    const MAX_ENTRIES: usize = 64;
    const MAX_OUTLINES: usize = 64;
    const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
    pub(crate) const MAX_SINGLE_FILE: usize = 2 * 1024 * 1024;

    pub fn is_valid_prefix(prefix: &str) -> bool {
        let t = prefix.trim();
        (12..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
    }

    pub fn insert(&self, owner: &str, path: &Path, sha256: &str, bytes: Vec<u8>) {
        if bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.insert_canonical(owner, &canon, sha256, bytes);
    }

    pub fn insert_canonical(&self, owner: &str, canon_path: &Path, sha256: &str, bytes: Vec<u8>) {
        if bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let key_path = normalize_cache_path(canon_path);
        let mut st = self.inner.lock().expect("snapshot cache");
        if let Some(pos) = st
            .entries
            .iter()
            .position(|(k, _)| k.owner == owner && k.path == key_path && k.sha256 == sha256)
        {
            if let Some(entry) = st.entries.remove(pos) {
                st.entries.push_back(entry);
            }
            return;
        }
        while st.entries.len() >= Self::MAX_ENTRIES
            || (st.total_bytes + bytes.len() > Self::MAX_TOTAL_BYTES && !st.entries.is_empty())
        {
            if let Some((_, evicted)) = st.entries.pop_front() {
                st.total_bytes = st.total_bytes.saturating_sub(evicted.len());
            }
        }
        st.total_bytes += bytes.len();
        st.entries.push_back((
            SnapshotKey {
                owner: owner.to_owned(),
                path: key_path,
                sha256: sha256.to_owned(),
            },
            bytes,
        ));
    }

    pub fn get_prefix(&self, owner: &str, path: &Path, prefix: &str) -> Option<(String, Vec<u8>)> {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.get_prefix_canonical(owner, &canon, prefix)
    }

    pub fn get_prefix_canonical(
        &self,
        owner: &str,
        canon_path: &Path,
        prefix: &str,
    ) -> Option<(String, Vec<u8>)> {
        let trimmed = prefix.trim();
        if !Self::is_valid_prefix(trimmed) {
            return None;
        }
        let needle = trimmed.to_ascii_lowercase();
        let key_path = normalize_cache_path(canon_path);
        let st = self.inner.lock().expect("snapshot cache");
        st.entries
            .iter()
            .rev()
            .find(|(k, _)| k.owner == owner && k.path == key_path && k.sha256.starts_with(&needle))
            .map(|(k, b)| (k.sha256.clone(), b.clone()))
    }

    pub fn get_outline(&self, canon_path: &Path, sha256: &str) -> Option<Arc<ParsedOutline>> {
        let key_path = normalize_cache_path(canon_path);
        let st = self.inner.lock().expect("snapshot cache");
        st.outlines
            .iter()
            .rev()
            .find(|((p, h), _)| p == &key_path && h == sha256)
            .map(|(_, o)| Arc::clone(o))
    }

    pub fn insert_outline(&self, canon_path: &Path, sha256: &str, outline: Arc<ParsedOutline>) {
        let key_path = normalize_cache_path(canon_path);
        let mut st = self.inner.lock().expect("snapshot cache");
        if let Some(pos) = st
            .outlines
            .iter()
            .position(|((p, h), _)| p == &key_path && h == sha256)
        {
            if let Some(entry) = st.outlines.remove(pos) {
                st.outlines.push_back(entry);
            }
            return;
        }
        if st.outlines.len() >= Self::MAX_OUTLINES {
            st.outlines.pop_front();
        }
        st.outlines
            .push_back(((key_path, sha256.to_owned()), outline));
    }
}
#[cfg(windows)]
fn normalize_cache_path(p: &Path) -> PathBuf {
    PathBuf::from(
        crate::policy::clean_path(p)
            .to_string_lossy()
            .to_ascii_lowercase(),
    )
}
#[cfg(not(windows))]
fn normalize_cache_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadBatch {
    pub files: Vec<ReadEntry>,
}
