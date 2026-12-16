//! File reading, editing, snapshot caching, and parallel workspace search.
mod edit;
mod read;
mod search;
#[cfg(test)]
mod tests;

pub use edit::{plan_edit, plan_write};
pub use read::{read, read_with_cache};
pub use search::{Search, SearchMatch, SearchResult, search};

use crate::error::Failure;
use crate::util::{is_false, is_zero};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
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
        while i < bytes.len() {
            match bytes[i] {
                b'\r' => {
                    if bytes.get(i + 1) == Some(&b'\n') {
                        crlf += 1;
                        i += 2;
                        continue;
                    }
                    lone_cr += 1;
                }
                b'\n' => lf += 1,
                _ => {}
            }
            i += 1;
        }
        Self { lf, crlf, lone_cr }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextFile {
    pub path: PathBuf,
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
    pub sha256: String,
    pub language: String,
    pub total_lines: usize,
    pub symbols: Vec<OutlineSymbol>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReadEntry {
    Unchanged(UnchangedFile),
    Diff(DiffFile),
    Outline(OutlineFile),
    Text(TextFile),
    Directory(Directory),
    Image(crate::image::Image),
    Error(PathFailure),
}

/// Bounded in-memory snapshot LRU owned by each `Hand` instance for conditional diff-reads
/// (`since_sha256`), avoiding re-sending unchanged or slightly-edited files in long sessions.
#[derive(Default)]
pub struct SnapshotCache {
    inner: Mutex<SnapshotState>,
}
#[derive(Default)]
struct SnapshotState {
    entries: std::collections::VecDeque<(String, Vec<u8>)>,
    total_bytes: usize,
}
impl SnapshotCache {
    const MAX_ENTRIES: usize = 64;
    const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
    pub(crate) const MAX_SINGLE_FILE: usize = 2 * 1024 * 1024;

    pub fn insert(&self, sha256: &str, bytes: Vec<u8>) {
        if bytes.len() > Self::MAX_SINGLE_FILE {
            return;
        }
        let mut st = self.inner.lock().expect("snapshot cache");
        if let Some(pos) = st.entries.iter().position(|(k, _)| k == sha256) {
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
        st.entries.push_back((sha256.to_owned(), bytes));
    }

    pub fn get_prefix(&self, prefix: &str) -> Option<(String, Vec<u8>)> {
        let needle = prefix.to_ascii_lowercase();
        let st = self.inner.lock().expect("snapshot cache");
        st.entries
            .iter()
            .rev()
            .find(|(k, _)| k.starts_with(&needle))
            .cloned()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadBatch {
    pub files: Vec<ReadEntry>,
}
