//! File reading, editing, snapshot caching, and parallel workspace search.
mod cache;
mod edit;
pub(crate) mod git;
mod read;
#[cfg(test)]
pub(crate) use read::media::path_to_file_uri;
pub(crate) mod search;
#[cfg(test)]
mod tests;

pub use cache::{CachedSnapshot, FileStamp, SnapshotCache, WorkspaceCache};
pub use edit::drafts::{
    EditDraftStore, StagedPrecheck, format_staged_draft_error, parse_draft_patch,
    precheck_single_file_edits,
};
pub use edit::{plan_delete, plan_edit, plan_rename, plan_write};
#[cfg(test)]
pub use read::read_one;
pub use read::read_one_with_cache;
pub use search::{Search, SearchMatch, SearchResult, search};

use crate::error::Failure;
use crate::util::is_false;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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
pub use crate::util::hash;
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
    Utf16LeBom,
    Utf16BeBom,
    Utf16Le,
    Utf16Be,
    Gbk,
    Gb18030,
    ShiftJis,
    EucKr,
    Big5,
    Ibm866,
    Windows874,
    Windows1250,
    Windows1251,
    Windows1252,
    Windows1253,
    Windows1254,
    Windows1255,
    Windows1256,
    Windows1257,
    Windows1258,
    LegacyCodePage,
}
impl Encoding {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Utf8)
    }

    pub(crate) fn from_detected(det: crate::util::encoding::DetectedEncoding) -> Self {
        use crate::util::encoding::{CodePageId, SourceEncoding};
        match det.source {
            SourceEncoding::Utf8 { bom: false } => Self::Utf8,
            SourceEncoding::Utf8 { bom: true } => Self::Utf8Bom,
            SourceEncoding::Utf16Le { bom: true } => Self::Utf16LeBom,
            SourceEncoding::Utf16Be { bom: true } => Self::Utf16BeBom,
            SourceEncoding::Utf16Le { bom: false } => Self::Utf16Le,
            SourceEncoding::Utf16Be { bom: false } => Self::Utf16Be,
            SourceEncoding::Codepage(CodePageId::GBK) => Self::Gbk,
            SourceEncoding::Codepage(CodePageId::GB18030) => Self::Gb18030,
            SourceEncoding::Codepage(CodePageId::SHIFT_JIS) => Self::ShiftJis,
            SourceEncoding::Codepage(CodePageId::EUC_KR) => Self::EucKr,
            SourceEncoding::Codepage(CodePageId::BIG5) => Self::Big5,
            SourceEncoding::Codepage(CodePageId::IBM866) => Self::Ibm866,
            SourceEncoding::Codepage(CodePageId::WINDOWS_874) => Self::Windows874,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1250) => Self::Windows1250,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1251) => Self::Windows1251,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1252) => Self::Windows1252,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1253) => Self::Windows1253,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1254) => Self::Windows1254,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1255) => Self::Windows1255,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1256) => Self::Windows1256,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1257) => Self::Windows1257,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1258) => Self::Windows1258,
            SourceEncoding::Codepage(_) => Self::LegacyCodePage,
        }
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub eof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_symbols: Option<Vec<String>>,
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
pub use crate::types::OutlineSymbol;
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
pub struct DirOutlineFile {
    pub path: PathBuf,
    pub language: String,
    pub symbols: Vec<OutlineSymbol>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub summary_only: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirOutline {
    pub path: PathBuf,
    pub files: Vec<DirOutlineFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AudioFile {
    pub kind: String,
    pub path: PathBuf,
    pub mime_type: String,
    pub bytes: usize,
    pub sha256: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
}
impl std::fmt::Debug for AudioFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioFile")
            .field("kind", &self.kind)
            .field("path", &self.path)
            .field("mime_type", &self.mime_type)
            .field("bytes", &self.bytes)
            .field("sha256", &self.sha256)
            .field("data_len", &self.data.len())
            .field("download_path", &self.download_path)
            .finish()
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct BlobFile {
    pub kind: String,
    pub path: PathBuf,
    pub uri: String,
    pub mime_type: String,
    pub bytes: usize,
    pub sha256: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
}
impl std::fmt::Debug for BlobFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobFile")
            .field("kind", &self.kind)
            .field("path", &self.path)
            .field("uri", &self.uri)
            .field("mime_type", &self.mime_type)
            .field("bytes", &self.bytes)
            .field("sha256", &self.sha256)
            .field("data_len", &self.data.len())
            .field("download_path", &self.download_path)
            .finish()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaMeta {
    pub kind: String,
    pub path: PathBuf,
    pub mime_type: String,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256_prefix: String,
    pub hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct BinaryChunk {
    pub path: PathBuf,
    pub mime_type: String,
    pub total_bytes: u64,
    pub byte_offset: u64,
    pub bytes: usize,
    pub eof: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256_prefix: String,
    pub data_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_path: Option<String>,
}
impl std::fmt::Debug for BinaryChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BinaryChunk")
            .field("path", &self.path)
            .field("mime_type", &self.mime_type)
            .field("total_bytes", &self.total_bytes)
            .field("byte_offset", &self.byte_offset)
            .field("bytes", &self.bytes)
            .field("eof", &self.eof)
            .field("sha256_prefix", &self.sha256_prefix)
            .field("data_base64_len", &self.data_base64.len())
            .field("download_path", &self.download_path)
            .finish()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReadEntry {
    Metadata(MetadataFile),
    Unchanged(UnchangedFile),
    Diff(DiffFile),
    Outline(OutlineFile),
    DirOutline(DirOutline),
    Text(TextFile),
    Directory(Directory),
    Image(crate::image::Image),
    Audio(AudioFile),
    Blob(BlobFile),
    MediaMeta(MediaMeta),
    BinaryChunk(BinaryChunk),
    Error(PathFailure),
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
        let orig = split_lexical(&crate::util::clean_path(cwd));
        let canon = std::fs::canonicalize(cwd)
            .ok()
            .map(|c| split_lexical(&crate::util::clean_path(&c)));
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
        let canon_target = split_lexical(&crate::util::clean_path(&canon_path));
        if let Some(rel) = rel_posix_lex(canon_cwd, &canon_target) {
            return Some(rel);
        }
    }
    let cleaned_path = crate::util::clean_path(path);
    let orig_target = split_lexical(&cleaned_path);
    if let Some(rel) = rel_posix_lex(&cwd.orig, &orig_target) {
        return Some(rel);
    }
    let canon_cwd = cwd.canon.as_ref()?;
    if let Some(rel) = rel_posix_lex(canon_cwd, &orig_target) {
        return Some(rel);
    }
    let canon_ancestor = canonicalize_longest_ancestor(&cleaned_path)?;
    let ancestor_target = split_lexical(&crate::util::clean_path(&canon_ancestor));
    rel_posix_lex(canon_cwd, &ancestor_target)
}

/// Format `path` for wire output: POSIX relative path (with `/` separators) when inside `cwd`,
/// or cleaned absolute path when outside `cwd`.
pub(crate) fn wire_path_pre(cwd: &WireCwd, path: &Path) -> PathBuf {
    match rel_posix_pre(cwd, path) {
        Some(rel) => PathBuf::from(rel),
        None => crate::util::clean_path(path),
    }
}

/// Zero-syscall variant of [`wire_path_pre`] for paths that are already canonicalized
/// (e.g. walk entries under a `policy.check_canonical` root with `follow_links(false)`).
pub(crate) fn wire_path_canonical_pre(cwd: &WireCwd, canonical_path: &Path) -> PathBuf {
    let cleaned = crate::util::clean_path(canonical_path);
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
            crate::util::clean_path(&outside)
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
    use std::sync::Arc;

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

    #[test]
    fn latest_occ_baseline_survives_full_snapshot_lru_eviction() {
        let cache = SnapshotCache::default();
        let owner = "owner";
        let first_path = PathBuf::from("/tmp/first_written.rs");
        let first_sha = hash(b"fn main() {}\n");
        cache.record_written_canonical(owner, &first_path, &first_sha, b"fn main() {}\n".to_vec());

        // Evict `first_path` from the 64-slot full-bytes `entries` LRU by inserting > MAX_ENTRIES files.
        for i in 0..(SnapshotCache::MAX_ENTRIES + 16) {
            let p = PathBuf::from(format!("/tmp/other_{i}.rs"));
            let body = format!("// file {i}\n").into_bytes();
            let sha = hash(&body);
            cache.insert_canonical(owner, &p, &sha, body);
        }

        // Full bytes were evicted, but the lightweight OCC SHA-256 baseline must remain intact.
        assert_eq!(
            cache.latest_sha256_canonical(owner, &first_path),
            Some(first_sha),
            "full-bytes LRU eviction must not wipe the per-owner OCC SHA-256 baseline"
        );
    }
}
