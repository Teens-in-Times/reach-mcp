use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{GlobArgs, GrepArgs, ReadArgs},
    policy::Policy,
};
use globset::Glob;
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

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
fn is_false(b: &bool) -> bool {
    !*b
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
fn is_zero(n: &usize) -> bool {
    *n == 0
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

enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    Symbol(String),
}

fn split_path_spec(cwd: &Path, raw: &str) -> (PathBuf, PathSpec) {
    let direct = resolve(cwd, raw);
    if direct.exists() {
        return (direct, PathSpec::Plain);
    }
    if let Some((prefix, sym)) = raw.rsplit_once('#')
        && !prefix.is_empty()
        && !sym.trim().is_empty()
        && !sym.contains(['/', '\\'])
    {
        return (
            resolve(cwd, prefix),
            PathSpec::Symbol(sym.trim().to_owned()),
        );
    }
    if let Some((prefix, suffix)) = raw.rsplit_once(':')
        && !prefix.is_empty()
        && !(prefix.len() == 1 && prefix.as_bytes()[0].is_ascii_alphabetic())
    {
        if let Some((a, b)) = suffix.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<usize>(), b.parse::<usize>())
                && start >= 1
                && end >= start
            {
                return (
                    resolve(cwd, prefix),
                    PathSpec::Range(start, Some((end - start + 1).min(2000))),
                );
            }
        } else if let Ok(start) = suffix.parse::<usize>()
            && start >= 1
        {
            return (resolve(cwd, prefix), PathSpec::Range(start, None));
        }
    }
    (direct, PathSpec::Plain)
}

fn read_file_outline(
    path: &Path,
    limit: usize,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let bytes = match changes::bytes(path)? {
        Some(b) => b,
        None => {
            return Err(Failure::new(
                Code::NotFound,
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
    };
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let text = changes::text(&bytes)?;
    let sha256 = hash(&bytes);
    if let Some(c) = cache {
        c.insert(&sha256, bytes.clone());
    }
    let total_lines = text.lines().count();
    let parsed = crate::outline::extract(path, text)?;
    let mut kept = Vec::new();
    let mut truncated = false;
    for sym in parsed.symbols {
        let cost = sym.signature.len() + sym.name.len() + 32;
        if kept.len() >= limit || (cost > *budget && !kept.is_empty()) {
            truncated = true;
            break;
        }
        *budget = budget.saturating_sub(cost);
        kept.push(sym);
    }
    Ok(ReadEntry::Outline(OutlineFile {
        path: crate::policy::clean_path(path),
        sha256,
        language: parsed.language.to_owned(),
        total_lines,
        symbols: kept,
        truncated,
    }))
}

#[allow(clippy::too_many_arguments)]
fn read_file_streaming(
    path: &Path,
    offset: usize,
    limit: usize,
    tail: bool,
    since_sha256: Option<&str>,
    image_opts: crate::image::Options,
    cache: Option<&SnapshotCache>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Seek, SeekFrom};

    if let Some(prefix) = since_sha256 {
        let trimmed = prefix.trim();
        if !(12..=64).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::invalid(
                "since_sha256 must be 12-64 hexadecimal characters",
            ));
        }
    }

    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                "File not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) if changes::exclusive(&e) => return Err(changes::exclusively_held()),
        Err(e) => return Err(e.into()),
    };
    let meta_len = file.metadata()?.len();
    // Peek magic bytes for seamless native image reading (PNG/JPEG/GIF/WebP).
    let mut magic = [0u8; 16];
    let peeked = std::io::Read::read(&mut file, &mut magic)?;
    file.seek(SeekFrom::Start(0))?;
    if crate::image::detect_mime(&magic[..peeked]).is_some() {
        return Ok(ReadEntry::Image(crate::image::load_open_with_options(
            path.to_path_buf(),
            file,
            image_opts,
        )?));
    }
    if meta_len > changes::MAX_FILE as u64 {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }

    // Stream text line-by-line in a single pass (~16 KiB RAM even on a 16 MiB file),
    // simultaneously computing SHA-256, line endings, BOM, and the requested slice.
    let mut reader = BufReader::with_capacity(16 * 1024, file);
    let mut hasher = Sha256::new();
    let mut snapshot_buf = (cache.is_some() && meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64)
        .then(|| Vec::with_capacity(meta_len as usize));
    let mut raw_line = Vec::with_capacity(256);
    let mut total_bytes = 0usize;
    let mut total_lines = 0usize;
    let mut encoding = Encoding::Utf8;
    let mut endings = LineEndings {
        lf: 0,
        crlf: 0,
        lone_cr: 0,
    };
    let mut lines: Vec<String> = Vec::new();
    let mut tail_ring: VecDeque<(usize, String, bool)> = VecDeque::new();
    let mut next = offset;
    let mut long_lines_truncated = false;
    let mut slice_budget_hit = false;

    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        total_bytes += n;
        if total_bytes > changes::MAX_FILE {
            return Err(Failure::invalid("File exceeds 16 MiB"));
        }
        hasher.update(&raw_line);
        if let Some(buf) = snapshot_buf.as_mut() {
            if buf.len() + raw_line.len() <= SnapshotCache::MAX_SINGLE_FILE {
                buf.extend_from_slice(&raw_line);
            } else {
                snapshot_buf = None;
            }
        }
        let s = changes::text(&raw_line)?;
        total_lines += 1;
        let s = if total_lines == 1
            && let Some(stripped) = s.strip_prefix('\u{feff}')
        {
            encoding = Encoding::Utf8Bom;
            stripped
        } else {
            s
        };
        let body = if let Some(b) = s.strip_suffix("\r\n") {
            endings.crlf += 1;
            b
        } else if let Some(b) = s.strip_suffix('\n') {
            endings.lf += 1;
            b
        } else {
            s
        };
        endings.lone_cr += body.bytes().filter(|&b| b == b'\r').count();

        if tail {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            if tail_ring.len() == limit {
                tail_ring.pop_front();
            }
            tail_ring.push_back((total_lines, shown, was_trunc));
        } else if !slice_budget_hit && total_lines >= offset && lines.len() < limit {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            let row = format!("{total_lines}: {shown}");
            if row.len() + 32 > *budget && !lines.is_empty() {
                slice_budget_hit = true;
            } else {
                long_lines_truncated |= was_trunc;
                *budget = budget.saturating_sub(row.len() + 32);
                lines.push(row);
                next = total_lines + 1;
            }
        }
    }

    let sha256 = format!("{:x}", hasher.finalize());

    if let Some(prefix) = since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            if let (Some(c), Some(buf)) = (cache, snapshot_buf) {
                c.insert(&sha256, buf);
            }
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                sha256,
                total_lines,
                unchanged: true,
            }));
        }
        if let (Some(c), Some(new_buf)) = (cache, snapshot_buf.as_ref())
            && let Some((from_sha256, old_buf)) = c.get_prefix(&lower)
            && let (Ok(old_str), Ok(new_str)) =
                (std::str::from_utf8(&old_buf), std::str::from_utf8(new_buf))
        {
            let diff_obj = similar::TextDiff::from_lines(old_str, new_str);
            let mut added_lines = 0usize;
            let mut removed_lines = 0usize;
            for change in diff_obj.iter_all_changes() {
                match change.tag() {
                    similar::ChangeTag::Insert => added_lines += 1,
                    similar::ChangeTag::Delete => removed_lines += 1,
                    similar::ChangeTag::Equal => {}
                }
            }
            let unified = diff_obj.unified_diff().context_radius(3).to_string();
            let full_len: usize = lines.iter().map(|l| l.len() + 1).sum();
            if !unified.is_empty()
                && unified.len() <= *budget
                && (full_len == 0 || unified.len() < full_len)
            {
                *budget = budget.saturating_sub(unified.len() + 64);
                c.insert(&sha256, snapshot_buf.unwrap());
                return Ok(ReadEntry::Diff(DiffFile {
                    path: crate::policy::clean_path(path),
                    from_sha256,
                    sha256,
                    total_lines,
                    added_lines,
                    removed_lines,
                    diff: unified,
                }));
            }
        }
    }

    if let (Some(c), Some(buf)) = (cache, snapshot_buf) {
        c.insert(&sha256, buf);
    }

    if tail {
        // Keep the newest rows that fit within the remaining batch budget.
        let mut selected = Vec::new();
        let mut used = 0usize;
        for (line_no, shown, was_trunc) in tail_ring.into_iter().rev() {
            let row = format!("{line_no}: {shown}");
            if used + row.len() + 32 > *budget && !selected.is_empty() {
                break;
            }
            used += row.len() + 32;
            long_lines_truncated |= was_trunc;
            selected.push(row);
        }
        selected.reverse();
        *budget = budget.saturating_sub(used);
        lines = selected;
        next = total_lines + 1;
    } else if offset > total_lines.max(1) {
        return Err(Failure::invalid(format!(
            "offset exceeds {total_lines} lines"
        )));
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        sha256,
        encoding,
        line_endings: endings,
        total_lines,
        text: lines.join("\n"),
        next_offset: (!tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
}

fn list_dir_recursive(
    base: &Path,
    dir: &Path,
    depth_left: usize,
    policy: &Policy,
    out: &mut Vec<(String, bool, Option<u64>)>,
    cap: usize,
) -> std::io::Result<()> {
    if out.len() >= cap {
        return Ok(());
    }
    let mut children = fs::read_dir(dir)?
        .take(4001)
        .collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|e| e.file_name());
    for e in children {
        if out.len() >= cap {
            break;
        }
        let child_path = e.path();
        if policy.check(&child_path).is_err() {
            continue;
        }
        let Ok(ft) = e.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let is_dir = ft.is_dir();
        if is_dir && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or("")) {
            continue;
        }
        let rel = child_path
            .strip_prefix(base)
            .unwrap_or(&child_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = (!is_dir)
            .then(|| e.metadata().ok().map(|m| m.len()))
            .flatten();
        out.push((rel, is_dir, bytes));
        if is_dir && depth_left > 1 && out.len() < cap {
            let _ = list_dir_recursive(base, &child_path, depth_left - 1, policy, out, cap);
        }
    }
    Ok(())
}

pub fn read(cwd: &Path, a: &ReadArgs, policy: &Policy) -> Result<ReadBatch> {
    read_with_cache(cwd, a, policy, None)
}

pub fn read_with_cache(
    cwd: &Path,
    a: &ReadArgs,
    policy: &Policy,
    cache: Option<&SnapshotCache>,
) -> Result<ReadBatch> {
    let mut requested: Vec<&str> = Vec::new();
    if let Some(paths) = &a.paths {
        requested.extend(paths.iter().map(String::as_str));
    }
    if let Some(single) = &a.path {
        requested.push(single.as_str());
    }
    if requested.is_empty() {
        return Err(Failure::invalid(
            "Provide `paths` (array) or `path` (string)",
        ));
    }
    if requested.len() > 20 {
        return Err(Failure::invalid("At most 20 paths may be read per call"));
    }
    let default_offset = a.offset.map(|n| n.get() as usize).unwrap_or(1);
    let default_limit = a.limit.map(|n| n.get() as usize).unwrap_or(200);
    let depth = a.depth.map(|n| n.get() as usize).unwrap_or(1);
    let image_opts = crate::image::Options {
        max_dim: a
            .max_image_dim
            .map(|n| n.get() as u32)
            .unwrap_or(crate::image::DEFAULT_MAX_DIM),
        original: a.original_image,
    };
    let mut budget = 48000usize;
    let mut files = Vec::new();
    for name in requested {
        let (path, spec) = split_path_spec(cwd, name);
        let (inline_range, inline_symbol) = match spec {
            PathSpec::Plain => (None, None),
            PathSpec::Range(s, l) => (Some((s, l)), None),
            PathSpec::Symbol(sym) => (None, Some(sym)),
        };
        let requested_symbol = inline_symbol.as_deref().or(a.symbol.as_deref());
        let entry = (|| -> Result<ReadEntry> {
            policy.check(&path)?;
            if budget < 512 {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Batch output budget reached",
                    "Read this path separately.",
                ));
            }
            if path.is_dir() {
                let offset = inline_range.map(|(s, _)| s).unwrap_or(default_offset);
                let limit = inline_range.and_then(|(_, l)| l).unwrap_or(default_limit);
                let skip = offset.saturating_sub(1);
                let mut entries = Vec::new();
                let truncated = if depth <= 1 {
                    let mut all = fs::read_dir(&path)?
                        .take(4001)
                        .collect::<std::io::Result<Vec<_>>>()?;
                    all.sort_by_key(|e| e.file_name());
                    for e in all.iter().skip(skip).take(limit) {
                        if policy.check(&e.path()).is_err() {
                            continue;
                        }
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.len() + 64 > budget {
                            break;
                        }
                        budget -= name.len() + 64;
                        let is_dir = e.file_type()?.is_dir();
                        let bytes = (!is_dir)
                            .then(|| e.metadata().ok().map(|m| m.len()))
                            .flatten();
                        entries.push(DirectoryEntry {
                            name,
                            directory: is_dir,
                            bytes,
                        });
                    }
                    skip + entries.len() < all.len()
                } else {
                    let mut all = Vec::new();
                    list_dir_recursive(&path, &path, depth, policy, &mut all, 4001)?;
                    for (name, is_dir, bytes) in all.iter().skip(skip).take(limit) {
                        if name.len() + 64 > budget {
                            break;
                        }
                        budget -= name.len() + 64;
                        entries.push(DirectoryEntry {
                            name: name.clone(),
                            directory: *is_dir,
                            bytes: *bytes,
                        });
                    }
                    skip + entries.len() < all.len()
                };
                return Ok(ReadEntry::Directory(Directory {
                    path: crate::policy::clean_path(&path),
                    entries,
                    truncated,
                }));
            }
            if a.outline && requested_symbol.is_none() {
                return read_file_outline(&path, default_limit, cache, &mut budget);
            }
            let (offset, limit, use_tail) = if let Some(sym) = requested_symbol {
                let bytes = match changes::bytes(&path)? {
                    Some(b) => b,
                    None => {
                        return Err(Failure::new(
                            Code::NotFound,
                            "File not found",
                            "Check the path or list its parent directory.",
                        ));
                    }
                };
                let text = changes::text(&bytes)?;
                let (s, e) = crate::outline::resolve_symbol(&path, text, sym)?;
                (s, (e - s + 1).min(2000), false)
            } else {
                (
                    inline_range.map(|(s, _)| s).unwrap_or(default_offset),
                    inline_range.and_then(|(_, l)| l).unwrap_or(default_limit),
                    a.tail && a.offset.is_none() && inline_range.is_none(),
                )
            };
            read_file_streaming(
                &path,
                offset,
                limit,
                use_tail,
                a.since_sha256.as_deref(),
                image_opts,
                cache,
                &mut budget,
            )
        })();
        files.push(entry.unwrap_or_else(|error| {
            ReadEntry::Error(PathFailure {
                path: crate::policy::clean_path(&path),
                error,
            })
        }));
    }
    Ok(ReadBatch { files })
}

pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    use crate::operation::WriteContent;
    let path = resolve(cwd, &args.path);
    policy.check(&path)?;
    let (content, expected, append) = match &args.update {
        WriteContent::Create { content } => (content, None, false),
        WriteContent::Replace {
            content,
            expected_sha256,
        } => (content, Some(expected_sha256.as_str()), false),
        WriteContent::Append {
            content,
            expected_sha256,
        } => (content, Some(expected_sha256.as_str()), true),
    };
    if content.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Content exceeds 16 MiB"));
    }
    changes::text(content.as_bytes())?;
    let before = changes::bytes(&path)?;
    if let Some(expected) = expected {
        let old = before
            .as_ref()
            .ok_or_else(|| Failure::conflict("replace/append requires an existing file"))?;
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if before.is_some() {
        return Err(Failure::conflict("create refuses an existing file"));
    }
    let after = if append {
        let mut b = before.clone().expect("existing append target");
        b.extend_from_slice(content.as_bytes());
        b
    } else {
        content.as_bytes().to_vec()
    };
    if after.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    Ok(vec![changes::Change {
        path,
        before,
        after: Some(after),
    }])
}
fn closest_match_diagnostic(text: &str, old_string: &str) -> String {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() {
        return "old_string was not found (file is empty)".into();
    }
    let needle_lines: Vec<&str> = old_string
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(16)
        .collect();
    if needle_lines.is_empty() {
        return "old_string was not found".into();
    }
    let first_tokens: Vec<&str> = needle_lines[0]
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 3)
        .take(12)
        .collect();
    let window = needle_lines.len().clamp(1, 12);
    let mut best_line = 0usize;
    let mut best_score = 0usize;
    for i in 0..file_lines.len() {
        let mut score = 0usize;
        let end = (i + window).min(file_lines.len());
        for fl in &file_lines[i..end] {
            let t = fl.trim();
            if t.is_empty() {
                continue;
            }
            if needle_lines.contains(&t) {
                score += 4;
            } else if needle_lines[0].len() >= 8
                && (t.contains(needle_lines[0]) || needle_lines[0].contains(t))
            {
                score += 2;
            }
        }
        let anchor = file_lines[i].trim();
        if anchor == needle_lines[0] {
            score += 6;
        } else if !first_tokens.is_empty() {
            let hits = first_tokens.iter().filter(|w| anchor.contains(**w)).count();
            if hits * 2 >= first_tokens.len() {
                score += hits;
            }
        }
        if score > best_score {
            best_score = score;
            best_line = i;
        }
    }
    if best_score == 0 {
        return "old_string was not found".into();
    }
    let start = best_line.saturating_sub(1);
    let end = (best_line + 4).min(file_lines.len());
    let mut snippet = String::new();
    for (idx, line) in file_lines[start..end].iter().enumerate() {
        let (shown, _) = truncate_chars(line.trim_end_matches('\r'), 160);
        snippet.push_str(&format!("\n{}: {shown}", start + idx + 1));
    }
    format!(
        "old_string was not found. Closest lines near L{}:{snippet}",
        best_line + 1
    )
}

fn try_trimmed_line_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Option<Result<String>> {
    struct Span<'a> {
        start: usize,
        body_end: usize,
        end: usize,
        body: &'a str,
        crlf: bool,
    }
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let (body, crlf) = if let Some(b) = raw.strip_suffix("\r\n") {
            (b, true)
        } else if let Some(b) = raw.strip_suffix('\n') {
            (b, false)
        } else {
            (raw, false)
        };
        lines.push(Span {
            start: offset,
            body_end: offset + body.len(),
            end,
            body,
            crlf,
        });
        offset = end;
    }
    let old_ends_nl = old_string.ends_with('\n');
    let old_body = old_string
        .strip_suffix("\r\n")
        .or_else(|| old_string.strip_suffix('\n'))
        .unwrap_or(old_string);
    let old_lines: Vec<&str> = old_body
        .split('\n')
        .map(|l| l.trim_end_matches(['\r', ' ', '\t']))
        .collect();
    if old_lines.is_empty() || old_lines.len() > lines.len() {
        return None;
    }
    let k = old_lines.len();
    let mut hits: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0;
    while i + k <= lines.len() {
        let ok = (0..k).all(|j| lines[i + j].body.trim_end_matches([' ', '\t']) == old_lines[j]);
        if ok {
            let span_start = lines[i].start;
            let last = &lines[i + k - 1];
            let span_end = if old_ends_nl { last.end } else { last.body_end };
            let uses_crlf = lines[i..i + k].iter().any(|l| l.crlf);
            hits.push((span_start, span_end, uses_crlf));
            i += k;
        } else {
            i += 1;
        }
    }
    if hits.is_empty() {
        return None;
    }
    if hits.len() > 1 && !replace_all {
        return Some(Err(Failure::new(
            Code::AmbiguousMatch,
            format!(
                "old_string occurs {} times (ignoring trailing whitespace)",
                hits.len()
            ),
            "Include unique context, or explicitly choose replace_all.",
        )));
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e, uses_crlf) in hits {
        out.push_str(&text[cursor..s]);
        if uses_crlf && !new_string.contains('\r') {
            out.push_str(&new_string.replace('\n', "\r\n"));
        } else {
            out.push_str(new_string);
        }
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    Some(Ok(out))
}

fn apply_single_edit(
    text: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<String> {
    if old_string.is_empty() {
        return Err(Failure::invalid("old_string must not be empty"));
    }
    let exact = text.matches(old_string).count();
    let (old_target, new_target, matches) = if exact > 0 {
        (
            std::borrow::Cow::Borrowed(old_string),
            std::borrow::Cow::Borrowed(new_string),
            exact,
        )
    } else if !old_string.contains('\r') && old_string.contains('\n') {
        // Read strips `\r` for display; transparently adapt LF inputs against CRLF files
        // while preserving CRLF in the replacement text.
        let crlf_old = old_string.replace('\n', "\r\n");
        let crlf_matches = text.matches(&crlf_old).count();
        if crlf_matches > 0 {
            let crlf_new = if new_string.contains('\r') {
                std::borrow::Cow::Borrowed(new_string)
            } else {
                std::borrow::Cow::Owned(new_string.replace('\n', "\r\n"))
            };
            (std::borrow::Cow::Owned(crlf_old), crlf_new, crlf_matches)
        } else {
            (
                std::borrow::Cow::Borrowed(old_string),
                std::borrow::Cow::Borrowed(new_string),
                0,
            )
        }
    } else {
        (
            std::borrow::Cow::Borrowed(old_string),
            std::borrow::Cow::Borrowed(new_string),
            0,
        )
    };
    if matches == 0 {
        if let Some(res) = try_trimmed_line_edit(text, old_string, new_string, replace_all) {
            return res;
        }
        return Err(Failure::conflict(closest_match_diagnostic(
            text, old_string,
        )));
    }
    if matches > 1 && !replace_all {
        return Err(Failure::new(
            Code::AmbiguousMatch,
            format!("old_string occurs {matches} times"),
            "Include unique context, or explicitly choose replace_all.",
        ));
    }
    Ok(if replace_all {
        text.replace(old_target.as_ref(), new_target.as_ref())
    } else {
        text.replacen(old_target.as_ref(), new_target.as_ref(), 1)
    })
}

fn apply_line_range_edit(
    text: &str,
    start_line: usize,
    end_line: usize,
    new_string: &str,
) -> Result<String> {
    if start_line == 0 || end_line < start_line {
        return Err(Failure::invalid(
            "Invalid line range: require 1 <= start_line <= end_line",
        ));
    }
    let mut line_spans: Vec<(usize, usize, bool)> = Vec::new();
    let mut offset = 0usize;
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let has_nl = raw.ends_with('\n');
        if raw.ends_with("\r\n") {
            crlf_count += 1;
        } else if has_nl {
            lf_count += 1;
        }
        line_spans.push((offset, end, has_nl));
        offset = end;
    }
    let total = line_spans.len();
    if end_line > total {
        return Err(Failure::invalid(format!(
            "Line range {start_line}..={end_line} exceeds {total} lines"
        )));
    }
    let span_start = line_spans[start_line - 1].0;
    let (_, span_end, span_had_nl) = line_spans[end_line - 1];
    let eol = if crlf_count > lf_count { "\r\n" } else { "\n" };
    let mut replacement = if eol == "\r\n" && !new_string.contains('\r') {
        new_string.replace('\n', "\r\n")
    } else {
        new_string.to_owned()
    };
    if !replacement.is_empty() && span_had_nl && !replacement.ends_with('\n') {
        replacement.push_str(eol);
    }
    let mut out = String::with_capacity(text.len() + replacement.len());
    out.push_str(&text[..span_start]);
    out.push_str(&replacement);
    out.push_str(&text[span_end..]);
    Ok(out)
}

pub fn plan_edit(
    cwd: &Path,
    args: &crate::operation::EditArgs,
    policy: &crate::policy::Policy,
) -> crate::error::Result<Vec<crate::changes::Change>> {
    use crate::{
        changes::{self, Change},
        error::{Code, Failure},
    };
    let path = resolve(cwd, &args.path);
    policy.check(&path)?;
    let before = changes::bytes(&path)?.ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            "Edit target not found",
            "Read the target first.",
        )
    })?;
    changes::verify(&args.expected_sha256, &before)?;
    let mut current = changes::text(&before)?.to_owned();
    let has_single_range = args.start_line.is_some() || args.end_line.is_some();
    match (
        &args.edits,
        &args.old_string,
        has_single_range,
        &args.new_string,
    ) {
        (Some(edits), None, false, None) => {
            let all_ranges = edits.iter().all(|op| {
                op.old_string.is_none() && (op.start_line.is_some() || op.end_line.is_some())
            });
            if all_ranges {
                let mut ranges: Vec<(usize, usize, &str)> = Vec::with_capacity(edits.len());
                for op in edits.iter() {
                    let s = op
                        .start_line
                        .ok_or_else(|| Failure::invalid("start_line is required with end_line"))?
                        .get() as usize;
                    let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                    if e < s {
                        return Err(Failure::invalid(format!("Invalid line range {s}..={e}")));
                    }
                    ranges.push((s, e, op.new_string.as_str()));
                }
                ranges.sort_by_key(|(s, e, _)| (*s, *e));
                for pair in ranges.windows(2) {
                    if pair[0].1 >= pair[1].0 {
                        return Err(Failure::invalid(format!(
                            "Overlapping line ranges {}..={} and {}..={}",
                            pair[0].0, pair[0].1, pair[1].0, pair[1].1
                        )));
                    }
                }
                for (s, e, new_str) in ranges.into_iter().rev() {
                    current = apply_line_range_edit(&current, s, e, new_str)?;
                    if current.len() > changes::MAX_FILE {
                        return Err(Failure::invalid("Result exceeds 16 MiB"));
                    }
                }
            } else {
                for op in edits.iter() {
                    let op_range = op.start_line.is_some() || op.end_line.is_some();
                    current = match (&op.old_string, op_range) {
                        (Some(old), false) => apply_single_edit(
                            &current,
                            old,
                            &op.new_string,
                            op.replace_all || args.replace_all,
                        )?,
                        (None, true) => {
                            let s = op
                                .start_line
                                .ok_or_else(|| {
                                    Failure::invalid("start_line is required with end_line")
                                })?
                                .get() as usize;
                            let e = op.end_line.map(|n| n.get() as usize).unwrap_or(s);
                            apply_line_range_edit(&current, s, e, &op.new_string)?
                        }
                        _ => {
                            return Err(Failure::invalid(
                                "Each edit op requires either `old_string` or `start_line` (not both)",
                            ));
                        }
                    };
                    if current.len() > changes::MAX_FILE {
                        return Err(Failure::invalid("Result exceeds 16 MiB"));
                    }
                }
            }
        }
        (None, Some(old_string), false, Some(new_string)) => {
            current = apply_single_edit(&current, old_string, new_string, args.replace_all)?;
        }
        (None, None, true, Some(new_string)) => {
            let s = args
                .start_line
                .ok_or_else(|| Failure::invalid("start_line is required when end_line is set"))?
                .get() as usize;
            let e = args.end_line.map(|n| n.get() as usize).unwrap_or(s);
            current = apply_line_range_edit(&current, s, e, new_string)?;
        }
        (Some(_), _, _, _) => {
            return Err(Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`+`new_string`), not both",
            ));
        }
        (_, Some(_), true, _) => {
            return Err(Failure::invalid(
                "Specify either `old_string` or `start_line`/`end_line`, not both",
            ));
        }
        _ => {
            return Err(Failure::invalid(
                "Edit requires (`old_string` or `start_line`) + `new_string`, or `edits`",
            ));
        }
    }
    let after = current.into_bytes();
    changes::text(&after)?;
    if after.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    Ok(vec![Change {
        path,
        before: Some(before),
        after: Some(after),
    }])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub root: PathBuf,
    pub matches: Vec<SearchMatch>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default)]
    pub skipped: usize,
}
pub enum Search<'a> {
    Glob(&'a GlobArgs),
    Grep(&'a GrepArgs),
}
/// Vendored/build trees that are never descended, in both sequential and parallel walks.
const PRUNED_DIRECTORIES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".next",
];
const MAX_VISITED: usize = 200_000;
const WALK_BUDGET: usize = 24000;
const WALK_DEADLINE: Duration = Duration::from_secs(5);

pub fn search(cwd: &Path, query: Search<'_>, policy: &Policy) -> Result<SearchResult> {
    let (pattern, path, filter, max, grep, files_only) = match query {
        Search::Glob(a) => (
            &a.pattern,
            a.path.as_deref(),
            Some(a.pattern.as_str()),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            None,
            false,
        ),
        Search::Grep(a) => (
            &a.pattern,
            a.path.as_deref(),
            a.glob.as_deref(),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            Some(a),
            a.files_only,
        ),
    };
    if pattern.len() > 16384 {
        return Err(Failure::invalid("Pattern exceeds 16 KiB"));
    }
    let root = resolve(cwd, path.unwrap_or("."));
    policy.check(&root)?;
    let root = fs::canonicalize(root)?;
    let glob = filter
        .map(|s| Glob::new(s).map(|g| g.compile_matcher()))
        .transpose()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    match grep {
        None => {
            let include_ignored = matches!(query, Search::Glob(a) if a.include_ignored);
            search_glob(&root, glob, max, include_ignored, policy)
        }
        Some(a) => {
            let pattern = if a.fixed_strings {
                regex::escape(pattern)
            } else {
                pattern.clone()
            };
            let regex = RegexBuilder::new(&pattern)
                .case_insensitive(a.case_insensitive)
                .size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|e| Failure::invalid(e.to_string()))?;
            search_grep(
                &root,
                glob,
                regex,
                max,
                files_only,
                a.include_ignored,
                a.context.map(|n| n.get() as usize).unwrap_or(0),
                a.max_per_file.map(|n| n.get() as usize),
                policy,
            )
        }
    }
}

fn configure_walker(root: &Path, include_ignored: bool) -> WalkBuilder {
    let mut wb = WalkBuilder::new(root);
    wb.hidden(false)
        .follow_links(false)
        .require_git(false)
        .git_global(false);
    if include_ignored {
        wb.ignore(false)
            .git_ignore(false)
            .git_exclude(false)
            .parents(false);
    }
    wb
}

struct GlobJob {
    root: PathBuf,
    policy: Policy,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    deadline: Instant,
    visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
}
impl GlobJob {
    fn stop(&self) -> WalkState {
        self.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
struct GlobThread<'job> {
    job: &'job GlobJob,
    local: Vec<SearchMatch>,
}
impl Drop for GlobThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty() {
            self.job
                .matches
                .lock()
                .expect("glob merge")
                .append(&mut self.local);
        }
    }
}
impl ParallelVisitor for GlobThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        if !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        if !job.include_ignored
            && e.depth() > 0
            && e.file_type().is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        if job.visited.fetch_add(1, Ordering::Relaxed) >= MAX_VISITED
            || Instant::now() > job.deadline
        {
            return job.stop();
        }
        if !e.file_type().is_some_and(|t| t.is_file()) {
            return WalkState::Continue;
        }
        let relative = e.path().strip_prefix(&job.root).unwrap_or(e.path());
        let relative = if relative.as_os_str().is_empty() {
            e.path().file_name().map(Path::new).unwrap_or(relative)
        } else {
            relative
        };
        if job.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
            return WalkState::Continue;
        }
        if self.local.len() >= job.max {
            return job.stop();
        }
        self.local.push(SearchMatch {
            path: relative.to_owned(),
            line: None,
            text: None,
            line_truncated: None,
            before: Vec::new(),
            after: Vec::new(),
        });
        WalkState::Continue
    }
}
struct GlobBuilder<'job>(&'job GlobJob);
impl<'s> ParallelVisitorBuilder<'s> for GlobBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GlobThread {
            job: self.0,
            local: Vec::new(),
        })
    }
}
fn search_glob(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    policy: &Policy,
) -> Result<SearchResult> {
    let job = GlobJob {
        root: root.to_owned(),
        policy: policy.clone(),
        glob,
        max,
        include_ignored,
        deadline: Instant::now() + WALK_DEADLINE,
        visited: AtomicUsize::new(0),
        skipped: AtomicUsize::new(0),
        overflow: AtomicBool::new(false),
        matches: Mutex::new(Vec::new()),
    };
    configure_walker(root, include_ignored)
        .build_parallel()
        .visit(&mut GlobBuilder(&job));
    let mut matches = job.matches.into_inner().expect("glob merge");
    matches.sort_by(|a, b| a.path.cmp(&b.path));
    let mut truncated = job.overflow.load(Ordering::Relaxed);
    let mut budget = WALK_BUDGET;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = m.path.as_os_str().len() + 64;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    Ok(SearchResult {
        root: crate::policy::clean_path(root),
        matches: kept,
        truncated,
        skipped: job.skipped.load(Ordering::Relaxed),
    })
}

/// Shared, immutable inputs plus the atomic tallies every walk thread updates.
struct GrepJob {
    root: PathBuf,
    policy: Policy,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    files_only: bool,
    include_ignored: bool,
    context: usize,
    max_per_file: Option<usize>,
    max: usize,
    deadline: Instant,
    visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
}
impl GrepJob {
    fn stop(&self) -> WalkState {
        self.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
/// Each walk thread collects locally and merges on drop, so the lock is never
/// held while scanning files.
struct GrepThread<'job> {
    job: &'job GrepJob,
    local: Vec<SearchMatch>,
}
impl Drop for GrepThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty() {
            self.job
                .matches
                .lock()
                .expect("grep merge")
                .append(&mut self.local);
        }
    }
}
impl ParallelVisitor for GrepThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        // Mirror the sequential filter: prune denied paths and vendored trees.
        if !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        if !job.include_ignored
            && e.depth() > 0
            && e.file_type().is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        if job.visited.fetch_add(1, Ordering::Relaxed) >= MAX_VISITED
            || Instant::now() > job.deadline
        {
            return job.stop();
        }
        if !e.file_type().is_some_and(|t| t.is_file()) {
            return WalkState::Continue;
        }
        let relative = e.path().strip_prefix(&job.root).unwrap_or(e.path());
        let relative = if relative.as_os_str().is_empty() {
            e.path().file_name().map(Path::new).unwrap_or(relative)
        } else {
            relative
        };
        if job.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
            return WalkState::Continue;
        }
        if e.metadata().map_or(true, |m| m.len() > 4 * 1024 * 1024) {
            job.skipped.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        }
        let bytes = match changes::bytes(e.path()) {
            Ok(Some(b)) => b,
            _ => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        let text = match changes::text(&bytes) {
            Ok(t) => t,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        // Fast whole-buffer SIMD prefilter: skip line splitting for the ~99% of files without a match.
        if !job.regex.is_match(body) {
            return WalkState::Continue;
        }
        if job.files_only {
            if self.local.len() >= job.max {
                return job.stop();
            }
            self.local.push(SearchMatch {
                path: relative.to_owned(),
                line: None,
                text: None,
                line_truncated: None,
                before: Vec::new(),
                after: Vec::new(),
            });
            return WalkState::Continue;
        }
        let mut file_hits = 0usize;
        if job.context > 0 {
            let all_lines: Vec<&str> = body.lines().collect();
            for (i, line) in all_lines.iter().enumerate() {
                if i % 1024 == 0 && Instant::now() > job.deadline {
                    return job.stop();
                }
                if !job.regex.is_match(line) {
                    continue;
                }
                if job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    job.overflow.store(true, Ordering::Relaxed);
                    break;
                }
                if self.local.len() >= job.max {
                    return job.stop();
                }
                file_hits += 1;
                let (shown, line_truncated) = truncate_chars(line, 1500);
                let b_start = i.saturating_sub(job.context);
                let a_end = (i + 1 + job.context).min(all_lines.len());
                let before = all_lines[b_start..i]
                    .iter()
                    .map(|l| truncate_chars(l, 500).0)
                    .collect();
                let after = all_lines[(i + 1)..a_end]
                    .iter()
                    .map(|l| truncate_chars(l, 500).0)
                    .collect();
                self.local.push(SearchMatch {
                    path: relative.to_owned(),
                    line: Some(i + 1),
                    text: Some(shown),
                    line_truncated: line_truncated.then_some(true),
                    before,
                    after,
                });
            }
        } else {
            for (i, line) in body.lines().enumerate() {
                if i % 1024 == 0 && Instant::now() > job.deadline {
                    return job.stop();
                }
                if !job.regex.is_match(line) {
                    continue;
                }
                if job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    job.overflow.store(true, Ordering::Relaxed);
                    break;
                }
                if self.local.len() >= job.max {
                    return job.stop();
                }
                file_hits += 1;
                let (shown, line_truncated) = truncate_chars(line, 1500);
                self.local.push(SearchMatch {
                    path: relative.to_owned(),
                    line: Some(i + 1),
                    text: Some(shown),
                    line_truncated: line_truncated.then_some(true),
                    before: Vec::new(),
                    after: Vec::new(),
                });
            }
        }
        WalkState::Continue
    }
}
fn truncate_chars(line: &str, max_chars: usize) -> (String, bool) {
    match line.char_indices().nth(max_chars) {
        Some((idx, _)) => (line[..idx].to_owned(), true),
        None => (line.to_owned(), false),
    }
}
struct GrepBuilder<'job>(&'job GrepJob);
impl<'s> ParallelVisitorBuilder<'s> for GrepBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GrepThread {
            job: self.0,
            local: Vec::new(),
        })
    }
}
#[allow(clippy::too_many_arguments)]
fn search_grep(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    max: usize,
    files_only: bool,
    include_ignored: bool,
    context: usize,
    max_per_file: Option<usize>,
    policy: &Policy,
) -> Result<SearchResult> {
    let job = GrepJob {
        root: root.to_owned(),
        policy: policy.clone(),
        glob,
        regex,
        files_only,
        include_ignored,
        context,
        max_per_file,
        max,
        deadline: Instant::now() + WALK_DEADLINE,
        visited: AtomicUsize::new(0),
        skipped: AtomicUsize::new(0),
        overflow: AtomicBool::new(false),
        matches: Mutex::new(Vec::new()),
    };
    configure_walker(root, include_ignored)
        .build_parallel()
        .visit(&mut GrepBuilder(&job));
    let mut matches = job.matches.into_inner().expect("grep merge");
    // Parallel collection replaces sequential walk order with a deterministic one:
    // sort, then apply the global cap and byte budget exactly once.
    matches.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut truncated = job.overflow.load(Ordering::Relaxed);
    let mut budget = WALK_BUDGET;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let ctx_bytes: usize = m
            .before
            .iter()
            .chain(m.after.iter())
            .map(|s| s.len() + 8)
            .sum();
        let size =
            m.path.as_os_str().len() + m.text.as_ref().map_or(0, String::len) + ctx_bytes + 128;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    Ok(SearchResult {
        root: crate::policy::clean_path(root),
        matches: kept,
        truncated,
        skipped: job.skipped.load(Ordering::Relaxed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parallel_grep_returns_deterministic_sorted_and_bounded_results() {
        let d = tempfile::tempdir().unwrap();
        for (dir, name) in [("a", "one"), ("b", "two"), ("a", "three")] {
            let dir = d.path().join(dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(name), format!("{name} needle\nplain\n")).unwrap();
        }
        let policy = Policy::unrestricted_for_test(d.path());
        let args: GrepArgs =
            serde_json::from_value(serde_json::json!({"pattern":"needle"})).unwrap();
        let found = search(d.path(), Search::Grep(&args), &policy).unwrap();
        let paths: Vec<String> = found
            .matches
            .iter()
            .map(|m| m.path.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(paths, ["a/one", "a/three", "b/two"]);
        assert!(!found.truncated);
        let limited: GrepArgs =
            serde_json::from_value(serde_json::json!({"pattern":"needle","limit":2})).unwrap();
        let capped = search(d.path(), Search::Grep(&limited), &policy).unwrap();
        assert_eq!(capped.matches.len(), 2);
        assert!(capped.truncated);
        let files: GrepArgs =
            serde_json::from_value(serde_json::json!({"pattern":"needle","files_only":true}))
                .unwrap();
        let names = search(d.path(), Search::Grep(&files), &policy).unwrap();
        assert_eq!(names.matches.len(), 3);
        assert!(
            names
                .matches
                .iter()
                .all(|m| m.line.is_none() && m.text.is_none())
        );
    }
    #[test]
    fn read_reports_encoding_partial_failures_and_search_respects_ignores() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a.txt"), "\u{feff}one\r\ntwo\nthree").unwrap();
        fs::write(d.path().join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(d.path().join("ignored.txt"), "two").unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        let read_args =
            serde_json::from_value(serde_json::json!({"paths":["a.txt","missing"],"limit":2}))
                .unwrap();
        let r = read(d.path(), &read_args, &policy).unwrap();
        let ReadEntry::Text(first) = &r.files[0] else {
            panic!("expected text")
        };
        assert!(matches!(first.encoding, Encoding::Utf8Bom));
        assert_eq!(first.line_endings.crlf, 1);
        assert_eq!(first.line_endings.lf, 1);
        assert_eq!(first.next_offset, Some(3));
        assert_eq!(first.text, "1: one\n2: two");
        assert!(matches!(&r.files[1],ReadEntry::Error(e)if e.error.code==Code::NotFound));
        let a =
            serde_json::from_value(serde_json::json!({"pattern":"two","glob":"*.txt"})).unwrap();
        let found = search(d.path(), Search::Grep(&a), &policy).unwrap();
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].path, PathBuf::from("a.txt"));
    }
    #[test]
    fn create_append_replace_and_exact_edit_have_distinct_versioned_semantics() {
        use crate::operation::WriteContent;
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        let mut a: crate::operation::WriteArgs = serde_json::from_value(
            serde_json::json!({"path":"a","update":{"mode":"create","content":"one\r\n"}}),
        )
        .unwrap();
        assert!(
            changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false)
                .unwrap()
                .success
        );
        assert!(plan_write(d.path(), &a, &policy).is_err());
        a.update = WriteContent::Append {
            content: "two\r\n".into(),
            expected_sha256: hash(b"stale"),
        };
        assert_eq!(
            plan_write(d.path(), &a, &policy).err().unwrap().code,
            Code::Conflict
        );
        a.update = WriteContent::Append {
            content: "two\r\n".into(),
            expected_sha256: hash(b"one\r\n"),
        };
        changes::execute(&plan_write(d.path(), &a, &policy).unwrap(), false).unwrap();
        assert_eq!(fs::read(d.path().join("a")).unwrap(), b"one\r\ntwo\r\n");
        let edit_args=serde_json::from_value(serde_json::json!({"path":"a","old_string":"one","new_string":"ONE","expected_sha256":hash(b"one\r\ntwo\r\n")})).unwrap();
        changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
        assert_eq!(fs::read(d.path().join("a")).unwrap(), b"ONE\r\ntwo\r\n");
        fs::write(d.path().join("utf16"), [0xff, 0xfe, 65, 0]).unwrap();
        a.path = "utf16".into();
        a.update = WriteContent::Replace {
            content: "bad".into(),
            expected_sha256: hash(&[0xff, 0xfe, 65, 0]),
        };
        assert_eq!(
            plan_write(d.path(), &a, &policy).err().unwrap().code,
            Code::UnsupportedEncoding
        );
        assert_eq!(
            fs::read(d.path().join("utf16")).unwrap(),
            [0xff, 0xfe, 65, 0]
        );
    }
    #[test]
    fn edit_adapts_lf_input_on_crlf_files_preserving_crlf() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        let initial = b"alpha\r\nbeta\r\ngamma\r\n";
        fs::write(d.path().join("win.txt"), initial).unwrap();
        let edit_args = serde_json::from_value(serde_json::json!({
            "path": "win.txt",
            "old_string": "alpha\nbeta",
            "new_string": "ALPHA\nBETA",
            "expected_sha256": hash(initial)
        }))
        .unwrap();
        changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read(d.path().join("win.txt")).unwrap(),
            b"ALPHA\r\nBETA\r\ngamma\r\n"
        );
    }
    #[test]
    fn parallel_glob_returns_deterministic_sorted_results() {
        let d = tempfile::tempdir().unwrap();
        for rel in ["z/last.rs", "a/two.rs", "a/one.rs", "target/skip.rs"] {
            let p = d.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "fn x() {}\n").unwrap();
        }
        let policy = Policy::unrestricted_for_test(d.path());
        let args: GlobArgs =
            serde_json::from_value(serde_json::json!({"pattern":"**/*.rs"})).unwrap();
        let found = search(d.path(), Search::Glob(&args), &policy).unwrap();
        let paths: Vec<String> = found
            .matches
            .iter()
            .map(|m| m.path.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(paths, ["a/one.rs", "a/two.rs", "z/last.rs"]);
        assert!(!found.truncated);
        let with_ignored: GlobArgs =
            serde_json::from_value(serde_json::json!({"pattern":"**/*.rs","include_ignored":true}))
                .unwrap();
        let all_found = search(d.path(), Search::Glob(&with_ignored), &policy).unwrap();
        assert_eq!(all_found.matches.len(), 4);
    }
    #[test]
    fn read_inline_ranges_batch_edit_and_grep_context_work() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        fs::write(d.path().join(".gitignore"), "secret.log\n").unwrap();
        fs::write(d.path().join("secret.log"), "needle in ignored\n").unwrap();
        let body = "line1\r\nline2\r\nneedle_a\r\nline4\r\nneedle_b\r\nline6\r\n";
        fs::write(d.path().join("src.txt"), body).unwrap();
        let r_args: ReadArgs =
            serde_json::from_value(serde_json::json!({"paths":["src.txt:2-4"]})).unwrap();
        let batch = read(d.path(), &r_args, &policy).unwrap();
        let ReadEntry::Text(tf) = &batch.files[0] else {
            panic!("expected text")
        };
        assert_eq!(tf.text, "2: line2\n3: needle_a\n4: line4");
        assert_eq!(tf.next_offset, Some(5));
        // Batch edits on CRLF file using LF strings
        let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "src.txt",
            "expected_sha256": tf.sha256,
            "edits": [
                {"old_string": "line1\nline2", "new_string": "L1\nL2"},
                {"old_string": "needle_b", "new_string": "NEEDLE_B"}
            ]
        }))
        .unwrap();
        changes::execute(&plan_edit(d.path(), &edit_args, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read(d.path().join("src.txt")).unwrap(),
            b"L1\r\nL2\r\nneedle_a\r\nline4\r\nNEEDLE_B\r\nline6\r\n"
        );
        // Grep with context, max_per_file, and include_ignored
        let g_args: GrepArgs = serde_json::from_value(serde_json::json!({
            "pattern": "needle",
            "case_insensitive": true,
            "context": 1,
            "max_per_file": 1,
            "include_ignored": true
        }))
        .unwrap();
        let found = search(d.path(), Search::Grep(&g_args), &policy).unwrap();
        assert!(found.truncated);
        assert_eq!(found.matches.len(), 2);
        let src_hit = found
            .matches
            .iter()
            .find(|m| m.path == Path::new("src.txt"))
            .unwrap();
        assert_eq!(src_hit.line, Some(3));
        assert_eq!(src_hit.before, vec!["L2"]);
        assert_eq!(src_hit.after, vec!["line4"]);
        // Read tail mode + short 12-char SHA-256 OCC
        let tail_args: ReadArgs =
            serde_json::from_value(serde_json::json!({"paths":["src.txt"],"tail":true,"limit":2}))
                .unwrap();
        let tail_batch = read(d.path(), &tail_args, &policy).unwrap();
        let ReadEntry::Text(tail_tf) = &tail_batch.files[0] else {
            panic!("expected text")
        };
        assert_eq!(tail_tf.text, "5: NEEDLE_B\n6: line6");
        assert_eq!(tail_tf.next_offset, None);
        let short_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "src.txt",
            "old_string": "line6",
            "new_string": "LINE6",
            "expected_sha256": &tail_tf.sha256[..12]
        }))
        .unwrap();
        let receipt =
            changes::execute(&plan_edit(d.path(), &short_edit, &policy).unwrap(), false).unwrap();
        assert!(receipt.success);
        assert!(
            receipt.crash_atomic,
            "single-file update should use crash-atomic replace"
        );
        assert!(
            fs::read_to_string(d.path().join("src.txt"))
                .unwrap()
                .ends_with("LINE6\r\n")
        );
    }
    #[test]
    fn v041_read_singular_path_dir_tree_depth_and_edit_tolerance_and_diagnostics() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        fs::create_dir_all(d.path().join("src/nested")).unwrap();
        fs::create_dir_all(d.path().join("node_modules/pkg")).unwrap();
        fs::write(
            d.path().join("src/app.rs"),
            "fn alpha() {  \r\n    let x = 1;  \r\n    let y = 2;\r\n}\r\n",
        )
        .unwrap();
        fs::write(d.path().join("src/nested/deep.txt"), "deep\n").unwrap();
        fs::write(d.path().join("node_modules/pkg/skip.js"), "ignored").unwrap();

        // Singular `path` shorthand + clean wire path (no verbatim \\?\ prefix)
        let single: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "src/app.rs"})).unwrap();
        let batch = read(d.path(), &single, &policy).unwrap();
        let ReadEntry::Text(tf) = &batch.files[0] else {
            panic!("expected text");
        };
        assert!(!tf.path.to_string_lossy().starts_with(r"\\?\"));
        let sha = tf.sha256[..12].to_owned();

        // Recursive directory tree (`depth: 3`) skips node_modules and returns sorted slash paths
        let tree_args: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": ".", "depth": 3})).unwrap();
        let tree_batch = read(d.path(), &tree_args, &policy).unwrap();
        let ReadEntry::Directory(dir) = &tree_batch.files[0] else {
            panic!("expected dir");
        };
        let names: Vec<&str> = dir.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"src"), "{names:?}");
        assert!(names.contains(&"src/app.rs"), "{names:?}");
        assert!(names.contains(&"src/nested/deep.txt"), "{names:?}");
        assert!(
            !names.iter().any(|n| n.contains("node_modules")),
            "{names:?}"
        );

        // Edit trailing-whitespace-tolerant unique fallback preserves CRLF
        let ws_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "src/app.rs",
            "old_string": "fn alpha() {\n    let x = 1;",
            "new_string": "fn alpha() {\n    let x = 42;",
            "expected_sha256": sha
        }))
        .unwrap();
        changes::execute(&plan_edit(d.path(), &ws_edit, &policy).unwrap(), false).unwrap();
        let after = fs::read_to_string(d.path().join("src/app.rs")).unwrap();
        assert_eq!(
            after,
            "fn alpha() {\r\n    let x = 42;\r\n    let y = 2;\r\n}\r\n"
        );

        // Edit mismatch includes closest-match numbered diagnostic snippet
        let sha2 = &hash(after.as_bytes())[..12];
        let miss: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "src/app.rs",
            "old_string": "fn alpha() {\n    let x = 999;",
            "new_string": "fn alpha() {\n    let x = 0;",
            "expected_sha256": sha2
        }))
        .unwrap();
        let Err(err) = plan_edit(d.path(), &miss, &policy) else {
            panic!("expected conflict");
        };
        assert_eq!(err.code, Code::Conflict);
        assert!(
            err.message.contains("Closest lines near L1:"),
            "{}",
            err.message
        );
        assert!(err.message.contains("let x = 42;"), "{}", err.message);
    }

    #[test]
    fn v050_line_range_edits_batch_bottom_to_top_diff_read_and_outline() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        let cache = SnapshotCache::default();
        let mut initial = String::new();
        for i in 1..=40 {
            initial.push_str(&format!("pub fn func_{i}() -> i32 {{ {i} }}\r\n"));
        }
        fs::write(d.path().join("mod.rs"), &initial).unwrap();

        // First read populates snapshot cache
        let r1: ReadArgs = serde_json::from_value(serde_json::json!({"path": "mod.rs"})).unwrap();
        let b1 = read_with_cache(d.path(), &r1, &policy, Some(&cache)).unwrap();
        let ReadEntry::Text(tf1) = &b1.files[0] else {
            panic!("expected text");
        };
        let sha1 = tf1.sha256[..12].to_owned();

        // Conditional diff-read when unchanged -> ReadEntry::Unchanged
        let r_same: ReadArgs =
            serde_json::from_value(serde_json::json!({"path": "mod.rs", "since_sha256": sha1}))
                .unwrap();
        let b_same = read_with_cache(d.path(), &r_same, &policy, Some(&cache)).unwrap();
        assert!(
            matches!(&b_same.files[0], ReadEntry::Unchanged(u) if u.unchanged && u.total_lines == 40)
        );

        // Batch non-overlapping line-range edits using ORIGINAL line numbers (applied bottom-to-top)
        let batch_range: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "mod.rs",
            "expected_sha256": sha1,
            "edits": [
                {"start_line": 2, "end_line": 3, "new_string": "pub fn func_2_merged() -> i32 { 23 }"},
                {"start_line": 38, "end_line": 38, "new_string": "pub fn func_38() -> i32 { 380 }"}
            ]
        }))
        .unwrap();
        changes::execute(&plan_edit(d.path(), &batch_range, &policy).unwrap(), false).unwrap();
        let after = fs::read_to_string(d.path().join("mod.rs")).unwrap();
        assert!(after.contains("func_2_merged() -> i32 { 23 }\r\n"));
        assert!(after.contains("func_38() -> i32 { 380 }\r\n"));
        assert!(!after.contains("func_3()"));

        // Conditional diff-read after small edit -> compact unified ReadEntry::Diff
        let b_diff = read_with_cache(d.path(), &r_same, &policy, Some(&cache)).unwrap();
        let ReadEntry::Diff(df) = &b_diff.files[0] else {
            panic!("expected diff entry, got {:?}", b_diff.files[0]);
        };
        assert_eq!(df.added_lines, 2);
        assert_eq!(df.removed_lines, 3);
        assert!(df.diff.contains("func_2_merged"));

        // Overlapping batch line ranges are rejected cleanly
        let sha2 = &df.sha256[..12];
        let overlap: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "mod.rs",
            "expected_sha256": sha2,
            "edits": [
                {"start_line": 5, "end_line": 10, "new_string": "a"},
                {"start_line": 10, "end_line": 12, "new_string": "b"}
            ]
        }))
        .unwrap();
        assert!(plan_edit(d.path(), &overlap, &policy).is_err());

        // AST outline + inline #Symbol jump
        #[cfg(feature = "ast")]
        {
            let ro: ReadArgs =
                serde_json::from_value(serde_json::json!({"path": "mod.rs", "outline": true}))
                    .unwrap();
            let bo = read_with_cache(d.path(), &ro, &policy, Some(&cache)).unwrap();
            let ReadEntry::Outline(ol) = &bo.files[0] else {
                panic!("expected outline");
            };
            assert_eq!(ol.language, "rust");
            assert_eq!(ol.symbols.len(), 39);

            let rsym: ReadArgs =
                serde_json::from_value(serde_json::json!({"path": "mod.rs#func_38"})).unwrap();
            let bsym = read_with_cache(d.path(), &rsym, &policy, Some(&cache)).unwrap();
            let ReadEntry::Text(sym_tf) = &bsym.files[0] else {
                panic!("expected text for symbol");
            };
            assert!(sym_tf.text.contains("func_38() -> i32 { 380 }"));
            assert_eq!(sym_tf.text.lines().count(), 1);
        }
    }
}
