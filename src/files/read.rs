use super::{
    CachedSnapshot, DiffFile, Directory, DirectoryEntry, Encoding, FileStamp, LineEndings,
    MetadataFile, OutlineFile, PathFailure, ReadBatch, ReadEntry, SnapshotCache, TextFile,
    UnchangedFile, WireCwd, is_pruned_dir, resolve, wire_path_pre,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{ReadArgs, ReadManyArgs},
    policy::Policy,
    util::truncate_chars,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::SystemTime,
};

enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    Symbol(String),
}

const MAX_BATCH_IMAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
struct FileSliceOpts<'a> {
    offset: usize,
    limit: usize,
    tail: bool,
    metadata_only: bool,
    raw: bool,
    since_sha256: Option<&'a str>,
}

impl FileSliceOpts<'_> {
    fn metadata() -> Self {
        Self {
            offset: 1,
            limit: 1,
            tail: false,
            metadata_only: true,
            raw: false,
            since_sha256: None,
        }
    }
}

#[derive(Clone, Copy)]
struct CacheCtx<'a> {
    owner: &'a str,
    cache: Option<&'a SnapshotCache>,
}

impl CacheCtx<'_> {
    fn without_store(self) -> Self {
        Self {
            owner: self.owner,
            cache: None,
        }
    }
}

struct ReadBudgets {
    output: usize,
    image: usize,
}

impl ReadBudgets {
    fn new() -> Self {
        Self {
            output: 48000,
            image: MAX_BATCH_IMAGE_BYTES,
        }
    }
}

#[derive(Clone, Copy)]
struct ReadDefaults {
    offset: usize,
    limit: usize,
    depth: usize,
    image_opts: crate::image::Options,
}

type PrefetchedSnapshot = (PathBuf, Arc<CachedSnapshot>, bool);

fn batch_output_budget_reached() -> Failure {
    Failure::new(
        Code::CapacityExceeded,
        "Batch output budget reached",
        "Pass metadata_only: true for hashes/stats, or read this path separately.",
    )
}

fn batch_image_budget_reached() -> Failure {
    Failure::new(
        Code::CapacityExceeded,
        "Batch image byte budget (8 MiB) reached",
        "Read remaining images in a separate call or lower max_image_dim.",
    )
}

fn is_likely_image(bytes: &[u8], complete: bool) -> bool {
    let Some(mime) = crate::image::detect_mime(&bytes[..bytes.len().min(16)]) else {
        return false;
    };
    if matches!(mime, "image/gif" | "image/webp") && memchr::memchr(0, bytes).is_none() {
        let check = if complete {
            bytes
        } else {
            crate::jobs::trim_incomplete_utf8_tail(bytes)
        };
        if std::str::from_utf8(check).is_ok() {
            return false;
        }
    }
    true
}

fn load_image_with_budget(
    path: PathBuf,
    raw: Vec<u8>,
    image_opts: crate::image::Options,
    image_budget: &mut usize,
) -> Result<ReadEntry> {
    if *image_budget == 0 {
        return Err(batch_image_budget_reached());
    }
    let img = crate::image::load_bytes_with_options(path, raw, image_opts)?;
    if img.bytes > *image_budget {
        return Err(Failure::new(
            Code::CapacityExceeded,
            "Batch image byte budget (8 MiB) exceeded",
            "Read remaining images in a separate call or lower max_image_dim.",
        ));
    }
    *image_budget -= img.bytes;
    Ok(ReadEntry::Image(img))
}

fn split_path_spec(cwd: &Path, raw: &str, policy: &Policy) -> (PathBuf, PathSpec) {
    let direct = resolve(cwd, raw);
    let bytes = raw.as_bytes();
    let has_hash = memchr::memchr(b'#', bytes).is_some();
    let has_range_colon = bytes
        .get(2..)
        .is_some_and(|rest| memchr::memchr(b':', rest).is_some())
        || (bytes.len() > 2 && bytes[0] == b':');
    if !has_hash && !has_range_colon {
        return (direct, PathSpec::Plain);
    }
    if policy.check(&direct).is_ok() && direct.exists() {
        return (direct, PathSpec::Plain);
    }
    if has_range_colon
        && let Some((prefix, suffix)) = raw.rsplit_once(':')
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
    if has_hash
        && let Some((prefix, sym)) = raw.rsplit_once('#')
        && !prefix.is_empty()
        && !sym.trim().is_empty()
        && !sym.contains(['/', '\\'])
    {
        return (
            resolve(cwd, prefix),
            PathSpec::Symbol(sym.trim().to_owned()),
        );
    }
    (direct, PathSpec::Plain)
}

fn meta_stamp(meta: &fs::Metadata) -> Option<FileStamp> {
    FileStamp::from_metadata(meta)
}

fn verified_non_racy_stamp(
    read_start: SystemTime,
    before: Option<FileStamp>,
    after: Option<FileStamp>,
) -> Option<FileStamp> {
    let st = before?;
    if after == Some(st) && SnapshotCache::is_non_racy_at(read_start, st.modified) {
        Some(st)
    } else {
        None
    }
}

fn validate_since_sha256(since_sha256: Option<&str>) -> Result<()> {
    if let Some(prefix) = since_sha256
        && !SnapshotCache::is_valid_prefix(prefix)
    {
        return Err(Failure::invalid(
            "since_sha256 must be 8-64 hexadecimal characters",
        ));
    }
    Ok(())
}

fn open_file_for_read(canon_path: &Path) -> Result<fs::File> {
    match fs::File::open(canon_path) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Failure::new(
            Code::NotFound,
            "File not found",
            "Check the path or list its parent directory.",
        )),
        Err(e) if changes::exclusive(&e) => Err(changes::exclusively_held()),
        Err(e) => Err(e.into()),
    }
}

fn lookup_fresh_snapshot(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Option<Arc<CachedSnapshot>> {
    let cache = cache_ctx.cache?;
    let meta = fs::metadata(canon_path).ok()?;
    let st = meta_stamp(&meta)?;
    cache.get_fresh_canonical(cache_ctx.owner, canon_path, st)
}

fn get_or_extract_outline(
    path: &Path,
    canon_path: &Path,
    sha256: &str,
    text: &str,
    cache: Option<&SnapshotCache>,
) -> Result<Arc<crate::outline::ParsedOutline>> {
    let lang_key = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(c) = cache
        && let Some(hit) = c.get_outline(canon_path, sha256, &lang_key)
    {
        return Ok(hit);
    }
    let parsed = Arc::new(crate::outline::extract(path, text)?);
    if let Some(c) = cache {
        c.insert_outline(canon_path, sha256, &lang_key, Arc::clone(&parsed));
    }
    Ok(parsed)
}

fn load_cached_or_read_text(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Result<(Arc<CachedSnapshot>, bool)> {
    if let Some(hit) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return Ok((hit, true));
    }
    let mut file = open_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let before_meta = file.metadata().ok();
    let before_stamp = before_meta.as_ref().and_then(meta_stamp);
    let cap = before_meta
        .as_ref()
        .map_or(0, |m| (m.len() as usize).min(changes::MAX_FILE + 1));
    let mut bytes = Vec::with_capacity(cap);
    std::io::Read::by_ref(&mut file)
        .take(changes::MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
    let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(bytes, None, stamp)?);
    Ok((snap, false))
}

fn read_file_outline(
    path: &Path,
    canon_path: &Path,
    limit: usize,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let (snap, from_cache) = load_cached_or_read_text(canon_path, cache_ctx)?;
    let text = changes::text(&snap.bytes)?;
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    if !from_cache && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }
    let mut kept = Vec::new();
    let mut truncated = parsed.truncated;
    for sym in &parsed.symbols {
        let cost = sym.signature.len() + sym.name.len() + 32;
        if kept.len() >= limit || (cost > *budget && !kept.is_empty()) {
            truncated = true;
            break;
        }
        *budget = budget.saturating_sub(cost);
        kept.push(sym.clone());
    }
    Ok(ReadEntry::Outline(OutlineFile {
        path: crate::policy::clean_path(path),
        sha256: snap.sha256.clone(),
        language: parsed.language.to_owned(),
        total_lines: snap.total_lines,
        symbols: kept,
        truncated,
    }))
}

fn strip_line_ending(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

fn format_line(line_no: usize, shown: String, raw: bool) -> String {
    if raw {
        shown
    } else {
        format!("{line_no}: {shown}")
    }
}

fn select_tail_lines<I>(ring: I, raw: bool, budget: usize) -> (Vec<String>, usize, bool)
where
    I: DoubleEndedIterator<Item = (usize, String, bool)> + ExactSizeIterator,
{
    let mut selected = Vec::with_capacity(ring.len());
    let mut used = 0usize;
    let mut long_lines_truncated = false;
    for (line_no, shown, was_trunc) in ring.rev() {
        let row = format_line(line_no, shown, raw);
        if used + row.len() + 32 > budget && !selected.is_empty() {
            break;
        }
        used += row.len() + 32;
        long_lines_truncated |= was_trunc;
        selected.push(row);
    }
    selected.reverse();
    (selected, used, long_lines_truncated)
}

struct SlicedLines {
    lines: Vec<String>,
    next: usize,
    long_lines_truncated: bool,
    formatted_budget_used: usize,
}

fn slice_snapshot_lines(
    snap: &CachedSnapshot,
    body_text: &str,
    slice: FileSliceOpts<'_>,
    budget: usize,
) -> Result<SlicedLines> {
    let total_lines = snap.total_lines;
    let mut lines: Vec<String> = Vec::new();
    let mut next = slice.offset;
    let mut long_lines_truncated = false;
    let mut formatted_budget_used = 0usize;

    if slice.tail {
        if total_lines > 0 && slice.limit > 0 {
            if total_lines == 1 && body_text.is_empty() {
                // BOM-only file: 1 empty line (matches non-tail behavior)
                let row = format_line(1, String::new(), slice.raw);
                formatted_budget_used += row.len() + 32;
                lines.push(row);
            } else {
                let start_line = total_lines.saturating_sub(slice.limit) + 1;
                let start_byte = snap
                    .line_offsets
                    .get(start_line - 1)
                    .copied()
                    .map(|v| v as usize)
                    .unwrap_or(0);
                let mut ring: Vec<(usize, String, bool)> =
                    Vec::with_capacity(slice.limit.min(total_lines));
                for (lineno, raw_line) in
                    (start_line..).zip(body_text[start_byte..].split_inclusive('\n'))
                {
                    let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                    ring.push((lineno, shown, was_trunc));
                }
                (lines, formatted_budget_used, long_lines_truncated) =
                    select_tail_lines(ring.into_iter(), slice.raw, budget);
            }
        }
        next = total_lines + 1;
    } else {
        if slice.offset > total_lines.max(1) {
            return Err(Failure::invalid(format!(
                "offset exceeds {total_lines} lines"
            )));
        }
        if total_lines > 0 && slice.limit > 0 {
            let start_byte = snap
                .line_offsets
                .get(slice.offset - 1)
                .copied()
                .map(|v| v as usize)
                .unwrap_or(body_text.len());
            let mut cur_line = slice.offset;
            if start_byte < body_text.len() || (total_lines == 1 && body_text.is_empty()) {
                let text_slice = &body_text[start_byte..];
                if text_slice.is_empty() {
                    // BOM-only file: 1 empty line
                    let row = format_line(cur_line, String::new(), slice.raw);
                    formatted_budget_used += row.len() + 32;
                    lines.push(row);
                    next = cur_line + 1;
                } else {
                    for raw_line in text_slice.split_inclusive('\n') {
                        if lines.len() >= slice.limit {
                            break;
                        }
                        let (shown, was_trunc) = truncate_chars(strip_line_ending(raw_line), 2000);
                        let row = format_line(cur_line, shown, slice.raw);
                        if formatted_budget_used + row.len() + 32 > budget && !lines.is_empty() {
                            break;
                        }
                        long_lines_truncated |= was_trunc;
                        formatted_budget_used += row.len() + 32;
                        lines.push(row);
                        next = cur_line + 1;
                        cur_line += 1;
                    }
                }
            }
        }
    }

    Ok(SlicedLines {
        lines,
        next,
        long_lines_truncated,
        formatted_budget_used,
    })
}

fn try_build_cached_diff(
    path: &Path,
    canon_path: &Path,
    snap: &CachedSnapshot,
    full_text: &str,
    prefix: &str,
    cache_ctx: CacheCtx<'_>,
    diff_cap: usize,
) -> Option<DiffFile> {
    let lower = prefix.trim().to_ascii_lowercase();
    let cache = cache_ctx.cache?;
    let (from_sha256, old_buf) = cache.get_prefix_canonical(cache_ctx.owner, canon_path, &lower)?;
    let old_str = std::str::from_utf8(&old_buf).ok()?;

    let diff_obj = similar::TextDiff::configure()
        .timeout(std::time::Duration::from_millis(100))
        .diff_lines(old_str, full_text);

    struct BoundedFmt {
        buf: String,
        cap: usize,
        exceeded: bool,
    }
    impl std::fmt::Write for BoundedFmt {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            if self.buf.len().saturating_add(s.len()) > self.cap {
                self.exceeded = true;
                return Err(std::fmt::Error);
            }
            self.buf.push_str(s);
            Ok(())
        }
    }
    let mut bounded = BoundedFmt {
        buf: String::new(),
        cap: diff_cap,
        exceeded: false,
    };
    use std::fmt::Write as _;
    let _ = write!(bounded, "{}", diff_obj.unified_diff().context_radius(3));
    if bounded.exceeded || bounded.buf.is_empty() {
        return None;
    }

    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    for change in diff_obj.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added_lines += 1,
            similar::ChangeTag::Delete => removed_lines += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    Some(DiffFile {
        path: crate::policy::clean_path(path),
        from_sha256,
        sha256: snap.sha256.clone(),
        total_lines: snap.total_lines,
        added_lines,
        removed_lines,
        diff: bounded.buf,
    })
}

/// Render a `ReadEntry` from a pre-analyzed `CachedSnapshot` in O(returned lines) time
/// using `line_offsets` (zero re-hashing, zero full-file rescan).
fn read_file_from_snapshot(
    path: &Path,
    canon_path: &Path,
    snap: Arc<CachedSnapshot>,
    already_cached: bool,
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let total_bytes = snap.bytes.len();
    let full_text = changes::text(&snap.bytes)?;
    let body_text = full_text.strip_prefix('\u{feff}').unwrap_or(full_text);
    let total_lines = snap.total_lines;
    let sha256 = &snap.sha256;

    if slice.metadata_only {
        *budget = budget.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::policy::clean_path(path),
            sha256: sha256.clone(),
            bytes: total_bytes,
            encoding: snap.encoding,
            line_endings: snap.line_endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = slice.since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            if !already_cached && let Some(c) = cache_ctx.cache {
                c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
            }
            *budget = budget.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                sha256: sha256.clone(),
                total_lines,
                unchanged: true,
            }));
        }
    }

    let sliced = slice_snapshot_lines(&snap, body_text, slice, *budget)?;

    if let Some(prefix) = slice.since_sha256 {
        let full_len: usize = sliced.lines.iter().map(|l| l.len() + 1).sum();
        let diff_cap = if full_len > 0 {
            (*budget).min(full_len.saturating_sub(1))
        } else {
            *budget
        };
        if let Some(diff_file) = try_build_cached_diff(
            path, canon_path, &snap, full_text, prefix, cache_ctx, diff_cap,
        ) {
            *budget = budget.saturating_sub(diff_file.diff.len() + 64);
            if !already_cached && let Some(c) = cache_ctx.cache {
                c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
            }
            return Ok(ReadEntry::Diff(diff_file));
        }
    }

    *budget = budget.saturating_sub(sliced.formatted_budget_used);
    if !already_cached && let Some(c) = cache_ctx.cache {
        c.insert_snapshot_canonical(cache_ctx.owner, canon_path, Arc::clone(&snap));
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        sha256: sha256.clone(),
        encoding: snap.encoding,
        line_endings: snap.line_endings.compact(),
        total_lines,
        text: sliced.lines.join("\n"),
        next_offset: (!slice.tail && sliced.next <= total_lines).then_some(sliced.next),
        long_lines_truncated: sliced.long_lines_truncated,
    }))
}

/// Fast single-pass in-memory reader for files <= 1 MiB.
fn read_file_from_bytes(
    path: &Path,
    canon_path: &Path,
    bytes: Vec<u8>,
    stamp: Option<FileStamp>,
    slice: FileSliceOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    if bytes.len() > changes::MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(bytes, None, stamp)?);
    read_file_from_snapshot(path, canon_path, snap, false, slice, cache_ctx, budget)
}

fn read_large_file_streaming(
    path: &Path,
    file: fs::File,
    meta_len: u64,
    slice: FileSliceOpts<'_>,
    image_opts: crate::image::Options,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    use std::collections::VecDeque;

    // Large-file (> 1 MiB) streaming path: peek magic bytes via BufReader::fill_buf() with zero seek.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    if !slice.metadata_only {
        let peek = reader.fill_buf()?;
        if is_likely_image(peek, false) {
            if budgets.image == 0 {
                return Err(batch_image_budget_reached());
            }
            let read_cap = if image_opts.original {
                8 * 1024 * 1024
            } else {
                32 * 1024 * 1024
            };
            let cap = (meta_len as usize).min(read_cap + 1);
            let mut raw_img = Vec::with_capacity(cap);
            reader.take(read_cap as u64 + 1).read_to_end(&mut raw_img)?;
            return load_image_with_budget(
                path.to_path_buf(),
                raw_img,
                image_opts,
                &mut budgets.image,
            );
        }
    }
    if meta_len > changes::MAX_FILE as u64 {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }

    let mut reader = reader.take(changes::MAX_FILE as u64 + 1);
    let mut hasher = Sha256::new();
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
    let mut next = slice.offset;
    let mut long_lines_truncated = false;
    let mut slice_budget_hit = false;
    let mut formatted_budget_used = 0usize;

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
        if memchr::memchr(b'\r', body.as_bytes()).is_some() {
            endings.lone_cr += body.bytes().filter(|&b| b == b'\r').count();
        }

        if slice.metadata_only {
            // Only collect byte count, SHA-256, encoding, line count, and line endings.
        } else if slice.tail {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            if tail_ring.len() == slice.limit {
                tail_ring.pop_front();
            }
            tail_ring.push_back((total_lines, shown, was_trunc));
        } else if !slice_budget_hit && total_lines >= slice.offset && lines.len() < slice.limit {
            let (shown, was_trunc) = truncate_chars(body, 2000);
            let row = format_line(total_lines, shown, slice.raw);
            if formatted_budget_used + row.len() + 32 > budgets.output && !lines.is_empty() {
                slice_budget_hit = true;
            } else {
                long_lines_truncated |= was_trunc;
                formatted_budget_used += row.len() + 32;
                lines.push(row);
                next = total_lines + 1;
            }
        }
    }

    let sha256 = format!("{:x}", hasher.finalize());

    if slice.metadata_only {
        budgets.output = budgets.output.saturating_sub(96);
        return Ok(ReadEntry::Metadata(MetadataFile {
            path: crate::policy::clean_path(path),
            sha256,
            bytes: total_bytes,
            encoding,
            line_endings: endings.compact(),
            total_lines,
            metadata_only: true,
        }));
    }

    if let Some(prefix) = slice.since_sha256 {
        let lower = prefix.trim().to_ascii_lowercase();
        if sha256.starts_with(&lower) {
            budgets.output = budgets.output.saturating_sub(96);
            return Ok(ReadEntry::Unchanged(UnchangedFile {
                path: crate::policy::clean_path(path),
                sha256,
                total_lines,
                unchanged: true,
            }));
        }
    }

    if slice.tail {
        let (selected, used, tail_trunc) =
            select_tail_lines(tail_ring.into_iter(), slice.raw, budgets.output);
        long_lines_truncated |= tail_trunc;
        budgets.output = budgets.output.saturating_sub(used);
        lines = selected;
        next = total_lines + 1;
    } else if slice.offset > total_lines.max(1) {
        return Err(Failure::invalid(format!(
            "offset exceeds {total_lines} lines"
        )));
    } else {
        budgets.output = budgets.output.saturating_sub(formatted_budget_used);
    }

    Ok(ReadEntry::Text(TextFile {
        path: crate::policy::clean_path(path),
        sha256,
        encoding,
        line_endings: endings.compact(),
        total_lines,
        text: lines.join("\n"),
        next_offset: (!slice.tail && next <= total_lines).then_some(next),
        long_lines_truncated,
    }))
}

fn read_file_streaming(
    path: &Path,
    canon_path: &Path,
    slice: FileSliceOpts<'_>,
    image_opts: crate::image::Options,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    validate_since_sha256(slice.since_sha256)?;

    // Warm snapshot cache hit: avoid opening, reading, UTF-8 scanning, and SHA-256 hashing.
    if let Some(snap) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return read_file_from_snapshot(
            path,
            canon_path,
            snap,
            true,
            slice,
            cache_ctx,
            &mut budgets.output,
        );
    }

    let mut file = open_file_for_read(canon_path)?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata()?;
    let mut meta_len = file_meta.len();
    let before_stamp = meta_stamp(&file_meta);

    // Fast path for files <= 1 MiB (99.9% of source files): single read + single SIMD/SHA-NI pass.
    if meta_len <= SnapshotCache::MAX_SINGLE_FILE as u64 {
        let mut buf = Vec::with_capacity(meta_len as usize);
        std::io::Read::by_ref(&mut file)
            .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() <= SnapshotCache::MAX_SINGLE_FILE {
            if !slice.metadata_only && is_likely_image(&buf, true) {
                return load_image_with_budget(
                    path.to_path_buf(),
                    buf,
                    image_opts,
                    &mut budgets.image,
                );
            }
            let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
            let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
            let store_ctx = if slice.metadata_only {
                cache_ctx.without_store()
            } else {
                cache_ctx
            };
            return read_file_from_bytes(
                path,
                canon_path,
                buf,
                stamp,
                slice,
                store_ctx,
                &mut budgets.output,
            );
        }
        // File grew concurrently past 1 MiB: reopen for streaming pass and refresh metadata.
        file = fs::File::open(canon_path)?;
        meta_len = file.metadata()?.len();
    }

    read_large_file_streaming(path, file, meta_len, slice, image_opts, budgets)
}

fn read_sorted_dir_entries(
    dir: &Path,
) -> std::io::Result<(Vec<(std::ffi::OsString, fs::DirEntry)>, bool)> {
    let mut entries: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(dir)?
        .take(4001)
        .map(|res| res.map(|e| (e.file_name(), e)))
        .collect::<std::io::Result<_>>()?;
    let capped = entries.len() > 4000;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok((entries, capped))
}

fn entry_file_bytes(entry: &fs::DirEntry, is_dir: bool) -> Option<u64> {
    (!is_dir)
        .then(|| entry.metadata().ok().map(|m| m.len()))
        .flatten()
}

struct DirWalk<'a> {
    base: &'a Path,
    policy: &'a Policy,
    no_denied: bool,
    cap: usize,
    out: Vec<(String, bool, Option<u64>)>,
    hit_cap: bool,
}

fn list_dir_recursive(
    walk: &mut DirWalk<'_>,
    dir: &Path,
    depth_left: usize,
) -> std::io::Result<()> {
    if walk.out.len() >= walk.cap {
        walk.hit_cap = true;
        return Ok(());
    }
    let (children, raw_capped) = read_sorted_dir_entries(dir)?;
    if raw_capped {
        walk.hit_cap = true;
    }
    for (fname, e) in children {
        if walk.out.len() >= walk.cap {
            walk.hit_cap = true;
            break;
        }
        let Ok(ft) = e.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let child_path = e.path();
        if !walk.no_denied && walk.policy.check(&child_path).is_err() {
            continue;
        }
        let is_dir = ft.is_dir();
        if is_dir && is_pruned_dir(fname.to_str().unwrap_or("")) {
            continue;
        }
        let rel = child_path
            .strip_prefix(walk.base)
            .unwrap_or(&child_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = entry_file_bytes(&e, is_dir);
        walk.out.push((rel, is_dir, bytes));
        if is_dir && depth_left > 1 {
            if walk.out.len() >= walk.cap {
                walk.hit_cap = true;
                break;
            }
            let _ = list_dir_recursive(walk, &child_path, depth_left - 1);
        }
    }
    Ok(())
}

fn read_directory(
    path: &Path,
    canon_path: &Path,
    depth: usize,
    offset: usize,
    limit: usize,
    policy: &Policy,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let no_denied = !policy.has_denied_descendant(canon_path);
    let skip = offset.saturating_sub(1);
    let mut entries = Vec::new();
    let truncated = if depth <= 1 {
        let (all, raw_capped) = read_sorted_dir_entries(canon_path)?;
        let mut visible_index = 0usize;
        let mut has_more = false;
        for (fname, e) in &all {
            let ft = e.file_type()?;
            if (!no_denied || ft.is_symlink()) && policy.check(&e.path()).is_err() {
                continue;
            }
            if visible_index < skip {
                visible_index += 1;
                continue;
            }
            if entries.len() >= limit {
                has_more = true;
                break;
            }
            let name = fname.to_string_lossy().into_owned();
            if name.len() + 64 > *budget {
                has_more = true;
                break;
            }
            *budget -= name.len() + 64;
            let is_dir = ft.is_dir();
            let bytes = entry_file_bytes(e, is_dir);
            entries.push(DirectoryEntry {
                name,
                directory: is_dir,
                bytes,
            });
            visible_index += 1;
        }
        has_more || raw_capped
    } else {
        let mut walk = DirWalk {
            base: canon_path,
            policy,
            no_denied,
            cap: 4001,
            out: Vec::new(),
            hit_cap: false,
        };
        list_dir_recursive(&mut walk, canon_path, depth)?;
        for (name, is_dir, bytes) in walk.out.iter().skip(skip).take(limit) {
            if name.len() + 64 > *budget {
                break;
            }
            *budget -= name.len() + 64;
            entries.push(DirectoryEntry {
                name: name.clone(),
                directory: *is_dir,
                bytes: *bytes,
            });
        }
        walk.hit_cap || skip + entries.len() < walk.out.len()
    };
    Ok(ReadEntry::Directory(Directory {
        path: crate::policy::clean_path(path),
        entries,
        truncated,
    }))
}

struct ReadOpts<'a> {
    offset: Option<usize>,
    limit: Option<usize>,
    tail: bool,
    depth: Option<usize>,
    since_sha256: Option<&'a str>,
    outline: bool,
    symbol: Option<&'a str>,
    max_image_dim: Option<u32>,
    original_image: bool,
    metadata_only: bool,
    raw: bool,
}

impl<'a> ReadOpts<'a> {
    fn from_read(a: &'a ReadArgs) -> Self {
        Self {
            offset: a.offset.map(|n| n.get() as usize),
            limit: a.limit.map(|n| n.get() as usize),
            tail: a.tail,
            depth: a.depth.map(|n| n.get() as usize),
            since_sha256: a.since_sha256.as_deref(),
            outline: a.outline,
            symbol: a.symbol.as_deref(),
            max_image_dim: a.max_image_dim.map(|n| n.get() as u32),
            original_image: a.original_image,
            metadata_only: a.metadata_only,
            raw: a.raw,
        }
    }

    fn from_read_many(a: &'a ReadManyArgs) -> Self {
        Self {
            offset: a.offset.map(|n| n.get() as usize),
            limit: a.limit.map(|n| n.get() as usize),
            tail: a.tail,
            depth: a.depth.map(|n| n.get() as usize),
            since_sha256: a.since_sha256.as_deref(),
            outline: a.outline,
            symbol: a.symbol.as_deref(),
            max_image_dim: a.max_image_dim.map(|n| n.get() as u32),
            original_image: a.original_image,
            metadata_only: a.metadata_only,
            raw: a.raw,
        }
    }

    fn defaults(&self) -> ReadDefaults {
        ReadDefaults {
            offset: self.offset.unwrap_or(1),
            limit: self.limit.unwrap_or(200),
            depth: self.depth.unwrap_or(1),
            image_opts: crate::image::Options {
                max_dim: self.max_image_dim.unwrap_or(crate::image::DEFAULT_MAX_DIM),
                original: self.original_image,
            },
        }
    }
}

fn resolve_range(
    inline_range: Option<(usize, Option<usize>)>,
    defaults: ReadDefaults,
    opts: &ReadOpts<'_>,
) -> (usize, usize, bool) {
    (
        inline_range.map(|(s, _)| s).unwrap_or(defaults.offset),
        inline_range.and_then(|(_, l)| l).unwrap_or(defaults.limit),
        opts.tail && opts.offset.is_none() && inline_range.is_none(),
    )
}

fn read_file_symbol(
    path: &Path,
    canon_path: &Path,
    sym: &str,
    opts: &ReadOpts<'_>,
    cache_ctx: CacheCtx<'_>,
    budget: &mut usize,
) -> Result<ReadEntry> {
    validate_since_sha256(opts.since_sha256)?;
    let (snap, from_cache) = load_cached_or_read_text(canon_path, cache_ctx)?;
    let text = changes::text(&snap.bytes)?;
    let parsed = get_or_extract_outline(path, canon_path, &snap.sha256, text, cache_ctx.cache)?;
    let (s, e) = crate::outline::resolve_symbol_in(path, text, &parsed, sym)?;
    let slice = FileSliceOpts {
        offset: s,
        limit: (e - s + 1).min(2000),
        tail: false,
        metadata_only: false,
        raw: opts.raw,
        since_sha256: opts.since_sha256,
    };
    read_file_from_snapshot(path, canon_path, snap, from_cache, slice, cache_ctx, budget)
}

fn read_single(
    cwd: &Path,
    name: &str,
    opts: &ReadOpts<'_>,
    policy: &Policy,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
    prefetched: Option<PrefetchedSnapshot>,
) -> (PathBuf, Result<ReadEntry>) {
    let defaults = opts.defaults();
    let (path, spec) = split_path_spec(cwd, name, policy);
    let (inline_range, inline_symbol) = match spec {
        PathSpec::Plain => (None, None),
        PathSpec::Range(s, l) => (Some((s, l)), None),
        PathSpec::Symbol(sym) => (None, Some(sym)),
    };
    let requested_symbol = inline_symbol.as_deref().or(opts.symbol);
    let entry = (|| -> Result<ReadEntry> {
        let min_budget = if opts.metadata_only { 96 } else { 512 };
        if let Some((canon_path, snap, already_cached)) = prefetched {
            if budgets.output < min_budget {
                return Err(batch_output_budget_reached());
            }
            let (offset, limit, tail) = resolve_range(inline_range, defaults, opts);
            let slice = FileSliceOpts {
                offset,
                limit,
                tail,
                metadata_only: false,
                raw: opts.raw,
                since_sha256: opts.since_sha256,
            };
            return read_file_from_snapshot(
                &path,
                &canon_path,
                snap,
                already_cached,
                slice,
                cache_ctx,
                &mut budgets.output,
            );
        }
        let canon_path = policy.check_canonical(&path)?;
        if budgets.output < min_budget {
            return Err(batch_output_budget_reached());
        }
        if canon_path.is_dir() {
            let (offset, limit, _) = resolve_range(inline_range, defaults, opts);
            return read_directory(
                &path,
                &canon_path,
                defaults.depth,
                offset,
                limit,
                policy,
                &mut budgets.output,
            );
        }
        if opts.metadata_only {
            return read_file_streaming(
                &path,
                &canon_path,
                FileSliceOpts::metadata(),
                defaults.image_opts,
                cache_ctx,
                budgets,
            );
        }
        if opts.outline && requested_symbol.is_none() {
            return read_file_outline(
                &path,
                &canon_path,
                defaults.limit,
                cache_ctx,
                &mut budgets.output,
            );
        }
        if let Some(sym) = requested_symbol {
            return read_file_symbol(
                &path,
                &canon_path,
                sym,
                opts,
                cache_ctx,
                &mut budgets.output,
            );
        }
        let (offset, limit, tail) = resolve_range(inline_range, defaults, opts);
        let slice = FileSliceOpts {
            offset,
            limit,
            tail,
            metadata_only: false,
            raw: opts.raw,
            since_sha256: opts.since_sha256,
        };
        read_file_streaming(
            &path,
            &canon_path,
            slice,
            defaults.image_opts,
            cache_ctx,
            budgets,
        )
    })();
    (path, entry)
}

/// Best-effort parallel prefetch for a small regular text file (`<= MAX_SINGLE_FILE`).
/// Returns `None` for directories, images, large files, or errors so the sequential path handles them identically.
fn prefetch_small_text(
    cwd: &Path,
    name: &str,
    opts: &ReadOpts<'_>,
    policy: &Policy,
    cache_ctx: CacheCtx<'_>,
) -> Option<PrefetchedSnapshot> {
    if opts.outline || opts.symbol.is_some() {
        return None;
    }
    let (path, spec) = split_path_spec(cwd, name, policy);
    if matches!(spec, PathSpec::Symbol(_)) {
        return None;
    }
    let canon_path = policy.check_canonical(&path).ok()?;
    if canon_path.is_dir() {
        return None;
    }
    let meta = fs::metadata(&canon_path).ok()?;
    let stamp = meta_stamp(&meta);
    if let (Some(c), Some(st)) = (cache_ctx.cache, stamp)
        && let Some(hit) = c.get_fresh_canonical(cache_ctx.owner, &canon_path, st)
    {
        return Some((canon_path, hit, true));
    }
    if meta.len() > SnapshotCache::MAX_SINGLE_FILE as u64 {
        return None;
    }
    let mut file = fs::File::open(&canon_path).ok()?;
    let read_start = SystemTime::now();
    let file_meta = file.metadata().ok()?;
    if file_meta.len() > SnapshotCache::MAX_SINGLE_FILE as u64 {
        return None;
    }
    let before_stamp = meta_stamp(&file_meta);
    let mut buf = Vec::with_capacity(file_meta.len() as usize);
    std::io::Read::by_ref(&mut file)
        .take(SnapshotCache::MAX_SINGLE_FILE as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > SnapshotCache::MAX_SINGLE_FILE || is_likely_image(&buf, true) {
        return None;
    }
    let after_stamp = file.metadata().ok().and_then(|m| meta_stamp(&m));
    let stamp = verified_non_racy_stamp(read_start, before_stamp, after_stamp);
    let snap = Arc::new(CachedSnapshot::from_utf8_bytes(buf, None, stamp).ok()?);
    Some((canon_path, snap, false))
}

fn validate_opts(cwd: &Path, requested: &[&str], a: &ReadOpts<'_>, policy: &Policy) -> Result<()> {
    if a.metadata_only
        && (a.since_sha256.is_some()
            || a.outline
            || a.symbol.is_some()
            || requested
                .iter()
                .any(|raw| matches!(split_path_spec(cwd, raw, policy).1, PathSpec::Symbol(_))))
    {
        return Err(Failure::invalid(
            "`metadata_only: true` cannot be combined with `since_sha256`, `outline`, or `symbol`/`#Symbol`",
        ));
    }
    validate_since_sha256(a.since_sha256)
}

/// Project a `ReadEntry` for wire output: relativize `path` to `cwd` (POSIX `/` separators
/// when inside `cwd`, clean absolute path outside) and format `sha256` / `from_sha256` as 16-hex.
fn project_wire_entry(entry: &mut ReadEntry, wire_cwd: &WireCwd, orig_path: &Path) {
    let wire_p = wire_path_pre(wire_cwd, orig_path);
    match entry {
        ReadEntry::Metadata(m) => {
            m.path = wire_p;
            m.sha256 = changes::wire_hash(&m.sha256).to_owned();
        }
        ReadEntry::Unchanged(u) => {
            u.path = wire_p;
            u.sha256 = changes::wire_hash(&u.sha256).to_owned();
        }
        ReadEntry::Diff(d) => {
            d.path = wire_p;
            d.from_sha256 = changes::wire_hash(&d.from_sha256).to_owned();
            d.sha256 = changes::wire_hash(&d.sha256).to_owned();
        }
        ReadEntry::Outline(o) => {
            o.path = wire_p;
            o.sha256 = changes::wire_hash(&o.sha256).to_owned();
        }
        ReadEntry::Text(t) => {
            t.path = wire_p;
            t.sha256 = changes::wire_hash(&t.sha256).to_owned();
        }
        ReadEntry::Directory(d) => {
            d.path = wire_p;
        }
        ReadEntry::Image(i) => {
            i.path = wire_p;
            i.sha256 = changes::wire_hash(&i.sha256).to_owned();
        }
        ReadEntry::Error(e) => {
            e.path = wire_p;
        }
    }
}

fn push_resolved(
    files: &mut Vec<ReadEntry>,
    wire_cwd: &WireCwd,
    path: PathBuf,
    entry: Result<ReadEntry>,
) {
    let mut resolved_entry = entry.unwrap_or_else(|error| {
        ReadEntry::Error(PathFailure {
            path: crate::policy::clean_path(&path),
            error,
        })
    });
    project_wire_entry(&mut resolved_entry, wire_cwd, &path);
    files.push(resolved_entry);
}

pub fn read_one(cwd: &Path, a: &ReadArgs, policy: &Policy) -> Result<ReadEntry> {
    read_one_with_cache(cwd, a, policy, "", None)
}

pub fn read_one_with_cache(
    cwd: &Path,
    a: &ReadArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadEntry> {
    let opts = ReadOpts::from_read(a);
    let requested = [a.path.as_str()];
    validate_opts(cwd, &requested, &opts, policy)?;
    let wire_cwd = WireCwd::new(cwd);
    let cache_ctx = CacheCtx { owner, cache };
    let mut budgets = ReadBudgets::new();
    let (path, res) = read_single(cwd, &a.path, &opts, policy, cache_ctx, &mut budgets, None);
    let mut entry = res?;
    project_wire_entry(&mut entry, &wire_cwd, &path);
    Ok(entry)
}

fn read_many_metadata_parallel(
    cwd: &Path,
    requested: &[&str],
    opts: &ReadOpts<'_>,
    policy: &Policy,
    cache_ctx: CacheCtx<'_>,
    wire_cwd: &WireCwd,
    budgets: &mut ReadBudgets,
) -> ReadBatch {
    enum MetaWork {
        Done(PathBuf, Result<ReadEntry>),
        Dir(PathBuf, PathBuf, Option<(usize, Option<usize>)>),
    }
    let defaults = opts.defaults();
    let workers = requested.len().min(4);
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<std::sync::Mutex<Option<MetaWork>>> = (0..requested.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    if i >= requested.len() {
                        break;
                    }
                    let (path, spec) = split_path_spec(cwd, requested[i], policy);
                    let inline_range = match spec {
                        PathSpec::Range(s, l) => Some((s, l)),
                        _ => None,
                    };
                    let item = match policy.check_canonical(&path) {
                        Ok(canon_path) if canon_path.is_dir() => {
                            MetaWork::Dir(path, canon_path, inline_range)
                        }
                        Ok(canon_path) => {
                            let mut local_budgets = ReadBudgets {
                                output: usize::MAX,
                                image: MAX_BATCH_IMAGE_BYTES,
                            };
                            let res = read_file_streaming(
                                &path,
                                &canon_path,
                                FileSliceOpts::metadata(),
                                defaults.image_opts,
                                cache_ctx,
                                &mut local_budgets,
                            );
                            MetaWork::Done(path, res)
                        }
                        Err(e) => MetaWork::Done(path, Err(e)),
                    };
                    *slots[i].lock().expect("slot") = Some(item);
                }
            });
        }
    });
    let mut files = Vec::with_capacity(requested.len());
    for slot in slots {
        match slot.into_inner().expect("slot").expect("filled") {
            MetaWork::Done(path, res) => {
                if budgets.output < 96 {
                    push_resolved(
                        &mut files,
                        wire_cwd,
                        path,
                        Err(batch_output_budget_reached()),
                    );
                } else {
                    if res.is_ok() {
                        budgets.output = budgets.output.saturating_sub(96);
                    }
                    push_resolved(&mut files, wire_cwd, path, res);
                }
            }
            MetaWork::Dir(path, canon_path, inline_range) => {
                let res = if budgets.output < 96 {
                    Err(batch_output_budget_reached())
                } else {
                    let (offset, limit, _) = resolve_range(inline_range, defaults, opts);
                    read_directory(
                        &path,
                        &canon_path,
                        defaults.depth,
                        offset,
                        limit,
                        policy,
                        &mut budgets.output,
                    )
                };
                push_resolved(&mut files, wire_cwd, path, res);
            }
        }
    }
    ReadBatch { files }
}

fn read_many_prefetched(
    cwd: &Path,
    requested: &[&str],
    opts: &ReadOpts<'_>,
    policy: &Policy,
    cache_ctx: CacheCtx<'_>,
    wire_cwd: &WireCwd,
    budgets: &mut ReadBudgets,
) -> ReadBatch {
    let mut files = Vec::with_capacity(requested.len());
    for chunk in requested.chunks(4) {
        let prefetched: Vec<Option<PrefetchedSnapshot>> = if budgets.output >= 512
            && chunk.len() >= 2
            && !opts.outline
            && opts.symbol.is_none()
        {
            std::thread::scope(|s| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|&name| {
                        s.spawn(move || prefetch_small_text(cwd, name, opts, policy, cache_ctx))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().ok().flatten())
                    .collect()
            })
        } else {
            vec![None; chunk.len()]
        };
        for (&name, pre) in chunk.iter().zip(prefetched) {
            let (path, entry) = read_single(cwd, name, opts, policy, cache_ctx, budgets, pre);
            push_resolved(&mut files, wire_cwd, path, entry);
        }
    }
    ReadBatch { files }
}

pub fn read_many(cwd: &Path, a: &ReadManyArgs, policy: &Policy) -> Result<ReadBatch> {
    read_many_with_cache(cwd, a, policy, "", None)
}

pub fn read_many_with_cache(
    cwd: &Path,
    a: &ReadManyArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadBatch> {
    let opts = ReadOpts::from_read_many(a);
    let requested: Vec<&str> = a.paths.iter().map(String::as_str).collect();
    if requested.is_empty() {
        return Err(Failure::invalid("Provide at least one path in `paths`"));
    }
    let max_paths = if opts.metadata_only { 100 } else { 20 };
    if requested.len() > max_paths {
        return Err(Failure::invalid(format!(
            "At most {max_paths} paths may be read per call{}",
            if opts.metadata_only {
                ""
            } else {
                " (up to 100 with metadata_only: true)"
            }
        )));
    }
    validate_opts(cwd, &requested, &opts, policy)?;
    let wire_cwd = WireCwd::new(cwd);
    let cache_ctx = CacheCtx { owner, cache };
    let mut budgets = ReadBudgets::new();

    if opts.metadata_only && requested.len() >= 4 {
        return Ok(read_many_metadata_parallel(
            cwd,
            &requested,
            &opts,
            policy,
            cache_ctx,
            &wire_cwd,
            &mut budgets,
        ));
    }

    if !opts.metadata_only && requested.len() >= 4 {
        return Ok(read_many_prefetched(
            cwd,
            &requested,
            &opts,
            policy,
            cache_ctx,
            &wire_cwd,
            &mut budgets,
        ));
    }

    let mut files = Vec::with_capacity(requested.len());
    for name in requested {
        let (path, entry) = read_single(cwd, name, &opts, policy, cache_ctx, &mut budgets, None);
        push_resolved(&mut files, &wire_cwd, path, entry);
    }
    Ok(ReadBatch { files })
}

#[cfg(all(test, windows))]
mod rel_posix_tests {
    use super::super::{WireCwd, rel_posix_pre};
    use std::path::Path;

    fn rel_posix(cwd: &Path, path: &Path) -> Option<String> {
        let wire_cwd = WireCwd::new(cwd);
        rel_posix_pre(&wire_cwd, path)
    }

    #[test]
    fn handles_windows_verbatim_long_and_unc_prefixes() {
        let deep = format!(r"\\?\C:\ws\{}\leaf.txt", "a".repeat(260));
        assert_eq!(
            rel_posix(Path::new(r"\\?\C:\ws"), Path::new(&deep)).as_deref(),
            Some(format!("{}/leaf.txt", "a".repeat(260)).as_str())
        );
        assert_eq!(
            rel_posix(
                Path::new(r"C:\ws"),
                Path::new(r"\\?\C:\ws\sub\trail. \f.txt")
            )
            .as_deref(),
            Some("sub/trail. /f.txt")
        );
        assert_eq!(
            rel_posix(
                Path::new(r"\\?\UNC\server\share\dir"),
                Path::new("//server/share/dir/a/b.txt")
            )
            .as_deref(),
            Some("a/b.txt")
        );
    }
}
