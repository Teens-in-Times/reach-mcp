//! File, directory, outline, multi-range, and media `Read` dispatcher and `path:range/#Sym` parser.

mod dir;
mod formatter;
mod stream;
mod views;

use super::{
    AudioFile, BinaryChunk, BlobFile, CachedSnapshot, FileStamp, MediaMeta, ReadEntry,
    SnapshotCache, WireCwd, resolve, wire_path_pre,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    media::{
        DEFAULT_CHUNK_BYTES, MAX_INLINE_AUDIO_BYTES, MAX_INLINE_BLOB_BYTES, MediaKind,
        maybe_stream_sha256, read_chunk_base64, read_inline_base64, sniff_magic,
        sniff_media_or_binary,
    },
    operation::ReadArgs,
    policy::Policy,
};
use dir::{read_directory, read_directory_outline};
use regex::RegexBuilder;
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use stream::{read_file_from_snapshot, read_file_streaming};
use views::{read_file_multi_range, read_file_outline, read_file_symbol};

pub(super) fn batch_image_budget_reached() -> Failure {
    Failure::new(
        Code::CapacityExceeded,
        "Image byte budget (8 MiB) reached",
        "Lower max_image_dim or read a smaller image.",
    )
}

pub(super) fn meta_stamp(meta: &fs::Metadata) -> Option<FileStamp> {
    FileStamp::from_metadata(meta)
}

pub(super) fn verified_non_racy_stamp(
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

pub(super) fn open_file_for_read(canon_path: &Path) -> Result<fs::File> {
    match changes::open_regular_read(canon_path, true) {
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

pub(super) fn lookup_fresh_snapshot(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Option<Arc<CachedSnapshot>> {
    let cache = cache_ctx.cache?;
    let meta = fs::metadata(canon_path).ok()?;
    let st = meta_stamp(&meta)?;
    cache.get_fresh_canonical(cache_ctx.owner, canon_path, st)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_read(
    path: &Path,
    canon_path: &Path,
    a: &ReadArgs,
    opts: &ReadOpts<'_>,
    spec: &PathSpec,
    outline_matcher: Option<&regex::Regex>,
    policy: &Policy,
    wire_cwd: &WireCwd,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    let defaults = opts.defaults();
    let inline_symbol = match spec {
        PathSpec::Symbol(sym) => Some(sym.as_str()),
        PathSpec::Plain
        | PathSpec::Range(_, _)
        | PathSpec::MultiRange(_)
        | PathSpec::InvalidMultiRange(_)
        | PathSpec::Tail(_) => None,
    };
    let requested_symbol = inline_symbol.or(opts.symbol);
    let want_binary = a.binary;

    if canon_path.is_dir() {
        if want_binary || a.emit_blob {
            return Err(Failure::invalid(
                "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be used on a directory",
            ));
        }
        if matches!(spec, PathSpec::MultiRange(_)) {
            return Err(Failure::invalid(
                "Multi-range line spec cannot be used on a directory",
            ));
        }
        if opts.outline {
            let outline_depth = opts.depth.unwrap_or(3);
            return read_directory_outline(
                path,
                canon_path,
                outline_depth,
                outline_matcher,
                policy,
                wire_cwd,
            );
        }
        let (offset, limit, _) = resolve_range(spec, defaults, opts);
        return read_directory(
            path,
            canon_path,
            defaults.depth,
            offset,
            limit,
            policy,
            &mut budgets.output,
        );
    }

    if (want_binary || a.emit_blob)
        && (opts.metadata_only
            || opts.outline
            || opts.diff
            || requested_symbol.is_some()
            || matches!(spec, PathSpec::Tail(_) | PathSpec::MultiRange(_)))
    {
        return Err(Failure::invalid(
            "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be combined with `metadata_only`, `outline`, `diff`, `symbol`, `tail`, or multi-range specs",
        ));
    }
    if want_binary && a.emit_blob {
        return Err(Failure::invalid(
            "`binary`/`encoding: \"base64\"` and `emit_blob` are mutually exclusive",
        ));
    }
    if want_binary {
        return read_binary_chunk(
            path,
            canon_path,
            a.byte_offset,
            a.max_bytes.map(|n| n.get() as usize),
        );
    }
    if a.emit_blob {
        return read_inline_blob(path, canon_path);
    }
    if opts.metadata_only {
        return read_file_streaming(
            path,
            canon_path,
            FileSliceOpts::metadata(),
            defaults.image_opts,
            cache_ctx,
            budgets,
        );
    }
    if opts.outline && requested_symbol.is_none() {
        return read_file_outline(
            path,
            canon_path,
            defaults.limit,
            outline_matcher,
            cache_ctx,
            &mut budgets.output,
        );
    }

    if let PathSpec::MultiRange(ranges) = spec {
        return read_file_multi_range(
            path,
            canon_path,
            ranges,
            opts,
            defaults.image_opts,
            cache_ctx,
            budgets,
        );
    }

    let auto_since = if opts.diff && opts.since_sha256.is_none() {
        cache_ctx
            .cache
            .and_then(|c| c.latest_sha256_canonical(cache_ctx.owner, canon_path))
    } else {
        None
    };
    let auto_diff = opts.diff && opts.since_sha256.is_none();
    let effective_since = opts.since_sha256.or(auto_since.as_deref());

    if let Some(sym) = requested_symbol {
        let sym_opts = ReadOpts {
            since_sha256: effective_since,
            offset: opts.offset,
            limit: opts.limit,
            tail: opts.tail,
            depth: opts.depth,
            diff: opts.diff,
            outline: opts.outline,
            symbol_match: opts.symbol_match,
            symbol: opts.symbol,
            max_image_dim: opts.max_image_dim,
            original_image: opts.original_image,
            metadata_only: opts.metadata_only,
            raw: opts.raw,
        };
        return read_file_symbol(
            path,
            canon_path,
            sym,
            &sym_opts,
            auto_diff,
            cache_ctx,
            &mut budgets.output,
        );
    }

    let (offset, limit, tail) = resolve_range(spec, defaults, opts);
    let auto_full_medium = opts.limit.is_none()
        && opts.offset.is_none()
        && opts.tail.is_none()
        && matches!(spec, PathSpec::Plain)
        && !opts.raw
        && !opts.metadata_only;
    if auto_full_medium && is_auto_full_json_path(path) {
        budgets.output = budgets.output.max(RAW_OUTPUT_BUDGET);
    }
    let slice = FileSliceOpts {
        offset,
        limit,
        tail,
        metadata_only: false,
        raw: opts.raw,
        since_sha256: effective_since,
        auto_diff,
        auto_full_medium,
    };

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
    read_file_streaming(
        path,
        canon_path,
        slice,
        defaults.image_opts,
        cache_ctx,
        budgets,
    )
}

#[cfg(test)]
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
    let (path, spec) = split_path_spec(cwd, &a.path, policy);
    let wire_cwd = WireCwd::new(cwd);
    let cache_ctx = CacheCtx { owner, cache };
    let mut budgets = ReadBudgets::new(opts.raw);

    // Check path policy before option validation so denied paths never leak existence or
    // path-spec parsing differences through `InvalidArguments` vs `PermissionDenied`.
    let res = policy
        .check_canonical(&path)
        .and_then(|canon_path| {
            let outline_matcher = validate_opts(&opts, &spec)?;
            dispatch_read(
                &path,
                &canon_path,
                a,
                &opts,
                &spec,
                outline_matcher.as_ref(),
                policy,
                &wire_cwd,
                cache_ctx,
                &mut budgets,
            )
        })
        .map_err(|mut err| {
            if err.code == Code::NotFound && err.message == "File not found" {
                let clean_target = crate::util::clean_path(&path);
                let clean_cwd = crate::util::clean_path(cwd);
                err.message = format!(
                    "File not found: {} (cwd={})",
                    clean_target.display(),
                    clean_cwd.display()
                );
                if let Some(existing) =
                    detect_double_prefix_existing(&clean_cwd, &clean_target, policy)
                {
                    err.recovery = format!(
                        "Did you double-prefix the path? Existing path: {existing} (note: tools.glob() returns cwd-relative paths)."
                    );
                }
            }
            err
        });

    let mut entry = res?;
    project_wire_entry(&mut entry, &wire_cwd, &path);
    Ok(entry)
}

/// Detect accidental double-prefixed relative paths (e.g. `crates/a/crates/a/Cargo.toml` caused
/// by joining `dir + m.path` on `tools.glob({ path: dir })` results) and verify the deduplicated
/// candidate passes `Policy::check_canonical` BEFORE testing existence (zero policy oracle).
fn detect_double_prefix_existing(
    clean_cwd: &Path,
    clean_target: &Path,
    policy: &Policy,
) -> Option<String> {
    use std::path::{Component, PathBuf};

    let (base, rel) = match clean_target.strip_prefix(clean_cwd) {
        Ok(r) => (clean_cwd.to_path_buf(), r),
        Err(_) => return None,
    };
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os),
            _ => None,
        })
        .collect();
    if comps.len() < 2 {
        return None;
    }

    let eq_seg = |a: &std::ffi::OsStr, b: &std::ffi::OsStr| -> bool {
        if cfg!(windows) {
            a.to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy())
        } else {
            a == b
        }
    };

    // Try longest contiguous repeated prefix slice first (e.g. `crates/reach-connect` repeated).
    let max_k = comps.len() / 2;
    for k in (1..=max_k).rev() {
        for i in 0..=(comps.len() - 2 * k) {
            let repeated = (0..k).all(|off| eq_seg(comps[i + off], comps[i + k + off]));
            if !repeated {
                continue;
            }
            let mut dedup_rel = PathBuf::new();
            for (idx, seg) in comps.iter().enumerate() {
                if idx < i + k || idx >= i + 2 * k {
                    dedup_rel.push(seg);
                }
            }
            let candidate = base.join(&dedup_rel);
            if let Ok(canon) = policy.check_canonical(&candidate)
                && canon.exists()
            {
                let display = dedup_rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                return Some(display);
            }
        }
    }
    None
}

pub(super) const MAX_SINGLE_IMAGE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_OUTPUT_BUDGET: usize = 48_000;
const RAW_OUTPUT_BUDGET: usize = 512 * 1024;

pub(super) const AUTO_FULL_MAX_LINES: usize = 800;
pub(super) const AUTO_FULL_MAX_BYTES: usize = 16_384;
/// Pretty-printed `.json` files frequently exceed `AUTO_FULL_MAX_LINES` / `AUTO_FULL_MAX_BYTES`
/// while remaining small enough to read whole; truncating JSON mid-object breaks `.json()` parsing.
pub(super) const AUTO_FULL_JSON_MAX_BYTES: usize = 256 * 1024;
const MAX_MULTI_RANGE_SEGMENTS: usize = 64;

fn is_auto_full_json_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

pub(super) fn should_auto_full_read(path: &Path, total_lines: usize, total_bytes: usize) -> bool {
    if is_auto_full_json_path(path) {
        total_bytes <= AUTO_FULL_JSON_MAX_BYTES
    } else {
        total_lines <= AUTO_FULL_MAX_LINES && total_bytes <= AUTO_FULL_MAX_BYTES
    }
}
const MAX_OUTLINE_REGEX_SIZE: usize = 2 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    /// Sorted and merged 1-based inclusive `(start_line, end_line)` intervals
    /// (`end_line == usize::MAX` represents open-ended `start-` to EOF).
    MultiRange(Vec<(usize, usize)>),
    /// Malformed comma-separated range suffix validated after path policy check.
    InvalidMultiRange(String),
    Tail(usize),
    Symbol(String),
}

#[derive(Clone, Copy)]
pub(super) struct FileSliceOpts<'a> {
    pub(super) offset: usize,
    pub(super) limit: usize,
    pub(super) tail: bool,
    pub(super) metadata_only: bool,
    pub(super) raw: bool,
    pub(super) since_sha256: Option<&'a str>,
    pub(super) auto_diff: bool,
    pub(super) auto_full_medium: bool,
}

impl FileSliceOpts<'_> {
    pub(super) fn metadata() -> Self {
        Self {
            offset: 1,
            limit: 1,
            tail: false,
            metadata_only: true,
            raw: false,
            since_sha256: None,
            auto_diff: false,
            auto_full_medium: false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct CacheCtx<'a> {
    pub(super) owner: &'a str,
    pub(super) cache: Option<&'a SnapshotCache>,
}

impl CacheCtx<'_> {
    pub(super) fn without_store(self) -> Self {
        Self {
            owner: self.owner,
            cache: None,
        }
    }
}

pub(super) struct ReadBudgets {
    pub(super) output: usize,
    pub(super) image: usize,
}

impl ReadBudgets {
    pub(super) fn new(raw: bool) -> Self {
        Self {
            output: if raw {
                RAW_OUTPUT_BUDGET
            } else {
                DEFAULT_OUTPUT_BUDGET
            },
            image: MAX_SINGLE_IMAGE_BYTES,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReadDefaults {
    pub(super) offset: usize,
    pub(super) limit: usize,
    pub(super) depth: usize,
    pub(super) image_opts: crate::image::Options,
}

pub(super) struct ReadOpts<'a> {
    pub(super) offset: Option<usize>,
    pub(super) limit: Option<usize>,
    pub(super) tail: Option<bool>,
    pub(super) depth: Option<usize>,
    pub(super) diff: bool,
    pub(super) since_sha256: Option<&'a str>,
    pub(super) outline: bool,
    pub(super) symbol_match: Option<&'a str>,
    pub(super) symbol: Option<&'a str>,
    pub(super) max_image_dim: Option<u32>,
    pub(super) original_image: bool,
    pub(super) metadata_only: bool,
    pub(super) raw: bool,
}

impl<'a> ReadOpts<'a> {
    pub(super) fn from_read(a: &'a ReadArgs) -> Self {
        Self {
            offset: a.offset.map(|n| n.get() as usize),
            limit: a.limit.map(|n| n.get() as usize),
            tail: a.tail,
            depth: a.depth.map(|n| n.get() as usize),
            diff: a.diff,
            since_sha256: a.since_sha256.as_deref(),
            outline: a.outline,
            symbol_match: a.symbol_match.as_deref(),
            symbol: a.symbol.as_deref(),
            max_image_dim: a.max_image_dim.map(|n| n.get() as u32),
            original_image: a.original_image,
            metadata_only: a.metadata_only,
            raw: a.raw,
        }
    }

    pub(super) fn defaults(&self) -> ReadDefaults {
        ReadDefaults {
            offset: self.offset.unwrap_or(1),
            limit: self
                .limit
                .unwrap_or(if self.raw { usize::MAX } else { 200 }),
            depth: self.depth.unwrap_or(1),
            image_opts: crate::image::Options {
                max_dim: self.max_image_dim.unwrap_or(crate::image::DEFAULT_MAX_DIM),
                original: self.original_image,
            },
        }
    }
}

pub(super) fn compile_outline_matcher(pattern: Option<&str>) -> Result<Option<regex::Regex>> {
    let Some(pat) = pattern else {
        return Ok(None);
    };
    let case_insensitive = !pat.bytes().any(|b| b.is_ascii_uppercase());
    let re = RegexBuilder::new(pat)
        .case_insensitive(case_insensitive)
        .size_limit(MAX_OUTLINE_REGEX_SIZE)
        .build()
        .map_err(|e| Failure::invalid(format!("Invalid outline `match` regex `{pat}`: {e}")))?;
    Ok(Some(re))
}

fn is_windows_drive_byte(b: u8) -> bool {
    if cfg!(windows) {
        b.is_ascii_alphabetic()
    } else {
        b.is_ascii_uppercase()
    }
}

fn is_windows_drive_prefix(s: &str) -> bool {
    s.len() == 1 && is_windows_drive_byte(s.as_bytes()[0])
}

fn parse_pos_usize(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<usize>().ok().filter(|&n| n >= 1)
}

fn parse_line_col_token(token: &str) -> Option<usize> {
    let rest = token.strip_prefix('L')?;
    if let Some((line_s, col_s)) = rest.split_once('C') {
        let _col = parse_pos_usize(col_s)?;
        parse_pos_usize(line_s)
    } else {
        parse_pos_usize(rest)
    }
}

fn parse_line_token(s: &str) -> Option<usize> {
    parse_pos_usize(s).or_else(|| parse_line_col_token(s))
}

fn parse_hash_line_spec(fragment: &str) -> Option<PathSpec> {
    if let Some((start_tok, end_tok)) = fragment.split_once('-') {
        let start = parse_line_col_token(start_tok)?;
        let end = parse_line_token(end_tok)?;
        if end < start {
            return None;
        }
        Some(PathSpec::Range(
            start,
            Some(end.saturating_sub(start).saturating_add(1).min(2000)),
        ))
    } else {
        Some(PathSpec::Range(parse_line_col_token(fragment)?, None))
    }
}

fn looks_like_multi_range_attempt(suffix: &str) -> bool {
    if !suffix.contains(',') || !suffix.bytes().any(|b| b.is_ascii_digit()) {
        return false;
    }
    if suffix
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b',' | b'-' | b'L' | b'C' | b' '))
    {
        return true;
    }
    // Also catch malformed range lists whose first comma-separated segment starts like a line range
    // (e.g. `file.rs:1-5,abc` or `file.rs:L10-L20,bad`), while leaving arbitrary non-range colon
    // names like `foo:bar,baz1` as plain paths.
    let first = suffix.split(',').next().unwrap_or("").trim();
    let first_bytes = first.as_bytes();
    matches!(first_bytes.first(), Some(b'0'..=b'9'))
        || (first_bytes.first() == Some(&b'L') && matches!(first_bytes.get(1), Some(b'0'..=b'9')))
        || (first_bytes.first() == Some(&b'-') && matches!(first_bytes.get(1), Some(b'0'..=b'9')))
}

pub(super) fn merge_sorted_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn parse_multi_range_suffix(suffix: &str) -> PathSpec {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for raw_seg in suffix.split(',') {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            return PathSpec::InvalidMultiRange(format!(
                "Empty range segment in multi-range path spec `:{suffix}`"
            ));
        }
        if seg.starts_with('-') {
            return PathSpec::InvalidMultiRange(format!(
                "Negative tail shorthand `{seg}` cannot be combined in multi-range path spec `:{suffix}`"
            ));
        }
        if ranges.len() >= MAX_MULTI_RANGE_SEGMENTS {
            return PathSpec::InvalidMultiRange(format!(
                "Multi-range path spec exceeds maximum of {MAX_MULTI_RANGE_SEGMENTS} segments"
            ));
        }
        if let Some(open_start) = seg.strip_suffix('-') {
            let Some(start) = parse_line_token(open_start) else {
                return PathSpec::InvalidMultiRange(format!(
                    "Invalid open-ended line range `{seg}` in `:{suffix}` (line numbers must be >= 1)"
                ));
            };
            ranges.push((start, usize::MAX));
        } else if let Some((a, b)) = seg.split_once('-') {
            let (Some(start), Some(end)) = (parse_line_token(a), parse_line_token(b)) else {
                return PathSpec::InvalidMultiRange(format!(
                    "Invalid line range `{seg}` in `:{suffix}` (line numbers must be >= 1)"
                ));
            };
            if end < start {
                return PathSpec::InvalidMultiRange(format!(
                    "Reversed line range `{seg}` in `:{suffix}`: end line must be >= start line"
                ));
            }
            ranges.push((start, end));
        } else {
            let Some(line) = parse_line_token(seg) else {
                return PathSpec::InvalidMultiRange(format!(
                    "Invalid line number `{seg}` in `:{suffix}` (line numbers must be >= 1)"
                ));
            };
            ranges.push((line, line));
        }
    }
    PathSpec::MultiRange(merge_sorted_ranges(ranges))
}

fn parse_colon_spec(cwd: &Path, raw: &str) -> Option<(PathBuf, PathSpec)> {
    let (prefix, suffix) = raw.rsplit_once(':')?;
    if prefix.is_empty() || is_windows_drive_prefix(prefix) {
        return None;
    }
    if looks_like_multi_range_attempt(suffix) {
        return Some((resolve(cwd, prefix), parse_multi_range_suffix(suffix)));
    }
    // Match `<path>:<line>:<col>` before single `:N` (e.g. `C:\a.rs:10:3`, `a.rs:L10:2`).
    if let Some(col) = parse_pos_usize(suffix)
        && col >= 1
        && let Some((outer_prefix, line_str)) = prefix.rsplit_once(':')
        && let Some(line) = parse_line_token(line_str)
    {
        if outer_prefix.is_empty() || is_windows_drive_prefix(outer_prefix) {
            return None;
        }
        return Some((resolve(cwd, outer_prefix), PathSpec::Range(line, None)));
    }
    if let Some(tail_str) = suffix.strip_prefix('-') {
        if let Some(n) = parse_pos_usize(tail_str) {
            return Some((resolve(cwd, prefix), PathSpec::Tail(n.min(2000))));
        }
    } else if let Some(open_start) = suffix.strip_suffix('-') {
        if let Some(start) = parse_line_token(open_start) {
            return Some((resolve(cwd, prefix), PathSpec::Range(start, Some(2000))));
        }
    } else if let Some((a, b)) = suffix.split_once('-') {
        if let (Some(start), Some(end)) = (parse_line_token(a), parse_line_token(b))
            && end >= start
        {
            return Some((
                resolve(cwd, prefix),
                PathSpec::Range(
                    start,
                    Some(end.saturating_sub(start).saturating_add(1).min(2000)),
                ),
            ));
        }
    } else if let Some(start) = parse_line_token(suffix) {
        return Some((resolve(cwd, prefix), PathSpec::Range(start, None)));
    }
    None
}

fn split_path_spec(cwd: &Path, raw: &str, policy: &Policy) -> (PathBuf, PathSpec) {
    let direct = resolve(cwd, raw);
    let bytes = raw.as_bytes();
    let has_hash = memchr::memchr(b'#', bytes).is_some();
    let has_range_colon = bytes
        .get(2..)
        .is_some_and(|rest| memchr::memchr(b':', rest).is_some())
        || (bytes.len() > 2
            && (bytes[0] == b':' || (bytes[1] == b':' && !is_windows_drive_byte(bytes[0]))));
    if !has_hash && !has_range_colon {
        return (direct, PathSpec::Plain);
    }
    // Never stat paths denied by policy; doing so would create a path-existence oracle.
    if policy.check(&direct).is_ok() && direct.exists() {
        return (direct, PathSpec::Plain);
    }
    if has_range_colon && let Some(parsed) = parse_colon_spec(cwd, raw) {
        return parsed;
    }
    if has_hash
        && let Some((prefix, sym)) = raw.rsplit_once('#')
        && !prefix.is_empty()
        && !sym.trim().is_empty()
        && !sym.contains(['/', '\\'])
    {
        let trimmed = sym.trim();
        if let Some(spec) = parse_hash_line_spec(trimmed) {
            return (resolve(cwd, prefix), spec);
        }
        return (resolve(cwd, prefix), PathSpec::Symbol(trimmed.to_owned()));
    }
    (direct, PathSpec::Plain)
}

pub(super) fn validate_since_sha256(since_sha256: Option<&str>) -> Result<()> {
    if let Some(prefix) = since_sha256
        && !SnapshotCache::is_valid_prefix(prefix)
    {
        return Err(Failure::invalid(
            "since_sha256 must be 8-64 hexadecimal characters",
        ));
    }
    Ok(())
}

fn resolve_range(
    spec: &PathSpec,
    defaults: ReadDefaults,
    opts: &ReadOpts<'_>,
) -> (usize, usize, bool) {
    match spec {
        PathSpec::Tail(n) => (1, *n, true),
        PathSpec::Range(s, l) => (*s, l.unwrap_or(defaults.limit), false),
        PathSpec::Plain
        | PathSpec::Symbol(_)
        | PathSpec::MultiRange(_)
        | PathSpec::InvalidMultiRange(_) => (
            defaults.offset,
            defaults.limit,
            opts.tail.unwrap_or(false) && opts.offset.is_none(),
        ),
    }
}

fn validate_opts(a: &ReadOpts<'_>, spec: &PathSpec) -> Result<Option<regex::Regex>> {
    if let PathSpec::InvalidMultiRange(msg) = spec {
        return Err(Failure::invalid(msg.clone()));
    }
    if a.symbol_match.is_some() && !a.outline {
        return Err(Failure::invalid(
            "`pattern` (alias `match`) can only be used with `outline: true`",
        ));
    }
    let compiled_matcher = compile_outline_matcher(a.symbol_match)?;
    if a.metadata_only
        && (a.diff
            || a.since_sha256.is_some()
            || a.outline
            || a.symbol.is_some()
            || matches!(spec, PathSpec::Symbol(_) | PathSpec::MultiRange(_)))
    {
        return Err(Failure::invalid(
            "`metadata_only: true` cannot be combined with `diff`, `since_sha256`, `outline`, `symbol`/`#Symbol`, or multi-range specs",
        ));
    }
    if matches!(spec, PathSpec::MultiRange(_)) {
        if a.offset.is_some() {
            return Err(Failure::invalid(
                "Cannot combine multi-range `path:r1,r2` spec with explicit `offset`",
            ));
        }
        if a.tail.is_some() {
            return Err(Failure::invalid(
                "Cannot combine multi-range `path:r1,r2` spec with `tail`",
            ));
        }
        if a.symbol.is_some() || a.outline || a.metadata_only || a.diff || a.since_sha256.is_some()
        {
            return Err(Failure::invalid(
                "Cannot combine multi-range `path:r1,r2` spec with `symbol`, `outline`, `metadata_only`, `diff`, or `since_sha256`",
            ));
        }
    }
    if matches!(spec, PathSpec::Tail(_)) {
        if a.offset.is_some() {
            return Err(Failure::invalid(
                "Cannot combine `path:-N` tail shorthand with explicit `offset`",
            ));
        }
        if a.tail == Some(false) {
            return Err(Failure::invalid(
                "Cannot combine `path:-N` tail shorthand with `tail: false`",
            ));
        }
        if a.limit.is_some() {
            return Err(Failure::invalid(
                "Cannot combine `path:-N` tail shorthand with explicit `limit`",
            ));
        }
        if a.symbol.is_some() || a.outline || a.metadata_only || a.diff {
            return Err(Failure::invalid(
                "Cannot combine `path:-N` tail shorthand with `symbol`, `outline`, `metadata_only`, or `diff`",
            ));
        }
    }
    validate_since_sha256(a.since_sha256)?;
    Ok(compiled_matcher)
}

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
        ReadEntry::DirOutline(d) => {
            d.path = wire_p;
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
        ReadEntry::Audio(a) => {
            a.path = wire_p;
            a.sha256 = changes::wire_hash(&a.sha256).to_owned();
        }
        ReadEntry::Blob(b) => {
            b.path = wire_p;
            b.sha256 = changes::wire_hash(&b.sha256).to_owned();
        }
        ReadEntry::MediaMeta(m) => {
            m.path = wire_p;
        }
        ReadEntry::BinaryChunk(c) => {
            c.path = wire_p;
        }
        ReadEntry::Error(e) => {
            e.path = wire_p;
        }
    }
}

#[cfg(test)]
mod path_spec_tests {
    use super::*;
    use crate::{auth::Principal, config::Config, types::PathMode};
    use std::fs;

    fn test_policy(root: &Path) -> (tempfile::TempDir, Policy) {
        let state = tempfile::tempdir().unwrap();
        let auth = state.path().join("credentials.json");
        fs::write(&auth, "{}").unwrap();
        let cfg = Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            default_cwd: root.to_path_buf(),
            shell: Default::default(),
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: state.path().to_path_buf(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: state.path().to_path_buf(),
            tickets_file: state.path().join("login-tickets.json"),
        };
        let mut p = Principal::full("tester");
        p.path_mode = PathMode::Allow;
        p.roots = vec![root.to_path_buf()];
        let policy = Policy::new(&cfg, &p).unwrap();
        (state, policy)
    }

    #[test]
    fn split_path_spec_line_col_and_drive_guard() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, policy) = test_policy(dir.path());

        let (p, spec) = split_path_spec(dir.path(), r"C:\a.rs:10:3", &policy);
        assert_eq!(p, resolve(dir.path(), r"C:\a.rs"));
        assert!(matches!(spec, PathSpec::Range(10, None)));

        let (p, spec) = split_path_spec(dir.path(), "src/main.rs:42:7", &policy);
        assert_eq!(p, dir.path().join("src/main.rs"));
        assert!(matches!(spec, PathSpec::Range(42, None)));

        let (_p, spec) = split_path_spec(dir.path(), "C:10:3", &policy);
        assert!(matches!(spec, PathSpec::Plain));
    }

    #[test]
    fn split_path_spec_hash_line_col_and_disk_priority() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, policy) = test_policy(dir.path());

        let (p, spec) = split_path_spec(dir.path(), "foo.rs#L74C3-L76C9", &policy);
        assert_eq!(p, dir.path().join("foo.rs"));
        assert!(matches!(spec, PathSpec::Range(74, Some(3))));

        let (p, spec) = split_path_spec(dir.path(), "foo.rs#L10", &policy);
        assert_eq!(p, dir.path().join("foo.rs"));
        assert!(matches!(spec, PathSpec::Range(10, None)));

        let (p, spec) = split_path_spec(dir.path(), "foo.rs#L10-L20", &policy);
        assert_eq!(p, dir.path().join("foo.rs"));
        assert!(matches!(spec, PathSpec::Range(10, Some(11))));

        let (p, spec) = split_path_spec(dir.path(), "foo.rs#MyFn", &policy);
        assert_eq!(p, dir.path().join("foo.rs"));
        assert!(matches!(spec, PathSpec::Symbol(s) if s == "MyFn"));

        fs::write(dir.path().join("foo#L42"), "literal\n").unwrap();
        let (p, spec) = split_path_spec(dir.path(), "foo#L42", &policy);
        assert_eq!(p, dir.path().join("foo#L42"));
        assert!(matches!(spec, PathSpec::Plain));
    }

    #[test]
    fn split_path_spec_colon_l_ranges_and_ads_guards() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, policy) = test_policy(dir.path());

        let (p, spec) = split_path_spec(dir.path(), "file.rs:L1-L3", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(1, Some(3))));

        let (p, spec) = split_path_spec(dir.path(), "file.rs:L1-3", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(1, Some(3))));

        let (p, spec) = split_path_spec(dir.path(), "file.rs:1-L3", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(1, Some(3))));

        let (p, spec) = split_path_spec(dir.path(), "file.rs:L10", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(10, None)));

        let (p, spec) = split_path_spec(dir.path(), "file.rs:L10C4", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(10, None)));

        let (p, spec) = split_path_spec(dir.path(), "file.rs:L10:4", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(10, None)));

        let (p, spec) = split_path_spec(dir.path(), r"C:\dir\file.rs:L1-L3", &policy);
        assert_eq!(p, resolve(dir.path(), r"C:\dir\file.rs"));
        assert!(matches!(spec, PathSpec::Range(1, Some(3))));

        let (p, spec) = split_path_spec(dir.path(), "file.rs#L1-3", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert!(matches!(spec, PathSpec::Range(1, Some(3))));

        for plain in [
            "foo.txt:Zone.Identifier",
            "foo.txt:$DATA",
            "foo.txt:stream",
            r"C:\foo",
            "C:L10:4",
            "file.rs:L0",
            "file.rs:L5-L2",
            "file.rs:Labc",
            "file.rs:l10",
        ] {
            let (_p, spec) = split_path_spec(dir.path(), plain, &policy);
            assert!(
                matches!(spec, PathSpec::Plain),
                "expected Plain for {plain}"
            );
        }
    }

    #[test]
    fn split_path_spec_multi_ranges_merge_windows_drives_and_malformed_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, policy) = test_policy(dir.path());

        let (p, spec) = split_path_spec(
            dir.path(),
            r"C:\repo\a,b\file.rs:10-20,1-5,15-25,26,80-",
            &policy,
        );
        assert_eq!(p, resolve(dir.path(), r"C:\repo\a,b\file.rs"));
        assert_eq!(
            spec,
            PathSpec::MultiRange(vec![(1, 5), (10, 26), (80, usize::MAX)])
        );

        let (p, spec) = split_path_spec(
            dir.path(),
            "dir:v1/file.rs:L80-L120,L1-L20,L200-L220",
            &policy,
        );
        assert_eq!(p, dir.path().join("dir:v1/file.rs"));
        assert_eq!(
            spec,
            PathSpec::MultiRange(vec![(1, 20), (80, 120), (200, 220)])
        );

        let (p, spec) = split_path_spec(dir.path(), "file.rs:100-", &policy);
        assert_eq!(p, dir.path().join("file.rs"));
        assert_eq!(spec, PathSpec::Range(100, Some(2000)));

        for bad in [
            "a.rs:1-5,",
            "a.rs:1-5,,9",
            "a.rs:0-5,10-20",
            "a.rs:1-5,20-10",
            "a.rs:1-5,-10",
        ] {
            let (_p, spec) = split_path_spec(dir.path(), bad, &policy);
            assert!(
                matches!(spec, PathSpec::InvalidMultiRange(_)),
                "expected InvalidMultiRange for {bad}, got {spec:?}"
            );
        }
    }

    #[test]
    fn denied_path_with_spec_suffix_never_leaks_existence_via_validate_opts() {
        let allowed = tempfile::tempdir().unwrap();
        let denied = tempfile::tempdir().unwrap();
        let (_s, policy) = test_policy(allowed.path());

        // Create a real literal file containing `#Sym` inside the denied directory.
        let existing_hash = denied.path().join("secret#Sym");
        fs::write(&existing_hash, "top secret").unwrap();
        let missing_hash = denied.path().join("absent#Sym");

        // Both existing and absent denied paths must fail with PermissionDenied, never
        // InvalidArguments from validate_opts (which would expose existence).
        for candidate in [&existing_hash, &missing_hash] {
            let args: ReadArgs = serde_json::from_value(serde_json::json!({
                "path": candidate.to_string_lossy(),
                "metadata_only": true,
            }))
            .unwrap();
            let err = super::read_one(allowed.path(), &args, &policy).unwrap_err();
            assert_eq!(
                err.code,
                crate::error::Code::PermissionDenied,
                "candidate {} must fail with PermissionDenied, got: {:?}",
                candidate.display(),
                err
            );
        }

        // Malformed multi-range on a denied path must also fail with PermissionDenied first.
        let denied_multi = format!("{}:1-5,", denied.path().join("foo.rs").display());
        let multi_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": denied_multi,
        }))
        .unwrap();
        let err = super::read_one(allowed.path(), &multi_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::PermissionDenied);

        // Tail shorthand with explicit offset on a denied path must also fail with PermissionDenied.
        let denied_tail = format!("{}:-10", denied.path().join("foo").display());
        let tail_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": denied_tail,
            "offset": 1,
        }))
        .unwrap();
        let err = super::read_one(allowed.path(), &tail_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::PermissionDenied);

        // Allowed path with conflicting tail shorthand + offset still reports InvalidArguments.
        let allowed_tail = format!("{}:-10", allowed.path().join("ok.rs").display());
        let ok_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": allowed_tail,
            "offset": 1,
        }))
        .unwrap();
        let err = super::read_one(allowed.path(), &ok_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::InvalidArguments);
    }
}

fn open_regular(canon_path: &Path) -> Result<fs::File> {
    match changes::open_regular_read(canon_path, true) {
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

fn sha_prefix(full_sha: &str) -> String {
    full_sha.chars().take(12).collect()
}

/// Explicit chunked base64 read (`binary: true` or `encoding: "base64"`).
pub(super) fn read_binary_chunk(
    path: &Path,
    canon_path: &Path,
    byte_offset: Option<u64>,
    max_bytes: Option<usize>,
) -> Result<ReadEntry> {
    let mut file = open_regular(canon_path)?;
    let total_bytes = file.metadata()?.len();
    let mut head = [0u8; 4096];
    let head_len = file.read(&mut head)?;
    let mime_type = crate::media::sniff_http_content_type(&head[..head_len])
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .to_owned();

    let offset = byte_offset.unwrap_or(0);
    let sha256_prefix = if offset == 0 {
        sha_prefix(&maybe_stream_sha256(&mut file, total_bytes)?)
    } else {
        String::new()
    };
    let want = max_bytes.unwrap_or(DEFAULT_CHUNK_BYTES);
    let (data_base64, bytes, eof) = read_chunk_base64(&mut file, total_bytes, offset, want)?;

    Ok(ReadEntry::BinaryChunk(BinaryChunk {
        path: crate::util::clean_path(path),
        mime_type,
        total_bytes,
        byte_offset: offset,
        bytes,
        eof,
        sha256_prefix,
        data_base64,
    }))
}

/// Explicit `emit_blob: true` read for small videos or arbitrary binary files (`<= 8 MiB`).
pub(super) fn read_inline_blob(path: &Path, canon_path: &Path) -> Result<ReadEntry> {
    let mut file = open_regular(canon_path)?;
    let total_bytes = file.metadata()?.len();
    let mut head = [0u8; 4096];
    let head_len = file.read(&mut head)?;
    let mime_type = crate::media::sniff_http_content_type(&head[..head_len])
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .to_owned();

    let (data, bytes, sha256) = read_inline_base64(&mut file, total_bytes, MAX_INLINE_BLOB_BYTES)?;
    let clean = crate::util::clean_path(path);
    let uri = path_to_file_uri(&clean);
    Ok(ReadEntry::Blob(BlobFile {
        kind: "blob".to_owned(),
        path: clean,
        uri,
        mime_type,
        bytes,
        sha256,
        data,
    }))
}

/// Automatic media/binary routing from an already-buffered small file (`<= 1 MiB`).
pub(super) fn read_non_text_media_from_bytes(path: &Path, buf: &[u8]) -> Option<ReadEntry> {
    let sniffed = sniff_media_or_binary(buf)?;
    let total_bytes = buf.len() as u64;
    let clean = crate::util::clean_path(path);

    if sniffed.kind == MediaKind::Audio && total_bytes <= MAX_INLINE_AUDIO_BYTES {
        let mut cursor = std::io::Cursor::new(buf);
        if let Ok((data, bytes, sha256)) =
            read_inline_base64(&mut cursor, total_bytes, MAX_INLINE_AUDIO_BYTES)
        {
            return Some(ReadEntry::Audio(AudioFile {
                kind: "audio".to_owned(),
                path: clean,
                mime_type: sniffed.mime_type.to_owned(),
                bytes,
                sha256,
                data,
            }));
        }
    }

    let full_sha = crate::util::hash(buf);
    let hint = media_hint(sniffed.kind, total_bytes);
    Some(ReadEntry::MediaMeta(MediaMeta {
        kind: sniffed.kind.as_str().to_owned(),
        path: clean,
        mime_type: sniffed.mime_type.to_owned(),
        total_bytes,
        sha256_prefix: sha_prefix(&full_sha),
        hint,
    }))
}

/// Automatic media/binary routing from an open file reader (for files `> 1 MiB` or fallback).
pub(super) fn read_non_text_media_from_reader<R: Read + Seek>(
    path: &Path,
    reader: &mut R,
    total_bytes: u64,
    peek_head: &[u8],
) -> Result<ReadEntry> {
    let sniffed = sniff_magic(peek_head).unwrap_or(crate::media::SniffedMedia {
        kind: MediaKind::Binary,
        mime_type: "application/octet-stream",
    });
    let clean = crate::util::clean_path(path);

    if sniffed.kind == MediaKind::Audio && total_bytes <= MAX_INLINE_AUDIO_BYTES {
        let (data, bytes, sha256) =
            read_inline_base64(reader, total_bytes, MAX_INLINE_AUDIO_BYTES)?;
        return Ok(ReadEntry::Audio(AudioFile {
            kind: "audio".to_owned(),
            path: clean,
            mime_type: sniffed.mime_type.to_owned(),
            bytes,
            sha256,
            data,
        }));
    }

    reader.seek(SeekFrom::Start(0))?;
    let full_sha = maybe_stream_sha256(reader, total_bytes)?;
    let hint = media_hint(sniffed.kind, total_bytes);
    Ok(ReadEntry::MediaMeta(MediaMeta {
        kind: sniffed.kind.as_str().to_owned(),
        path: clean,
        mime_type: sniffed.mime_type.to_owned(),
        total_bytes,
        sha256_prefix: sha_prefix(&full_sha),
        hint,
    }))
}

fn media_hint(kind: MediaKind, total_bytes: u64) -> String {
    match kind {
        MediaKind::Audio => {
            "Audio exceeds 8 MiB inline limit; use transfer({ action: \"download_ticket\", path }) for streaming download or read(path, { binary: true, byte_offset, max_bytes }) for chunked reading.".to_owned()
        }
        MediaKind::Video | MediaKind::Binary if total_bytes <= MAX_INLINE_BLOB_BYTES => {
            "Use read(path, { emit_blob: true }) to emit an inline MCP resource blob (<= 8 MiB), read(path, { binary: true, byte_offset, max_bytes }) for chunks, or transfer({ action: \"download_ticket\", path }) for streaming download.".to_owned()
        }
        MediaKind::Video | MediaKind::Binary => {
            "Use transfer({ action: \"download_ticket\", path }) or GET /files?path=... for streaming download, or read(path, { binary: true, byte_offset, max_bytes }) for chunked reading.".to_owned()
        }
    }
}

/// Converts a local filesystem path into a standards-compliant RFC 8089 `file://` URI
/// (e.g., `D:\dir\中文 clip.mp4` -> `file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4`,
/// `/tmp/a b.mp4` -> `file:///tmp/a%20b.mp4`).
pub(crate) fn path_to_file_uri(path: &Path) -> String {
    path_str_to_file_uri(&path.to_string_lossy())
}

pub(crate) fn path_str_to_file_uri(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        if rest
            .get(..4)
            .is_some_and(|h| h.eq_ignore_ascii_case("unc/"))
        {
            s = format!("//{}", &rest[4..]);
        } else {
            s = rest.to_owned();
        }
    }
    if let Some(unc_rest) = s.strip_prefix("//") {
        let mut out = String::with_capacity(unc_rest.len() + 16);
        out.push_str("file://");
        percent_encode_uri_path(unc_rest, false, &mut out);
        return out;
    }
    let bytes = s.as_bytes();
    let is_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let mut out = String::with_capacity(s.len() + 16);
    if is_win_drive {
        out.push_str("file:///");
        percent_encode_uri_path(&s, true, &mut out);
    } else if s.starts_with('/') {
        out.push_str("file://");
        percent_encode_uri_path(&s, false, &mut out);
    } else {
        out.push_str("file:///");
        percent_encode_uri_path(&s, false, &mut out);
    }
    out
}

fn percent_encode_uri_path(s: &str, preserve_drive_colon: bool, out: &mut String) {
    use std::fmt::Write;
    for (idx, b) in s.bytes().enumerate() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/')
            || (preserve_drive_colon && idx == 1 && b == b':');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

#[cfg(test)]
mod media_tests {
    use super::path_str_to_file_uri;

    #[test]
    fn rfc8089_file_uri_handles_windows_posix_spaces_and_unicode() {
        assert_eq!(
            path_str_to_file_uri(r"D:\dir\中文 clip.mp4"),
            "file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4"
        );
        assert_eq!(
            path_str_to_file_uri(r"\\?\C:\Users\my name\clip.mp4"),
            "file:///C:/Users/my%20name/clip.mp4"
        );
        assert_eq!(
            path_str_to_file_uri("/tmp/a b.mp4"),
            "file:///tmp/a%20b.mp4"
        );
        assert_eq!(
            path_str_to_file_uri(r"\\server\share\a b.bin"),
            "file://server/share/a%20b.bin"
        );
    }
}
