mod dir;
mod stream;
mod views;

use super::{
    CachedSnapshot, FileStamp, PathFailure, ReadBatch, ReadEntry, SnapshotCache, WireCwd, resolve,
    wire_path_pre,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{ReadArgs, ReadManyArgs},
    policy::Policy,
};
use dir::read_directory;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::SystemTime,
};
use stream::{read_file_from_snapshot, read_file_streaming};
use views::{is_likely_image, read_file_outline, read_file_symbol};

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

fn budget_overflow_with_cached_meta(
    path: &Path,
    canon_path: &Path,
    prefetched: Option<&CachedSnapshot>,
    defaults: ReadDefaults,
    cache_ctx: CacheCtx<'_>,
) -> Failure {
    if let Some(snap) = prefetched {
        if let Some(c) = cache_ctx.cache {
            c.record_read_sha256_canonical(cache_ctx.owner, canon_path, &snap.sha256);
        }
        return Failure::new(
            Code::CapacityExceeded,
            format!(
                "Batch output budget reached (sha256={}, {} lines; cached for edit)",
                crate::changes::wire_hash(&snap.sha256),
                snap.total_lines
            ),
            "Pass metadata_only: true for hashes/stats, or read this path separately.",
        );
    }
    if !canon_path.is_dir() {
        let mut local_budgets = ReadBudgets {
            output: usize::MAX,
            image: MAX_BATCH_IMAGE_BYTES,
        };
        if let Ok(ReadEntry::Metadata(m)) = read_file_streaming(
            path,
            canon_path,
            FileSliceOpts::metadata(),
            defaults.image_opts,
            cache_ctx,
            &mut local_budgets,
        ) {
            if let Some(c) = cache_ctx.cache {
                c.record_read_sha256_canonical(cache_ctx.owner, canon_path, &m.sha256);
            }
            return Failure::new(
                Code::CapacityExceeded,
                format!(
                    "Batch output budget reached (sha256={}, {} lines; cached for edit)",
                    crate::changes::wire_hash(&m.sha256),
                    m.total_lines
                ),
                "Pass metadata_only: true for hashes/stats, or read this path separately.",
            );
        }
    }
    batch_output_budget_reached()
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
                return Err(if opts.metadata_only {
                    batch_output_budget_reached()
                } else {
                    budget_overflow_with_cached_meta(
                        &path,
                        &canon_path,
                        Some(snap.as_ref()),
                        defaults,
                        cache_ctx,
                    )
                });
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
            return Err(if opts.metadata_only {
                batch_output_budget_reached()
            } else {
                budget_overflow_with_cached_meta(&path, &canon_path, None, defaults, cache_ctx)
            });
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
    let entry = entry.map_err(|mut err| {
        if err.code == Code::NotFound && err.message == "File not found" {
            err.message = format!(
                "File not found: {} (cwd={})",
                crate::util::clean_path(&path).display(),
                crate::util::clean_path(cwd).display()
            );
        }
        err
    });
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
            path: crate::util::clean_path(&path),
            error,
        })
    });
    project_wire_entry(&mut resolved_entry, wire_cwd, &path);
    files.push(resolved_entry);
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
                    *crate::util::lock_or_recover(&slots[i]) = Some(item);
                }
            });
        }
    });
    let mut files = Vec::with_capacity(requested.len());
    for slot in slots {
        match slot
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .expect("filled")
        {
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

#[cfg(test)]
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
