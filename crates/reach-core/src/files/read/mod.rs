mod dir;
pub(crate) mod media;
mod stream;
mod views;

use super::{FileStamp, ReadEntry, SnapshotCache, WireCwd, resolve, wire_path_pre};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::ReadArgs,
    policy::Policy,
};
use dir::{read_directory, read_directory_outline};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use stream::{read_file_from_snapshot, read_file_streaming};
use views::{read_file_outline, read_file_symbol};

enum PathSpec {
    Plain,
    Range(usize, Option<usize>),
    Tail(usize),
    Symbol(String),
}

const MAX_SINGLE_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_OUTPUT_BUDGET: usize = 48_000;
const RAW_OUTPUT_BUDGET: usize = 512 * 1024;

const AUTO_FULL_MAX_LINES: usize = 400;
const AUTO_FULL_MAX_BYTES: usize = 16_384;

#[derive(Clone, Copy)]
struct FileSliceOpts<'a> {
    offset: usize,
    limit: usize,
    tail: bool,
    metadata_only: bool,
    raw: bool,
    since_sha256: Option<&'a str>,
    auto_diff: bool,
    auto_full_medium: bool,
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
            auto_diff: false,
            auto_full_medium: false,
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
    fn new(raw: bool) -> Self {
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
struct ReadDefaults {
    offset: usize,
    limit: usize,
    depth: usize,
    image_opts: crate::image::Options,
}

fn batch_image_budget_reached() -> Failure {
    Failure::new(
        Code::CapacityExceeded,
        "Image byte budget (8 MiB) reached",
        "Lower max_image_dim or read a smaller image.",
    )
}

fn is_windows_drive_prefix(s: &str) -> bool {
    s.len() == 1 && s.as_bytes()[0].is_ascii_alphabetic()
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

fn parse_hash_line_spec(fragment: &str) -> Option<PathSpec> {
    if let Some((start_tok, end_tok)) = fragment.split_once('-') {
        let start = parse_line_col_token(start_tok)?;
        let end = parse_line_col_token(end_tok)?;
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

fn parse_colon_spec(cwd: &Path, raw: &str) -> Option<(PathBuf, PathSpec)> {
    let (prefix, suffix) = raw.rsplit_once(':')?;
    if prefix.is_empty() || is_windows_drive_prefix(prefix) {
        return None;
    }
    // Match `<path>:<line>:<col>` before single `:N` (e.g. `C:\a.rs:10:3`).
    if let Some(col) = parse_pos_usize(suffix)
        && col >= 1
        && let Some((outer_prefix, line_str)) = prefix.rsplit_once(':')
        && let Some(line) = parse_pos_usize(line_str)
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
    } else if let Some((a, b)) = suffix.split_once('-') {
        if let (Some(start), Some(end)) = (parse_pos_usize(a), parse_pos_usize(b))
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
    } else if let Some(start) = parse_pos_usize(suffix) {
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
        || (bytes.len() > 2 && bytes[0] == b':');
    if !has_hash && !has_range_colon {
        return (direct, PathSpec::Plain);
    }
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

fn lookup_fresh_snapshot(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Option<Arc<super::CachedSnapshot>> {
    let cache = cache_ctx.cache?;
    let meta = fs::metadata(canon_path).ok()?;
    let st = meta_stamp(&meta)?;
    cache.get_fresh_canonical(cache_ctx.owner, canon_path, st)
}

struct ReadOpts<'a> {
    offset: Option<usize>,
    limit: Option<usize>,
    tail: Option<bool>,
    depth: Option<usize>,
    diff: bool,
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
            diff: a.diff,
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

fn resolve_range(
    spec: &PathSpec,
    defaults: ReadDefaults,
    opts: &ReadOpts<'_>,
) -> (usize, usize, bool) {
    match spec {
        PathSpec::Tail(n) => (1, *n, true),
        PathSpec::Range(s, l) => (*s, l.unwrap_or(defaults.limit), false),
        PathSpec::Plain | PathSpec::Symbol(_) => (
            defaults.offset,
            defaults.limit,
            opts.tail.unwrap_or(false) && opts.offset.is_none(),
        ),
    }
}

fn validate_opts(a: &ReadOpts<'_>, spec: &PathSpec) -> Result<()> {
    if a.metadata_only
        && (a.diff
            || a.since_sha256.is_some()
            || a.outline
            || a.symbol.is_some()
            || matches!(spec, PathSpec::Symbol(_)))
    {
        return Err(Failure::invalid(
            "`metadata_only: true` cannot be combined with `diff`, `since_sha256`, `outline`, or `symbol`/`#Symbol`",
        ));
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
    validate_since_sha256(a.since_sha256)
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
    validate_opts(&opts, &spec)?;
    let wire_cwd = WireCwd::new(cwd);
    let cache_ctx = CacheCtx { owner, cache };
    let mut budgets = ReadBudgets::new(opts.raw);
    let defaults = opts.defaults();
    let inline_symbol = match &spec {
        PathSpec::Symbol(sym) => Some(sym.as_str()),
        PathSpec::Plain | PathSpec::Range(_, _) | PathSpec::Tail(_) => None,
    };
    let requested_symbol = inline_symbol.or(opts.symbol);
    let res = (|| -> Result<ReadEntry> {
        let canon_path = policy.check_canonical(&path)?;
        let want_binary = a.binary
            || a.encoding
                .as_deref()
                .is_some_and(|e| e.trim().eq_ignore_ascii_case("base64"));
        if let Some(enc) = a
            .encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !enc.eq_ignore_ascii_case("base64")
            && !enc.eq_ignore_ascii_case("utf-8")
            && !enc.eq_ignore_ascii_case("utf8")
        {
            return Err(Failure::invalid(format!(
                "unsupported encoding '{enc}'; expected 'utf-8' or 'base64'"
            )));
        }
        if canon_path.is_dir() {
            if want_binary || a.emit_blob {
                return Err(Failure::invalid(
                    "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be used on a directory",
                ));
            }
            if opts.outline {
                let outline_depth = opts.depth.unwrap_or(3);
                return read_directory_outline(
                    &path,
                    &canon_path,
                    outline_depth,
                    policy,
                    &wire_cwd,
                );
            }
            let (offset, limit, _) = resolve_range(&spec, defaults, &opts);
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
        if (want_binary || a.emit_blob)
            && (opts.metadata_only
                || opts.outline
                || opts.diff
                || requested_symbol.is_some()
                || matches!(spec, PathSpec::Tail(_)))
        {
            return Err(Failure::invalid(
                "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be combined with `metadata_only`, `outline`, `diff`, `symbol`, or `tail`",
            ));
        }
        if want_binary && a.emit_blob {
            return Err(Failure::invalid(
                "`binary`/`encoding: \"base64\"` and `emit_blob` are mutually exclusive",
            ));
        }
        if want_binary {
            return media::read_binary_chunk(
                &path,
                &canon_path,
                a.byte_offset,
                a.max_bytes.map(|n| n.get() as usize),
            );
        }
        if a.emit_blob {
            return media::read_inline_blob(&path, &canon_path);
        }
        if opts.metadata_only {
            return read_file_streaming(
                &path,
                &canon_path,
                FileSliceOpts::metadata(),
                defaults.image_opts,
                cache_ctx,
                &mut budgets,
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
        let auto_since = if opts.diff && opts.since_sha256.is_none() {
            cache_ctx
                .cache
                .and_then(|c| c.latest_sha256_canonical(cache_ctx.owner, &canon_path))
        } else {
            None
        };
        let auto_diff = opts.diff && opts.since_sha256.is_none();
        let effective_since = opts.since_sha256.or(auto_since.as_deref());
        if let Some(sym) = requested_symbol {
            let sym_opts = ReadOpts {
                since_sha256: effective_since,
                ..opts
            };
            return read_file_symbol(
                &path,
                &canon_path,
                sym,
                &sym_opts,
                auto_diff,
                cache_ctx,
                &mut budgets.output,
            );
        }
        let (offset, limit, tail) = resolve_range(&spec, defaults, &opts);
        let auto_full_medium = opts.limit.is_none()
            && opts.offset.is_none()
            && opts.tail.is_none()
            && matches!(spec, PathSpec::Plain)
            && !opts.raw
            && !opts.metadata_only;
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
        if let Some(snap) = lookup_fresh_snapshot(&canon_path, cache_ctx) {
            return read_file_from_snapshot(
                &path,
                &canon_path,
                snap,
                true,
                slice,
                cache_ctx,
                &mut budgets.output,
            );
        }
        read_file_streaming(
            &path,
            &canon_path,
            slice,
            defaults.image_opts,
            cache_ctx,
            &mut budgets,
        )
    })()
    .map_err(|mut err| {
        if err.code == Code::NotFound && err.message == "File not found" {
            err.message = format!(
                "File not found: {} (cwd={})",
                crate::util::clean_path(&path).display(),
                crate::util::clean_path(cwd).display()
            );
        }
        err
    });
    let mut entry = res?;
    project_wire_entry(&mut entry, &wire_cwd, &path);
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::Principal, config::Config, types::PathMode};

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
            home_dir: (state.path().to_path_buf()).clone(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: state.path().to_path_buf(),
            tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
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
}
