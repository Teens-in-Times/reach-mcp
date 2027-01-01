// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::super::{ReadEntry, SnapshotCache, WireCwd, resolve, wire_path_pre};
use crate::{
    changes,
    error::{Failure, Result},
    operation::ReadArgs,
    policy::Policy,
};
use regex::RegexBuilder;
use std::path::{Path, PathBuf};

pub(super) const MAX_SINGLE_IMAGE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_OUTPUT_BUDGET: usize = 48_000;
pub(super) const RAW_OUTPUT_BUDGET: usize = 512 * 1024;

pub(super) const AUTO_FULL_MAX_LINES: usize = 800;
pub(super) const AUTO_FULL_MAX_BYTES: usize = 16_384;
/// Pretty-printed `.json` files frequently exceed `AUTO_FULL_MAX_LINES` / `AUTO_FULL_MAX_BYTES`
/// while remaining small enough to read whole; truncating JSON mid-object breaks `.json()` parsing.
pub(super) const AUTO_FULL_JSON_MAX_BYTES: usize = 256 * 1024;
const MAX_MULTI_RANGE_SEGMENTS: usize = 64;

pub(super) fn is_auto_full_json_path(path: &Path) -> bool {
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

pub(super) fn split_path_spec(cwd: &Path, raw: &str, policy: &Policy) -> (PathBuf, PathSpec) {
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

pub(super) fn resolve_range(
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

pub(super) fn validate_opts(a: &ReadOpts<'_>, spec: &PathSpec) -> Result<Option<regex::Regex>> {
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

pub(super) fn project_wire_entry(entry: &mut ReadEntry, wire_cwd: &WireCwd, orig_path: &Path) {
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
mod tests {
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
            let err = super::super::dispatch::read_one(allowed.path(), &args, &policy).unwrap_err();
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
        let err =
            super::super::dispatch::read_one(allowed.path(), &multi_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::PermissionDenied);

        // Tail shorthand with explicit offset on a denied path must also fail with PermissionDenied.
        let denied_tail = format!("{}:-10", denied.path().join("foo").display());
        let tail_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": denied_tail,
            "offset": 1,
        }))
        .unwrap();
        let err =
            super::super::dispatch::read_one(allowed.path(), &tail_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::PermissionDenied);

        // Allowed path with conflicting tail shorthand + offset still reports InvalidArguments.
        let allowed_tail = format!("{}:-10", allowed.path().join("ok.rs").display());
        let ok_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": allowed_tail,
            "offset": 1,
        }))
        .unwrap();
        let err = super::super::dispatch::read_one(allowed.path(), &ok_args, &policy).unwrap_err();
        assert_eq!(err.code, crate::error::Code::InvalidArguments);
    }
}
