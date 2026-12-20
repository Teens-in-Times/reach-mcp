use super::{WireCwd, is_pruned_dir, resolve, wire_path_canonical_pre};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{GlobArgs, GrepArgs},
    policy::Policy,
    util::{is_false, truncate_chars},
};
use globset::Glob;
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use memchr::memmem;
use regex::bytes::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub root: PathBuf,
    pub matches: Vec<SearchMatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default)]
    pub skipped: usize,
}

pub enum Search<'a> {
    Glob(&'a GlobArgs),
    Grep(&'a GrepArgs),
}

const MAX_VISITED: usize = 200_000;
const WALK_BUDGET_BASE: usize = 24_000;
const WALK_BUDGET_MAX: usize = 256 * 1024;
const WALK_GLOBAL_BYTE_CAP: usize = 1024 * 1024;
const WALK_DEADLINE: Duration = Duration::from_secs(5);
const MAX_GREP_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SYMBOL_FILE_BYTES: usize = 512 * 1024;
const BINARY_PROBE_BYTES: usize = 8 * 1024;
const VISIT_BATCH: usize = 128;
const MAX_FILE_HASHES: usize = 32;

/// Normalize relative search match paths to POSIX `/` so `matches[i].path` always matches
/// `file_hashes` keys and `Read`'s `rel_path` consistently across Windows and Unix.
#[cfg(windows)]
fn posix_rel_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s.contains('\\') && !s.starts_with(r"\\?\") {
        PathBuf::from(s.replace('\\', "/"))
    } else {
        path.to_owned()
    }
}

#[cfg(not(windows))]
fn posix_rel_path(path: &Path) -> PathBuf {
    path.to_owned()
}

/// Conservative single-line jump-safety predicate: returns true only when a match on the full
/// file buffer is guaranteed to lie entirely within a single line without anchors or cross-line
/// character classes (`\s`, `\W`, `\D`, negated classes, inline flags, Unicode whitespace, etc.).
fn is_jump_safe(pattern: &str, fixed_strings: bool) -> bool {
    if pattern.is_empty() || pattern.contains(['\n', '\r']) {
        return false;
    }
    if fixed_strings {
        return true;
    }
    const UNSAFE_SUBSTRINGS: &[&str] = &[
        "^", "$", "\\A", "\\z", "\\Z", "\\n", "\\r", "\\s", "\\W", "\\D", "[^", "(?", "[[:", "\\p",
        "\\P", "\\x", "\\u", "\\U", "\\b", "\\B",
    ];
    !UNSAFE_SUBSTRINGS.iter().any(|s| pattern.contains(s))
}

struct GrepSpec {
    glob: Option<globset::GlobMatcher>,
    regex: regex::bytes::Regex,
    literal: Option<memmem::Finder<'static>>,
    jump_safe: bool,
    skip_prefilter: bool,
    max: usize,
    files_only: bool,
    include_ignored: bool,
    include_symbols: bool,
    context: usize,
    max_per_file: Option<usize>,
}

fn compile_grep_spec(
    a: &GrepArgs,
    glob: Option<globset::GlobMatcher>,
    max: usize,
) -> Result<GrepSpec> {
    let pattern = &a.pattern;
    let effective_pattern = if a.fixed_strings {
        regex::escape(pattern)
    } else {
        pattern.clone()
    };
    // Multi-line + CRLF mode ensures line-anchored patterns (`^...`, `...$`) match on
    // every line (both LF and CRLF) during the whole-file fast pre-filter.
    let regex = RegexBuilder::new(&effective_pattern)
        .multi_line(true)
        .crlf(true)
        .case_insensitive(a.case_insensitive)
        .size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    let jump_safe = is_jump_safe(pattern, a.fixed_strings)
        && (a.fixed_strings
            || (!regex.is_match(b"") && !regex.is_match(b"\n") && !regex.is_match(b"\r")));
    let skip_prefilter = !a.fixed_strings
        && (pattern.contains("\\A") || pattern.contains("\\z") || pattern.contains("\\Z"));
    let literal = if a.fixed_strings && !a.case_insensitive && jump_safe {
        Some(memmem::Finder::new(pattern.as_bytes()).into_owned())
    } else {
        None
    };
    Ok(GrepSpec {
        glob,
        regex,
        literal,
        jump_safe,
        skip_prefilter,
        max,
        files_only: a.files_only,
        include_ignored: a.include_ignored,
        include_symbols: a.include_symbols,
        context: a.context.map(|n| n.get() as usize).unwrap_or(0),
        max_per_file: a.max_per_file.map(|n| n.get() as usize),
    })
}

pub fn search(cwd: &Path, query: Search<'_>, policy: &Policy) -> Result<SearchResult> {
    let (pattern, path, filter, max, grep) = match query {
        Search::Glob(a) => (
            &a.pattern,
            a.path.as_deref(),
            Some(a.pattern.as_str()),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            None,
        ),
        Search::Grep(a) => (
            &a.pattern,
            a.path.as_deref(),
            a.glob.as_deref(),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            Some(a),
        ),
    };
    if pattern.len() > 16384 {
        return Err(Failure::invalid("Pattern exceeds 16 KiB"));
    }
    let root = resolve(cwd, path.unwrap_or("."));
    let root = policy.check_canonical(&root)?;
    let no_denied = !policy.has_denied_descendant(&root);
    let glob = filter
        .map(|s| Glob::new(s).map(|g| g.compile_matcher()))
        .transpose()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    match grep {
        None => {
            let include_ignored = matches!(query, Search::Glob(a) if a.include_ignored);
            search_glob(cwd, &root, glob, max, include_ignored, policy, no_denied)
        }
        Some(a) => {
            let spec = compile_grep_spec(a, glob, max)?;
            search_grep(cwd, &root, spec, policy, no_denied)
        }
    }
}

fn configure_walker(
    root: &Path,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
) -> WalkBuilder {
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
    let pol = policy.clone();
    wb.filter_entry(move |e| {
        if !no_denied && !pol.allows_walk(e.path()) {
            return false;
        }
        if !include_ignored
            && e.depth() > 0
            && e.file_type().is_some_and(|t| t.is_dir())
            && is_pruned_dir(e.file_name().to_str().unwrap_or(""))
        {
            return false;
        }
        true
    });
    wb
}

/// Choose single-threaded vs bounded parallel traversal so small directories never pay
/// thread-spawn overhead, while flat directories with many files still grep in parallel.
fn choose_walk_threads(root: &Path, include_ignored: bool, is_grep: bool) -> usize {
    let Ok(rd) = fs::read_dir(root) else {
        return 1;
    };
    let mut subdirs = 0usize;
    let mut files = 0usize;
    for entry in rd.take(64).flatten() {
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                if include_ignored || !is_pruned_dir(entry.file_name().to_str().unwrap_or("")) {
                    subdirs += 1;
                }
            } else if ft.is_file() {
                files += 1;
            }
            if subdirs >= 8 || (is_grep && files >= 32) {
                break;
            }
        }
    }
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if is_grep {
        if subdirs == 0 && files < 32 {
            1
        } else {
            hw.clamp(2, 8)
        }
    } else if subdirs <= 6 {
        1
    } else {
        subdirs.min(6)
    }
}

struct WalkCommon {
    root: PathBuf,
    wire_cwd: WireCwd,
    policy: Policy,
    no_denied: bool,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    deadline: Instant,
    visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
}

fn relative_path<'a>(root: &Path, entry_path: &'a Path) -> &'a Path {
    let relative = entry_path.strip_prefix(root).unwrap_or(entry_path);
    if relative.as_os_str().is_empty() {
        entry_path.file_name().map(Path::new).unwrap_or(relative)
    } else {
        relative
    }
}

// Short-lived stack return value on the hot walk loop; avoid per-entry heap boxing.
#[allow(clippy::large_enum_variant)]
enum PreparedEntry {
    File(DirEntry),
    Control(WalkState),
    LimitHit,
}

fn prepare_file_entry(
    common: &WalkCommon,
    local_visited: &mut usize,
    entry: std::result::Result<DirEntry, ignore::Error>,
) -> PreparedEntry {
    let e = match entry {
        Ok(e) => e,
        Err(_) => {
            common.skipped.fetch_add(1, Ordering::Relaxed);
            return PreparedEntry::Control(WalkState::Continue);
        }
    };
    if !common.no_denied && !common.policy.allows_walk(e.path()) {
        return PreparedEntry::Control(WalkState::Skip);
    }
    let ft = e.file_type();
    if !common.include_ignored
        && e.depth() > 0
        && ft.is_some_and(|t| t.is_dir())
        && is_pruned_dir(e.file_name().to_str().unwrap_or(""))
    {
        return PreparedEntry::Control(WalkState::Skip);
    }
    *local_visited += 1;
    if *local_visited >= VISIT_BATCH {
        let batch = *local_visited;
        *local_visited = 0;
        if common.visited.fetch_add(batch, Ordering::Relaxed) + batch >= MAX_VISITED
            || Instant::now() > common.deadline
        {
            return PreparedEntry::LimitHit;
        }
    }
    if !ft.is_some_and(|t| t.is_file()) {
        return PreparedEntry::Control(WalkState::Continue);
    }
    let relative = relative_path(&common.root, e.path());
    if common.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
        return PreparedEntry::Control(WalkState::Continue);
    }
    PreparedEntry::File(e)
}

struct GlobJob {
    common: WalkCommon,
}
impl GlobJob {
    fn stop(&self) -> WalkState {
        self.common.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
struct GlobThread<'job> {
    job: &'job GlobJob,
    local: Vec<SearchMatch>,
    local_visited: usize,
}
impl Drop for GlobThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty()
            && let Ok(mut guard) = self.job.common.matches.lock()
        {
            guard.append(&mut self.local);
        }
    }
}
impl GlobThread<'_> {
    fn visit_entry(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match prepare_file_entry(&job.common, &mut self.local_visited, entry) {
            PreparedEntry::File(e) => e,
            PreparedEntry::Control(state) => return state,
            PreparedEntry::LimitHit => return job.stop(),
        };
        if self.local.len() >= job.common.max {
            return job.stop();
        }
        let out_path = posix_rel_path(&wire_path_canonical_pre(&job.common.wire_cwd, e.path()));
        self.local.push(SearchMatch {
            path: out_path,
            line: None,
            text: None,
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
        });
        WalkState::Continue
    }
}
impl ParallelVisitor for GlobThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        self.visit_entry(entry)
    }
}
struct GlobBuilder<'job>(&'job GlobJob);
impl<'s> ParallelVisitorBuilder<'s> for GlobBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GlobThread {
            job: self.0,
            local: Vec::new(),
            local_visited: 0,
        })
    }
}
fn search_glob(
    cwd: &Path,
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
) -> Result<SearchResult> {
    let job = GlobJob {
        common: WalkCommon {
            root: root.to_owned(),
            wire_cwd: WireCwd::new(cwd),
            policy: policy.clone(),
            no_denied,
            glob,
            max,
            include_ignored,
            deadline: Instant::now() + WALK_DEADLINE,
            visited: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            overflow: AtomicBool::new(false),
            matches: Mutex::new(Vec::new()),
        },
    };
    let threads = choose_walk_threads(root, include_ignored, false);
    let mut wb = configure_walker(root, include_ignored, policy, no_denied);
    if threads <= 1 {
        let mut visitor = GlobThread {
            job: &job,
            local: Vec::new(),
            local_visited: 0,
        };
        for entry in wb.build() {
            if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                break;
            }
        }
        drop(visitor);
    } else {
        wb.threads(threads);
        wb.build_parallel().visit(&mut GlobBuilder(&job));
    }
    let mut matches = job.common.matches.into_inner().map_err(|_| {
        Failure::new(
            Code::Internal,
            "Parallel glob worker panicked while merging results",
            "Retry the search operation.",
        )
    })?;
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut truncated = job.common.overflow.load(Ordering::Relaxed);
    // Scale output byte budget with caller's explicit `limit` (capped at 256 KiB) so
    // `limit: 2000` is not artificially truncated at ~240 paths.
    let mut budget = WALK_BUDGET_BASE
        .max(max.saturating_mul(160))
        .min(WALK_BUDGET_MAX);
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = m.path.as_os_str().len() + 16;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    Ok(SearchResult {
        root: crate::util::clean_path(root),
        matches: kept,
        file_hashes: BTreeMap::new(),
        truncated,
        skipped: job.common.skipped.load(Ordering::Relaxed),
    })
}

/// Shared, immutable inputs plus the atomic tallies every walk thread updates.
struct GrepJob {
    common: WalkCommon,
    regex: regex::bytes::Regex,
    literal: Option<memmem::Finder<'static>>,
    jump_safe: bool,
    skip_prefilter: bool,
    files_only: bool,
    include_symbols: bool,
    context: usize,
    max_per_file: Option<usize>,
    thread_byte_budget: usize,
    global_byte_budget: usize,
    shared_bytes: AtomicUsize,
    shared_matches: AtomicUsize,
    stop_walk: AtomicBool,
}
impl GrepJob {
    fn stop(&self) -> WalkState {
        self.common.overflow.store(true, Ordering::Relaxed);
        self.stop_walk.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}

fn match_byte_cost(m: &SearchMatch) -> usize {
    let ctx_bytes = m.snippet.as_ref().map_or(0, String::len);
    let sym_bytes = m.enclosing_symbol.as_ref().map_or(0, String::len);
    m.path.as_os_str().len() + m.text.as_ref().map_or(0, String::len) + ctx_bytes + sym_bytes + 48
}

/// Read from `file` into `buf` starting at `buf.len()` until `target` bytes are in `buf`
/// or EOF / `hint_len` is reached. Returns `Some(hit_eof)` on success, `None` on I/O error.
fn read_into_buf(
    file: &mut File,
    buf: &mut Vec<u8>,
    target: usize,
    hint_len: Option<u64>,
) -> Option<bool> {
    let mut total = buf.len();
    if target <= total {
        return Some(false);
    }
    buf.resize(target, 0);
    let mut hit_eof = false;
    while total < target {
        match file.read(&mut buf[total..target]) {
            Ok(0) => {
                hit_eof = true;
                break;
            }
            Ok(n) => {
                total += n;
                if hint_len.is_some_and(|h| total == h as usize && total < target) {
                    hit_eof = true;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    buf.truncate(total);
    Some(hit_eof)
}

fn format_context_snippet(
    all_lines: &[&str],
    match_idx: usize,
    shown: &str,
    context: usize,
) -> String {
    let b_start = match_idx.saturating_sub(context);
    let a_end = (match_idx + 1 + context).min(all_lines.len());
    let max_ln = a_end;
    let width = max_ln.to_string().len();
    let mut buf = String::new();
    for (off, raw_l) in all_lines[b_start..match_idx].iter().enumerate() {
        let l = truncate_chars(raw_l, 500).0;
        let ln = b_start + off + 1;
        let _ = std::fmt::Write::write_fmt(&mut buf, format_args!(" {ln:>width$}: {l}\n"));
    }
    let match_ln = match_idx + 1;
    let _ = std::fmt::Write::write_fmt(&mut buf, format_args!(">{match_ln:>width$}: {shown}"));
    for (off, raw_l) in all_lines[(match_idx + 1)..a_end].iter().enumerate() {
        let l = truncate_chars(raw_l, 500).0;
        let ln = match_ln + off + 1;
        let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("\n {ln:>width$}: {l}"));
    }
    buf
}

enum HitAction {
    Continue,
    FileCapReached,
    StopWalk,
}

struct GrepThread<'job> {
    job: &'job GrepJob,
    local: Vec<SearchMatch>,
    local_bytes: usize,
    scratch: Vec<u8>,
    local_visited: usize,
}

impl GrepThread<'_> {
    /// Two-stage binary-aware reader modeled after ripgrep:
    /// 1. Read up to 8 KiB first and reject immediately if any NUL byte or invalid UTF-8 appears,
    ///    avoiding reading multi-megabyte binary assets (images, audio, models, DLLs) from disk.
    /// 2. Only read the rest (up to 4 MiB) if the 8 KiB probe looks like valid UTF-8 text.
    fn read_file_into_scratch(&mut self, entry: &DirEntry) -> bool {
        let hint_len = entry.metadata().ok().map(|m| m.len());
        if hint_len.is_some_and(|l| l > MAX_GREP_FILE_BYTES) {
            return false;
        }
        let Ok(mut f) = File::open(entry.path()) else {
            return false;
        };
        let probe_target = hint_len
            .map_or(BINARY_PROBE_BYTES, |l| {
                (l as usize).saturating_add(1).min(BINARY_PROBE_BYTES)
            })
            .max(1);
        self.scratch.clear();
        let Some(hit_eof) = read_into_buf(&mut f, &mut self.scratch, probe_target, hint_len) else {
            return false;
        };
        if memchr::memchr(0, &self.scratch).is_some() {
            return false;
        }
        let probe_check = if hit_eof {
            &self.scratch[..]
        } else {
            crate::util::trim_incomplete_utf8_tail(&self.scratch)
        };
        if std::str::from_utf8(probe_check).is_err() {
            return false;
        }
        if hit_eof {
            return (self.scratch.len() as u64) <= MAX_GREP_FILE_BYTES;
        }

        // File is larger than 8 KiB and passed the text probe; read the remainder up to 4 MiB.
        let probe_len = self.scratch.len();
        let full_target = hint_len
            .map(|l| (l as usize).saturating_add(1))
            .unwrap_or(64 * 1024)
            .min(MAX_GREP_FILE_BYTES as usize + 1);
        if read_into_buf(&mut f, &mut self.scratch, full_target, hint_len).is_none() {
            return false;
        }
        if self.scratch.len() == full_target
            && f.take((MAX_GREP_FILE_BYTES + 1).saturating_sub(self.scratch.len() as u64))
                .read_to_end(&mut self.scratch)
                .is_err()
        {
            return false;
        }
        if (self.scratch.len() as u64) > MAX_GREP_FILE_BYTES {
            return false;
        }
        // Fast SIMD NUL check on the remainder (catches binary files with >8 KiB ASCII headers).
        memchr::memchr(0, &self.scratch[probe_len..]).is_none()
    }

    #[inline]
    fn find_first(&self, body: &[u8]) -> Option<usize> {
        if let Some(ref finder) = self.job.literal {
            finder.find(body)
        } else {
            self.job.regex.find(body).map(|m| m.start())
        }
    }

    #[inline]
    fn find_from(&self, body: &[u8], start: usize) -> Option<usize> {
        if let Some(ref finder) = self.job.literal {
            finder.find(&body[start..]).map(|rel| start + rel)
        } else {
            self.job.regex.find_at(body, start).map(|m| m.start())
        }
    }

    #[inline]
    fn is_line_match(&self, line: &[u8]) -> bool {
        if let Some(ref finder) = self.job.literal {
            finder.find(line).is_some()
        } else {
            self.job.regex.is_match(line)
        }
    }

    #[inline]
    fn should_abort_scan(&self, counter: usize) -> bool {
        counter & 1023 == 0
            && (self.job.stop_walk.load(Ordering::Relaxed)
                || Instant::now() > self.job.common.deadline)
    }

    fn record_match(&mut self, m: SearchMatch) -> bool {
        let job = self.job;
        let cost = match_byte_cost(&m);
        let first_match = self.local.is_empty() && job.shared_matches.load(Ordering::Relaxed) == 0;
        if !first_match {
            if self.local_bytes.saturating_add(cost) > job.thread_byte_budget {
                return false;
            }
            let prev = job.shared_bytes.fetch_add(cost, Ordering::Relaxed);
            if prev.saturating_add(cost) > job.global_byte_budget {
                job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                return false;
            }
        } else {
            job.shared_bytes.fetch_add(cost, Ordering::Relaxed);
        }
        self.local_bytes = self.local_bytes.saturating_add(cost);
        job.shared_matches.fetch_add(1, Ordering::Relaxed);
        self.local.push(m);
        true
    }

    fn record_line_hit(
        &mut self,
        rel_path: &Path,
        line_no: usize,
        line: &str,
        file_hits: &mut usize,
        context_lines: Option<(&[&str], usize)>,
    ) -> HitAction {
        if self.job.max_per_file.is_some_and(|cap| *file_hits >= cap) {
            self.job.common.overflow.store(true, Ordering::Relaxed);
            return HitAction::FileCapReached;
        }
        if self.local.len() >= self.job.common.max {
            return HitAction::StopWalk;
        }
        *file_hits += 1;
        let (shown, line_truncated) = truncate_chars(line, 1500);
        let snippet = context_lines.map(|(all_lines, idx)| {
            format_context_snippet(all_lines, idx, &shown, self.job.context)
        });
        if !self.record_match(SearchMatch {
            path: rel_path.to_path_buf(),
            line: Some(line_no),
            text: Some(shown),
            line_truncated: line_truncated.then_some(true),
            snippet,
            enclosing_symbol: None,
        }) {
            return HitAction::StopWalk;
        }
        HitAction::Continue
    }

    fn match_files_only(&mut self, body: &str, rel_path: PathBuf) -> WalkState {
        if !self.job.jump_safe && !body.lines().any(|line| self.is_line_match(line.as_bytes())) {
            return WalkState::Continue;
        }
        if self.local.len() >= self.job.common.max {
            return self.job.stop();
        }
        if !self.record_match(SearchMatch {
            path: rel_path,
            line: None,
            text: None,
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
        }) {
            return self.job.stop();
        }
        WalkState::Continue
    }

    fn scan_with_context(&mut self, body: &str, rel_path: &Path) -> bool {
        let all_lines: Vec<&str> = body.lines().collect();
        let mut file_hits = 0usize;
        for (i, line) in all_lines.iter().enumerate() {
            if self.should_abort_scan(i) {
                return true;
            }
            if !self.is_line_match(line.as_bytes()) {
                continue;
            }
            match self.record_line_hit(rel_path, i + 1, line, &mut file_hits, Some((&all_lines, i)))
            {
                HitAction::Continue => {}
                HitAction::FileCapReached => break,
                HitAction::StopWalk => return true,
            }
        }
        false
    }

    fn scan_jump_safe(&mut self, body: &str, first_start: usize, rel_path: &Path) -> bool {
        // Fast SIMD jump directly from match to match, counting newlines only between hits.
        let b = body.as_bytes();
        let mut cursor_byte = 0usize;
        let mut cursor_line = 1usize;
        let mut cur_pos = Some(first_start);
        let mut checks = 0usize;
        let mut file_hits = 0usize;
        while let Some(m_start) = cur_pos {
            checks += 1;
            if self.should_abort_scan(checks) {
                return true;
            }
            let line_start = memchr::memrchr(b'\n', &b[cursor_byte..m_start])
                .map_or(cursor_byte, |rel| cursor_byte + rel + 1);
            cursor_line += memchr::memchr_iter(b'\n', &b[cursor_byte..line_start]).count();
            let line_end_nl =
                memchr::memchr(b'\n', &b[m_start..]).map_or(b.len(), |rel| m_start + rel);
            let line_end =
                if line_end_nl < b.len() && line_end_nl > line_start && b[line_end_nl - 1] == b'\r'
                {
                    line_end_nl - 1
                } else {
                    line_end_nl
                };
            let line_str = &body[line_start..line_end];
            match self.record_line_hit(rel_path, cursor_line, line_str, &mut file_hits, None) {
                HitAction::Continue => {}
                HitAction::FileCapReached => break,
                HitAction::StopWalk => return true,
            }
            if line_end_nl + 1 >= b.len() {
                break;
            }
            cursor_byte = line_end_nl + 1;
            cursor_line += 1;
            cur_pos = self.find_from(b, cursor_byte);
        }
        false
    }

    fn scan_line_by_line(&mut self, body: &str, rel_path: &Path) -> bool {
        let mut file_hits = 0usize;
        for (i, line) in body.lines().enumerate() {
            if self.should_abort_scan(i) {
                return true;
            }
            if !self.is_line_match(line.as_bytes()) {
                continue;
            }
            match self.record_line_hit(rel_path, i + 1, line, &mut file_hits, None) {
                HitAction::Continue => {}
                HitAction::FileCapReached => break,
                HitAction::StopWalk => return true,
            }
        }
        false
    }

    fn visit_entry(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        if job.stop_walk.load(Ordering::Relaxed) {
            return WalkState::Quit;
        }
        let e = match prepare_file_entry(&job.common, &mut self.local_visited, entry) {
            PreparedEntry::File(e) => e,
            PreparedEntry::Control(state) => return state,
            PreparedEntry::LimitHit => return job.stop(),
        };
        if !self.read_file_into_scratch(&e) {
            job.common.skipped.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        }
        let body_bytes = self
            .scratch
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&self.scratch);
        if body_bytes.is_empty() {
            return WalkState::Continue;
        }
        let first_start = if job.skip_prefilter {
            0
        } else {
            let Some(pos) = self.find_first(body_bytes) else {
                return WalkState::Continue;
            };
            pos
        };
        // Validate full UTF-8 only on files that actually matched (or >8 KiB remainder).
        let scratch = std::mem::take(&mut self.scratch);
        let state = if let Ok(text) = std::str::from_utf8(&scratch) {
            let body = text.strip_prefix('\u{feff}').unwrap_or(text);
            let rel_path = posix_rel_path(&wire_path_canonical_pre(&job.common.wire_cwd, e.path()));
            if job.files_only {
                self.match_files_only(body, rel_path)
            } else {
                let local_start = self.local.len();
                let stopped = if job.context > 0 {
                    self.scan_with_context(body, &rel_path)
                } else if job.jump_safe {
                    self.scan_jump_safe(body, first_start, &rel_path)
                } else {
                    self.scan_line_by_line(body, &rel_path)
                };
                if job.include_symbols
                    && self.local.len() > local_start
                    && scratch.len() <= MAX_SYMBOL_FILE_BYTES
                    && let Ok(parsed) = crate::outline::extract(e.path(), body)
                {
                    for m in &mut self.local[local_start..] {
                        if let Some(line) = m.line {
                            m.enclosing_symbol =
                                crate::outline::enclosing_symbol_at_line(&parsed, line);
                        }
                    }
                }
                if stopped {
                    job.stop()
                } else {
                    WalkState::Continue
                }
            }
        } else {
            job.common.skipped.fetch_add(1, Ordering::Relaxed);
            WalkState::Continue
        };
        self.scratch = scratch;
        state
    }
}
impl Drop for GrepThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty()
            && let Ok(mut guard) = self.job.common.matches.lock()
        {
            guard.append(&mut self.local);
        }
    }
}
impl ParallelVisitor for GrepThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        self.visit_entry(entry)
    }
}
struct GrepBuilder<'job>(&'job GrepJob);
impl<'s> ParallelVisitorBuilder<'s> for GrepBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GrepThread {
            job: self.0,
            local: Vec::new(),
            local_bytes: 0,
            scratch: Vec::with_capacity(64 * 1024),
            local_visited: 0,
        })
    }
}

fn join_relative(base: &Path, rel: &Path) -> PathBuf {
    // Push component-by-component so POSIX `/` in `rel` becomes native `\` on Windows,
    // which is required when `base` carries a verbatim `\\?\` prefix.
    let mut out = base.to_path_buf();
    for c in rel.components() {
        out.push(c);
    }
    out
}

fn compute_file_hashes(cwd: &Path, root: &Path, kept: &[SearchMatch]) -> BTreeMap<String, String> {
    // Lazy SHA-256: compute short hashes ONLY for the final kept unique files (<= 32)
    // rather than hashing hundreds of discarded matches across parallel worker threads.
    let root_is_file = root.is_file();
    let mut file_hashes = BTreeMap::new();
    for m in kept {
        if file_hashes.len() >= MAX_FILE_HASHES {
            break;
        }
        let raw_key = m.path.to_string_lossy();
        let key = if raw_key.starts_with(r"\\?\") {
            raw_key.into_owned()
        } else {
            raw_key.replace('\\', "/")
        };
        if file_hashes.contains_key(&key) {
            continue;
        }
        let disk_path = if root_is_file {
            root.to_path_buf()
        } else if m.path.is_absolute() {
            m.path.clone()
        } else {
            join_relative(cwd, &m.path)
        };
        if let Ok(Some(bytes)) = changes::bytes_no_follow_leaf(&disk_path) {
            let full = super::hash(&bytes);
            file_hashes.insert(key, changes::short_hash(&full).to_owned());
        }
    }
    file_hashes
}

fn search_grep(
    cwd: &Path,
    root: &Path,
    spec: GrepSpec,
    policy: &Policy,
    no_denied: bool,
) -> Result<SearchResult> {
    let max = spec.max;
    let include_ignored = spec.include_ignored;
    let final_budget = WALK_BUDGET_BASE
        .max(max.saturating_mul(256))
        .min(WALK_BUDGET_MAX);
    let global_byte_budget = final_budget.saturating_mul(4).min(WALK_GLOBAL_BYTE_CAP);
    let job = GrepJob {
        common: WalkCommon {
            root: root.to_owned(),
            wire_cwd: WireCwd::new(cwd),
            policy: policy.clone(),
            no_denied,
            glob: spec.glob,
            max,
            include_ignored,
            deadline: Instant::now() + WALK_DEADLINE,
            visited: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            overflow: AtomicBool::new(false),
            matches: Mutex::new(Vec::new()),
        },
        regex: spec.regex,
        literal: spec.literal,
        jump_safe: spec.jump_safe,
        skip_prefilter: spec.skip_prefilter,
        files_only: spec.files_only,
        include_symbols: spec.include_symbols,
        context: spec.context,
        max_per_file: spec.max_per_file,
        thread_byte_budget: final_budget,
        global_byte_budget,
        shared_bytes: AtomicUsize::new(0),
        shared_matches: AtomicUsize::new(0),
        stop_walk: AtomicBool::new(false),
    };
    let threads = choose_walk_threads(root, include_ignored, true);
    let mut wb = configure_walker(root, include_ignored, policy, no_denied);
    if threads <= 1 {
        let mut visitor = GrepThread {
            job: &job,
            local: Vec::new(),
            local_bytes: 0,
            scratch: Vec::with_capacity(64 * 1024),
            local_visited: 0,
        };
        for entry in wb.build() {
            if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                break;
            }
        }
        drop(visitor);
    } else {
        wb.threads(threads);
        wb.build_parallel().visit(&mut GrepBuilder(&job));
    }
    let mut matches = job.common.matches.into_inner().map_err(|_| {
        Failure::new(
            Code::Internal,
            "Parallel grep worker panicked while merging results",
            "Retry the search operation.",
        )
    })?;
    // Parallel collection replaces sequential walk order with a deterministic one:
    // sort, then apply the global cap and byte budget exactly once.
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut truncated = job.common.overflow.load(Ordering::Relaxed);
    let mut budget = final_budget;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = match_byte_cost(&m);
        if kept.len() >= max || (size > budget && !kept.is_empty()) {
            truncated = true;
            break;
        }
        budget = budget.saturating_sub(size);
        kept.push(m);
    }
    let file_hashes = compute_file_hashes(cwd, root, &kept);
    Ok(SearchResult {
        root: crate::util::clean_path(root),
        matches: kept,
        file_hashes,
        truncated,
        skipped: job.common.skipped.load(Ordering::Relaxed),
    })
}
