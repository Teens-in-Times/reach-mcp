use super::{
    BINARY_PROBE_BYTES, MAX_FILE_HASHES, MAX_GREP_FILE_BYTES, MAX_SYMBOL_FILE_BYTES, PreparedEntry,
    SearchMatch, SearchResult, WALK_BUDGET_BASE, WALK_BUDGET_MAX, WALK_DEADLINE,
    WALK_GLOBAL_BYTE_CAP, WalkCommon, choose_walk_threads, configure_walker, posix_rel_path,
    prepare_file_entry,
};
use crate::files::{WireCwd, wire_path_canonical_pre};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::GrepArgs,
    policy::Policy,
    util::truncate_chars,
};
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkState};
use memchr::memmem;
use regex::bytes::RegexBuilder;
use std::{
    collections::{BTreeMap, VecDeque},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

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

pub(super) struct GrepSpec {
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

pub(super) fn compile_grep_spec(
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
        if !self.record_match(SearchMatch {
            path: rel_path.to_path_buf(),
            line: Some(line_no),
            text: Some(shown),
            line_truncated: line_truncated.then_some(true),
            snippet: None,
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
        let context = self.job.context;
        let mut before: VecDeque<(usize, &str)> = VecDeque::with_capacity(context);
        type PendingCtx<'a> = (
            usize,
            String,
            bool,
            Vec<(usize, &'a str)>,
            Vec<(usize, &'a str)>,
            usize,
        );
        let mut pending: VecDeque<PendingCtx<'_>> = VecDeque::new();
        let mut file_hits = 0usize;
        let mut capped = false;
        let mut budget_exhausted = false;
        let mut scan_aborted = false;
        let mut hit_global_cap = false;

        let flush_one = |this: &mut Self,
                         line_no: usize,
                         shown: String,
                         line_truncated: bool,
                         prev: Vec<(usize, &str)>,
                         after: Vec<(usize, &str)>|
         -> bool {
            let max_ln = after.last().map_or(line_no, |(ln, _)| *ln);
            let width = max_ln.to_string().len();
            let mut snippet = String::new();
            for (ln, raw_l) in prev {
                let l = truncate_chars(raw_l, 500).0;
                let _ =
                    std::fmt::Write::write_fmt(&mut snippet, format_args!(" {ln:>width$}: {l}\n"));
            }
            let _ = std::fmt::Write::write_fmt(
                &mut snippet,
                format_args!(">{line_no:>width$}: {shown}"),
            );
            for (ln, raw_l) in after {
                let l = truncate_chars(raw_l, 500).0;
                let _ =
                    std::fmt::Write::write_fmt(&mut snippet, format_args!("\n {ln:>width$}: {l}"));
            }
            this.record_match(SearchMatch {
                path: rel_path.to_path_buf(),
                line: Some(line_no),
                text: Some(shown),
                line_truncated: line_truncated.then_some(true),
                snippet: Some(snippet),
                enclosing_symbol: None,
            })
        };

        for (i, line) in body.lines().enumerate() {
            if self.should_abort_scan(i) {
                scan_aborted = true;
                break;
            }
            let line_no = i + 1;
            for item in &mut pending {
                if item.5 > 0 {
                    item.4.push((line_no, line));
                    item.5 -= 1;
                }
            }
            while let Some(front) = pending.front() {
                if front.5 == 0 {
                    let Some((m_ln, shown, line_truncated, prev, after, _)) = pending.pop_front()
                    else {
                        break;
                    };
                    if !flush_one(self, m_ln, shown, line_truncated, prev, after) {
                        budget_exhausted = true;
                        break;
                    }
                } else {
                    break;
                }
            }
            if budget_exhausted {
                break;
            }
            if !capped && self.is_line_match(line.as_bytes()) {
                if self.job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    self.job.common.overflow.store(true, Ordering::Relaxed);
                    capped = true;
                } else if self.local.len() + pending.len() >= self.job.common.max {
                    capped = true;
                    hit_global_cap = true;
                } else {
                    file_hits += 1;
                    let (shown, line_truncated) = truncate_chars(line, 1500);
                    let prev: Vec<(usize, &str)> = before.iter().copied().collect();
                    pending.push_back((
                        line_no,
                        shown,
                        line_truncated,
                        prev,
                        Vec::with_capacity(context),
                        context,
                    ));
                }
            }
            if capped && pending.is_empty() {
                break;
            }
            if context > 0 {
                if before.len() == context {
                    before.pop_front();
                }
                before.push_back((line_no, line));
            }
        }
        if !budget_exhausted {
            while let Some((m_ln, shown, line_truncated, prev, after, _)) = pending.pop_front() {
                if !flush_one(self, m_ln, shown, line_truncated, prev, after) {
                    return true;
                }
            }
        }
        budget_exhausted || scan_aborted || hit_global_cap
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
            match self.record_line_hit(rel_path, cursor_line, line_str, &mut file_hits) {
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
            match self.record_line_hit(rel_path, i + 1, line, &mut file_hits) {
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
            let full = crate::util::hash(&bytes);
            file_hashes.insert(key, changes::wire_hash(&full).to_owned());
        }
    }
    file_hashes
}

pub(super) fn search_grep(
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

#[cfg(test)]
mod tests {
    use super::super::{Search, search};
    use crate::auth::{PathMode, Principal};
    use crate::operation::GrepArgs;
    use crate::policy::Policy;

    #[test]
    fn grep_with_context_flushes_pending_matches_when_global_max_hit() {
        let dir = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let auth = state.path().join("credentials.json");
        std::fs::write(&auth, "{}").unwrap();
        let file = dir.path().join("hits.txt");
        std::fs::write(&file, "hit 1\nhit 2\nhit 3\ntail 4\ntail 5\n").unwrap();
        let cfg = crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: auth,
            default_cwd: dir.path().to_path_buf(),
            state_dir: state.path().to_path_buf(),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
        };
        let mut principal = Principal::full("tester");
        principal.path_mode = PathMode::Allow;
        principal.roots = vec![dir.path().to_path_buf()];
        let policy = Policy::new(&cfg, &principal).unwrap();
        let args: GrepArgs = serde_json::from_value(serde_json::json!({
            "pattern": "hit",
            "fixed_strings": true,
            "case_insensitive": false,
            "include_ignored": true,
            "context": 3,
            "limit": 2
        }))
        .unwrap();
        let res = search(dir.path(), Search::Grep(&args), &policy).unwrap();
        assert_eq!(
            res.matches.len(),
            2,
            "must not drop pending matches at global max"
        );
        assert_eq!(res.matches[0].line, Some(1));
        assert_eq!(res.matches[1].line, Some(2));
        assert!(res.truncated);
        let snip0 = res.matches[0].snippet.as_deref().unwrap_or("");
        assert!(
            snip0.contains("tail 4"),
            "expected after-context on line 1: {snip0}"
        );
    }
}
