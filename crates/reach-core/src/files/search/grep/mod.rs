use super::{
    BINARY_PROBE_BYTES, MAX_GREP_FILE_BYTES, MAX_SYMBOL_FILE_BYTES, PreparedEntry, SearchMatch,
    SearchResult, WALK_BUDGET_BASE, WALK_BUDGET_MAX, WALK_DEADLINE, WALK_GLOBAL_BYTE_CAP,
    WalkCommon, choose_walk_threads, configure_walker, posix_rel_path, prepare_file_entry,
};
use crate::files::{WireCwd, wire_path_canonical_pre};
use crate::{
    error::{Code, Failure, Result},
    operation::GrepArgs,
    policy::Policy,
    util::truncate_chars,
};
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkState};
use memchr::memmem;
use regex::bytes::RegexBuilder;
use std::{
    io::Read,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

mod post;
mod scan;
#[cfg(test)]
mod tests;

use post::{attach_passive_enclosing_symbols, compute_file_hashes, match_byte_cost, read_into_buf};

/// Returns true if a regex character class `[...]` contains a range or nested class that could
/// match `\n` (`0x0A`) or `\r` (`0x0D`), while keeping common printable ASCII ranges like
/// `[0-9]` and `[a-z]` on the fast jump-ahead path.
fn has_unsafe_char_class_range(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    let mut at_class_start = false;
    let mut prev_printable: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            prev_printable = None;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_class {
            if b == b'[' {
                in_class = true;
                at_class_start = true;
                prev_printable = None;
            }
            i += 1;
            continue;
        }
        if b == b']' && !at_class_start {
            in_class = false;
            prev_printable = None;
            i += 1;
            continue;
        }
        if b == b'[' {
            // Nested character class / set operator (e.g. `[[a-z]--[b]]`): bail out conservatively.
            return true;
        }
        if b == b'-' && !at_class_start && i + 1 < bytes.len() && bytes[i + 1] != b']' {
            let next = bytes[i + 1];
            let next_safe = !matches!(next, b'\\' | b'[' | b'-') && (0x20..=0x7e).contains(&next);
            let prev_safe = prev_printable.is_some_and(|p| (0x20..=0x7e).contains(&p));
            if !(prev_safe && next_safe) {
                return true;
            }
            prev_printable = None;
            i += 2;
            continue;
        }
        if at_class_start && b == b'^' {
            return true;
        }
        at_class_start = false;
        prev_printable = (0x20..=0x7e).contains(&b).then_some(b);
        i += 1;
    }
    in_class
}

fn is_jump_safe(pattern: &str, fixed_strings: bool) -> bool {
    if pattern.is_empty() || pattern.contains(['\n', '\r']) {
        return false;
    }
    if fixed_strings {
        return true;
    }
    const UNSAFE_SUBSTRINGS: &[&str] = &[
        "^", "$", "\\A", "\\z", "\\Z", "\\n", "\\r", "\\t", "\\v", "\\f", "\\a", "\\0", "\\s",
        "\\W", "\\D", "[^", "(?", "[[:", "\\p", "\\P", "\\x", "\\u", "\\U", "\\b", "\\B",
    ];
    !UNSAFE_SUBSTRINGS.iter().any(|s| pattern.contains(s)) && !has_unsafe_char_class_range(pattern)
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
    kind_mask: u8,
    notice: Option<String>,
}

pub(super) fn compile_grep_spec(
    a: &GrepArgs,
    glob: Option<globset::GlobMatcher>,
    max: usize,
) -> Result<GrepSpec> {
    let pattern = &a.pattern;
    let mut fixed_strings = a.fixed_strings;
    let mut notice: Option<String> = None;
    let effective_pattern = if fixed_strings {
        regex::escape(pattern)
    } else {
        pattern.clone()
    };
    // Multi-line + CRLF mode ensures line-anchored patterns (`^...`, `...$`) match on
    // every line (both LF and CRLF) during the whole-file fast pre-filter.
    let build_re = |pat: &str| {
        RegexBuilder::new(pat)
            .multi_line(true)
            .crlf(true)
            .case_insensitive(a.case_insensitive)
            .size_limit(2 * 1024 * 1024)
            .build()
    };
    let regex = match build_re(&effective_pattern) {
        Ok(r) => r,
        Err(regex::Error::Syntax(_)) if !fixed_strings => {
            fixed_strings = true;
            notice = Some("[grep: invalid regex syntax, auto-matched as literal]".to_owned());
            build_re(&regex::escape(pattern)).map_err(|e| {
                Failure::new(
                    Code::InvalidArguments,
                    format!("Invalid pattern: {e}"),
                    "Shorten or simplify the search pattern.",
                )
            })?
        }
        Err(e) => {
            return Err(Failure::new(
                Code::InvalidArguments,
                format!("Invalid regex pattern: {e}"),
                "Pass fixed_strings: true for literal search, or escape regex metacharacters (e.g. \\{).",
            ));
        }
    };
    let jump_safe = is_jump_safe(pattern, fixed_strings)
        && (fixed_strings
            || (!regex.is_match(b"") && !regex.is_match(b"\n") && !regex.is_match(b"\r")));
    let skip_prefilter = !fixed_strings
        && (pattern.contains("\\A") || pattern.contains("\\z") || pattern.contains("\\Z"));
    let kind_mask = match a.kind.as_deref() {
        Some(list) if !list.is_empty() => {
            let mut mask = 0u8;
            for item in list {
                mask |= crate::outline::ast_kind::parse_kind_mask(item)?;
            }
            mask
        }
        _ => 0,
    };
    if kind_mask != 0 && cfg!(not(feature = "ast")) {
        return Err(Failure::invalid(
            "grep `kind` filter requires the `ast` feature (disabled in this build)",
        ));
    }
    let literal = if fixed_strings && !a.case_insensitive && jump_safe {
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
        kind_mask,
        notice,
    })
}

pub(super) struct GrepJob {
    pub(super) common: WalkCommon,
    pub(super) regex: regex::bytes::Regex,
    pub(super) literal: Option<memmem::Finder<'static>>,
    pub(super) jump_safe: bool,
    pub(super) skip_prefilter: bool,
    pub(super) files_only: bool,
    pub(super) include_symbols: bool,
    pub(super) context: usize,
    pub(super) max_per_file: Option<usize>,
    pub(super) kind_mask: u8,
    pub(super) thread_byte_budget: usize,
    pub(super) global_byte_budget: usize,
    pub(super) shared_bytes: AtomicUsize,
    pub(super) shared_matches: AtomicUsize,
    pub(super) stop_walk: AtomicBool,
}

impl GrepJob {
    pub(super) fn stop(&self) -> WalkState {
        self.common.overflow.store(true, Ordering::Relaxed);
        self.stop_walk.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}

pub(super) enum HitAction {
    Continue,
    FileCapReached,
    StopWalk,
}

pub(super) struct GrepThread<'job> {
    pub(super) job: &'job GrepJob,
    pub(super) local: Vec<SearchMatch>,
    pub(super) local_bytes: usize,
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
        let Ok(mut f) = crate::changes::open_regular_read(entry.path(), true) else {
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
    pub(super) fn find_from(&self, body: &[u8], start: usize) -> Option<usize> {
        if let Some(ref finder) = self.job.literal {
            finder.find(&body[start..]).map(|rel| start + rel)
        } else {
            self.job.regex.find_at(body, start).map(|m| m.start())
        }
    }

    #[inline]
    pub(super) fn is_line_match(&self, line: &[u8]) -> bool {
        if let Some(ref finder) = self.job.literal {
            finder.find(line).is_some()
        } else {
            self.job.regex.is_match(line)
        }
    }

    #[inline]
    pub(super) fn should_abort_scan(&self, counter: usize) -> bool {
        counter & 1023 == 0
            && (self.job.stop_walk.load(Ordering::Relaxed)
                || Instant::now() > self.job.common.deadline)
    }

    pub(super) fn record_match(&mut self, m: SearchMatch) -> bool {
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

    pub(super) fn record_line_hit(
        &mut self,
        rel_path: &Path,
        line_no: usize,
        line: &str,
        file_hits: &mut usize,
    ) -> HitAction {
        if self.job.kind_mask == 0 {
            if self.job.max_per_file.is_some_and(|cap| *file_hits >= cap) {
                self.job.common.overflow.store(true, Ordering::Relaxed);
                return HitAction::FileCapReached;
            }
            if self.local.len() >= self.job.common.max {
                return HitAction::StopWalk;
            }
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
            bytes: None,
            mtime_unix: None,
        }) {
            return HitAction::StopWalk;
        }
        HitAction::Continue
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
                if job.kind_mask != 0 {
                    let hit_lines: Vec<usize> = body
                        .lines()
                        .enumerate()
                        .filter_map(|(idx, line)| {
                            self.is_line_match(line.as_bytes()).then_some(idx + 1)
                        })
                        .collect();
                    let kept = crate::outline::ast_kind::filter_lines_by_kind(
                        e.path(),
                        body,
                        &hit_lines,
                        job.kind_mask,
                    );
                    if kept.is_none_or(|set| set.is_empty()) {
                        self.scratch = scratch;
                        return WalkState::Continue;
                    }
                }
                self.match_files_only(body, rel_path)
            } else {
                let local_start = self.local.len();
                let mut stopped = if job.context > 0 {
                    self.scan_with_context(body, &rel_path)
                } else if job.jump_safe {
                    self.scan_jump_safe(body, first_start, &rel_path)
                } else {
                    self.scan_line_by_line(body, &rel_path)
                };
                if job.kind_mask != 0 && self.local.len() > local_start {
                    let hit_lines: Vec<usize> = self.local[local_start..]
                        .iter()
                        .filter_map(|m| m.line)
                        .collect();
                    let allowed = crate::outline::ast_kind::filter_lines_by_kind(
                        e.path(),
                        body,
                        &hit_lines,
                        job.kind_mask,
                    );
                    let mut idx = local_start;
                    while idx < self.local.len() {
                        let keep = allowed.as_ref().is_some_and(|set| {
                            self.local[idx].line.is_some_and(|ln| set.contains(&ln))
                        });
                        if keep {
                            idx += 1;
                        } else {
                            let removed = self.local.remove(idx);
                            let cost = match_byte_cost(&removed);
                            self.local_bytes = self.local_bytes.saturating_sub(cost);
                            job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                            job.shared_matches.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    if let Some(cap) = job.max_per_file {
                        let limit_idx = local_start.saturating_add(cap);
                        if self.local.len() > limit_idx {
                            for removed in self.local.drain(limit_idx..) {
                                let cost = match_byte_cost(&removed);
                                self.local_bytes = self.local_bytes.saturating_sub(cost);
                                job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                                job.shared_matches.fetch_sub(1, Ordering::Relaxed);
                            }
                            job.common.overflow.store(true, Ordering::Relaxed);
                        }
                    }
                    if self.local.len() > job.common.max {
                        for removed in self.local.drain(job.common.max..) {
                            let cost = match_byte_cost(&removed);
                            self.local_bytes = self.local_bytes.saturating_sub(cost);
                            job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                            job.shared_matches.fetch_sub(1, Ordering::Relaxed);
                        }
                        stopped = true;
                    }
                }
                if job.include_symbols
                    && self.local.len() > local_start
                    && scratch.len() <= MAX_SYMBOL_FILE_BYTES
                    && let Ok(parsed) = crate::outline::extract(e.path(), body)
                {
                    let mut extra_bytes = 0usize;
                    for m in &mut self.local[local_start..] {
                        if let Some(line) = m.line {
                            m.enclosing_symbol =
                                crate::outline::enclosing_symbol_at_line(&parsed, line);
                            if let Some(sym) = m.enclosing_symbol.as_deref() {
                                extra_bytes = extra_bytes.saturating_add(sym.len());
                            }
                        }
                    }
                    if extra_bytes > 0 {
                        self.local_bytes = self.local_bytes.saturating_add(extra_bytes);
                        let prev = job.shared_bytes.fetch_add(extra_bytes, Ordering::Relaxed);
                        if self.local_bytes >= job.thread_byte_budget
                            || prev.saturating_add(extra_bytes) >= job.global_byte_budget
                        {
                            stopped = true;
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
        kind_mask: spec.kind_mask,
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
    if !job.files_only && !job.include_symbols && kept.len() <= 20 {
        attach_passive_enclosing_symbols(cwd, root, &mut kept);
    }
    let (file_hashes, observed_hashes) = compute_file_hashes(cwd, root, &kept);
    Ok(SearchResult {
        root: crate::util::clean_path(root),
        matches: kept,
        file_hashes,
        truncated,
        skipped: job.common.skipped.load(Ordering::Relaxed),
        notice: spec.notice,
        observed_hashes,
    })
}
