// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::engine::{GrepThread, HitAction};
use crate::files::search::{SearchMatch, posix_rel_path};
use crate::files::wire_path_canonical_pre;
use crate::util::{encoding, truncate_chars_cow};
use ignore::WalkState;
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

/// Non-fatal marker recorded on `SearchMatch::enclosing_symbol` when a non-UTF-8 file required
/// lossy `U+FFFD` replacement during fallback `grep` decoding.
pub(crate) const LOSSY_DECODE_WARNING: &str = "lossy decode";

#[inline]
fn decimal_width(n: usize) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

struct PendingContextMatch<'a> {
    line_no: usize,
    shown: String,
    line_truncated: bool,
    prev: Vec<(usize, &'a str)>,
    after: Vec<(usize, &'a str)>,
    remaining_after: usize,
}

impl PendingContextMatch<'_> {
    fn format_snippet(&self) -> String {
        let max_ln = self.after.last().map_or(self.line_no, |(ln, _)| *ln);
        let width = decimal_width(max_ln);
        let line_overhead = width + 4; // ` ` or `\n` + `>`/` ` + digits + `: `
        let prev_bytes: usize = self
            .prev
            .iter()
            .map(|(_, l)| line_overhead + l.len().min(500))
            .sum();
        let after_bytes: usize = self
            .after
            .iter()
            .map(|(_, l)| line_overhead + l.len().min(500))
            .sum();
        let cap = prev_bytes + (width + 3 + self.shown.len()) + after_bytes;
        let mut snippet = String::with_capacity(cap);
        for &(ln, raw_l) in &self.prev {
            let (l, _) = truncate_chars_cow(raw_l, 500);
            let _ = std::fmt::Write::write_fmt(&mut snippet, format_args!(" {ln:>width$}: {l}\n"));
        }
        let _ = std::fmt::Write::write_fmt(
            &mut snippet,
            format_args!(">{:>width$}: {}", self.line_no, self.shown),
        );
        for &(ln, raw_l) in &self.after {
            let (l, _) = truncate_chars_cow(raw_l, 500);
            let _ = std::fmt::Write::write_fmt(&mut snippet, format_args!("\n {ln:>width$}: {l}"));
        }
        snippet
    }

    fn into_match(self, rel_path: &Path) -> SearchMatch {
        let snippet = self.format_snippet();
        SearchMatch {
            path: rel_path.to_path_buf(),
            line: Some(self.line_no),
            text: Some(self.shown),
            line_truncated: self.line_truncated.then_some(true),
            snippet: Some(snippet),
            enclosing_symbol: None,
            bytes: None,
            mtime_unix: None,
        }
    }
}

impl GrepThread<'_> {
    pub(super) fn match_files_only(&mut self, body: &str, rel_path: PathBuf) -> WalkState {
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
            bytes: None,
            mtime_unix: None,
        }) {
            return self.job.stop();
        }
        WalkState::Continue
    }

    pub(super) fn scan_with_context(&mut self, body: &str, rel_path: &Path) -> bool {
        let context = self.job.context;
        let mut before: VecDeque<(usize, &str)> = VecDeque::with_capacity(context);
        let mut pending: VecDeque<PendingContextMatch<'_>> = VecDeque::new();
        let mut file_hits = 0usize;
        let mut capped = false;
        let mut budget_exhausted = false;
        let mut scan_aborted = false;
        let mut hit_global_cap = false;

        for (i, line) in body.lines().enumerate() {
            if self.should_abort_scan(i) {
                scan_aborted = true;
                break;
            }
            let line_no = i + 1;
            for item in &mut pending {
                if item.remaining_after > 0 {
                    item.after.push((line_no, line));
                    item.remaining_after -= 1;
                }
            }
            while pending.front().is_some_and(|f| f.remaining_after == 0) {
                let Some(done) = pending.pop_front() else {
                    break;
                };
                if !self.record_match(done.into_match(rel_path)) {
                    budget_exhausted = true;
                    break;
                }
            }
            if budget_exhausted {
                break;
            }
            if !capped && self.is_line_match(line.as_bytes()) {
                if self.job.kind_mask == 0
                    && self.job.max_per_file.is_some_and(|cap| file_hits >= cap)
                {
                    self.job.common.overflow.store(true, Ordering::Relaxed);
                    capped = true;
                } else if self.job.kind_mask == 0
                    && self.local.len() + pending.len() >= self.job.common.max
                {
                    capped = true;
                    hit_global_cap = true;
                } else {
                    file_hits += 1;
                    let (shown, line_truncated) = truncate_chars_cow(line, 1500);
                    let prev: Vec<(usize, &str)> = before.iter().copied().collect();
                    pending.push_back(PendingContextMatch {
                        line_no,
                        shown: shown.into_owned(),
                        line_truncated,
                        prev,
                        after: Vec::with_capacity(context),
                        remaining_after: context,
                    });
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
            while let Some(done) = pending.pop_front() {
                if !self.record_match(done.into_match(rel_path)) {
                    return true;
                }
            }
        }
        budget_exhausted || scan_aborted || hit_global_cap
    }

    pub(super) fn scan_jump_safe(
        &mut self,
        body: &str,
        first_start: usize,
        rel_path: &Path,
    ) -> bool {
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

    pub(super) fn scan_line_by_line(&mut self, body: &str, rel_path: &Path) -> bool {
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

    /// Fallback scanner for non-UTF-8 text files (UTF-16LE/BE, Windows-1252, IBM866, and active
    /// Windows codepages). Rejects binary/NUL payloads by incrementing `skipped`, and annotates
    /// matches with `[lossy decode]` when fallback decoding required `U+FFFD` replacement.
    pub(super) fn scan_non_utf8_file(&mut self, path: &Path, raw_bytes: &[u8]) -> WalkState {
        let job = self.job;
        let Ok(decoded) = encoding::decode_text_bytes_for_search(raw_bytes) else {
            job.common.skipped.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        };
        let body = decoded.text.as_ref();
        if body.is_empty() {
            return WalkState::Continue;
        }
        let first_start = if job.skip_prefilter {
            0
        } else {
            let Some(pos) = self.find_first(body.as_bytes()) else {
                return WalkState::Continue;
            };
            pos
        };
        let rel_path = posix_rel_path(&wire_path_canonical_pre(&job.common.wire_cwd, path));
        let local_start = self.local.len();
        let state = if job.files_only {
            if job.kind_mask != 0 {
                let hit_lines: Vec<usize> = body
                    .lines()
                    .enumerate()
                    .filter_map(|(idx, line)| {
                        self.is_line_match(line.as_bytes()).then_some(idx + 1)
                    })
                    .collect();
                let kept = crate::outline::ast_kind::filter_lines_by_kind(
                    path,
                    body,
                    &hit_lines,
                    job.kind_mask,
                );
                if kept.is_none_or(|set| set.is_empty()) {
                    return WalkState::Continue;
                }
            }
            self.match_files_only(body, rel_path)
        } else {
            let mut stopped = if job.context > 0 {
                self.scan_with_context(body, &rel_path)
            } else if job.jump_safe {
                self.scan_jump_safe(body, first_start, &rel_path)
            } else {
                self.scan_line_by_line(body, &rel_path)
            };
            if (job.kind_mask != 0 || job.include_symbols) && self.local.len() > local_start {
                stopped |=
                    self.apply_ast_filters_and_symbols(path, body, raw_bytes.len(), local_start);
            }
            if stopped {
                job.stop()
            } else {
                WalkState::Continue
            }
        };

        if decoded.encoding.lossy && self.local.len() > local_start {
            let mut extra_bytes = 0usize;
            for m in &mut self.local[local_start..] {
                match m.enclosing_symbol.as_mut() {
                    Some(sym) => {
                        let suffix = format!(" [{LOSSY_DECODE_WARNING}]");
                        extra_bytes = extra_bytes.saturating_add(suffix.len());
                        sym.push_str(&suffix);
                    }
                    None => {
                        extra_bytes = extra_bytes.saturating_add(LOSSY_DECODE_WARNING.len());
                        m.enclosing_symbol = Some(LOSSY_DECODE_WARNING.to_owned());
                    }
                }
            }
            let _ = self.add_extra_bytes(extra_bytes);
        }
        state
    }
}
