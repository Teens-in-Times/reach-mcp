// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::engine::GrepThread;
use super::post::read_into_buf;
use crate::files::cache::workspace::{CachedFileEntry, SearchReadResult};
use crate::files::search::{
    BINARY_PROBE_BYTES, MAX_GREP_FILE_BYTES, MAX_SYMBOL_FILE_BYTES, MAX_VISITED, PreparedEntry,
    SearchMatch, VISIT_BATCH, posix_rel_path, prepare_file_entry,
};
use crate::files::wire_path_canonical_pre;
use crate::policy::Policy;
use crate::util::encoding;
use ignore::{DirEntry, WalkState};
use std::{
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScratchRead {
    Skip,
    Utf8,
    NonUtf8Candidate,
}

impl GrepThread<'_> {
    /// Two-stage binary-aware reader modeled after ripgrep:
    /// 1. Read up to 8 KiB first and classify UTF-8 text vs. plausible non-UTF-8 text
    ///    (UTF-16LE/BE or legacy codepages) vs. multi-megabyte binary assets (images, audio,
    ///    models, DLLs, ELF, SQLite) without reading the remainder of binary files from disk.
    /// 2. Read the rest (up to 4 MiB) only for UTF-8 or non-UTF-8 text candidates.
    fn read_file_into_scratch(&mut self, entry: &DirEntry) -> ScratchRead {
        let hint_len = entry.metadata().ok().map(|m| m.len());
        if hint_len.is_some_and(|l| l > MAX_GREP_FILE_BYTES) {
            return ScratchRead::Skip;
        }
        let Ok(mut f) = crate::changes::open_regular_read(entry.path(), true) else {
            return ScratchRead::Skip;
        };
        let probe_target = hint_len
            .map_or(BINARY_PROBE_BYTES, |l| {
                (l as usize).saturating_add(1).min(BINARY_PROBE_BYTES)
            })
            .max(1);
        self.scratch.clear();
        let Some(hit_eof) = read_into_buf(&mut f, &mut self.scratch, probe_target, hint_len) else {
            return ScratchRead::Skip;
        };
        let probe_check_len = if hit_eof {
            self.scratch.len()
        } else {
            crate::util::trim_incomplete_utf8_tail(&self.scratch).len()
        };
        let probe_is_utf8 = memchr::memchr(0, &self.scratch).is_none()
            && std::str::from_utf8(&self.scratch[..probe_check_len]).is_ok();
        if !probe_is_utf8 && !encoding::is_non_utf8_search_candidate(&self.scratch) {
            return ScratchRead::Skip;
        }
        if hit_eof {
            if (self.scratch.len() as u64) > MAX_GREP_FILE_BYTES {
                return ScratchRead::Skip;
            }
            return if probe_is_utf8 {
                ScratchRead::Utf8
            } else {
                ScratchRead::NonUtf8Candidate
            };
        }
        let probe_len = self.scratch.len();
        let full_target = hint_len
            .map(|l| (l as usize).saturating_add(1))
            .unwrap_or(64 * 1024)
            .min(MAX_GREP_FILE_BYTES as usize + 1);
        if read_into_buf(&mut f, &mut self.scratch, full_target, hint_len).is_none() {
            return ScratchRead::Skip;
        }
        if self.scratch.len() == full_target
            && f.take((MAX_GREP_FILE_BYTES + 1).saturating_sub(self.scratch.len() as u64))
                .read_to_end(&mut self.scratch)
                .is_err()
        {
            return ScratchRead::Skip;
        }
        if (self.scratch.len() as u64) > MAX_GREP_FILE_BYTES {
            return ScratchRead::Skip;
        }
        if probe_is_utf8 {
            if memchr::memchr(0, &self.scratch[probe_len..]).is_some() {
                return ScratchRead::Skip;
            }
            if std::str::from_utf8(&self.scratch[probe_check_len..]).is_ok() {
                ScratchRead::Utf8
            } else if encoding::is_non_utf8_search_candidate(&self.scratch) {
                ScratchRead::NonUtf8Candidate
            } else {
                ScratchRead::Skip
            }
        } else {
            ScratchRead::NonUtf8Candidate
        }
    }

    pub(super) fn apply_kind_filter_on_body(
        &mut self,
        path: &Path,
        body: &str,
        local_start: usize,
    ) -> bool {
        let hit_lines: Vec<usize> = self.local[local_start..]
            .iter()
            .filter_map(|m| m.line)
            .collect();
        let allowed = crate::outline::ast_kind::filter_lines_by_kind(
            path,
            body,
            &hit_lines,
            self.job.kind_mask,
        );
        let mut write = local_start;
        for read in local_start..self.local.len() {
            let keep = allowed
                .as_ref()
                .is_some_and(|set| self.local[read].line.is_some_and(|ln| set.contains(&ln)));
            if keep {
                if write != read {
                    self.local.swap(write, read);
                }
                write += 1;
            }
        }
        let removed: Vec<SearchMatch> = self.local.drain(write..).collect();
        for m in removed {
            self.unrecord_match(m);
        }
        if let Some(cap) = self.job.max_per_file {
            let limit_idx = local_start.saturating_add(cap);
            if self.local.len() > limit_idx {
                let excess: Vec<SearchMatch> = self.local.drain(limit_idx..).collect();
                for removed in excess {
                    self.unrecord_match(removed);
                }
                self.job.common.overflow.store(true, Ordering::Relaxed);
            }
        }
        if self.local.len() > self.job.common.max {
            let excess: Vec<SearchMatch> = self.local.drain(self.job.common.max..).collect();
            for removed in excess {
                self.unrecord_match(removed);
            }
            return true;
        }
        false
    }

    pub(super) fn attach_inline_symbols_on_body(
        &mut self,
        path: &Path,
        body: &str,
        local_start: usize,
    ) -> bool {
        let Ok(parsed) = crate::outline::extract(path, body) else {
            return false;
        };
        let mut extra_bytes = 0usize;
        for m in &mut self.local[local_start..] {
            if let Some(line) = m.line {
                m.enclosing_symbol = crate::outline::enclosing_symbol_at_line(&parsed, line);
                if let Some(sym) = m.enclosing_symbol.as_deref() {
                    extra_bytes = extra_bytes.saturating_add(sym.len());
                }
            }
        }
        if extra_bytes > 0 {
            self.local_bytes = self.local_bytes.saturating_add(extra_bytes);
            let prev = self
                .job
                .shared_bytes
                .fetch_add(extra_bytes, Ordering::Relaxed);
            return self.local_bytes >= self.job.thread_byte_budget
                || prev.saturating_add(extra_bytes) >= self.job.global_byte_budget;
        }
        false
    }

    fn scan_utf8_file(
        &mut self,
        path: &Path,
        body: &str,
        raw_len: usize,
        first_start: usize,
    ) -> WalkState {
        let job = self.job;
        let rel_path = posix_rel_path(&wire_path_canonical_pre(&job.common.wire_cwd, path));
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
                    path,
                    body,
                    &hit_lines,
                    job.kind_mask,
                );
                if kept.is_none_or(|set| set.is_empty()) {
                    return WalkState::Continue;
                }
            }
            return self.match_files_only(body, rel_path);
        }
        let local_start = self.local.len();
        let mut stopped = if job.context > 0 {
            self.scan_with_context(body, &rel_path)
        } else if job.jump_safe {
            self.scan_jump_safe(body, first_start, &rel_path)
        } else {
            self.scan_line_by_line(body, &rel_path)
        };
        if job.kind_mask != 0 && self.local.len() > local_start {
            stopped |= self.apply_kind_filter_on_body(path, body, local_start);
        }
        if job.include_symbols && self.local.len() > local_start && raw_len <= MAX_SYMBOL_FILE_BYTES
        {
            stopped |= self.attach_inline_symbols_on_body(path, body, local_start);
        }
        if stopped {
            job.stop()
        } else {
            WalkState::Continue
        }
    }

    fn scan_cached_utf8_bytes(&mut self, path: &Path, raw: &[u8]) -> WalkState {
        let job = self.job;
        let body_bytes = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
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
        match std::str::from_utf8(raw) {
            Ok(text) => {
                let body = text.strip_prefix('\u{feff}').unwrap_or(text);
                self.scan_utf8_file(path, body, raw.len(), first_start)
            }
            Err(_) => self.scan_non_utf8_file(path, raw),
        }
    }

    fn scan_uncached_bytes(&mut self, path: &Path, raw: &[u8]) -> WalkState {
        if raw.is_empty() {
            return WalkState::Continue;
        }
        if memchr::memchr(0, raw).is_none() && std::str::from_utf8(raw).is_ok() {
            self.scan_cached_utf8_bytes(path, raw)
        } else {
            self.scan_non_utf8_file(path, raw)
        }
    }

    fn load_and_scan_with_cache(
        &mut self,
        ws: &crate::files::cache::WorkspaceCache,
        path: &Path,
        hint_len: Option<u64>,
    ) -> WalkState {
        match ws.read_for_search(
            path,
            hint_len,
            MAX_GREP_FILE_BYTES,
            BINARY_PROBE_BYTES,
            &self.job.search_trust,
        ) {
            SearchReadResult::Text(shared) => self.scan_cached_utf8_bytes(path, &shared),
            SearchReadResult::Uncached(raw) => self.scan_uncached_bytes(path, &raw),
            SearchReadResult::SkipBinary | SearchReadResult::SkipUnreadable => {
                self.job.common.skipped.fetch_add(1, Ordering::Relaxed);
                WalkState::Continue
            }
        }
    }

    pub(super) fn visit_cached_entry(
        &mut self,
        entry: &CachedFileEntry,
        policy: &Policy,
        no_denied: bool,
        cancel: Option<&AtomicBool>,
    ) -> WalkState {
        let job = self.job;
        if job.stop_walk.load(Ordering::Relaxed)
            || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return WalkState::Quit;
        }
        self.local_visited += 1;
        if self.local_visited >= VISIT_BATCH {
            let batch = self.local_visited;
            self.local_visited = 0;
            if job.common.visited.fetch_add(batch, Ordering::Relaxed) + batch >= MAX_VISITED
                || Instant::now() > job.common.deadline
            {
                return job.stop();
            }
        }
        if !no_denied && !policy.allows_walk(&entry.abs_path) {
            return WalkState::Continue;
        }
        if job
            .common
            .glob
            .as_ref()
            .is_some_and(|g| !g.is_match(&entry.rel_path))
        {
            return WalkState::Continue;
        }
        if let Some(ref ws) = job.workspace_cache {
            return self.load_and_scan_with_cache(ws, &entry.abs_path, entry.bytes);
        }
        WalkState::Continue
    }

    pub(super) fn visit_entry(
        &mut self,
        entry: std::result::Result<DirEntry, ignore::Error>,
    ) -> WalkState {
        let job = self.job;
        if job.stop_walk.load(Ordering::Relaxed) {
            return WalkState::Quit;
        }
        let e = match prepare_file_entry(&job.common, &mut self.local_visited, entry) {
            PreparedEntry::File(e) => e,
            PreparedEntry::Control(state) => return state,
            PreparedEntry::LimitHit => return job.stop(),
        };
        if let Some(ref ws) = job.workspace_cache {
            let hint_len = e.metadata().ok().map(|m| m.len());
            return self.load_and_scan_with_cache(ws, e.path(), hint_len);
        }
        match self.read_file_into_scratch(&e) {
            ScratchRead::Skip => {
                job.common.skipped.fetch_add(1, Ordering::Relaxed);
                WalkState::Continue
            }
            ScratchRead::NonUtf8Candidate => {
                let scratch = std::mem::take(&mut self.scratch);
                let state = self.scan_non_utf8_file(e.path(), &scratch);
                self.scratch = scratch;
                state
            }
            ScratchRead::Utf8 => {
                let scratch = std::mem::take(&mut self.scratch);
                let state = self.scan_cached_utf8_bytes(e.path(), &scratch);
                self.scratch = scratch;
                state
            }
        }
    }
}
