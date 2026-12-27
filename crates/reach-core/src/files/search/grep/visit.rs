use super::engine::GrepThread;
use super::post::read_into_buf;
use crate::files::search::{
    BINARY_PROBE_BYTES, MAX_GREP_FILE_BYTES, MAX_SYMBOL_FILE_BYTES, PreparedEntry, SearchMatch,
    posix_rel_path, prepare_file_entry,
};
use crate::files::wire_path_canonical_pre;
use ignore::{DirEntry, WalkState};
use std::{io::Read, path::Path, sync::atomic::Ordering};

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

    fn apply_kind_filter(&mut self, path: &Path, body: &str, local_start: usize) -> bool {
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

    fn attach_inline_symbols(&mut self, path: &Path, body: &str, local_start: usize) -> bool {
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
            stopped |= self.apply_kind_filter(path, body, local_start);
        }
        if job.include_symbols && self.local.len() > local_start && raw_len <= MAX_SYMBOL_FILE_BYTES
        {
            stopped |= self.attach_inline_symbols(path, body, local_start);
        }
        if stopped {
            job.stop()
        } else {
            WalkState::Continue
        }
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
        let state = match std::str::from_utf8(&scratch) {
            Ok(text) => {
                let body = text.strip_prefix('\u{feff}').unwrap_or(text);
                self.scan_utf8_file(e.path(), body, scratch.len(), first_start)
            }
            Err(_) => {
                job.common.skipped.fetch_add(1, Ordering::Relaxed);
                WalkState::Continue
            }
        };
        self.scratch = scratch;
        state
    }
}
