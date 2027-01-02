//! Lightweight per-cell live output ring buffer and incremental delta / idle-stuck snapshots.
use crate::{
    jobs::{clean_terminal_noise, decode_text_bytes, trim_incomplete_utf8_tail},
    util::lock_or_recover,
};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Duration, Instant},
};

const LIVE_TAIL_RING_CAP: usize = 4096;
const PEEK_MILESTONE_STACK_CAP: usize = 512;
const IDLE_STUCK_SECS: u64 = 10;

struct LiveTailRing {
    ring: VecDeque<u8>,
    total_bytes: u64,
    read_cursor: u64,
    last_seq: u64,
}

impl LiveTailRing {
    fn new() -> Self {
        Self {
            ring: VecDeque::new(),
            total_bytes: 0,
            read_cursor: 0,
            last_seq: 0,
        }
    }

    /// Copy at most the trailing `512` bytes of the ring into `out` on the stack without
    /// mutating `read_cursor` or allocating on the heap.
    fn peek_tail_stack(&self, out: &mut [u8; PEEK_MILESTONE_STACK_CAP]) -> (usize, bool) {
        let (s1, s2) = self.ring.as_slices();
        let ring_len = s1.len() + s2.len();
        if ring_len == 0 {
            return (0, false);
        }
        let take = ring_len.min(PEEK_MILESTONE_STACK_CAP);
        let start_idx = ring_len - take;
        if start_idx < s1.len() {
            let first_len = s1.len() - start_idx;
            out[..first_len].copy_from_slice(&s1[start_idx..]);
            if take > first_len {
                let second_len = take - first_len;
                out[first_len..take].copy_from_slice(&s2[..second_len]);
            }
        } else {
            let s2_start = start_idx - s1.len();
            out[..take].copy_from_slice(&s2[s2_start..s2_start + take]);
        }
        let mid_stream = self.total_bytes > (take as u64);
        (take, mid_stream)
    }

    fn push(&mut self, chunk: &[u8], seq: u64) {
        self.last_seq = seq;
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        if chunk.len() >= LIVE_TAIL_RING_CAP {
            self.ring.clear();
            self.ring.extend(&chunk[chunk.len() - LIVE_TAIL_RING_CAP..]);
        } else {
            let overflow = (self.ring.len() + chunk.len()).saturating_sub(LIVE_TAIL_RING_CAP);
            if overflow > 0 {
                self.ring.drain(..overflow);
            }
            self.ring.extend(chunk);
        }
    }

    fn copy_ring_range(&self, start_idx: usize, len: usize, out: &mut Vec<u8>) {
        if len == 0 {
            return;
        }
        let (s1, s2) = self.ring.as_slices();
        let end_idx = start_idx + len;
        if start_idx < s1.len() {
            let first_end = end_idx.min(s1.len());
            out.extend_from_slice(&s1[start_idx..first_end]);
            if end_idx > s1.len() {
                out.extend_from_slice(&s2[..end_idx - s1.len()]);
            }
        } else {
            let s2_start = start_idx - s1.len();
            let s2_end = end_idx - s1.len();
            out.extend_from_slice(&s2[s2_start..s2_end]);
        }
    }

    fn read_delta(&mut self, max_bytes: usize, idle: u64) -> (Option<String>, bool) {
        let delta_bytes = self.total_bytes.saturating_sub(self.read_cursor);
        if delta_bytes == 0 {
            return (None, false);
        }
        let ring_len = self.ring.len() as u64;
        let jumped_mid_stream = delta_bytes > ring_len;
        let available = if jumped_mid_stream {
            self.ring.len()
        } else {
            delta_bytes as usize
        };
        let start_idx = self.ring.len().saturating_sub(available);
        let base_cursor = self.total_bytes.saturating_sub(available as u64);
        let mut take = available.min(max_bytes.max(1));
        let mut raw = Vec::with_capacity(take);
        self.copy_ring_range(start_idx, take, &mut raw);
        let mut lead = 0usize;
        if jumped_mid_stream {
            while lead < raw.len().min(3) && (raw[lead] & 0xC0) == 0x80 {
                lead += 1;
            }
        }
        let mut trimmed = trim_incomplete_utf8_tail(&raw[lead..]);
        let mut held_back = raw.len().saturating_sub(lead + trimmed.len());
        // Avoid stalling when `max_bytes` < 4 and the remaining bytes already contain a full UTF-8 char.
        if trimmed.is_empty() && held_back > 0 && available > take {
            let lead_byte = raw[lead];
            let needed = if (lead_byte & 0xE0) == 0xC0 {
                2
            } else if (lead_byte & 0xF0) == 0xE0 {
                3
            } else if (lead_byte & 0xF8) == 0xF0 {
                4
            } else {
                take - lead
            };
            let target = (lead + needed).min(available);
            if target > take {
                self.copy_ring_range(start_idx + take, target - take, &mut raw);
                take = target;
                trimmed = trim_incomplete_utf8_tail(&raw[lead..]);
                held_back = raw.len().saturating_sub(lead + trimmed.len());
            }
        }
        // Hold back up to 3 trailing incomplete UTF-8 bytes so the next poll completes the char,
        // unless all buffered bytes were read and output has been idle >= IDLE_STUCK_SECS.
        let (slice, advance_to, stuck_idle) =
            if held_back > 0 && take == available && idle >= IDLE_STUCK_SECS {
                (&raw[lead..], self.total_bytes, true)
            } else {
                let consumed = (lead + trimmed.len()) as u64;
                (trimmed, base_cursor.saturating_add(consumed), false)
            };
        self.read_cursor = advance_to;
        let cleaned = clean_terminal_noise(&decode_text_bytes(slice).0);
        ((!cleaned.is_empty()).then_some(cleaned), stuck_idle)
    }
}

struct LiveTailState {
    stdout: LiveTailRing,
    stderr: LiveTailRing,
    last_output_at: Option<Instant>,
    write_seq: u64,
}

fn decode_peek_slice(raw: &[u8], mid_stream: bool) -> std::borrow::Cow<'_, str> {
    if raw.is_empty() {
        return std::borrow::Cow::Borrowed("");
    }
    let mut lead = 0usize;
    if mid_stream {
        while lead < raw.len().min(3) && (raw[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
    }
    let valid = trim_incomplete_utf8_tail(&raw[lead..]);
    String::from_utf8_lossy(valid)
}

/// Lightweight per-cell live output handle populated by the currently running inner `sh`.
/// Outer `Exec` yield and `Wait(c_*)` read ONLY incremental delta bytes since the previous yield.
/// Separate `stdout`/`stderr` rings prevent cross-stream byte interleaving inside UTF-8/ANSI.
pub struct LiveTail {
    started_at: Instant,
    state: Mutex<LiveTailState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveTailSnapshot {
    pub elapsed_ms: u64,
    pub total_bytes: u64,
    pub delta: Option<String>,
    pub idle_warning: Option<String>,
}

impl LiveTail {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            state: Mutex::new(LiveTailState {
                stdout: LiveTailRing::new(),
                stderr: LiveTailRing::new(),
                last_output_at: None,
                write_seq: 0,
            }),
        }
    }

    pub fn last_output_age(&self) -> Option<Duration> {
        lock_or_recover(&self.state)
            .last_output_at
            .map(|t| t.elapsed())
    }

    pub fn push(&self, chunk: &[u8]) {
        self.push_stream(chunk, false);
    }

    pub(crate) fn push_stream(&self, chunk: &[u8], is_stderr: bool) {
        if chunk.is_empty() {
            return;
        }
        let mut s = lock_or_recover(&self.state);
        s.last_output_at = Some(Instant::now());
        s.write_seq = s.write_seq.saturating_add(1);
        let seq = s.write_seq;
        if is_stderr {
            s.stderr.push(chunk, seq);
        } else {
            s.stdout.push(chunk, seq);
        }
    }

    /// Non-consuming read-only milestone peek for MCP `notifications/progress` heartbeats.
    ///
    /// Copies at most `512` trailing bytes per stream onto the stack inside a brief lock,
    /// **never advances `read_cursor`**, trims split leading/trailing UTF-8 continuation bytes,
    /// and extracts only integer-templated ASCII milestones.
    pub fn peek_milestone(&self) -> Option<String> {
        let mut out_buf = [0u8; PEEK_MILESTONE_STACK_CAP];
        let mut err_buf = [0u8; PEEK_MILESTONE_STACK_CAP];
        let (out_len, out_mid, out_seq, err_len, err_mid, err_seq, idle_secs) = {
            let s = lock_or_recover(&self.state);
            let (out_len, out_mid) = s.stdout.peek_tail_stack(&mut out_buf);
            let (err_len, err_mid) = s.stderr.peek_tail_stack(&mut err_buf);
            let idle = s
                .last_output_at
                .unwrap_or(self.started_at)
                .elapsed()
                .as_secs();
            (
                out_len,
                out_mid,
                s.stdout.last_seq,
                err_len,
                err_mid,
                s.stderr.last_seq,
                idle,
            )
        };

        let out_text = decode_peek_slice(&out_buf[..out_len], out_mid);
        let err_text = decode_peek_slice(&err_buf[..err_len], err_mid);
        let (primary, secondary) = if err_seq >= out_seq && err_len > 0 {
            (err_text.as_ref(), out_text.as_ref())
        } else {
            (out_text.as_ref(), err_text.as_ref())
        };

        extract_milestone_from_text(primary)
            .or_else(|| extract_milestone_from_text(secondary))
            .or_else(|| format_idle_milestone(idle_secs))
    }

    /// Read only incremental delta bytes since the previous call (capped at `max_bytes`),
    /// OR emit an idle/stuck sentinel if `>= 10s` elapsed with zero new bytes.
    pub fn read_delta(&self, max_bytes: usize) -> LiveTailSnapshot {
        let mut s = lock_or_recover(&self.state);
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let total_bytes = s.stdout.total_bytes.saturating_add(s.stderr.total_bytes);
        let has_unread = s.stdout.total_bytes > s.stdout.read_cursor
            || s.stderr.total_bytes > s.stderr.read_cursor;
        let idle = s
            .last_output_at
            .unwrap_or(self.started_at)
            .elapsed()
            .as_secs();
        if has_unread {
            let cap = max_bytes.max(1);
            let out_unread = s.stdout.total_bytes.saturating_sub(s.stdout.read_cursor) as usize;
            let err_unread = s.stderr.total_bytes.saturating_sub(s.stderr.read_cursor) as usize;
            let (out_cap, err_cap) = if out_unread > 0 && err_unread > 0 {
                if cap == 1 {
                    (1, 0)
                } else {
                    let half = (cap / 2).max(1);
                    if out_unread < half {
                        (out_unread, cap.saturating_sub(out_unread).max(1))
                    } else if err_unread < half {
                        (cap.saturating_sub(err_unread).max(1), err_unread)
                    } else {
                        (half, cap.saturating_sub(half).max(1))
                    }
                }
            } else if out_unread > 0 {
                (cap, 0)
            } else {
                (0, cap)
            };
            let (out_delta, out_stuck) = if out_cap > 0 {
                s.stdout.read_delta(out_cap, idle)
            } else {
                (None, false)
            };
            let (err_delta, err_stuck) = if err_cap > 0 {
                s.stderr.read_delta(err_cap, idle)
            } else {
                (None, false)
            };
            let delta = match (out_delta, err_delta) {
                (Some(mut o), Some(e)) => {
                    if !o.ends_with('\n') && !e.starts_with('\n') {
                        o.push('\n');
                    }
                    o.push_str(&e);
                    Some(o)
                }
                (Some(o), None) => Some(o),
                (None, Some(e)) => Some(e),
                (None, None) => None,
            };
            let stuck_idle = out_stuck || err_stuck || idle >= IDLE_STUCK_SECS;
            let idle_warning = (stuck_idle && delta.is_none()).then(|| {
                format!(
                    "no new output for {idle}s — may be waiting for stdin or stuck; Cancel(id) or use proc_open(pty:true)"
                )
            });
            LiveTailSnapshot {
                elapsed_ms,
                total_bytes,
                delta,
                idle_warning,
            }
        } else {
            let idle_warning = (idle >= IDLE_STUCK_SECS).then(|| {
                format!(
                    "no new output for {idle}s — may be waiting for stdin or stuck; Cancel(id) or use proc_open(pty:true)"
                )
            });
            LiveTailSnapshot {
                elapsed_ms,
                total_bytes,
                delta: None,
                idle_warning,
            }
        }
    }

    #[cfg(test)]
    pub fn backdate_last_output_for_test(&self, age: Duration) {
        let mut s = lock_or_recover(&self.state);
        if let Some(earlier) = Instant::now().checked_sub(age) {
            s.last_output_at = Some(earlier);
        }
    }
}

impl Default for LiveTail {
    fn default() -> Self {
        Self::new()
    }
}

use std::borrow::Cow;

pub(crate) const IDLE_MILESTONE_THRESHOLD_SECS: u64 = 10;

/// Strip ANSI CSI, OSC, and 2-byte escape sequences without regex or heap allocation on plain text.
pub(crate) fn strip_ansi(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\x1b' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                let _ = chars.next();
                for c in chars.by_ref() {
                    let b = c as u32;
                    if (0x40..=0x7E).contains(&b) {
                        break;
                    }
                }
            }
            Some(']') => {
                let _ = chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek().copied() == Some('\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            Some(c) if (0x40..=0x5F).contains(&(c as u32)) => {
                let _ = chars.next();
            }
            _ => {}
        }
    }
    Cow::Owned(out)
}

fn trim_token_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ':' | ';' | ',' | '.'))
}

fn has_ascii_word_ignore_case(line: &str, word_lower: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok.eq_ignore_ascii_case(word_lower))
}

fn try_extract_building_ratio(line: &str) -> Option<String> {
    if !has_ascii_word_ignore_case(line, "building") {
        return None;
    }
    for raw_tok in line.split_ascii_whitespace() {
        let cleaned = trim_token_punct(raw_tok);
        let Some((lhs, rhs)) = cleaned.split_once('/') else {
            continue;
        };
        if lhs.is_empty()
            || rhs.is_empty()
            || !lhs.bytes().all(|b| b.is_ascii_digit())
            || !rhs.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        if let (Ok(done), Ok(total)) = (lhs.parse::<u32>(), rhs.parse::<u32>())
            && total > 0
            && done <= total
        {
            let has_zero_padded_month = lhs.len() == 2 && lhs.starts_with('0');
            let is_unframed_calendar_year = raw_tok == cleaned
                && rhs.len() == 4
                && lhs.len() <= 2
                && (1970..=2100).contains(&total)
                && done <= 12
                && !line.contains('[');
            if has_zero_padded_month || is_unframed_calendar_year {
                continue;
            }
            return Some(format!("Building {done}/{total}"));
        }
    }
    None
}

fn try_extract_test_results(line: &str) -> Option<String> {
    let mut passed: Option<u32> = None;
    let mut failed: Option<u32> = None;
    let mut prev_num: Option<u32> = None;

    for raw_tok in line.split_ascii_whitespace() {
        let cleaned = trim_token_punct(raw_tok);
        if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_digit()) {
            prev_num = cleaned.parse::<u32>().ok();
            continue;
        }
        if let Some(n) = prev_num {
            if cleaned.eq_ignore_ascii_case("passed") && passed.is_none() {
                passed = Some(n);
            } else if cleaned.eq_ignore_ascii_case("failed") && failed.is_none() {
                failed = Some(n);
            }
        }
        prev_num = None;
    }

    match (passed, failed) {
        (Some(p), Some(f)) if f > 0 => Some(format!("{p} passed, {f} failed")),
        (Some(p), _) => Some(format!("{p} passed")),
        (None, Some(f))
            if f > 0
                && (line.contains("test result:")
                    || line.contains("===")
                    || has_ascii_word_ignore_case(line, "tests")) =>
        {
            Some(format!("0 passed, {f} failed"))
        }
        _ => None,
    }
}

fn try_extract_running_tests(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    for win in tokens.windows(3) {
        let w0 = trim_token_punct(win[0]);
        let w1 = trim_token_punct(win[1]);
        let w2 = trim_token_punct(win[2]);
        if w0.eq_ignore_ascii_case("running")
            && !w1.is_empty()
            && w1.bytes().all(|b| b.is_ascii_digit())
            && (w2.eq_ignore_ascii_case("test") || w2.eq_ignore_ascii_case("tests"))
            && let Ok(n) = w1.parse::<u32>()
        {
            return Some(format!("running {n} tests"));
        }
    }
    None
}

fn try_extract_percentage(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut found: Option<u32> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i > 0 && bytes[i - 1].is_ascii_digit() {
            let mut start = i - 1;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            let digit_len = i - start;
            let left_ok =
                start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b'[' | b'(' | b':' | b'=');
            let right_ok = i + 1 == bytes.len()
                || matches!(
                    bytes[i + 1],
                    b' ' | b'\t' | b']' | b')' | b',' | b';' | b'.'
                );
            if (1..=3).contains(&digit_len)
                && left_ok
                && right_ok
                && let Ok(pct) = line[start..i].parse::<u32>()
                && pct <= 100
            {
                found = Some(pct);
            }
        }
        i += 1;
    }
    found.map(|pct| format!("progress {pct}%"))
}

fn extract_from_clean_line(line: &str) -> Option<String> {
    try_extract_building_ratio(line)
        .or_else(|| try_extract_test_results(line))
        .or_else(|| try_extract_running_tests(line))
        .or_else(|| try_extract_percentage(line))
}

/// Scan `raw` backwards across `\n` and `\r` segments (capturing `\r` in-place progress bars)
/// and return the newest zero-PII integer-templated milestone if matched.
pub(crate) fn extract_milestone_from_text(raw: &str) -> Option<String> {
    for seg in raw.rsplit(['\n', '\r']) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clean = strip_ansi(trimmed);
        let line = clean.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(m) = extract_from_clean_line(line) {
            return Some(m);
        }
    }
    None
}

pub(crate) fn format_idle_milestone(idle_secs: u64) -> Option<String> {
    (idle_secs >= IDLE_MILESTONE_THRESHOLD_SECS).then(|| format!("idle {idle_secs}s"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milestone_extracts_cargo_ninja_tests_and_rejects_calendar_dates() {
        assert_eq!(
            extract_milestone_from_text(
                "\r\x1b[1;32m   Building\x1b[0m [====>  ] 42/88: secret-crate"
            ),
            Some("Building 42/88".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("[12/34] Building CXX object foo/bar.cpp.o"),
            Some("Building 12/34".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("building monthly report for 01/2027"),
            None
        );
        assert_eq!(
            extract_milestone_from_text("building summary 12/2026 completed"),
            None
        );
        assert_eq!(
            extract_milestone_from_text("test result: ok. 18 passed; 0 failed; 0 ignored"),
            Some("18 passed".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("test result: FAILED. 14 passed; 2 failed"),
            Some("14 passed, 2 failed".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("Downloading archive... [67%]"),
            Some("progress 67%".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("running 9 tests\n\x1b]0;unterminated-secret-window-title"),
            Some("running 9 tests".to_owned())
        );
    }
}
