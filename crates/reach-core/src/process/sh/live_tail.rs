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
const IDLE_STUCK_SECS: u64 = 10;

struct LiveTailRing {
    ring: VecDeque<u8>,
    total_bytes: u64,
    read_cursor: u64,
}

impl LiveTailRing {
    fn new() -> Self {
        Self {
            ring: VecDeque::new(),
            total_bytes: 0,
            read_cursor: 0,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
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
        if is_stderr {
            s.stderr.push(chunk);
        } else {
            s.stdout.push(chunk);
        }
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
