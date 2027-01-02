//! Direct v2.0 `sh` execution: pure await up to `timeout_s`, immediate process-tree kill on
//! cancellation, and lightweight `LiveTail` incremental delta / idle-stuck reporting.
pub(crate) mod compact;
pub(super) mod diag_fold;
mod live_tail;
pub(crate) mod milestone;
#[cfg(test)]
mod tests;
#[cfg(not(windows))]
mod unix;
#[cfg(windows)]
mod windows;

pub use live_tail::{LiveTail, LiveTailSnapshot};
#[cfg(not(windows))]
pub(crate) use unix::run_sh;
#[cfg(windows)]
pub(crate) use windows::run_sh;

use crate::{config::ShellKind, jobs::trim_incomplete_utf8_tail, util::lock_or_recover};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

pub(super) const MAX_CAPTURE_BYTES: usize = 1024 * 1024; // 1 MiB per stream (matches Spill-to-Store cap)
const MAX_CAPTURE_HEAD_BYTES: usize = 256 * 1024;
const MAX_CAPTURE_TAIL_BYTES: usize = MAX_CAPTURE_BYTES - MAX_CAPTURE_HEAD_BYTES - 256;

pub(crate) struct ShRequest {
    pub cwd: PathBuf,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<String>,
    pub shell: Option<ShellKind>,
    pub timeout_s: u64,
}

#[derive(Debug)]
pub(crate) struct ShRunOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_raw: Vec<u8>,
    pub stderr_raw: Vec<u8>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub idle_ms: u64,
    pub io_error: Option<String>,
}

pub(super) struct StreamBuf {
    buf: Vec<u8>,
    tail: VecDeque<u8>,
    overflowed: bool,
    pub(super) total: u64,
    pub(super) err: Option<String>,
}

impl StreamBuf {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            tail: VecDeque::new(),
            overflowed: false,
            total: 0,
            err: None,
        }
    }

    fn push_tail_bytes(tail: &mut VecDeque<u8>, bytes: &[u8]) {
        if bytes.is_empty() || MAX_CAPTURE_TAIL_BYTES == 0 {
            return;
        }
        if bytes.len() >= MAX_CAPTURE_TAIL_BYTES {
            tail.clear();
            tail.extend(&bytes[bytes.len() - MAX_CAPTURE_TAIL_BYTES..]);
        } else {
            let overflow = (tail.len() + bytes.len()).saturating_sub(MAX_CAPTURE_TAIL_BYTES);
            if overflow > 0 {
                tail.drain(..overflow);
            }
            tail.extend(bytes);
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) {
        self.total = self.total.saturating_add(chunk.len() as u64);
        if self.overflowed {
            Self::push_tail_bytes(&mut self.tail, chunk);
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) <= MAX_CAPTURE_BYTES {
            self.buf.extend_from_slice(chunk);
            return;
        }
        // Transition from contiguous capture to Head (256 KiB) + rolling Tail (~768 KiB).
        self.overflowed = true;
        if self.buf.len() > MAX_CAPTURE_HEAD_BYTES {
            let spill = self.buf.split_off(MAX_CAPTURE_HEAD_BYTES);
            Self::push_tail_bytes(&mut self.tail, &spill);
            Self::push_tail_bytes(&mut self.tail, chunk);
        } else {
            let need_head = MAX_CAPTURE_HEAD_BYTES - self.buf.len();
            let head_take = need_head.min(chunk.len());
            self.buf.extend_from_slice(&chunk[..head_take]);
            Self::push_tail_bytes(&mut self.tail, &chunk[head_take..]);
        }
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        if !self.overflowed {
            return self.buf;
        }
        let head = trim_incomplete_utf8_tail(&self.buf);
        let (s1, s2) = self.tail.as_slices();
        let total_tail = s1.len() + s2.len();
        let max_skip = total_tail.min(3);
        let mut lead = 0usize;
        while lead < max_skip {
            let b = if lead < s1.len() {
                s1[lead]
            } else {
                s2[lead - s1.len()]
            };
            if (b & 0xC0) == 0x80 {
                lead += 1;
            } else {
                break;
            }
        }
        let (t1, t2) = if lead < s1.len() {
            (&s1[lead..], s2)
        } else {
            (&[][..], &s2[lead - s1.len()..])
        };
        let tail_len = t1.len() + t2.len();
        let omitted = self.total.saturating_sub((head.len() + tail_len) as u64);
        let marker = format!("\n... [{omitted} bytes omitted from capture] ...\n");
        let mut out = Vec::with_capacity(head.len() + marker.len() + tail_len);
        out.extend_from_slice(head);
        out.extend_from_slice(marker.as_bytes());
        out.extend_from_slice(t1);
        out.extend_from_slice(t2);
        out
    }
}

pub(super) struct StreamAccumulators {
    pub(super) stdout: Arc<Mutex<StreamBuf>>,
    pub(super) stderr: Arc<Mutex<StreamBuf>>,
    pub(super) last_output_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl StreamAccumulators {
    pub(super) fn new() -> Self {
        Self {
            stdout: Arc::new(Mutex::new(StreamBuf::new())),
            stderr: Arc::new(Mutex::new(StreamBuf::new())),
            last_output_ms: Arc::new(std::sync::atomic::AtomicU64::new(crate::util::now_ms())),
        }
    }

    pub(super) fn idle_ms(&self) -> u64 {
        let last = self
            .last_output_ms
            .load(std::sync::atomic::Ordering::Acquire);
        crate::util::now_ms().saturating_sub(last)
    }

    pub(super) fn finish(
        self,
        exit_code: Option<i32>,
        timed_out: bool,
        cancelled: bool,
    ) -> ShRunOutcome {
        let idle_ms = self.idle_ms();
        let mut out_buf = std::mem::replace(&mut *lock_or_recover(&self.stdout), StreamBuf::new());
        let mut err_buf = std::mem::replace(&mut *lock_or_recover(&self.stderr), StreamBuf::new());
        let io_error = out_buf.err.take().or_else(|| err_buf.err.take());
        let stdout_bytes = out_buf.total;
        let stderr_bytes = err_buf.total;
        ShRunOutcome {
            exit_code,
            timed_out,
            cancelled,
            stdout_raw: out_buf.into_bytes(),
            stderr_raw: err_buf.into_bytes(),
            stdout_bytes,
            stderr_bytes,
            idle_ms,
            io_error,
        }
    }
}

pub(super) fn record_chunk(
    live_tail: Option<&LiveTail>,
    acc: &Mutex<StreamBuf>,
    last_output_ms: &std::sync::atomic::AtomicU64,
    bytes: &[u8],
    is_stderr: bool,
) {
    last_output_ms.store(crate::util::now_ms(), std::sync::atomic::Ordering::Release);
    if let Some(lt) = live_tail {
        lt.push_stream(bytes, is_stderr);
    }
    lock_or_recover(acc).push(bytes);
}

pub(super) fn spawn_stdin_task(
    payload: Option<String>,
    stdin: Option<crate::jobs::Stdin>,
) -> Option<tokio::task::JoinHandle<()>> {
    match (payload, stdin) {
        (Some(payload), Some(mut stdin)) => Some(tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let _ =
                crate::jobs::write_stdin_with_deadline(&mut stdin, payload.as_bytes(), deadline)
                    .await;
        })),
        _ => None,
    }
}

pub(super) async fn abort_stdin_task(task: Option<tokio::task::JoinHandle<()>>) {
    if let Some(h) = task {
        h.abort();
        let _ = h.await;
    }
}
