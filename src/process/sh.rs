//! Direct v2.0 `sh` execution: pure await up to `timeout_s`, immediate process-tree kill on
//! cancellation, and lightweight `LiveTail` incremental delta / idle-stuck reporting.
use super::PwshPool;
#[cfg(not(windows))]
use super::tree;
use crate::{
    config::{ExecLimits, ShellKind},
    jobs::{clean_terminal_noise, decode_text_bytes, trim_incomplete_utf8_tail},
    util::lock_or_recover,
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const LIVE_TAIL_RING_CAP: usize = 4096;
const IDLE_STUCK_SECS: u64 = 10;
const MAX_CAPTURE_BYTES: usize = 1024 * 1024; // 1 MiB per stream (matches Spill-to-Store cap)
const MAX_CAPTURE_HEAD_BYTES: usize = 256 * 1024;
const MAX_CAPTURE_TAIL_BYTES: usize = MAX_CAPTURE_BYTES - MAX_CAPTURE_HEAD_BYTES - 256;

struct LiveTailState {
    ring: VecDeque<u8>,
    total_bytes: u64,
    read_cursor: u64,
    last_output_at: Instant,
}

/// Lightweight per-cell live output handle populated by the currently running inner `sh`.
/// Outer `Exec` yield and `Wait(c_*)` read ONLY incremental delta bytes since the previous yield.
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
        let now = Instant::now();
        Self {
            started_at: now,
            state: Mutex::new(LiveTailState {
                ring: VecDeque::new(),
                total_bytes: 0,
                read_cursor: 0,
                last_output_at: now,
            }),
        }
    }

    pub fn push(&self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let mut s = lock_or_recover(&self.state);
        s.total_bytes = s.total_bytes.saturating_add(chunk.len() as u64);
        s.last_output_at = Instant::now();
        if chunk.len() >= LIVE_TAIL_RING_CAP {
            s.ring.clear();
            s.ring.extend(&chunk[chunk.len() - LIVE_TAIL_RING_CAP..]);
        } else {
            let overflow = (s.ring.len() + chunk.len()).saturating_sub(LIVE_TAIL_RING_CAP);
            if overflow > 0 {
                s.ring.drain(..overflow);
            }
            s.ring.extend(chunk);
        }
    }

    /// Read only incremental delta bytes since the previous call (capped at `max_bytes`),
    /// OR emit an idle/stuck sentinel if `>= 10s` elapsed with zero new bytes.
    pub fn read_delta(&self, max_bytes: usize) -> LiveTailSnapshot {
        let mut s = lock_or_recover(&self.state);
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let total_bytes = s.total_bytes;
        let delta_bytes = total_bytes.saturating_sub(s.read_cursor);
        if delta_bytes > 0 {
            let take = usize::try_from(delta_bytes)
                .unwrap_or(usize::MAX)
                .min(max_bytes.max(1))
                .min(s.ring.len());
            let start_idx = s.ring.len().saturating_sub(take);
            let raw: Vec<u8> = s.ring.iter().skip(start_idx).copied().collect();
            let mut lead = 0usize;
            while lead < raw.len().min(3) && (raw[lead] & 0xC0) == 0x80 {
                lead += 1;
            }
            let trimmed = trim_incomplete_utf8_tail(&raw[lead..]);
            let held_back = raw.len().saturating_sub(lead + trimmed.len());
            let idle = s.last_output_at.elapsed().as_secs();
            // Hold back up to 3 trailing incomplete UTF-8 bytes so the next poll completes the char,
            // unless output has been idle >= IDLE_STUCK_SECS (preventing permanent cursor stall).
            let (slice, advance_to, stuck_idle) = if held_back > 0 && idle >= IDLE_STUCK_SECS {
                (&raw[lead..], total_bytes, true)
            } else {
                (trimmed, total_bytes.saturating_sub(held_back as u64), false)
            };
            s.read_cursor = advance_to;
            let cleaned = clean_terminal_noise(&decode_text_bytes(slice).0);
            let idle_warning = (stuck_idle && cleaned.is_empty()).then(|| {
                format!(
                    "no new output for {idle}s — may be waiting for stdin or stuck; Cancel(id) or use proc_open(pty:true)"
                )
            });
            LiveTailSnapshot {
                elapsed_ms,
                total_bytes,
                delta: (!cleaned.is_empty()).then_some(cleaned),
                idle_warning,
            }
        } else {
            let idle = s.last_output_at.elapsed().as_secs();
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
            s.last_output_at = earlier;
        }
    }
}

impl Default for LiveTail {
    fn default() -> Self {
        Self::new()
    }
}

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
    pub io_error: Option<String>,
}

struct StreamBuf {
    buf: Vec<u8>,
    tail: VecDeque<u8>,
    overflowed: bool,
    total: u64,
    err: Option<String>,
}

impl StreamBuf {
    fn new() -> Self {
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

    fn push(&mut self, chunk: &[u8], live_tail: Option<&LiveTail>) {
        self.total = self.total.saturating_add(chunk.len() as u64);
        if let Some(lt) = live_tail {
            lt.push(chunk);
        }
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

    fn into_bytes(self) -> Vec<u8> {
        if !self.overflowed {
            return self.buf;
        }
        let head = trim_incomplete_utf8_tail(&self.buf);
        let tail_raw: Vec<u8> = self.tail.into_iter().collect();
        let mut lead = 0usize;
        while lead < tail_raw.len().min(3) && (tail_raw[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
        let tail = &tail_raw[lead..];
        let omitted = self.total.saturating_sub((head.len() + tail.len()) as u64);
        let marker = format!("\n... [{omitted} bytes omitted from capture] ...\n");
        let mut out = Vec::with_capacity(head.len() + marker.len() + tail.len());
        out.extend_from_slice(head);
        out.extend_from_slice(marker.as_bytes());
        out.extend_from_slice(tail);
        out
    }
}

#[cfg(not(windows))]
async fn drain_async(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    live_tail: Option<Arc<LiveTail>>,
    cancel: CancellationToken,
    acc: Arc<Mutex<StreamBuf>>,
) {
    use tokio::io::AsyncReadExt;
    let mut chunk = [0u8; 16384];
    loop {
        let r = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            r = reader.read(&mut chunk) => r,
        };
        match r {
            Ok(0) => break,
            Ok(n) => lock_or_recover(&acc).push(&chunk[..n], live_tail.as_deref()),
            Err(e) => {
                lock_or_recover(&acc).err = Some(e.to_string());
                break;
            }
        }
    }
}

#[cfg(windows)]
fn drain_blocking(
    mut reader: std::fs::File,
    live_tail: Option<Arc<LiveTail>>,
    acc: Arc<Mutex<StreamBuf>>,
) {
    use std::io::Read;
    let mut chunk = [0u8; 16384];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => lock_or_recover(&acc).push(&chunk[..n], live_tail.as_deref()),
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(e) => {
                lock_or_recover(&acc).err = Some(e.to_string());
                break;
            }
        }
    }
}

#[cfg(not(windows))]
pub(crate) async fn run_sh(
    req: ShRequest,
    default_shell: ShellKind,
    _exec_limits: ExecLimits,
    _pwsh_pool: Arc<PwshPool>,
    cancel: CancellationToken,
    live_tail: Option<Arc<LiveTail>>,
) -> Result<ShRunOutcome> {
    use anyhow::Context;
    use std::process::Stdio;
    use tokio::process::Command;

    let mut extra_env = req.env;
    super::inject_default_utf8_env(&mut extra_env);
    let mut cmd = if let Some(argv) = req.argv {
        anyhow::ensure!(!argv.is_empty(), "argv must not be empty");
        let mut c = Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    } else {
        let effective = req.shell.unwrap_or(default_shell);
        anyhow::ensure!(
            matches!(effective, ShellKind::Auto | ShellKind::Bash),
            "Shell '{}' is not supported on this platform; use 'bash' or 'auto'",
            effective.as_str()
        );
        let mut c = Command::new("bash");
        c.arg("-c").arg(req.command.as_deref().unwrap_or(""));
        c
    };
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    let need_stdin = req.stdin.is_some();
    let mut child = cmd
        .current_dir(&req.cwd)
        .stdin(if need_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("Failed to spawn command")?;

    let mut owner = tree::attach(&child)?;
    let stdin_task = match (req.stdin, child.stdin.take()) {
        (Some(payload), Some(pipe)) => {
            let mut stdin = pipe;
            Some(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let _ = crate::jobs::write_stdin_with_deadline(
                    &mut stdin,
                    payload.as_bytes(),
                    deadline,
                )
                .await;
            }))
        }
        _ => None,
    };

    let drain_cancel = CancellationToken::new();
    let out_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let err_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let out_handle = child.stdout.take().map(|r| {
        tokio::spawn(drain_async(
            r,
            live_tail.clone(),
            drain_cancel.clone(),
            Arc::clone(&out_acc),
        ))
    });
    let err_handle = child.stderr.take().map(|r| {
        tokio::spawn(drain_async(
            r,
            live_tail,
            drain_cancel.clone(),
            Arc::clone(&err_acc),
        ))
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let exit_code = tokio::select! {
        status = child.wait() => {
            let st = status.context("Failed waiting for command")?;
            st.code()
        }
        _ = cancel.cancelled() => {
            cancelled = true;
            owner.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
        _ = tokio::time::sleep(Duration::from_secs(req.timeout_s)) => {
            timed_out = true;
            owner.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
    };
    owner.terminate();
    if let Some(h) = stdin_task {
        h.abort();
        let _ = h.await;
    }

    let drain_grace = Duration::from_secs(2);
    if let Some(h) = out_handle
        && tokio::time::timeout(drain_grace, h).await.is_err()
    {
        drain_cancel.cancel();
    }
    if let Some(h) = err_handle
        && tokio::time::timeout(drain_grace, h).await.is_err()
    {
        drain_cancel.cancel();
    }
    let mut out_buf = std::mem::replace(&mut *lock_or_recover(&out_acc), StreamBuf::new());
    let mut err_buf = std::mem::replace(&mut *lock_or_recover(&err_acc), StreamBuf::new());
    let io_error = out_buf.err.take().or_else(|| err_buf.err.take());
    let stdout_bytes = out_buf.total;
    let stderr_bytes = err_buf.total;
    Ok(ShRunOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout_raw: out_buf.into_bytes(),
        stderr_raw: err_buf.into_bytes(),
        stdout_bytes,
        stderr_bytes,
        io_error,
    })
}

#[cfg(windows)]
pub(crate) async fn run_sh(
    req: ShRequest,
    default_shell: ShellKind,
    exec_limits: ExecLimits,
    pwsh_pool: Arc<PwshPool>,
    cancel: CancellationToken,
    live_tail: Option<Arc<LiveTail>>,
) -> Result<ShRunOutcome> {
    let cwd = req.cwd;
    let command = req.command;
    let argv = req.argv;
    let extra_env = req.env;
    let initial_stdin = req.stdin;
    let need_stdin = initial_stdin.is_some();
    let effective_kind = req.shell.unwrap_or(default_shell);

    let spawned = tokio::task::spawn_blocking(move || {
        if let Some(argv) = argv {
            anyhow::ensure!(!argv.is_empty(), "argv must not be empty");
            let rest: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            crate::windows_pty::spawn_piped_in_job(
                &argv[0],
                crate::windows_pty::CommandLine::Args(&rest),
                &cwd,
                &extra_env,
                need_stdin,
                &exec_limits,
            )
        } else {
            super::spawn_windows_shell(
                command.as_deref().unwrap_or(""),
                &cwd,
                &extra_env,
                need_stdin,
                effective_kind,
                &exec_limits,
                Some(&pwsh_pool),
            )
        }
    })
    .await??;

    let job = spawned.job.clone();
    let stdin_task = match (initial_stdin, spawned.stdin) {
        (Some(payload), Some(file)) => {
            let mut stdin = crate::jobs::Stdin::from_std(file);
            Some(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let _ = crate::jobs::write_stdin_with_deadline(
                    &mut stdin,
                    payload.as_bytes(),
                    deadline,
                )
                .await;
            }))
        }
        _ => None,
    };

    let out_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let err_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let out_acc_w = Arc::clone(&out_acc);
    let err_acc_w = Arc::clone(&err_acc);
    let out_lt = live_tail.clone();
    let out_handle =
        tokio::task::spawn_blocking(move || drain_blocking(spawned.stdout, out_lt, out_acc_w));
    let err_handle =
        tokio::task::spawn_blocking(move || drain_blocking(spawned.stderr, live_tail, err_acc_w));

    let process = spawned.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));

    let mut timed_out = false;
    let mut cancelled = false;
    let exit_code = tokio::select! {
        res = &mut waiter => res??,
        _ = cancel.cancelled() => {
            cancelled = true;
            let _ = job.terminate();
            let _ = waiter.await;
            None
        }
        _ = tokio::time::sleep(Duration::from_secs(req.timeout_s)) => {
            timed_out = true;
            let _ = job.terminate();
            let _ = waiter.await;
            None
        }
    };
    let _ = job.terminate();
    if let Some(h) = stdin_task {
        h.abort();
        let _ = h.await;
    }

    let drain_grace = Duration::from_secs(2);
    let _ = tokio::time::timeout(drain_grace, out_handle).await;
    let _ = tokio::time::timeout(drain_grace, err_handle).await;
    let mut out_buf = std::mem::replace(&mut *lock_or_recover(&out_acc), StreamBuf::new());
    let mut err_buf = std::mem::replace(&mut *lock_or_recover(&err_acc), StreamBuf::new());
    let io_error = out_buf.err.take().or_else(|| err_buf.err.take());
    let stdout_bytes = out_buf.total;
    let stderr_bytes = err_buf.total;
    Ok(ShRunOutcome {
        exit_code,
        timed_out,
        cancelled,
        stdout_raw: out_buf.into_bytes(),
        stderr_raw: err_buf.into_bytes(),
        stdout_bytes,
        stderr_bytes,
        io_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_tail_returns_only_incremental_delta_and_idle_sentinel() {
        let lt = LiveTail::new();
        lt.push(b"line1\n");
        let s1 = lt.read_delta(1024);
        assert_eq!(s1.delta.as_deref(), Some("line1\n"));
        assert!(s1.idle_warning.is_none());

        // Second call with no new bytes returns None delta (no repeat!).
        let s2 = lt.read_delta(1024);
        assert!(s2.delta.is_none());
        assert!(s2.idle_warning.is_none());

        // Backdate > 10s -> idle sentinel emitted.
        lt.backdate_last_output_for_test(Duration::from_secs(12));
        let s3 = lt.read_delta(1024);
        assert!(s3.delta.is_none());
        let warn = s3.idle_warning.expect("expected idle warning");
        assert!(warn.contains("no new output for"));
        assert!(warn.contains("proc_open(pty:true)"));

        // New output clears idle warning and returns only new delta.
        lt.push(b"line2\n");
        let s4 = lt.read_delta(1024);
        assert_eq!(s4.delta.as_deref(), Some("line2\n"));
        assert!(s4.idle_warning.is_none());
    }

    #[test]
    fn stream_buf_preserves_head_and_tail_past_capture_limit() {
        let mut sb = StreamBuf::new();
        sb.push(b"HEAD_MARKER\n", None);
        let filler = vec![b'x'; 64 * 1024];
        for _ in 0..20 {
            sb.push(&filler, None);
        }
        sb.push(b"\nTAIL_CRASH_ERROR: boom\n", None);
        let total = sb.total;
        let out = String::from_utf8(sb.into_bytes()).expect("valid utf8");
        assert!(total > MAX_CAPTURE_BYTES as u64);
        assert!(out.len() < MAX_CAPTURE_BYTES);
        assert!(out.starts_with("HEAD_MARKER\n"));
        assert!(out.contains("bytes omitted from capture"));
        assert!(out.ends_with("\nTAIL_CRASH_ERROR: boom\n"));
    }
}
