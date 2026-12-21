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
        let mut raw: Vec<u8> = self
            .ring
            .iter()
            .skip(start_idx)
            .take(take)
            .copied()
            .collect();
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
                take = target;
                raw = self
                    .ring
                    .iter()
                    .skip(start_idx)
                    .take(take)
                    .copied()
                    .collect();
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
    last_output_at: Instant,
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
        let now = Instant::now();
        Self {
            started_at: now,
            state: Mutex::new(LiveTailState {
                stdout: LiveTailRing::new(),
                stderr: LiveTailRing::new(),
                last_output_at: now,
            }),
        }
    }

    pub fn push(&self, chunk: &[u8]) {
        self.push_stream(chunk, false);
    }

    pub(crate) fn push_stream(&self, chunk: &[u8], is_stderr: bool) {
        if chunk.is_empty() {
            return;
        }
        let mut s = lock_or_recover(&self.state);
        s.last_output_at = Instant::now();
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
        let idle = s.last_output_at.elapsed().as_secs();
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

    fn push(&mut self, chunk: &[u8], live_tail: Option<&LiveTail>, is_stderr: bool) {
        self.total = self.total.saturating_add(chunk.len() as u64);
        if let Some(lt) = live_tail {
            lt.push_stream(chunk, is_stderr);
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
    is_stderr: bool,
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
            Ok(n) => lock_or_recover(&acc).push(&chunk[..n], live_tail.as_deref(), is_stderr),
            Err(e) => {
                lock_or_recover(&acc).err = Some(e.to_string());
                break;
            }
        }
    }
}

#[cfg(windows)]
fn cancel_pipe_io(raw_handle: usize) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(
            hfile: windows_sys::Win32::Foundation::HANDLE,
            lpoverlapped: *const std::ffi::c_void,
        ) -> i32;
    }
    unsafe {
        let _ = CancelIoEx(
            raw_handle as windows_sys::Win32::Foundation::HANDLE,
            std::ptr::null(),
        );
    }
}

#[cfg(windows)]
struct DrainHandleGuard {
    reader: Option<std::fs::File>,
    handle_slot: Arc<Mutex<Option<usize>>>,
}

#[cfg(windows)]
impl Drop for DrainHandleGuard {
    fn drop(&mut self) {
        // Clear the handle slot before dropping `reader` even during panic unwinding,
        // preventing `CancelIoEx` from ever targeting a recycled Windows HANDLE.
        *lock_or_recover(&self.handle_slot) = None;
        let _ = self.reader.take();
    }
}

#[cfg(windows)]
fn drain_blocking(
    reader: std::fs::File,
    live_tail: Option<Arc<LiveTail>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle_slot: Arc<Mutex<Option<usize>>>,
    acc: Arc<Mutex<StreamBuf>>,
    is_stderr: bool,
) {
    use std::io::Read;
    use std::sync::atomic::Ordering;
    let mut guard = DrainHandleGuard {
        reader: Some(reader),
        handle_slot,
    };
    let Some(reader) = guard.reader.as_mut() else {
        return;
    };
    let mut chunk = [0u8; 16384];
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                lock_or_recover(&acc).push(&chunk[..n], live_tail.as_deref(), is_stderr);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::BrokenPipe || stop.load(Ordering::Acquire) =>
            {
                break;
            }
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
            false,
        ))
    });
    let err_handle = child.stderr.take().map(|r| {
        tokio::spawn(drain_async(
            r,
            live_tail,
            drain_cancel.clone(),
            Arc::clone(&err_acc),
            true,
        ))
    });

    let leader_pid = owner.pgid();
    let mut timed_out = false;
    let mut cancelled = false;
    let exit_code = tokio::select! {
        wait_res = async {
            if let Some(pid) = leader_pid {
                super::tree::wait_leader_exited(pid).await
            } else {
                Err(std::io::Error::other("missing process group id"))
            }
        } => {
            // Leader is now a zombie (PGID pinned by kernel): terminate descendants first,
            // then reap the leader and disarm to prevent PID-reuse signalling.
            match wait_res {
                Ok(()) => owner.terminate(),
                Err(e) => {
                    eprintln!("reach-mcp: wait_leader_exited failed for sh: {e}; falling back to child.wait()");
                }
            }
            let status = child.wait().await.context("Failed waiting for command")?;
            owner.disarm();
            status.code()
        }
        _ = cancel.cancelled() => {
            cancelled = true;
            owner.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            owner.disarm();
            None
        }
        _ = tokio::time::sleep(Duration::from_secs(req.timeout_s)) => {
            timed_out = true;
            owner.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            owner.disarm();
            None
        }
    };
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

    let drain_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (out_slot, err_slot) = {
        use std::os::windows::io::AsRawHandle;
        (
            Arc::new(Mutex::new(Some(spawned.stdout.as_raw_handle() as usize))),
            Arc::new(Mutex::new(Some(spawned.stderr.as_raw_handle() as usize))),
        )
    };
    let out_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let err_acc = Arc::new(Mutex::new(StreamBuf::new()));
    let out_acc_w = Arc::clone(&out_acc);
    let err_acc_w = Arc::clone(&err_acc);
    let out_lt = live_tail.clone();
    let out_stop = Arc::clone(&drain_stop);
    let err_stop = Arc::clone(&drain_stop);
    let out_slot_w = Arc::clone(&out_slot);
    let err_slot_w = Arc::clone(&err_slot);
    let mut out_handle = tokio::task::spawn_blocking(move || {
        drain_blocking(
            spawned.stdout,
            out_lt,
            out_stop,
            out_slot_w,
            out_acc_w,
            false,
        )
    });
    let mut err_handle = tokio::task::spawn_blocking(move || {
        drain_blocking(
            spawned.stderr,
            live_tail,
            err_stop,
            err_slot_w,
            err_acc_w,
            true,
        )
    });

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

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let (out_res, err_res) = tokio::join!(
        tokio::time::timeout_at(drain_deadline, &mut out_handle),
        tokio::time::timeout_at(drain_deadline, &mut err_handle),
    );
    if out_res.is_err() || err_res.is_err() {
        drain_stop.store(true, std::sync::atomic::Ordering::Release);
        let mut out_pending = out_res.is_err();
        let mut err_pending = err_res.is_err();
        for _ in 0..3 {
            if out_pending {
                let slot = lock_or_recover(&out_slot);
                if let Some(raw) = *slot {
                    cancel_pipe_io(raw);
                } else {
                    out_pending = false;
                }
            }
            if err_pending {
                let slot = lock_or_recover(&err_slot);
                if let Some(raw) = *slot {
                    cancel_pipe_io(raw);
                } else {
                    err_pending = false;
                }
            }
            if !out_pending && !err_pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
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
    fn live_tail_isolates_stdout_and_stderr_multibyte_utf8() {
        let lt = LiveTail::new();
        // Split 3-byte UTF-8 '中' (E4 B8 AD) across stdout pushes while stderr interleaves.
        lt.push_stream(&[0xE4, 0xB8], false);
        lt.push_stream(b"ERR\n", true);
        let s1 = lt.read_delta(1024);
        assert_eq!(s1.delta.as_deref(), Some("ERR\n"));

        lt.push_stream(&[0xAD], false);
        let s2 = lt.read_delta(1024);
        assert_eq!(s2.delta.as_deref(), Some("中"));
    }

    #[test]
    fn live_tail_pages_sequentially_without_skipping_unread_bytes() {
        let lt = LiveTail::new();
        let mut payload = Vec::with_capacity(2000);
        payload.extend(std::iter::repeat_n(b'a', 512));
        payload.extend(std::iter::repeat_n(b'b', 512));
        payload.extend(std::iter::repeat_n(b'c', 512));
        payload.extend(std::iter::repeat_n(b'd', 464));
        lt.push(&payload);

        let p1 = lt.read_delta(512);
        let p2 = lt.read_delta(512);
        let p3 = lt.read_delta(512);
        let p4 = lt.read_delta(512);
        let p5 = lt.read_delta(512);

        assert_eq!(p1.delta.as_deref(), Some("a".repeat(512).as_str()));
        assert_eq!(p2.delta.as_deref(), Some("b".repeat(512).as_str()));
        assert_eq!(p3.delta.as_deref(), Some("c".repeat(512).as_str()));
        assert_eq!(p4.delta.as_deref(), Some("d".repeat(464).as_str()));
        assert!(p5.delta.is_none());

        // Single-byte read cap must still make progress on a complete UTF-8 char.
        let lt_utf8 = LiveTail::new();
        lt_utf8.push("中x".as_bytes());
        let u1 = lt_utf8.read_delta(1);
        let u2 = lt_utf8.read_delta(1);
        assert_eq!(u1.delta.as_deref(), Some("中"));
        assert_eq!(u2.delta.as_deref(), Some("x"));
    }

    #[test]
    fn stream_buf_preserves_head_and_tail_past_capture_limit() {
        let mut sb = StreamBuf::new();
        sb.push(b"HEAD_MARKER\n", None, false);
        let filler = vec![b'x'; 64 * 1024];
        for _ in 0..20 {
            sb.push(&filler, None, false);
        }
        sb.push(b"\nTAIL_CRASH_ERROR: boom\n", None, false);
        let total = sb.total;
        let out = String::from_utf8(sb.into_bytes()).expect("valid utf8");
        assert!(total > MAX_CAPTURE_BYTES as u64);
        assert!(out.len() < MAX_CAPTURE_BYTES);
        assert!(out.starts_with("HEAD_MARKER\n"));
        assert!(out.contains("bytes omitted from capture"));
        assert!(out.ends_with("\nTAIL_CRASH_ERROR: boom\n"));
    }
}

#[cfg(test)]
mod rework_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_sh_background_grandchild_returns_fast_without_drain_hang() {
        let start = std::time::Instant::now();
        let req = ShRequest {
            cwd: std::env::temp_dir(),
            command: Some("sleep 60 & echo done".to_string()),
            argv: None,
            env: BTreeMap::new(),
            stdin: None,
            shell: None,
            timeout_s: 10,
        };
        let cancel = CancellationToken::new();
        let pool = Arc::new(PwshPool::new(ShellKind::Bash, ExecLimits::default()));
        let outcome = run_sh(
            req,
            ShellKind::Bash,
            ExecLimits::default(),
            pool,
            cancel,
            None,
        )
        .await
        .expect("run_sh should succeed");
        assert_eq!(outcome.exit_code, Some(0));
        assert!(
            String::from_utf8_lossy(&outcome.stdout_raw).contains("done"),
            "stdout={:?}",
            String::from_utf8_lossy(&outcome.stdout_raw)
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "took {:?}, expected fast PGID cleanup",
            start.elapsed()
        );
    }

    #[test]
    fn live_tail_splits_stdout_and_stderr_fairly() {
        let tail = LiveTail::new();
        let big_out = "a".repeat(200);
        let big_err = "e".repeat(200);
        tail.push_stream(big_out.as_bytes(), false);
        tail.push_stream(big_err.as_bytes(), true);
        let snap = tail.read_delta(100);
        let delta = snap.delta.expect("expected combined delta");
        assert!(delta.contains('a'), "expected stdout bytes in {delta:?}");
        assert!(delta.contains('e'), "expected stderr bytes in {delta:?}");
    }
}
