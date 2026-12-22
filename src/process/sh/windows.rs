//! Windows `sh` process execution with Job Object termination, CancelIoEx drain guard,
//! and lock-decoupled blocking stream draining.
use super::super::{PwshPool, spawn_windows_shell};
use super::{LiveTail, ShRequest, ShRunOutcome, StreamBuf};
use crate::{
    config::{ExecLimits, ShellKind},
    util::lock_or_recover,
};
use anyhow::Result;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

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

struct DrainHandleGuard {
    reader: Option<std::fs::File>,
    handle_slot: Arc<Mutex<Option<usize>>>,
}

impl Drop for DrainHandleGuard {
    fn drop(&mut self) {
        // Clear the handle slot before dropping `reader` even during panic unwinding,
        // preventing `CancelIoEx` from ever targeting a recycled Windows HANDLE.
        *lock_or_recover(&self.handle_slot) = None;
        let _ = self.reader.take();
    }
}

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
                if let Some(lt) = live_tail.as_deref() {
                    lt.push_stream(&chunk[..n], is_stderr);
                }
                lock_or_recover(&acc).push(&chunk[..n]);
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
            spawn_windows_shell(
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
