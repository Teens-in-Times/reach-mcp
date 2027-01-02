//! Windows `sh` process execution with unified IOCP draining (150ms orphan-pipe cutoff),
//! Job Object termination, and lock-decoupled `LiveTail` streaming.
use super::super::{PwshPool, SpawnedWinShell, spawn_windows_shell_iocp};
use super::{
    LiveTail, ShRequest, ShRunOutcome, StreamAccumulators, StreamBuf, abort_stdin_task,
    record_chunk, spawn_stdin_task,
};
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
    last_output_ms: Arc<std::sync::atomic::AtomicU64>,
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
                record_chunk(
                    live_tail.as_deref(),
                    &acc,
                    &last_output_ms,
                    &chunk[..n],
                    is_stderr,
                );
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

async fn run_iocp(
    spawned: crate::windows_pty::IocpPipedProcess,
    _script_guard: super::super::TempScriptGuard,
    initial_stdin: Option<String>,
    timeout_s: u64,
    cancel: CancellationToken,
    live_tail: Option<Arc<LiveTail>>,
) -> Result<ShRunOutcome> {
    let stdin_task = spawn_stdin_task(
        initial_stdin,
        spawned.stdin.map(crate::jobs::Stdin::from_std),
    );
    let accs = StreamAccumulators::new();
    let out_acc = Arc::clone(&accs.stdout);
    let err_acc = Arc::clone(&accs.stderr);
    let last_ms = Arc::clone(&accs.last_output_ms);
    let abort_signal = crate::windows_pty::AbortSignal::new()?;
    let abort_for_cancel = abort_signal.clone();
    let cancel_child = cancel.clone();
    let cancel_watcher = tokio::spawn(async move {
        cancel_child.cancelled().await;
        abort_for_cancel.trigger();
    });

    let outcome = tokio::task::spawn_blocking(move || {
        crate::windows_pty::run_iocp_stream(
            crate::windows_pty::IocpStreamArgs {
                process: spawned.process,
                job: spawned.job,
                root_pid: spawned.pid,
                stdout: spawned.stdout,
                stderr: spawned.stderr,
                abort_signal,
                timeout: Duration::from_secs(timeout_s),
            },
            |bytes, is_stderr| {
                let acc = if is_stderr { &err_acc } else { &out_acc };
                record_chunk(live_tail.as_deref(), acc, &last_ms, bytes, is_stderr);
            },
        )
    })
    .await??;

    cancel_watcher.abort();
    let _ = cancel_watcher.await;
    abort_stdin_task(stdin_task).await;

    let mut result = accs.finish(outcome.exit_code, outcome.timed_out, outcome.cancelled);
    if result.io_error.is_none() {
        result.io_error = outcome.io_error;
    }
    Ok(result)
}

async fn run_warm_piped(
    spawned: crate::windows_pty::PipedProcess,
    initial_stdin: Option<String>,
    timeout_s: u64,
    cancel: CancellationToken,
    live_tail: Option<Arc<LiveTail>>,
) -> Result<ShRunOutcome> {
    let job = Arc::clone(&spawned.job);
    let stdin_task = spawn_stdin_task(
        initial_stdin,
        spawned.stdin.map(crate::jobs::Stdin::from_std),
    );
    let drain_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (out_slot, err_slot) = {
        use std::os::windows::io::AsRawHandle;
        (
            Arc::new(Mutex::new(Some(spawned.stdout.as_raw_handle() as usize))),
            Arc::new(Mutex::new(Some(spawned.stderr.as_raw_handle() as usize))),
        )
    };
    let accs = StreamAccumulators::new();
    let out_acc_w = Arc::clone(&accs.stdout);
    let err_acc_w = Arc::clone(&accs.stderr);
    let out_last = Arc::clone(&accs.last_output_ms);
    let err_last = Arc::clone(&accs.last_output_ms);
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
            out_last,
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
            err_last,
            true,
        )
    });
    let process = spawned.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));
    const JOB_TERMINATE_GRACE: Duration = Duration::from_millis(400);
    let mut timed_out = false;
    let mut cancelled = false;
    let exit_code = tokio::select! {
        res = &mut waiter => res??,
        _ = cancel.cancelled() => {
            cancelled = true;
            let job_w = Arc::clone(&job);
            let _ = tokio::task::spawn_blocking(move || {
                job_w.terminate_and_wait(None, JOB_TERMINATE_GRACE)
            }).await;
            let _ = waiter.await;
            None
        }
        _ = tokio::time::sleep(Duration::from_secs(timeout_s)) => {
            timed_out = true;
            let job_w = Arc::clone(&job);
            let _ = tokio::task::spawn_blocking(move || {
                job_w.terminate_and_wait(None, JOB_TERMINATE_GRACE)
            }).await;
            let _ = waiter.await;
            None
        }
    };
    if !cancelled && !timed_out {
        let job_w = Arc::clone(&job);
        let _ = tokio::task::spawn_blocking(move || {
            job_w.terminate_and_wait(None, JOB_TERMINATE_GRACE)
        })
        .await;
    }
    abort_stdin_task(stdin_task).await;
    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let (out_res, err_res) = tokio::join!(
        tokio::time::timeout_at(drain_deadline, &mut out_handle),
        tokio::time::timeout_at(drain_deadline, &mut err_handle),
    );
    if out_res.is_err() || err_res.is_err() {
        drain_stop.store(true, std::sync::atomic::Ordering::Release);
        for (pending, slot_ref) in [(out_res.is_err(), &out_slot), (err_res.is_err(), &err_slot)] {
            if pending && let Some(raw) = *lock_or_recover(slot_ref) {
                cancel_pipe_io(raw);
            }
        }
    }
    Ok(accs.finish(exit_code, timed_out, cancelled))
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
            let mut args_tail: Vec<String> = argv[1..].to_vec();
            super::super::maybe_inject_python_isolated_utf8(&argv[0], &mut args_tail, &extra_env);
            let rest: Vec<&str> = args_tail.iter().map(String::as_str).collect();
            crate::windows_pty::spawn_piped_in_job_iocp(
                &argv[0],
                crate::windows_pty::CommandLine::Args(&rest),
                &cwd,
                &extra_env,
                need_stdin,
                &exec_limits,
            )
            .map(|p| SpawnedWinShell::Iocp(p, super::super::TempScriptGuard(None)))
        } else {
            spawn_windows_shell_iocp(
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

    match spawned {
        SpawnedWinShell::Iocp(proc, script_guard) => {
            run_iocp(
                proc,
                script_guard,
                initial_stdin,
                req.timeout_s,
                cancel,
                live_tail,
            )
            .await
        }
        SpawnedWinShell::Warm(proc) => {
            run_warm_piped(proc, initial_stdin, req.timeout_s, cancel, live_tail).await
        }
    }
}
