//! Unix / non-Windows `sh` process execution with PGID cleanup and async stream draining.
use super::super::{PwshPool, inject_default_utf8_env, tree};
use super::{LiveTail, ShRequest, ShRunOutcome, StreamBuf};
use crate::{
    config::{ExecLimits, ShellKind},
    util::lock_or_recover,
};
use anyhow::{Context, Result};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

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
            Ok(n) => {
                if let Some(lt) = live_tail.as_deref() {
                    lt.push_stream(&chunk[..n], is_stderr);
                }
                lock_or_recover(&acc).push(&chunk[..n]);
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
    _exec_limits: ExecLimits,
    _pwsh_pool: Arc<PwshPool>,
    cancel: CancellationToken,
    live_tail: Option<Arc<LiveTail>>,
) -> Result<ShRunOutcome> {
    let mut extra_env = req.env;
    inject_default_utf8_env(&mut extra_env);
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
                tree::wait_leader_exited(pid).await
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
