//! Unix / non-Windows `sh` process execution with PGID cleanup and async stream draining.
use super::super::{PwshPool, inject_default_utf8_env, tree};
use super::{
    LiveTail, ShRequest, ShRunOutcome, StreamAccumulators, StreamBuf, abort_stdin_task,
    record_chunk, spawn_stdin_task,
};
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
    last_output_ms: Arc<std::sync::atomic::AtomicU64>,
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
            Ok(n) => record_chunk(
                live_tail.as_deref(),
                &acc,
                &last_output_ms,
                &chunk[..n],
                is_stderr,
            ),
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
    let stdin_task = spawn_stdin_task(req.stdin, child.stdin.take());

    let drain_cancel = CancellationToken::new();
    let _drain_guard = drain_cancel.clone().drop_guard();
    let accs = StreamAccumulators::new();
    let out_handle = child.stdout.take().map(|r| {
        tokio::spawn(drain_async(
            r,
            live_tail.clone(),
            drain_cancel.clone(),
            Arc::clone(&accs.stdout),
            Arc::clone(&accs.last_output_ms),
            false,
        ))
    });
    let err_handle = child.stderr.take().map(|r| {
        tokio::spawn(drain_async(
            r,
            live_tail,
            drain_cancel.clone(),
            Arc::clone(&accs.stderr),
            Arc::clone(&accs.last_output_ms),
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
                    eprintln!(
                        "reach-mcp: wait_leader_exited failed for sh: {e}; terminating process group before child.wait()"
                    );
                    owner.terminate();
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
    abort_stdin_task(stdin_task).await;

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let (out_timed_out, err_timed_out) =
        drain_with_deadline(out_handle, err_handle, drain_deadline).await;
    if out_timed_out || err_timed_out {
        drain_cancel.cancel();
    }
    Ok(accs.finish(exit_code, timed_out, cancelled))
}

async fn drain_with_deadline(
    out_handle: Option<tokio::task::JoinHandle<()>>,
    err_handle: Option<tokio::task::JoinHandle<()>>,
    deadline: tokio::time::Instant,
) -> (bool, bool) {
    let out_fut = async {
        match out_handle {
            Some(h) => tokio::time::timeout_at(deadline, h).await.is_err(),
            None => false,
        }
    };
    let err_fut = async {
        match err_handle {
            Some(h) => tokio::time::timeout_at(deadline, h).await.is_err(),
            None => false,
        }
    };
    tokio::join!(out_fut, err_fut)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_with_deadline_shares_timeout_concurrently() {
        let start = tokio::time::Instant::now();
        let h1 = tokio::spawn(tokio::time::sleep(Duration::from_secs(5)));
        let h2 = tokio::spawn(tokio::time::sleep(Duration::from_secs(5)));
        let deadline = start + Duration::from_millis(80);
        let (t1, t2) = drain_with_deadline(Some(h1), Some(h2), deadline).await;
        assert!(t1 && t2);
        assert!(start.elapsed() < Duration::from_millis(150));
    }
}
