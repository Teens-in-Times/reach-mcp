mod capture;
mod pwsh_pool;
mod tunnel;

#[cfg(all(test, not(windows)))]
use capture::capture_async;
use capture::{Capture, preview, spawn_capture, tail_text};
pub(crate) use pwsh_pool::PwshPool;
#[cfg(test)]
use tunnel::ssh_tunnel_args;
pub use tunnel::{TunnelSnapshot, TunnelStatus, tunnel};

use crate::results::{CommandOutput, TaskOutput};
#[cfg(test)]
use crate::{SshConfig, jobs::StreamStats};
use crate::{
    config::ShellKind,
    jobs::{Completion, Jobs, Task},
};
use anyhow::Result;
#[cfg(not(windows))]
use std::process::Stdio;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
#[cfg(not(windows))]
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[cfg(not(windows))]
pub(crate) mod tree {
    use super::*;
    const SIGKILL: std::ffi::c_int = 9;
    unsafe extern "C" {
        fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
    }
    pub struct Owner {
        pgid: Option<std::ffi::c_int>,
    }
    impl Owner {
        pub fn terminate(&mut self) {
            if let Some(pgid) = self.pgid.take()
                && pgid > 0
            {
                unsafe {
                    let _ = kill(-pgid, SIGKILL);
                }
            }
        }
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            self.terminate();
        }
    }
    pub fn attach(child: &tokio::process::Child) -> Result<Owner> {
        let pgid = child.id().and_then(|id| std::ffi::c_int::try_from(id).ok());
        Ok(Owner { pgid })
    }
}

#[cfg(not(windows))]
fn hide(command: &mut Command) {
    let _ = command;
}

#[cfg(windows)]
fn encode_utf16le_base64(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
fn resolve_program<'a>(
    path: Option<&'a std::path::Path>,
    fallback: &'a str,
) -> std::borrow::Cow<'a, str> {
    path.map(|p| p.to_string_lossy())
        .unwrap_or(std::borrow::Cow::Borrowed(fallback))
}

/// Spawn a Windows shell directly inside a kill-on-close Job Object (via CREATE_SUSPENDED
/// + PROC_THREAD_ATTRIBUTE_JOB_LIST). No stdin launch gate is required.
#[cfg(windows)]
fn spawn_windows_shell(
    command: &str,
    cwd: &std::path::Path,
    extra_env: &BTreeMap<String, String>,
    keep_stdin: bool,
    kind: ShellKind,
    exec_limits: &crate::config::ExecLimits,
    pwsh_pool: &PwshPool,
) -> Result<crate::windows_pty::PipedProcess> {
    use crate::windows_pty::{CommandLine, spawn_piped_in_job};
    let resolved = kind.resolve();
    let detected = crate::config::detected_shells();
    match resolved {
        ShellKind::Powershell | ShellKind::Pwsh | ShellKind::Auto => {
            if resolved == ShellKind::Pwsh
                && !keep_stdin
                && let Some(warm) = pwsh_pool.acquire(cwd, extra_env, command)
            {
                return Ok(warm);
            }
            let program_cow = if resolved == ShellKind::Pwsh {
                resolve_program(detected.pwsh_path.as_deref(), "pwsh.exe")
            } else {
                resolve_program(detected.powershell_path.as_deref(), "powershell.exe")
            };
            // Propagate native command exit codes ($LASTEXITCODE) and PowerShell errors ($?)
            // faithfully, suppress CLIXML progress noise, and enforce UTF-8 stdio.
            let script = format!(
                "$ProgressPreference='SilentlyContinue'; $OutputEncoding=[System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding=$OutputEncoding; try {{ [Console]::InputEncoding=$OutputEncoding }} catch {{}}; $global:LASTEXITCODE=0\n{command}\nif (-not $?) {{ if ($LASTEXITCODE) {{ exit $LASTEXITCODE }} else {{ exit 1 }} }}"
            );
            let encoded = encode_utf16le_base64(&script);
            let mut argv: Vec<&str> = vec!["-NoLogo", "-NoProfile"];
            if !keep_stdin {
                argv.push("-NonInteractive");
            }
            argv.extend(["-OutputFormat", "Text"]);
            if encoded.len() <= 31_000 {
                argv.extend(["-EncodedCommand", &encoded]);
            } else {
                argv.extend(["-Command", &script]);
            }
            spawn_piped_in_job(
                &program_cow,
                CommandLine::Args(&argv),
                cwd,
                extra_env,
                keep_stdin,
                exec_limits,
            )
        }
        ShellKind::Cmd => {
            anyhow::ensure!(
                !command.contains(['\r', '\n']),
                "cmd.exe does not support multiline commands; use pwsh, powershell, or bash instead"
            );
            // /d disables AutoRun; /s strips only the outermost quotes around the command.
            // Without a stdin gate, /v:on and (...) wrappers are no longer needed, so `!`
            // and unmatched `)` behave normally. Avoid spawning `chcp.com` because it cannot
            // alter piped stdout encoding under CREATE_NO_WINDOW anyway.
            let raw = format!("/d /s /c \"{command}\"");
            let program_cow = resolve_program(detected.cmd_path.as_deref(), "cmd.exe");
            spawn_piped_in_job(
                &program_cow,
                CommandLine::Raw(&raw),
                cwd,
                extra_env,
                keep_stdin,
                exec_limits,
            )
        }
        ShellKind::Bash => {
            let bash = detected.bash_path.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "Git Bash was not found on this Windows host; install Git for Windows or choose pwsh/powershell/cmd"
                )
            })?;
            let program = bash.to_string_lossy();
            let argv = ["--noprofile", "--norc", "-c", command];
            spawn_piped_in_job(
                &program,
                CommandLine::Args(&argv),
                cwd,
                extra_env,
                keep_stdin,
                exec_limits,
            )
        }
    }
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
impl AbortOnDrop {
    async fn stop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
            let _ = h.await;
        }
    }
}
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

async fn attach_stdin(
    task: &Arc<Task>,
    initial_stdin: Option<String>,
    pipe: Option<crate::jobs::Stdin>,
    keep_stdin: bool,
) -> AbortOnDrop {
    let writer = match (initial_stdin, pipe) {
        (Some(payload), Some(pipe)) if keep_stdin => {
            let mut guard = task.stdin.clone().lock_owned().await;
            *guard = Some(pipe);
            Some(tokio::spawn(async move {
                if let Some(f) = guard.as_mut() {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let _ = crate::jobs::write_stdin_with_deadline(f, payload.as_bytes(), deadline)
                        .await;
                }
            }))
        }
        (Some(payload), Some(mut pipe)) => Some(tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let _ = crate::jobs::write_stdin_with_deadline(&mut pipe, payload.as_bytes(), deadline)
                .await;
        })),
        (None, Some(pipe)) if keep_stdin => {
            *task.stdin.lock().await = Some(pipe);
            None
        }
        _ => None,
    };
    AbortOnDrop(writer)
}

#[cfg(not(windows))]
fn inject_default_utf8_env(env: &mut BTreeMap<String, String>) {
    if !env.contains_key("PYTHONUTF8") && std::env::var_os("PYTHONUTF8").is_none() {
        env.insert("PYTHONUTF8".into(), "1".into());
    }
    if !env.contains_key("PYTHONIOENCODING") && std::env::var_os("PYTHONIOENCODING").is_none() {
        env.insert("PYTHONIOENCODING".into(), "utf-8".into());
    }
}

#[cfg(windows)]
pub(crate) async fn shell(
    jobs: Arc<Jobs>,
    task: Arc<Task>,
    args: crate::operation::ShellArgs,
    kind: ShellKind,
    exec_limits: crate::config::ExecLimits,
    pwsh_pool: Arc<PwshPool>,
) -> Result<Completion> {
    let (id, cwd) = {
        let record = crate::util::lock_or_recover(&task.record);
        (record.task_id, record.cwd.clone())
    };
    let command = args.command.clone();
    let argv = args.argv.map(|s| s.to_vec());
    let timeout = args.timeout_seconds.map(|n| n.get()).unwrap_or(600);
    let keep_stdin = args.keep_stdin;
    let initial_stdin = args.stdin;
    let need_stdin = keep_stdin || initial_stdin.is_some();
    let effective_kind = args.shell.unwrap_or(kind);
    let extra_env = args.env;
    let spawned = tokio::task::spawn_blocking(move || {
        if let Some(argv) = argv {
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
                &pwsh_pool,
            )
        }
    })
    .await??;
    let pid = Some(spawned.pid);
    let job = spawned.job.clone();
    let mut stdin_guard = attach_stdin(
        &task,
        initial_stdin,
        spawned.stdin.map(crate::jobs::Stdin::from_std),
        keep_stdin,
    )
    .await;
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let out = spawn_capture(spawned.stdout, out_path, &task, 0, &failure);
    let err = spawn_capture(spawned.stderr, err_path, &task, 1, &failure);
    let process = spawned.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));
    let (state, code) = tokio::select! {
        res = &mut waiter => (Reason::Exit, Some(res??)),
        _ = failure.cancelled() => (Reason::Io, None),
        _ = task.cancel.cancelled() => (Reason::Cancelled, None),
        _ = tokio::time::sleep(Duration::from_secs(timeout)) => (Reason::Timeout, None),
    };
    // Terminate any lingering descendants still holding stdout/stderr pipes after the shell exits.
    let _ = job.terminate();
    stdin_guard.stop().await;
    task.stdin.lock().await.take();
    let code = match code {
        Some(code) => code,
        None => waiter.await??,
    };
    collect(&task, state, code, pid, out, err, CancellationToken::new()).await
}

#[cfg(not(windows))]
pub(crate) async fn shell(
    jobs: Arc<Jobs>,
    task: Arc<Task>,
    args: crate::operation::ShellArgs,
    _kind: ShellKind,
    _exec_limits: crate::config::ExecLimits,
    _pwsh_pool: Arc<PwshPool>,
) -> Result<Completion> {
    use anyhow::Context;
    let (id, cwd) = {
        let record = crate::util::lock_or_recover(&task.record);
        (record.task_id, record.cwd.clone())
    };
    let timeout = args.timeout_seconds.map(|n| n.get()).unwrap_or(600);
    let keep_stdin = args.keep_stdin;
    let initial_stdin = args.stdin;
    let need_stdin = keep_stdin || initial_stdin.is_some();
    let mut extra_env = args.env;
    inject_default_utf8_env(&mut extra_env);
    let mut shell = if let Some(argv) = args.argv {
        let mut c = Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    } else {
        let effective = args.shell.unwrap_or(_kind);
        anyhow::ensure!(
            matches!(effective, ShellKind::Auto | ShellKind::Bash),
            "Shell '{}' is not supported on this platform; use 'bash' or 'auto'",
            effective.as_str()
        );
        let mut c = Command::new("bash");
        c.arg("-c").arg(args.command.as_deref().unwrap_or(""));
        c
    };
    for (k, v) in &extra_env {
        shell.env(k, v);
    }
    hide(&mut shell);
    #[cfg(unix)]
    shell.process_group(0);
    let mut child = shell
        .current_dir(cwd)
        .stdin(if need_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let owner = match tree::attach(&child) {
        Ok(owner) => owner,
        Err(error) => {
            let _ = child.kill().await;
            return Err(error);
        }
    };
    let pid = child.id();
    let mut stdin_guard = attach_stdin(&task, initial_stdin, child.stdin.take(), keep_stdin).await;
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let drain_cancel = CancellationToken::new();
    let stdout = child.stdout.take().context("stdout")?;
    let out = spawn_capture(stdout, out_path, &task, 0, &failure, &drain_cancel);
    let stderr = child.stderr.take().context("stderr")?;
    let err = spawn_capture(stderr, err_path, &task, 1, &failure, &drain_cancel);
    let (state, status) = tokio::select! {
        status = child.wait() => (Reason::Exit, Some(status?)),
        _ = failure.cancelled() => (Reason::Io, None),
        _ = task.cancel.cancelled() => (Reason::Cancelled, None),
        _ = tokio::time::sleep(Duration::from_secs(timeout)) => (Reason::Timeout, None),
    };
    drop(owner);
    if status.is_none() {
        let _ = child.kill().await;
    }
    stdin_guard.stop().await;
    task.stdin.lock().await.take();
    let status = match status {
        Some(status) => status,
        None => child.wait().await?,
    };
    collect(&task, state, status.code(), pid, out, err, drain_cancel).await
}

enum Reason {
    Exit,
    Cancelled,
    Timeout,
    Io,
}
async fn collect(
    task: &Task,
    reason: Reason,
    code: Option<i32>,
    pid: Option<u32>,
    out: tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)>,
    err: tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)>,
    drain_cancel: CancellationToken,
) -> Result<Completion> {
    // Join both drains even when one failed, so no detached capture task survives a result.
    // On timeout/cancellation, bound the drain grace period so escaped descendants cannot hold slots forever.
    let mut drain_timed_out = false;
    let (out_res, err_res) = if matches!(reason, Reason::Timeout | Reason::Cancelled) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        #[cfg(not(windows))]
        let drain_one = |mut handle: tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)>,
                         cancel: CancellationToken| async move {
            match tokio::time::timeout_at(deadline, &mut handle).await {
                Ok(res) => (Some(res), false),
                Err(_) => {
                    // Cooperatively stop the async reader so it flushes and returns all captured
                    // output and exact byte counts; only abort if it still fails to finish.
                    cancel.cancel();
                    match tokio::time::timeout(Duration::from_millis(250), &mut handle).await {
                        Ok(res) => (Some(res), true),
                        Err(_) => {
                            handle.abort();
                            let _ = handle.await;
                            (None, true)
                        }
                    }
                }
            }
        };
        #[cfg(windows)]
        let drain_one = |mut handle: tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)>,
                         _cancel: CancellationToken| async move {
            match tokio::time::timeout_at(deadline, &mut handle).await {
                Ok(res) => (Some(res), false),
                Err(_) => {
                    // `spawn_blocking` cannot be preempted mid-`ReadFile`; abandon waiting
                    // after the grace period instead of awaiting forever.
                    handle.abort();
                    (None, true)
                }
            }
        };
        let ((o_res, o_to), (e_res, e_to)) = tokio::join!(
            drain_one(out, drain_cancel.clone()),
            drain_one(err, drain_cancel)
        );
        drain_timed_out = o_to || e_to;
        (o_res, e_res)
    } else {
        let (o_res, e_res) = tokio::join!(out, err);
        (Some(o_res), Some(e_res))
    };
    let unwrap_capture = |res: Option<
        std::result::Result<(Capture, Option<anyhow::Error>), tokio::task::JoinError>,
    >| match res {
        Some(Ok(pair)) => pair,
        Some(Err(join_err)) => (Capture::new(), Some(join_err.into())),
        None => (Capture::new(), None),
    };
    let out_abandoned = out_res.is_none();
    let err_abandoned = err_res.is_none();
    let (mut out, out_err) = unwrap_capture(out_res);
    let (mut err, err_err) = unwrap_capture(err_res);
    let first_io_err = out_err.or(err_err);
    let published = *crate::util::lock_or_recover(&task.streams);
    if out_abandoned && let Some(st) = published[0] {
        out.total = out.total.max(st.total);
        out.stored = out.stored.max(st.stored);
    }
    if err_abandoned && let Some(st) = published[1] {
        err.total = err.total.max(st.total);
        err.stored = err.stored.max(st.stored);
    }
    let out_log_bytes = out.stored.max(published[0].map_or(0, |s| s.stored));
    let err_log_bytes = err.stored.max(published[1].map_or(0, |s| s.stored));
    task.log_bytes.store(
        out_log_bytes.saturating_add(err_log_bytes),
        std::sync::atomic::Ordering::Release,
    );
    task.log_sizes_known
        .store(true, std::sync::atomic::Ordering::Release);
    let (stdout, stdout_next_offset, stdout_encoding_errors) = preview(&out.preview, out.total);
    let (stderr, stderr_next_offset, stderr_encoding_errors) = preview(&err.preview, err.total);
    let stdout_tail = (out.total > stdout_next_offset)
        .then(|| tail_text(&out.tail))
        .flatten();
    let stderr_tail = (err.total > stderr_next_offset)
        .then(|| tail_text(&err.tail))
        .flatten();
    let output = CommandOutput {
        exit_code: code,
        pid,
        stdout,
        stderr,
        stdout_tail,
        stderr_tail,
        stdout_next_offset,
        stderr_next_offset,
        stdout_bytes: out.total,
        stderr_bytes: err.total,
        stdout_stored: out.stored,
        stderr_stored: err.stored,
        stdout_encoding_errors,
        stderr_encoding_errors,
        output_truncated: out.total > stdout_next_offset
            || err.total > stderr_next_offset
            || drain_timed_out,
        logs_truncated: out.total > out.stored || err.total > err.stored || drain_timed_out,
        error_context: Vec::new(),
        hint: None,
    };
    let effective_reason = match reason {
        Reason::Exit if first_io_err.is_some() => Reason::Io,
        other => other,
    };
    Ok(match effective_reason {
        Reason::Cancelled => Completion::Cancelled {
            result: Some(Box::new(output)),
            not_started: false,
        },
        Reason::Timeout => Completion::TimedOut {
            result: Box::new(output),
        },
        Reason::Exit => Completion::Completed {
            result: TaskOutput::Command(Box::new(output)),
        },
        Reason::Io => {
            let msg = match first_io_err {
                Some(e) => format!("Command execution failed due to process I/O error: {e}"),
                None => "Command execution failed due to process I/O error".into(),
            };
            Completion::Failed {
                error: crate::error::Failure::new(
                    crate::error::Code::ExecutionFailed,
                    msg,
                    "Inspect stdout/stderr and retry the command.",
                ),
                result: Some(TaskOutput::Command(Box::new(output))),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_tunnel_args_prevents_option_injection_and_keeps_reverse_forward() {
        let cfg = SshConfig {
            host: "-oProxyCommand=evil".into(),
            hostname: "example.com".into(),
            host_key_alias: "reach-alias".into(),
            remote_port: 9000,
        };
        let args = ssh_tunnel_args(&cfg, 8080);
        assert!(
            !args
                .windows(2)
                .any(|w| w == ["-o", "ClearAllForwardings=yes"]),
            "ClearAllForwardings=yes wipes OpenSSH CLI -R forwardings"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-R", "127.0.0.1:9000:127.0.0.1:8080"]),
            "missing -R reverse forwarding arg: {args:?}"
        );
        let dash_pos = args
            .iter()
            .position(|a| a == "--")
            .expect("missing -- separator");
        assert_eq!(
            args.get(dash_pos + 1).map(String::as_str),
            Some("-oProxyCommand=evil")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn inject_default_utf8_env_respects_explicit_values() {
        let mut env = BTreeMap::new();
        env.insert("PYTHONUTF8".into(), "0".into());
        env.insert("PYTHONIOENCODING".into(), "latin-1".into());
        inject_default_utf8_env(&mut env);
        assert_eq!(env.get("PYTHONUTF8").map(String::as_str), Some("0"));
        assert_eq!(
            env.get("PYTHONIOENCODING").map(String::as_str),
            Some("latin-1")
        );
    }

    #[cfg(windows)]
    #[test]
    fn pwsh_pool_startup_env_and_bootstrap_safety() {
        for key in [
            "USERPROFILE",
            "HOME",
            "NO_COLOR",
            "TERM",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "PSModulePath",
        ] {
            let mut env = BTreeMap::new();
            env.insert(key.into(), "v".into());
            assert!(
                pwsh_pool::env_affects_pwsh_startup(&env),
                "{key} must bypass warm pwsh pool"
            );
        }
        let mut benign = BTreeMap::new();
        benign.insert("MY_APP_FLAG".into(), "1".into());
        assert!(!pwsh_pool::env_affects_pwsh_startup(&benign));

        let bootstrap = pwsh_pool::warm_pwsh_bootstrap(10, 20);
        assert!(bootstrap.contains("Set-Location -LiteralPath $psCwd -ErrorAction Stop"));
        assert!(bootstrap.contains("[System.IO.Directory]::SetCurrentDirectory($cwd)"));
        assert!(
            bootstrap.contains("catch{[Console]::Error.WriteLine($_.Exception.Message);exit 1}")
        );
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn collect_reason_io_preserves_partial_capture_and_updates_log_accounting() {
        use std::pin::Pin;
        use std::sync::atomic::Ordering;
        use std::task::{Context, Poll};

        struct FaultyReader {
            data: Option<Vec<u8>>,
        }
        impl tokio::io::AsyncRead for FaultyReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if let Some(bytes) = self.data.take() {
                    buf.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(std::io::Error::other("simulated read fault")))
                }
            }
        }

        let d = tempfile::tempdir().unwrap();
        let jobs = Jobs::open(d.path()).unwrap();
        let (task, _) = jobs
            .start_owned(
                "alice",
                crate::operation::Kind::Shell,
                d.path(),
                &"io",
                None,
            )
            .unwrap();
        let id = crate::util::lock_or_recover(&task.record).task_id;
        let (out_path, err_path) = jobs.logs(id);

        let drain_cancel = CancellationToken::new();
        let out = tokio::spawn(capture_async(
            FaultyReader {
                data: Some(b"partial-stdout".to_vec()),
            },
            out_path,
            task.clone(),
            0,
            drain_cancel.clone(),
        ));
        let err = tokio::spawn(capture_async(
            tokio::io::empty(),
            err_path,
            task.clone(),
            1,
            drain_cancel.clone(),
        ));
        let comp = collect(&task, Reason::Io, None, Some(123), out, err, drain_cancel)
            .await
            .unwrap();
        assert!(task.log_sizes_known.load(Ordering::Acquire));
        assert_eq!(task.log_bytes.load(Ordering::Acquire), 14);
        match comp {
            Completion::Failed {
                error,
                result: Some(TaskOutput::Command(cmd)),
            } => {
                assert_eq!(cmd.stdout, "partial-stdout");
                assert_eq!(cmd.stdout_stored, 14);
                assert!(
                    error.message.contains("simulated read fault"),
                    "unexpected error message: {}",
                    error.message
                );
            }
            other => panic!("expected Failed with partial CommandOutput, got {other:?}"),
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn initial_stdin_orders_strictly_before_concurrent_jobs_input() {
        let d = tempfile::tempdir().unwrap();
        let jobs = Arc::new(Jobs::open(d.path()).unwrap());
        let args: crate::operation::ShellArgs = serde_json::from_value(serde_json::json!({
            "command": "cat",
            "stdin": "FIRST\n",
            "keep_stdin": true,
            "timeout_seconds": 10
        }))
        .unwrap();
        let (task, _) = jobs
            .start_owned(
                "alice",
                crate::operation::Kind::Shell,
                d.path(),
                &args,
                None,
            )
            .unwrap();
        jobs.running(&task).unwrap();

        let j = jobs.clone();
        let t = task.clone();
        let handle = tokio::spawn(async move {
            shell(
                j,
                t,
                args,
                ShellKind::Auto,
                crate::config::ExecLimits::default(),
                Arc::new(PwshPool),
            )
            .await
        });

        // Poll until stdin pipe is installed, then immediately send SECOND + EOF.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match jobs.input(&task, "SECOND\n", true).await {
                Ok(()) => break,
                Err(e) if e.code == crate::error::Code::InvalidState => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "stdin never became available"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => panic!("unexpected input error: {e:?}"),
            }
        }

        let comp = handle.await.unwrap().unwrap();
        match comp {
            Completion::Completed {
                result: TaskOutput::Command(cmd),
            } => {
                assert_eq!(cmd.stdout, "FIRST\nSECOND\n");
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn collect_abandoned_drain_preserves_published_stream_stats() {
        let d = tempfile::tempdir().unwrap();
        let jobs = Jobs::open(d.path()).unwrap();
        let (task, _) = jobs
            .start_owned(
                "alice",
                crate::operation::Kind::Shell,
                d.path(),
                &"drain-timeout",
                None,
            )
            .unwrap();
        crate::util::lock_or_recover(&task.streams)[0] = Some(StreamStats {
            total: 100,
            stored: 42,
        });
        let out = tokio::spawn(std::future::pending::<(Capture, Option<anyhow::Error>)>());
        let err = tokio::spawn(async { (Capture::new(), None) });
        let comp = collect(
            &task,
            Reason::Timeout,
            None,
            Some(99),
            out,
            err,
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            task.log_bytes.load(std::sync::atomic::Ordering::Acquire),
            42
        );
        match comp {
            Completion::TimedOut { result } => {
                assert_eq!(result.stdout_bytes, 100);
                assert_eq!(result.stdout_stored, 42);
                assert!(result.output_truncated);
                assert!(result.logs_truncated);
            }
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }
}
