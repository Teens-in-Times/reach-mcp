use crate::results::{CommandOutput, TaskOutput};
use crate::{
    SshConfig,
    config::ShellKind,
    jobs::{Completion, Jobs, StreamStats, Task, trim_incomplete_utf8_tail},
};
use anyhow::Result;
#[cfg(not(windows))]
use std::process::Stdio;
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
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

const PREVIEW_HEAD: usize = 12_000;
const PREVIEW_TAIL: usize = 4_096;
const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

struct Capture {
    preview: Vec<u8>,
    tail: VecDeque<u8>,
    total: u64,
    stored: u64,
}
impl Capture {
    fn new() -> Self {
        Self {
            preview: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
            stored: 0,
        }
    }
    fn push_tail(&mut self, chunk: &[u8]) {
        if chunk.len() >= PREVIEW_TAIL {
            self.tail.clear();
            self.tail.extend(&chunk[chunk.len() - PREVIEW_TAIL..]);
        } else {
            let overflow = (self.tail.len() + chunk.len()).saturating_sub(PREVIEW_TAIL);
            self.tail.drain(..overflow);
            self.tail.extend(chunk);
        }
    }
    fn record_chunk(&mut self, chunk: &[u8]) -> usize {
        let n = chunk.len();
        self.total += n as u64;
        let preview = (PREVIEW_HEAD.saturating_sub(self.preview.len())).min(n);
        self.preview.extend_from_slice(&chunk[..preview]);
        if self.total > PREVIEW_HEAD as u64 {
            self.push_tail(&chunk[preview..]);
        }
        MAX_LOG_BYTES.saturating_sub(self.stored).min(n as u64) as usize
    }
    fn publish_stats(&self, task: &Task, stream: usize) {
        crate::util::lock_or_recover(&task.streams)[stream] = Some(StreamStats {
            total: self.total,
            stored: self.stored,
        });
        task.changed.notify_waiters();
    }
}

#[cfg(windows)]
fn capture_blocking(
    mut input: std::fs::File,
    path: PathBuf,
    task: Arc<Task>,
    stream: usize,
) -> (Capture, Option<anyhow::Error>) {
    use std::io::{Read, Write};
    let mut file: Option<std::fs::File> = None;
    let mut result = Capture::new();
    let mut io_err: Option<anyhow::Error> = None;
    let mut buffer = [0u8; 16384];
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(e) => {
                io_err = Some(e.into());
                break;
            }
        };
        let store = result.record_chunk(&buffer[..n]);
        if store > 0 {
            let f = match file.as_mut() {
                Some(f) => f,
                None => match std::fs::File::create(&path) {
                    Ok(created) => file.insert(created),
                    Err(e) => {
                        io_err = Some(e.into());
                        break;
                    }
                },
            };
            if let Err(e) = f.write_all(&buffer[..store]) {
                io_err = Some(e.into());
                break;
            }
            result.stored += store as u64;
        }
        result.publish_stats(&task, stream);
    }
    if let Some(mut f) = file
        && let Err(e) = f.flush()
        && io_err.is_none()
    {
        io_err = Some(e.into());
    }
    (result, io_err)
}

#[cfg(not(windows))]
async fn capture_async(
    mut input: impl tokio::io::AsyncRead + Unpin,
    path: PathBuf,
    task: Arc<Task>,
    stream: usize,
    cancel: CancellationToken,
) -> (Capture, Option<anyhow::Error>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut file: Option<tokio::fs::File> = None;
    let mut result = Capture::new();
    let mut io_err: Option<anyhow::Error> = None;
    let mut buffer = [0u8; 16384];
    loop {
        let read_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            r = input.read(&mut buffer) => r,
        };
        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                io_err = Some(e.into());
                break;
            }
        };
        let store = result.record_chunk(&buffer[..n]);
        if store > 0 {
            let f = match file.as_mut() {
                Some(f) => f,
                None => match tokio::fs::File::create(&path).await {
                    Ok(created) => file.insert(created),
                    Err(e) => {
                        io_err = Some(e.into());
                        break;
                    }
                },
            };
            if let Err(e) = f.write_all(&buffer[..store]).await {
                io_err = Some(e.into());
                break;
            }
            if let Err(e) = f.flush().await {
                io_err = Some(e.into());
                break;
            }
            result.stored += store as u64;
        }
        result.publish_stats(&task, stream);
    }
    if let Some(mut f) = file
        && let Err(e) = f.flush().await
        && io_err.is_none()
    {
        io_err = Some(e.into());
    }
    (result, io_err)
}

#[cfg(windows)]
fn spawn_capture(
    input: std::fs::File,
    path: PathBuf,
    task: &Arc<Task>,
    stream: usize,
    failure: &CancellationToken,
) -> tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)> {
    let task = task.clone();
    let failure = failure.clone();
    tokio::task::spawn_blocking(move || {
        let result = capture_blocking(input, path, task, stream);
        if result.1.is_some() {
            failure.cancel();
        }
        result
    })
}

#[cfg(not(windows))]
fn spawn_capture(
    input: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    path: PathBuf,
    task: &Arc<Task>,
    stream: usize,
    failure: &CancellationToken,
    cancel: &CancellationToken,
) -> tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)> {
    let task = task.clone();
    let failure = failure.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
        let result = capture_async(input, path, task, stream, cancel).await;
        if result.1.is_some() {
            failure.cancel();
        }
        result
    })
}

#[cfg(windows)]
fn encode_utf16le_base64(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
mod pwsh_pool {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::sync::Mutex;
    use std::time::Instant;

    const PWSH_IDLE_TTL: Duration = Duration::from_secs(90);

    struct WarmPwsh {
        proc: crate::windows_pty::PipedProcess,
        ctrl_write: std::fs::File,
        ready_at: Instant,
    }

    #[derive(Default)]
    struct State {
        standby: Option<WarmPwsh>,
        in_flight_job: Option<Arc<crate::windows_pty::Job>>,
        spawning: bool,
        closed: bool,
    }

    /// One-shot warm standby pool for `pwsh.exe`.
    /// Keeps at most 1 pre-initialized `pwsh.exe` (in its own Job Object, parked in `temp_dir()`
    /// so it never locks workspace directories) waiting on a private control pipe while keeping
    /// stdin/stdout/stderr completely untouched. Each acquired `pwsh.exe` executes a single command
    /// and exits immediately (never reused across commands).
    pub(crate) struct PwshPool {
        proactive_warm: bool,
        exec_limits: crate::config::ExecLimits,
        state: Arc<Mutex<State>>,
    }

    impl PwshPool {
        pub(crate) fn new(
            default_shell: ShellKind,
            exec_limits: crate::config::ExecLimits,
        ) -> Self {
            let has_pwsh = crate::config::detected_shells().pwsh_path.is_some();
            Self {
                proactive_warm: has_pwsh && default_shell.resolve() == ShellKind::Pwsh,
                exec_limits,
                state: Arc::new(Mutex::new(State::default())),
            }
        }

        pub(crate) fn warm(&self) {
            if self.proactive_warm {
                self.ensure_warm();
            }
        }

        #[cfg(test)]
        pub(crate) fn has_standby(&self) -> bool {
            crate::util::lock_or_recover(&self.state).standby.is_some()
        }

        pub(crate) fn evict_idle(&self) {
            let stale = {
                let mut s = crate::util::lock_or_recover(&self.state);
                if s.standby
                    .as_ref()
                    .is_some_and(|w| w.ready_at.elapsed() >= PWSH_IDLE_TTL)
                {
                    s.standby.take()
                } else {
                    None
                }
            };
            if let Some(w) = stale {
                let _ = w.proc.job.terminate();
            }
        }

        pub(crate) fn shutdown(&self) {
            let (standby, in_flight) = {
                let mut s = crate::util::lock_or_recover(&self.state);
                s.closed = true;
                (s.standby.take(), s.in_flight_job.take())
            };
            if let Some(w) = standby {
                let _ = w.proc.job.terminate();
            }
            if let Some(job) = in_flight {
                let _ = job.terminate();
            }
        }

        fn ensure_warm(&self) {
            if crate::config::detected_shells().pwsh_path.is_none() {
                return;
            }
            {
                let mut s = crate::util::lock_or_recover(&self.state);
                if s.closed || s.spawning || s.standby.is_some() {
                    return;
                }
                s.spawning = true;
            }
            let state = self.state.clone();
            let limits = self.exec_limits.clone();
            let spawned = std::thread::Builder::new()
                .name("reach-pwsh-warm".into())
                .spawn(move || {
                    let warm = spawn_warm_pwsh(&limits, &state);
                    let mut discard: Option<WarmPwsh> = None;
                    {
                        let mut s = crate::util::lock_or_recover(&state);
                        s.spawning = false;
                        s.in_flight_job = None;
                        if let Some(w) = warm {
                            if s.closed || s.standby.is_some() {
                                discard = Some(w);
                            } else {
                                s.standby = Some(w);
                            }
                        }
                    }
                    if let Some(w) = discard {
                        let _ = w.proc.job.terminate();
                    }
                });
            if spawned.is_err() {
                let mut s = crate::util::lock_or_recover(&self.state);
                s.spawning = false;
            }
        }

        pub(crate) fn acquire(
            &self,
            cwd: &std::path::Path,
            extra_env: &BTreeMap<String, String>,
            command: &str,
        ) -> Option<crate::windows_pty::PipedProcess> {
            // Check all cold-start conditions BEFORE taking the warm standby so we never waste it.
            if crate::config::detected_shells().pwsh_path.is_none()
                || env_affects_pwsh_startup(extra_env)
                || extra_env.values().any(|v| v.is_empty())
            {
                return None;
            }
            let clean_cwd = crate::windows_pty::process_cwd(cwd);
            let cwd_str = clean_cwd.to_str()?;
            if cwd_str.starts_with(r"\\?\") {
                return None;
            }
            let estimated = cwd_str.len()
                + command.len()
                + extra_env
                    .iter()
                    .map(|(k, v)| k.len() + v.len() + 8)
                    .sum::<usize>()
                + 64;
            if estimated > 48 * 1024 {
                return None;
            }
            // Deduplicate case-insensitively by uppercase key to match `piped.rs` env block semantics.
            let mut dedup_upper: BTreeMap<String, (&str, &str)> = BTreeMap::new();
            for (k, v) in extra_env {
                dedup_upper.insert(k.to_uppercase(), (k.as_str(), v.as_str()));
            }
            let dedup_env: BTreeMap<&str, &str> = dedup_upper.into_values().collect();
            #[derive(serde::Serialize)]
            struct Payload<'a> {
                cwd: &'a str,
                cmd: &'a str,
                env: BTreeMap<&'a str, &'a str>,
            }
            let bytes = serde_json::to_vec(&Payload {
                cwd: cwd_str,
                cmd: command,
                env: dedup_env,
            })
            .ok()?;
            if bytes.len() > 48 * 1024 {
                return None;
            }
            let warm = {
                let mut s = crate::util::lock_or_recover(&self.state);
                if s.closed {
                    return None;
                }
                s.standby.take()
            };
            // Always replenish asynchronously in the background after a pwsh invocation.
            self.ensure_warm();
            let mut warm = warm?;
            if !crate::windows_pty::is_process_alive(&warm.proc.process) {
                let _ = warm.proc.job.terminate();
                return None;
            }
            if warm.ctrl_write.write_all(&bytes).is_err() {
                let _ = warm.proc.job.terminate();
                return None;
            }
            drop(warm.ctrl_write);
            Some(warm.proc)
        }
    }

    impl Drop for PwshPool {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    pub(super) fn env_affects_pwsh_startup(extra_env: &BTreeMap<String, String>) -> bool {
        extra_env.keys().any(|k| {
            let upper = k.to_ascii_uppercase();
            upper.starts_with("PS")
                || upper.starts_with("POWERSHELL_")
                || upper.starts_with("DOTNET_")
                || upper.starts_with("COMPLUS_")
                || upper.starts_with("XDG_")
                || matches!(
                    upper.as_str(),
                    "USERPROFILE" | "HOME" | "NO_COLOR" | "TERM" | "APPDATA" | "LOCALAPPDATA"
                )
        })
    }

    pub(super) fn warm_pwsh_bootstrap(ready_handle: usize, ctrl_handle: usize) -> String {
        format!(
            concat!(
                "$global:ProgressPreference='SilentlyContinue';",
                "$global:OutputEncoding=[System.Text.UTF8Encoding]::new($false);",
                "[Console]::OutputEncoding=$global:OutputEncoding;",
                "try{{[Console]::InputEncoding=$global:OutputEncoding}}catch{{}};",
                "&(&{{",
                "$d=[System.Text.Json.JsonDocument]::Parse('{{}}');$d.Dispose();",
                "$null=[ScriptBlock]::Create('');",
                "Set-Location -LiteralPath ([System.IO.Directory]::GetCurrentDirectory());",
                "$rf=[System.IO.FileStream]::new([Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]{ready_h},$true),[System.IO.FileAccess]::Write);",
                "$rf.WriteByte(82);$rf.Dispose();",
                "$cf=[System.IO.FileStream]::new([Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]{ctrl_h},$true),[System.IO.FileAccess]::Read);",
                "$sr=[System.IO.StreamReader]::new($cf,$global:OutputEncoding);",
                "$raw=$sr.ReadToEnd();$sr.Dispose();",
                "if([string]::IsNullOrEmpty($raw)){{exit 0}}",
                "$j=[System.Text.Json.JsonDocument]::Parse($raw);$r=$j.RootElement;",
                "$cwd=$r.GetProperty('cwd').GetString();",
                "$cmd=$r.GetProperty('cmd').GetString();",
                "foreach($p in $r.GetProperty('env').EnumerateObject()){{[System.Environment]::SetEnvironmentVariable($p.Name,$p.Value.GetString())}}",
                "$j.Dispose();",
                "$psCwd=if($cwd.StartsWith('\\\\?\\')){{'Microsoft.PowerShell.Core\\FileSystem::'+$cwd}}else{{$cwd}};",
                "try{{Set-Location -LiteralPath $psCwd -ErrorAction Stop;[System.IO.Directory]::SetCurrentDirectory($cwd)}}catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 1}};",
                "try{{[ScriptBlock]::Create(\"`$global:LASTEXITCODE=0`n\"+$cmd+\"`nif (-not `$?) {{ if (`$LASTEXITCODE) {{ exit `$LASTEXITCODE }} else {{ exit 1 }} }}\")}}",
                "catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 1}}",
                "}});",
                "if(-not $?){{if($LASTEXITCODE){{exit $LASTEXITCODE}}else{{exit 1}}}}"
            ),
            ready_h = ready_handle,
            ctrl_h = ctrl_handle
        )
    }

    fn spawn_warm_pwsh(
        limits: &crate::config::ExecLimits,
        state: &Arc<Mutex<State>>,
    ) -> Option<WarmPwsh> {
        let pwsh = crate::config::detected_shells().pwsh_path.as_ref()?;
        let (ctrl_read, ctrl_write) = crate::windows_pty::pipe().ok()?;
        let (mut ready_read, ready_write) = crate::windows_pty::pipe().ok()?;
        crate::windows_pty::set_inheritable(&ctrl_read).ok()?;
        crate::windows_pty::set_inheritable(&ready_write).ok()?;
        let ctrl_raw = ctrl_read.as_raw_handle();
        let ready_raw = ready_write.as_raw_handle();
        let script = warm_pwsh_bootstrap(ready_raw as usize, ctrl_raw as usize);
        let encoded = encode_utf16le_base64(&script);
        let argv = [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encoded,
        ];
        let program = pwsh.to_string_lossy();
        let temp_cwd = std::env::temp_dir();
        let empty_env = BTreeMap::new();
        let proc = crate::windows_pty::spawn_piped_in_job_extra(
            &program,
            crate::windows_pty::CommandLine::Args(&argv),
            &temp_cwd,
            &empty_env,
            false,
            limits,
            &[ctrl_raw as _, ready_raw as _],
        )
        .ok()?;
        // Drop child-side handles in parent so EOF propagates cleanly on exit.
        drop(ctrl_read);
        drop(ready_write);
        {
            let mut s = crate::util::lock_or_recover(state);
            if s.closed {
                drop(s);
                let _ = proc.job.terminate();
                return None;
            }
            s.in_flight_job = Some(proc.job.clone());
        }
        const PWSH_WARM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watchdog_job = proc.job.clone();
        let watchdog_timed_out = Arc::clone(&timed_out);
        let Ok(watchdog_handle) = std::thread::Builder::new()
            .name("reach-pwsh-warm-watchdog".into())
            .spawn(move || {
                if matches!(
                    done_rx.recv_timeout(PWSH_WARM_HANDSHAKE_TIMEOUT),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    watchdog_timed_out.store(true, std::sync::atomic::Ordering::Release);
                    let _ = watchdog_job.terminate();
                }
            })
        else {
            let _ = proc.job.terminate();
            return None;
        };
        let mut ready = [0u8; 1];
        let handshake_ok = ready_read.read(&mut ready).ok() == Some(1) && ready[0] == b'R';
        drop(done_tx);
        let _ = watchdog_handle.join();
        if !handshake_ok || timed_out.load(std::sync::atomic::Ordering::Acquire) {
            let _ = proc.job.terminate();
            return None;
        }
        drop(ready_read);
        Some(WarmPwsh {
            proc,
            ctrl_write,
            ready_at: Instant::now(),
        })
    }
}

#[cfg(windows)]
pub(crate) use pwsh_pool::PwshPool;

#[cfg(not(windows))]
pub(crate) struct PwshPool;

#[cfg(not(windows))]
impl PwshPool {
    pub(crate) fn new(_default_shell: ShellKind, _exec_limits: crate::config::ExecLimits) -> Self {
        Self
    }
    pub(crate) fn warm(&self) {}
    pub(crate) fn evict_idle(&self) {}
    pub(crate) fn shutdown(&self) {}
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

fn preview(bytes: &[u8], total: u64) -> (String, u64, bool) {
    let bytes = if total > bytes.len() as u64 {
        let trimmed = trim_incomplete_utf8_tail(bytes);
        if trimmed.is_empty() { bytes } else { trimmed }
    } else {
        bytes
    };
    let (raw_text, encoding_errors) = crate::jobs::decode_text_bytes(bytes);
    (
        crate::jobs::clean_terminal_noise(&raw_text),
        bytes.len() as u64,
        encoding_errors,
    )
}

fn tail_text(queue: &VecDeque<u8>) -> Option<String> {
    if queue.is_empty() {
        return None;
    }
    let raw: Vec<u8> = queue.iter().copied().collect();
    // Skip up to 3 leading UTF-8 continuation bytes if the ring cut mid-character.
    let mut start = 0usize;
    while start < raw.len().min(3) && (raw[start] & 0xC0) == 0x80 {
        start += 1;
    }
    let slice = &raw[start..];
    (!slice.is_empty())
        .then(|| crate::jobs::clean_terminal_noise(&crate::jobs::decode_text_bytes(slice).0))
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

#[derive(Clone, Debug, serde::Serialize)]
pub struct TunnelSnapshot {
    pub state: &'static str,
    pub attempts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_ms: u64,
}
#[derive(Clone)]
pub struct TunnelStatus(Arc<std::sync::Mutex<TunnelSnapshot>>);
impl TunnelStatus {
    pub fn new(enabled: bool) -> Self {
        Self(Arc::new(std::sync::Mutex::new(TunnelSnapshot {
            state: if enabled { "starting" } else { "disabled" },
            attempts: 0,
            last_error: None,
            updated_ms: crate::jobs::now(),
        })))
    }
    pub fn snapshot(&self) -> TunnelSnapshot {
        crate::util::lock_or_recover(&self.0).clone()
    }
    fn set(&self, state: &'static str, last_error: Option<String>, bump_attempt: bool) {
        let mut s = crate::util::lock_or_recover(&self.0);
        s.state = state;
        if bump_attempt {
            s.attempts += 1;
        }
        if last_error.is_some() || state == "connected" {
            s.last_error = last_error;
        }
        s.updated_ms = crate::jobs::now();
    }
}

fn ssh_tunnel_args(config: &SshConfig, local_port: u16) -> Vec<String> {
    vec![
        "-N".into(),
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        // Do NOT set ClearAllForwardings=yes: per ssh_config(5), OpenSSH clears `-L`/`-R`/`-D`
        // forwardings from the command line too, silently disabling our own `-R` tunnel.
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "TCPKeepAlive=yes".into(),
        "-o".into(),
        "ServerAliveInterval=8".into(),
        "-o".into(),
        "ServerAliveCountMax=2".into(),
        "-o".into(),
        "ConnectTimeout=8".into(),
        "-o".into(),
        "Compression=no".into(),
        "-o".into(),
        format!("HostName={}", config.hostname),
        "-o".into(),
        format!("HostKeyAlias={}", config.host_key_alias),
        "-R".into(),
        format!("127.0.0.1:{}:127.0.0.1:{local_port}", config.remote_port),
        "--".into(),
        config.host.clone(),
    ]
}

fn record_tunnel_stderr_line(line: &str, last: &mut Option<String>, saw_forward_busy: &mut bool) {
    let trimmed = line.trim();
    if !trimmed.is_empty() {
        if trimmed
            .to_ascii_lowercase()
            .contains("remote port forwarding failed")
        {
            *saw_forward_busy = true;
        }
        *last = Some(trimmed.chars().take(240).collect::<String>());
    }
}

#[cfg(windows)]
async fn run_tunnel_attempt(
    ssh_args: &[String],
    stop: &CancellationToken,
    status: &TunnelStatus,
) -> std::result::Result<Option<(String, bool)>, String> {
    let args_clone = ssh_args.to_vec();
    let proc = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args_clone.iter().map(String::as_str).collect();
        let cwd = std::env::temp_dir();
        let empty_env = BTreeMap::new();
        crate::windows_pty::PipedProcess::spawn_null_stdout(
            "ssh.exe",
            crate::windows_pty::CommandLine::Args(&refs),
            &cwd,
            &empty_env,
            false,
            &crate::config::ExecLimits::default(),
        )
    })
    .await
    .map_err(|e| format!("could not start ssh: {e}"))?
    .map_err(|e| format!("could not start ssh: {e}"))?;

    let job = proc.job.clone();
    drop(proc.stdout);
    let stderr_file = proc.stderr;
    let stderr_task = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stderr_file);
        let mut last = None;
        let mut saw_forward_busy = false;
        for line in reader.lines().map_while(std::result::Result::ok) {
            record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
        }
        (last, saw_forward_busy)
    });
    let process = proc.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));
    // Wait beyond ConnectTimeout (8s) before declaring connected; with
    // ExitOnForwardFailure=yes, surviving past 9s means the tunnel is live
    // even if the server printed a harmless banner on stderr.
    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let exited = loop {
        tokio::select! {
            result = &mut waiter => break Some(result),
            _ = &mut alive_mark, if !marked_connected => {
                marked_connected = true;
                status.set("connected", None, false);
            }
            _ = stop.cancelled() => {
                let _ = job.terminate();
                let _ = tokio::time::timeout(Duration::from_secs(2), &mut waiter).await;
                break None;
            }
        }
    };
    let _ = job.terminate();
    let (last_err, forward_busy) =
        match tokio::time::timeout(Duration::from_secs(2), stderr_task).await {
            Ok(Ok(res)) => res,
            _ => (None, false),
        };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}

#[cfg(not(windows))]
async fn run_tunnel_attempt(
    ssh_args: &[String],
    stop: &CancellationToken,
    status: &TunnelStatus,
) -> std::result::Result<Option<(String, bool)>, String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut command = Command::new("ssh");
    command
        .args(ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start ssh: {error}"))?;
    let mut owner = match tree::attach(&child) {
        Ok(owner) => owner,
        Err(error) => {
            let _ = child.kill().await;
            return Err(format!("process ownership failed: {error}"));
        }
    };
    let stderr_task = child.stderr.take().map(|err| {
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            let mut last = None;
            let mut saw_forward_busy = false;
            while let Ok(Some(line)) = reader.next_line().await {
                record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
            }
            (last, saw_forward_busy)
        })
    });
    // Wait beyond ConnectTimeout (8s) before declaring connected; with
    // ExitOnForwardFailure=yes, surviving past 9s means the tunnel is live
    // even if the server printed a harmless banner on stderr.
    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let exited = loop {
        tokio::select! {
            result = child.wait() => break Some(result),
            _ = &mut alive_mark, if !marked_connected => {
                marked_connected = true;
                status.set("connected", None, false);
            }
            _ = stop.cancelled() => {
                owner.terminate();
                let _ = child.kill().await;
                let _ = child.wait().await;
                break None;
            }
        }
    };
    drop(owner);
    let (last_err, forward_busy) = if let Some(handle) = stderr_task {
        match tokio::time::timeout(Duration::from_secs(2), handle).await {
            Ok(Ok(res)) => res,
            _ => (None, false),
        }
    } else {
        (None, false)
    };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}

pub async fn tunnel(
    config: SshConfig,
    local_port: u16,
    stop: CancellationToken,
    status: TunnelStatus,
) {
    const MAX_FAST_FORWARD_RETRIES: u32 = 3;
    let ssh_args = ssh_tunnel_args(&config, local_port);
    let mut backoff_secs = 1u64;
    let mut fast_retries = 0u32;
    while !stop.is_cancelled() {
        status.set("connecting", None, true);
        let started = std::time::Instant::now();
        let outcome = run_tunnel_attempt(&ssh_args, &stop, &status).await;
        match outcome {
            Ok(Some((msg, forward_busy))) => {
                eprintln!("SSH transport exited: {msg}");
                status.set("reconnecting", Some(msg), false);
                if started.elapsed() >= Duration::from_secs(15) {
                    backoff_secs = 1;
                    fast_retries = 0;
                } else if forward_busy && fast_retries < MAX_FAST_FORWARD_RETRIES {
                    // Stale remote sshd usually releases the forwarded port within 1-3s;
                    // cap fast retries before falling back to exponential backoff.
                    fast_retries += 1;
                    backoff_secs = backoff_secs.min(2);
                }
            }
            Ok(None) => {}
            Err(msg) => {
                eprintln!("SSH {msg}");
                status.set("reconnecting", Some(msg), false);
            }
        }
        if stop.is_cancelled() {
            break;
        }
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(20);
    }
    status.set("stopped", None, false);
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
