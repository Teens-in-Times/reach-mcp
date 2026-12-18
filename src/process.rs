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
        result.total += n as u64;
        let preview = (PREVIEW_HEAD.saturating_sub(result.preview.len())).min(n);
        result.preview.extend_from_slice(&buffer[..preview]);
        if result.total > PREVIEW_HEAD as u64 {
            result.push_tail(&buffer[preview..n]);
        }
        let store = (16 * 1024 * 1024u64)
            .saturating_sub(result.stored)
            .min(n as u64) as usize;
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
        task.streams.lock().expect("streams")[stream] = Some(StreamStats {
            total: result.total,
            stored: result.stored,
        });
        task.changed.notify_waiters();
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
) -> (Capture, Option<anyhow::Error>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut file: Option<tokio::fs::File> = None;
    let mut result = Capture::new();
    let mut io_err: Option<anyhow::Error> = None;
    let mut buffer = [0u8; 16384];
    loop {
        let n = match input.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                io_err = Some(e.into());
                break;
            }
        };
        result.total += n as u64;
        let preview = (PREVIEW_HEAD.saturating_sub(result.preview.len())).min(n);
        result.preview.extend_from_slice(&buffer[..preview]);
        if result.total > PREVIEW_HEAD as u64 {
            result.push_tail(&buffer[preview..n]);
        }
        let store = (16 * 1024 * 1024u64)
            .saturating_sub(result.stored)
            .min(n as u64) as usize;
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
        task.streams.lock().expect("streams")[stream] = Some(StreamStats {
            total: result.total,
            stored: result.stored,
        });
        task.changed.notify_waiters();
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
            self.state.lock().expect("pwsh pool").standby.is_some()
        }

        pub(crate) fn evict_idle(&self) {
            let stale = {
                let mut s = self.state.lock().expect("pwsh pool");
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
                let mut s = self.state.lock().expect("pwsh pool");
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
                let mut s = self.state.lock().expect("pwsh pool");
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
                        let mut s = state.lock().expect("pwsh pool");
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
                let mut s = self.state.lock().expect("pwsh pool");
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
                let mut s = self.state.lock().expect("pwsh pool");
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
            let mut s = state.lock().expect("pwsh pool");
            if s.closed {
                drop(s);
                let _ = proc.job.terminate();
                return None;
            }
            s.in_flight_job = Some(proc.job.clone());
        }
        let mut ready = [0u8; 1];
        if ready_read.read(&mut ready).ok() != Some(1) || ready[0] != b'R' {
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
            let program_cow: std::borrow::Cow<'_, str> = if resolved == ShellKind::Pwsh {
                detected
                    .pwsh_path
                    .as_deref()
                    .map(|p| p.to_string_lossy())
                    .unwrap_or(std::borrow::Cow::Borrowed("pwsh.exe"))
            } else {
                detected
                    .powershell_path
                    .as_deref()
                    .map(|p| p.to_string_lossy())
                    .unwrap_or(std::borrow::Cow::Borrowed("powershell.exe"))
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
                spawn_piped_in_job(
                    &program_cow,
                    CommandLine::Args(&argv),
                    cwd,
                    extra_env,
                    keep_stdin,
                    exec_limits,
                )
            } else {
                argv.extend(["-Command", &script]);
                spawn_piped_in_job(
                    &program_cow,
                    CommandLine::Args(&argv),
                    cwd,
                    extra_env,
                    keep_stdin,
                    exec_limits,
                )
            }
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
            let program_cow = detected
                .cmd_path
                .as_deref()
                .map(|p| p.to_string_lossy())
                .unwrap_or(std::borrow::Cow::Borrowed("cmd.exe"));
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
        let record = task.record.lock().expect("task");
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
    let stdin_writer = match (initial_stdin, spawned.stdin) {
        (Some(payload), Some(pipe)) if keep_stdin => {
            let mut guard = task.stdin.clone().lock_owned().await;
            *guard = Some(crate::jobs::Stdin::from_std(pipe));
            Some(tokio::spawn(async move {
                if let Some(f) = guard.as_mut() {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    let _ = crate::jobs::write_stdin_with_deadline(f, payload.as_bytes(), deadline)
                        .await;
                }
            }))
        }
        (Some(payload), Some(pipe)) => Some(tokio::spawn(async move {
            let mut f = crate::jobs::Stdin::from_std(pipe);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let _ =
                crate::jobs::write_stdin_with_deadline(&mut f, payload.as_bytes(), deadline).await;
        })),
        (None, Some(pipe)) if keep_stdin => {
            *task.stdin.lock().await = Some(crate::jobs::Stdin::from_std(pipe));
            None
        }
        _ => None,
    };
    let mut stdin_guard = AbortOnDrop(stdin_writer);
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let out_task = task.clone();
    let out_failure = failure.clone();
    let stdout = spawned.stdout;
    let out = tokio::task::spawn_blocking(move || {
        let result = capture_blocking(stdout, out_path, out_task, 0);
        if result.1.is_some() {
            out_failure.cancel();
        }
        result
    });
    let err_task = task.clone();
    let err_failure = failure.clone();
    let stderr = spawned.stderr;
    let err = tokio::task::spawn_blocking(move || {
        let result = capture_blocking(stderr, err_path, err_task, 1);
        if result.1.is_some() {
            err_failure.cancel();
        }
        result
    });
    let process = spawned.process;
    let mut waiter =
        tokio::task::spawn_blocking(move || crate::windows_pty::wait_process(&process));
    let (state, code) = tokio::select! {
        res = &mut waiter => (Reason::Exit, res??),
        _ = failure.cancelled() => {
            let _ = job.terminate();
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let code = waiter.await??;
            return collect(&task, Reason::Io, code, pid, out, err).await;
        },
        _ = task.cancel.cancelled() => {
            let _ = job.terminate();
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let code = waiter.await??;
            return collect(&task, Reason::Cancelled, code, pid, out, err).await;
        },
        _ = tokio::time::sleep(Duration::from_secs(timeout)) => {
            let _ = job.terminate();
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let code = waiter.await??;
            return collect(&task, Reason::Timeout, code, pid, out, err).await;
        }
    };
    // Terminate any lingering descendants still holding stdout/stderr pipes after the shell exits.
    let _ = job.terminate();
    stdin_guard.stop().await;
    task.stdin.lock().await.take();
    collect(&task, state, code, pid, out, err).await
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
        let record = task.record.lock().expect("task");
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
    let stdin = child.stdin.take();
    let stdin_writer = match (initial_stdin, stdin) {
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
    let mut stdin_guard = AbortOnDrop(stdin_writer);
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let out_task = task.clone();
    let out_failure = failure.clone();
    let stdout = child.stdout.take().context("stdout")?;
    let out = tokio::spawn(async move {
        let result = capture_async(stdout, out_path, out_task, 0).await;
        if result.1.is_some() {
            out_failure.cancel();
        }
        result
    });
    let err_task = task.clone();
    let err_failure = failure.clone();
    let stderr = child.stderr.take().context("stderr")?;
    let err = tokio::spawn(async move {
        let result = capture_async(stderr, err_path, err_task, 1).await;
        if result.1.is_some() {
            err_failure.cancel();
        }
        result
    });
    let (state, status) = tokio::select! {
        status=child.wait()=> (Reason::Exit,status?),
        _=failure.cancelled()=> {
            drop(owner);
            let _=child.kill().await;
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let status=child.wait().await?;
            return collect(&task,Reason::Io,status.code(),pid,out,err).await;
        },
        _=task.cancel.cancelled()=> {
            drop(owner);
            let _=child.kill().await;
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let status=child.wait().await?;
            return collect(&task,Reason::Cancelled,status.code(),pid,out,err).await;
        },
        _=tokio::time::sleep(Duration::from_secs(timeout))=> {
            drop(owner);
            let _=child.kill().await;
            stdin_guard.stop().await;
            task.stdin.lock().await.take();
            let status=child.wait().await?;
            return collect(&task,Reason::Timeout,status.code(),pid,out,err).await;
        }
    };
    drop(owner);
    stdin_guard.stop().await;
    task.stdin.lock().await.take();
    collect(&task, state, status.code(), pid, out, err).await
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
) -> Result<Completion> {
    // Join both drains even when one failed, so no detached capture task survives a result.
    let (out_res, err_res) = tokio::join!(out, err);
    let (out, out_err) = match out_res {
        Ok(pair) => pair,
        Err(join_err) => (Capture::new(), Some(join_err.into())),
    };
    let (err, err_err) = match err_res {
        Ok(pair) => pair,
        Err(join_err) => (Capture::new(), Some(join_err.into())),
    };
    let first_io_err = out_err.or(err_err);
    task.log_bytes.store(
        out.stored.saturating_add(err.stored),
        std::sync::atomic::Ordering::Release,
    );
    task.log_sizes_known
        .store(true, std::sync::atomic::Ordering::Release);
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
        output_truncated: out.total > stdout_next_offset || err.total > stderr_next_offset,
        logs_truncated: out.total > out.stored || err.total > err.stored,
        error_context: Vec::new(),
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
        self.0.lock().expect("tunnel status").clone()
    }
    fn set(&self, state: &'static str, last_error: Option<String>, bump_attempt: bool) {
        let mut s = self.0.lock().expect("tunnel status");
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
        #[cfg(windows)]
        let outcome: std::result::Result<Option<(String, bool)>, String> = {
            let args_clone = ssh_args.clone();
            let spawned = tokio::task::spawn_blocking(move || {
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
            .map_err(|e| format!("could not start ssh: {e}"))
            .and_then(|r| r.map_err(|e| format!("could not start ssh: {e}")));
            match spawned {
                Ok(proc) => {
                    let job = proc.job.clone();
                    drop(proc.stdout);
                    let stderr_file = proc.stderr;
                    let stderr_task = tokio::task::spawn_blocking(move || {
                        use std::io::BufRead;
                        let reader = std::io::BufReader::new(stderr_file);
                        let mut last = None;
                        let mut saw_forward_busy = false;
                        for line in reader.lines().map_while(std::result::Result::ok) {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                if trimmed
                                    .to_ascii_lowercase()
                                    .contains("remote port forwarding failed")
                                {
                                    saw_forward_busy = true;
                                }
                                last = Some(trimmed.chars().take(240).collect::<String>());
                            }
                        }
                        (last, saw_forward_busy)
                    });
                    let process = proc.process;
                    let mut waiter = tokio::task::spawn_blocking(move || {
                        crate::windows_pty::wait_process(&process)
                    });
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
                Err(msg) => Err(msg),
            }
        };
        #[cfg(not(windows))]
        let outcome: std::result::Result<Option<(String, bool)>, String> = {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut command = Command::new("ssh");
            command
                .args(&ssh_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            command.process_group(0);
            match command.spawn() {
                Ok(mut child) => match tree::attach(&child) {
                    Ok(mut owner) => {
                        let stderr_task = child.stderr.take().map(|err| {
                            tokio::spawn(async move {
                                let mut reader = BufReader::new(err).lines();
                                let mut last = None;
                                let mut saw_forward_busy = false;
                                while let Ok(Some(line)) = reader.next_line().await {
                                    let trimmed = line.trim();
                                    if !trimmed.is_empty() {
                                        if trimmed
                                            .to_ascii_lowercase()
                                            .contains("remote port forwarding failed")
                                        {
                                            saw_forward_busy = true;
                                        }
                                        last = Some(trimmed.chars().take(240).collect::<String>());
                                    }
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
                    Err(error) => {
                        let _ = child.kill().await;
                        Err(format!("process ownership failed: {error}"))
                    }
                },
                Err(error) => Err(format!("could not start ssh: {error}")),
            }
        };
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
        let id = task.record.lock().unwrap().task_id;
        let (out_path, err_path) = jobs.logs(id);

        let out = tokio::spawn(capture_async(
            FaultyReader {
                data: Some(b"partial-stdout".to_vec()),
            },
            out_path,
            task.clone(),
            0,
        ));
        let err = tokio::spawn(capture_async(tokio::io::empty(), err_path, task.clone(), 1));
        let comp = collect(&task, Reason::Io, None, Some(123), out, err)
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
}
