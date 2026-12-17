use crate::results::{CommandOutput, TaskOutput};
use crate::{
    SshConfig,
    config::ShellKind,
    jobs::{Completion, Jobs, StreamStats, Task, trim_incomplete_utf8_tail},
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
pub(crate) mod tree {
    use super::*;
    use anyhow::Context;
    use windows_sys::Win32::{Foundation::CloseHandle, System::JobObjects::*};

    pub struct Owner(isize);
    impl Drop for Owner {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0 as _);
            }
        }
    }
    pub fn attach(child: &tokio::process::Child) -> Result<Owner> {
        attach_handle(
            child
                .raw_handle()
                .context("Child process has no Windows handle")?,
        )
    }
    pub fn attach_handle(process: std::os::windows::io::RawHandle) -> Result<Owner> {
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            anyhow::ensure!(
                !handle.is_null(),
                "CreateJobObject failed: {}",
                std::io::Error::last_os_error()
            );
            let owner = Owner(handle as isize);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            anyhow::ensure!(
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as _,
                    std::mem::size_of_val(&info) as u32
                ) != 0,
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            );
            anyhow::ensure!(
                AssignProcessToJobObject(handle, process as _) != 0,
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            );
            Ok(owner)
        }
    }
}

#[cfg(not(windows))]
pub(crate) mod tree {
    use super::*;
    pub struct Owner;
    pub fn attach(_: &tokio::process::Child) -> Result<Owner> {
        Ok(Owner)
    }
}

#[cfg(not(windows))]
fn hide(command: &mut Command) {
    let _ = command;
}

/// Spawn a non-console child process (e.g. `ssh.exe -N -T`) detached so Windows does not allocate
/// a hidden `conhost.exe` (~7-11 MB). Never combine `DETACHED_PROCESS` with `CREATE_NO_WINDOW`.
fn detach(command: &mut Command) {
    #[cfg(windows)]
    command.creation_flags(0x00000008); // DETACHED_PROCESS
    #[cfg(not(windows))]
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
) -> Result<Capture> {
    use std::io::{Read, Write};
    let mut file: Option<std::fs::File> = None;
    let mut result = Capture::new();
    let mut buffer = [0u8; 16384];
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(e) => return Err(e.into()),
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
                None => file.insert(std::fs::File::create(&path)?),
            };
            f.write_all(&buffer[..store])?;
            result.stored += store as u64;
        }
        task.streams.lock().expect("streams")[stream] = Some(StreamStats {
            total: result.total,
            stored: result.stored,
        });
        task.changed.notify_waiters();
    }
    if let Some(mut f) = file {
        f.flush()?;
    }
    Ok(result)
}

#[cfg(not(windows))]
async fn capture_async(
    mut input: impl tokio::io::AsyncRead + Unpin,
    path: PathBuf,
    task: Arc<Task>,
    stream: usize,
) -> Result<Capture> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut file: Option<tokio::fs::File> = None;
    let mut result = Capture::new();
    let mut buffer = [0u8; 16384];
    loop {
        let n = input.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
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
                None => file.insert(tokio::fs::File::create(&path).await?),
            };
            f.write_all(&buffer[..store]).await?;
            f.flush().await?;
            result.stored += store as u64;
        }
        task.streams.lock().expect("streams")[stream] = Some(StreamStats {
            total: result.total,
            stored: result.stored,
        });
        task.changed.notify_waiters();
    }
    if let Some(mut f) = file {
        f.flush().await?;
    }
    Ok(result)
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
            if crate::config::detected_shells().pwsh_path.is_none()
                || env_affects_pwsh_startup(extra_env)
            {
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
            let clean_cwd = crate::windows_pty::process_cwd(cwd);
            let Some(cwd_str) = clean_cwd.to_str() else {
                let _ = warm.proc.job.terminate();
                return None;
            };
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
            let Ok(bytes) = serde_json::to_vec(&Payload {
                cwd: cwd_str,
                cmd: command,
                env: dedup_env,
            }) else {
                let _ = warm.proc.job.terminate();
                return None;
            };
            if bytes.len() <= 48 * 1024 {
                if warm.ctrl_write.write_all(&bytes).is_err() {
                    let _ = warm.proc.job.terminate();
                    return None;
                }
                drop(warm.ctrl_write);
            } else {
                let mut w = warm.ctrl_write;
                if std::thread::Builder::new()
                    .name("reach-pwsh-ctrl".into())
                    .spawn(move || {
                        let _ = w.write_all(&bytes);
                    })
                    .is_err()
                {
                    let _ = warm.proc.job.terminate();
                    return None;
                }
            }
            Some(warm.proc)
        }
    }

    impl Drop for PwshPool {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn env_affects_pwsh_startup(extra_env: &BTreeMap<String, String>) -> bool {
        extra_env.keys().any(|k| {
            let upper = k.to_ascii_uppercase();
            upper.starts_with("PS")
                || upper.starts_with("POWERSHELL_")
                || upper.starts_with("DOTNET_")
                || upper.starts_with("COMPLUS_")
        })
    }

    fn warm_pwsh_bootstrap(ready_handle: usize, ctrl_handle: usize) -> String {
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
                "Set-Location -LiteralPath $psCwd;",
                "if($cwd.StartsWith('\\\\?\\')){{try{{[System.IO.Directory]::SetCurrentDirectory($cwd)}}catch{{}}}}else{{[System.IO.Directory]::SetCurrentDirectory($cwd)}};",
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
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

#[cfg(not(windows))]
fn inject_default_utf8_env(env: &mut BTreeMap<String, String>) {
    if !env.contains_key("PYTHONUTF8") {
        env.insert("PYTHONUTF8".into(), "1".into());
    }
    if !env.contains_key("PYTHONIOENCODING") {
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
        (Some(payload), Some(pipe)) => {
            let task_for_stdin = task.clone();
            Some(tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let mut f = tokio::fs::File::from_std(pipe);
                let _ = f.write_all(payload.as_bytes()).await;
                let _ = f.flush().await;
                if keep_stdin {
                    *task_for_stdin.stdin.lock().await = Some(f);
                }
            }))
        }
        (None, Some(pipe)) if keep_stdin => {
            *task.stdin.lock().await = Some(tokio::fs::File::from_std(pipe));
            None
        }
        _ => None,
    };
    let _stdin_guard = AbortOnDrop(stdin_writer);
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let out_task = task.clone();
    let out_failure = failure.clone();
    let stdout = spawned.stdout;
    let out = tokio::task::spawn_blocking(move || {
        let result = capture_blocking(stdout, out_path, out_task, 0);
        if result.is_err() {
            out_failure.cancel();
        }
        result
    });
    let err_task = task.clone();
    let err_failure = failure.clone();
    let stderr = spawned.stderr;
    let err = tokio::task::spawn_blocking(move || {
        let result = capture_blocking(stderr, err_path, err_task, 1);
        if result.is_err() {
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
            task.stdin.lock().await.take();
            let _ = job.terminate();
            let code = waiter.await??;
            return collect(&task, Reason::Io, code, pid, out, err).await;
        },
        _ = task.cancel.cancelled() => {
            task.stdin.lock().await.take();
            let _ = job.terminate();
            let code = waiter.await??;
            return collect(&task, Reason::Cancelled, code, pid, out, err).await;
        },
        _ = tokio::time::sleep(Duration::from_secs(timeout)) => {
            task.stdin.lock().await.take();
            let _ = job.terminate();
            let code = waiter.await??;
            return collect(&task, Reason::Timeout, code, pid, out, err).await;
        }
    };
    // Terminate any lingering descendants still holding stdout/stderr pipes after the shell exits.
    task.stdin.lock().await.take();
    let _ = job.terminate();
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
        let mut c = Command::new("bash");
        c.arg("-c").arg(args.command.as_deref().unwrap_or(""));
        c
    };
    for (k, v) in &extra_env {
        shell.env(k, v);
    }
    hide(&mut shell);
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
        (Some(payload), Some(mut pipe)) => {
            let task_for_stdin = task.clone();
            Some(tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = pipe.write_all(payload.as_bytes()).await;
                let _ = pipe.flush().await;
                if keep_stdin {
                    *task_for_stdin.stdin.lock().await = Some(pipe);
                }
            }))
        }
        (None, Some(pipe)) if keep_stdin => {
            *task.stdin.lock().await = Some(pipe);
            None
        }
        _ => None,
    };
    let _stdin_guard = AbortOnDrop(stdin_writer);
    let (out_path, err_path) = jobs.logs(id);
    let failure = CancellationToken::new();
    let out_task = task.clone();
    let out_failure = failure.clone();
    let stdout = child.stdout.take().context("stdout")?;
    let out = tokio::spawn(async move {
        let result = capture_async(stdout, out_path, out_task, 0).await;
        if result.is_err() {
            out_failure.cancel();
        }
        result
    });
    let err_task = task.clone();
    let err_failure = failure.clone();
    let stderr = child.stderr.take().context("stderr")?;
    let err = tokio::spawn(async move {
        let result = capture_async(stderr, err_path, err_task, 1).await;
        if result.is_err() {
            err_failure.cancel();
        }
        result
    });
    let (state, status) = tokio::select! {
        status=child.wait()=> (Reason::Exit,status?),
        _=failure.cancelled()=> {
            task.stdin.lock().await.take();drop(owner);let _=child.kill().await;let status=child.wait().await?;return collect(&task,Reason::Io,status.code(),pid,out,err).await;
        },
        _=task.cancel.cancelled()=> {
            task.stdin.lock().await.take();
            drop(owner);
            let _=child.kill().await;
            let status=child.wait().await?;
            return collect(&task,Reason::Cancelled,status.code(),pid,out,err).await;
        },
        _=tokio::time::sleep(Duration::from_secs(timeout))=> {
            task.stdin.lock().await.take();
            drop(owner);
            let _=child.kill().await;
            let status=child.wait().await?;
            return collect(&task,Reason::Timeout,status.code(),pid,out,err).await;
        }
    };
    task.stdin.lock().await.take();
    drop(owner);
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
    out: tokio::task::JoinHandle<Result<Capture>>,
    err: tokio::task::JoinHandle<Result<Capture>>,
) -> Result<Completion> {
    // Join both drains even when one failed, so no detached capture task survives a result.
    let (out, err) = tokio::join!(out, err);
    let out = out??;
    let err = err??;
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
    Ok(match reason {
        Reason::Cancelled => Completion::Cancelled {
            result: Some(Box::new(output)),
            not_started: false,
        },
        Reason::Timeout => Completion::TimedOut {
            result: Box::new(output),
        },
        Reason::Exit if code == Some(0) => Completion::Completed {
            result: TaskOutput::Command(Box::new(output)),
        },
        _ => Completion::Failed {
            error: crate::error::Failure::new(
                crate::error::Code::ExecutionFailed,
                format!("Command exited with code {code:?}"),
                "Inspect stdout/stderr before submitting different work.",
            ),
            result: Some(TaskOutput::Command(Box::new(output))),
        },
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

pub async fn tunnel(
    config: SshConfig,
    local_port: u16,
    stop: CancellationToken,
    status: TunnelStatus,
) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut backoff_secs = 1u64;
    while !stop.is_cancelled() {
        status.set("connecting", None, true);
        let started = std::time::Instant::now();
        let mut command = Command::new(if cfg!(windows) { "ssh.exe" } else { "ssh" });
        command
            .args([
                "-N",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "TCPKeepAlive=yes",
                "-o",
                "ServerAliveInterval=8",
                "-o",
                "ServerAliveCountMax=2",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "Compression=no",
            ])
            .arg("-o")
            .arg(format!("HostName={}", config.hostname))
            .arg("-o")
            .arg(format!("HostKeyAlias={}", config.host_key_alias))
            .arg("-R")
            .arg(format!(
                "127.0.0.1:{}:127.0.0.1:{local_port}",
                config.remote_port
            ))
            .arg(&config.host)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        detach(&mut command);
        match command.spawn() {
            Ok(mut child) => match tree::attach(&child) {
                Ok(owner) => {
                    let saw_stderr = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let saw_stderr_clone = Arc::clone(&saw_stderr);
                    let stderr_task = child.stderr.take().map(|err| {
                        tokio::spawn(async move {
                            let mut reader = BufReader::new(err).lines();
                            let mut last = None;
                            while let Ok(Some(line)) = reader.next_line().await {
                                let trimmed = line.trim();
                                if !trimmed.is_empty() {
                                    saw_stderr_clone
                                        .store(true, std::sync::atomic::Ordering::Relaxed);
                                    last = Some(trimmed.chars().take(240).collect::<String>());
                                }
                            }
                            last
                        })
                    });
                    // Wait beyond ConnectTimeout (8s) before declaring connected so slow/failing
                    // handshakes are never falsely reported as "connected".
                    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
                    tokio::pin!(alive_mark);
                    let mut marked_connected = false;
                    let exited = loop {
                        tokio::select! {
                            result = child.wait() => break Some(result),
                            _ = &mut alive_mark, if !marked_connected => {
                                marked_connected = true;
                                if !saw_stderr.load(std::sync::atomic::Ordering::Relaxed) {
                                    status.set("connected", None, false);
                                }
                            }
                            _ = stop.cancelled() => {
                                let _ = child.kill().await;
                                break None;
                            }
                        }
                    };
                    drop(owner);
                    let last_err = if let Some(handle) = stderr_task {
                        handle.await.ok().flatten()
                    } else {
                        None
                    };
                    if let Some(result) = exited {
                        let msg = last_err.unwrap_or_else(|| format!("exit: {result:?}"));
                        let forward_busy = msg
                            .to_ascii_lowercase()
                            .contains("remote port forwarding failed");
                        eprintln!("SSH transport exited: {msg}");
                        status.set("reconnecting", Some(msg), false);
                        if started.elapsed() >= Duration::from_secs(15) {
                            backoff_secs = 1;
                        } else if forward_busy {
                            // Stale remote sshd usually releases the forwarded port within 1-3s.
                            backoff_secs = backoff_secs.min(2);
                        }
                    }
                }
                Err(error) => {
                    let msg = format!("process ownership failed: {error}");
                    eprintln!("SSH {msg}");
                    status.set("reconnecting", Some(msg), false);
                    let _ = child.kill().await;
                }
            },
            Err(error) => {
                let msg = format!("could not start ssh: {error}");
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
