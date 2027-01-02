// Adapted in part from QwinkleTee/fastsh (src/runner_win.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
pub(crate) mod direct_exec;
mod pwsh_pool;
mod sh;
#[cfg_attr(not(windows), allow(unused_imports))]
pub(crate) use direct_exec::maybe_inject_python_isolated_utf8;
pub(crate) use pwsh_pool::PwshPool;
#[cfg(test)]
pub(crate) use sh::compact::compact_shell_stream;
pub use sh::{LiveTail, LiveTailSnapshot};
pub(crate) use sh::{
    ShRequest,
    compact::{
        COMPACT_DEFAULT_AUTO_MIN_BYTES, COMPACT_EXPLICIT_AUTO_MIN_BYTES, ShellCommandHint,
        compact_shell_stream_for_hint,
    },
    run_sh,
};

#[cfg(windows)]
use crate::config::ShellKind;
use anyhow::Result;
use std::collections::BTreeMap;

#[cfg(not(windows))]
pub(crate) mod tree {
    use super::*;
    use std::ffi::{c_int, c_uint};

    const SIGKILL: c_int = 9;

    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    pub(crate) fn wait_leader_exited_sync(pid: u32) -> std::io::Result<()> {
        const P_PID: c_uint = 1;
        const WEXITED: c_int = 4;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const WNOWAIT: c_int = 0x0100_0000;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const WNOWAIT: c_int = 0x0000_0020;

        #[repr(C, align(8))]
        struct RawSigInfo([u64; 16]);

        unsafe extern "C" {
            fn waitid(idtype: c_uint, id: c_uint, infop: *mut RawSigInfo, options: c_int) -> c_int;
        }

        let raw_id: c_uint = pid;
        let mut info = RawSigInfo([0u64; 16]);
        loop {
            // SAFETY: `info` is 8-byte aligned and 128 bytes wide (>= POSIX siginfo_t).
            let rc = unsafe { waitid(P_PID, raw_id, &mut info, WEXITED | WNOWAIT) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    pub(crate) fn wait_leader_exited_sync(_pid: u32) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "waitid(WNOWAIT) constants are not configured for this Unix target",
        ))
    }

    /// Block until `pid` exits while leaving it unreaped (`WNOWAIT`) so its PID/PGID
    /// remains pinned in the kernel and cannot be recycled before `SIGKILL` hits `-pgid`.
    pub async fn wait_leader_exited(pid: u32) -> std::io::Result<()> {
        tokio::task::spawn_blocking(move || wait_leader_exited_sync(pid))
            .await
            .map_err(std::io::Error::other)?
    }

    pub struct Owner {
        pgid: Option<c_int>,
    }
    impl Owner {
        pub fn pgid(&self) -> Option<u32> {
            self.pgid.and_then(|p| u32::try_from(p).ok())
        }
        pub fn terminate(&mut self) {
            if let Some(pgid) = self.pgid.take()
                && pgid > 0
            {
                unsafe {
                    let _ = kill(-pgid, SIGKILL);
                }
            }
        }
        /// Disarm after `child.wait()` has already reaped the group leader so we never
        /// signal a potentially recycled PGID.
        pub fn disarm(&mut self) {
            self.pgid = None;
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

#[cfg(windows)]
fn encode_utf16le_base64(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
const PS_INLINE_MAX_BYTES: usize = 20_000;

/// Cold PowerShell wrapper script preserving `$LASTEXITCODE` / `$?` exit semantics.
#[cfg(any(windows, test))]
pub(crate) fn build_cold_ps_script(command: &str) -> String {
    format!(
        "$ProgressPreference='SilentlyContinue'; $OutputEncoding=[System.Text.UTF8Encoding]::new($false); [Console]::OutputEncoding=$OutputEncoding; try {{ [Console]::InputEncoding=$OutputEncoding }} catch {{}}; $global:LASTEXITCODE=0\n{command}\nif (-not $?) {{ if ($LASTEXITCODE) {{ exit $LASTEXITCODE }} else {{ exit 1 }} }}"
    )
}

/// `-Command` bootstrap using UTF-8 Base64 + `[ScriptBlock]::Create` (no CLIXML).
#[cfg(any(windows, test))]
pub(crate) fn build_cold_ps_bootstrap_inline(script: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(script.as_bytes());
    format!(
        "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))))"
    )
}

/// `-Command` bootstrap reading and cleaning up a temp UTF-8 `.ps1` file (no CLIXML).
#[cfg(any(windows, test))]
pub(crate) fn build_cold_ps_bootstrap_file(path: &std::path::Path) -> String {
    let p = path.to_string_lossy().replace('\'', "''");
    format!(
        "$__r=''; try {{ $__r=[IO.File]::ReadAllText('{p}',[Text.Encoding]::UTF8) }} finally {{ Remove-Item -LiteralPath '{p}' -Force -ErrorAction SilentlyContinue }}; & ([ScriptBlock]::Create($__r))"
    )
}

/// Returns `true` when `NoDefaultCurrentDirectoryInExePath=1` should be injected for `cmd.exe`.
#[cfg(any(windows, test))]
pub(crate) fn should_inject_cmd_no_cwd(
    extra_env: &BTreeMap<String, String>,
    command: &str,
    cwd: &std::path::Path,
) -> bool {
    let key = "NoDefaultCurrentDirectoryInExePath";
    if extra_env.keys().any(|k| k.eq_ignore_ascii_case(key)) || std::env::var_os(key).is_some() {
        return false;
    }
    let trimmed = command.trim_start();
    let tok = if let Some(r) = trimmed.strip_prefix('"') {
        r.split('"').next().unwrap_or("")
    } else {
        trimmed
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(c, '&' | '|' | '<' | '>' | '(' | ')' | ';' | ',' | '=')
            })
            .next()
            .unwrap_or("")
    }
    .trim_start_matches('@');
    if tok.is_empty() || tok.contains(['\\', '/', ':']) {
        return true;
    }
    if cwd.join(tok).is_file() {
        return false;
    }
    !["cmd", "bat", "exe", "com"]
        .iter()
        .any(|e| cwd.join(format!("{tok}.{e}")).is_file())
}

/// RAII fallback cleanup for oversized cold PS scripts (`> PS_INLINE_MAX_BYTES`).
#[cfg(any(windows, test))]
pub(crate) struct TempScriptGuard(pub(crate) Option<std::path::PathBuf>);
#[cfg(any(windows, test))]
impl Drop for TempScriptGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(windows)]
fn resolve_program<'a>(
    path: Option<&'a std::path::Path>,
    fallback: &'a str,
) -> std::borrow::Cow<'a, str> {
    path.map(|p| p.to_string_lossy())
        .unwrap_or(std::borrow::Cow::Borrowed(fallback))
}

#[cfg(windows)]
fn prepare_cold_ps_command(
    command: &str,
    keep_stdin: bool,
) -> Result<(Vec<String>, Option<tempfile::TempPath>)> {
    let script = build_cold_ps_script(command);
    let mut argv = vec!["-NoLogo".into(), "-NoProfile".into()];
    if !keep_stdin {
        argv.push("-NonInteractive".into());
    }
    argv.push("-Command".into());
    if script.len() <= PS_INLINE_MAX_BYTES {
        argv.push(build_cold_ps_bootstrap_inline(&script));
        return Ok((argv, None));
    }
    use std::io::Write;
    let mut tmp = tempfile::Builder::new()
        .prefix("reach-ps-")
        .suffix(".ps1")
        .tempfile()?;
    tmp.write_all(script.as_bytes())?;
    tmp.flush()?;
    // Close the Rust write handle before spawning PowerShell while keeping RAII delete-on-drop
    // if process creation fails.
    let tmp_path = tmp.into_temp_path();
    argv.push(build_cold_ps_bootstrap_file(&tmp_path));
    Ok((argv, Some(tmp_path)))
}

#[cfg(windows)]
fn acquire_warm_pwsh(
    resolved: ShellKind,
    keep_stdin: bool,
    pwsh_pool: Option<&PwshPool>,
    cwd: &std::path::Path,
    extra_env: &BTreeMap<String, String>,
    command: &str,
) -> Option<crate::windows_pty::PipedProcess> {
    (resolved == ShellKind::Pwsh && !keep_stdin)
        .then(|| pwsh_pool.and_then(|p| p.acquire(cwd, extra_env, command)))
        .flatten()
}

#[cfg(windows)]
fn spawn_prepared<T>(
    prepared: PreparedShell,
    extra_env: &BTreeMap<String, String>,
    f: impl FnOnce(&str, crate::windows_pty::CommandLine<'_>, &BTreeMap<String, String>) -> Result<T>,
) -> Result<(T, TempScriptGuard)> {
    let env_ref = prepared.env_override.as_ref().unwrap_or(extra_env);
    let res = match &prepared.args {
        PreparedArgs::Args(a) => {
            let refs: Vec<&str> = a.iter().map(String::as_str).collect();
            f(
                &prepared.program,
                crate::windows_pty::CommandLine::Args(&refs),
                env_ref,
            )
        }
        PreparedArgs::Raw(r) => f(
            &prepared.program,
            crate::windows_pty::CommandLine::Raw(r),
            env_ref,
        ),
    }?;
    // On spawn failure, `prepared.tmp_guard` (`TempPath`) drops and deletes the script immediately.
    // On success, disarm `TempPath` and return a `TempScriptGuard` for idempotent post-exit cleanup.
    let path = prepared.tmp_guard.and_then(|tmp| tmp.keep().ok());
    Ok((res, TempScriptGuard(path)))
}

/// Spawn a Windows shell directly inside a kill-on-close Job Object. Reused by piped `proc_open`.
#[cfg(windows)]
pub(crate) fn spawn_windows_shell(
    command: &str,
    cwd: &std::path::Path,
    extra_env: &BTreeMap<String, String>,
    keep_stdin: bool,
    kind: ShellKind,
    exec_limits: &crate::config::ExecLimits,
    pwsh_pool: Option<&PwshPool>,
) -> Result<crate::windows_pty::PipedProcess> {
    let resolved = kind.resolve();
    if let Some(direct) = direct_exec::try_prepare_direct_exe(command, cwd, extra_env, resolved) {
        let refs: Vec<&str> = direct.args.iter().map(String::as_str).collect();
        if let Ok(proc) = crate::windows_pty::spawn_piped_in_job(
            &direct.program,
            crate::windows_pty::CommandLine::Args(&refs),
            cwd,
            extra_env,
            keep_stdin,
            exec_limits,
        ) {
            return Ok(proc);
        }
    }
    if let Some(warm) = acquire_warm_pwsh(resolved, keep_stdin, pwsh_pool, cwd, extra_env, command)
    {
        return Ok(warm);
    }
    let prepared = prepare_windows_shell(command, cwd, extra_env, keep_stdin, resolved)?;
    let (proc, mut guard) = spawn_prepared(prepared, extra_env, |prog, cl, env| {
        crate::windows_pty::spawn_piped_in_job(prog, cl, cwd, env, keep_stdin, exec_limits)
    })?;
    guard.0 = None; // `proc_open` outlives this call; PS `finally { Remove-Item }` cleans up.
    Ok(proc)
}

/// Spawn a cold Windows shell with overlapped named pipes for unified IOCP `sh` draining.
#[cfg(windows)]
pub(crate) enum SpawnedWinShell {
    Iocp(crate::windows_pty::IocpPipedProcess, TempScriptGuard),
    Warm(crate::windows_pty::PipedProcess),
}

#[cfg(windows)]
pub(crate) fn spawn_windows_shell_iocp(
    command: &str,
    cwd: &std::path::Path,
    extra_env: &BTreeMap<String, String>,
    keep_stdin: bool,
    kind: ShellKind,
    exec_limits: &crate::config::ExecLimits,
    pwsh_pool: Option<&PwshPool>,
) -> Result<SpawnedWinShell> {
    let resolved = kind.resolve();
    if let Some(direct) = direct_exec::try_prepare_direct_exe(command, cwd, extra_env, resolved) {
        let refs: Vec<&str> = direct.args.iter().map(String::as_str).collect();
        if let Ok(p) = crate::windows_pty::spawn_piped_in_job_iocp(
            &direct.program,
            crate::windows_pty::CommandLine::Args(&refs),
            cwd,
            extra_env,
            keep_stdin,
            exec_limits,
        ) {
            return Ok(SpawnedWinShell::Iocp(p, TempScriptGuard(None)));
        }
    }
    if let Some(warm) = acquire_warm_pwsh(resolved, keep_stdin, pwsh_pool, cwd, extra_env, command)
    {
        return Ok(SpawnedWinShell::Warm(warm));
    }
    let prepared = prepare_windows_shell(command, cwd, extra_env, keep_stdin, resolved)?;
    spawn_prepared(prepared, extra_env, |prog, cl, env| {
        crate::windows_pty::spawn_piped_in_job_iocp(prog, cl, cwd, env, keep_stdin, exec_limits)
    })
    .map(|(p, g)| SpawnedWinShell::Iocp(p, g))
}

#[cfg(windows)]
enum PreparedArgs {
    Args(Vec<String>),
    Raw(String),
}

#[cfg(windows)]
struct PreparedShell {
    program: String,
    args: PreparedArgs,
    env_override: Option<BTreeMap<String, String>>,
    tmp_guard: Option<tempfile::TempPath>,
}

#[cfg(windows)]
fn prepare_windows_shell(
    command: &str,
    cwd: &std::path::Path,
    extra_env: &BTreeMap<String, String>,
    keep_stdin: bool,
    resolved: ShellKind,
) -> Result<PreparedShell> {
    let detected = crate::config::detected_shells();
    match resolved {
        ShellKind::Powershell | ShellKind::Pwsh | ShellKind::Auto => {
            let program = if resolved == ShellKind::Pwsh {
                resolve_program(detected.pwsh_path.as_deref(), "pwsh.exe").into_owned()
            } else {
                resolve_program(detected.powershell_path.as_deref(), "powershell.exe").into_owned()
            };
            let (argv, tmp_guard) = prepare_cold_ps_command(command, keep_stdin)?;
            Ok(PreparedShell {
                program,
                args: PreparedArgs::Args(argv),
                env_override: None,
                tmp_guard,
            })
        }
        ShellKind::Cmd => {
            anyhow::ensure!(
                !command.contains(['\r', '\n']),
                "cmd.exe does not support multiline commands; use pwsh, powershell, or bash instead"
            );
            let program = resolve_program(detected.cmd_path.as_deref(), "cmd.exe").into_owned();
            let env_override = should_inject_cmd_no_cwd(extra_env, command, cwd).then(|| {
                let mut m = extra_env.clone();
                m.insert("NoDefaultCurrentDirectoryInExePath".into(), "1".into());
                m
            });
            Ok(PreparedShell {
                program,
                args: PreparedArgs::Raw(format!("/d /s /c \"{command}\"")),
                env_override,
                tmp_guard: None,
            })
        }
        ShellKind::Bash => {
            let bash = detected.bash_path.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "Git Bash was not found on this Windows host; install Git for Windows or choose pwsh/powershell/cmd"
                )
            })?;
            Ok(PreparedShell {
                program: bash.to_string_lossy().into_owned(),
                args: PreparedArgs::Args(vec![
                    "--noprofile".into(),
                    "--norc".into(),
                    "-c".into(),
                    command.into(),
                ]),
                env_override: None,
                tmp_guard: None,
            })
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn inject_default_utf8_env(env: &mut BTreeMap<String, String>) {
    if !env.contains_key("PYTHONUTF8") && std::env::var_os("PYTHONUTF8").is_none() {
        env.insert("PYTHONUTF8".into(), "1".into());
    }
    if !env.contains_key("PYTHONIOENCODING") && std::env::var_os("PYTHONIOENCODING").is_none() {
        env.insert("PYTHONIOENCODING".into(), "utf-8".into());
    }
}

#[cfg(all(test, not(windows)))]
#[path = "../windows_pty/iocp.rs"]
mod iocp_linux_tests;

#[cfg(all(test, not(windows)))]
#[path = "../windows_pty/node_shim.rs"]
mod node_shim_linux_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_ps_bootstrap_uses_scriptblock_create_without_encoded_command() {
        let script = build_cold_ps_script("Write-Output 'hi'");
        assert!(script.contains("$global:LASTEXITCODE=0"));
        assert!(script.contains("Write-Output 'hi'"));
        assert!(script.contains(
            "if (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }"
        ));

        let inline = build_cold_ps_bootstrap_inline(&script);
        assert!(inline.contains("[ScriptBlock]::Create"));
        assert!(inline.contains("[Convert]::FromBase64String('"));
        assert!(!inline.contains("-EncodedCommand"));

        let file_boot = build_cold_ps_bootstrap_file(std::path::Path::new("C:\\tmp\\a'b.ps1"));
        assert!(file_boot.contains("[IO.File]::ReadAllText('C:\\tmp\\a''b.ps1'"));
        assert!(file_boot.contains("Remove-Item -LiteralPath 'C:\\tmp\\a''b.ps1'"));
        assert!(file_boot.contains("[ScriptBlock]::Create($__r)"));
    }

    #[test]
    fn cmd_no_cwd_guard_respects_explicit_env_and_local_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = BTreeMap::new();
        assert!(should_inject_cmd_no_cwd(&env, "echo hello", dir.path()));

        // Local script present in cwd -> do not break explicit local invocation.
        std::fs::write(dir.path().join("local_tool.cmd"), b"@echo off\r\n").unwrap();
        assert!(!should_inject_cmd_no_cwd(
            &env,
            "local_tool arg1",
            dir.path()
        ));
        assert!(!should_inject_cmd_no_cwd(
            &env,
            "@local_tool arg1",
            dir.path()
        ));
        assert!(!should_inject_cmd_no_cwd(
            &env,
            "local_tool.cmd arg1",
            dir.path()
        ));
        assert!(!should_inject_cmd_no_cwd(
            &env,
            "local_tool&&echo done",
            dir.path()
        ));

        // Explicit caller setting always wins.
        env.insert("NoDefaultCurrentDirectoryInExePath".into(), "0".into());
        assert!(!should_inject_cmd_no_cwd(&env, "echo hello", dir.path()));
    }

    #[test]
    fn temp_script_guard_removes_file_idempotently_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("reach-ps-test.ps1");
        std::fs::write(&script, b"Write-Output 'hi'").unwrap();
        assert!(script.exists());
        drop(TempScriptGuard(Some(script.clone())));
        assert!(!script.exists());
        // Dropping again when the child already removed the file is a safe no-op.
        drop(TempScriptGuard(Some(script)));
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
}
