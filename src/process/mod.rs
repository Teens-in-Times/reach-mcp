mod pwsh_pool;
mod sh;
mod tunnel;

pub(crate) use pwsh_pool::PwshPool;
pub use sh::{LiveTail, LiveTailSnapshot};
pub(crate) use sh::{ShRequest, ShRunOutcome, run_sh};
#[cfg(test)]
use tunnel::ssh_tunnel_args;
pub use tunnel::{TunnelSnapshot, TunnelStatus, tunnel};

#[cfg(test)]
use crate::SshConfig;
#[cfg(windows)]
use crate::config::ShellKind;
use anyhow::Result;
use std::collections::BTreeMap;

#[cfg(not(windows))]
pub(crate) mod tree {
    use super::*;
    use std::ffi::{c_int, c_uint};

    const SIGKILL: c_int = 9;
    const P_PID: c_uint = 1;
    const WEXITED: c_int = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const WNOWAIT: c_int = 0x0100_0000;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const WNOWAIT: c_int = 0x0000_0020;

    #[repr(C, align(8))]
    struct RawSigInfo([u64; 16]);

    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
        fn waitid(idtype: c_uint, id: c_uint, infop: *mut RawSigInfo, options: c_int) -> c_int;
    }

    /// Block until `pid` exits while leaving it unreaped (`WNOWAIT`) so its PID/PGID
    /// remains pinned in the kernel and cannot be recycled before `SIGKILL` hits `-pgid`.
    pub async fn wait_leader_exited(pid: u32) -> std::io::Result<()> {
        let raw_id: c_uint = pid;
        tokio::task::spawn_blocking(move || {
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
        })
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
fn resolve_program<'a>(
    path: Option<&'a std::path::Path>,
    fallback: &'a str,
) -> std::borrow::Cow<'a, str> {
    path.map(|p| p.to_string_lossy())
        .unwrap_or(std::borrow::Cow::Borrowed(fallback))
}

/// Spawn a Windows shell directly inside a kill-on-close Job Object (via CREATE_SUSPENDED
/// + PROC_THREAD_ATTRIBUTE_JOB_LIST). Reused by both `sh` and piped `proc_open`.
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
    use crate::windows_pty::{CommandLine, spawn_piped_in_job};
    let resolved = kind.resolve();
    let detected = crate::config::detected_shells();
    match resolved {
        ShellKind::Powershell | ShellKind::Pwsh | ShellKind::Auto => {
            if resolved == ShellKind::Pwsh
                && !keep_stdin
                && let Some(pool) = pwsh_pool
                && let Some(warm) = pool.acquire(cwd, extra_env, command)
            {
                return Ok(warm);
            }
            let program_cow = if resolved == ShellKind::Pwsh {
                resolve_program(detected.pwsh_path.as_deref(), "pwsh.exe")
            } else {
                resolve_program(detected.powershell_path.as_deref(), "powershell.exe")
            };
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

#[cfg(not(windows))]
pub(crate) fn inject_default_utf8_env(env: &mut BTreeMap<String, String>) {
    if !env.contains_key("PYTHONUTF8") && std::env::var_os("PYTHONUTF8").is_none() {
        env.insert("PYTHONUTF8".into(), "1".into());
    }
    if !env.contains_key("PYTHONIOENCODING") && std::env::var_os("PYTHONIOENCODING").is_none() {
        env.insert("PYTHONIOENCODING".into(), "utf-8".into());
    }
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
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveInterval=10"]),
            "expected ServerAliveInterval=10: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ServerAliveCountMax=4"]),
            "expected ServerAliveCountMax=4: {args:?}"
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
}
