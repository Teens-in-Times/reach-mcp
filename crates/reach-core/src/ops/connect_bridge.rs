//! Thin zero-coupling subprocess bridge to sibling `reach-connect[.exe]`.
use crate::config::ReachHome;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Timeout for fast read-only bridge queries (`--version`, `status`, `check`).
pub const TIMEOUT_FAST: Duration = Duration::from_secs(5);
/// Timeout for `keygen` and `serve --background`.
pub const TIMEOUT_MEDIUM: Duration = Duration::from_secs(20);
/// Timeout for `stop` (strictly exceeds internal 20s `GRACEFUL_STOP_WAIT`).
pub const TIMEOUT_STOP: Duration = Duration::from_secs(35);
/// Maximum bytes buffered per stream (stdout/stderr) from a bridge subprocess.
pub const MAX_CMD_OUTPUT_BYTES: usize = 1024 * 1024;

/// Output captured by [`run_cmd_with_timeout`].
#[derive(Clone, Debug)]
pub struct CmdOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

fn connect_bin_name() -> &'static str {
    if cfg!(windows) {
        "reach-connect.exe"
    } else {
        "reach-connect"
    }
}

/// Resolve `%SystemRoot%` (falling back to `%WINDIR%`, then `C:\Windows`).
#[cfg(windows)]
pub fn windows_system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Resolve an executable path under `%SystemRoot%\System32`.
#[cfg(windows)]
pub fn windows_system32_exe(name: &str) -> PathBuf {
    windows_system_root().join("System32").join(name)
}

/// Resolve `%SystemRoot%\explorer.exe` (note: `explorer.exe` lives in `%SystemRoot%`, not `System32`).
#[cfg(windows)]
pub fn windows_explorer_exe() -> PathBuf {
    windows_system_root().join("explorer.exe")
}

/// Build a [`Command`] configured with `CREATE_NO_WINDOW` on Windows.
pub fn hidden_cmd(bin: &Path) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(bin);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(bin)
    }
}

/// Build a hidden [`Command`] targeting `%SystemRoot%\System32\<name>`.
#[cfg(windows)]
pub fn windows_system32_cmd(name: &str) -> Command {
    hidden_cmd(&windows_system32_exe(name))
}

/// Format subprocess diagnostic detail, preferring non-empty `stderr` and falling back to `stdout`.
pub fn format_cmd_detail(stdout: &[u8], stderr: &[u8]) -> String {
    let err = String::from_utf8_lossy(stderr).trim().to_owned();
    if !err.is_empty() {
        return err;
    }
    String::from_utf8_lossy(stdout).trim().to_owned()
}

/// Format subprocess diagnostic detail from a [`std::process::Output`].
pub fn format_cmd_output_detail(out: &Output) -> String {
    format_cmd_detail(&out.stdout, &out.stderr)
}

fn read_stream_bounded<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < max_bytes {
                    let remaining = max_bytes - captured.len();
                    let take = n.min(remaining);
                    captured.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (captured, truncated)
}

/// Run `cmd` with a hard wall-clock `timeout` and per-stream output cap.
///
/// Spawns two independent OS threads to drain `stdout` and `stderr` concurrently,
/// preventing pipe buffer deadlocks even when a child writes megabytes to both streams.
/// On timeout, kills and reaps the child; reader threads are joined when pipes close within grace.
pub fn run_cmd_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<CmdOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("Failed to spawn subprocess")?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    let stdout_thread = match std::thread::Builder::new()
        .name("reach-cmd-stdout".into())
        .spawn(move || {
            let res = stdout_pipe
                .map(|r| read_stream_bounded(r, max_output_bytes))
                .unwrap_or_default();
            let _ = stdout_tx.send(res);
        }) {
        Ok(h) => h,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow::Error::from(e).context("Failed to spawn stdout reader thread"));
        }
    };
    let stderr_thread = match std::thread::Builder::new()
        .name("reach-cmd-stderr".into())
        .spawn(move || {
            let res = stderr_pipe
                .map(|r| read_stream_bounded(r, max_output_bytes))
                .unwrap_or_default();
            let _ = stderr_tx.send(res);
        }) {
        Ok(h) => h,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            if stdout_rx.recv_timeout(Duration::from_millis(100)).is_ok() {
                let _ = stdout_thread.join();
            }
            return Err(anyhow::Error::from(e).context("Failed to spawn stderr reader thread"));
        }
    };

    let deadline = Instant::now() + timeout;
    let mut poll_ms = 2u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(anyhow::anyhow!("Subprocess timed out after {timeout:?}"));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(Duration::from_millis(poll_ms).min(remaining));
                poll_ms = (poll_ms * 2).min(20);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(anyhow::Error::from(e).context("Failed waiting on subprocess"));
            }
        }
    };

    let drain_grace = Duration::from_millis(500);
    let status = match status {
        Ok(st) => st,
        Err(err) => {
            if stdout_rx.recv_timeout(Duration::from_millis(100)).is_ok() {
                let _ = stdout_thread.join();
            }
            if stderr_rx.recv_timeout(Duration::from_millis(100)).is_ok() {
                let _ = stderr_thread.join();
            }
            return Err(err);
        }
    };
    let (stdout, stdout_truncated) = match stdout_rx.recv_timeout(drain_grace) {
        Ok(v) => {
            let _ = stdout_thread.join();
            v
        }
        Err(_) => Default::default(),
    };
    let (stderr, stderr_truncated) = match stderr_rx.recv_timeout(drain_grace) {
        Ok(v) => {
            let _ = stderr_thread.join();
            v
        }
        Err(_) => Default::default(),
    };
    Ok(CmdOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Locate sibling `reach-connect[.exe]` next to the running `reach` binary, or fall back to `PATH`.
pub fn locate_connect_bin() -> Option<PathBuf> {
    let name = connect_bin_name();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn require_connect_bin() -> Result<PathBuf> {
    locate_connect_bin().with_context(|| {
        format!(
            "Could not find '{}' beside the reach executable or on PATH",
            connect_bin_name()
        )
    })
}

fn run_connect_args(bin: &Path, args: &[OsString], timeout: Duration) -> Result<String> {
    let mut cmd = hidden_cmd(bin);
    cmd.args(args);
    let output = run_cmd_with_timeout(cmd, timeout, MAX_CMD_OUTPUT_BYTES)
        .with_context(|| format!("Failed to invoke {}", bin.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() {
        let detail = format_cmd_detail(&output.stdout, &output.stderr);
        bail!(
            "{} exited with {}{}",
            connect_bin_name(),
            output.status,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        );
    }
    Ok(stdout)
}

fn query_connect_version_at(bin: &Path, timeout: Duration) -> Option<String> {
    let mut cmd = hidden_cmd(bin);
    cmd.arg("--version");
    let out = run_cmd_with_timeout(cmd, timeout, MAX_CMD_OUTPUT_BYTES).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next()?.trim();
    line.split_whitespace()
        .last()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Query `reach-connect --version` and extract the semver token.
pub fn connect_version() -> Option<String> {
    let bin = locate_connect_bin()?;
    query_connect_version_at(&bin, TIMEOUT_FAST)
}

/// Start `reach-connect --home <home> serve --background`.
pub fn connect_start(home: &ReachHome) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "serve".into(),
        "--background".into(),
    ];
    run_connect_args(&bin, &args, TIMEOUT_MEDIUM)
}

/// Stop `reach-connect --home <home> stop`.
pub fn connect_stop(home: &ReachHome) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "stop".into(),
    ];
    run_connect_args(&bin, &args, TIMEOUT_STOP)
}

/// Trigger in-place hot reload via `reach-connect --home <home> reload`.
pub fn connect_reload(home: &ReachHome) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "reload".into(),
    ];
    run_connect_args(&bin, &args, TIMEOUT_FAST)
}

/// Validate a `connect.json` file using `reach-connect check --config <path>`.
pub fn connect_check_file(path: &Path) -> Result<String> {
    let bin = require_connect_bin()?;
    let args = vec![
        "check".into(),
        "--config".into(),
        path.as_os_str().to_os_string(),
    ];
    run_connect_args(&bin, &args, TIMEOUT_FAST)
}

/// Invoke `reach-connect keygen <args...>` (paths are passed explicitly by caller).
pub fn connect_keygen(_home: &ReachHome, extra_args: &[String]) -> Result<String> {
    let bin = require_connect_bin()?;
    let mut args: Vec<OsString> = vec!["keygen".into()];
    args.extend(extra_args.iter().map(OsString::from));
    run_connect_args(&bin, &args, TIMEOUT_MEDIUM)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectBridgeStatus {
    pub bin_found: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub configured: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
}

/// Query structured `reach-connect` status for `home`.
pub fn connect_status(home: &ReachHome) -> ConnectBridgeStatus {
    let bin_path = locate_connect_bin();
    let bin_found = bin_path.is_some();
    let version = bin_path
        .as_deref()
        .and_then(|bin| query_connect_version_at(bin, TIMEOUT_FAST));
    let configured = home.connect_config_file().is_file();

    if configured && let Some(bin) = &bin_path {
        let args: Vec<std::ffi::OsString> = vec![
            "--home".into(),
            home.root().as_os_str().to_os_string(),
            "status".into(),
        ];
        if let Ok(raw) = run_connect_args(bin, &args, TIMEOUT_FAST)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let running = val
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pid = val
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            return ConnectBridgeStatus {
                bin_found,
                bin_path,
                version,
                configured,
                running,
                pid,
                status: Some(val),
            };
        }
    }

    // Fallback: inspect snapshot file directly when binary is unavailable or unconfigured.
    let status = (|| {
        use std::io::Read as _;
        const MAX_STATUS_BYTES: u64 = 64 * 1024;
        let path = home.connect_status_file();
        let mut file = crate::changes::open_regular_read(&path, true).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_STATUS_BYTES {
            return None;
        }
        let mut buf = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_STATUS_BYTES + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if (buf.len() as u64) > MAX_STATUS_BYTES {
            return None;
        }
        serde_json::from_slice::<serde_json::Value>(&buf).ok()
    })();
    let pid = std::fs::read_to_string(home.connect_pid_file())
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    ConnectBridgeStatus {
        bin_found,
        bin_path,
        version,
        configured,
        running: false,
        pid,
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_tiers_respect_graceful_stop_window() {
        assert!(TIMEOUT_FAST <= Duration::from_secs(5));
        assert!(TIMEOUT_MEDIUM >= Duration::from_secs(15));
        assert!(TIMEOUT_STOP >= Duration::from_secs(30));
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_with_timeout_kills_and_reaps_hanging_process() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 60"]);
        let started = Instant::now();
        let err = run_cmd_with_timeout(cmd, Duration::from_millis(200), 1024)
            .expect_err("hanging command must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected err: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_with_timeout_handles_concurrent_10mib_stdout_and_stderr() {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "head -c 10485760 /dev/zero & head -c 10485760 /dev/zero >&2 & wait",
        ]);
        let cap = 64 * 1024;
        let out = run_cmd_with_timeout(cmd, Duration::from_secs(10), cap)
            .expect("concurrent 10 MiB stdout+stderr must not deadlock");
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), cap);
        assert_eq!(out.stderr.len(), cap);
        assert!(out.stdout_truncated);
        assert!(out.stderr_truncated);
    }

    #[cfg(unix)]
    #[test]
    fn query_connect_version_returns_none_on_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let script = tmp.path().join("slow-connect");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\necho reach-connect 9.9.9\n")
            .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");
        let started = Instant::now();
        assert_eq!(
            query_connect_version_at(&script, Duration::from_millis(200)),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn format_cmd_detail_prefers_stderr_then_stdout() {
        assert_eq!(format_cmd_detail(b"out\n", b"err\n"), "err");
        assert_eq!(format_cmd_detail(b"out\n", b"   \n"), "out");
        assert_eq!(format_cmd_detail(b"", b""), "");
    }
}
