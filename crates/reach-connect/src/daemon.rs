//! Daemon lifecycle helpers for `reach-connect serve --background`, `stop`, and `status`.

use crate::{
    config::ConnectConfig,
    status::now_unix,
    status_file::{STATUS_STALE_SECS, read_status_snapshot},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const DEFAULT_PID_FILENAME: &str = "reach-connect.pid";
const SHUTDOWN_REQ_FILENAME: &str = "reach-connect.shutdown.req";
const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;
const STOP_GRACE_WAIT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

static DAEMON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn config_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn resolve_pid_file(cfg: &ConnectConfig, config_path: &Path) -> PathBuf {
    cfg.pid_file
        .clone()
        .unwrap_or_else(|| config_dir(config_path).join(DEFAULT_PID_FILENAME))
}

pub fn pid_dir_for(pid_file: &Path) -> PathBuf {
    pid_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        for attempt in 0..4u8 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err) if attempt < 3 => {
                    let kind = err.kind();
                    if kind == std::io::ErrorKind::PermissionDenied
                        || kind == std::io::ErrorKind::AlreadyExists
                        || err.raw_os_error() == Some(32)
                    {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
        fs::rename(src, dst)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub fn read_pid_file(path: &Path) -> Option<u32> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

pub fn write_pid_file_atomic(pid_file: &Path, pid: u32) -> Result<()> {
    let dir = pid_dir_for(pid_file);
    fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create PID directory '{}'", dir.display()))?;
    let seq = DAEMON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".reach-connect.pid.{}.{seq}.tmp",
        std::process::id()
    ));
    let res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        writeln!(f, "{pid}")?;
        f.sync_all()?;
        drop(f);
        rename_with_retry(&tmp, pid_file)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.with_context(|| format!("failed to write PID file '{}'", pid_file.display()))
}

pub struct PidFileGuard {
    path: PathBuf,
    pid: u32,
}

impl PidFileGuard {
    pub fn acquire(path: PathBuf) -> Result<Self> {
        let pid = std::process::id();
        if let Some(existing_pid) = read_pid_file(&path)
            && existing_pid != pid
            && is_connect_process_alive(existing_pid)
        {
            bail!(
                "Another reach-connect daemon is already running (PID {existing_pid}); stop it first"
            );
        }
        write_pid_file_atomic(&path, pid)?;
        Ok(Self { path, pid })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if read_pid_file(&self.path) == Some(self.pid) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessOwnership {
    NotRunning,
    Owned,
    OtherProgram,
}

#[cfg(windows)]
fn windows_system32_cmd(name: &str) -> Command {
    use std::os::windows::process::CommandExt as _;
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut cmd = Command::new(root.join("System32").join(name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
fn is_windows_process_running(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_TIMEOUT},
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return false;
    }
    let alive = unsafe { WaitForSingleObject(handle, 0) } == WAIT_TIMEOUT;
    unsafe {
        CloseHandle(handle);
    }
    alive
}

#[cfg(windows)]
fn check_process_ownership(pid: u32) -> Result<ProcessOwnership> {
    if !is_windows_process_running(pid) {
        return Ok(ProcessOwnership::NotRunning);
    }
    let listing = windows_system32_cmd("tasklist.exe")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
        .context("failed to query running process via tasklist.exe")?;
    let row = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim_start()
        .to_ascii_lowercase();
    if !row.starts_with('"') {
        return Ok(ProcessOwnership::NotRunning);
    }
    let expected_image = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "reach-connect.exe".to_owned());
    let expected_csv = format!("\"{expected_image}\"");
    if row.starts_with(&expected_csv) || row.starts_with("\"reach-connect.exe\"") {
        Ok(ProcessOwnership::Owned)
    } else {
        Ok(ProcessOwnership::OtherProgram)
    }
}

#[cfg(not(windows))]
fn check_process_ownership(pid: u32) -> Result<ProcessOwnership> {
    let expected_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "reach-connect".to_owned());
    let ps_out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .context("failed to query running process via ps")?;
    let comm = String::from_utf8_lossy(&ps_out.stdout).trim().to_owned();
    if comm.is_empty() {
        return Ok(ProcessOwnership::NotRunning);
    }
    let base = Path::new(&comm)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| comm.clone());
    let matches_comm = base == expected_name || base == "reach-connect";
    let matches_cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .is_some_and(|raw| {
            let first = raw.split(|&b| b == 0).next().unwrap_or_default();
            let arg0 = String::from_utf8_lossy(first);
            let exe = Path::new(arg0.as_ref())
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            exe == expected_name || exe == "reach-connect"
        });
    if matches_comm || matches_cmdline {
        Ok(ProcessOwnership::Owned)
    } else {
        Ok(ProcessOwnership::OtherProgram)
    }
}

pub fn is_connect_process_alive(pid: u32) -> bool {
    matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned))
}

pub fn shutdown_req_path(pid_dir: &Path) -> PathBuf {
    pid_dir.join(SHUTDOWN_REQ_FILENAME)
}

pub fn write_shutdown_request(pid_dir: &Path, pid: u32) -> Result<PathBuf> {
    fs::create_dir_all(pid_dir)?;
    let target = shutdown_req_path(pid_dir);
    let seq = DAEMON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = pid_dir.join(format!(".shutdown.req.{}.{seq}.tmp", std::process::id()));
    let res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        writeln!(f, "{pid}")?;
        f.sync_all()?;
        drop(f);
        rename_with_retry(&tmp, &target)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res?;
    Ok(target)
}

pub fn check_and_consume_shutdown_request(pid_dir: &Path, expected_pid: u32) -> bool {
    let path = shutdown_req_path(pid_dir);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SHUTDOWN_REQ_BYTES {
        return false;
    }
    let Ok(file) = fs::File::open(&path) else {
        return false;
    };
    let mut buf = Vec::with_capacity((MAX_SHUTDOWN_REQ_BYTES + 1) as usize);
    if file
        .take(MAX_SHUTDOWN_REQ_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_SHUTDOWN_REQ_BYTES as usize
    {
        return false;
    }
    let matched = std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        == Some(expected_pid);
    if matched {
        let _ = fs::remove_file(&path);
    }
    matched
}

#[cfg(windows)]
pub fn spawn_shutdown_req_watcher(
    pid_dir: PathBuf,
    expected_pid: u32,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = ticker.tick() => {
                    let dir = pid_dir.clone();
                    let triggered = tokio::task::spawn_blocking(move || {
                        check_and_consume_shutdown_request(&dir, expected_pid)
                    })
                    .await
                    .unwrap_or(false);
                    if triggered {
                        stop.cancel();
                        break;
                    }
                }
            }
        }
    })
}

pub fn cmd_serve_background(
    cfg: &ConnectConfig,
    config_path: &Path,
    cli_status_file: Option<&Path>,
) -> Result<()> {
    let pid_file = resolve_pid_file(cfg, config_path);
    if let Some(existing_pid) = read_pid_file(&pid_file)
        && is_connect_process_alive(existing_pid)
    {
        bail!(
            "Another reach-connect daemon is already running (PID {existing_pid}); stop it first"
        );
    }

    let log_dir = pid_dir_for(&pid_file);
    fs::create_dir_all(&log_dir)
        .with_context(|| format!("failed to create log directory '{}'", log_dir.display()))?;
    let open_log = |name: &str| -> Result<fs::File> {
        let log_path = log_dir.join(name);
        if let Ok(meta) = fs::symlink_metadata(&log_path)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing to follow symlink for background log '{}'",
                log_path.display()
            );
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        opts.open(&log_path)
            .with_context(|| format!("failed to open background log '{name}'"))
    };
    let stdout_log = open_log("reach-connect.stdout.log")?;
    let stderr_log = open_log("reach-connect.stderr.log")?;

    let exe = std::env::current_exe().context("failed to locate current reach-connect binary")?;
    let mut cmd = Command::new(&exe);
    cmd.arg("serve").arg("--config").arg(config_path);
    if let Some(status_path) = cli_status_file {
        cmd.arg("--status-file").arg(status_path);
    }
    cmd.stdin(Stdio::null())
        .stdout(stdout_log)
        .stderr(stderr_log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Win32 CreateProcessW
        // (combining both fails with ERROR_INVALID_PARAMETER / os error 87).
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd
        .spawn()
        .context("failed to spawn background reach-connect process")?;
    let pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            let err_tail =
                fs::read_to_string(log_dir.join("reach-connect.stderr.log")).unwrap_or_default();
            let detail = err_tail.trim();
            bail!(
                "reach-connect exited immediately ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        if read_pid_file(&pid_file) == Some(pid) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if !ready {
        if let Some(status) = child.try_wait()? {
            bail!("reach-connect exited before becoming ready ({status})");
        }
        write_pid_file_atomic(&pid_file, pid)?;
    }

    println!(
        "reach-connect started in background, PID {pid}{}. Stop it with: reach-connect stop --config {}",
        if ready { " (ready)" } else { "" },
        config_path.display()
    );
    Ok(())
}

pub fn cmd_stop(cfg: &ConnectConfig, config_path: &Path) -> Result<()> {
    let pid_file = resolve_pid_file(cfg, config_path);
    let Some(pid) = read_pid_file(&pid_file) else {
        println!(
            "reach-connect is not running (no PID file at {})",
            pid_file.display()
        );
        return Ok(());
    };
    match check_process_ownership(pid)? {
        ProcessOwnership::NotRunning => {
            let _ = fs::remove_file(&pid_file);
            println!("reach-connect PID {pid} is not running");
            return Ok(());
        }
        ProcessOwnership::OtherProgram => {
            bail!(
                "PID {pid} now belongs to another program; inspect {}",
                pid_file.display()
            );
        }
        ProcessOwnership::Owned => {}
    }

    #[cfg(windows)]
    {
        let pid_dir = pid_dir_for(&pid_file);
        if write_shutdown_request(&pid_dir, pid).is_ok() {
            let deadline = Instant::now() + STOP_GRACE_WAIT;
            while Instant::now() < deadline {
                if !is_windows_process_running(pid) {
                    let _ = fs::remove_file(shutdown_req_path(&pid_dir));
                    let _ = fs::remove_file(&pid_file);
                    println!("Stopped reach-connect PID {pid}");
                    return Ok(());
                }
                std::thread::sleep(STOP_POLL_INTERVAL);
            }
        }
        if !matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned)) {
            let _ = fs::remove_file(shutdown_req_path(&pid_dir));
            let _ = fs::remove_file(&pid_file);
            println!("Stopped reach-connect PID {pid}");
            return Ok(());
        }
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{
                OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
                WaitForSingleObject,
            },
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if !handle.is_null() {
            let _ = unsafe { TerminateProcess(handle, 1) };
            let _ = unsafe { WaitForSingleObject(handle, 5_000) };
            unsafe {
                CloseHandle(handle);
            }
        }
        let _ = fs::remove_file(shutdown_req_path(&pid_dir));
        let _ = fs::remove_file(&pid_file);
        ensure!(
            !is_windows_process_running(pid),
            "could not terminate reach-connect PID {pid}"
        );
        println!("Stopped reach-connect PID {pid}");
    }

    #[cfg(not(windows))]
    {
        let status = Command::new("kill")
            .arg(pid.to_string())
            .status()
            .context("failed to send SIGTERM to reach-connect")?;
        ensure!(status.success(), "could not signal reach-connect PID {pid}");
        let deadline = Instant::now() + STOP_GRACE_WAIT;
        let mut exited = false;
        while Instant::now() < deadline {
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                exited = true;
                break;
            }
            std::thread::sleep(STOP_POLL_INTERVAL);
        }
        ensure!(
            exited,
            "reach-connect PID {pid} did not exit within {}s after SIGTERM",
            STOP_GRACE_WAIT.as_secs()
        );
        let _ = fs::remove_file(&pid_file);
        println!("Stopped reach-connect PID {pid}");
    }

    Ok(())
}

pub fn cmd_status(
    cfg: &ConnectConfig,
    config_path: &Path,
    cli_status_file: Option<&Path>,
) -> Result<()> {
    let pid_file = resolve_pid_file(cfg, config_path);
    let pid = read_pid_file(&pid_file);
    let running = pid.is_some_and(is_connect_process_alive);

    let status_file = cli_status_file
        .map(Path::to_path_buf)
        .or_else(|| cfg.status_file.clone())
        .or_else(|| {
            let fallback = config_dir(config_path).join("connect-status.json");
            fallback.is_file().then_some(fallback)
        });

    let (snapshot, status_error) = match &status_file {
        Some(path) => match read_status_snapshot(path) {
            Ok(snap) => (snap, None),
            Err(err) => (None, Some(err.to_string())),
        },
        None => (None, None),
    };

    let now_s = now_unix();
    let age_secs = snapshot
        .as_ref()
        .map(|s| now_s.saturating_sub(s.updated_at_unix));
    let stale = age_secs.is_some_and(|age| age > STATUS_STALE_SECS);

    let out = json!({
        "running": running,
        "pid": pid,
        "pid_file": pid_file,
        "status_file": status_file,
        "stale": stale,
        "age_secs": age_secs,
        "status_error": status_error,
        "snapshot": snapshot,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_request_roundtrip_and_pid_mismatch_guard() {
        let seq = DAEMON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("reach-connect-daemon-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let path = write_shutdown_request(&dir, 4242).unwrap();
        assert!(path.is_file());
        assert!(!check_and_consume_shutdown_request(&dir, 1111));
        assert!(path.is_file(), "mismatched PID must not consume request");
        assert!(check_and_consume_shutdown_request(&dir, 4242));
        assert!(!path.exists(), "matching PID must consume request");

        let _ = fs::remove_dir_all(&dir);
    }
}
