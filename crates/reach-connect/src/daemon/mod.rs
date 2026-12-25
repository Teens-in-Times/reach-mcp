//! Daemon lifecycle helpers for `reach-connect serve --background`, `stop`, and `status`.
//! Enforces single-instance OS locking on `<REACH_HOME>/state/connect.lock` and
//! size-based rotating append-only logs (`connect.log` + `connect.log.1`).

#[cfg(windows)]
mod win_spawn;

use crate::{
    home::ReachHome,
    status::now_unix,
    status_file::{STATUS_STALE_SECS, read_status_snapshot},
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt as _;
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub const DEFAULT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;
const STOP_GRACE_WAIT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static DAEMON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn parent_dir_or_dot(path: &Path) -> PathBuf {
    path.parent()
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
                        || matches!(err.raw_os_error(), Some(32 | 33))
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

/// Rotate `path` -> `path.1` when `>= max_bytes`, then open in append mode (`0600` on Unix).
/// Never truncates existing crash logs on startup.
pub fn open_rotating_log_append(path: &Path, max_bytes: u64) -> Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to follow symlink for log '{}'",
            path.display()
        );
        if meta.is_file() && meta.len() >= max_bytes {
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".1");
            let backup_path = PathBuf::from(backup);
            let _ = fs::remove_file(&backup_path);
            let _ = rename_with_retry(path, &backup_path);
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create log directory '{}'", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("failed to open rotating log '{}'", path.display()))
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
    let dir = parent_dir_or_dot(pid_file);
    fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create state directory '{}'", dir.display()))?;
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

/// Exclusive OS file lock on `<REACH_HOME>/state/connect.lock` + atomic `connect.pid`.
pub struct DaemonLockGuard {
    _lock_file: File,
    pid_path: PathBuf,
    pid: u32,
}

impl DaemonLockGuard {
    pub fn acquire(home: &ReachHome) -> Result<Self> {
        let state_dir = home.state_dir();
        fs::create_dir_all(&state_dir).with_context(|| {
            format!("failed to create state directory '{}'", state_dir.display())
        })?;
        let lock_path = home.connect_lock_file();
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing to follow symlink for lock '{}'",
                lock_path.display()
            );
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let lock_file = opts
            .open(&lock_path)
            .with_context(|| format!("failed to open lock file '{}'", lock_path.display()))?;
        if lock_file.try_lock_exclusive().is_err() {
            let pid_hint = read_pid_file(&home.connect_pid_file())
                .map(|p| format!(" (PID {p})"))
                .unwrap_or_default();
            bail!("Another reach-connect daemon is already running{pid_hint}; stop it first");
        }
        let pid_path = home.connect_pid_file();
        let pid = std::process::id();
        write_pid_file_atomic(&pid_path, pid)?;
        Ok(Self {
            _lock_file: lock_file,
            pid_path,
            pid,
        })
    }
}

impl Drop for DaemonLockGuard {
    fn drop(&mut self) {
        if read_pid_file(&self.pid_path) == Some(self.pid) {
            let _ = fs::remove_file(&self.pid_path);
        }
        let _ = self._lock_file.unlock();
    }
}

/// Probe whether `<REACH_HOME>/state/connect.lock` is currently held by another process.
pub fn is_lock_held(home: &ReachHome) -> bool {
    let lock_path = home.connect_lock_file();
    let Ok(f) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    if f.try_lock_exclusive().is_ok() {
        let _ = f.unlock();
        false
    } else {
        true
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

pub fn write_shutdown_request(req_path: &Path, pid: u32) -> Result<()> {
    let dir = parent_dir_or_dot(req_path);
    fs::create_dir_all(&dir)?;
    let seq = DAEMON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".shutdown.req.{}.{seq}.tmp", std::process::id()));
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
        rename_with_retry(&tmp, req_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn check_and_consume_shutdown_request(req_path: &Path, expected_pid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(req_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SHUTDOWN_REQ_BYTES {
        return false;
    }
    let file = {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            let Ok(f) = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(req_path)
            else {
                return false;
            };
            f
        }
        #[cfg(not(windows))]
        {
            let Ok(f) = File::open(req_path) else {
                return false;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                let Ok(fmeta) = f.metadata() else {
                    return false;
                };
                if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
                    return false;
                }
            }
            f
        }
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
        let _ = fs::remove_file(req_path);
    }
    matched
}

#[cfg(windows)]
pub fn spawn_shutdown_req_watcher(
    req_path: PathBuf,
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
                    let path = req_path.clone();
                    let triggered = tokio::task::spawn_blocking(move || {
                        check_and_consume_shutdown_request(&path, expected_pid)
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

fn read_log_tail(log_path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(log_path) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(10);
    lines[start..].join("\n")
}

pub fn cmd_serve_background(home: &ReachHome, config_path: &Path) -> Result<()> {
    let pid_file = home.connect_pid_file();
    if is_lock_held(home) {
        let pid_hint = read_pid_file(&pid_file)
            .map(|p| format!(" (PID {p})"))
            .unwrap_or_default();
        bail!("Another reach-connect daemon is already running{pid_hint}; stop it first");
    }

    let log_path = home.connect_log_file();
    let stdout_log = open_rotating_log_append(&log_path, DEFAULT_LOG_MAX_BYTES)?;
    let stderr_log = stdout_log
        .try_clone()
        .context("failed to duplicate rotating connect.log handle")?;

    let exe = std::env::current_exe().context("failed to locate current reach-connect binary")?;
    let child_args: Vec<std::ffi::OsString> = vec![
        "--home".into(),
        home.root().as_os_str().to_os_string(),
        "--config".into(),
        config_path.as_os_str().to_os_string(),
        "serve".into(),
    ];

    #[cfg(windows)]
    let child = win_spawn::spawn_detached_with_stdio(&exe, &child_args, stdout_log, stderr_log)
        .context("failed to spawn detached background reach-connect process")?;

    #[cfg(not(windows))]
    let mut child = {
        use std::process::Stdio;
        Command::new(&exe)
            .args(&child_args)
            .stdin(Stdio::null())
            .stdout(stdout_log)
            .stderr(stderr_log)
            .spawn()
            .context("failed to spawn background reach-connect process")?
    };

    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        #[cfg(windows)]
        let exited = child.try_wait()?.map(|code| format!("exit code {code}"));
        #[cfg(not(windows))]
        let exited = child.try_wait()?.map(|st| st.to_string());

        if let Some(status) = exited {
            let tail = read_log_tail(&log_path);
            let detail = tail.trim();
            bail!(
                "reach-connect exited immediately ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        if read_pid_file(&pid_file) == Some(pid) && is_lock_held(home) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if !ready {
        bail!(
            "reach-connect (PID {pid}) did not acquire {} within 5s; check {}",
            home.connect_lock_file().display(),
            log_path.display()
        );
    }

    println!(
        "reach-connect started in background, PID {pid} (ready). Stop it with: reach-connect --home {} stop",
        home.root().display()
    );
    Ok(())
}

pub fn cmd_stop(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let req_path = home.connect_shutdown_req_file();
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
        if write_shutdown_request(&req_path, pid).is_ok() {
            let deadline = Instant::now() + STOP_GRACE_WAIT;
            while Instant::now() < deadline {
                if !is_windows_process_running(pid) {
                    let _ = fs::remove_file(&req_path);
                    let _ = fs::remove_file(&pid_file);
                    println!("Stopped reach-connect PID {pid}");
                    return Ok(());
                }
                std::thread::sleep(STOP_POLL_INTERVAL);
            }
        }
        if !matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned)) {
            let _ = fs::remove_file(&req_path);
            let _ = fs::remove_file(&pid_file);
            println!("Stopped reach-connect PID {pid}");
            return Ok(());
        }
        // Force-stop entire process tree via taskkill.exe /PID <pid> /T /F so no orphan ssh.exe survives.
        let _ = windows_system32_cmd("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
        if is_windows_process_running(pid) {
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
        }
        let _ = fs::remove_file(&req_path);
        let _ = fs::remove_file(&pid_file);
        ensure!(
            !is_windows_process_running(pid),
            "could not terminate reach-connect PID {pid}"
        );
        println!("Stopped reach-connect PID {pid}");
    }

    #[cfg(not(windows))]
    {
        use std::process::Stdio;
        let _ = fs::remove_file(&req_path);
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

pub fn cmd_status(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let pid = read_pid_file(&pid_file);
    let running = pid.is_some_and(is_connect_process_alive) && is_lock_held(home);
    let status_file = home.connect_status_file();

    let (snapshot, status_error) = if status_file.is_file() {
        match read_status_snapshot(&status_file) {
            Ok(snap) => (snap, None),
            Err(err) => (None, Some(err.to_string())),
        }
    } else {
        (None, None)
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

    fn temp_home(tag: &str) -> ReachHome {
        let seq = DAEMON_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-daemon-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        ReachHome::new(dir)
    }

    #[test]
    fn shutdown_request_roundtrip_and_pid_mismatch_guard() {
        let home = temp_home("shutdown");
        let req = home.connect_shutdown_req_file();

        write_shutdown_request(&req, 4242).unwrap();
        assert!(req.is_file());
        assert!(!check_and_consume_shutdown_request(&req, 1111));
        assert!(req.is_file(), "mismatched PID must not consume request");
        assert!(check_and_consume_shutdown_request(&req, 4242));
        assert!(!req.exists(), "matching PID must consume request");

        let _ = fs::remove_dir_all(home.root());
    }

    #[test]
    fn daemon_lock_enforces_single_instance_and_releases_on_drop() {
        let home = temp_home("lock");
        let guard = DaemonLockGuard::acquire(&home).unwrap();
        assert_eq!(
            read_pid_file(&home.connect_pid_file()),
            Some(std::process::id())
        );
        assert!(
            DaemonLockGuard::acquire(&home).is_err(),
            "second lock acquisition while held must fail"
        );
        drop(guard);
        assert!(read_pid_file(&home.connect_pid_file()).is_none());
        let guard2 = DaemonLockGuard::acquire(&home).unwrap();
        drop(guard2);
        let _ = fs::remove_dir_all(home.root());
    }

    #[test]
    fn rotating_log_appends_without_truncating_and_rotates() {
        let home = temp_home("rotlog");
        let log = home.connect_log_file();
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "line-one").unwrap();
        }
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "line-two").unwrap();
        }
        let body = fs::read_to_string(&log).unwrap();
        assert!(body.contains("line-one") && body.contains("line-two"));

        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "{}", "x".repeat(80)).unwrap();
        }
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "after-rotate").unwrap();
        }
        let mut bak = log.as_os_str().to_os_string();
        bak.push(".1");
        assert!(PathBuf::from(bak).is_file());
        let rotated = fs::read_to_string(&log).unwrap();
        assert!(rotated.contains("after-rotate") && !rotated.contains("line-one"));
        let _ = fs::remove_dir_all(home.root());
    }
}
