//! Daemon lifecycle helpers for `reach-connect serve --background`, `stop`, and `status`.
//! Enforces single-instance OS locking on `<REACH_HOME>/state/connect.lock` and
//! size-based rotating append-only logs (`connect.log` + `connect.log.1`).

mod log_writer;
mod process;
#[cfg(windows)]
mod win_spawn;

pub use log_writer::{DEFAULT_LOG_MAX_BYTES, RotatingLogWriter, open_rotating_log_append};
pub use process::is_connect_process_alive;

use crate::{
    home::ReachHome,
    sanitize::sanitize_tunnel_error,
    status::now_unix,
    status_file::{STATUS_STALE_SECS, read_status_snapshot},
};
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt as _;
use log_writer::{append_daemon_log_line, rename_with_retry};
use process::{ProcessOwnership, check_process_ownership};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;
const STOP_GRACE_WAIT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);
#[cfg(not(windows))]
const STOP_KILL_WAIT: Duration = Duration::from_secs(5);

static DAEMON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn parent_dir_or_dot(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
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
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios"
            ))]
            opts.custom_flags(log_writer::UNIX_O_NOFOLLOW);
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
/// Rejects symlinks and non-regular files to prevent symlink/TOCTOU attacks.
pub fn is_lock_held(home: &ReachHome) -> bool {
    let lock_path = home.connect_lock_file();
    let Ok(meta) = fs::symlink_metadata(&lock_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(log_writer::UNIX_O_NOFOLLOW);
    }
    let Ok(f) = opts.open(&lock_path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let Ok(fmeta) = f.metadata() else {
            return false;
        };
        if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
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
    if f.try_lock_exclusive().is_ok() {
        let _ = f.unlock();
        false
    } else {
        true
    }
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
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            let Ok(f) = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(req_path)
            else {
                return false;
            };
            let Ok(fmeta) = f.metadata() else {
                return false;
            };
            if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return false;
            }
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
    lines[start..]
        .iter()
        .map(|line| sanitize_tunnel_error(line))
        .collect::<Vec<_>>()
        .join("\n")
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
        use std::{os::unix::process::CommandExt as _, process::Stdio};
        std::process::Command::new(&exe)
            .args(&child_args)
            .stdin(Stdio::null())
            .stdout(stdout_log)
            .stderr(stderr_log)
            .process_group(0)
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

    append_daemon_log_line(
        &log_path,
        &format!("[daemon] started background reach-connect PID {pid}"),
    );
    println!(
        "reach-connect started in background, PID {pid} (ready). Stop it with: reach-connect --home {} stop",
        home.root().display()
    );
    Ok(())
}

pub fn cmd_stop(home: &ReachHome) -> Result<()> {
    let pid_file = home.connect_pid_file();
    let req_path = home.connect_shutdown_req_file();
    let log_path = home.connect_log_file();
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
                if !process::is_windows_process_running(pid) {
                    let _ = fs::remove_file(&req_path);
                    let _ = fs::remove_file(&pid_file);
                    append_daemon_log_line(
                        &log_path,
                        &format!("[daemon] stopped reach-connect PID {pid}"),
                    );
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
        let _ = process::windows_system32_cmd("taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
        if process::is_windows_process_running(pid) {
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
            !process::is_windows_process_running(pid),
            "could not terminate reach-connect PID {pid}"
        );
        append_daemon_log_line(
            &log_path,
            &format!("[daemon] stopped reach-connect PID {pid}"),
        );
        println!("Stopped reach-connect PID {pid}");
    }

    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(&req_path);
        if !is_lock_held(home) {
            let _ = fs::remove_file(&pid_file);
            println!("reach-connect PID {pid} is not holding daemon lock (removed stale PID file)");
            return Ok(());
        }
        process::send_unix_signal(pid, process::SIGTERM)
            .with_context(|| format!("could not send SIGTERM to reach-connect PID {pid}"))?;
        let deadline = Instant::now() + STOP_GRACE_WAIT;
        let mut exited = false;
        while Instant::now() < deadline {
            if !process::is_unix_pid_alive(pid) {
                exited = true;
                break;
            }
            std::thread::sleep(STOP_POLL_INTERVAL);
        }
        if !exited {
            let still_owned = matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned));
            if still_owned && is_lock_held(home) {
                let _ = process::send_unix_signal(pid, process::SIGKILL);
                let kill_deadline = Instant::now() + STOP_KILL_WAIT;
                while Instant::now() < kill_deadline {
                    if !process::is_unix_pid_alive(pid) {
                        exited = true;
                        break;
                    }
                    std::thread::sleep(STOP_POLL_INTERVAL);
                }
            } else {
                exited = true;
            }
        }
        ensure!(
            exited,
            "reach-connect PID {pid} did not exit after SIGTERM and SIGKILL"
        );
        let _ = fs::remove_file(&pid_file);
        append_daemon_log_line(
            &log_path,
            &format!("[daemon] stopped reach-connect PID {pid}"),
        );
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

    #[cfg(unix)]
    #[test]
    fn is_lock_held_rejects_symlink() {
        let home = temp_home("lock-symlink");
        fs::create_dir_all(home.state_dir()).unwrap();
        let target = home.state_dir().join("other.lock");
        fs::write(&target, "").unwrap();
        let lock_file = home.connect_lock_file();
        std::os::unix::fs::symlink(&target, &lock_file).unwrap();

        assert!(
            !is_lock_held(&home),
            "is_lock_held must return false for symlinked lock files"
        );
        assert!(
            DaemonLockGuard::acquire(&home).is_err(),
            "acquire must refuse symlinked lock files"
        );
        let _ = fs::remove_dir_all(home.root());
    }

    #[test]
    fn read_log_tail_sanitizes_sensitive_tokens() {
        let home = temp_home("log-tail");
        let log = home.connect_log_file();
        fs::create_dir_all(log.parent().unwrap()).unwrap();
        fs::write(
            &log,
            "ok line\nsocks5://alice:supersecret@127.0.0.1:7890 failed on /home/alice/.ssh/id_ed25519\n",
        )
        .unwrap();

        let tail = read_log_tail(&log);
        assert!(tail.contains("ok line"));
        assert!(
            !tail.contains("supersecret"),
            "tail leaked password: {tail}"
        );
        assert!(!tail.contains("/home/alice"), "tail leaked path: {tail}");
        let _ = fs::remove_dir_all(home.root());
    }
}
