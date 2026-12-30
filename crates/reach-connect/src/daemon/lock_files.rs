//! Single-instance OS lock guard (`connect.lock`), atomic PID file helpers,
//! and shutdown-request signaling for `reach-connect`.

use crate::{
    fs_util::{open_regular_file_checked, read_regular_file_bounded, write_file_atomic},
    home::ReachHome,
};
use anyhow::{Context, Result, bail};
use fs2::FileExt as _;
#[cfg(windows)]
use std::time::Duration;
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;

pub fn read_pid_file(path: &Path) -> Option<u32> {
    let (buf, _) = read_regular_file_bounded(path, true, 64, "PID file").ok()?;
    std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// Remove `pid_file` ONLY if it currently contains `expected_pid`.
pub fn remove_pid_file_if_matches(pid_file: &Path, expected_pid: u32) -> bool {
    if read_pid_file(pid_file) == Some(expected_pid) {
        fs::remove_file(pid_file).is_ok()
    } else {
        false
    }
}

pub fn write_pid_file_atomic(pid_file: &Path, pid: u32) -> Result<()> {
    let payload = format!("{pid}\n");
    write_file_atomic(pid_file, payload.as_bytes(), true)
        .with_context(|| format!("failed to write PID file '{}'", pid_file.display()))
}

/// Lock-aware PID removal for callers not holding `DaemonLockGuard` (e.g. `cmd_stop`).
/// Acquires `connect.lock` non-blockingly when present so a newly started daemon's PID file
/// can never be deleted in a TOCTOU race.
pub fn remove_pid_file_if_matches_unlocked(home: &ReachHome, expected_pid: u32) -> bool {
    let lock_path = home.connect_lock_file();
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    match open_regular_file_checked(&lock_path, &mut opts, true, false, "lock file") {
        Ok((lock_file, _)) => {
            if lock_file.try_lock_exclusive().is_err() {
                return false;
            }
            let removed = remove_pid_file_if_matches(&home.connect_pid_file(), expected_pid);
            let _ = lock_file.unlock();
            removed
        }
        Err(_) => {
            if matches!(
                fs::symlink_metadata(&lock_path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                remove_pid_file_if_matches(&home.connect_pid_file(), expected_pid)
            } else {
                false
            }
        }
    }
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
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let (lock_file, _) =
            open_regular_file_checked(&lock_path, &mut opts, true, true, "lock file")?;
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
        let _ = remove_pid_file_if_matches(&self.pid_path, self.pid);
        let _ = self._lock_file.unlock();
    }
}

/// Probe whether `<REACH_HOME>/state/connect.lock` is currently held by another process.
/// Rejects symlinks and non-regular files to prevent symlink/TOCTOU attacks.
pub fn is_lock_held(home: &ReachHome) -> bool {
    let lock_path = home.connect_lock_file();
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    let Ok((f, _)) = open_regular_file_checked(&lock_path, &mut opts, true, false, "lock file")
    else {
        return false;
    };
    if f.try_lock_exclusive().is_ok() {
        let _ = f.unlock();
        false
    } else {
        true
    }
}

pub fn write_shutdown_request(req_path: &Path, pid: u32) -> Result<()> {
    let payload = format!("{pid}\n");
    write_file_atomic(req_path, payload.as_bytes(), true)
}

pub fn check_and_consume_shutdown_request(req_path: &Path, expected_pid: u32) -> bool {
    let Ok((buf, _)) =
        read_regular_file_bounded(req_path, true, MAX_SHUTDOWN_REQ_BYTES, "shutdown request")
    else {
        return false;
    };
    let matched = std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        == Some(expected_pid);
    if matched {
        let _ = fs::remove_file(req_path);
    }
    matched
}

/// Write a cross-platform reload request marker (`connect.reload.req`) for `pid`.
pub fn write_reload_request(req_path: &Path, pid: u32) -> Result<()> {
    let payload = format!("{pid}\n");
    write_file_atomic(req_path, payload.as_bytes(), true)
}

/// Consume `connect.reload.req` if it exists and targets `expected_pid` (or is empty).
pub fn check_and_consume_reload_request(req_path: &Path, expected_pid: u32) -> bool {
    if fs::symlink_metadata(req_path).is_err() {
        return false;
    }
    let Ok((buf, _)) =
        read_regular_file_bounded(req_path, true, MAX_SHUTDOWN_REQ_BYTES, "reload request")
    else {
        return false;
    };
    let text = std::str::from_utf8(&buf).unwrap_or("").trim();
    let matched = text.is_empty() || text.parse::<u32>().ok() == Some(expected_pid);
    if matched {
        let _ = fs::remove_file(req_path);
    }
    matched
}

/// Spawn a lightweight background watcher polling `connect.reload.req` (cross-platform) and
/// notifying `reload_notify` whenever a reload is requested.
pub fn spawn_reload_req_watcher(
    req_path: PathBuf,
    expected_pid: u32,
    reload_notify: std::sync::Arc<tokio::sync::Notify>,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = ticker.tick() => {
                    let path = req_path.clone();
                    let triggered = tokio::task::spawn_blocking(move || {
                        check_and_consume_reload_request(&path, expected_pid)
                    })
                    .await
                    .unwrap_or(false);
                    if triggered {
                        reload_notify.notify_one();
                    }
                }
            }
        }
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DAEMON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    fn remove_pid_file_if_matches_preserves_mismatched_pid() {
        let home = temp_home("pid-match");
        let pid_file = home.connect_pid_file();
        write_pid_file_atomic(&pid_file, 2222).unwrap();
        assert!(!remove_pid_file_if_matches(&pid_file, 1111));
        assert_eq!(read_pid_file(&pid_file), Some(2222));
        assert!(remove_pid_file_if_matches(&pid_file, 2222));
        assert!(!pid_file.exists());
        let _ = fs::remove_dir_all(home.root());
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

        let reload_req = home.connect_reload_req_file();
        write_reload_request(&reload_req, 4242).unwrap();
        assert!(!check_and_consume_reload_request(&reload_req, 1111));
        assert!(reload_req.is_file());
        assert!(check_and_consume_reload_request(&reload_req, 4242));
        assert!(!reload_req.exists());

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
}
