//! Single-instance OS lock guard (`connect.lock`), atomic PID file helpers,
//! and shutdown-request signaling for `reach-connect`.

use super::log_writer::rename_with_retry;
use crate::home::ReachHome;
use anyhow::{Context, Result, bail, ensure};
use fs2::FileExt as _;
#[cfg(windows)]
use std::time::Duration;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;

static DAEMON_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn parent_dir_or_dot(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn read_pid_file(path: &Path) -> Option<u32> {
    let (file, meta) = crate::fs_util::open_regular_file_read(path, true, "PID file").ok()?;
    if meta.len() > 64 {
        return None;
    }
    let mut buf = Vec::with_capacity(65);
    file.take(65).read_to_end(&mut buf).ok()?;
    if buf.len() > 64 {
        return None;
    }
    std::str::from_utf8(&buf)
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
        let pre_meta = fs::symlink_metadata(&lock_path).ok();
        if let Some(meta) = pre_meta.as_ref() {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing to follow symlink for lock '{}'",
                lock_path.display()
            );
            ensure!(
                meta.is_file(),
                "lock file '{}' is not a regular file",
                lock_path.display()
            );
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            let flags = crate::fs_util::UNIX_O_NOFOLLOW | crate::fs_util::UNIX_O_NONBLOCK;
            if flags != 0 {
                opts.custom_flags(flags);
            }
        }
        let lock_file = opts
            .open(&lock_path)
            .with_context(|| format!("failed to open lock file '{}'", lock_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let fmeta = lock_file
                .metadata()
                .with_context(|| format!("failed to stat lock file '{}'", lock_path.display()))?;
            ensure!(
                fmeta.is_file(),
                "lock file '{}' is not a regular file",
                lock_path.display()
            );
            if let Some(prev) = pre_meta.as_ref() {
                ensure!(
                    fmeta.dev() == prev.dev() && fmeta.ino() == prev.ino(),
                    "lock file '{}' changed during open (possible symlink swap)",
                    lock_path.display()
                );
            }
        }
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
        opts.custom_flags(crate::fs_util::WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = crate::fs_util::UNIX_O_NOFOLLOW | crate::fs_util::UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let Ok(f) = opts.open(&lock_path) else {
        return false;
    };
    let Ok(fmeta) = f.metadata() else {
        return false;
    };
    if !fmeta.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if (fmeta.file_attributes() & crate::fs_util::WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || crate::fs_util::verify_windows_disk_handle(&f, &lock_path, "lock file").is_err()
        {
            return false;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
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
    let Ok((file, fmeta)) =
        crate::fs_util::open_regular_file_read(req_path, true, "shutdown request")
    else {
        return false;
    };
    if fmeta.len() > MAX_SHUTDOWN_REQ_BYTES {
        return false;
    }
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
}
