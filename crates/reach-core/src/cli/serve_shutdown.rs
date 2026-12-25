//! PID-verified graceful shutdown protocol via `state_dir/shutdown.req`.
//!
//! `reach stop` atomically writes the target PID into `shutdown.req` (same-directory temp
//! file + atomic rename) and waits for graceful daemon exit before falling back to a forced
//! kill. The daemon polls at a low frequency (`250ms`–`500ms`), refuses reparse points /
//! symlinks, reads at most 16 bytes, and only triggers shutdown when the recorded PID strictly
//! matches `std::process::id()`.

#[cfg(windows)]
use std::time::Duration;
#[cfg(any(windows, test))]
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
#[cfg(windows)]
use tokio_util::sync::CancellationToken;

#[cfg(any(windows, test))]
pub(crate) const SHUTDOWN_REQ_FILE: &str = "core.shutdown.req";

#[cfg(windows)]
pub(crate) const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(windows)]
pub(crate) const GRACEFUL_STOP_WAIT: Duration = Duration::from_secs(20);

#[cfg(any(windows, test))]
const MAX_SHUTDOWN_REQ_BYTES: u64 = 16;

#[cfg(any(windows, test))]
pub(crate) fn shutdown_req_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SHUTDOWN_REQ_FILE)
}

/// Atomically write `pid` to `state_dir/shutdown.req` via a same-directory temp file + rename.
#[cfg(any(windows, test))]
pub(crate) fn write_shutdown_request(state_dir: &Path, pid: u32) -> io::Result<PathBuf> {
    let target = shutdown_req_path(state_dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = state_dir.join(format!(".shutdown.req.{}.{nanos}.tmp", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut tmp = reach_core::auth::create_owner_only_file(&tmp_path)?;
        writeln!(tmp, "{pid}")?;
        tmp.flush()?;
        drop(tmp);
        fs::rename(&tmp_path, &target)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(target)
}

#[cfg(windows)]
fn is_transient_share_or_lock_err(err: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
    matches!(
        err.raw_os_error().map(|c| c as u32),
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

#[cfg(all(not(windows), test))]
fn is_transient_share_or_lock_err(_err: &io::Error) -> bool {
    false
}

/// Open and parse `shutdown.req` (max 16 bytes), returning `Ok(None)` when absent, transient
/// Windows sharing/lock violation (`32`/`33`), symlink/reparse point, or invalid content.
#[cfg(any(windows, test))]
pub(crate) fn read_shutdown_request_pid(path: &Path) -> io::Result<Option<u32>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_transient_share_or_lock_err(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        return Ok(None);
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0x800;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NONBLOCK: i32 = 0x4;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_NONBLOCK: i32 = 0;

        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "aarch64", target_arch = "arm")
        ))]
        const O_NOFOLLOW: i32 = 0x10000;
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const O_NOFOLLOW: i32 = 0x20000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW: i32 = 0x100;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        const O_NOFOLLOW: i32 = 0;

        let flags = O_NOFOLLOW | O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_transient_share_or_lock_err(&e) => return Ok(None),
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(40 | 62)) => return Ok(None),
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Ok(None);
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Ok(None);
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(None);
        }
    }

    let mut buf = Vec::with_capacity((MAX_SHUTDOWN_REQ_BYTES + 1) as usize);
    if let Err(e) = file.take(MAX_SHUTDOWN_REQ_BYTES + 1).read_to_end(&mut buf) {
        if is_transient_share_or_lock_err(&e) || e.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(e);
    }
    if buf.len() > MAX_SHUTDOWN_REQ_BYTES as usize {
        return Ok(None);
    }
    let parsed = std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    Ok(parsed)
}

/// Check `shutdown.req`; if the stored PID strictly matches `expected_pid`, remove the file
/// and return `true`.
#[cfg(any(windows, test))]
pub(crate) fn check_and_consume_shutdown_request(state_dir: &Path, expected_pid: u32) -> bool {
    let path = shutdown_req_path(state_dir);
    match read_shutdown_request_pid(&path) {
        Ok(Some(pid)) if pid == expected_pid => {
            let _ = fs::remove_file(&path);
            true
        }
        _ => false,
    }
}

/// Spawn the daemon-side `shutdown.req` watcher on Windows (polls every `250ms`).
#[cfg(windows)]
pub(crate) fn spawn_shutdown_req_watcher(
    state_dir: PathBuf,
    expected_pid: u32,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SHUTDOWN_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate initial tick so we wait one full interval before checking.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = interval.tick() => {
                    let dir = state_dir.clone();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_and_consume_matching_pid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_shutdown_request(dir.path(), 4242).expect("write shutdown.req");
        assert_eq!(path, shutdown_req_path(dir.path()));
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), Some(4242));
        assert!(check_and_consume_shutdown_request(dir.path(), 4242));
        assert!(!path.exists(), "matching shutdown.req must be removed");
        assert!(!check_and_consume_shutdown_request(dir.path(), 4242));
    }

    #[test]
    fn mismatched_pid_is_ignored_and_preserved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_shutdown_request(dir.path(), 9999).expect("write shutdown.req");
        assert!(!check_and_consume_shutdown_request(dir.path(), 1234));
        assert!(path.exists(), "mismatched shutdown.req must remain");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), Some(9999));
    }

    #[test]
    fn oversized_or_invalid_payload_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = shutdown_req_path(dir.path());
        fs::write(&path, "12345678901234567890\n").expect("write oversized");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);

        fs::write(&path, "1234            extra_bytes_beyond_limit\n").expect("write padded");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 1234));

        fs::write(&path, "not-a-pid\n").expect("write invalid");
        assert_eq!(read_shutdown_request_pid(&path).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 0));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_shutdown_request_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.txt");
        fs::write(&real, "5555\n").expect("write real");
        let link = shutdown_req_path(dir.path());
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");
        assert_eq!(read_shutdown_request_pid(&link).expect("read"), None);
        assert!(!check_and_consume_shutdown_request(dir.path(), 5555));
        assert!(link.exists(), "symlink must not be consumed");
    }
}
