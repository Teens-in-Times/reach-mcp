//! Advisory exclusive file lock acquisition with bounded exponential backoff.

use anyhow::Context;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Compute the lock file path for `path` by appending `.lock` via `OsString`
/// (preserving extensions and non-UTF-8 bytes; e.g. `credentials.json` -> `credentials.json.lock`).
pub fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn open_private_lock_file(lock_path: &Path, deadline: Instant) -> std::io::Result<fs::File> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    #[cfg(windows)]
    {
        super::windows_ops::open_lock_file_windows(lock_path, deadline)
    }
    #[cfg(unix)]
    {
        let _ = deadline;
        super::unix::open_lock_file_unix(lock_path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = deadline;
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
    }
}

/// Open `lock_path` with owner-only permissions and symlink/reparse rejection, then attempt a
/// single non-blocking exclusive advisory lock acquisition.
pub fn try_acquire_lock_file(
    lock_path: &Path,
    busy_context: &'static str,
) -> anyhow::Result<fs::File> {
    let open_deadline = Instant::now() + Duration::from_millis(500);
    let file = open_private_lock_file(lock_path, open_deadline)?;
    fs2::FileExt::try_lock_exclusive(&file).context(busy_context)?;
    Ok(file)
}

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with bounded exponential backoff
/// up to `timeout`.
pub fn acquire_file_lock_with_timeout(
    path: &Path,
    timeout: Duration,
    busy_context: &'static str,
) -> anyhow::Result<fs::File> {
    let lock_path = lock_path_for(path);
    let deadline = Instant::now() + timeout;
    let file = open_private_lock_file(&lock_path, deadline)?;
    let mut backoff = Duration::from_millis(10);
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(file),
            Err(_) if Instant::now() < deadline => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(e) => return Err(e).context(busy_context),
        }
    }
}

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with a 2-second bounded backoff.
pub fn acquire_file_lock(path: &Path, busy_context: &'static str) -> anyhow::Result<fs::File> {
    acquire_file_lock_with_timeout(path, Duration::from_secs(2), busy_context)
}
