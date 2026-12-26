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

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with bounded exponential backoff.
pub fn acquire_file_lock(path: &Path, busy_context: &'static str) -> anyhow::Result<fs::File> {
    let lock_path = lock_path_for(path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    #[cfg(windows)]
    let file = super::windows_ops::open_lock_file_windows(&lock_path, deadline)?;
    #[cfg(unix)]
    let file = super::unix::open_lock_file_unix(&lock_path)?;
    #[cfg(not(any(unix, windows)))]
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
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
