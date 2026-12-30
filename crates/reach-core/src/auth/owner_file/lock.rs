//! Advisory exclusive file lock acquisition with bounded exponential backoff
//! and in-process async mutex serialization (`LOCK-08`).

use anyhow::Context;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};

/// Compute the lock file path for `path` by appending `.lock` via `OsString`
/// (preserving extensions and non-UTF-8 bytes; e.g. `credentials.json` -> `credentials.json.lock`).
pub fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn normalized_gate_key(path: &Path) -> PathBuf {
    let lock_path = lock_path_for(path);
    let abs = std::path::absolute(&lock_path).unwrap_or(lock_path);
    if cfg!(windows) {
        let raw = abs.to_string_lossy().replace('/', "\\");
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        PathBuf::from(stripped.to_lowercase())
    } else {
        abs
    }
}

/// Acquire an in-process async serialization gate for `lock_path_for(path)` BEFORE entering
/// `tokio::task::spawn_blocking` (`LOCK-08`), preventing concurrent in-process admin mutations
/// from parking multiple Tokio blocking threads in `std::thread::sleep` polling `fs2`.
pub async fn acquire_in_process_lock_gate(
    path: &Path,
    timeout: Duration,
    busy_context: &'static str,
) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
    static GATES: OnceLock<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let map_mu = GATES.get_or_init(|| Mutex::new(HashMap::new()));
    let key = normalized_gate_key(path);
    let gate = {
        let mut map = crate::util::lock_or_recover(map_mu);
        if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            existing
        } else {
            if map.len() >= 64 {
                map.retain(|_, w| w.strong_count() > 0);
            }
            let created = Arc::new(tokio::sync::Mutex::new(()));
            map.insert(key, Arc::downgrade(&created));
            created
        }
    };
    tokio::time::timeout(timeout, gate.lock_owned())
        .await
        .map_err(|_| {
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                busy_context,
            ))
            .context(busy_context)
        })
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

/// Return `true` if `lock_path` exists as a regular non-symlink/non-reparse file and is currently
/// exclusively locked by another holder. Never creates `lock_path`.
pub fn is_lock_file_held(lock_path: &Path) -> bool {
    let file = {
        #[cfg(unix)]
        {
            super::unix::open_lock_file_readonly_no_create_unix(lock_path)
        }
        #[cfg(windows)]
        {
            super::windows_ops::open_lock_file_no_create_windows(lock_path)
        }
        #[cfg(not(any(unix, windows)))]
        {
            fs::OpenOptions::new().read(true).open(lock_path)
        }
    };
    let Ok(file) = file else {
        return false;
    };
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => false,
        Err(e) => {
            e.kind() == std::io::ErrorKind::WouldBlock || matches!(e.raw_os_error(), Some(32 | 33))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::is_lock_file_held;
    use std::ffi::CString;

    #[test]
    fn is_lock_file_held_checks_without_creating_and_rejects_symlink_and_fifo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.lock");
        assert!(!is_lock_file_held(&missing));
        assert!(!missing.exists());

        let lock_path = dir.path().join("held.lock");
        let f = super::try_acquire_lock_file(&lock_path, "busy").expect("acquire lock");
        assert!(is_lock_file_held(&lock_path));
        drop(f);
        assert!(!is_lock_file_held(&lock_path));

        let sym = dir.path().join("sym.lock");
        std::os::unix::fs::symlink(&lock_path, &sym).expect("symlink");
        assert!(!is_lock_file_held(&sym));

        let fifo = dir.path().join("fifo.lock");
        let c_fifo = CString::new(fifo.to_str().expect("utf8 path")).expect("cstr");
        unsafe extern "C" {
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> std::ffi::c_int;
        }
        let rc = unsafe { mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        assert!(!is_lock_file_held(&fifo));
    }
}
