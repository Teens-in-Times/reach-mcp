//! Platform-specific atomic owner-only file and directory creation helpers.
//!
//! Submodule responsibility map:
//! - `lock`: advisory exclusive `.lock` path derivation and bounded exponential-backoff locking
//! - `unix`: Unix `O_NOFOLLOW`/`O_NONBLOCK` flags, regular-file checks, and `0o600`/`0o700` ops
//! - `windows_acl`: Win32 handle guard, reparse check, current-user SID, and protected DACL/SD builders
//! - `windows_ops`: Windows native private dir/file/append/temp/lock creation with retry backoff
//!
//! Windows DACL construction and retry patterns adapted from `openai/codex` (Apache-2.0).

mod lock;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows_acl;
#[cfg(windows)]
mod windows_ops;

pub use lock::{
    acquire_file_lock, acquire_file_lock_with_timeout, acquire_in_process_lock_gate,
    is_lock_file_held, lock_path_for, try_acquire_lock_file,
};

use std::{fs, io, path::Path};

/// Ensure `path` exists as a private directory restricted to the current user (Unix `0o700`;
/// Windows native `CreateDirectoryW` / `SetSecurityInfo` protected DACL for user + SYSTEM).
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows_ops::ensure_private_dir_windows(path)
    }
    #[cfg(unix)]
    {
        unix::ensure_private_dir_unix(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(path)
    }
}

/// Atomically create a brand-new file restricted to the current user (Unix `0o600`;
/// Windows protected DACL for current user + SYSTEM with `FILE_FLAG_OPEN_REPARSE_POINT`).
pub fn create_owner_only_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        unix::create_owner_only_file_unix(path)
    }
    #[cfg(windows)]
    {
        windows_ops::create_owner_only_file_default_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Open a private file for append (creating with owner-only permissions if missing,
/// and refusing reparse points on Windows). Read-side callers do not enforce DACL checks.
pub(crate) fn open_append_private_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        unix::open_append_private_file_unix(path)
    }
    #[cfg(windows)]
    {
        windows_ops::open_append_private_file_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new().create(true).append(true).open(path)
    }
}

/// Atomically create a `NamedTempFile` in `parent` with owner-only permissions before writing.
pub fn create_owner_only_temp_file(parent: &Path) -> io::Result<tempfile::NamedTempFile> {
    #[cfg(unix)]
    {
        unix::create_owner_only_temp_file_unix(parent)
    }
    #[cfg(windows)]
    {
        windows_ops::create_owner_only_temp_file_windows(parent)
    }
    #[cfg(not(any(unix, windows)))]
    {
        tempfile::NamedTempFile::new_in(parent)
    }
}
