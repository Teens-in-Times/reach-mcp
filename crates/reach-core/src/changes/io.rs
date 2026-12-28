use crate::error::{Code, Failure, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use super::MAX_FILE;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_NONCE: OnceLock<u64> = OnceLock::new();

pub(crate) fn fast_temp_path(dir: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nonce = *TMP_NONCE.get_or_init(|| uuid::Uuid::new_v4().as_u128() as u64);
    dir.join(format!(".reach-tmp-{pid}-{nonce:016x}-{seq}"))
}

pub(crate) fn create_temp_file(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    create_temp_file_inner(dir, true)
}

fn create_temp_file_inner(dir: &Path, private: bool) -> std::io::Result<(PathBuf, File)> {
    for attempt in 0..16 {
        let path = fast_temp_path(dir);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match opts.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 15 => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

pub(super) struct TempPathGuard(Option<PathBuf>);
impl TempPathGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    pub(super) fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(super) fn mutation_symlink_denied() -> Failure {
    Failure::new(
        Code::PermissionDenied,
        "Mutation target is a symbolic link",
        "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
    )
}

pub(super) fn read_bounded(file: &mut File) -> Result<Vec<u8>> {
    let cap = file
        .metadata()
        .ok()
        .map_or(0, |m| (m.len() as usize).min(MAX_FILE + 1));
    let mut b = Vec::with_capacity(cap);
    Read::by_ref(file)
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut b)?;
    if b.len() > MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    Ok(b)
}

#[cfg(windows)]
pub(super) fn reject_reparse_point(
    file: &File,
    message: &'static str,
    recovery: &'static str,
) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(Failure::new(Code::PermissionDenied, message, recovery));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn set_delete_disposition(file: &File, delete: bool) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as _,
            FileDispositionInfo,
            &info as *const _ as _,
            std::mem::size_of_val(&info) as _,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) fn validate_regular_handle(file: &File, path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
        if unsafe { GetFileType(file.as_raw_handle() as _) } != FILE_TYPE_DISK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Refusing to open non-disk, device, or pipe handle: {}",
                    path.display()
                ),
            ));
        }
    }
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Target path is not a regular file: {}", path.display()),
        ));
    }
    Ok(())
}

fn open_raw_read(path: &Path, no_follow_leaf: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if O_NONBLOCK == 0 {
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Target path is not a regular file: {}", path.display()),
                ));
            }
        }
        let flags = O_NONBLOCK | if no_follow_leaf { O_NOFOLLOW } else { 0 };
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_IDENTIFICATION,
        };
        opts.security_qos_flags(SECURITY_IDENTIFICATION);
        if no_follow_leaf {
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
    }
    #[cfg(not(any(windows, unix)))]
    let _ = no_follow_leaf;
    opts.open(path)
}

/// Return `true` when `open_regular_read(..., true)` failed specifically because the target
/// path is a symbolic link or Windows reparse point (not a genuine ACL / `EACCES` error).
pub(crate) fn is_symlink_or_reparse_open_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        is_eloop(e)
            || (e.raw_os_error().is_none()
                && e.to_string().to_ascii_lowercase().contains("symbolic link"))
    }
    #[cfg(windows)]
    {
        e.kind() == std::io::ErrorKind::PermissionDenied
            && e.raw_os_error().is_none()
            && e.to_string()
                .contains("Target path is a symbolic link or reparse point:")
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

pub(crate) fn open_regular_read(path: &Path, no_follow_leaf: bool) -> std::io::Result<File> {
    let file = open_raw_read(path, no_follow_leaf)?;
    #[cfg(windows)]
    if no_follow_leaf {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Target path is a symbolic link or reparse point: {}",
                    path.display()
                ),
            ));
        }
    }
    validate_regular_handle(&file, path)?;
    Ok(file)
}

pub fn bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match open_regular_read(path, false) {
        Ok(mut f) => Ok(Some(read_bounded(&mut f)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if exclusive(&e) => Err(exclusively_held()),
        Err(e) => Err(e.into()),
    }
}

/// Read up to `MAX_FILE` bytes without following a leaf symbolic link or reparse point.
pub(crate) fn bytes_no_follow_leaf(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut f = match open_raw_read(path, true) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e)
            if is_eloop(&e)
                || fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Target path is a symbolic link",
                "Use its explicit workspace target path instead of a symbolic link.",
            ));
        }
        Err(e) if exclusive(&e) => return Err(exclusively_held()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    reject_reparse_point(
        &f,
        "Target path is a symbolic link or reparse point",
        "Use its explicit workspace target path instead of a symbolic link.",
    )?;
    validate_regular_handle(&f, path)?;
    Ok(Some(read_bounded(&mut f)?))
}
/// Windows sharing/lock violations mean another handle (typically a Reach commit's
/// exclusive handle) currently owns the file. Unix errno 32/33 are unrelated errors.
#[cfg(windows)]
pub(crate) fn exclusive(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}
#[cfg(not(windows))]
pub(crate) fn exclusive(_: &std::io::Error) -> bool {
    false
}
pub(crate) fn exclusively_held() -> Failure {
    Failure::new(
        Code::Conflict,
        "File is held by an exclusive handle, likely a concurrent commit",
        "Retry after the commit finishes; inspect Tasks for the owning task.",
    )
}

#[cfg(unix)]
pub(super) use crate::util::{O_NOFOLLOW, O_NONBLOCK, is_eloop};

#[cfg(not(windows))]
pub(super) fn lock_exclusive(file: &File, path: &Path) -> Result<()> {
    fs2::FileExt::try_lock_exclusive(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            Failure::conflict(format!(
                "File is locked by another concurrent commit: {}",
                path.display()
            ))
        } else {
            e.into()
        }
    })
}

#[cfg(not(windows))]
pub(super) fn sync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn verify_same_inode(
    path: &Path,
    file: &File,
    removed_msg: &str,
    replaced_msg: &str,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let link_meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Failure::conflict(format!("{removed_msg}: {}", path.display()))
        } else {
            e.into()
        }
    })?;
    let file_meta = file.metadata()?;
    if link_meta.file_type().is_symlink()
        || link_meta.dev() != file_meta.dev()
        || link_meta.ino() != file_meta.ino()
    {
        return Err(Failure::conflict(format!(
            "{replaced_msg}: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn is_hard_link_unsupported(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    // EPERM (1), EXDEV (18), EMLINK (31) are identical across Linux/macOS/BSDs.
    if matches!(code, 1 | 18 | 31) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        code == 95
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        matches!(code, 45 | 102)
    }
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
    {
        false
    }
}

// Adapted in part from QwinkleTee/fastsh (https://github.com/QwinkleTee/fastsh),
// Copyright (c) 2026 fastsh contributors, licensed under MIT.

/// Exponential backoff schedule (in milliseconds, max 335 ms total) for transient
/// Win32 sharing/lock violations when opening exclusive handles or renaming files.
#[cfg(any(windows, test))]
pub(super) const WIN_LOCK_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 150];

/// Return `true` when a Win32 OS error represents a transient sharing or lock violation
/// that may clear after a short backoff:
/// - `32` (`ERROR_SHARING_VIOLATION`) and `33` (`ERROR_LOCK_VIOLATION`): always retry.
/// - `5` (`ERROR_ACCESS_DENIED`): retry only when the target is NOT `FILE_ATTRIBUTE_READONLY`.
/// - All other codes (and `None`): never retry.
#[cfg(any(windows, test))]
pub(super) fn should_retry_win_lock_error(raw_os_error: Option<i32>, is_readonly: bool) -> bool {
    match raw_os_error {
        Some(32 | 33) => true,
        Some(5) => !is_readonly,
        _ => false,
    }
}

#[cfg(windows)]
pub(super) fn is_readonly_attr(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_READONLY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    // When attributes cannot be queried (INVALID_FILE_ATTRIBUTES, e.g. due to a transient
    // lock or sharing race), we cannot confirm FILE_ATTRIBUTE_READONLY, so return `false`
    // and let the caller's bounded backoff handle ERROR_ACCESS_DENIED safely.
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0
}

#[cfg(any(windows, test))]
pub(super) fn retry_win_lock<T, F, R, S>(
    mut op: F,
    mut is_readonly: R,
    mut sleep_fn: S,
) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
    R: FnMut() -> bool,
    S: FnMut(std::time::Duration),
{
    let mut backoff = WIN_LOCK_BACKOFF_MS.iter().copied();
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(e) => {
                let code = e.raw_os_error();
                let readonly = if code == Some(5) {
                    is_readonly()
                } else {
                    false
                };
                if should_retry_win_lock_error(code, readonly)
                    && let Some(delay_ms) = backoff.next()
                {
                    sleep_fn(std::time::Duration::from_millis(delay_ms));
                    continue;
                }
                return Err(e);
            }
        }
    }
}

/// Replace an existing target file crash-atomically from a sibling temp file.
/// On Windows, `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` performs an atomic NTFS rename (~0.36 ms vs
/// ~4.64 ms for `ReplaceFileW`).
#[cfg(windows)]
pub(crate) fn atomic_replace_existing(
    target: &Path,
    replacement: &Path,
    strict: bool,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let mut dst: Vec<u16> = target.as_os_str().encode_wide().collect();
    dst.push(0);
    let mut src: Vec<u16> = replacement.as_os_str().encode_wide().collect();
    src.push(0);
    let flags = if strict {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_REPLACE_EXISTING
    };
    retry_win_lock(
        || {
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
            if ok == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        },
        || is_readonly_attr(target),
        std::thread::sleep,
    )
}

#[cfg(unix)]
pub(super) fn write_sibling_temp_for_create(
    parent: &Path,
    bytes: &[u8],
    strict: bool,
) -> Result<(PathBuf, TempPathGuard)> {
    write_sibling_temp_inner(parent, bytes, None, strict, false)
}

pub(super) fn write_sibling_temp(
    parent: &Path,
    bytes: &[u8],
    perms: Option<fs::Permissions>,
    strict: bool,
) -> Result<(PathBuf, TempPathGuard)> {
    write_sibling_temp_inner(parent, bytes, perms, strict, true)
}

fn write_sibling_temp_inner(
    parent: &Path,
    bytes: &[u8],
    perms: Option<fs::Permissions>,
    strict: bool,
    private: bool,
) -> Result<(PathBuf, TempPathGuard)> {
    let (temp_path, mut temp_file) = create_temp_file_inner(parent, private)?;
    let guard = TempPathGuard::new(temp_path.clone());
    let res = (|| -> std::io::Result<()> {
        if let Some(perms) = perms {
            temp_file.set_permissions(perms)?;
        }
        temp_file.write_all(bytes)?;
        if strict {
            temp_file.sync_all()?;
        }
        Ok(())
    })();
    drop(temp_file);
    res?;
    Ok((temp_path, guard))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn unix_create_temp_file_sets_mode_0600() {
        let d = tempfile::tempdir().unwrap();
        let (path, file) = create_temp_file(d.path()).unwrap();
        let mode = file.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "temp file mode must be 0600, got {mode:#o}");
        drop(file);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn unix_open_regular_read_rejects_fifo_without_blocking() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
        let err = open_regular_read(&fifo, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let err_no_follow = open_regular_read(&fifo, true).unwrap_err();
        assert_eq!(err_no_follow.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[cfg(test)]
mod win_lock_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn backoff_schedule_matches_spec() {
        assert_eq!(WIN_LOCK_BACKOFF_MS, [10, 25, 50, 100, 150]);
        assert_eq!(WIN_LOCK_BACKOFF_MS.iter().sum::<u64>(), 335);
    }

    #[test]
    fn should_retry_classifies_win32_error_codes() {
        assert!(should_retry_win_lock_error(Some(32), false));
        assert!(should_retry_win_lock_error(Some(32), true));
        assert!(should_retry_win_lock_error(Some(33), false));
        assert!(should_retry_win_lock_error(Some(33), true));
        assert!(should_retry_win_lock_error(Some(5), false));
        assert!(!should_retry_win_lock_error(Some(5), true));
        assert!(!should_retry_win_lock_error(Some(2), false));
        assert!(!should_retry_win_lock_error(Some(3), false));
        assert!(!should_retry_win_lock_error(Some(183), false));
        assert!(!should_retry_win_lock_error(None, false));
    }

    #[test]
    fn retry_succeeds_after_sharing_and_lock_violations() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let mut readonly_checked = false;
        let res = retry_win_lock(
            || {
                attempts += 1;
                match attempts {
                    1 => Err(std::io::Error::from_raw_os_error(32)),
                    2 => Err(std::io::Error::from_raw_os_error(33)),
                    _ => Ok(42),
                }
            },
            || {
                readonly_checked = true;
                false
            },
            |d| sleeps.push(d),
        );
        assert_eq!(res.unwrap(), 42);
        assert_eq!(attempts, 3);
        assert_eq!(
            sleeps,
            vec![Duration::from_millis(10), Duration::from_millis(25)]
        );
        assert!(!readonly_checked);
    }

    #[test]
    fn retry_succeeds_for_non_readonly_access_denied() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let mut readonly_checks = 0;
        let res = retry_win_lock(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(std::io::Error::from_raw_os_error(5))
                } else {
                    Ok("ok")
                }
            },
            || {
                readonly_checks += 1;
                false
            },
            |d| sleeps.push(d),
        );
        assert_eq!(res.unwrap(), "ok");
        assert_eq!(attempts, 2);
        assert_eq!(readonly_checks, 1);
        assert_eq!(sleeps, vec![Duration::from_millis(10)]);
    }

    #[test]
    fn retry_fails_immediately_for_readonly_access_denied() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let err = retry_win_lock(
            || -> std::io::Result<()> {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(5))
            },
            || true,
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(5));
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
    }

    #[test]
    fn retry_exhausts_backoff_and_returns_conflict_source_error() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let err = retry_win_lock(
            || -> std::io::Result<()> {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(32))
            },
            || false,
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(32));
        assert_eq!(attempts, WIN_LOCK_BACKOFF_MS.len() + 1);
        let expected: Vec<Duration> = WIN_LOCK_BACKOFF_MS
            .iter()
            .copied()
            .map(Duration::from_millis)
            .collect();
        assert_eq!(sleeps, expected);
        assert_eq!(exclusively_held().code, Code::Conflict);
    }

    #[test]
    fn retry_fails_immediately_for_other_error_codes() {
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        let mut readonly_checked = false;
        let err = retry_win_lock(
            || -> std::io::Result<()> {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(2))
            },
            || {
                readonly_checked = true;
                false
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(2));
        assert_eq!(attempts, 1);
        assert!(sleeps.is_empty());
        assert!(!readonly_checked);
    }
}
