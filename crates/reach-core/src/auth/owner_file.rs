//! Platform-specific atomic owner-only file, directory, and advisory lock helpers.
//! Windows DACL construction and retry patterns adapted from `openai/codex` (Apache-2.0).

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
        windows::open_lock_file_windows(lock_path, deadline)
    }
    #[cfg(unix)]
    {
        let _ = deadline;
        unix::open_lock_file_unix(lock_path)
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
            unix::open_lock_file_readonly_no_create_unix(lock_path)
        }
        #[cfg(windows)]
        {
            windows::open_lock_file_no_create_windows(lock_path)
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

/// Ensure `path` exists as a private directory restricted to the current user (Unix `0o700`;
/// Windows native `CreateDirectoryW` / `SetSecurityInfo` protected DACL for user + SYSTEM).
pub fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        windows::ensure_private_dir_windows(path)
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
pub fn create_owner_only_file(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        unix::create_owner_only_file_unix(path)
    }
    #[cfg(windows)]
    {
        windows::create_owner_only_file_default_windows(path)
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
pub(crate) fn open_append_private_file(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        unix::open_append_private_file_unix(path)
    }
    #[cfg(windows)]
    {
        windows::open_append_private_file_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new().create(true).append(true).open(path)
    }
}

/// Atomically create a `NamedTempFile` in `parent` with owner-only permissions before writing.
pub fn create_owner_only_temp_file(parent: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    #[cfg(unix)]
    {
        unix::create_owner_only_temp_file_unix(parent)
    }
    #[cfg(windows)]
    {
        windows::create_owner_only_temp_file_windows(parent)
    }
    #[cfg(not(any(unix, windows)))]
    {
        tempfile::NamedTempFile::new_in(parent)
    }
}

#[cfg(unix)]
mod unix {
    use std::{
        fs, io,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::Path,
    };

    use crate::util::{O_NOFOLLOW as UNIX_O_NOFOLLOW, O_NONBLOCK as UNIX_O_NONBLOCK, is_eloop};

    const UNIX_O_DIRECTORY: i32 = {
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "aarch64", target_arch = "arm")
        ))]
        {
            0x4000
        }
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        {
            0x10000
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            0x100000
        }
        #[cfg(target_os = "freebsd")]
        {
            0x20000
        }
        #[cfg(target_os = "openbsd")]
        {
            0x20000
        }
        #[cfg(target_os = "netbsd")]
        {
            0x200000
        }
        #[cfg(target_os = "dragonfly")]
        {
            0x08000000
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
            0
        }
    };

    fn map_unix_open_err(err: io::Error) -> io::Error {
        if is_eloop(&err) {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to follow symbolic link",
            )
        } else {
            err
        }
    }

    fn verify_unix_regular_file(file: &fs::File) -> io::Result<()> {
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Target path is not a regular file",
            ));
        }
        Ok(())
    }

    pub(super) fn ensure_private_dir_unix(path: &Path) -> io::Result<()> {
        if !path.as_os_str().is_empty() {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)?;
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private directory path must be a non-symlink directory",
            ));
        }
        use std::os::unix::fs::MetadataExt as _;
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        let flags = UNIX_O_DIRECTORY | UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let dir_file = opts.open(path).map_err(map_unix_open_err)?;
        let fmeta = dir_file.metadata()?;
        if !fmeta.is_dir() || fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private directory changed during open (possible symlink swap)",
            ));
        }
        dir_file.set_permissions(fs::Permissions::from_mode(0o700))
    }

    pub(super) fn create_owner_only_file_unix(path: &Path) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    pub(super) fn open_append_private_file_unix(path: &Path) -> io::Result<fs::File> {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true).mode(0o600);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let file = opts.open(path).map_err(map_unix_open_err)?;
        verify_unix_regular_file(&file)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    pub(super) fn create_owner_only_temp_file_unix(
        parent: &Path,
    ) -> io::Result<tempfile::NamedTempFile> {
        tempfile::Builder::new().make_in(parent, |path| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        })
    }

    pub(super) fn open_lock_file_unix(lock_path: &Path) -> io::Result<fs::File> {
        let mut opts = fs::OpenOptions::new();
        opts.create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let f = opts.open(lock_path).map_err(map_unix_open_err)?;
        verify_unix_regular_file(&f)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(f)
    }

    pub(super) fn open_lock_file_readonly_no_create_unix(lock_path: &Path) -> io::Result<fs::File> {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let f = opts.open(lock_path).map_err(map_unix_open_err)?;
        verify_unix_regular_file(&f)?;
        Ok(f)
    }
}

#[cfg(windows)]
mod windows {
    use std::{fs, io, path::Path};

    fn create_or_secure_private_dir_windows(path: &Path) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, INVALID_HANDLE_VALUE, WIN32_ERROR},
            Security::{
                ACL,
                Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
                CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
                PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
            },
            Storage::FileSystem::{
                CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
                FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
                WRITE_DAC,
            },
        };

        let user_sid = current_user_sid_buf()?;
        let mut acl_buf =
            build_owner_and_system_acl(user_sid.sid, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)?;
        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let sd_ptr = init_protected_sd(&mut acl_buf, &mut sd)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        let path_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        if unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) } != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error().map(|c| c as u32) != Some(ERROR_ALREADY_EXISTS) {
            return Err(err);
        }

        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _handle_guard = HandleGuard(handle);
        let attrs = verify_not_reparse_point(handle)?;
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Private directory target is not a directory",
            ));
        }

        let acl_ptr = acl_buf.as_ptr().cast::<ACL>();
        // `SetSecurityInfo` returns `WIN32_ERROR` (`u32`) where `0 == ERROR_SUCCESS`, not a BOOL.
        let status: WIN32_ERROR = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl_ptr,
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub(super) fn ensure_private_dir_windows(path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        create_or_secure_private_dir_windows(path)
    }

    fn create_owner_only_file_windows(
        path: &Path,
        desired_access: u32,
        share_mode: u32,
    ) -> io::Result<fs::File> {
        use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Security::{SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR},
            Storage::FileSystem::{
                CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
            },
        };

        let user_sid = current_user_sid_buf()?;
        let mut acl_buf = build_owner_and_system_acl(user_sid.sid, 0)?;
        let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let sd_ptr = init_protected_sd(&mut acl_buf, &mut sd)?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        let path_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                desired_access,
                share_mode,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { fs::File::from_raw_handle(handle) })
    }

    pub(super) fn create_owner_only_file_default_windows(path: &Path) -> io::Result<fs::File> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_SHARE_NONE};
        create_owner_only_file_windows(path, FILE_GENERIC_WRITE, FILE_SHARE_NONE)
    }

    fn apply_owner_only_dacl_by_handle(
        handle: windows_sys::Win32::Foundation::HANDLE,
    ) -> io::Result<()> {
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, WIN32_ERROR},
            Security::{
                ACL,
                Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
                DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            },
        };
        let user_sid = current_user_sid_buf()?;
        let acl_buf = build_owner_and_system_acl(user_sid.sid, 0)?;
        let acl_ptr = acl_buf.as_ptr().cast::<ACL>();
        // `SetSecurityInfo` returns `WIN32_ERROR` (`u32`) where `0 == ERROR_SUCCESS`, not a BOOL.
        let status: WIN32_ERROR = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl_ptr,
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS
            && status != ERROR_INVALID_FUNCTION
            && status != ERROR_NOT_SUPPORTED
        {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub(super) fn open_append_private_file_windows(path: &Path) -> io::Result<fs::File> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_APPEND_DATA, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
        };
        let base_access = FILE_APPEND_DATA | FILE_READ_ATTRIBUTES;
        let access = base_access | READ_CONTROL | WRITE_DAC;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut backoff = std::time::Duration::from_millis(10);
        loop {
            let mut reused = false;
            let mut can_write_dac = true;
            let attempt = match create_owner_only_file_windows(path, access, share) {
                Ok(file) => Ok(file),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    reused = true;
                    match fs::OpenOptions::new()
                        .access_mode(access)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .share_mode(share)
                        .open(path)
                    {
                        Ok(file) => Ok(file),
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                            can_write_dac = false;
                            fs::OpenOptions::new()
                                .access_mode(base_access)
                                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                                .share_mode(share)
                                .open(path)
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(err) => Err(err),
            };
            match attempt {
                Ok(file) => {
                    verify_not_reparse_point(file.as_raw_handle())?;
                    if reused && can_write_dac {
                        apply_owner_only_dacl_by_handle(file.as_raw_handle())?;
                    }
                    return Ok(file);
                }
                Err(e)
                    if is_retryable_windows_open_err(&e)
                        && std::time::Instant::now() < deadline =>
                {
                    if e.kind() == io::ErrorKind::PermissionDenied && path.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Refusing to open directory as private file",
                        ));
                    }
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub(super) fn create_owner_only_temp_file_windows(
        parent: &Path,
    ) -> io::Result<tempfile::NamedTempFile> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
        };
        tempfile::Builder::new().make_in(parent, |path| {
            create_owner_only_file_windows(
                path,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_DELETE,
            )
        })
    }

    pub(super) fn open_lock_file_windows(
        lock_path: &Path,
        deadline: std::time::Instant,
    ) -> io::Result<fs::File> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, WRITE_DAC,
        };

        let base_access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        let access = base_access | WRITE_DAC;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let mut backoff = std::time::Duration::from_millis(10);
        loop {
            let mut reused = false;
            let mut can_write_dac = true;
            let attempt = match create_owner_only_file_windows(lock_path, access, share) {
                Ok(f) => Ok(f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    reused = true;
                    match fs::OpenOptions::new()
                        .access_mode(access)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .share_mode(share)
                        .open(lock_path)
                    {
                        Ok(f) => Ok(f),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            can_write_dac = false;
                            fs::OpenOptions::new()
                                .access_mode(base_access)
                                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                                .share_mode(share)
                                .open(lock_path)
                        }
                        Err(err) => Err(err),
                    }
                }
                Err(e) => Err(e),
            };
            match attempt {
                Ok(file) => {
                    verify_not_reparse_point(file.as_raw_handle())?;
                    if reused && can_write_dac {
                        apply_owner_only_dacl_by_handle(file.as_raw_handle())?;
                    }
                    return Ok(file);
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && lock_path.is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Lock path must not be a directory",
                    ));
                }
                Err(e)
                    if is_retryable_windows_open_err(&e)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub(super) fn open_lock_file_no_create_windows(lock_path: &Path) -> io::Result<fs::File> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        let file = fs::OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(lock_path)?;
        let attrs = verify_not_reparse_point(file.as_raw_handle())?;
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Lock path must not be a directory",
            ));
        }
        Ok(file)
    }

    fn win32_bool(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned Win32 handle closed exactly once on drop.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }

    fn verify_not_reparse_point(handle: windows_sys::Win32::Foundation::HANDLE) -> io::Result<u32> {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        win32_bool(unsafe { GetFileInformationByHandle(handle, &mut info) })?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to operate on a reparse point",
            ));
        }
        Ok(info.dwFileAttributes)
    }

    fn is_retryable_windows_open_err(err: &io::Error) -> bool {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
        };
        matches!(
            err.raw_os_error().map(|c| c as u32),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
    }

    struct UserSidBuf {
        _buf: Vec<u64>,
        sid: windows_sys::Win32::Security::PSID,
    }

    fn current_user_sid_buf() -> io::Result<UserSidBuf> {
        use windows_sys::Win32::{
            Foundation::HANDLE,
            Security::{
                GetLengthSid, GetTokenInformation, IsValidSid, PSID, SID, TOKEN_QUERY, TOKEN_USER,
                TokenUser,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };

        let mut token: HANDLE = std::ptr::null_mut();
        win32_bool(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::other("GetTokenInformation size query failed"));
        }
        let mut token_buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
        let buf_bytes = token_buf.len() * std::mem::size_of::<u64>();
        let buf_len = u32::try_from(buf_bytes)
            .map_err(|_| io::Error::other("TokenUser buffer size overflow"))?;
        win32_bool(unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                token_buf.as_mut_ptr().cast(),
                buf_len,
                &mut needed,
            )
        })?;
        let valid_len = usize::try_from(needed)
            .map_err(|_| io::Error::other("TokenUser returned size overflow"))?;
        if valid_len < std::mem::size_of::<TOKEN_USER>() || valid_len > buf_bytes {
            return Err(io::Error::other("TokenUser returned invalid size"));
        }
        let user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
        let sid: PSID = user.User.Sid;
        if sid.is_null() {
            return Err(io::Error::other("TokenUser SID was null"));
        }
        let buf_start = token_buf.as_ptr() as usize;
        let sid_addr = sid as usize;
        let sid_offset = sid_addr
            .checked_sub(buf_start)
            .ok_or_else(|| io::Error::other("TokenUser SID outside buffer"))?;
        if sid_offset
            .checked_add(std::mem::size_of::<SID>())
            .is_none_or(|end| end > valid_len)
        {
            return Err(io::Error::other("TokenUser SID header outside buffer"));
        }
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(io::Error::other("TokenUser SID failed IsValidSid"));
        }
        let sid_len = usize::try_from(unsafe { GetLengthSid(sid) })
            .map_err(|_| io::Error::other("TokenUser SID length overflow"))?;
        if sid_offset
            .checked_add(sid_len)
            .is_none_or(|end| end > valid_len)
        {
            return Err(io::Error::other("TokenUser SID extends past buffer"));
        }
        Ok(UserSidBuf {
            _buf: token_buf,
            sid,
        })
    }

    fn build_owner_and_system_acl(
        user_sid: windows_sys::Win32::Security::PSID,
        ace_flags: u32,
    ) -> io::Result<Vec<u32>> {
        use windows_sys::Win32::{
            Security::{
                ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, CreateWellKnownSid,
                EqualSid, GetLengthSid, InitializeAcl, PSID, SECURITY_MAX_SID_SIZE,
                WinLocalSystemSid,
            },
            Storage::FileSystem::FILE_ALL_ACCESS,
        };

        let mut sys_sid_buf = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut sys_sid_len = SECURITY_MAX_SID_SIZE;
        let sys_sid: PSID = sys_sid_buf.as_mut_ptr().cast();
        win32_bool(unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                std::ptr::null_mut(),
                sys_sid,
                &mut sys_sid_len,
            )
        })?;

        let user_sid_len = unsafe { GetLengthSid(user_sid) } as usize;
        let same_sid = unsafe { EqualSid(user_sid, sys_sid) } != 0;
        let ace_overhead = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
        let acl_bytes = std::mem::size_of::<ACL>()
            + ace_overhead
            + user_sid_len
            + if same_sid {
                0
            } else {
                ace_overhead + (sys_sid_len as usize)
            };
        let mut acl_buf = vec![0u32; acl_bytes.div_ceil(4)];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        win32_bool(unsafe { InitializeAcl(acl_ptr, (acl_buf.len() * 4) as u32, ACL_REVISION) })?;
        win32_bool(unsafe {
            AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, ace_flags, FILE_ALL_ACCESS, user_sid)
        })?;
        if !same_sid {
            win32_bool(unsafe {
                AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, ace_flags, FILE_ALL_ACCESS, sys_sid)
            })?;
        }
        Ok(acl_buf)
    }

    fn init_protected_sd(
        acl_buf: &mut [u32],
        sd: &mut windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    ) -> io::Result<windows_sys::Win32::Security::PSECURITY_DESCRIPTOR> {
        use windows_sys::Win32::Security::{
            ACL, InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
            SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        };
        const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let sd_ptr: PSECURITY_DESCRIPTOR = std::ptr::from_mut(sd).cast();
        win32_bool(unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) })?;
        win32_bool(unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) })?;
        win32_bool(unsafe {
            SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
        })?;
        Ok(sd_ptr)
    }
}
