//! Platform-specific atomic owner-only file and directory creation helpers.
//!
//! Windows DACL construction and retry patterns adapted from `openai/codex` (Apache-2.0).
use std::{fs, io, path::Path};

#[cfg(unix)]
const UNIX_OPEN_FLAGS: (i32, i32, i32) = {
    // (O_NONBLOCK, O_NOFOLLOW, ELOOP)
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        (0x800, 0x10000, 40)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        (0x800, 0x20000, 40)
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
        (0x4, 0x100, 62)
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
        (0, 0, -1)
    }
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = UNIX_OPEN_FLAGS.0;
#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = UNIX_OPEN_FLAGS.1;

#[cfg(unix)]
fn is_unix_eloop(err: &io::Error) -> bool {
    err.raw_os_error() == Some(UNIX_OPEN_FLAGS.2)
}

#[cfg(unix)]
fn map_unix_open_err(err: io::Error) -> io::Error {
    if is_unix_eloop(&err) {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to follow symbolic link",
        )
    } else {
        err
    }
}

#[cfg(unix)]
fn verify_unix_regular_file(file: &fs::File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target path is not a regular file",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn win32_bool(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned Win32 handle closed exactly once on drop.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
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

#[cfg(windows)]
fn is_retryable_windows_open_err(err: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    matches!(
        err.raw_os_error().map(|c| c as u32),
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

#[cfg(windows)]
struct UserSidBuf {
    _buf: Vec<u64>,
    sid: windows_sys::Win32::Security::PSID,
}

#[cfg(windows)]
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
    let buf_len =
        u32::try_from(buf_bytes).map_err(|_| io::Error::other("TokenUser buffer size overflow"))?;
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

#[cfg(windows)]
fn build_owner_and_system_acl(
    user_sid: windows_sys::Win32::Security::PSID,
    ace_flags: u32,
) -> io::Result<Vec<u32>> {
    use windows_sys::Win32::{
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, CreateWellKnownSid,
            EqualSid, GetLengthSid, InitializeAcl, PSID, SECURITY_MAX_SID_SIZE, WinLocalSystemSid,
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

#[cfg(windows)]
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

#[cfg(windows)]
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
            CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING, WRITE_DAC,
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
            WRITE_DAC | FILE_READ_ATTRIBUTES,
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

/// Ensure `path` exists as a private directory restricted to the current user (Unix `0o700`;
/// Windows native `CreateDirectoryW` / `SetSecurityInfo` protected DACL for user + SYSTEM).
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        create_or_secure_private_dir_windows(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !path.as_os_str().is_empty() {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path)?;
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private directory path must not be a symlink",
            ));
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(path)
    }
}

#[cfg(windows)]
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

/// Atomically create a brand-new file restricted to the current user (Unix `0o600`;
/// Windows protected DACL for current user + SYSTEM with `FILE_FLAG_OPEN_REPARSE_POINT`).
pub fn create_owner_only_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_SHARE_NONE};
        create_owner_only_file_windows(path, FILE_GENERIC_WRITE, FILE_SHARE_NONE)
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
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true).mode(0o600);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let file = opts.open(path).map_err(map_unix_open_err)?;
        verify_unix_regular_file(&file)?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_APPEND_DATA, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        let access = FILE_APPEND_DATA | FILE_READ_ATTRIBUTES;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut backoff = std::time::Duration::from_millis(10);
        loop {
            let attempt = match create_owner_only_file_windows(path, access, share) {
                Ok(file) => Ok(file),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => fs::OpenOptions::new()
                    .access_mode(access)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .share_mode(share)
                    .open(path),
                Err(err) => Err(err),
            };
            match attempt {
                Ok(file) => {
                    verify_not_reparse_point(file.as_raw_handle())?;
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
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new().create(true).append(true).open(path)
    }
}

/// Atomically create a `NamedTempFile` in `parent` with owner-only permissions before writing.
pub(crate) fn create_owner_only_temp_file(parent: &Path) -> io::Result<tempfile::NamedTempFile> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        tempfile::Builder::new().make_in(parent, |path| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        })
    }
    #[cfg(windows)]
    {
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
    #[cfg(not(any(unix, windows)))]
    {
        tempfile::NamedTempFile::new_in(parent)
    }
}

/// Compute the lock file path for `path` by appending `.lock` via `OsString`
/// (preserving extensions and non-UTF-8 bytes; e.g. `credentials.json` -> `credentials.json.lock`).
pub fn lock_path_for(path: &Path) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    std::path::PathBuf::from(os)
}

#[cfg(windows)]
fn open_lock_file_windows(lock_path: &Path, deadline: std::time::Instant) -> io::Result<fs::File> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let mut backoff = std::time::Duration::from_millis(10);
    loop {
        let attempt = match create_owner_only_file_windows(
            lock_path,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            share,
        ) {
            Ok(f) => Ok(f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(share)
                .open(lock_path),
            Err(e) => Err(e),
        };
        match attempt {
            Ok(file) => {
                verify_not_reparse_point(file.as_raw_handle())?;
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && lock_path.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Lock path must not be a directory",
                ));
            }
            Err(e) if is_retryable_windows_open_err(&e) && std::time::Instant::now() < deadline => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with bounded exponential backoff.
pub fn acquire_file_lock(path: &Path, busy_context: &'static str) -> anyhow::Result<fs::File> {
    use anyhow::Context;
    let lock_path = lock_path_for(path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    #[cfg(windows)]
    let file = open_lock_file_windows(&lock_path, deadline)?;
    #[cfg(not(windows))]
    let file = {
        let mut opts = fs::OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
            if flags != 0 {
                opts.custom_flags(flags);
            }
        }
        #[cfg(unix)]
        let f = {
            let f = opts.open(&lock_path).map_err(map_unix_open_err)?;
            verify_unix_regular_file(&f)?;
            f
        };
        #[cfg(not(unix))]
        let f = opts.open(&lock_path)?;
        f
    };
    let mut backoff = std::time::Duration::from_millis(10);
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(file),
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e).context(busy_context),
        }
    }
}
