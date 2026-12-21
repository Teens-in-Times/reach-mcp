//! Platform-specific atomic owner-only file creation helpers.
use std::{fs, path::Path};

#[cfg(windows)]
fn win32_bool(ok: i32) -> std::io::Result<()> {
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
struct UserSidBuf {
    _buf: Vec<u64>,
    sid: windows_sys::Win32::Security::PSID,
}

#[cfg(windows)]
fn current_user_sid_buf() -> std::io::Result<UserSidBuf> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            GetLengthSid, GetTokenInformation, IsValidSid, PSID, SID, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let mut token: HANDLE = std::ptr::null_mut();
    win32_bool(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(std::io::Error::other(
            "GetTokenInformation size query failed",
        ));
    }
    let mut token_buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    let buf_bytes = token_buf.len() * std::mem::size_of::<u64>();
    let buf_len = u32::try_from(buf_bytes)
        .map_err(|_| std::io::Error::other("TokenUser buffer size overflow"))?;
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
        .map_err(|_| std::io::Error::other("TokenUser returned size overflow"))?;
    if valid_len < std::mem::size_of::<TOKEN_USER>() || valid_len > buf_bytes {
        return Err(std::io::Error::other("TokenUser returned invalid size"));
    }
    let user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid: PSID = user.User.Sid;
    if sid.is_null() {
        return Err(std::io::Error::other("TokenUser SID was null"));
    }
    let buf_start = token_buf.as_ptr() as usize;
    let sid_addr = sid as usize;
    let sid_offset = sid_addr
        .checked_sub(buf_start)
        .ok_or_else(|| std::io::Error::other("TokenUser SID outside buffer"))?;
    if sid_offset
        .checked_add(std::mem::size_of::<SID>())
        .is_none_or(|end| end > valid_len)
    {
        return Err(std::io::Error::other("TokenUser SID header outside buffer"));
    }
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(std::io::Error::other("TokenUser SID failed IsValidSid"));
    }
    let sid_len = usize::try_from(unsafe { GetLengthSid(sid) })
        .map_err(|_| std::io::Error::other("TokenUser SID length overflow"))?;
    if sid_offset
        .checked_add(sid_len)
        .is_none_or(|end| end > valid_len)
    {
        return Err(std::io::Error::other("TokenUser SID extends past buffer"));
    }
    Ok(UserSidBuf {
        _buf: token_buf,
        sid,
    })
}

#[cfg(windows)]
fn build_owner_and_system_acl(
    user_sid: windows_sys::Win32::Security::PSID,
) -> std::io::Result<Vec<u32>> {
    use windows_sys::Win32::{
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid,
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
    win32_bool(unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, user_sid) })?;
    if !same_sid {
        win32_bool(unsafe {
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, sys_sid)
        })?;
    }
    Ok(acl_buf)
}

#[cfg(windows)]
fn create_owner_only_file_windows(
    path: &Path,
    desired_access: u32,
    share_mode: u32,
) -> std::io::Result<fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::{
            ACL, InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
            SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
            SetSecurityDescriptorDacl,
        },
        Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL},
    };

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let user_sid = current_user_sid_buf()?;
    let mut acl_buf = build_owner_and_system_acl(user_sid.sid)?;
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    win32_bool(unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) })?;
    win32_bool(unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) })?;
    win32_bool(unsafe {
        SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
    })?;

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
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

/// Atomically create a brand-new file restricted to the current user (Unix `0o600`;
/// Windows protected DACL for current user + SYSTEM with `share_mode(0)`).
pub fn create_owner_only_file(path: &Path) -> std::io::Result<fs::File> {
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

/// Atomically create a `NamedTempFile` in `parent` with owner-only permissions before writing.
pub(crate) fn create_owner_only_temp_file(
    parent: &Path,
) -> std::io::Result<tempfile::NamedTempFile> {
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

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with bounded exponential backoff.
pub fn acquire_file_lock(path: &Path, busy_context: &'static str) -> anyhow::Result<fs::File> {
    use anyhow::Context;
    let lock_path = lock_path_for(path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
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
