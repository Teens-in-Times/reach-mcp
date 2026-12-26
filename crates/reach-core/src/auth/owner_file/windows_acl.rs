//! Windows handle guard, reparse-point check, current-user SID, and protected DACL/SD builders.
//!
//! Windows DACL construction and retry patterns adapted from `openai/codex` (Apache-2.0).
use std::io;

pub(super) fn win32_bool(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) struct HandleGuard(pub(super) windows_sys::Win32::Foundation::HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned Win32 handle closed exactly once on drop.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

pub(super) fn verify_not_reparse_point(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<u32> {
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

pub(super) fn is_retryable_windows_open_err(err: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    matches!(
        err.raw_os_error().map(|c| c as u32),
        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

pub(super) struct UserSidBuf {
    _buf: Vec<u64>,
    pub(super) sid: windows_sys::Win32::Security::PSID,
}

pub(super) fn current_user_sid_buf() -> io::Result<UserSidBuf> {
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

pub(super) fn build_owner_and_system_acl(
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

pub(super) fn init_protected_sd(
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
