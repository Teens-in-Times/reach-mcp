//! Windows native private directory, owner-only file, append, temp, and lock operations.
//!
//! Windows DACL construction and retry patterns adapted from `openai/codex` (Apache-2.0).
use std::{fs, io, path::Path};

use super::windows_acl::{
    HandleGuard, build_owner_and_system_acl, current_user_sid_buf, init_protected_sd,
    is_retryable_windows_open_err, verify_not_reparse_point,
};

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
            FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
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
    if status != ERROR_SUCCESS && status != ERROR_INVALID_FUNCTION && status != ERROR_NOT_SUPPORTED
    {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

pub(super) fn open_append_private_file_windows(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_DAC,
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
            Err(e) if is_retryable_windows_open_err(&e) && std::time::Instant::now() < deadline => {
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
            Err(e) if is_retryable_windows_open_err(&e) && std::time::Instant::now() < deadline => {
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
