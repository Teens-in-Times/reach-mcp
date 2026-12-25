//! Windows detached daemon spawn with explicit 3-handle `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
//! stdio whitelist so parent pipes are never leaked into background `reach-connect`.
#![cfg(windows)]

use anyhow::{Result, ensure};
use std::{
    ffi::OsStr,
    fs::File,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
    },
};

pub struct DetachedChild {
    process: OwnedHandle,
    pid: u32,
}

impl DetachedChild {
    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        match unsafe { WaitForSingleObject(self.process.as_raw_handle() as _, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle() as _, &mut code) } == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

struct AttrList {
    _storage: Vec<u128>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl AttrList {
    fn new(count: u32) -> Result<Self> {
        let mut needed = 0;
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut needed) };
        let mut storage = vec![0u128; needed.div_ceil(mem::size_of::<u128>())];
        let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        ensure!(
            unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut needed) } != 0,
            "InitializeProcThreadAttributeList: {}",
            io::Error::last_os_error()
        );
        Ok(Self {
            _storage: storage,
            list,
        })
    }

    fn set_handle_list(&mut self, handles: &[HANDLE]) -> Result<()> {
        ensure!(
            unsafe {
                UpdateProcThreadAttribute(
                    self.list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr() as _,
                    mem::size_of_val(handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            } != 0,
            "UpdateProcThreadAttribute: {}",
            io::Error::last_os_error()
        );
        Ok(())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

fn wide(value: &OsStr) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    for unit in value.encode_wide() {
        ensure!(unit != 0, "Windows argument contains interior NUL");
        out.push(unit);
    }
    out.push(0);
    Ok(out)
}

fn quote_arg(arg: &OsStr, out: &mut Vec<u16>) -> Result<()> {
    let units: Vec<u16> = arg.encode_wide().collect();
    ensure!(
        !units.contains(&0),
        "Windows argument contains interior NUL"
    );
    let needs_quotes = units.is_empty()
        || units
            .iter()
            .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
    if !needs_quotes {
        out.extend_from_slice(&units);
        return Ok(());
    }
    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &u in &units {
        if u == b'\\' as u16 {
            backslashes += 1;
        } else if u == b'"' as u16 {
            out.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2 + 1));
            out.push(b'"' as u16);
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
            out.push(u);
            backslashes = 0;
        }
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2));
    out.push(b'"' as u16);
    Ok(())
}

fn open_nul_read() -> io::Result<File> {
    let nul: Vec<u16> = "\\\\.\\NUL\0".encode_utf16().collect();
    let handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle as _) })
}

fn set_inheritable(file: &File) -> io::Result<()> {
    if unsafe {
        SetHandleInformation(
            file.as_raw_handle() as _,
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Spawn a detached background `reach-connect` process on Windows with an explicit
/// 3-handle `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`[NUL, stdout, stderr]`).
pub fn spawn_detached_with_stdio<S: AsRef<OsStr>>(
    exe: &Path,
    args: &[S],
    stdout_file: File,
    stderr_file: File,
) -> Result<DetachedChild> {
    let exe_wide = wide(exe.as_os_str())?;
    let mut cmdline = Vec::new();
    quote_arg(exe.as_os_str(), &mut cmdline)?;
    for arg in args {
        cmdline.push(b' ' as u16);
        quote_arg(arg.as_ref(), &mut cmdline)?;
    }
    cmdline.push(0);
    ensure!(
        cmdline.len() <= 32767,
        "Windows command line exceeds 32767 UTF-16 code units"
    );

    let stdin_nul = open_nul_read()?;
    set_inheritable(&stdin_nul)?;
    set_inheritable(&stdout_file)?;
    set_inheritable(&stderr_file)?;

    let inherited: [HANDLE; 3] = [
        stdin_nul.as_raw_handle() as HANDLE,
        stdout_file.as_raw_handle() as HANDLE,
        stderr_file.as_raw_handle() as HANDLE,
    ];
    let mut attrs = AttrList::new(1)?;
    attrs.set_handle_list(&inherited)?;

    let mut startup: STARTUPINFOEXW = unsafe { mem::zeroed() };
    startup.StartupInfo.cb = mem::size_of_val(&startup) as u32;
    startup.lpAttributeList = attrs.list;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    startup.StartupInfo.hStdError = inherited[2];

    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    let mut info: PROCESS_INFORMATION = unsafe { mem::zeroed() };
    let base_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT;
    let mut ok = unsafe {
        CreateProcessW(
            exe_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            base_flags | CREATE_BREAKAWAY_FROM_JOB,
            ptr::null(),
            ptr::null(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if ok == 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        let mut retry_cmd = cmdline.clone();
        ok = unsafe {
            CreateProcessW(
                exe_wide.as_ptr(),
                retry_cmd.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                base_flags,
                ptr::null(),
                ptr::null(),
                &startup.StartupInfo,
                &mut info,
            )
        };
    }
    if ok == 0 {
        anyhow::bail!("CreateProcessW failed: {}", io::Error::last_os_error());
    }
    drop(stdin_nul);
    drop(stdout_file);
    drop(stderr_file);

    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    unsafe {
        CloseHandle(info.hThread);
    }
    Ok(DetachedChild {
        process,
        pid: info.dwProcessId,
    })
}
