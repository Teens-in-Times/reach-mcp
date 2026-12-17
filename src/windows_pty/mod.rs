//! Native Windows process-tree isolation (Job Objects, restricted tokens, safe executable
//! resolution, piped execution, and redistributable ConPTY).
#![cfg(windows)]
mod conpty;
mod piped;

pub use conpty::{System, capabilities};
#[cfg(feature = "js-v8")]
pub(crate) use piped::spawn_piped_in_job_clean;
pub(crate) use piped::{
    CommandLine, PipedProcess, is_process_alive, set_inheritable, spawn_piped_in_job,
    spawn_piped_in_job_extra, wait_process,
};

use anyhow::{Result, ensure};
use std::{
    ffi::OsStr,
    fs::File,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    },
    System::{JobObjects::*, Pipes::CreatePipe, Threading::*},
};
#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);
impl Job {
    pub(crate) fn with_limits(limits: &crate::config::ExecLimits) -> Result<Arc<Self>> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        ensure!(
            !handle.is_null(),
            "CreateJobObject: {}",
            io::Error::last_os_error()
        );
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle as _) });
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
        let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if limits.max_processes > 0 {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = limits.max_processes;
        }
        if let Some(mb) = limits.max_memory_mb
            && mb > 0
        {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
        }
        info.BasicLimitInformation.LimitFlags = flags;
        ensure!(
            unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as _,
                    mem::size_of_val(&info) as _,
                )
            } != 0,
            "SetInformationJobObject: {}",
            io::Error::last_os_error()
        );
        Ok(Arc::new(job))
    }
    fn handle(&self) -> HANDLE {
        self.0.as_raw_handle() as _
    }
    pub(crate) fn terminate(&self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.handle(), 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
pub(super) fn create_restricted_primary_token() -> Result<OwnedHandle> {
    let mut current = ptr::null_mut();
    ensure!(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                &mut current,
            )
        } != 0,
        "OpenProcessToken: {}",
        io::Error::last_os_error()
    );
    let current = unsafe { OwnedHandle::from_raw_handle(current as _) };
    let mut restricted = ptr::null_mut();
    ensure!(
        unsafe {
            CreateRestrictedToken(
                current.as_raw_handle() as _,
                DISABLE_MAX_PRIVILEGE,
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &mut restricted,
            )
        } != 0,
        "CreateRestrictedToken: {}",
        io::Error::last_os_error()
    );
    Ok(unsafe { OwnedHandle::from_raw_handle(restricted as _) })
}
pub(crate) fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 64 * 1024) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        (
            File::from_raw_handle(read as _),
            File::from_raw_handle(write as _),
        )
    })
}
pub(super) struct Attributes {
    storage: Vec<u128>,
    pub(super) list: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    pub(super) fn new(count: u32) -> Result<Self> {
        let mut needed = 0;
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut needed) };
        let mut storage = vec![0u128; needed.div_ceil(mem::size_of::<u128>())];
        let list = storage.as_mut_ptr() as _;
        ensure!(
            unsafe { InitializeProcThreadAttributeList(list, count, 0, &mut needed) } != 0,
            "InitializeProcThreadAttributeList: {}",
            io::Error::last_os_error()
        );
        Ok(Self { storage, list })
    }
    pub(super) fn set(
        &mut self,
        key: u32,
        value: *const std::ffi::c_void,
        len: usize,
    ) -> Result<()> {
        ensure!(
            unsafe {
                UpdateProcThreadAttribute(
                    self.list,
                    0,
                    key as usize,
                    value,
                    len,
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
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.list) };
        let _ = &self.storage;
    }
}

pub(crate) fn process_cwd(cwd: &Path) -> PathBuf {
    let s = cwd.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\")
        && !rest.starts_with("UNC\\")
        && rest.len() < 248
    {
        return PathBuf::from(rest);
    }
    cwd.to_path_buf()
}
pub(super) fn wide(s: &OsStr) -> Result<Vec<u16>> {
    let mut w: Vec<_> = s.encode_wide().collect();
    ensure!(!w.contains(&0), "NUL in process arguments");
    w.push(0);
    Ok(w)
}
pub(super) fn quote(s: &OsStr, out: &mut Vec<u16>) -> Result<()> {
    let w: Vec<_> = s.encode_wide().collect();
    ensure!(!w.contains(&0), "NUL in process arguments");
    let needs_quotes = w.is_empty()
        || w.iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs_quotes {
        out.extend(w);
        return Ok(());
    }
    out.push(34);
    let mut slashes = 0;
    for c in w {
        match c {
            92 => slashes += 1,
            34 => {
                out.extend(std::iter::repeat_n(92, slashes * 2 + 1));
                out.push(34);
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(92, slashes));
                slashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n(92, slashes * 2));
    out.push(34);
    Ok(())
}
static EXEC_PATH_CACHE: std::sync::LazyLock<
    std::sync::Mutex<(
        std::ffi::OsString,
        std::collections::HashMap<String, PathBuf>,
    )>,
> = std::sync::LazyLock::new(|| {
    std::sync::Mutex::new((std::ffi::OsString::new(), std::collections::HashMap::new()))
});

pub(crate) fn resolve_executable(
    program: &Path,
    cwd: &Path,
    path_env: Option<&OsStr>,
) -> Result<PathBuf> {
    let is_bare = !program.is_absolute() && program.components().count() == 1;
    let default_path = if is_bare && path_env.is_none() {
        let cur_path = std::env::var_os("PATH").unwrap_or_default();
        let key = program.to_string_lossy().to_ascii_lowercase();
        {
            let guard = EXEC_PATH_CACHE.lock().expect("exec path cache");
            if guard.0 == cur_path
                && let Some(hit) = guard.1.get(&key)
                && hit.is_file()
            {
                return Ok(hit.clone());
            }
        }
        Some((cur_path, key))
    } else {
        None
    };

    let candidates: Vec<PathBuf> = if !is_bare {
        vec![cwd.join(program)]
    } else {
        // Never prefer workspace cwd over PATH for bare executable names (prevents cwd hijacking).
        let search = path_env
            .map(OsStr::to_os_string)
            .or_else(|| default_path.as_ref().map(|(p, _)| p.clone()))
            .or_else(|| std::env::var_os("PATH"))
            .unwrap_or_default();
        std::env::split_paths(&search)
            .map(|p| p.join(program))
            .collect()
    };
    let mut found = None;
    for p in &candidates {
        let p = if p.extension().is_none() {
            p.with_extension("exe")
        } else {
            p.clone()
        };
        if p.is_file() {
            found = Some(p);
            break;
        }
    }
    if found.is_none() && program.extension().is_none() {
        'outer: for ext in ["cmd", "bat"] {
            for p in &candidates {
                let candidate = p.with_extension(ext);
                if candidate.is_file() {
                    found = Some(candidate);
                    break 'outer;
                }
            }
        }
    }
    if let Some(resolved) = found {
        if let Some((cur_path, key)) = default_path {
            let mut guard = EXEC_PATH_CACHE.lock().expect("exec path cache");
            if guard.0 != cur_path {
                guard.0 = cur_path;
                guard.1.clear();
            }
            if guard.1.len() >= 64 {
                guard.1.clear();
            }
            guard.1.insert(key, resolved.clone());
        }
        return Ok(resolved);
    }
    anyhow::bail!("Executable not found: {}", program.display())
}
