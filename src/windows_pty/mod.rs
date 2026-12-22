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
pub use piped::{DetachedProcess, spawn_detached_with_stdio};

use anyhow::{Result, ensure};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io, mem,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf},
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
    pub(crate) fn with_limits(limits: &crate::types::ExecLimits) -> Result<Arc<Self>> {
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
            info.JobMemoryLimit = usize::try_from(mb)
                .unwrap_or(usize::MAX)
                .saturating_mul(1024 * 1024);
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

pub(super) fn startup_info_ex(attrs: &Attributes, stdio: [HANDLE; 3]) -> STARTUPINFOEXW {
    let mut startup: STARTUPINFOEXW = unsafe { mem::zeroed() };
    startup.StartupInfo.cb = mem::size_of_val(&startup) as _;
    startup.lpAttributeList = attrs.list;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdio[0];
    startup.StartupInfo.hStdOutput = stdio[1];
    startup.StartupInfo.hStdError = stdio[2];
    startup
}

pub(super) struct CreateProcessExArgs<'a> {
    pub(super) restricted_token: bool,
    pub(super) exe: *const u16,
    pub(super) command_line: *mut u16,
    pub(super) inherit_handles: bool,
    pub(super) flags: u32,
    pub(super) env_ptr: *const u16,
    pub(super) cwd: *const u16,
    pub(super) startup: &'a STARTUPINFOEXW,
}

pub(super) unsafe fn create_process_ex(
    args: CreateProcessExArgs<'_>,
) -> Result<PROCESS_INFORMATION> {
    let mut info: PROCESS_INFORMATION = unsafe { mem::zeroed() };
    let inherit = i32::from(args.inherit_handles);
    let create_err = if args.restricted_token {
        let token = create_restricted_primary_token()?;
        let created = unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle() as _,
                args.exe,
                args.command_line,
                ptr::null(),
                ptr::null(),
                inherit,
                args.flags,
                args.env_ptr as _,
                args.cwd,
                &args.startup.StartupInfo,
                &mut info,
            )
        };
        (created == 0).then(io::Error::last_os_error)
    } else {
        let created = unsafe {
            CreateProcessW(
                args.exe,
                args.command_line,
                ptr::null(),
                ptr::null(),
                inherit,
                args.flags,
                args.env_ptr as _,
                args.cwd,
                &args.startup.StartupInfo,
                &mut info,
            )
        };
        (created == 0).then(io::Error::last_os_error)
    };
    if let Some(err) = create_err {
        anyhow::bail!("CreateProcess: {err}");
    }
    Ok(info)
}

pub(super) unsafe fn resume_or_terminate(
    info: PROCESS_INFORMATION,
    job: &Job,
) -> Result<OwnedHandle> {
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
    // Job assignment was performed by CreateProcess. Only now release the main thread.
    if unsafe { ResumeThread(thread.as_raw_handle() as _) } == u32::MAX {
        let err = io::Error::last_os_error();
        let _ = job.terminate();
        return Err(err.into());
    }
    Ok(process)
}

pub(super) fn try_wait_handle(handle: &OwnedHandle) -> io::Result<Option<u32>> {
    match unsafe { WaitForSingleObject(handle.as_raw_handle() as _, 0) } {
        WAIT_TIMEOUT => Ok(None),
        WAIT_OBJECT_0 => {
            let mut code = 0u32;
            if unsafe { GetExitCodeProcess(handle.as_raw_handle() as _, &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(code))
        }
        _ => Err(io::Error::last_os_error()),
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

pub(super) fn is_batch_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
}

pub(super) fn resolve_system_cmd_exe() -> Result<PathBuf> {
    for var in ["SystemRoot", "windir"] {
        if let Some(sys_root) = std::env::var_os(var) {
            let candidate = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    anyhow::bail!("System cmd.exe not found under %SystemRoot%\\System32")
}

/// Safely quote and escape a single argument for `cmd.exe /d /s /c ""bat_path" ..."` per
/// Rust std CVE-2024-24576 rules: rejects `\0`, `\r`, `\n`; doubles `"` as `""` (with preceding
/// backslashes doubled); keeps `& | < > ( ) ^` strictly inside quotes so `%1`/`%*` forwarding
/// inside the batch file cannot expose them unquoted; and closes/reopens quotes around `^%` /
/// `^!` (doubling preceding backslashes) to suppress `%VAR%` / `!VAR!` expansion.
pub(super) fn quote_bat_arg(s: &OsStr, out: &mut Vec<u16>, force_quotes: bool) -> Result<()> {
    let w: Vec<u16> = s.encode_wide().collect();
    ensure!(
        !w.iter()
            .any(|&c| c == 0 || c == b'\r' as u16 || c == b'\n' as u16),
        "Batch argument contains forbidden NUL, CR, or LF character"
    );
    let needs_quoting = force_quotes
        || w.is_empty()
        || w.iter().any(|&c| {
            matches!(
                c,
                0x20 | 0x09 // space, tab
                    | 0x22 // "
                    | 0x26 // &
                    | 0x7c // |
                    | 0x3c // <
                    | 0x3e // >
                    | 0x28 // (
                    | 0x29 // )
                    | 0x5e // ^
                    | 0x25 // %
                    | 0x21 // !
                    | 0x3b // ;
                    | 0x2c // ,
                    | 0x3d // =
            )
        });
    if !needs_quoting {
        out.extend(w);
        return Ok(());
    }
    out.push(b'"' as u16);
    let mut slashes = 0usize;
    for c in w {
        match c {
            0x5c => slashes += 1, // \
            0x22 => {
                // Close & immediately reopen cmd.exe quote (`""`) so cmd.exe remains quoted while
                // MSVC CommandLineToArgvW decodes `""` inside quotes as a single literal `"`.
                out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
                out.push(b'"' as u16);
                out.push(b'"' as u16);
                slashes = 0;
            }
            0x25 | 0x21 => {
                // Close quote, caret-escape `%`/`!` outside quotes, then reopen quote so `cmd.exe`
                // cannot expand `%VAR%`/`!VAR!`. Double preceding backslashes so MSVC
                // `CommandLineToArgvW` does not treat the closing quote as escaped.
                // Shell operators `& | < > ( ) ^` deliberately stay inside quotes because the
                // outer `cmd.exe /c` strips `^`, which would leave them unquoted for `%1`/`%*`.
                out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
                slashes = 0;
                out.push(b'"' as u16);
                out.push(b'^' as u16);
                out.push(c);
                out.push(b'"' as u16);
            }
            _ => {
                out.extend(std::iter::repeat_n(b'\\' as u16, slashes));
                slashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
    Ok(())
}

/// Build a safe `cmd.exe /d /s /c ""bat_path" arg1 arg2"` command line for `.cmd`/`.bat` files.
/// Resolves `cmd.exe` strictly from system paths (never caller `PATH`), strips `\\?\` from
/// `batch_path`, and applies CVE-2024-24576 escaping to every argument.
pub(super) fn build_batch_command_line<S: AsRef<OsStr>>(
    batch_path: &Path,
    args: &[S],
) -> Result<(PathBuf, Vec<u16>)> {
    let cmd_exe = resolve_system_cmd_exe()?;
    let clean_batch = process_cwd(batch_path);
    let batch_wide: Vec<u16> = clean_batch.as_os_str().encode_wide().collect();
    ensure!(
        !batch_wide
            .iter()
            .any(|&c| { c == 0 || c == b'\r' as u16 || c == b'\n' as u16 || c == b'"' as u16 }),
        "Batch file path contains forbidden character"
    );
    let mut cl = Vec::new();
    quote(cmd_exe.as_os_str(), &mut cl)?;
    cl.extend(" /d /s /c \"".encode_utf16());
    quote_bat_arg(clean_batch.as_os_str(), &mut cl, true)?;
    for a in args {
        cl.push(b' ' as u16);
        quote_bat_arg(a.as_ref(), &mut cl, false)?;
    }
    cl.push(b'"' as u16);
    Ok((cmd_exe, cl))
}

fn normalize_slashes(path: &Path) -> PathBuf {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .map(|c| if c == b'/' as u16 { b'\\' as u16 } else { c })
        .collect();
    PathBuf::from(OsString::from_wide(&wide))
}

fn fold_dot_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn has_executable_ext(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        e.eq_ignore_ascii_case("exe")
            || e.eq_ignore_ascii_case("cmd")
            || e.eq_ignore_ascii_case("bat")
            || e.eq_ignore_ascii_case("com")
    })
}

fn append_ext(base: &Path, ext: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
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
    let clean_cwd = process_cwd(cwd);
    let norm_program = normalize_slashes(program);
    let comps: Vec<_> = norm_program.components().collect();
    let is_bare = !norm_program.is_absolute() && matches!(comps.as_slice(), [Component::Normal(_)]);
    let default_path = if is_bare && path_env.is_none() {
        let cur_path = std::env::var_os("PATH").unwrap_or_default();
        let key = norm_program.to_string_lossy().to_ascii_lowercase();
        let cached = {
            let guard = crate::util::lock_or_recover(&EXEC_PATH_CACHE);
            if guard.0 == cur_path {
                guard.1.get(&key).cloned()
            } else {
                None
            }
        };
        if let Some(hit) = cached
            && hit.is_file()
        {
            return Ok(hit);
        }
        Some((cur_path, key))
    } else {
        None
    };

    let candidates: Vec<PathBuf> = if !is_bare {
        let joined = if norm_program.is_absolute() {
            norm_program
        } else {
            clean_cwd.join(&norm_program)
        };
        vec![fold_dot_components(&joined)]
    } else {
        // Never prefer workspace cwd over PATH for bare executable names (prevents cwd hijacking).
        let search = path_env
            .map(OsStr::to_os_string)
            .or_else(|| default_path.as_ref().map(|(p, _)| p.clone()))
            .or_else(|| std::env::var_os("PATH"))
            .unwrap_or_default();
        std::env::split_paths(&search)
            .filter(|dir| !dir.as_os_str().is_empty() && dir.is_absolute())
            .map(|dir| dir.join(&norm_program))
            .collect()
    };

    let mut found = None;
    'outer: for p in &candidates {
        if has_executable_ext(p) {
            if p.is_file() {
                found = Some(p.clone());
                break 'outer;
            }
        } else {
            for ext in ["exe", "cmd", "bat", "com"] {
                let candidate = append_ext(p, ext);
                if candidate.is_file() {
                    found = Some(candidate);
                    break 'outer;
                }
            }
        }
    }

    if let Some(resolved) = found {
        if let Some((cur_path, key)) = default_path {
            let mut guard = crate::util::lock_or_recover(&EXEC_PATH_CACHE);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_bat_arg_rejects_cr_lf_nul_and_escapes_metachars() {
        let mut out = Vec::new();
        assert!(quote_bat_arg(OsStr::new("ok\n&calc"), &mut out, false).is_err());
        assert!(quote_bat_arg(OsStr::new("ok\r&calc"), &mut out, false).is_err());
        assert!(quote_bat_arg(OsStr::new("ok\0bad"), &mut out, false).is_err());

        out.clear();
        quote_bat_arg(OsStr::new("plain"), &mut out, false).unwrap();
        assert_eq!(String::from_utf16(&out).unwrap(), "plain");

        out.clear();
        quote_bat_arg(
            OsStr::new(r#"a"b&c|d<e>f(g)h^i%PATH%!X!\"#),
            &mut out,
            false,
        )
        .unwrap();
        let escaped = String::from_utf16(&out).unwrap();
        assert_eq!(escaped, r#""a""b&c|d<e>f(g)h^i"^%"PATH"^%""^!"X"^!"\\""#);

        // Backslash immediately before `%` must be doubled so it does not escape the closing `"`.
        out.clear();
        quote_bat_arg(OsStr::new(r"C:\dir\%OS%"), &mut out, false).unwrap();
        assert_eq!(String::from_utf16(&out).unwrap(), r#""C:\dir\\"^%"OS"^%"""#);
    }

    #[test]
    fn build_batch_command_line_uses_system_cmd_and_paired_quotes() {
        let dir = tempfile::tempdir().unwrap();
        let bat = dir.path().join("run.cmd");
        std::fs::write(&bat, "@echo off\r\necho %*\r\n").unwrap();
        let ext_bat = PathBuf::from(format!(r"\\?\{}", bat.display()));
        let (cmd_exe, cl) = build_batch_command_line(&ext_bat, &["hello", "a&b"]).unwrap();
        assert!(
            cmd_exe
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe"))
        );
        let cl_str = String::from_utf16(&cl).unwrap();
        assert!(cl_str.contains("/d /s /c \"\""));
        assert!(!cl_str.contains(r"\\?\"));
        assert!(cl_str.ends_with('"'));
    }

    #[test]
    fn resolve_executable_handles_dotted_names_relative_slashes_and_ignores_relative_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        let sub = dir.path().join("sub");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        let py = bin.join("python3.12.exe");
        std::fs::write(&py, b"").unwrap();
        let rel_tool = bin.join("tool.cmd");
        std::fs::write(&rel_tool, b"@echo off\r\n").unwrap();

        // Dotted versioned binary name must append .exe (not replace .12 with .exe).
        let path_env = OsString::from(format!(";.;relative_dir;{}", bin.display()));
        let resolved = resolve_executable(Path::new("python3.12"), &sub, Some(&path_env)).unwrap();
        assert_eq!(resolved, py);

        // Relative path with forward slashes and `..` from a `\\?\` cwd must resolve cleanly.
        let ext_sub = PathBuf::from(format!(r"\\?\{}", sub.display()));
        let resolved_rel = resolve_executable(Path::new("../bin/tool"), &ext_sub, None).unwrap();
        assert_eq!(resolved_rel, rel_tool);
    }
}
