// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::{
    Attributes, CreateProcessExArgs, Job, build_batch_command_line, create_process_ex,
    is_batch_file, pipe, process_cwd, quote, quote_bat_arg, resolve_executable,
    resolve_system_cmd_exe, resume_or_terminate, startup_info_ex, try_wait_handle, wide,
};
use anyhow::{Result, ensure};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, LazyLock},
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::Threading::*,
};
pub(crate) enum CommandLine<'a> {
    Args(&'a [&'a str]),
    Raw(&'a str),
}
pub(crate) struct PipedProcess {
    pub(crate) process: OwnedHandle,
    pub(crate) job: Arc<Job>,
    pub(crate) pid: u32,
    pub(crate) stdin: Option<File>,
    pub(crate) stdout: File,
    pub(crate) stderr: File,
}
pub(crate) fn is_process_alive(process: &OwnedHandle) -> bool {
    unsafe { WaitForSingleObject(process.as_raw_handle() as _, 0) == WAIT_TIMEOUT }
}
pub(crate) fn wait_process(process: &OwnedHandle) -> io::Result<Option<i32>> {
    if unsafe { WaitForSingleObject(process.as_raw_handle() as _, INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut code = 0u32;
    if unsafe { GetExitCodeProcess(process.as_raw_handle() as _, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(code as i32))
}
fn open_nul(access: u32) -> io::Result<File> {
    let nul: Vec<u16> = "\\\\.\\NUL\0".encode_utf16().collect();
    let handle = unsafe {
        CreateFileW(
            nul.as_ptr(),
            access,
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
pub(crate) fn set_inheritable(file: &File) -> io::Result<()> {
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

fn encode_env_block(merged: std::collections::BTreeMap<String, (OsString, OsString)>) -> Vec<u16> {
    let mut block = Vec::with_capacity(if merged.is_empty() { 2 } else { 4096 });
    if merged.is_empty() {
        block.push(0);
    } else {
        for (_, (k, v)) in merged {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
    }
    block.push(0);
    block
}

/// Cached UTF-16 Windows environment block with default `PYTHONUTF8=1`,
/// `PYTHONIOENCODING=utf-8`, and `PYTHONUNBUFFERED=1` injected on top of the current process
/// environment (avoids rebuilding on every default Shell call).
static DEFAULT_UTF8_ENV_BLOCK: LazyLock<Vec<u16>> = LazyLock::new(|| {
    let mut merged: std::collections::BTreeMap<String, (OsString, OsString)> =
        std::collections::BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        merged.insert(k.to_string_lossy().to_uppercase(), (k, v));
    }
    merged
        .entry("PYTHONUTF8".into())
        .or_insert_with(|| (OsString::from("PYTHONUTF8"), OsString::from("1")));
    merged
        .entry("PYTHONIOENCODING".into())
        .or_insert_with(|| (OsString::from("PYTHONIOENCODING"), OsString::from("utf-8")));
    merged
        .entry("PYTHONUNBUFFERED".into())
        .or_insert_with(|| (OsString::from("PYTHONUNBUFFERED"), OsString::from("1")));
    encode_env_block(merged)
});

enum EnvBlock {
    Inherit,
    Static(&'static [u16]),
    Owned(Vec<u16>),
}

impl EnvBlock {
    fn build(
        inherit_env: bool,
        inject_python_utf8: bool,
        extra_env: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        if inherit_env && extra_env.is_empty() {
            return Ok(if inject_python_utf8 {
                Self::Static(DEFAULT_UTF8_ENV_BLOCK.as_slice())
            } else {
                Self::Inherit
            });
        }
        let mut merged: std::collections::BTreeMap<String, (OsString, OsString)> =
            std::collections::BTreeMap::new();
        if inherit_env {
            for (k, v) in std::env::vars_os() {
                merged.insert(k.to_string_lossy().to_uppercase(), (k, v));
            }
            if inject_python_utf8 {
                merged
                    .entry("PYTHONUTF8".into())
                    .or_insert_with(|| (OsString::from("PYTHONUTF8"), OsString::from("1")));
                merged.entry("PYTHONIOENCODING".into()).or_insert_with(|| {
                    (OsString::from("PYTHONIOENCODING"), OsString::from("utf-8"))
                });
                merged
                    .entry("PYTHONUNBUFFERED".into())
                    .or_insert_with(|| (OsString::from("PYTHONUNBUFFERED"), OsString::from("1")));
            }
        }
        for (k, v) in extra_env {
            ensure!(
                !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0'),
                "Invalid environment variable"
            );
            merged.insert(k.to_uppercase(), (OsString::from(k), OsString::from(v)));
        }
        Ok(Self::Owned(encode_env_block(merged)))
    }

    fn as_ptr(&self) -> *const u16 {
        match self {
            Self::Inherit => ptr::null(),
            Self::Static(slice) => slice.as_ptr(),
            Self::Owned(vec) => vec.as_ptr(),
        }
    }
}

struct SpawnOptions<'a> {
    program: &'a str,
    args: CommandLine<'a>,
    cwd: &'a Path,
    extra_env: &'a std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    overlapped_stdin: bool,
    limits: &'a crate::types::ExecLimits,
    inherit_env: bool,
    inject_python_utf8: bool,
    detached: bool,
    extra_handles: &'a [HANDLE],
}

fn build_piped_command_line(
    resolved: &Path,
    args: CommandLine<'_>,
    custom_path: Option<&OsStr>,
) -> Result<(PathBuf, Vec<u16>)> {
    let (exe_path, mut command_line) = if is_batch_file(resolved) {
        if let CommandLine::Args(items) = args
            && let Some(shim) = super::node_shim::try_match_node_cmd_shim(resolved, custom_path)
        {
            let mut cl = Vec::new();
            quote(shim.node_exe.as_os_str(), &mut cl)?;
            for prefix in &shim.prefix_args {
                cl.push(32);
                quote(OsStr::new(prefix), &mut cl)?;
            }
            for a in items {
                cl.push(32);
                quote(OsStr::new(a), &mut cl)?;
            }
            (shim.node_exe, cl)
        } else {
            match args {
                CommandLine::Args(items) => build_batch_command_line(resolved, items)?,
                CommandLine::Raw(raw) => {
                    let w: Vec<u16> = OsStr::new(raw).encode_wide().collect();
                    ensure!(
                        !w.iter()
                            .any(|&c| c == 0 || c == b'\r' as u16 || c == b'\n' as u16),
                        "NUL, CR, or LF in batch arguments"
                    );
                    let cmd_exe = resolve_system_cmd_exe()?;
                    let clean_batch = process_cwd(resolved);
                    let mut cl = Vec::new();
                    quote(cmd_exe.as_os_str(), &mut cl)?;
                    cl.extend(" /d /s /c \"".encode_utf16());
                    quote_bat_arg(clean_batch.as_os_str(), &mut cl, true)?;
                    cl.push(b' ' as u16);
                    cl.extend(w);
                    cl.push(b'"' as u16);
                    (cmd_exe, cl)
                }
            }
        }
    } else {
        let mut cl = Vec::new();
        quote(resolved.as_os_str(), &mut cl)?;
        match args {
            CommandLine::Args(items) => {
                for a in items {
                    cl.push(32);
                    quote(OsStr::new(a), &mut cl)?;
                }
            }
            CommandLine::Raw(raw) => {
                let w: Vec<u16> = OsStr::new(raw).encode_wide().collect();
                ensure!(!w.contains(&0), "NUL in process arguments");
                cl.push(32);
                cl.extend(w);
            }
        }
        (resolved.to_path_buf(), cl)
    };
    command_line.push(0);
    ensure!(
        command_line.len() <= 32767,
        "Command line exceeds Windows 32767-character limit"
    );
    Ok((exe_path, command_line))
}

/// Spawn a hidden child process attached to a kill-on-close Job Object BEFORE its main
/// thread resumes, inheriting strictly the three stdio handles. No stdin handshake needed.
pub(crate) fn spawn_piped_in_job(
    program: &str,
    args: CommandLine<'_>,
    cwd: &Path,
    extra_env: &std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    limits: &crate::types::ExecLimits,
) -> Result<PipedProcess> {
    spawn_piped_in_job_inner(SpawnOptions {
        program,
        args,
        cwd,
        extra_env,
        keep_stdin,
        overlapped_stdin: true,
        limits,
        inherit_env: true,
        inject_python_utf8: true,
        detached: false,
        extra_handles: &[],
    })
}

/// Like `spawn_piped_in_job`, plus explicit extra inheritable handles (e.g. warm `pwsh` control pipes).
pub(crate) fn spawn_piped_in_job_extra(
    program: &str,
    args: CommandLine<'_>,
    cwd: &Path,
    extra_env: &std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    limits: &crate::types::ExecLimits,
    extra_handles: &[HANDLE],
) -> Result<PipedProcess> {
    spawn_piped_in_job_inner(SpawnOptions {
        program,
        args,
        cwd,
        extra_env,
        keep_stdin,
        overlapped_stdin: false,
        limits,
        inherit_env: true,
        inject_python_utf8: true,
        detached: false,
        extra_handles,
    })
}

/// Like `spawn_piped_in_job`, but starts with a clean environment containing only `env` and
/// `DETACHED_PROCESS` (no hidden `conhost.exe` attached to non-console pipe-only workers).
pub(crate) fn spawn_piped_in_job_clean(
    program: &str,
    args: CommandLine<'_>,
    cwd: &Path,
    env: &std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    limits: &crate::types::ExecLimits,
) -> Result<PipedProcess> {
    spawn_piped_in_job_inner(SpawnOptions {
        program,
        args,
        cwd,
        extra_env: env,
        keep_stdin,
        overlapped_stdin: false,
        limits,
        inherit_env: false,
        inject_python_utf8: false,
        detached: true,
        extra_handles: &[],
    })
}

pub(crate) struct IocpPipedProcess {
    pub(crate) process: OwnedHandle,
    pub(crate) job: Arc<Job>,
    pub(crate) pid: u32,
    pub(crate) stdin: Option<File>,
    pub(crate) stdout: OwnedHandle,
    pub(crate) stderr: OwnedHandle,
}

/// Spawn a hidden child process attached to a kill-on-close Job Object with single-instance
/// overlapped named pipes for stdout/stderr (for unified IOCP event-loop draining).
pub(crate) fn spawn_piped_in_job_iocp(
    program: &str,
    args: CommandLine<'_>,
    cwd: &Path,
    extra_env: &std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    limits: &crate::types::ExecLimits,
) -> Result<IocpPipedProcess> {
    let opts = SpawnOptions {
        program,
        args,
        cwd,
        extra_env,
        keep_stdin,
        overlapped_stdin: false,
        limits,
        inherit_env: true,
        inject_python_utf8: true,
        detached: false,
        extra_handles: &[],
    };
    let (stdout_read, stdout_write) = super::iocp::create_overlapped_pipe_pair()?;
    let (stderr_read, stderr_write) = super::iocp::create_overlapped_pipe_pair()?;
    let (process, job, pid, stdin) = spawn_with_stdio(opts, stdout_write, stderr_write)?;
    Ok(IocpPipedProcess {
        process,
        job,
        pid,
        stdin,
        stdout: stdout_read,
        stderr: stderr_read,
    })
}

fn spawn_piped_in_job_inner(opts: SpawnOptions<'_>) -> Result<PipedProcess> {
    let (stdout_read, stdout_write) = pipe()?;
    let (stderr_read, stderr_write) = pipe()?;
    let (process, job, pid, stdin) = spawn_with_stdio(opts, stdout_write, stderr_write)?;
    Ok(PipedProcess {
        process,
        job,
        pid,
        stdin,
        stdout: stdout_read,
        stderr: stderr_read,
    })
}

fn spawn_with_stdio(
    opts: SpawnOptions<'_>,
    stdout_write: File,
    stderr_write: File,
) -> Result<(OwnedHandle, Arc<Job>, u32, Option<File>)> {
    // Match final child PATH semantics (BTreeMap iteration overwrites earlier case-variants).
    let custom_path = opts
        .extra_env
        .iter()
        .rfind(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| OsStr::new(v.as_str()));
    let resolved = resolve_executable(Path::new(opts.program), opts.cwd, custom_path)?;
    let (exe_path, mut command_line) = build_piped_command_line(&resolved, opts.args, custom_path)?;
    let exe_wide = wide(exe_path.as_os_str())?;
    let clean_cwd = process_cwd(opts.cwd);
    let cwd_wide = wide(clean_cwd.as_os_str())?;
    let env_block = EnvBlock::build(opts.inherit_env, opts.inject_python_utf8, opts.extra_env)?;
    let env_ptr = env_block.as_ptr();
    let (stdin_child, stdin_parent) = if opts.keep_stdin {
        let (r, w) = if opts.overlapped_stdin {
            super::iocp::create_overlapped_stdin_pipe_pair()?
        } else {
            pipe()?
        };
        (r, Some(w))
    } else {
        (open_nul(GENERIC_READ)?, None)
    };
    set_inheritable(&stdin_child)?;
    set_inheritable(&stdout_write)?;
    set_inheritable(&stderr_write)?;
    let job = Job::with_limits(opts.limits)?;
    // Declare `jobs` and `inherited` before `attrs` so both outlive `DeleteProcThreadAttributeList`.
    let jobs = [job.handle()];
    let mut inherited = Vec::with_capacity(3 + opts.extra_handles.len());
    inherited.push(stdin_child.as_raw_handle() as HANDLE);
    inherited.push(stdout_write.as_raw_handle() as HANDLE);
    inherited.push(stderr_write.as_raw_handle() as HANDLE);
    inherited.extend_from_slice(opts.extra_handles);
    let mut attrs = Attributes::new(2)?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_JOB_LIST,
        jobs.as_ptr() as _,
        mem::size_of_val(&jobs),
    )?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited.as_ptr() as _,
        inherited.len() * mem::size_of::<HANDLE>(),
    )?;
    let startup = startup_info_ex(&attrs, [inherited[0], inherited[1], inherited[2]]);
    // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Win32; use DETACHED_PROCESS
    // for pure-pipe worker processes so Windows does not spawn a hidden conhost.exe per worker.
    let console_flag = if opts.detached {
        DETACHED_PROCESS
    } else {
        CREATE_NO_WINDOW
    };
    let mut flags = EXTENDED_STARTUPINFO_PRESENT | console_flag | CREATE_SUSPENDED;
    if !env_ptr.is_null() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    let info = unsafe {
        create_process_ex(CreateProcessExArgs {
            exe: exe_wide.as_ptr(),
            command_line: command_line.as_mut_ptr(),
            inherit_handles: true,
            flags,
            env_ptr,
            cwd: cwd_wide.as_ptr(),
            startup: &startup,
        })?
    };
    let _ = env_block;
    drop(stdin_child);
    drop(stdout_write);
    drop(stderr_write);
    let process = unsafe { resume_or_terminate(info, &job)? };
    Ok((process, job, info.dwProcessId, stdin_parent))
}

pub struct DetachedProcess {
    process: OwnedHandle,
    pid: u32,
}

impl DetachedProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Non-blocking exit check: returns `Ok(None)` while running, or `Ok(Some(exit_code))` once exited.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        try_wait_handle(&self.process)
    }
}

/// Spawn a detached background daemon on Windows using `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
/// so ONLY `[NUL, stdout_file, stderr_file]` are inherited by the child process.
/// Parent stdio pipe handles (e.g. `2>&1` or `subprocess.Popen(..., stdout=PIPE, stderr=STDOUT)`)
/// are never leaked into the daemon, and the daemon is NOT attached to a parent Job Object.
pub fn spawn_detached_with_stdio<S: AsRef<OsStr>>(
    exe: &Path,
    args: &[S],
    stdout_file: File,
    stderr_file: File,
) -> Result<DetachedProcess> {
    let exe_wide = wide(exe.as_os_str())?;
    let mut command_line = Vec::new();
    quote(exe.as_os_str(), &mut command_line)?;
    for arg in args {
        command_line.push(b' ' as u16);
        quote(arg.as_ref(), &mut command_line)?;
    }
    command_line.push(0);
    ensure!(
        command_line.len() <= 32767,
        "Windows command line exceeds 32767 UTF-16 code units"
    );

    let stdin_child = open_nul(GENERIC_READ)?;
    set_inheritable(&stdin_child)?;
    set_inheritable(&stdout_file)?;
    set_inheritable(&stderr_file)?;

    let inherited: [HANDLE; 3] = [
        stdin_child.as_raw_handle() as HANDLE,
        stdout_file.as_raw_handle() as HANDLE,
        stderr_file.as_raw_handle() as HANDLE,
    ];
    let mut attrs = Attributes::new(1)?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited.as_ptr() as _,
        mem::size_of_val(&inherited),
    )?;

    let startup = startup_info_ex(&attrs, inherited);

    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    let mut info: PROCESS_INFORMATION = unsafe { mem::zeroed() };
    let base_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT;
    let mut spawned = unsafe {
        CreateProcessW(
            exe_wide.as_ptr(),
            command_line.as_mut_ptr(),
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
    if spawned == 0 && io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        // Parent Job Object disallows breakaway; fall back cleanly without CREATE_BREAKAWAY_FROM_JOB.
        let mut retry_cmd = command_line.clone();
        spawned = unsafe {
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
    if spawned == 0 {
        anyhow::bail!("CreateProcessW: {}", io::Error::last_os_error());
    }
    drop(stdin_child);
    drop(stdout_file);
    drop(stderr_file);
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    let _thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
    Ok(DetachedProcess {
        process,
        pid: info.dwProcessId,
    })
}
