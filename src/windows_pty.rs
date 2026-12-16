//! Native ConPTY backend. The child joins its kill-on-close job during
//! CreateProcess, before any user code executes. No post-spawn ownership race.
#![cfg(windows)]
use anyhow::{Context, Result, ensure};
use portable_pty::{
    Child, ChildKiller, CommandBuilder, ExitStatus, MasterPty, PtyPair, PtySize, PtySystem,
    SlavePty,
};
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
    sync::{Arc, Mutex},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_QUERY,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
    System::{Console::*, JobObjects::*, Pipes::CreatePipe, Threading::*},
};

type Create = unsafe extern "system" fn(COORD, HANDLE, HANDLE, u32, *mut HPCON) -> i32;
type Resize = unsafe extern "system" fn(HPCON, COORD) -> i32;
type Close = unsafe extern "system" fn(HPCON);
struct Api {
    create: Create,
    resize: Resize,
    close: Close,
    _library: isize,
}
static API: std::sync::LazyLock<std::result::Result<Api, String>> =
    std::sync::LazyLock::new(|| load_api().map_err(|e| e.to_string()));
pub fn capabilities() -> crate::terminal::Backend {
    match API.as_ref() {
        Ok(api) => crate::terminal::Backend {
            implementation: if api._library == 0 {
                "windows_system_conpty"
            } else {
                "microsoft_redistributable_conpty"
            }
            .into(),
            available: true,
            alternate_screen: api._library != 0,
            process_tree_owned_before_start: true,
            error: None,
        },
        Err(e) => crate::terminal::Backend {
            implementation: "windows_conpty".into(),
            available: false,
            alternate_screen: false,
            process_tree_owned_before_start: true,
            error: Some(e.clone()),
        },
    }
}
fn load_api() -> Result<Api> {
    use windows_sys::Win32::System::LibraryLoader::*;
    let exe_dir = std::env::current_exe()?
        .parent()
        .context("Missing executable directory")?
        .to_path_buf();
    let path = {
        let primary = exe_dir.join("conpty.dll");
        #[cfg(test)]
        {
            if primary.exists() {
                primary
            } else {
                // Cargo 1.100+ places unit-test binaries under target/<profile>/build/<pkg>/<hash>/out/
                // while prepare-windows-runtime.ps1 stages ConPTY in target/<profile>/deps/.
                exe_dir
                    .ancestors()
                    .map(|a| a.join("deps").join("conpty.dll"))
                    .find(|c| c.exists())
                    .unwrap_or(primary)
            }
        }
        #[cfg(not(test))]
        {
            primary
        }
    };
    if !path.exists() {
        return Ok(Api {
            create: CreatePseudoConsole,
            resize: ResizePseudoConsole,
            close: ClosePseudoConsole,
            _library: 0,
        });
    }
    let path = wide(path.as_os_str())?;
    let lib = unsafe {
        LoadLibraryExW(
            path.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    };
    ensure!(
        !lib.is_null(),
        "Bundled ConPTY could not load: {}",
        io::Error::last_os_error()
    );
    // The module stays loaded for the process lifetime, keeping every function pointer valid.
    let create = unsafe { GetProcAddress(lib, c"ConptyCreatePseudoConsole".as_ptr() as _) }
        .context("ConptyCreatePseudoConsole export missing")?;
    let resize = unsafe { GetProcAddress(lib, c"ConptyResizePseudoConsole".as_ptr() as _) }
        .context("ConptyResizePseudoConsole export missing")?;
    let close = unsafe { GetProcAddress(lib, c"ConptyClosePseudoConsole".as_ptr() as _) }
        .context("ConptyClosePseudoConsole export missing")?;
    Ok(Api {
        create: unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Create>(create) },
        resize: unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Resize>(resize) },
        close: unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Close>(close) },
        _library: lib as isize,
    })
}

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
fn create_restricted_primary_token() -> Result<OwnedHandle> {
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
struct Console(HPCON, &'static Api);
impl Drop for Console {
    fn drop(&mut self) {
        unsafe { (self.1.close)(self.0) };
    }
}
struct Inner {
    console: Console,
    reader: File,
    writer: Option<File>,
    size: PtySize,
    job: Arc<Job>,
    restricted_token: bool,
}
// HPCON is stored as an integer; all console mutation is serialized by Inner's Mutex.
struct Master(Arc<Mutex<Inner>>);
struct Slave(Arc<Mutex<Inner>>);
pub struct System {
    pub limits: crate::config::ExecLimits,
}
fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        (
            File::from_raw_handle(read as _),
            File::from_raw_handle(write as _),
        )
    })
}
impl PtySystem for System {
    fn openpty(&self, size: PtySize) -> Result<PtyPair> {
        let (input, writer) = pipe()?;
        let (reader, output) = pipe()?;
        let mut pc = 0;
        let api = API.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        let result = unsafe {
            (api.create)(
                COORD {
                    X: size.cols as i16,
                    Y: size.rows as i16,
                },
                input.as_raw_handle() as _,
                output.as_raw_handle() as _,
                0,
                &mut pc,
            )
        };
        ensure!(
            result >= 0,
            "CreatePseudoConsole failed: HRESULT {result:#x}"
        );
        let console = Console(pc, api);
        let job = Job::with_limits(&self.limits)?;
        drop(input);
        drop(output);
        let inner = Arc::new(Mutex::new(Inner {
            console,
            reader,
            writer: Some(writer),
            size,
            job,
            restricted_token: self.limits.restricted_token,
        }));
        Ok(PtyPair {
            master: Box::new(Master(inner.clone())),
            slave: Box::new(Slave(inner)),
        })
    }
}
impl MasterPty for Master {
    fn resize(&self, size: PtySize) -> Result<()> {
        let mut inner = self.0.lock().expect("ConPTY");
        let result = unsafe {
            (inner.console.1.resize)(
                inner.console.0,
                COORD {
                    X: size.cols as i16,
                    Y: size.rows as i16,
                },
            )
        };
        ensure!(
            result >= 0,
            "ResizePseudoConsole failed: HRESULT {result:#x}"
        );
        inner.size = size;
        Ok(())
    }
    fn get_size(&self) -> Result<PtySize> {
        Ok(self.0.lock().expect("ConPTY").size)
    }
    fn try_clone_reader(&self) -> Result<Box<dyn io::Read + Send>> {
        Ok(Box::new(self.0.lock().expect("ConPTY").reader.try_clone()?))
    }
    fn take_writer(&self) -> Result<Box<dyn io::Write + Send>> {
        Ok(Box::new(
            self.0
                .lock()
                .expect("ConPTY")
                .writer
                .take()
                .context("PTY writer already taken")?,
        ))
    }
}
struct Attributes {
    storage: Vec<u128>,
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn new(count: u32) -> Result<Self> {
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
    fn set(&mut self, key: u32, value: *const std::ffi::c_void, len: usize) -> Result<()> {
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

fn process_cwd(cwd: &Path) -> PathBuf {
    let s = cwd.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\")
        && !rest.starts_with("UNC\\")
        && rest.len() < 248
    {
        return PathBuf::from(rest);
    }
    cwd.to_path_buf()
}
fn wide(s: &OsStr) -> Result<Vec<u16>> {
    let mut w: Vec<_> = s.encode_wide().collect();
    ensure!(!w.contains(&0), "NUL in process arguments");
    w.push(0);
    Ok(w)
}
fn quote(s: &OsStr, out: &mut Vec<u16>) -> Result<()> {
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
pub(crate) fn resolve_executable(
    program: &Path,
    cwd: &Path,
    path_env: Option<&OsStr>,
) -> Result<PathBuf> {
    let candidates: Vec<PathBuf> = if program.is_absolute() || program.components().count() > 1 {
        vec![cwd.join(program)]
    } else {
        // Never prefer workspace cwd over PATH for bare executable names (prevents cwd hijacking).
        let search = path_env
            .map(OsStr::to_os_string)
            .or_else(|| std::env::var_os("PATH"))
            .unwrap_or_default();
        std::env::split_paths(&search)
            .map(|p| p.join(program))
            .collect()
    };
    for p in &candidates {
        let p = if p.extension().is_none() {
            p.with_extension("exe")
        } else {
            p.clone()
        };
        if p.is_file() {
            return Ok(p);
        }
    }
    if program.extension().is_none() {
        for ext in ["cmd", "bat"] {
            for p in &candidates {
                let candidate = p.with_extension(ext);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    anyhow::bail!("Executable not found: {}", program.display())
}
fn executable(cmd: &CommandBuilder) -> Result<PathBuf> {
    let program = Path::new(cmd.get_argv().first().context("Missing program")?);
    let cwd = cmd
        .get_cwd()
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    resolve_executable(program, &cwd, cmd.get_env("PATH"))
}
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
/// Spawn a hidden child process attached to a kill-on-close Job Object BEFORE its main
/// thread resumes, inheriting strictly the three stdio handles. No stdin handshake needed.
pub(crate) fn spawn_piped_in_job(
    program: &str,
    args: CommandLine<'_>,
    cwd: &Path,
    extra_env: &std::collections::BTreeMap<String, String>,
    keep_stdin: bool,
    limits: &crate::config::ExecLimits,
) -> Result<PipedProcess> {
    let custom_path = extra_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| OsStr::new(v.as_str()));
    let resolved = resolve_executable(Path::new(program), cwd, custom_path)?;
    let is_batch = resolved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    let (exe_path, mut command_line) = if is_batch {
        let cmd_exe = resolve_executable(Path::new("cmd.exe"), cwd, custom_path)?;
        let mut cl = Vec::new();
        quote(cmd_exe.as_os_str(), &mut cl)?;
        for tok in ["/d", "/c"] {
            cl.push(32);
            cl.extend(tok.encode_utf16());
        }
        cl.push(32);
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
        (cmd_exe, cl)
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
        (resolved, cl)
    };
    command_line.push(0);
    ensure!(
        command_line.len() <= 32767,
        "Command line exceeds Windows 32767-character limit"
    );
    let exe_wide = wide(exe_path.as_os_str())?;
    let clean_cwd = process_cwd(cwd);
    let cwd_wide = wide(clean_cwd.as_os_str())?;
    let env_block = if extra_env.is_empty() {
        None
    } else {
        let mut merged: std::collections::BTreeMap<String, (OsString, OsString)> =
            std::collections::BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            merged.insert(k.to_string_lossy().to_uppercase(), (k, v));
        }
        for (k, v) in extra_env {
            ensure!(
                !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0'),
                "Invalid environment variable"
            );
            merged.insert(k.to_uppercase(), (OsString::from(k), OsString::from(v)));
        }
        let mut block = Vec::new();
        for (_, (k, v)) in merged {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        block.push(0);
        Some(block)
    };
    let (stdin_child, stdin_parent) = if keep_stdin {
        let (r, w) = pipe()?;
        (r, Some(w))
    } else {
        (open_nul_read()?, None)
    };
    let (stdout_read, stdout_write) = pipe()?;
    let (stderr_read, stderr_write) = pipe()?;
    set_inheritable(&stdin_child)?;
    set_inheritable(&stdout_write)?;
    set_inheritable(&stderr_write)?;
    let job = Job::with_limits(limits)?;
    let jobs = [job.handle()];
    let inherited = [
        stdin_child.as_raw_handle() as HANDLE,
        stdout_write.as_raw_handle() as HANDLE,
        stderr_write.as_raw_handle() as HANDLE,
    ];
    let mut attrs = Attributes::new(2)?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_JOB_LIST,
        jobs.as_ptr() as _,
        mem::size_of_val(&jobs),
    )?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        inherited.as_ptr() as _,
        mem::size_of_val(&inherited),
    )?;
    let mut startup: STARTUPINFOEXW = unsafe { mem::zeroed() };
    startup.StartupInfo.cb = mem::size_of_val(&startup) as _;
    startup.lpAttributeList = attrs.list;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    startup.StartupInfo.hStdError = inherited[2];
    let mut info: PROCESS_INFORMATION = unsafe { mem::zeroed() };
    let mut flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED;
    if env_block.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    let spawned = if limits.restricted_token {
        let token = create_restricted_primary_token()?;
        unsafe {
            CreateProcessAsUserW(
                token.as_raw_handle() as _,
                exe_wide.as_ptr(),
                command_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                flags,
                env_block.as_ref().map_or(ptr::null(), |b| b.as_ptr() as _),
                cwd_wide.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        }
    } else {
        unsafe {
            CreateProcessW(
                exe_wide.as_ptr(),
                command_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                flags,
                env_block.as_ref().map_or(ptr::null(), |b| b.as_ptr() as _),
                cwd_wide.as_ptr(),
                &startup.StartupInfo,
                &mut info,
            )
        }
    };
    ensure!(
        spawned != 0,
        "CreateProcess: {}",
        io::Error::last_os_error()
    );
    drop(stdin_child);
    drop(stdout_write);
    drop(stderr_write);
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
    if unsafe { ResumeThread(thread.as_raw_handle() as _) } == u32::MAX {
        let _ = job.terminate();
        return Err(io::Error::last_os_error().into());
    }
    Ok(PipedProcess {
        process,
        job,
        pid: info.dwProcessId,
        stdin: stdin_parent,
        stdout: stdout_read,
        stderr: stderr_read,
    })
}
impl SlavePty for Slave {
    fn spawn_command(&self, cmd: CommandBuilder) -> Result<Box<dyn Child + Send + Sync>> {
        let inner = self.0.lock().expect("ConPTY");
        let exe = executable(&cmd)?;
        let mut command_line = Vec::new();
        quote(exe.as_os_str(), &mut command_line)?;
        for a in cmd.get_argv().iter().skip(1) {
            command_line.push(32);
            quote(a, &mut command_line)?;
        }
        command_line.push(0);
        ensure!(
            command_line.len() <= 32767,
            "Terminal command line exceeds Windows limit"
        );
        let exe = wide(exe.as_os_str())?;
        let cwd = cmd
            .get_cwd()
            .map(|p| wide(process_cwd(Path::new(p)).as_os_str()))
            .transpose()?;
        let mut env: Vec<_> = cmd.iter_full_env_as_str().collect();
        env.sort_by_key(|(k, _)| k.to_uppercase());
        let mut block = Vec::new();
        for (k, v) in env {
            block.extend(OsString::from(format!("{k}={v}")).encode_wide());
            block.push(0);
        }
        block.push(0);
        let mut attrs = Attributes::new(2)?;
        let jobs = [inner.job.handle()];
        attrs.set(
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            inner.console.0 as _,
            mem::size_of::<HPCON>(),
        )?;
        attrs.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            jobs.as_ptr() as _,
            mem::size_of_val(&jobs),
        )?;
        let mut startup: STARTUPINFOEXW = unsafe { mem::zeroed() };
        startup.StartupInfo.cb = mem::size_of_val(&startup) as _;
        startup.lpAttributeList = attrs.list;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
        let mut info: PROCESS_INFORMATION = unsafe { mem::zeroed() };
        let created = if inner.restricted_token {
            let token = create_restricted_primary_token()?;
            unsafe {
                CreateProcessAsUserW(
                    token.as_raw_handle() as _,
                    exe.as_ptr(),
                    command_line.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                    block.as_ptr() as _,
                    cwd.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &startup.StartupInfo,
                    &mut info,
                )
            }
        } else {
            unsafe {
                CreateProcessW(
                    exe.as_ptr(),
                    command_line.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    0,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                    block.as_ptr() as _,
                    cwd.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                    &startup.StartupInfo,
                    &mut info,
                )
            }
        };
        ensure!(
            created != 0,
            "CreateProcess: {}",
            io::Error::last_os_error()
        );
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as _) };
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as _) };
        // Job assignment was performed by CreateProcess. Only now release the main thread.
        if unsafe { ResumeThread(thread.as_raw_handle() as _) } == u32::MAX {
            let _ = inner.job.terminate();
            return Err(io::Error::last_os_error().into());
        }
        Ok(Box::new(Process {
            handle: Arc::new(process),
            job: inner.job.clone(),
            pid: info.dwProcessId,
        }))
    }
}
#[derive(Debug, Clone)]
struct Process {
    handle: Arc<OwnedHandle>,
    job: Arc<Job>,
    pid: u32,
}
impl ChildKiller for Process {
    fn kill(&mut self) -> io::Result<()> {
        self.job.terminate()
    }
    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(self.clone())
    }
}
impl Child for Process {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle() as _, 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(self.handle.as_raw_handle() as _, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::with_exit_code(code)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        if unsafe { WaitForSingleObject(self.handle.as_raw_handle() as _, INFINITE) }
            != WAIT_OBJECT_0
        {
            return Err(io::Error::last_os_error());
        }
        let _ = self.job.terminate();
        self.try_wait()?
            .ok_or_else(|| io::Error::other("Process did not exit"))
    }
    fn process_id(&self) -> Option<u32> {
        Some(self.pid)
    }
    fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
        Some(self.handle.as_raw_handle())
    }
}
