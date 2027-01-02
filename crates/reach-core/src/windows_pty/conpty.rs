use super::{
    Attributes, CreateProcessExArgs, Job, build_batch_command_line, create_process_ex,
    is_batch_file, pipe, process_cwd, quote, resolve_executable, resume_or_terminate,
    startup_info_ex, try_wait_handle, wide,
};
use anyhow::{Context, Result, ensure};
use portable_pty::{
    Child, ChildKiller, CommandBuilder, ExitStatus, MasterPty, PtyPair, PtySize, SlavePty,
};
use std::{
    ffi::OsString,
    fs::File,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, Mutex},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Console::*, Threading::*},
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
pub fn capabilities() -> crate::types::Backend {
    match API.as_ref() {
        Ok(api) => crate::types::Backend {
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
        Err(e) => crate::types::Backend {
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
    // SAFETY: `path` is a NUL-terminated UTF-16 string pointing to an existing DLL path,
    // and restricted search flags prevent DLL search-order hijacking.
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
    // The module stays loaded for the process lifetime on success; free it if any export is missing.
    let exports = (|| -> Result<(Create, Resize, Close)> {
        // SAFETY: `lib` is a valid non-null HMODULE returned by `LoadLibraryExW`, and each
        // symbol name is a static NUL-terminated C string.
        let create = unsafe { GetProcAddress(lib, c"ConptyCreatePseudoConsole".as_ptr() as _) }
            .context("ConptyCreatePseudoConsole export missing")?;
        let resize = unsafe { GetProcAddress(lib, c"ConptyResizePseudoConsole".as_ptr() as _) }
            .context("ConptyResizePseudoConsole export missing")?;
        let close = unsafe { GetProcAddress(lib, c"ConptyClosePseudoConsole".as_ptr() as _) }
            .context("ConptyClosePseudoConsole export missing")?;
        // SAFETY: Microsoft redistributable conpty.dll exports these exact `extern "system"`
        // ABI signatures matching Windows `Create/Resize/ClosePseudoConsole`; `lib` remains
        // loaded for the process lifetime when this closure returns `Ok`.
        Ok((
            unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Create>(create) },
            unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Resize>(resize) },
            unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Close>(close) },
        ))
    })();
    let (create, resize, close) = match exports {
        Ok(fns) => fns,
        Err(e) => {
            // SAFETY: `lib` is a valid HMODULE that failed export resolution and is not retained.
            unsafe { FreeLibrary(lib) };
            return Err(e);
        }
    };
    Ok(Api {
        create,
        resize,
        close,
        _library: lib as isize,
    })
}

struct Console(HPCON, &'static Api);
impl Drop for Console {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned HPCON created by `self.1.create` and closed exactly once
        // here; `Inner` field order guarantees `reader` and `writer` are already dropped.
        unsafe { (self.1.close)(self.0) };
    }
}
// Field order is load-bearing: `reader` and `writer` MUST drop before `console`
// (`ClosePseudoConsole`), otherwise closing the pseudo console can deadlock on live pipes.
struct Inner {
    reader: File,
    writer: Option<File>,
    console: Console,
    size: PtySize,
    job: Arc<Job>,
}
// HPCON is stored as an integer; all console mutation is serialized by Inner's Mutex.
struct Master(Arc<Mutex<Inner>>);
struct Slave(Arc<Mutex<Inner>>);
fn clamp_coord(size: PtySize) -> COORD {
    COORD {
        X: size.cols.clamp(1, i16::MAX as u16) as i16,
        Y: size.rows.clamp(1, i16::MAX as u16) as i16,
    }
}
const PSEUDOCONSOLE_RESIZE_QUIRK: u32 = 0x2;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const JOB_TERMINATE_GRACE: std::time::Duration = std::time::Duration::from_millis(400);

pub fn open_conpty_pair(
    size: PtySize,
    limits: &crate::types::ExecLimits,
) -> Result<(PtyPair, File)> {
    let job = Job::with_limits(limits)?;
    let (input, writer) = pipe()?;
    let (reader, output) = pipe()?;
    let mut pc = 0;
    let api = API.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
    let coord = clamp_coord(size);
    let input_handle = input.as_raw_handle() as _;
    let output_handle = output.as_raw_handle() as _;
    // SAFETY: `api.create` is a validated `CreatePseudoConsole` function pointer loaded
    // from kernel32; `input` and `output` are valid live pipe handles for this call;
    // `&mut pc` is a valid writable `HPCON` out-pointer.
    let mut result = unsafe {
        (api.create)(
            coord,
            input_handle,
            output_handle,
            PSEUDOCONSOLE_RESIZE_QUIRK,
            &mut pc,
        )
    };
    if result == E_INVALIDARG {
        pc = 0;
        // SAFETY: Same live handles and out-pointer as above; retry without resize quirk
        // on Windows builds that reject `PSEUDOCONSOLE_RESIZE_QUIRK` with `E_INVALIDARG`.
        result = unsafe { (api.create)(coord, input_handle, output_handle, 0, &mut pc) };
    }
    ensure!(
        result >= 0,
        "CreatePseudoConsole failed: HRESULT {result:#x}"
    );
    let console = Console(pc, api);
    drop(input);
    drop(output);
    let reader_clone = reader.try_clone()?;
    let inner = Arc::new(Mutex::new(Inner {
        reader,
        writer: Some(writer),
        console,
        size,
        job,
    }));
    Ok((
        PtyPair {
            master: Box::new(Master(inner.clone())),
            slave: Box::new(Slave(inner)),
        },
        reader_clone,
    ))
}
impl MasterPty for Master {
    fn resize(&self, size: PtySize) -> Result<()> {
        let mut inner = crate::util::lock_or_recover(&self.0);
        // SAFETY: `inner` holds the `Mutex` serializing all access to `inner.console.0`,
        // which remains a live `HPCON` until `Console::drop`, and `resize` is a valid
        // `ResizePseudoConsole` function pointer from kernel32.
        let result = unsafe { (inner.console.1.resize)(inner.console.0, clamp_coord(size)) };
        ensure!(
            result >= 0,
            "ResizePseudoConsole failed: HRESULT {result:#x}"
        );
        inner.size = size;
        Ok(())
    }
    fn get_size(&self) -> Result<PtySize> {
        Ok(crate::util::lock_or_recover(&self.0).size)
    }
    fn try_clone_reader(&self) -> Result<Box<dyn io::Read + Send>> {
        Ok(Box::new(
            crate::util::lock_or_recover(&self.0).reader.try_clone()?,
        ))
    }
    fn take_writer(&self) -> Result<Box<dyn io::Write + Send>> {
        Ok(Box::new(
            crate::util::lock_or_recover(&self.0)
                .writer
                .take()
                .context("PTY writer already taken")?,
        ))
    }
}
fn executable(cmd: &CommandBuilder) -> Result<PathBuf> {
    let program = Path::new(cmd.get_argv().first().context("Missing program")?);
    let cwd = cmd
        .get_cwd()
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    resolve_executable(program, &cwd, cmd.get_env("PATH"))
}
fn build_conpty_command_line(resolved: &Path, argv: &[OsString]) -> Result<(PathBuf, Vec<u16>)> {
    let (exe_path, mut command_line) = if is_batch_file(resolved) {
        build_batch_command_line(resolved, &argv[1..])?
    } else {
        let mut cl = Vec::new();
        quote(resolved.as_os_str(), &mut cl)?;
        for a in argv.iter().skip(1) {
            cl.push(32);
            quote(a, &mut cl)?;
        }
        (resolved.to_path_buf(), cl)
    };
    command_line.push(0);
    ensure!(
        command_line.len() <= 32767,
        "Terminal command line exceeds Windows limit"
    );
    Ok((exe_path, command_line))
}
fn build_env_block_from_pairs_with_defaults<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    inject_python_utf8: bool,
) -> Result<Vec<u16>> {
    let mut merged: std::collections::BTreeMap<String, (&'a str, &'a str)> =
        std::collections::BTreeMap::new();
    for (k, v) in pairs {
        // Skip inherited Windows cmd/conhost hidden pseudo-variables (`=C:`, `=ExitCode`).
        if k.starts_with('=') {
            continue;
        }
        ensure!(
            !k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0'),
            "Invalid environment variable"
        );
        merged.insert(k.to_uppercase(), (k, v));
    }
    if inject_python_utf8 {
        merged
            .entry("PYTHONUTF8".into())
            .or_insert(("PYTHONUTF8", "1"));
        merged
            .entry("PYTHONIOENCODING".into())
            .or_insert(("PYTHONIOENCODING", "utf-8"));
    }
    let mut block = Vec::new();
    if merged.is_empty() {
        block.push(0);
    } else {
        for (_, (k, v)) in merged {
            block.extend(OsString::from(format!("{k}={v}")).encode_wide());
            block.push(0);
        }
    }
    block.push(0);
    Ok(block)
}
#[cfg(test)]
fn build_env_block_from_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<Vec<u16>> {
    build_env_block_from_pairs_with_defaults(pairs, false)
}
fn build_conpty_env_block(cmd: &CommandBuilder) -> Result<Vec<u16>> {
    build_env_block_from_pairs_with_defaults(cmd.iter_full_env_as_str(), true)
}
impl SlavePty for Slave {
    fn spawn_command(&self, cmd: CommandBuilder) -> Result<Box<dyn Child + Send + Sync>> {
        let inner = crate::util::lock_or_recover(&self.0);
        let resolved = executable(&cmd)?;
        let (exe_path, mut command_line) = build_conpty_command_line(&resolved, cmd.get_argv())?;
        let exe = wide(exe_path.as_os_str())?;
        let cwd = cmd
            .get_cwd()
            .map(|p| wide(process_cwd(Path::new(p)).as_os_str()))
            .transpose()?;
        let block = build_conpty_env_block(&cmd)?;
        // Declare `jobs` before `attrs` so `jobs` outlives `DeleteProcThreadAttributeList`.
        let jobs = [inner.job.handle()];
        let mut attrs = Attributes::new(2)?;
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
        // MUST set `STARTF_USESTDHANDLES` with `INVALID_HANDLE_VALUE` so children spawned from a
        // headless/piped host (e.g. Scheduled Task or `cargo test`) do NOT inherit the parent's
        // redirected stdio pipes and instead bind stdin/stdout/stderr to the ConPTY pseudoconsole.
        let startup = startup_info_ex(&attrs, [INVALID_HANDLE_VALUE; 3]);
        // SAFETY: `exe`, `command_line`, `block`, and optional `cwd` are valid NUL-terminated
        // UTF-16 buffers that outlive the call; `attrs` references live `jobs` and `console.0`
        // handles inside `inner`.
        let info = unsafe {
            create_process_ex(CreateProcessExArgs {
                exe: exe.as_ptr(),
                command_line: command_line.as_mut_ptr(),
                inherit_handles: false,
                flags: EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                env_ptr: block.as_ptr(),
                cwd: cwd.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                startup: &startup,
            })?
        };
        // SAFETY: `info` holds freshly created owned process and thread handles from
        // `create_process_ex`, and the child was already assigned to `inner.job`.
        let process = unsafe { resume_or_terminate(info, &inner.job)? };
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
        self.job
            .terminate_and_wait(Some(&self.handle), JOB_TERMINATE_GRACE)
    }
    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(self.clone())
    }
}
impl Child for Process {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        try_wait_handle(&self.handle).map(|opt| opt.map(ExitStatus::with_exit_code))
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: `self.handle` is a valid owned process handle kept alive by `Arc<OwnedHandle>`.
        if unsafe { WaitForSingleObject(self.handle.as_raw_handle() as _, INFINITE) }
            != WAIT_OBJECT_0
        {
            return Err(io::Error::last_os_error());
        }
        let _ = self
            .job
            .terminate_and_wait(Some(&self.handle), JOB_TERMINATE_GRACE);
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

#[cfg(test)]
mod tests {
    use super::{build_env_block_from_pairs, build_env_block_from_pairs_with_defaults};

    #[test]
    fn conpty_env_block_injects_weak_python_utf8_defaults_without_overriding_caller() {
        let block = build_env_block_from_pairs_with_defaults([("FOO", "bar")], true)
            .expect("valid env block");
        let entries: Vec<String> = String::from_utf16(&block)
            .expect("valid utf16")
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        assert!(entries.contains(&"PYTHONUTF8=1".to_owned()), "{entries:?}");
        assert!(
            entries.contains(&"PYTHONIOENCODING=utf-8".to_owned()),
            "{entries:?}"
        );

        let custom = build_env_block_from_pairs_with_defaults(
            [("pythonutf8", "0"), ("PythonIoEncoding", "gbk")],
            true,
        )
        .expect("valid env block");
        let custom_entries: Vec<String> = String::from_utf16(&custom)
            .expect("valid utf16")
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        assert!(
            custom_entries.contains(&"pythonutf8=0".to_owned()),
            "{custom_entries:?}"
        );
        assert!(
            custom_entries.contains(&"PythonIoEncoding=gbk".to_owned()),
            "{custom_entries:?}"
        );
        assert!(!custom_entries.iter().any(|e| e == "PYTHONUTF8=1"));

        // Windows `=C:` / `=ExitCode` pseudo-env entries must be skipped cleanly instead of failing.
        let with_pseudo = build_env_block_from_pairs_with_defaults(
            [
                ("=G:", r"G:\Project"),
                ("=ExitCode", "00000000"),
                ("OK", "1"),
            ],
            true,
        )
        .expect("pseudo env vars skipped");
        let pseudo_entries: Vec<String> = String::from_utf16(&with_pseudo)
            .expect("valid utf16")
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        assert!(pseudo_entries.contains(&"OK=1".to_owned()));
        assert!(!pseudo_entries.iter().any(|e| e.starts_with('=')));
    }

    #[test]
    fn env_block_deduplicates_case_insensitively_keeping_last() {
        let block = build_env_block_from_pairs([
            ("Path", r"C:\old"),
            ("FOO", "1"),
            ("path", r"C:\new"),
            ("foo", "2"),
        ])
        .expect("valid env block");
        let entries: Vec<String> = String::from_utf16(&block)
            .expect("valid utf16")
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(entries, vec!["foo=2", r"path=C:\new"]);
    }
}
