// Adapted in part from QwinkleTee/fastsh (src/runner_win.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
//! Unified Windows IOCP loop for `sh`: Job Object events, overlapped named-pipe
//! stdout/stderr reads, and an abort event on one IOCP with 150ms orphan-pipe cutoff.

use std::time::{Duration, Instant};

const LEFT_OPEN_GRACE: Duration = Duration::from_millis(150);
const LEFT_OPEN_LIMIT: Duration = Duration::from_secs(2);
const JOB_EXIT_GRACE: Duration = Duration::from_millis(30);
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(200);

#[cfg(windows)]
const IOCP_KEY_STDOUT: usize = 1;
#[cfg(windows)]
const IOCP_KEY_STDERR: usize = 2;
#[cfg(windows)]
const IOCP_KEY_JOB: usize = 3;
#[cfg(windows)]
const IOCP_KEY_ABORT: usize = 4;

/// Returns `true` for Windows console host helpers ignored during tree-exit checks.
fn is_ignored_helper_process(exe_name: &str) -> bool {
    let base = exe_name.rsplit(['\\', '/']).next().unwrap_or(exe_name);
    base.eq_ignore_ascii_case("conhost.exe") || base.eq_ignore_ascii_case("openconsole.exe")
}

/// Formats a unique high-entropy named-pipe path to prevent local name squatting.
fn format_pipe_name(pid: u32, entropy: &[u8; 16]) -> String {
    format!(r"\\.\pipe\reach-iocp-{pid}-{}", hex::encode(entropy))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IocpDecision {
    Wait(Duration),
    TerminateJob,
    CancelAndFinish,
    Done,
}

/// Pure-Rust state machine for root exit, job termination, and orphan-pipe draining.
#[derive(Debug, Clone)]
struct DrainState {
    stdout_eof: bool,
    stderr_eof: bool,
    root_exited_at: Option<Instant>,
    job_zero_at: Option<Instant>,
    last_output_at: Instant,
    job_terminated: bool,
    aborted: bool,
    #[cfg(windows)]
    timed_out: bool,
}

impl DrainState {
    fn new(started_at: Instant) -> Self {
        Self {
            stdout_eof: false,
            stderr_eof: false,
            root_exited_at: None,
            job_zero_at: None,
            last_output_at: started_at,
            job_terminated: false,
            aborted: false,
            #[cfg(windows)]
            timed_out: false,
        }
    }
    fn on_root_exited(&mut self, now: Instant) {
        self.root_exited_at.get_or_insert(now);
    }
    fn on_job_zero(&mut self, now: Instant) {
        if self.job_zero_at.is_none() {
            self.job_zero_at = Some(now);
            self.last_output_at = self.last_output_at.max(now);
        }
    }
    fn on_stdout_eof(&mut self) {
        self.stdout_eof = true;
    }
    fn on_stderr_eof(&mut self) {
        self.stderr_eof = true;
    }
    fn on_pipe_bytes(&mut self, now: Instant) {
        self.last_output_at = self.last_output_at.max(now);
    }
    fn on_abort(&mut self) {
        self.aborted = true;
    }
    fn on_job_terminated(&mut self) {
        self.job_terminated = true;
    }
    fn next_action(&self, now: Instant, timeout_at: Option<Instant>) -> IocpDecision {
        let pipes_done = self.stdout_eof && self.stderr_eof;
        if pipes_done && (self.job_zero_at.is_some() || self.root_exited_at.is_some()) {
            return IocpDecision::Done;
        }
        if self.aborted || timeout_at.is_some_and(|d| now >= d) {
            return if !self.job_terminated {
                IocpDecision::TerminateJob
            } else if pipes_done {
                IocpDecision::Done
            } else {
                IocpDecision::CancelAndFinish
            };
        }
        if let Some(zero_at) = self.job_zero_at {
            let idle = now.saturating_duration_since(self.last_output_at);
            let open = now.saturating_duration_since(zero_at);
            if idle >= LEFT_OPEN_GRACE || open >= LEFT_OPEN_LIMIT {
                return IocpDecision::CancelAndFinish;
            }
            let wait = LEFT_OPEN_GRACE
                .saturating_sub(idle)
                .min(LEFT_OPEN_LIMIT.saturating_sub(open));
            return IocpDecision::Wait(cap_to_deadline(wait, now, timeout_at));
        }
        if let Some(exit_at) = self.root_exited_at {
            let since = now.saturating_duration_since(exit_at);
            if !self.job_terminated && since >= JOB_EXIT_GRACE {
                return IocpDecision::TerminateJob;
            }
            let wait = if !self.job_terminated {
                JOB_EXIT_GRACE.saturating_sub(since)
            } else {
                JOB_POLL_INTERVAL
            };
            return IocpDecision::Wait(cap_to_deadline(wait, now, timeout_at));
        }
        IocpDecision::Wait(cap_to_deadline(JOB_POLL_INTERVAL, now, timeout_at))
    }
}

fn cap_to_deadline(wait: Duration, now: Instant, timeout_at: Option<Instant>) -> Duration {
    timeout_at.map_or(wait, |d| wait.min(d.saturating_duration_since(now)))
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use std::{fs::File, io, mem, ptr, sync::Arc};
    use windows_sys::Win32::Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile,
    };
    use windows_sys::Win32::System::IO::{
        CancelIoEx, CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus,
        OVERLAPPED, PostQueuedCompletionStatus,
    };
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectAssociateCompletionPortInformation,
        JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW, RegisterWaitForSingleObject, ResetEvent, SetEvent,
        UnregisterWaitEx, WT_EXECUTEONLYONCE, WaitForSingleObject,
    };

    const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
    const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
    const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;
    const CANCEL_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
    const ROOT_EXIT_WAIT_MS: u32 = 1_000;
    const PIPE_BUF: u32 = 64 * 1024;
    const CHUNK_SZ: usize = 16 * 1024;

    /// Manual-reset Win32 event waking the IOCP loop immediately on cancellation.
    #[derive(Clone)]
    pub(crate) struct AbortSignal(Arc<OwnedHandle>);
    impl AbortSignal {
        pub(crate) fn new() -> io::Result<Self> {
            let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(Arc::new(unsafe {
                OwnedHandle::from_raw_handle(h as _)
            })))
        }
        pub(crate) fn trigger(&self) {
            unsafe {
                let _ = SetEvent(self.0.as_raw_handle() as HANDLE);
            }
        }
        fn raw(&self) -> HANDLE {
            self.0.as_raw_handle() as HANDLE
        }
    }

    struct AbortCtx {
        iocp: HANDLE,
    }
    unsafe extern "system" fn abort_cb(ctx: *mut core::ffi::c_void, _fired: bool) {
        if !ctx.is_null() {
            let c = unsafe { &*(ctx as *const AbortCtx) };
            unsafe {
                let _ = PostQueuedCompletionStatus(c.iocp, 0, IOCP_KEY_ABORT, ptr::null());
            }
        }
    }

    struct AbortReg {
        wait_h: HANDLE,
        ctx: *mut AbortCtx,
    }
    impl AbortReg {
        fn register(event: HANDLE, iocp: HANDLE) -> io::Result<Self> {
            let ctx = Box::into_raw(Box::new(AbortCtx { iocp }));
            let mut wait_h: HANDLE = ptr::null_mut();
            let ok = unsafe {
                RegisterWaitForSingleObject(
                    &mut wait_h,
                    event,
                    Some(abort_cb),
                    ctx as _,
                    INFINITE,
                    WT_EXECUTEONLYONCE,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    drop(Box::from_raw(ctx));
                }
                return Err(err);
            }
            Ok(Self { wait_h, ctx })
        }
    }
    impl Drop for AbortReg {
        fn drop(&mut self) {
            // INVALID_HANDLE_VALUE waits for all running callbacks to exit before freeing ctx.
            unsafe {
                let _ = UnregisterWaitEx(self.wait_h, INVALID_HANDLE_VALUE);
                drop(Box::from_raw(self.ctx));
            }
        }
    }

    /// Creates a single-instance overlapped inbound named pipe paired with a sync write handle.
    pub(crate) fn create_overlapped_pipe_pair() -> io::Result<(OwnedHandle, File)> {
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy).map_err(io::Error::other)?;
        let name = format_pipe_name(std::process::id(), &entropy);
        let wide: Vec<u16> = std::ffi::OsStr::new(&name)
            .encode_wide()
            .chain([0])
            .collect();
        let srv_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUF,
                PIPE_BUF,
                0,
                ptr::null(),
            )
        };
        if srv_raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let server = unsafe { OwnedHandle::from_raw_handle(srv_raw as _) };
        let event_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _event = unsafe { OwnedHandle::from_raw_handle(event_raw as _) };
        let mut ov: OVERLAPPED = unsafe { mem::zeroed() };
        ov.hEvent = event_raw;
        let pending = match unsafe { ConnectNamedPipe(server.as_raw_handle() as HANDLE, &mut ov) } {
            0 => match io::Error::last_os_error().raw_os_error().map(|c| c as u32) {
                Some(ERROR_IO_PENDING) => true,
                Some(ERROR_PIPE_CONNECTED) => false,
                _ => return Err(io::Error::last_os_error()),
            },
            _ => false,
        };
        let cli_raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if cli_raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if pending {
                cancel_ov_sync(server.as_raw_handle() as HANDLE, &ov);
            }
            return Err(err);
        }
        let client = unsafe { File::from_raw_handle(cli_raw as _) };
        if pending {
            let mut tr = 0u32;
            if unsafe { GetOverlappedResult(server.as_raw_handle() as HANDLE, &ov, &mut tr, 1) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((server, client))
    }

    /// Creates a single-instance overlapped outbound `stdin` named pipe (`FILE_FLAG_OVERLAPPED`
    /// non-inheritable parent `File` writer) paired with a synchronous `File` reader for the child.
    pub(crate) fn create_overlapped_stdin_pipe_pair() -> io::Result<(File, File)> {
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy).map_err(io::Error::other)?;
        let name = format_pipe_name(std::process::id(), &entropy);
        let wide: Vec<u16> = std::ffi::OsStr::new(&name)
            .encode_wide()
            .chain([0])
            .collect();
        let srv_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUF,
                PIPE_BUF,
                0,
                ptr::null(),
            )
        };
        if srv_raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let server = unsafe { OwnedHandle::from_raw_handle(srv_raw as _) };
        let event_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _event = unsafe { OwnedHandle::from_raw_handle(event_raw as _) };
        let mut ov: OVERLAPPED = unsafe { mem::zeroed() };
        ov.hEvent = event_raw;
        let pending = match unsafe { ConnectNamedPipe(server.as_raw_handle() as HANDLE, &mut ov) } {
            0 => match io::Error::last_os_error().raw_os_error().map(|c| c as u32) {
                Some(ERROR_IO_PENDING) => true,
                Some(ERROR_PIPE_CONNECTED) => false,
                _ => return Err(io::Error::last_os_error()),
            },
            _ => false,
        };
        let cli_raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if cli_raw == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if pending {
                cancel_ov_sync(server.as_raw_handle() as HANDLE, &ov);
            }
            return Err(err);
        }
        let client_read = unsafe { File::from_raw_handle(cli_raw as _) };
        if pending {
            let mut tr = 0u32;
            if unsafe { GetOverlappedResult(server.as_raw_handle() as HANDLE, &ov, &mut tr, 1) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((client_read, File::from(server)))
    }

    /// Cancels an in-flight overlapped op and synchronously drains it (`bWait = TRUE`).
    /// Caller MUST ensure `ov.hEvent` is a valid event handle (never NULL on an IOCP-bound handle).
    fn cancel_ov_sync(h: HANDLE, ov: &OVERLAPPED) {
        unsafe {
            if CancelIoEx(h, ov) == 0
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32)
            {
                return;
            }
            let mut tr = 0u32;
            let _ = GetOverlappedResult(h, ov, &mut tr, 1);
        }
    }

    struct OvRead {
        handle: HANDLE,
        event: OwnedHandle,
        ov: Box<OVERLAPPED>,
        buf: Box<[u8; CHUNK_SZ]>,
        in_flight: bool,
        eof: bool,
    }
    impl OvRead {
        fn new(handle: HANDLE) -> io::Result<Self> {
            let ev_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if ev_raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = unsafe { OwnedHandle::from_raw_handle(ev_raw as _) };
            Ok(Self {
                handle,
                event,
                ov: Box::new(unsafe { mem::zeroed() }),
                buf: Box::new([0u8; CHUNK_SZ]),
                in_flight: false,
                eof: false,
            })
        }
        fn issue(&mut self) -> io::Result<Option<usize>> {
            if self.eof || self.in_flight {
                return Ok(None);
            }
            let ev = self.event.as_raw_handle() as HANDLE;
            unsafe {
                let _ = ResetEvent(ev);
            }
            *self.ov = unsafe { mem::zeroed() };
            // Low bit is 0 so Windows posts BOTH the IOCP packet AND signals `hEvent`,
            // keeping Drop-time `GetOverlappedResult(..., TRUE)` deadlock-free.
            self.ov.hEvent = ev;
            if unsafe {
                ReadFile(
                    self.handle,
                    self.buf.as_mut_ptr(),
                    CHUNK_SZ as u32,
                    std::ptr::null_mut(),
                    &mut *self.ov,
                )
            } != 0
            {
                self.in_flight = true;
                return Ok(None);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error().map(|c| c as u32) {
                Some(ERROR_IO_PENDING) => {
                    self.in_flight = true;
                    Ok(None)
                }
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_OPERATION_ABORTED) => {
                    self.eof = true;
                    Ok(Some(0))
                }
                _ => {
                    self.eof = true;
                    Err(err)
                }
            }
        }
        fn cancel_io(&self) {
            if self.in_flight {
                unsafe {
                    let _ = CancelIoEx(self.handle, &*self.ov);
                }
            }
        }
        fn cancel_and_drain(&mut self) {
            if self.in_flight {
                cancel_ov_sync(self.handle, &self.ov);
                self.in_flight = false;
                self.eof = true;
            }
        }
    }
    impl Drop for OvRead {
        fn drop(&mut self) {
            self.cancel_and_drain();
        }
    }

    fn drain_cancelled_iocp<F>(
        iocp_h: HANDLE,
        out_rd: &mut OvRead,
        err_rd: &mut OvRead,
        on_chunk: &mut F,
    ) where
        F: FnMut(&[u8], bool),
    {
        out_rd.cancel_io();
        err_rd.cancel_io();
        let dl = Instant::now() + CANCEL_DRAIN_TIMEOUT;
        while out_rd.in_flight || err_rd.in_flight {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (mut bytes, mut key, mut ov) = (0u32, 0usize, ptr::null_mut::<OVERLAPPED>());
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    iocp_h,
                    &mut bytes,
                    &mut key,
                    &mut ov,
                    rem.as_millis().min(500) as u32,
                )
            };
            if ok == 0 && ov.is_null() {
                break;
            }
            if key == IOCP_KEY_STDOUT || key == IOCP_KEY_STDERR {
                let is_err = key == IOCP_KEY_STDERR;
                let rd = if is_err { &mut *err_rd } else { &mut *out_rd };
                rd.in_flight = false;
                rd.eof = true;
                if ok != 0 && bytes > 0 {
                    on_chunk(&rd.buf[..(bytes as usize).min(CHUNK_SZ)], is_err);
                }
            }
        }
        out_rd.cancel_and_drain();
        err_rd.cancel_and_drain();
    }

    fn attach(iocp: HANDLE, h: HANDLE, key: usize) -> io::Result<()> {
        if unsafe { CreateIoCompletionPort(h, iocp, key, 0) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn assoc_job(job: HANDLE, iocp: HANDLE, key: usize) -> io::Result<()> {
        let info = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: key as *mut core::ffi::c_void,
            CompletionPort: iocp,
        };
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                &info as *const _ as _,
                mem::size_of_val(&info) as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn job_active_count(job: HANDLE) -> io::Result<u32> {
        let (mut acct, mut ret) = (
            unsafe { mem::zeroed::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() },
            0u32,
        );
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicAccountingInformation,
                &mut acct as *mut _ as _,
                mem::size_of_val(&acct) as u32,
                &mut ret,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(acct.ActiveProcesses)
    }
    fn job_only_ignored_helpers(job: HANDLE) -> bool {
        #[repr(C)]
        struct PidListBuf {
            header: JOBOBJECT_BASIC_PROCESS_ID_LIST,
            extra: [usize; 63],
        }
        let (mut buf, mut ret) = (unsafe { mem::zeroed::<PidListBuf>() }, 0u32);
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                &mut buf as *mut _ as _,
                mem::size_of::<PidListBuf>() as u32,
                &mut ret,
            )
        };
        if ok == 0 || buf.header.NumberOfAssignedProcesses > buf.header.NumberOfProcessIdsInList {
            return false;
        }
        let count = buf.header.NumberOfProcessIdsInList as usize;
        if count == 0 {
            return true;
        }
        let mut path_buf = [0u16; 1024];
        for i in 0..count {
            let pid = if i == 0 {
                buf.header.ProcessIdList[0]
            } else {
                buf.extra[i - 1]
            };
            let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32) };
            if proc_raw.is_null() {
                return false;
            }
            let proc_h = unsafe { OwnedHandle::from_raw_handle(proc_raw as _) };
            let mut len = path_buf.len() as u32;
            if unsafe {
                QueryFullProcessImageNameW(
                    proc_h.as_raw_handle() as HANDLE,
                    0,
                    path_buf.as_mut_ptr(),
                    &mut len,
                )
            } == 0
            {
                return false;
            }
            if !is_ignored_helper_process(&String::from_utf16_lossy(
                &path_buf[..(len as usize).min(path_buf.len())],
            )) {
                return false;
            }
        }
        true
    }
    fn wait_root_exit(p: HANDLE, wait_ms: u32) -> Option<i32> {
        if unsafe { WaitForSingleObject(p, wait_ms) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        (unsafe { GetExitCodeProcess(p, &mut code) } != 0).then_some(code as i32)
    }

    pub(crate) struct IocpStreamArgs {
        pub(crate) process: OwnedHandle,
        pub(crate) job: Arc<super::super::Job>,
        pub(crate) root_pid: u32,
        pub(crate) stdout: OwnedHandle,
        pub(crate) stderr: OwnedHandle,
        pub(crate) abort_signal: AbortSignal,
        pub(crate) timeout: Duration,
    }

    pub(crate) struct IocpStreamOutcome {
        pub(crate) exit_code: Option<i32>,
        pub(crate) timed_out: bool,
        pub(crate) cancelled: bool,
        pub(crate) io_error: Option<String>,
    }

    pub(crate) fn run_iocp_stream<F>(
        args: IocpStreamArgs,
        mut on_chunk: F,
    ) -> io::Result<IocpStreamOutcome>
    where
        F: FnMut(&[u8], bool),
    {
        let IocpStreamArgs {
            process,
            job,
            root_pid,
            stdout,
            stderr,
            abort_signal,
            timeout,
        } = args;
        let iocp_raw =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if iocp_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let iocp = unsafe { OwnedHandle::from_raw_handle(iocp_raw as _) };
        let iocp_h = iocp.as_raw_handle() as HANDLE;
        attach(iocp_h, stdout.as_raw_handle() as HANDLE, IOCP_KEY_STDOUT)?;
        attach(iocp_h, stderr.as_raw_handle() as HANDLE, IOCP_KEY_STDERR)?;
        let job_h = job.handle();
        let _ = assoc_job(job_h, iocp_h, IOCP_KEY_JOB);
        let _abort_reg = AbortReg::register(abort_signal.raw(), iocp_h)?;

        // Declared after `stdout`/`stderr` so `OvRead::drop` drains before handles close.
        let mut out_rd = OvRead::new(stdout.as_raw_handle() as HANDLE)?;
        let mut err_rd = OvRead::new(stderr.as_raw_handle() as HANDLE)?;
        let t0 = Instant::now();
        let deadline = Some(t0 + timeout);
        let mut st = DrainState::new(t0);
        let mut exit_code: Option<i32> = None;
        let mut io_error: Option<String> = None;
        let mut last_poll = t0;
        match out_rd.issue() {
            Ok(Some(0)) => st.on_stdout_eof(),
            Err(e) => {
                io_error.get_or_insert_with(|| e.to_string());
                st.on_stdout_eof();
            }
            Ok(_) => {}
        }
        match err_rd.issue() {
            Ok(Some(0)) => st.on_stderr_eof(),
            Err(e) => {
                io_error.get_or_insert_with(|| e.to_string());
                st.on_stderr_eof();
            }
            Ok(_) => {}
        }

        loop {
            let now = Instant::now();
            if exit_code.is_none()
                && let Some(c) = wait_root_exit(process.as_raw_handle() as HANDLE, 0)
            {
                exit_code = Some(c);
                st.on_root_exited(now);
            }
            if st.root_exited_at.is_some()
                && st.job_zero_at.is_none()
                && now.saturating_duration_since(last_poll) >= JOB_POLL_INTERVAL
            {
                last_poll = now;
                if let Ok(active) = job_active_count(job_h)
                    && (active == 0 || job_only_ignored_helpers(job_h))
                {
                    st.on_job_zero(now);
                }
            }
            if deadline.is_some_and(|d| now >= d) && !st.aborted {
                st.timed_out = true;
            }
            match st.next_action(now, deadline) {
                IocpDecision::Done => break,
                IocpDecision::CancelAndFinish => {
                    drain_cancelled_iocp(iocp_h, &mut out_rd, &mut err_rd, &mut on_chunk);
                    break;
                }
                IocpDecision::TerminateJob => {
                    unsafe {
                        let _ = TerminateJobObject(job_h, 1);
                    }
                    st.on_job_terminated();
                    if exit_code.is_none()
                        && let Some(c) = wait_root_exit(process.as_raw_handle() as HANDLE, 0)
                    {
                        exit_code = Some(c);
                        st.on_root_exited(Instant::now());
                    }
                }
                IocpDecision::Wait(wait_dur) => {
                    let wait_ms = wait_dur.as_millis().min(u128::from(u32::MAX - 1)) as u32;
                    let (mut bytes, mut key, mut ov) =
                        (0u32, 0usize, ptr::null_mut::<OVERLAPPED>());
                    let ok = unsafe {
                        GetQueuedCompletionStatus(iocp_h, &mut bytes, &mut key, &mut ov, wait_ms)
                    };
                    let ev_now = Instant::now();
                    if ok == 0 && ov.is_null() {
                        let e = io::Error::last_os_error();
                        if e.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                            continue;
                        }
                        io_error.get_or_insert_with(|| e.to_string());
                        break;
                    }
                    match key {
                        IOCP_KEY_JOB => match bytes {
                            JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS
                                if ov as usize == root_pid as usize =>
                            {
                                if exit_code.is_none()
                                    && let Some(c) =
                                        wait_root_exit(process.as_raw_handle() as HANDLE, 0)
                                {
                                    exit_code = Some(c);
                                }
                                st.on_root_exited(ev_now);
                            }
                            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => st.on_job_zero(ev_now),
                            _ => {}
                        },
                        IOCP_KEY_ABORT => st.on_abort(),
                        IOCP_KEY_STDOUT | IOCP_KEY_STDERR => {
                            let is_err = key == IOCP_KEY_STDERR;
                            let rd = if is_err { &mut err_rd } else { &mut out_rd };
                            rd.in_flight = false;
                            if ok != 0 && bytes > 0 {
                                on_chunk(&rd.buf[..(bytes as usize).min(CHUNK_SZ)], is_err);
                                st.on_pipe_bytes(ev_now);
                                if let Err(e) = rd.issue() {
                                    io_error.get_or_insert_with(|| e.to_string());
                                }
                            } else {
                                rd.eof = true;
                            }
                            if rd.eof {
                                if is_err {
                                    st.on_stderr_eof();
                                } else {
                                    st.on_stdout_eof();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if out_rd.in_flight || err_rd.in_flight {
            drain_cancelled_iocp(iocp_h, &mut out_rd, &mut err_rd, &mut on_chunk);
        }
        // Job completion notifications can arrive slightly before Windows signals `EPROCESS`;
        // wait briefly for process teardown so fast-exiting commands never return `exit_code: None`.
        if !st.aborted && !st.timed_out && exit_code.is_none() {
            exit_code = wait_root_exit(process.as_raw_handle() as HANDLE, ROOT_EXIT_WAIT_MS);
        }
        Ok(IocpStreamOutcome {
            exit_code: if st.aborted || st.timed_out {
                None
            } else {
                exit_code
            },
            timed_out: st.timed_out && !st.aborted,
            cancelled: st.aborted,
            io_error,
        })
    }
}

#[cfg(windows)]
pub(crate) use win_impl::{
    AbortSignal, IocpStreamArgs, create_overlapped_pipe_pair, create_overlapped_stdin_pipe_pair,
    run_iocp_stream,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_helper_process_matches_conhost_and_openconsole() {
        assert!(is_ignored_helper_process("conhost.exe"));
        assert!(is_ignored_helper_process("CONHOST.EXE"));
        assert!(is_ignored_helper_process(
            r"C:\Windows\System32\conhost.exe"
        ));
        assert!(is_ignored_helper_process("OpenConsole.exe"));
        assert!(is_ignored_helper_process("/tools/openconsole.exe"));
        assert!(!is_ignored_helper_process("node.exe"));
        assert!(!is_ignored_helper_process("pwsh.exe"));
    }

    #[test]
    fn format_pipe_name_is_unique_and_hex_encoded() {
        let e1 = [0x0au8; 16];
        let e2 = [0x0bu8; 16];
        let n1 = format_pipe_name(42, &e1);
        let n2 = format_pipe_name(42, &e2);
        assert!(n1.starts_with(r"\\.\pipe\reach-iocp-42-"));
        assert_eq!(n1.len(), r"\\.\pipe\reach-iocp-42-".len() + 32);
        assert_ne!(n1, n2);
    }

    #[test]
    fn drain_state_truncates_orphan_pipe_after_150ms_idle_or_2s_limit() {
        let t0 = Instant::now();
        let mut st = DrainState::new(t0);
        assert_eq!(
            st.next_action(t0, None),
            IocpDecision::Wait(JOB_POLL_INTERVAL)
        );
        st.on_root_exited(t0);
        assert_eq!(
            st.next_action(t0 + Duration::from_millis(10), None),
            IocpDecision::Wait(Duration::from_millis(20))
        );
        assert_eq!(
            st.next_action(t0 + JOB_EXIT_GRACE, None),
            IocpDecision::TerminateJob
        );
        st.on_job_terminated();
        let z = t0 + Duration::from_millis(40);
        st.on_job_zero(z);
        assert_eq!(
            st.next_action(z + Duration::from_millis(100), None),
            IocpDecision::Wait(Duration::from_millis(50))
        );
        assert_eq!(
            st.next_action(z + LEFT_OPEN_GRACE, None),
            IocpDecision::CancelAndFinish
        );

        let mut sustained = DrainState::new(t0);
        sustained.on_job_zero(t0);
        let mut now = t0;
        while now.saturating_duration_since(t0) < LEFT_OPEN_LIMIT {
            now += Duration::from_millis(100);
            sustained.on_pipe_bytes(now);
            if now.saturating_duration_since(t0) < LEFT_OPEN_LIMIT {
                assert!(matches!(
                    sustained.next_action(now, None),
                    IocpDecision::Wait(_)
                ));
            }
        }
        assert_eq!(
            sustained.next_action(now, None),
            IocpDecision::CancelAndFinish
        );
    }

    #[test]
    fn drain_state_done_abort_and_timeout() {
        let t0 = Instant::now();
        let mut st = DrainState::new(t0);
        st.on_job_zero(t0);
        st.on_stdout_eof();
        st.on_stderr_eof();
        assert_eq!(st.next_action(t0, None), IocpDecision::Done);

        let mut aborted = DrainState::new(t0);
        aborted.on_abort();
        assert_eq!(aborted.next_action(t0, None), IocpDecision::TerminateJob);
        aborted.on_job_terminated();
        assert_eq!(aborted.next_action(t0, None), IocpDecision::CancelAndFinish);

        let mut timed = DrainState::new(t0);
        let deadline = t0 + Duration::from_millis(50);
        assert_eq!(
            timed.next_action(deadline, Some(deadline)),
            IocpDecision::TerminateJob
        );
        timed.on_job_terminated();
        assert_eq!(
            timed.next_action(deadline, Some(deadline)),
            IocpDecision::CancelAndFinish
        );
    }

    #[cfg(windows)]
    #[test]
    fn real_windows_iocp_reaps_fast_exit_cancels_cleanly_and_cuts_orphan_pipe() {
        use std::collections::BTreeMap;

        let tmp_cwd = tempfile::tempdir().unwrap();
        let cwd = tmp_cwd.path().to_path_buf();
        let limits = crate::types::ExecLimits::default();
        let env = BTreeMap::new();

        // 1. Rapid exits must reliably return exact exit codes (never None).
        for expected in [0, 7, 42] {
            let cmd = format!("/d /s /c \"echo fast_{expected} & exit {expected}\"");
            let proc = super::super::spawn_piped_in_job_iocp(
                "cmd.exe",
                super::super::CommandLine::Raw(&cmd),
                &cwd,
                &env,
                false,
                &limits,
            )
            .unwrap();
            let mut out = Vec::new();
            let outcome = run_iocp_stream(
                IocpStreamArgs {
                    process: proc.process,
                    job: proc.job,
                    root_pid: proc.pid,
                    stdout: proc.stdout,
                    stderr: proc.stderr,
                    abort_signal: AbortSignal::new().unwrap(),
                    timeout: Duration::from_secs(10),
                },
                |chunk, is_err| {
                    if !is_err {
                        out.extend_from_slice(chunk);
                    }
                },
            )
            .unwrap();
            assert_eq!(outcome.exit_code, Some(expected), "out={out:?}");
            assert!(!outcome.timed_out && !outcome.cancelled);
            let s = String::from_utf8_lossy(&out);
            assert!(s.contains(&format!("fast_{expected}")), "{s}");
        }

        // 2. AbortSignal cancels an active sleeping child without deadlocking.
        let proc = super::super::spawn_piped_in_job_iocp(
            "cmd.exe",
            super::super::CommandLine::Raw("/d /s /c \"ping -n 30 127.0.0.1 >nul\""),
            &cwd,
            &env,
            false,
            &limits,
        )
        .unwrap();
        let abort = AbortSignal::new().unwrap();
        let abort_trigger = abort.clone();
        let trigger_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            abort_trigger.trigger();
        });
        let t_cancel = Instant::now();
        let cancelled = run_iocp_stream(
            IocpStreamArgs {
                process: proc.process,
                job: proc.job,
                root_pid: proc.pid,
                stdout: proc.stdout,
                stderr: proc.stderr,
                abort_signal: abort,
                timeout: Duration::from_secs(20),
            },
            |_, _| {},
        )
        .unwrap();
        let _ = trigger_thread.join();
        assert!(cancelled.cancelled, "expected cancelled=true");
        assert!(
            t_cancel.elapsed() < Duration::from_secs(3),
            "abort took {:?}",
            t_cancel.elapsed()
        );

        // 3. Orphan pipe held open after job empties is cut off after ~150ms grace.
        let (out_read, mut out_write) = create_overlapped_pipe_pair().unwrap();
        let (err_read, err_write) = create_overlapped_pipe_pair().unwrap();
        let proc = super::super::spawn_piped_in_job_iocp(
            "cmd.exe",
            super::super::CommandLine::Raw("/d /s /c \"exit 0\""),
            &cwd,
            &env,
            false,
            &limits,
        )
        .unwrap();
        use std::io::Write;
        out_write.write_all(b"orphan-buffered\n").unwrap();
        out_write.flush().unwrap();
        // Keep `out_write` & `err_write` alive on purpose so neither pipe reaches EOF!
        let mut captured = Vec::new();
        let t_orphan = Instant::now();
        let orphan_out = run_iocp_stream(
            IocpStreamArgs {
                process: proc.process,
                job: proc.job,
                root_pid: proc.pid,
                stdout: out_read,
                stderr: err_read,
                abort_signal: AbortSignal::new().unwrap(),
                timeout: Duration::from_secs(10),
            },
            |chunk, is_err| {
                if !is_err {
                    captured.extend_from_slice(chunk);
                }
            },
        )
        .unwrap();
        let orphan_elapsed = t_orphan.elapsed();
        drop(out_write);
        drop(err_write);
        assert_eq!(orphan_out.exit_code, Some(0));
        assert!(!orphan_out.timed_out && !orphan_out.cancelled);
        assert!(
            orphan_elapsed < Duration::from_secs(2),
            "orphan pipe was not cut off promptly: {orphan_elapsed:?}"
        );
        assert!(
            String::from_utf8_lossy(&captured).contains("orphan-buffered"),
            "{captured:?}"
        );
    }
}
