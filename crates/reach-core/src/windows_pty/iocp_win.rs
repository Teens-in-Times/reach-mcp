// Adapted in part from QwinkleTee/fastsh (MIT License)
// Adapted in part from QwinkleTee/fastsh (src/runner_win.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
//! Win32 IOCP overlapped named-pipe, Job Object, and abort-event runtime for `windows_pty::iocp`.
#![cfg(windows)]

use super::*;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::{fs::File, io, mem, ptr, sync::Arc};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::JobObjects::{
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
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
        if unsafe { GetOverlappedResult(server.as_raw_handle() as HANDLE, &ov, &mut tr, 1) } == 0 {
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
        if unsafe { GetOverlappedResult(server.as_raw_handle() as HANDLE, &ov, &mut tr, 1) } == 0 {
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
        let mut n = 0u32;
        if unsafe {
            ReadFile(
                self.handle,
                self.buf.as_mut_ptr(),
                CHUNK_SZ as u32,
                &mut n,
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
    let iocp_raw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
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
                let (mut bytes, mut key, mut ov) = (0u32, 0usize, ptr::null_mut::<OVERLAPPED>());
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
