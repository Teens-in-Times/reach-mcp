//! Windows Job Object lifecycle management and deterministic tree termination.
//!
//! Portions of `Job::terminate_and_wait` are adapted from `openai/codex`
//! (Apache-2.0 License). This implementation additionally releases each member
//! process handle immediately after `WaitForSingleObject` completes, tracking
//! only confirmed-exited PIDs to prevent handle accumulation on large trees.
#![cfg(windows)]

use anyhow::{Result, ensure};
use std::{
    collections::HashSet,
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, HANDLE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            TerminateProcess, WaitForSingleObject,
        },
    },
};

const INITIAL_PID_LIST_CAPACITY: usize = 64;
const MAX_PID_LIST_CAPACITY: usize = 65_536;
const MAX_PID_QUERY_ITERS: usize = 16;
const MAX_WAIT_PASSES: usize = 64;

#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

struct TerminateOnDrop {
    job: HANDLE,
    armed: bool,
}

impl TerminateOnDrop {
    fn new(job: HANDLE) -> Self {
        Self { job, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TerminateOnDrop {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: `self.job` is borrowed from `&Job` for the duration of
            // `terminate_and_wait`, so it remains a valid Job Object handle.
            unsafe {
                let _ = TerminateJobObject(self.job, 1);
            }
        }
    }
}

fn remaining_wait_ms(deadline: Instant) -> u32 {
    let ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    // Cap strictly below `INFINITE` (`u32::MAX`) so we never wait indefinitely.
    ms.min(u128::from(u32::MAX - 1)) as u32
}

fn wait_for_handle(handle: HANDLE, deadline: Instant) -> io::Result<()> {
    let wait_ms = remaining_wait_ms(deadline);
    // SAFETY: Caller guarantees `handle` is a valid live process handle with SYNCHRONIZE access.
    match unsafe { WaitForSingleObject(handle, wait_ms) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Timed out waiting for process exit",
        )),
        _ => Err(io::Error::last_os_error()),
    }
}

fn query_job_pids(job: HANDLE) -> io::Result<Vec<usize>> {
    let header_size = mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    let slot_size = mem::size_of::<usize>();
    let mut capacity = INITIAL_PID_LIST_CAPACITY;

    for _ in 0..MAX_PID_QUERY_ITERS {
        let needed_bytes = capacity
            .checked_mul(slot_size)
            .and_then(|n| header_size.checked_add(n))
            .ok_or_else(|| io::Error::other("Job PID list buffer size overflow"))?;
        let words = needed_bytes.div_ceil(slot_size);
        let mut buf = vec![0usize; words];
        let buf_bytes = u32::try_from(buf.len() * slot_size)
            .map_err(|_| io::Error::other("Job PID list buffer exceeds u32::MAX bytes"))?;
        let mut returned = 0u32;

        // SAFETY: `buf` is aligned to `usize` (matching `JOBOBJECT_BASIC_PROCESS_ID_LIST`)
        // and has at least `buf_bytes` writable bytes.
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast(),
                buf_bytes,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_MORE_DATA as i32) {
                if capacity >= MAX_PID_LIST_CAPACITY {
                    return Err(err);
                }
                capacity = capacity.saturating_mul(2).min(MAX_PID_LIST_CAPACITY);
                continue;
            }
            return Err(err);
        }

        // SAFETY: `QueryInformationJobObject` succeeded and populated the header in `buf`.
        let list = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
        let assigned = list.NumberOfAssignedProcesses as usize;
        let listed = list.NumberOfProcessIdsInList as usize;
        if listed < assigned {
            if capacity >= MAX_PID_LIST_CAPACITY {
                return Err(io::Error::other(
                    "Job PID list truncated at maximum capacity",
                ));
            }
            capacity = capacity
                .saturating_mul(2)
                .max(assigned)
                .min(MAX_PID_LIST_CAPACITY);
            continue;
        }

        let max_slots = buf
            .len()
            .saturating_mul(slot_size)
            .saturating_sub(header_size)
            / slot_size;
        let count = listed.min(max_slots);
        // SAFETY: `ProcessIdList` starts at `header_size` within `buf` (aligned to `usize`),
        // and `count <= max_slots` guarantees the slice lies inside `buf` with full buffer provenance.
        let pids = unsafe {
            let first = buf.as_ptr().cast::<u8>().add(header_size).cast::<usize>();
            std::slice::from_raw_parts(first, count)
        };
        return Ok(pids.to_vec());
    }

    Err(io::Error::other(
        "Exceeded iteration limit querying job PID list",
    ))
}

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

    pub(super) fn handle(&self) -> HANDLE {
        self.0.as_raw_handle() as _
    }

    pub(crate) fn terminate(&self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.handle(), 1) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(crate) fn terminate_and_wait(
        &self,
        root: Option<&OwnedHandle>,
        grace: Duration,
    ) -> io::Result<()> {
        let job = self.handle();
        let mut guard = TerminateOnDrop::new(job);
        let deadline = Instant::now() + grace;
        let mut exited_pids = HashSet::<usize>::new();

        for _ in 0..MAX_WAIT_PASSES {
            let pids = query_job_pids(job)?;
            let mut saw_pending = false;
            let mut wait_target: Option<(usize, OwnedHandle)> = None;

            for pid in pids {
                if pid == 0 || exited_pids.contains(&pid) {
                    continue;
                }
                let Ok(pid_u32) = u32::try_from(pid) else {
                    continue;
                };
                // SAFETY: Standard Win32 `OpenProcess` with no handle inheritance.
                let raw_member = unsafe {
                    OpenProcess(
                        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        0,
                        pid_u32,
                    )
                };
                if raw_member.is_null() {
                    let err = io::Error::last_os_error();
                    let raw = err.raw_os_error();
                    if raw == Some(ERROR_INVALID_PARAMETER as i32) {
                        exited_pids.insert(pid);
                        continue;
                    }
                    if raw == Some(ERROR_ACCESS_DENIED as i32)
                        || err.kind() == io::ErrorKind::PermissionDenied
                    {
                        // Process may already be exiting or protected; continue terminating
                        // remaining members and let `TerminateJobObject` finish cleanup.
                        continue;
                    }
                    return Err(err);
                }
                // SAFETY: `raw_member` is a newly created non-null owned process handle.
                let member = unsafe { OwnedHandle::from_raw_handle(raw_member as _) };
                let member_handle = member.as_raw_handle() as HANDLE;

                let mut in_job: windows_sys::core::BOOL = 0;
                // SAFETY: Both `member_handle` and `job` are valid live handles, and `&mut in_job`
                // is a valid writable `BOOL` out-pointer.
                if unsafe { IsProcessInJob(member_handle, job, &mut in_job) } == 0 {
                    let err = io::Error::last_os_error();
                    drop(member);
                    return Err(err);
                }
                if in_job == 0 {
                    // Guard against PID reuse after a member exited between query and open.
                    drop(member);
                    exited_pids.insert(pid);
                    continue;
                }

                // SAFETY: `member_handle` is a verified job member opened with PROCESS_TERMINATE.
                if unsafe { TerminateProcess(member_handle, 1) } == 0 {
                    let err = io::Error::last_os_error();
                    let access_denied = err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                        || err.kind() == io::ErrorKind::PermissionDenied;
                    if !access_denied {
                        drop(member);
                        return Err(err);
                    }
                    // `ERROR_ACCESS_DENIED` can occur while the process is already terminating;
                    // still wait for the handle to become signaled below.
                }

                saw_pending = true;
                // Keep only the first member handle to wait on after all members are signaled,
                // so a slow member never delays TerminateProcess for siblings and handles stay bounded.
                if wait_target.is_none() {
                    wait_target = Some((pid, member));
                } else {
                    drop(member);
                }
            }

            if let Some((wait_pid, member)) = wait_target {
                let wait_res = wait_for_handle(member.as_raw_handle() as HANDLE, deadline);
                drop(member);
                wait_res?;
                exited_pids.insert(wait_pid);
            }

            if !saw_pending {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Timed out terminating job process tree",
                ));
            }
        }

        if let Some(root_handle) = root {
            wait_for_handle(root_handle.as_raw_handle() as HANDLE, deadline)?;
        }

        let res = self.terminate();
        guard.disarm();
        res
    }
}
