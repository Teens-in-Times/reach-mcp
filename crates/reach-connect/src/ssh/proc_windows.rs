//! Windows CREATE_NO_WINDOW + Job Object (KILL_ON_JOB_CLOSE) containment for ssh.exe.

use crate::{sanitize::record_tunnel_stderr_line, ssh::PROXY_ENV_VAR, status::ConnectStatus};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
        Threading::CREATE_NO_WINDOW,
    },
};

struct JobGuard {
    handle: HANDLE,
    terminated: bool,
}

// SAFETY: Win32 Job Object handles are kernel handles safe to send across threads.
unsafe impl Send for JobGuard {}

impl JobGuard {
    fn new_kill_on_close() -> Result<Self, String> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let guard = Self {
            handle,
            terminated: false,
        };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let info_len = u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .unwrap_or(u32::MAX);
        let ok = unsafe {
            SetInformationJobObject(
                guard.handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                info_len,
            )
        };
        if ok == 0 {
            return Err(format!(
                "SetInformationJobObject failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(guard)
    }

    fn assign(&self, process_handle: HANDLE) -> Result<(), String> {
        let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
        if ok == 0 {
            return Err(format!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        unsafe {
            let _ = TerminateJobObject(self.handle, 1);
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.terminate();
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

pub(super) async fn run_attempt(
    ssh_args: &[String],
    proxy_env: Option<&str>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<Option<(String, bool)>, String> {
    let mut job = JobGuard::new_kill_on_close()?;
    let mut command = Command::new("ssh.exe");
    command
        .args(ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .creation_flags(CREATE_NO_WINDOW);
    if let Some(uri) = proxy_env {
        command.env(PROXY_ENV_VAR, uri);
    } else {
        command.env_remove(PROXY_ENV_VAR);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start ssh.exe: {error}"))?;
    // Best-effort containment immediately after Tokio spawn; KILL_ON_JOB_CLOSE cleans up ssh.exe
    // and any ProxyCommand descendant spawned after assignment.
    if let Some(raw_handle) = child.raw_handle()
        && let Err(err) = job.assign(raw_handle)
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(err);
    }

    let stderr_task = child.stderr.take().map(|err| {
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            let mut last = None;
            let mut saw_forward_busy = false;
            while let Ok(Some(line)) = reader.next_line().await {
                record_tunnel_stderr_line(&line, &mut last, &mut saw_forward_busy);
            }
            (last, saw_forward_busy)
        })
    });

    let alive_mark = tokio::time::sleep(Duration::from_secs(9));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let exited = loop {
        tokio::select! {
            result = child.wait() => break Some(result),
            _ = &mut alive_mark, if !marked_connected => {
                marked_connected = true;
                status.set("connected", None, false);
            }
            _ = stop.cancelled() => {
                job.terminate();
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                break None;
            }
        }
    };
    job.terminate();
    let (last_err, forward_busy) = if let Some(handle) = stderr_task {
        match tokio::time::timeout(Duration::from_secs(2), handle).await {
            Ok(Ok(res)) => res,
            _ => (None, false),
        }
    } else {
        (None, false)
    };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}
