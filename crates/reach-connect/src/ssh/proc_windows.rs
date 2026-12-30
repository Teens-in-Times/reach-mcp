//! Windows CREATE_NO_WINDOW + Job Object (KILL_ON_JOB_CLOSE) containment for ssh.exe.

use crate::{
    ssh::{PROXY_ENV_VAR, SSH_ALIVE_MARK_SECS, drain_ssh_stderr},
    status::ConnectStatus,
};
use std::{process::Stdio, time::Duration};
use tokio::process::Command;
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

/// Prefer built-in Windows OpenSSH (`%SystemRoot%\System32\OpenSSH\ssh.exe`) so MSYS2/Git Bash
/// POSIX `ssh.exe` cannot break Windows `cmd.exe` ProxyCommand quoting; fall back only to absolute
/// directories on `PATH` (never relative/empty entries that would allow CWD binary hijacking).
pub(crate) fn resolve_windows_ssh_exe() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let sys_ssh = root.join("System32").join("OpenSSH").join("ssh.exe");
    if sys_ssh.is_file() {
        return sys_ssh;
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join("ssh.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    std::path::PathBuf::from("ssh.exe")
}

pub(super) async fn run_attempt(
    ssh_args: &[String],
    proxy_env: Option<&str>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<Option<(String, bool)>, String> {
    let mut job = JobGuard::new_kill_on_close()?;
    let mut command = Command::new(resolve_windows_ssh_exe());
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
    match child.raw_handle() {
        Some(raw_handle) => {
            if let Err(err) = job.assign(raw_handle) {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(err);
            }
        }
        None => {
            crate::log_util::log_warn(
                "ssh",
                "spawned ssh.exe without raw OS handle; Job Object containment unavailable",
            );
        }
    }

    let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<()>();
    let stderr_task = child
        .stderr
        .take()
        .map(|err| tokio::spawn(drain_ssh_stderr(err, Some(ready_tx))));

    let alive_mark = tokio::time::sleep(Duration::from_secs(SSH_ALIVE_MARK_SECS));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let mut ready_open = true;
    let exited = loop {
        tokio::select! {
            result = child.wait() => break Some(result),
            res = &mut ready_rx, if ready_open && !marked_connected => {
                ready_open = false;
                if res.is_ok() {
                    marked_connected = true;
                    status.set("connected", None, false);
                }
            }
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
        let abort_handle = handle.abort_handle();
        match tokio::time::timeout(Duration::from_secs(2), handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => (None, false),
            Err(_) => {
                abort_handle.abort();
                (None, false)
            }
        }
    } else {
        (None, false)
    };
    Ok(exited.map(|res| {
        let msg = last_err.unwrap_or_else(|| format!("exit: {res:?}"));
        (msg, forward_busy)
    }))
}
