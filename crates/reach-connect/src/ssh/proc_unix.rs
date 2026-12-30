//! Unix process-group containment and `waitid(WNOWAIT)` leader tracking for SSH child processes.

use crate::{
    ssh::{PROXY_ENV_VAR, SSH_ALIVE_MARK_SECS, drain_ssh_stderr},
    status::ConnectStatus,
};
use std::{ffi::c_int, process::Stdio, time::Duration};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

const SIGKILL: c_int = 9;

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
async fn wait_leader_exited(pid: u32) -> std::io::Result<()> {
    use std::ffi::c_uint;

    const P_PID: c_uint = 1;
    const WEXITED: c_int = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const WNOWAIT: c_int = 0x0100_0000;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const WNOWAIT: c_int = 0x0000_0020;

    #[repr(C, align(8))]
    struct RawSigInfo([u64; 16]);

    unsafe extern "C" {
        fn waitid(idtype: c_uint, id: c_uint, infop: *mut RawSigInfo, options: c_int) -> c_int;
    }

    let raw_id: c_uint = pid;
    tokio::task::spawn_blocking(move || {
        let mut info = RawSigInfo([0u64; 16]);
        loop {
            // SAFETY: `info` is 8-byte aligned and 128 bytes wide (>= POSIX siginfo_t).
            let rc = unsafe {
                waitid(
                    P_PID,
                    raw_id,
                    std::ptr::from_mut(&mut info),
                    WEXITED | WNOWAIT,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    })
    .await
    .map_err(std::io::Error::other)?
}

const HAS_WAITID_WNOWAIT: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
));

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
async fn wait_leader_exited(_pid: u32) -> std::io::Result<()> {
    std::future::pending().await
}

struct GroupOwner {
    pgid: Option<c_int>,
}

impl GroupOwner {
    fn attach(child: &tokio::process::Child) -> Self {
        let pgid = child.id().and_then(|id| c_int::try_from(id).ok());
        Self { pgid }
    }

    fn pgid(&self) -> Option<u32> {
        self.pgid.and_then(|p| u32::try_from(p).ok())
    }

    fn terminate(&mut self) {
        if let Some(pgid) = self.pgid.take()
            && pgid > 0
        {
            unsafe {
                let _ = kill(-pgid, SIGKILL);
            }
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for GroupOwner {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub(super) async fn run_attempt(
    ssh_args: &[String],
    proxy_env: Option<&str>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<Option<(String, bool)>, String> {
    let mut command = Command::new("ssh");
    command
        .args(ssh_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    if let Some(uri) = proxy_env {
        command.env(PROXY_ENV_VAR, uri);
    } else {
        command.env_remove(PROXY_ENV_VAR);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start ssh: {error}"))?;
    let mut owner = GroupOwner::attach(&child);

    let (ready_tx, mut ready_rx) = tokio::sync::oneshot::channel::<()>();
    let stderr_task = child
        .stderr
        .take()
        .map(|err| tokio::spawn(drain_ssh_stderr(err, Some(ready_tx))));

    let alive_mark = tokio::time::sleep(Duration::from_secs(SSH_ALIVE_MARK_SECS));
    tokio::pin!(alive_mark);
    let mut marked_connected = false;
    let mut ready_open = true;
    let leader_pid = owner.pgid();
    let wait_leader = async {
        if !HAS_WAITID_WNOWAIT {
            std::future::pending::<std::io::Result<()>>().await
        } else if let Some(pid) = leader_pid {
            wait_leader_exited(pid).await
        } else {
            Err(std::io::Error::other("missing process group id"))
        }
    };
    tokio::pin!(wait_leader);

    let exited = loop {
        tokio::select! {
            wait_res = &mut wait_leader, if HAS_WAITID_WNOWAIT => {
                if let Err(e) = wait_res {
                    crate::log_util::log_warn(
                        "ssh",
                        &format!("wait_leader_exited failed: {e}; terminating process group before child.wait()"),
                    );
                }
                // Always terminate the process group BEFORE child.wait() reaps the leader PID
                // to prevent signaling a recycled PGID.
                owner.terminate();
                let result = child.wait().await;
                owner.disarm();
                break Some(result);
            }
            result = child.wait(), if !HAS_WAITID_WNOWAIT => {
                owner.disarm();
                break Some(result);
            }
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
                owner.terminate();
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                owner.disarm();
                break None;
            }
        }
    };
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
