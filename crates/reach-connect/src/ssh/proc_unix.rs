//! Unix process-group containment and `waitid(WNOWAIT)` leader tracking for SSH child processes.

use crate::{sanitize::record_tunnel_stderr_line, ssh::PROXY_ENV_VAR, status::ConnectStatus};
use std::{ffi::c_int, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};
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

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
async fn wait_leader_exited(_pid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "waitid(WNOWAIT) not configured for this Unix target",
    ))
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
    let leader_pid = owner.pgid();
    let wait_leader = async {
        if let Some(pid) = leader_pid {
            wait_leader_exited(pid).await
        } else {
            Err(std::io::Error::other("missing process group id"))
        }
    };
    tokio::pin!(wait_leader);

    let exited = loop {
        tokio::select! {
            wait_res = &mut wait_leader => {
                match wait_res {
                    Ok(()) => owner.terminate(),
                    Err(e) => {
                        eprintln!("reach-connect: wait_leader_exited failed: {e}; falling back to child.wait()");
                    }
                }
                let result = child.wait().await;
                owner.terminate();
                owner.disarm();
                break Some(result);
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
