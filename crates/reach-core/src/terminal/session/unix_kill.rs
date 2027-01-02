#![cfg(not(windows))]

use std::{
    ffi::{c_int, c_short},
    io,
    os::unix::io::RawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
    time::Duration,
};

pub(super) const SIGHUP: c_int = 1;
pub(super) const SIGKILL: c_int = 9;
pub(super) const SIGTERM: c_int = 15;
const ESRCH: i32 = 3;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
pub(super) const EIO: Option<i32> = Some(5);
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
)))]
pub(super) const EIO: Option<i32> = None;
const POLLIN: c_short = 0x0001;
const ESCALATE_GRACE: Duration = Duration::from_millis(500);
const ESCALATE_POLL: Duration = Duration::from_millis(25);

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
type Nfds = std::ffi::c_ulong;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
type Nfds = std::ffi::c_uint;

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn poll(fds: *mut PollFd, nfds: Nfds, timeout: c_int) -> c_int;
}

pub(super) fn dup_fd(fd: RawFd) -> Option<std::os::unix::io::OwnedFd> {
    if fd < 0 {
        return None;
    }
    // SAFETY: Caller passes a live file descriptor owned by the PTY master for the duration
    // of this call; `try_clone_to_owned` atomically duplicates it with `FD_CLOEXEC`.
    unsafe { std::os::unix::io::BorrowedFd::borrow_raw(fd) }
        .try_clone_to_owned()
        .ok()
}

/// Wait until `fd` is readable (or hung up / errored) up to `timeout_ms`.
/// Returns `Ok(true)` if `read(2)` should proceed, `Ok(false)` on timeout.
pub(super) fn wait_readable(fd: RawFd, timeout_ms: c_int) -> io::Result<bool> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` is a valid stack-allocated `PollFd` with `nfds = 1`, and `fd` is
        // owned by the caller's live pipe reader for the duration of this call.
        let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if rc > 0 {
            return Ok(true);
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

pub(super) fn send_pgid(pgid: c_int, sig: c_int) -> io::Result<()> {
    if pgid <= 0 {
        return Ok(());
    }
    // SAFETY: `pgid > 0`, so `-pgid` signals a process group rather than all processes.
    if unsafe { kill(-pgid, sig) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ESRCH) {
        return Ok(());
    }
    Err(err)
}

pub(super) fn terminate_pgid_with_escalation(
    pgid: c_int,
    exited: Arc<AtomicBool>,
    escalating: &Arc<AtomicBool>,
) -> io::Result<()> {
    if pgid <= 0 || exited.load(Ordering::Acquire) {
        return Ok(());
    }
    send_pgid(pgid, SIGTERM)?;
    if escalating.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let _ = std::thread::Builder::new()
        .name("reach-piped-kill-escalate".into())
        .spawn(move || {
            let deadline = std::time::Instant::now() + ESCALATE_GRACE;
            while std::time::Instant::now() < deadline {
                if exited.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(ESCALATE_POLL);
            }
            if !exited.load(Ordering::Acquire) {
                let _ = send_pgid(pgid, SIGKILL);
            }
        });
    Ok(())
}

#[derive(Debug)]
pub(super) struct UnixPtyKiller {
    pgid: c_int,
    fg_pgid: Arc<AtomicI32>,
    exited: Arc<AtomicBool>,
    escalating: Arc<AtomicBool>,
    fallback: Box<dyn portable_pty::ChildKiller + Send + Sync>,
}

impl UnixPtyKiller {
    pub(super) fn new(
        pgid: c_int,
        fg_pgid: Arc<AtomicI32>,
        exited: Arc<AtomicBool>,
        fallback: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    ) -> Self {
        Self {
            pgid,
            fg_pgid,
            exited,
            escalating: Arc::new(AtomicBool::new(false)),
            fallback,
        }
    }
}

impl portable_pty::ChildKiller for UnixPtyKiller {
    fn kill(&mut self) -> io::Result<()> {
        if self.exited.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.pgid <= 0 {
            return match self.fallback.kill() {
                Ok(()) => Ok(()),
                Err(e) if e.raw_os_error() == Some(ESRCH) => Ok(()),
                Err(e) => Err(e),
            };
        }
        let fg = self.fg_pgid.load(Ordering::Acquire);
        send_pgid(self.pgid, SIGHUP)?;
        send_pgid(self.pgid, SIGTERM)?;
        if fg > 0 && fg != self.pgid {
            let _ = send_pgid(fg, SIGHUP);
            let _ = send_pgid(fg, SIGTERM);
        }
        if !self.exited.load(Ordering::Acquire) && !self.escalating.swap(true, Ordering::AcqRel) {
            let pgid = self.pgid;
            let fg_pgid = self.fg_pgid.clone();
            let exited = self.exited.clone();
            let _ = std::thread::Builder::new()
                .name("reach-pty-kill-escalate".into())
                .spawn(move || {
                    let deadline = std::time::Instant::now() + ESCALATE_GRACE;
                    while std::time::Instant::now() < deadline {
                        if exited.load(Ordering::Acquire) {
                            return;
                        }
                        std::thread::sleep(ESCALATE_POLL);
                    }
                    if !exited.load(Ordering::Acquire) {
                        let _ = send_pgid(pgid, SIGKILL);
                        let fg = fg_pgid.load(Ordering::Acquire);
                        if fg > 0 && fg != pgid {
                            let _ = send_pgid(fg, SIGKILL);
                        }
                    }
                });
        }
        Ok(())
    }

    fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
        Box::new(Self {
            pgid: self.pgid,
            fg_pgid: self.fg_pgid.clone(),
            exited: self.exited.clone(),
            escalating: self.escalating.clone(),
            fallback: self.fallback.clone_killer(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portable_pty::ChildKiller;

    #[derive(Debug)]
    struct NeverKill;
    impl portable_pty::ChildKiller for NeverKill {
        fn kill(&mut self) -> io::Result<()> {
            panic!("fallback killer must not be called when exited is true");
        }
        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(NeverKill)
        }
    }

    #[test]
    fn exited_flag_short_circuits_pgid_and_pty_kill() {
        let exited = Arc::new(AtomicBool::new(true));
        let escalating = Arc::new(AtomicBool::new(false));
        assert!(terminate_pgid_with_escalation(999_999, exited.clone(), &escalating).is_ok());
        assert!(!escalating.load(Ordering::Acquire));

        let fg_pgid = Arc::new(AtomicI32::new(999_998));
        let mut pty_killer = UnixPtyKiller::new(999_999, fg_pgid, exited, Box::new(NeverKill));
        assert!(pty_killer.kill().is_ok());
    }
}
