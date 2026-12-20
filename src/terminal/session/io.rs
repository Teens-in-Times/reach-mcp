use super::*;

#[cfg(not(windows))]
pub(super) mod unix_kill {
    use std::{
        ffi::c_int,
        io,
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
    const ESCALATE_GRACE: Duration = Duration::from_millis(500);
    const ESCALATE_POLL: Duration = Duration::from_millis(25);

    unsafe extern "C" {
        fn kill(pid: c_int, sig: c_int) -> c_int;
    }

    pub(super) fn send_pgid(pgid: c_int, sig: c_int) -> io::Result<()> {
        if pgid <= 0 {
            return Ok(());
        }
        if unsafe { kill(-pgid, sig) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ESRCH) {
            return Ok(());
        }
        Err(err)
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
            if !self.exited.load(Ordering::Acquire) && !self.escalating.swap(true, Ordering::AcqRel)
            {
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
}

// Field order is load-bearing: `sender` MUST drop before `master` so the input worker
// stops and closes its PTY writer before `master` (and ConPTY) is torn down.
pub(crate) struct Controls {
    pub(crate) sender: InputSender,
    pub(crate) master: Box<dyn MasterPty + Send>,
    pub(crate) killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
    #[cfg(not(windows))]
    pub(crate) fg_pgid: Arc<std::sync::atomic::AtomicI32>,
}

impl Controls {
    pub(super) fn refresh_fg_pgid(&self) {
        #[cfg(not(windows))]
        if let Some(fg) = self.master.process_group_leader() {
            self.fg_pgid.store(fg as std::ffi::c_int, Ordering::Release);
        }
    }
}

pub(super) fn spawn_output_thread(
    read_session: Arc<Session>,
    mut reader: Box<dyn Read + Send>,
    responses: ResponseSender,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-output".into())
        .spawn(move || {
            let mut b = [0; 8192];
            let mut response_dropped = false;
            loop {
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        let replies = lock_or_recover(&read_session.output)
                            .as_mut()
                            .map(|o| o.push(&b[..n]))
                            .unwrap_or_default();
                        read_session.changed.notify_waiters();
                        for r in replies {
                            if !responses.try_send(r) && !response_dropped {
                                response_dropped = true;
                                read_session.update(|r| {
                                    r.error = Some(Failure::new(
                                        Code::CapacityExceeded,
                                        "Terminal response queue saturated",
                                        "Reduce input traffic and inspect the screen; a terminal query response was dropped.",
                                    ));
                                });
                            }
                        }
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::BrokenPipe {
                            read_session.update(|r| {
                                r.error = Some(e.into());
                                if r.state.active() {
                                    r.state = State::Closing;
                                    r.close_reason = Some(State::Interrupted);
                                }
                            });
                            // Destroying ConPTY on its drain thread can deadlock shutdown.
                            // Terminate the child here; the exit thread owns console teardown.
                            if let Some(c) = lock_or_recover(&read_session.controls).as_mut()
                            {
                                c.refresh_fg_pgid();
                                let _ = c.killer.kill();
                            }
                        }
                        break;
                    }
                }
            }
            read_session.update(|r| r.output_closed = true);
        })
}

pub(super) fn spawn_input_thread(
    mut writer: Box<dyn Write + Send>,
    receiver: InputReceiver,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-input".into())
        .spawn(move || {
            while let Some(message) = receiver.recv() {
                match message {
                    Message::Input(b, sent) => {
                        if !matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued) {
                            continue;
                        }
                        let result = writer.write_all(&b).and_then(|()| writer.flush());
                        let mut delivery = lock_or_recover(&sent.delivery);
                        if matches!(delivery.0, Delivery::Queued) {
                            *delivery = match result {
                                Ok(()) => (Delivery::Written, None),
                                Err(e) => (
                                    Delivery::Unknown,
                                    Some(Failure::new(
                                        Code::Io,
                                        e.to_string(),
                                        "Input may have been partly delivered. Inspect the terminal; do not resend under a new ID.",
                                    )),
                                ),
                            };
                            sent.changed.notify_waiters();
                        }
                    }
                    Message::Response(b) => {
                        let _ = writer.write_all(&b).and_then(|()| writer.flush());
                    }
                }
            }
        })
}

pub(super) fn spawn_exit_thread(
    exit_session: Arc<Session>,
    mut child: Box<dyn portable_pty::Child + Send + Sync>,
    #[cfg(not(windows))] pgid: std::ffi::c_int,
    #[cfg(not(windows))] fg_pgid: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(not(windows))] exited: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-exit".into())
        .spawn(move || {
            let result = child.wait();
            let controls = lock_or_recover(&exit_session.controls).take();
            if let Some(ref c) = controls {
                c.refresh_fg_pgid();
            }
            #[cfg(not(windows))]
            {
                exited.store(true, Ordering::Release);
                if pgid > 0 {
                    let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
                }
                let fg = fg_pgid.load(Ordering::Acquire);
                if fg > 0 && fg != pgid {
                    let _ = unix_kill::send_pgid(fg, unix_kill::SIGKILL);
                }
            }
            drop(controls);
            exit_session.update(|r| {
                if r.state.active() {
                    r.state = r.close_reason.unwrap_or(if result.is_ok() {
                        State::Exited
                    } else {
                        State::Interrupted
                    });
                    r.ended_ms = Some(now());
                }
                match result {
                    Ok(status) => r.exit_code = Some(status.exit_code()),
                    Err(e) => r.error = Some(e.into()),
                }
            });
        })
}

pub(super) fn spawn(
    s: Arc<Session>,
    command: CommandBuilder,
    rows: u16,
    cols: u16,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = lock_or_recover(&s.lifecycle);
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            "Terminal creation was cancelled",
            "Inspect the terminal lifecycle.",
        ));
    }
    #[cfg(windows)]
    let system: Box<dyn portable_pty::PtySystem + Send> = Box::new(crate::windows_pty::System {
        limits: exec_limits.clone(),
    });
    #[cfg(not(windows))]
    let _ = exec_limits;
    #[cfg(not(windows))]
    let system = portable_pty::native_pty_system();
    let pair = system.openpty(size(rows, cols)).map_err(Failure::from)?;
    let reader = pair.master.try_clone_reader().map_err(Failure::from)?;
    let writer = pair.master.take_writer().map_err(Failure::from)?;
    // Drain output before spawning: ConPTY creation/startup can issue terminal queries.
    let (sender, responses, receiver) = input_channel();
    spawn_output_thread(s.clone(), reader, responses)?;
    spawn_input_thread(writer, receiver)?;
    let child = pair.slave.spawn_command(command).map_err(Failure::from)?;
    drop(pair.slave);
    let pid = child.process_id();
    #[cfg(not(windows))]
    let (pgid, fg_pgid, exited, killer): (
        std::ffi::c_int,
        Arc<std::sync::atomic::AtomicI32>,
        Arc<AtomicBool>,
        Box<dyn portable_pty::ChildKiller + Send + Sync>,
    ) = {
        let pgid = pid
            .and_then(|id| std::ffi::c_int::try_from(id).ok())
            .unwrap_or(0);
        let fg_pgid = Arc::new(std::sync::atomic::AtomicI32::new(
            pair.master
                .process_group_leader()
                .map_or(0, |fg| fg as std::ffi::c_int),
        ));
        let exited = Arc::new(AtomicBool::new(false));
        let killer: Box<dyn portable_pty::ChildKiller + Send + Sync> =
            Box::new(unix_kill::UnixPtyKiller::new(
                pgid,
                fg_pgid.clone(),
                exited.clone(),
                child.clone_killer(),
            ));
        (pgid, fg_pgid, exited, killer)
    };
    #[cfg(windows)]
    let killer = child.clone_killer();
    *lock_or_recover(&s.controls) = Some(Controls {
        sender,
        master: pair.master,
        killer,
        #[cfg(not(windows))]
        fg_pgid: fg_pgid.clone(),
    });
    let mut should_close = false;
    s.update(|r| {
        r.pid = pid;
        if r.state == State::Starting {
            r.state = State::Running;
        } else {
            should_close = true;
        }
    });
    drop(lifecycle);
    spawn_exit_thread(
        s.clone(),
        child,
        #[cfg(not(windows))]
        pgid,
        #[cfg(not(windows))]
        fg_pgid,
        #[cfg(not(windows))]
        exited,
    )?;
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}
