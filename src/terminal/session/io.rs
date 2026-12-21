use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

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

pub(crate) enum BackendControls {
    Pty {
        master: Box<dyn MasterPty + Send>,
        killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
        #[cfg(not(windows))]
        fg_pgid: Arc<std::sync::atomic::AtomicI32>,
    },
    Piped {
        #[cfg(windows)]
        job: Arc<crate::windows_pty::Job>,
        #[cfg(not(windows))]
        pgid: std::ffi::c_int,
        #[cfg(not(windows))]
        exited: Arc<AtomicBool>,
        #[cfg(not(windows))]
        escalating: Arc<AtomicBool>,
    },
}

// Field order is load-bearing: `sender` MUST drop before `backend` so the input worker
// stops and closes its stdin/PTY writer before `master` (and ConPTY) or Job is torn down.
pub(crate) struct Controls {
    pub(crate) sender: InputSender,
    pub(crate) backend: BackendControls,
}

impl Controls {
    pub(super) fn refresh_fg_pgid(&self) {
        #[cfg(not(windows))]
        if let BackendControls::Pty {
            master, fg_pgid, ..
        } = &self.backend
            && let Some(fg) = master.process_group_leader()
        {
            fg_pgid.store(fg as std::ffi::c_int, Ordering::Release);
        }
    }

    pub(super) fn kill(&mut self) -> std::io::Result<()> {
        self.refresh_fg_pgid();
        match &mut self.backend {
            BackendControls::Pty { killer, .. } => killer.kill(),
            #[cfg(windows)]
            BackendControls::Piped { job } => job
                .terminate()
                .map_err(|e| std::io::Error::other(e.to_string())),
            #[cfg(not(windows))]
            BackendControls::Piped {
                pgid,
                exited,
                escalating,
            } => unix_kill::terminate_pgid_with_escalation(*pgid, exited.clone(), escalating),
        }
    }

    pub(super) fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        match &self.backend {
            BackendControls::Pty { master, .. } => {
                master.resize(size(rows, cols)).map_err(Failure::from)
            }
            BackendControls::Piped { .. } => Err(Failure::invalid(
                "resize is only supported for pty: true processes",
            )),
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
                            if let Some(c) = lock_or_recover(&read_session.controls).as_mut() {
                                let _ = c.kill();
                            }
                        }
                        break;
                    }
                }
            }
            read_session.update(|r| r.output_closed = true);
            read_session.mark_output_drained();
        })
}

fn spawn_piped_stream_thread(
    name: &'static str,
    read_session: Arc<Session>,
    mut reader: Box<dyn Read + Send>,
    open_streams: Arc<AtomicUsize>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut b = [0; 8192];
            loop {
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = lock_or_recover(&read_session.output)
                            .as_mut()
                            .map(|o| o.push(&b[..n]));
                        read_session.changed.notify_waiters();
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::BrokenPipe {
                            read_session.update(|r| {
                                r.error = Some(e.into());
                            });
                        }
                        break;
                    }
                }
            }
            if open_streams.fetch_sub(1, Ordering::AcqRel) == 1 {
                read_session.update(|r| r.output_closed = true);
                read_session.mark_output_drained();
            }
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
                    Message::Input(b, eof, sent) => {
                        if !matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued) {
                            continue;
                        }
                        let result = if b.is_empty() {
                            Ok(())
                        } else {
                            writer.write_all(&b).and_then(|()| writer.flush())
                        };
                        let mut delivery = lock_or_recover(&sent.delivery);
                        if matches!(delivery.0, Delivery::Queued) {
                            *delivery = match result {
                                Ok(()) => (Delivery::Written, None),
                                Err(e) => (
                                    Delivery::Unknown,
                                    Some(Failure::new(
                                        Code::Io,
                                        e.to_string(),
                                        "Input may have been partly delivered. Inspect the process output; do not resend under a new ID.",
                                    )),
                                ),
                            };
                            sent.changed.notify_waiters();
                        }
                        if eof {
                            // Dropping `writer` closes the child's stdin pipe cleanly (EOF).
                            break;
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
    child_cell: Arc<std::sync::Mutex<Option<Box<dyn portable_pty::Child + Send + Sync>>>>,
    #[cfg(not(windows))] pgid: std::ffi::c_int,
    #[cfg(not(windows))] fg_pgid: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(not(windows))] exited: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-exit".into())
        .spawn(move || {
            let Some(mut child) = lock_or_recover(&child_cell).take() else {
                return;
            };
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
            let _ = exit_session.wait_output_drained(Duration::from_millis(500));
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
            exit_session.mark_exited();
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
            "Inspect the process lifecycle.",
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
        backend: BackendControls::Pty {
            master: pair.master,
            killer,
            #[cfg(not(windows))]
            fg_pgid: fg_pgid.clone(),
        },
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
    let child_cell = Arc::new(std::sync::Mutex::new(Some(child)));
    if let Err(err) = spawn_exit_thread(
        s.clone(),
        child_cell.clone(),
        #[cfg(not(windows))]
        pgid,
        #[cfg(not(windows))]
        fg_pgid.clone(),
        #[cfg(not(windows))]
        exited.clone(),
    ) {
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
        let controls = lock_or_recover(&s.controls).take();
        drop(controls);
        if let Some(mut c) = lock_or_recover(&child_cell).take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        s.update(|r| {
            r.state = State::Interrupted;
            r.ended_ms = Some(now());
        });
        return Err(err.into());
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

#[cfg(not(windows))]
pub(super) fn spawn_piped(
    s: Arc<Session>,
    cwd: &Path,
    command: Option<&str>,
    argv: Option<&[String]>,
    env: &BTreeMap<String, String>,
    _default_shell: crate::ShellKind,
    _exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    use std::process::{Command, Stdio};
    let lifecycle = lock_or_recover(&s.lifecycle);
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            "Process creation was cancelled",
            "Inspect the process lifecycle.",
        ));
    }
    let mut extra_env = env.clone();
    crate::process::inject_default_utf8_env(&mut extra_env);
    let mut cmd = if let Some(argv) = argv {
        let mut c = Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    } else {
        let mut c = Command::new("bash");
        c.arg("-c").arg(command.unwrap_or(""));
        c
    };
    cmd.current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(Failure::from)?;
    let pid = Some(child.id());
    let pgid = std::ffi::c_int::try_from(child.id()).unwrap_or(0);
    let exited = Arc::new(AtomicBool::new(false));
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Failure::new(Code::Internal, "missing stdin pipe", "Retry proc_open."))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Failure::new(Code::Internal, "missing stdout pipe", "Retry proc_open."))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| Failure::new(Code::Internal, "missing stderr pipe", "Retry proc_open."))?;

    let (sender, _responses, receiver) = input_channel();
    let open_streams = Arc::new(AtomicUsize::new(2));
    let init_res = (|| -> Result<()> {
        spawn_piped_stream_thread(
            "reach-piped-stdout",
            s.clone(),
            Box::new(stdout),
            open_streams.clone(),
        )?;
        spawn_piped_stream_thread(
            "reach-piped-stderr",
            s.clone(),
            Box::new(stderr),
            open_streams,
        )?;
        spawn_input_thread(Box::new(stdin), receiver)?;
        Ok(())
    })();
    if let Err(err) = init_res {
        if pgid > 0 {
            let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    *lock_or_recover(&s.controls) = Some(Controls {
        sender,
        backend: BackendControls::Piped {
            pgid,
            exited: exited.clone(),
            escalating: Arc::new(AtomicBool::new(false)),
        },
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

    let exit_session = s.clone();
    let child_cell = Arc::new(std::sync::Mutex::new(Some(child)));
    let exit_child = child_cell.clone();
    let exit_exited = exited.clone();
    if let Err(err) = std::thread::Builder::new()
        .name("reach-piped-exit".into())
        .spawn(move || {
            let Some(mut child) = lock_or_recover(&exit_child).take() else {
                return;
            };
            let result = child.wait();
            exit_exited.store(true, Ordering::Release);
            let controls = lock_or_recover(&exit_session.controls).take();
            if pgid > 0 {
                let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
            }
            drop(controls);
            let _ = exit_session.wait_output_drained(Duration::from_millis(500));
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
                    Ok(status) => {
                        r.exit_code = status.code().map(|c| c as u32);
                    }
                    Err(e) => r.error = Some(e.into()),
                }
            });
            exit_session.mark_exited();
        })
    {
        exited.store(true, Ordering::Release);
        if pgid > 0 {
            let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
        }
        let controls = lock_or_recover(&s.controls).take();
        drop(controls);
        if let Some(mut c) = lock_or_recover(&child_cell).take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        s.update(|r| {
            r.state = State::Interrupted;
            r.ended_ms = Some(now());
        });
        return Err(err.into());
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn spawn_piped(
    s: Arc<Session>,
    cwd: &Path,
    command: Option<&str>,
    argv: Option<&[String]>,
    env: &BTreeMap<String, String>,
    default_shell: crate::ShellKind,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = lock_or_recover(&s.lifecycle);
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            "Process creation was cancelled",
            "Inspect the process lifecycle.",
        ));
    }
    let spawned = if let Some(argv) = argv {
        let rest: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        crate::windows_pty::spawn_piped_in_job(
            &argv[0],
            crate::windows_pty::CommandLine::Args(&rest),
            cwd,
            env,
            true,
            exec_limits,
        )
        .map_err(Failure::from)?
    } else {
        crate::process::spawn_windows_shell(
            command.unwrap_or(""),
            cwd,
            env,
            true,
            default_shell,
            exec_limits,
            None,
        )
        .map_err(Failure::from)?
    };
    let pid = Some(spawned.pid);
    let job = spawned.job.clone();
    let Some(stdin) = spawned.stdin else {
        let _ = job.terminate();
        return Err(Failure::new(
            Code::Internal,
            "missing stdin pipe",
            "Retry proc_open.",
        ));
    };

    let (sender, _responses, receiver) = input_channel();
    let open_streams = Arc::new(AtomicUsize::new(2));
    let init_res = (|| -> Result<()> {
        spawn_piped_stream_thread(
            "reach-piped-stdout",
            s.clone(),
            Box::new(spawned.stdout),
            open_streams.clone(),
        )?;
        spawn_piped_stream_thread(
            "reach-piped-stderr",
            s.clone(),
            Box::new(spawned.stderr),
            open_streams,
        )?;
        spawn_input_thread(Box::new(stdin), receiver)?;
        Ok(())
    })();
    if let Err(err) = init_res {
        let _ = job.terminate();
        return Err(err);
    }

    *lock_or_recover(&s.controls) = Some(Controls {
        sender,
        backend: BackendControls::Piped { job: job.clone() },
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

    let exit_session = s.clone();
    let exit_job = job.clone();
    let process = spawned.process;
    if let Err(err) = std::thread::Builder::new()
        .name("reach-piped-exit".into())
        .spawn(move || {
            let result = crate::windows_pty::wait_process(&process);
            let controls = lock_or_recover(&exit_session.controls).take();
            let _ = exit_job.terminate();
            drop(controls);
            let _ = exit_session.wait_output_drained(Duration::from_millis(500));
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
                    Ok(code) => r.exit_code = code.map(|c| c as u32),
                    Err(e) => r.error = Some(Failure::from(e)),
                }
            });
            exit_session.mark_exited();
        })
    {
        let _ = job.terminate();
        let controls = lock_or_recover(&s.controls).take();
        drop(controls);
        s.update(|r| {
            r.state = State::Interrupted;
            r.ended_ms = Some(now());
        });
        s.mark_exited();
        return Err(err.into());
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}
