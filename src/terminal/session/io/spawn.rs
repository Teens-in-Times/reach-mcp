use super::*;
use std::collections::BTreeMap;

pub(in crate::terminal::session) fn spawn(
    s: Arc<Session>,
    command: CommandBuilder,
    rows: u16,
    cols: u16,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = lock_or_recover(&s.lifecycle);
    ensure_starting(&s, "Terminal creation was cancelled")?;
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
    let stop_reading = Arc::new(AtomicBool::new(false));
    #[cfg(not(windows))]
    let poll_fd = pair.master.as_raw_fd().and_then(unix_kill::dup_fd);
    spawn_output_thread(
        s.clone(),
        reader,
        #[cfg(not(windows))]
        poll_fd,
        responses,
        stop_reading.clone(),
    )?;
    if let Err(e) = spawn_input_thread(writer, receiver) {
        stop_reading.store(true, Ordering::Release);
        return Err(e.into());
    }
    let child = match pair.slave.spawn_command(command) {
        Ok(c) => c,
        Err(e) => {
            stop_reading.store(true, Ordering::Release);
            return Err(Failure::from(e));
        }
    };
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
        stop_reading.clone(),
        #[cfg(not(windows))]
        pgid,
        #[cfg(not(windows))]
        fg_pgid.clone(),
        #[cfg(not(windows))]
        exited.clone(),
    ) {
        stop_reading.store(true, Ordering::Release);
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
pub(in crate::terminal::session) fn spawn_piped(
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
    ensure_starting(&s, "Process creation was cancelled")?;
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
    let stop_reading = Arc::new(AtomicBool::new(false));
    let init_res = (|| -> Result<()> {
        spawn_piped_stream_thread_unix(
            "reach-piped-stdout",
            s.clone(),
            stdout,
            open_streams.clone(),
            stop_reading.clone(),
        )?;
        spawn_piped_stream_thread_unix(
            "reach-piped-stderr",
            s.clone(),
            stderr,
            open_streams,
            stop_reading.clone(),
        )?;
        spawn_input_thread(Box::new(stdin), receiver)?;
        Ok(())
    })();
    if let Err(err) = init_res {
        stop_reading.store(true, Ordering::Release);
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
    let exit_stop_reading = stop_reading.clone();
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
            let drained = exit_session.wait_output_drained(Duration::from_millis(500));
            if !drained {
                // An escaped grandchild (e.g. via setsid) may still hold stdout/stderr write ends;
                // stop poll-based reader threads so they close their read ends and never wedge
                // `output_closed` at `false`.
                exit_stop_reading.store(true, Ordering::Release);
            }
            let (code, err) = match result {
                Ok(status) => (status.code().map(|c| c as u32), None),
                Err(e) => (None, Some(e.into())),
            };
            finalize_piped_exit(&exit_session, code, err, drained);
        })
    {
        exited.store(true, Ordering::Release);
        stop_reading.store(true, Ordering::Release);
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
            r.output_closed = true;
        });
        s.mark_output_drained();
        s.mark_exited();
        return Err(err.into());
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

#[cfg(windows)]
pub(in crate::terminal::session) fn spawn_piped(
    s: Arc<Session>,
    cwd: &Path,
    command: Option<&str>,
    argv: Option<&[String]>,
    env: &BTreeMap<String, String>,
    default_shell: crate::ShellKind,
    exec_limits: &crate::config::ExecLimits,
) -> Result<()> {
    let lifecycle = lock_or_recover(&s.lifecycle);
    ensure_starting(&s, "Process creation was cancelled")?;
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
            let drained = exit_session.wait_output_drained(Duration::from_millis(500));
            let (code, err) = match result {
                Ok(code) => (code.map(|c| c as u32), None),
                Err(e) => (None, Some(Failure::from(e))),
            };
            finalize_piped_exit(&exit_session, code, err, drained);
        })
    {
        let _ = job.terminate();
        let controls = lock_or_recover(&s.controls).take();
        drop(controls);
        s.update(|r| {
            r.state = State::Interrupted;
            r.ended_ms = Some(now());
            r.output_closed = true;
        });
        s.mark_exited();
        s.mark_output_drained();
        return Err(err.into());
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}
