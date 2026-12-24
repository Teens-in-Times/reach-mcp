use super::*;
use std::collections::BTreeMap;

/// Registers `controls` on `s` and transitions `Starting -> Running` under `lifecycle`.
/// Returns `true` if the session was already cancelled/closed and must be closed after spawn.
fn activate_session(s: &Session, pid: Option<u32>, controls: Controls) -> bool {
    *lock_or_recover(&s.controls) = Some(controls);
    let mut should_close = false;
    s.update(|r| {
        r.pid = pid;
        if r.state == State::Starting {
            r.state = State::Running;
        } else {
            should_close = true;
        }
    });
    should_close
}

/// Shared rollback when spawning the exit-watcher thread fails.
fn finalize_exit_thread_spawn_failure(
    s: &Session,
    err: std::io::Error,
    mark_output_closed: bool,
) -> Failure {
    let controls = lock_or_recover(&s.controls).take();
    drop(controls);
    s.update(|r| {
        r.state = State::Interrupted;
        r.ended_ms = Some(now());
        if mark_output_closed {
            r.output_closed = true;
        }
    });
    if mark_output_closed {
        s.mark_output_drained();
        s.mark_exited();
    }
    err.into()
}

#[cfg(not(windows))]
fn spawn_piped_io_pair(
    s: &Arc<Session>,
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    stop_reading: &Arc<AtomicBool>,
) -> Result<InputSender> {
    let (sender, _responses, receiver) = input_channel();
    let open_streams = Arc::new(AtomicUsize::new(2));
    spawn_piped_stream_thread_unix(
        "reach-piped-stdout",
        Arc::clone(s),
        stdout,
        Arc::clone(&open_streams),
        Arc::clone(stop_reading),
    )?;
    spawn_piped_stream_thread_unix(
        "reach-piped-stderr",
        Arc::clone(s),
        stderr,
        open_streams,
        Arc::clone(stop_reading),
    )?;
    spawn_input_thread(Box::new(stdin), receiver)?;
    Ok(sender)
}

#[cfg(windows)]
fn spawn_piped_io_pair(
    s: &Arc<Session>,
    stdin: std::fs::File,
    stdout: std::fs::File,
    stderr: std::fs::File,
) -> Result<InputSender> {
    let (sender, _responses, receiver) = input_channel();
    let open_streams = Arc::new(AtomicUsize::new(2));
    spawn_piped_stream_thread(
        "reach-piped-stdout",
        Arc::clone(s),
        Box::new(stdout),
        Arc::clone(&open_streams),
    )?;
    spawn_piped_stream_thread(
        "reach-piped-stderr",
        Arc::clone(s),
        Box::new(stderr),
        open_streams,
    )?;
    spawn_input_thread(Box::new(stdin), receiver)?;
    Ok(sender)
}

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
        Arc::clone(&s),
        reader,
        #[cfg(not(windows))]
        poll_fd,
        responses,
        Arc::clone(&stop_reading),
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
                Arc::clone(&fg_pgid),
                Arc::clone(&exited),
                child.clone_killer(),
            ));
        (pgid, fg_pgid, exited, killer)
    };
    #[cfg(windows)]
    let killer = child.clone_killer();
    let should_close = activate_session(
        &s,
        pid,
        Controls {
            sender,
            backend: BackendControls::Pty {
                master: pair.master,
                killer,
                #[cfg(not(windows))]
                fg_pgid: Arc::clone(&fg_pgid),
            },
        },
    );
    drop(lifecycle);
    let child_cell = Arc::new(std::sync::Mutex::new(Some(child)));
    if let Err(err) = spawn_exit_thread(
        Arc::clone(&s),
        Arc::clone(&child_cell),
        Arc::clone(&stop_reading),
        #[cfg(not(windows))]
        pgid,
        #[cfg(not(windows))]
        Arc::clone(&fg_pgid),
        #[cfg(not(windows))]
        Arc::clone(&exited),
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
        return Err(finalize_exit_thread_spawn_failure(&s, err, false));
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

    let stop_reading = Arc::new(AtomicBool::new(false));
    let sender = match spawn_piped_io_pair(&s, stdin, stdout, stderr, &stop_reading) {
        Ok(sender) => sender,
        Err(err) => {
            stop_reading.store(true, Ordering::Release);
            if pgid > 0 {
                let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    let should_close = activate_session(
        &s,
        pid,
        Controls {
            sender,
            backend: BackendControls::Piped {
                pgid,
                exited: Arc::clone(&exited),
                escalating: Arc::new(AtomicBool::new(false)),
            },
        },
    );
    drop(lifecycle);

    let child_cell = Arc::new(std::sync::Mutex::new(Some(child)));
    let exit_session = Arc::clone(&s);
    let exit_child = Arc::clone(&child_cell);
    let exit_exited = Arc::clone(&exited);
    let exit_stop_reading = Arc::clone(&stop_reading);
    if let Err(err) = std::thread::Builder::new()
        .name("reach-piped-exit".into())
        .spawn(move || {
            let Some(mut child) = lock_or_recover(&exit_child).take() else {
                return;
            };
            if pgid > 0 {
                match wait_leader_exited_sync(child.id()) {
                    Ok(()) => {
                        let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
                    }
                    Err(e) => {
                        eprintln!(
                            "reach-mcp: wait_leader_exited_sync failed for piped pid={}: {e}; skipping pgid kill",
                            child.id()
                        );
                    }
                }
            }
            // Mark exited before reaping `child` so concurrent `close()` cannot signal
            // a recycled PGID between `child.wait()` and `exit_exited.store(true)`.
            exit_exited.store(true, Ordering::Release);
            let result = child.wait();
            let controls = lock_or_recover(&exit_session.controls).take();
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
        return Err(finalize_exit_thread_spawn_failure(&s, err, true));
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
    let job = spawned.job;
    const JOB_TERMINATE_GRACE: Duration = Duration::from_millis(400);
    let Some(stdin) = spawned.stdin else {
        let _ = job.terminate_and_wait(Some(&spawned.process), JOB_TERMINATE_GRACE);
        return Err(Failure::new(
            Code::Internal,
            "missing stdin pipe",
            "Retry proc_open.",
        ));
    };

    let sender = match spawn_piped_io_pair(&s, stdin, spawned.stdout, spawned.stderr) {
        Ok(sender) => sender,
        Err(err) => {
            let _ = job.terminate_and_wait(Some(&spawned.process), JOB_TERMINATE_GRACE);
            return Err(err);
        }
    };

    let should_close = activate_session(
        &s,
        pid,
        Controls {
            sender,
            backend: BackendControls::Piped {
                job: Arc::clone(&job),
            },
        },
    );
    drop(lifecycle);

    let exit_session = Arc::clone(&s);
    let exit_job = Arc::clone(&job);
    let process = Arc::new(spawned.process);
    let exit_process = Arc::clone(&process);
    if let Err(err) = std::thread::Builder::new()
        .name("reach-piped-exit".into())
        .spawn(move || {
            let result = crate::windows_pty::wait_process(&exit_process);
            let controls = lock_or_recover(&exit_session.controls).take();
            let _ = exit_job.terminate_and_wait(Some(&exit_process), JOB_TERMINATE_GRACE);
            drop(controls);
            let drained = exit_session.wait_output_drained(Duration::from_millis(500));
            let (code, err) = match result {
                Ok(code) => (code.map(|c| c as u32), None),
                Err(e) => (None, Some(Failure::from(e))),
            };
            finalize_piped_exit(&exit_session, code, err, drained);
        })
    {
        let _ = job.terminate_and_wait(Some(&process), JOB_TERMINATE_GRACE);
        return Err(finalize_exit_thread_spawn_failure(&s, err, true));
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
pub(super) fn wait_leader_exited_sync(pid: u32) -> std::io::Result<()> {
    use std::ffi::{c_int, c_uint};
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

    let mut info = RawSigInfo([0u64; 16]);
    loop {
        // SAFETY: `info` is 8-byte aligned and 128 bytes wide (>= POSIX siginfo_t).
        let rc = unsafe { waitid(P_PID, pid, &mut info, WEXITED | WNOWAIT) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))
))]
pub(super) fn wait_leader_exited_sync(_pid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "waitid(WNOWAIT) constants are not configured for this Unix target",
    ))
}
