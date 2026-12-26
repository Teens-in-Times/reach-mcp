#[cfg(unix)]
pub(super) use super::piped::wait_leader_exited_sync;
use super::*;

/// Registers `controls` on `s` and transitions `Starting -> Running` under `lifecycle`.
/// Returns `true` if the session was already cancelled/closed and must be closed after spawn.
pub(super) fn activate_session(s: &Session, pid: Option<u32>, controls: Controls) -> bool {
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
pub(super) fn finalize_exit_thread_spawn_failure(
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
