// Adapted in part from QwinkleTee/fastsh (MIT License)
//! PTY and piped process spawning, background reader/writer/exit threads, and BackendControls.

use super::stdin_io::{PipedStdinWriter, StdinFailureKind};
use super::*;
#[cfg(unix)]
use crate::process::tree::wait_leader_exited_sync;
use std::{collections::BTreeMap, path::Path, sync::atomic::AtomicUsize};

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
    let (pair, reader, reader_slot): (
        portable_pty::PtyPair,
        Box<dyn Read + Send>,
        ReaderHandleSlot,
    ) = {
        use std::os::windows::io::AsRawHandle;
        let (pair, reader_file) =
            crate::windows_pty::open_conpty_pair(size(rows, cols), exec_limits)
                .map_err(Failure::from)?;
        let slot = Arc::new(std::sync::Mutex::new(Some(
            reader_file.as_raw_handle() as usize
        )));
        (pair, Box::new(reader_file), slot)
    };
    #[cfg(not(windows))]
    let (pair, reader) = {
        let _ = exec_limits;
        let system = portable_pty::native_pty_system();
        let pair = system.openpty(size(rows, cols)).map_err(Failure::from)?;
        let reader = pair.master.try_clone_reader().map_err(Failure::from)?;
        (pair, reader)
    };
    let writer = pair.master.take_writer().map_err(Failure::from)?;
    // Drain output before spawning: ConPTY creation/startup can issue terminal queries.
    let (sender, responses, receiver) = input_channel();
    let stop_reading = Arc::new(AtomicBool::new(false));
    #[cfg(not(windows))]
    let poll_fd = pair.master.as_raw_fd().and_then(unix_kill::dup_fd);
    let output_handle = spawn_output_thread(
        Arc::clone(&s),
        reader,
        #[cfg(not(windows))]
        poll_fd,
        #[cfg(windows)]
        Arc::clone(&reader_slot),
        responses,
        Arc::clone(&stop_reading),
    )?;
    if let Err(e) = spawn_input_thread(writer, receiver) {
        stop_reading.store(true, Ordering::Release);
        #[cfg(windows)]
        cancel_and_join_reader(
            &reader_slot,
            Some(output_handle),
            Duration::from_millis(200),
        );
        #[cfg(not(windows))]
        drop(output_handle);
        return Err(e.into());
    }
    let child = match pair.slave.spawn_command(command) {
        Ok(c) => c,
        Err(e) => {
            stop_reading.store(true, Ordering::Release);
            #[cfg(windows)]
            cancel_and_join_reader(
                &reader_slot,
                Some(output_handle),
                Duration::from_millis(200),
            );
            #[cfg(not(windows))]
            drop(output_handle);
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
        #[cfg(windows)]
        Arc::clone(&reader_slot),
        #[cfg(windows)]
        output_handle,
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
        #[cfg(windows)]
        cancel_and_join_reader(&reader_slot, None, Duration::from_millis(200));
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
        PipedStream::Stdout,
        Arc::clone(s),
        stdout,
        Arc::clone(&open_streams),
        Arc::clone(stop_reading),
    )?;
    spawn_piped_stream_thread_unix(
        "reach-piped-stderr",
        PipedStream::Stderr,
        Arc::clone(s),
        stderr,
        open_streams,
        Arc::clone(stop_reading),
    )?;
    spawn_piped_input_thread(Arc::clone(s), PipedStdinWriter::new(stdin), receiver)?;
    Ok(sender)
}

#[cfg(windows)]
type PipedIoPair = (
    InputSender,
    ReaderHandleSlot,
    ReaderHandleSlot,
    std::thread::JoinHandle<()>,
    std::thread::JoinHandle<()>,
);

#[cfg(windows)]
fn spawn_piped_io_pair(
    s: &Arc<Session>,
    stdin: std::fs::File,
    stdout: std::fs::File,
    stderr: std::fs::File,
    stop_reading: &Arc<AtomicBool>,
) -> Result<PipedIoPair> {
    use std::os::windows::io::AsRawHandle;
    let (sender, _responses, receiver) = input_channel();
    let open_streams = Arc::new(AtomicUsize::new(2));
    let grace_armed = Arc::new(AtomicBool::new(false));
    let out_slot: ReaderHandleSlot =
        Arc::new(std::sync::Mutex::new(Some(stdout.as_raw_handle() as usize)));
    let err_slot: ReaderHandleSlot =
        Arc::new(std::sync::Mutex::new(Some(stderr.as_raw_handle() as usize)));
    let out_handle = spawn_piped_stream_thread(
        "reach-piped-stdout",
        PipedStream::Stdout,
        Arc::clone(s),
        Box::new(stdout),
        Arc::clone(&open_streams),
        Arc::clone(&out_slot),
        Arc::clone(stop_reading),
        Arc::clone(&grace_armed),
    )?;
    let err_handle = spawn_piped_stream_thread(
        "reach-piped-stderr",
        PipedStream::Stderr,
        Arc::clone(s),
        Box::new(stderr),
        open_streams,
        Arc::clone(&err_slot),
        Arc::clone(stop_reading),
        grace_armed,
    )?;
    spawn_piped_input_thread(Arc::clone(s), PipedStdinWriter::new(stdin), receiver)?;
    Ok((sender, out_slot, err_slot, out_handle, err_handle))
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
            s.stdin_shutdown.signal();
            stop_reading.store(true, Ordering::Release);
            if pgid > 0 {
                let _ = super::unix_kill::send_pgid(pgid, super::unix_kill::SIGKILL);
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
                        let _ = super::unix_kill::send_pgid(pgid, super::unix_kill::SIGKILL);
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
            exit_session.stdin_shutdown.signal();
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
        s.stdin_shutdown.signal();
        stop_reading.store(true, Ordering::Release);
        if pgid > 0 {
            let _ = super::unix_kill::send_pgid(pgid, super::unix_kill::SIGKILL);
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
        let mut args_tail: Vec<String> = argv[1..].to_vec();
        crate::process::maybe_inject_python_isolated_utf8(&argv[0], &mut args_tail, env);
        let rest: Vec<&str> = args_tail.iter().map(String::as_str).collect();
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

    let stop_reading = Arc::new(AtomicBool::new(false));
    let (sender, out_slot, err_slot, out_handle, err_handle) =
        match spawn_piped_io_pair(&s, stdin, spawned.stdout, spawned.stderr, &stop_reading) {
            Ok(tuple) => tuple,
            Err(err) => {
                s.stdin_shutdown.signal();
                stop_reading.store(true, Ordering::Release);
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
    let exit_stop = Arc::clone(&stop_reading);
    let exit_out_slot = Arc::clone(&out_slot);
    let exit_err_slot = Arc::clone(&err_slot);
    let reader_handles = Arc::new(std::sync::Mutex::new((Some(out_handle), Some(err_handle))));
    let exit_reader_handles = Arc::clone(&reader_handles);
    if let Err(err) = std::thread::Builder::new()
        .name("reach-piped-exit".into())
        .spawn(move || {
            let result = crate::windows_pty::wait_process(&exit_process);
            exit_session.stdin_shutdown.signal();
            let controls = lock_or_recover(&exit_session.controls).take();
            let _ = exit_job.terminate_and_wait(Some(&exit_process), JOB_TERMINATE_GRACE);
            drop(controls);
            let drained = exit_session.wait_output_drained(Duration::from_millis(500));
            if !drained {
                exit_stop.store(true, Ordering::Release);
                let (out_h, err_h) = {
                    let mut g = lock_or_recover(&exit_reader_handles);
                    (g.0.take(), g.1.take())
                };
                cancel_and_join_reader(&exit_out_slot, out_h, Duration::from_millis(200));
                cancel_and_join_reader(&exit_err_slot, err_h, Duration::from_millis(200));
            }
            let (code, err) = match result {
                Ok(code) => (code.map(|c| c as u32), None),
                Err(e) => (None, Some(Failure::from(e))),
            };
            finalize_piped_exit(&exit_session, code, err, drained);
        })
    {
        s.stdin_shutdown.signal();
        stop_reading.store(true, Ordering::Release);
        let (out_h, err_h) = {
            let mut g = lock_or_recover(&reader_handles);
            (g.0.take(), g.1.take())
        };
        cancel_and_join_reader(&out_slot, out_h, Duration::from_millis(200));
        cancel_and_join_reader(&err_slot, err_h, Duration::from_millis(200));
        let _ = job.terminate_and_wait(Some(&process), JOB_TERMINATE_GRACE);
        return Err(finalize_exit_thread_spawn_failure(&s, err, true));
    }
    if should_close {
        s.close(State::Interrupted);
    }
    Ok(())
}

#[cfg(windows)]
fn cancel_pipe_io(raw_handle: usize) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(
            hfile: windows_sys::Win32::Foundation::HANDLE,
            lpoverlapped: *const std::ffi::c_void,
        ) -> i32;
    }
    unsafe {
        let _ = CancelIoEx(
            raw_handle as windows_sys::Win32::Foundation::HANDLE,
            std::ptr::null(),
        );
    }
}

#[cfg(windows)]
type ReaderHandleSlot = Arc<std::sync::Mutex<Option<usize>>>;

#[cfg(windows)]
struct ReaderHandleGuard<R> {
    reader: Option<R>,
    handle_slot: ReaderHandleSlot,
}

#[cfg(windows)]
impl<R> Drop for ReaderHandleGuard<R> {
    fn drop(&mut self) {
        // Clear the slot before dropping `reader` even during panic unwinding,
        // preventing `CancelIoEx` from ever targeting a recycled Windows HANDLE.
        *lock_or_recover(&self.handle_slot) = None;
        let _ = self.reader.take();
    }
}

#[cfg(windows)]
fn cancel_and_join_reader(
    slot: &ReaderHandleSlot,
    handle: Option<std::thread::JoinHandle<()>>,
    budget: Duration,
) -> bool {
    let deadline = std::time::Instant::now() + budget;
    loop {
        {
            let guard = lock_or_recover(slot);
            match *guard {
                Some(h) => cancel_pipe_io(h),
                None => break,
            }
        }
        if handle.as_ref().is_some_and(|h| h.is_finished()) || std::time::Instant::now() >= deadline
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if let Some(h) = handle
        && h.is_finished()
    {
        let _ = h.join();
        return true;
    }
    lock_or_recover(slot).is_none()
}

fn spawn_output_thread(
    read_session: Arc<Session>,
    #[cfg_attr(windows, allow(unused_mut))] mut reader: Box<dyn Read + Send>,
    #[cfg(not(windows))] poll_fd: Option<std::os::unix::io::OwnedFd>,
    #[cfg(windows)] handle_slot: ReaderHandleSlot,
    responses: ResponseSender,
    stop_reading: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-pty-output".into())
        .spawn(move || {
            #[cfg(windows)]
            let mut reader_guard = ReaderHandleGuard {
                reader: Some(reader),
                handle_slot,
            };
            let mut b = [0; 8192];
            let mut response_dropped = false;
            loop {
                if stop_reading.load(Ordering::Acquire) {
                    return;
                }
                #[cfg(not(windows))]
                if let Some(ref fd) = poll_fd {
                    use std::os::unix::io::AsRawFd;
                    match super::unix_kill::wait_readable(fd.as_raw_fd(), 50) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(e) => {
                            if stop_reading.load(Ordering::Acquire) {
                                return;
                            }
                            if e.kind() != std::io::ErrorKind::BrokenPipe {
                                read_session.update(|r| {
                                    r.error = Some(Failure::new(
                                        Code::Internal,
                                        e.to_string(),
                                        "Inspect the process and reopen if needed.",
                                    ));
                                });
                            }
                            break;
                        }
                    }
                    if stop_reading.load(Ordering::Acquire) {
                        return;
                    }
                }
                #[cfg(windows)]
                let read_res = match reader_guard.reader.as_mut() {
                    Some(r) => r.read(&mut b),
                    None => break,
                };
                #[cfg(not(windows))]
                let read_res = reader.read(&mut b);
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        if stop_reading.load(Ordering::Acquire) {
                            return;
                        }
                        let replies = lock_or_recover(&read_session.output)
                            .as_mut()
                            .map(|o| {
                                read_session.last_output_ms.store(now(), Ordering::Release);
                                let out = o.push(&b[..n]);
                                read_session.sync_input_modes(o);
                                out
                            })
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
                        if stop_reading.load(Ordering::Acquire) {
                            return;
                        }
                        #[cfg(unix)]
                        let normal_eof = e.kind() == std::io::ErrorKind::BrokenPipe
                            || (super::unix_kill::EIO.is_some() && e.raw_os_error() == super::unix_kill::EIO);
                        #[cfg(not(unix))]
                        let normal_eof = e.kind() == std::io::ErrorKind::BrokenPipe;
                        if !normal_eof {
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
            if stop_reading.load(Ordering::Acquire) {
                return;
            }
            read_session.update(|r| r.output_closed = true);
            read_session.mark_output_drained();
        })
}

#[cfg(not(windows))]
pub(super) fn spawn_piped_stream_thread_unix<R>(
    name: &'static str,
    stream: PipedStream,
    read_session: Arc<Session>,
    mut reader: R,
    open_streams: Arc<AtomicUsize>,
    stop_reading: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    R: Read + std::os::unix::io::AsRawFd + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut b = [0; 8192];
            loop {
                if stop_reading.load(Ordering::Acquire) {
                    break;
                }
                match super::unix_kill::wait_readable(reader.as_raw_fd(), 50) {
                    Ok(false) => {
                        read_session.flush_overdue_piped_lines();
                        if stop_reading.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                    Ok(true) => {
                        if stop_reading.load(Ordering::Acquire) {
                            break;
                        }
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
                match reader.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        read_session.push_piped_stream(stream, &b[..n]);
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
            drop(reader);
            let is_last = open_streams.fetch_sub(1, Ordering::AcqRel) == 1;
            read_session.end_piped_stream(stream, is_last);
            if is_last {
                read_session.update(|r| r.output_closed = true);
                read_session.mark_output_drained();
            }
        })
}

/// Arm at most one per-session grace timer when `PipedLineMerger` holds cross-stream partial bytes
/// (`100ms LINE_GRACE`), using a double-checked `SeqCst` flag so blocking Windows pipe readers
/// flush overdue lines right on schedule without requiring an active `proc_read` caller.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn schedule_piped_grace_flush(
    session: &Arc<Session>,
    stop_reading: &Arc<AtomicBool>,
    grace_armed: &Arc<AtomicBool>,
) {
    let Some(first_deadline) = session.next_piped_grace_deadline() else {
        return;
    };
    if grace_armed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let weak = Arc::downgrade(session);
    let stop = Arc::clone(stop_reading);
    let armed = Arc::clone(grace_armed);

    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let armed_on_drop = Arc::clone(&armed);
            let mut guard = scopeguard::guard(true, move |active| {
                if active {
                    armed_on_drop.store(false, Ordering::SeqCst);
                }
            });
            let mut deadline = first_deadline;
            loop {
                let wait_dur = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .saturating_add(Duration::from_millis(2));
                tokio::time::sleep(wait_dur).await;
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some(s) = weak.upgrade() else {
                    break;
                };
                s.flush_overdue_piped_lines();
                armed.store(false, Ordering::SeqCst);
                *guard = false;
                let Some(next_dl) = s.next_piped_grace_deadline() else {
                    break;
                };
                if armed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    break;
                }
                *guard = true;
                deadline = next_dl;
            }
        });
    } else if std::thread::Builder::new()
        .name("reach-piped-grace".into())
        .spawn(move || {
            let armed_on_drop = Arc::clone(&armed);
            let mut guard = scopeguard::guard(true, move |active| {
                if active {
                    armed_on_drop.store(false, Ordering::SeqCst);
                }
            });
            let mut deadline = first_deadline;
            loop {
                let wait_dur = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .saturating_add(Duration::from_millis(2));
                std::thread::sleep(wait_dur);
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some(s) = weak.upgrade() else {
                    break;
                };
                s.flush_overdue_piped_lines();
                armed.store(false, Ordering::SeqCst);
                *guard = false;
                let Some(next_dl) = s.next_piped_grace_deadline() else {
                    break;
                };
                if armed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    break;
                }
                *guard = true;
                deadline = next_dl;
            }
        })
        .is_err()
    {
        grace_armed.store(false, Ordering::SeqCst);
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn spawn_piped_stream_thread(
    name: &'static str,
    stream: PipedStream,
    read_session: Arc<Session>,
    reader: Box<dyn Read + Send>,
    open_streams: Arc<AtomicUsize>,
    handle_slot: ReaderHandleSlot,
    stop_reading: Arc<AtomicBool>,
    grace_armed: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let mut guard = ReaderHandleGuard {
                reader: Some(reader),
                handle_slot,
            };
            let mut b = [0; 8192];
            while !stop_reading.load(Ordering::Acquire) {
                let Some(r) = guard.reader.as_mut() else {
                    break;
                };
                match r.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        read_session.push_piped_stream(stream, &b[..n]);
                        schedule_piped_grace_flush(&read_session, &stop_reading, &grace_armed);
                    }
                    Err(e) => {
                        if !stop_reading.load(Ordering::Acquire)
                            && e.kind() != std::io::ErrorKind::BrokenPipe
                        {
                            read_session.update(|r| {
                                r.error = Some(e.into());
                            });
                        }
                        break;
                    }
                }
            }
            drop(guard);
            let is_last = open_streams.fetch_sub(1, Ordering::AcqRel) == 1;
            read_session.end_piped_stream(stream, is_last);
            if is_last {
                read_session.update(|r| r.output_closed = true);
                read_session.mark_output_drained();
            }
        })
}

/// Piped non-PTY `stdin` worker thread: enforces `stdin_stall_ms` (`10s` default) per `8 KiB`
/// chunk, trips `stdin_desynced` on timeout/partial write, and **never closes `writer` on stall**
/// so the child process never receives a spurious `EOF`.
fn spawn_piped_input_thread(
    session: Arc<Session>,
    mut writer: PipedStdinWriter,
    receiver: InputReceiver,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("reach-piped-input".into())
        .spawn(move || {
            while let Some(message) = receiver.recv() {
                match message {
                    Message::Input(b, eof, sent) => {
                        if !matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued) {
                            continue;
                        }
                        if let Err(desync_err) = session.ensure_stdin_writable() {
                            let mut delivery = lock_or_recover(&sent.delivery);
                            if matches!(delivery.0, Delivery::Queued) {
                                *delivery = (Delivery::Unknown, Some(desync_err));
                                sent.changed.notify_waiters();
                            }
                            continue;
                        }
                        let stall_ms = session.stdin_stall_ms.load(Ordering::Acquire);
                        let stall_timeout = Duration::from_millis(stall_ms.max(10));
                        let result = writer.write_all_timeout(
                            &b,
                            stall_timeout,
                            &sent.cancel_write,
                            &session.stdin_shutdown,
                        );
                        match result {
                            Ok(()) => {
                                let mut delivery = lock_or_recover(&sent.delivery);
                                if matches!(delivery.0, Delivery::Queued) {
                                    *delivery = (Delivery::Written, None);
                                    sent.changed.notify_waiters();
                                }
                                if eof {
                                    // Explicit `eof: true` succeeded cleanly: close write end now.
                                    break;
                                }
                            }
                            Err(fail) => {
                                if fail.should_desync_session() {
                                    session.record_stdin_desynced(fail.bytes_written, fail.total);
                                }
                                let failure = match fail.kind {
                                    StdinFailureKind::StallTimeout => Failure::new(
                                        Code::Io,
                                        format!(
                                            "Process stdin write timed out after {stall_ms}ms ({}/{} bytes confirmed written); session marked `stdin_desynced` without sending EOF",
                                            fail.bytes_written, fail.total
                                        ),
                                        "Inspect output with proc_read, or close and reopen the process session (`proc_send({ close: true })`); further stdin writes are blocked.",
                                    ),
                                    StdinFailureKind::Cancelled => Failure::new(
                                        Code::Interrupted,
                                        format!(
                                            "Process stdin write cancelled ({}/{} bytes confirmed written); pipe handle kept open without EOF",
                                            fail.bytes_written, fail.total
                                        ),
                                        "Inspect output with proc_read, or close and reopen the process session (`proc_send({ close: true })`).",
                                    ),
                                    StdinFailureKind::Io(e) => Failure::new(
                                        Code::Io,
                                        format!(
                                            "Process stdin write failed ({e}; {}/{} bytes confirmed written)",
                                            fail.bytes_written, fail.total
                                        ),
                                        "Input may have been partly delivered. Inspect output with proc_read; do not blindly resend.",
                                    ),
                                };
                                let mut delivery = lock_or_recover(&sent.delivery);
                                if matches!(delivery.0, Delivery::Queued) {
                                    *delivery = (Delivery::Unknown, Some(failure));
                                    sent.changed.notify_waiters();
                                }
                                // CRITICAL: Do NOT break or drop `writer` here even if `eof` was
                                // requested alongside the failed write, otherwise closing the pipe
                                // sends EOF to a half-written command! `writer` stays alive until
                                // `Controls` drops on explicit session close or child exit.
                            }
                        }
                    }
                    Message::Response(b) => {
                        if session.ensure_stdin_writable().is_err() {
                            continue;
                        }
                        let stall_ms = session.stdin_stall_ms.load(Ordering::Acquire);
                        let cancel = AtomicBool::new(false);
                        if let Err(fail) = writer.write_all_timeout(
                            &b,
                            Duration::from_millis(stall_ms.max(10)),
                            &cancel,
                            &session.stdin_shutdown,
                        ) && fail.should_desync_session()
                        {
                            session.record_stdin_desynced(fail.bytes_written, fail.total);
                        }
                    }
                }
            }
        })
}

fn spawn_input_thread(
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

fn spawn_exit_thread(
    exit_session: Arc<Session>,
    child_cell: Arc<std::sync::Mutex<Option<Box<dyn portable_pty::Child + Send + Sync>>>>,
    stop_reading: Arc<AtomicBool>,
    #[cfg(windows)] reader_slot: ReaderHandleSlot,
    #[cfg(windows)] reader_handle: std::thread::JoinHandle<()>,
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
            #[cfg(unix)]
            let controls = {
                let leader_pid = child.process_id();
                let pinned = leader_pid.is_some_and(|pid| wait_leader_exited_sync(pid).is_ok());
                let controls = lock_or_recover(&exit_session.controls).take();
                if let Some(ref c) = controls {
                    c.refresh_fg_pgid();
                }
                if pinned {
                    if pgid > 0 {
                        let _ = super::unix_kill::send_pgid(pgid, super::unix_kill::SIGKILL);
                    }
                    let fg = fg_pgid.load(Ordering::Acquire);
                    if fg > 0 && fg != pgid {
                        let _ = super::unix_kill::send_pgid(fg, super::unix_kill::SIGKILL);
                    }
                }
                exited.store(true, Ordering::Release);
                controls
            };
            let result = child.wait();
            #[cfg(not(unix))]
            let controls = lock_or_recover(&exit_session.controls).take();
            #[cfg(not(windows))]
            drop(controls);
            let drained = exit_session.wait_output_drained(Duration::from_millis(500));
            if !drained {
                stop_reading.store(true, Ordering::Release);
                #[cfg(windows)]
                cancel_and_join_reader(
                    &reader_slot,
                    Some(reader_handle),
                    Duration::from_millis(200),
                );
            }
            #[cfg(windows)]
            drop(controls);
            exit_session.update(|r| {
                if !drained {
                    r.output_closed = true;
                }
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
            if !drained {
                exit_session.mark_output_drained();
            }
            exit_session.mark_exited();
        })
}

fn ensure_starting(s: &Session, msg: &'static str) -> Result<()> {
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            msg,
            "Inspect the process lifecycle.",
        ));
    }
    Ok(())
}

fn finalize_piped_exit(
    exit_session: &Session,
    exit_code: Option<u32>,
    err: Option<Failure>,
    drained: bool,
) {
    exit_session.flush_overdue_piped_lines();
    exit_session.update(|r| {
        if !drained {
            r.output_closed = true;
        }
        if r.state.active() {
            r.state = r.close_reason.unwrap_or(if err.is_none() {
                State::Exited
            } else {
                State::Interrupted
            });
            r.ended_ms = Some(now());
        }
        if let Some(code) = exit_code {
            r.exit_code = Some(code);
        }
        if let Some(e) = err {
            r.error = Some(e);
        }
    });
    if !drained {
        exit_session.mark_output_drained();
    }
    exit_session.mark_exited();
}

#[cfg(test)]
mod worker_bug_tests {
    use super::*;
    use uuid::Uuid;

    fn make_test_piped_session(root: &std::path::Path) -> Arc<Session> {
        let rec = Record {
            terminal_id: Uuid::new_v4(),
            pty: false,
            owner: "tester".into(),
            cwd: root.to_path_buf(),
            program: "test-prog".into(),
            pid: Some(12345),
            state: State::Running,
            rows: 24,
            cols: 80,
            created_ms: 1,
            last_client_ms: 1,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: "fp".into(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };
        Session::new(
            root.to_path_buf(),
            rec,
            Some(Output::new(24, 80, 64 * 1024)),
        )
    }

    #[cfg(unix)]
    #[test]
    fn bug18_stalled_response_write_marks_piped_session_stdin_desynced() {
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().expect("tempdir");
        let session = make_test_piped_session(dir.path());
        // Shorten stall timeout to 20ms so pipe saturation trips StallTimeout immediately.
        session.stdin_stall_ms.store(20, Ordering::Release);

        let mut child = Command::new("sleep")
            .arg("10")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let child_stdin = child.stdin.take().expect("child stdin");

        let (_sender, responses, receiver) = input_channel();
        let handle = spawn_piped_input_thread(
            Arc::clone(&session),
            PipedStdinWriter::new(child_stdin),
            receiver,
        )
        .expect("spawn piped input");

        // Enqueue a 512 KiB Message::Response payload (> 64 KiB pipe buffer, unread by `sleep`).
        assert!(responses.try_send(vec![b'R'; 512 * 1024]));

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while session.ensure_stdin_writable().is_ok() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            session.ensure_stdin_writable().is_err(),
            "stalled Message::Response write must trip stdin_desynced"
        );

        session.stdin_shutdown.signal();
        drop(_sender);
        drop(responses);
        let _ = handle.join();
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn bug20_schedule_piped_grace_flush_releases_held_cross_stream_bytes_without_polling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = make_test_piped_session(dir.path());
        let stop_reading = Arc::new(AtomicBool::new(false));
        let grace_armed = Arc::new(AtomicBool::new(false));

        // 1. stdout writes an incomplete line (no trailing newline), opening a line on Stdout.
        session.push_piped_stream(PipedStream::Stdout, b"stdout-half ");
        // 2. stderr writes while Stdout's line is within 100ms LINE_GRACE -> held in PipedLineMerger!
        session.push_piped_stream(PipedStream::Stderr, b"[stderr-held]\n");
        assert!(
            session.next_piped_grace_deadline().is_some(),
            "cross-stream bytes must initially be held during LINE_GRACE"
        );

        // Schedule the background grace flush (pure OS thread branch, matching Windows pipe reader threads).
        schedule_piped_grace_flush(&session, &stop_reading, &grace_armed);

        // Wait ~180ms without calling proc_read or flush_overdue_piped_lines manually.
        std::thread::sleep(Duration::from_millis(180));
        assert!(
            session.next_piped_grace_deadline().is_none(),
            "background grace timer must flush overdue held lines automatically"
        );
        let stream_text = lock_or_recover(&session.output)
            .as_ref()
            .and_then(|o| o.stream(0, 4096).ok()?.text)
            .unwrap_or_default();
        assert!(
            stream_text.contains("stdout-half [stderr-held]\n"),
            "got stream_text={stream_text:?}"
        );
        assert!(!grace_armed.load(Ordering::Acquire));
    }
}
