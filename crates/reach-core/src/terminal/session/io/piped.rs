// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::spawn::{activate_session, finalize_exit_thread_spawn_failure};
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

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

#[cfg(unix)]
use crate::process::tree::wait_leader_exited_sync;
