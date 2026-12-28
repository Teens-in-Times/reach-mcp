// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Background I/O and exit-watcher threads for PTY and piped sessions.
use super::stdin_io::{PipedStdinWriter, StdinFailureKind};
use super::*;

#[cfg(windows)]
pub(super) fn cancel_pipe_io(raw_handle: usize) {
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
pub(super) type ReaderHandleSlot = Arc<std::sync::Mutex<Option<usize>>>;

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
pub(super) fn cancel_and_join_reader(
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

pub(super) fn spawn_output_thread(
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
                    match unix_kill::wait_readable(fd.as_raw_fd(), 50) {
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
                            || (unix_kill::EIO.is_some() && e.raw_os_error() == unix_kill::EIO);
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
                match unix_kill::wait_readable(reader.as_raw_fd(), 50) {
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

    struct DisarmOnDrop {
        flag: Arc<AtomicBool>,
        active: bool,
    }
    impl Drop for DisarmOnDrop {
        fn drop(&mut self) {
            if self.active {
                self.flag.store(false, Ordering::SeqCst);
            }
        }
    }

    let weak = Arc::downgrade(session);
    let stop = Arc::clone(stop_reading);
    let armed = Arc::clone(grace_armed);

    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let mut guard = DisarmOnDrop {
                flag: Arc::clone(&armed),
                active: true,
            };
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
                guard.active = false;
                let Some(next_dl) = s.next_piped_grace_deadline() else {
                    break;
                };
                if armed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    break;
                }
                guard.active = true;
                deadline = next_dl;
            }
        });
    } else if std::thread::Builder::new()
        .name("reach-piped-grace".into())
        .spawn(move || {
            let mut guard = DisarmOnDrop {
                flag: Arc::clone(&armed),
                active: true,
            };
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
                guard.active = false;
                let Some(next_dl) = s.next_piped_grace_deadline() else {
                    break;
                };
                if armed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    break;
                }
                guard.active = true;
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
pub(super) fn spawn_piped_stream_thread(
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
pub(super) fn spawn_piped_input_thread(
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
                let pinned =
                    leader_pid.is_some_and(|pid| spawn::wait_leader_exited_sync(pid).is_ok());
                let controls = lock_or_recover(&exit_session.controls).take();
                if let Some(ref c) = controls {
                    c.refresh_fg_pgid();
                }
                if pinned {
                    if pgid > 0 {
                        let _ = unix_kill::send_pgid(pgid, unix_kill::SIGKILL);
                    }
                    let fg = fg_pgid.load(Ordering::Acquire);
                    if fg > 0 && fg != pgid {
                        let _ = unix_kill::send_pgid(fg, unix_kill::SIGKILL);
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

pub(super) fn ensure_starting(s: &Session, msg: &'static str) -> Result<()> {
    if lock_or_recover(&s.record).state != State::Starting {
        return Err(Failure::new(
            Code::InvalidState,
            msg,
            "Inspect the process lifecycle.",
        ));
    }
    Ok(())
}

pub(super) fn finalize_piped_exit(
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
