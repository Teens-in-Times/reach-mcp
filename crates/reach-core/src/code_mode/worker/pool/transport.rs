use super::*;

pub(super) struct AttachPayload {
    pub(super) owner: String,
    pub(super) cell_seq: u64,
    pub(super) event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    pub(super) terminated_flag: Arc<AtomicBool>,
    pub(super) yield_queued: Arc<AtomicBool>,
    pub(super) cell_active: Arc<AtomicBool>,
}

pub(super) fn spawn_writer_thread(
    mut stdin: std::fs::File,
    mut cmd_rx: tokio_mpsc::Receiver<WriterCmd>,
    writer_stopper: Arc<dyn Fn() + Send + Sync>,
) -> Result<()> {
    thread::Builder::new()
        .name("reach-cm-w".to_string())
        .spawn(move || {
            let mut frame_buf = Vec::with_capacity(4096);
            while let Some(cmd) = cmd_rx.blocking_recv() {
                match cmd {
                    WriterCmd::RawFrame(frame) => {
                        if stdin.write_all(&frame).is_err() {
                            writer_stopper();
                            break;
                        }
                    }
                    WriterCmd::Msg(msg) => {
                        let is_term = matches!(msg, ParentMsg::Terminate { cell_seq: None });
                        let ok = encode_frame_into(&mut frame_buf, &msg, MAX_IPC_FRAME_BYTES)
                            .and_then(|()| stdin.write_all(&frame_buf))
                            .is_ok();
                        maybe_shrink_ipc_buf(&mut frame_buf);
                        if !ok || is_term {
                            if !ok && !is_term {
                                writer_stopper();
                            }
                            break;
                        }
                    }
                }
            }
        })
        .context("spawn worker writer thread")?;
    Ok(())
}

type WorkerWaitHandles = (
    Box<dyn FnOnce() -> Option<i32> + Send>,
    thread::JoinHandle<Vec<u8>>,
);

pub(super) fn await_initial_ready(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    ready_tx: &std_mpsc::SyncSender<std::result::Result<(), String>>,
    reader_stopper: &Arc<dyn Fn() + Send + Sync>,
    waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
    stderr_handle: thread::JoinHandle<Vec<u8>>,
) -> Option<WorkerWaitHandles> {
    let fail_msg = match read_frame_with_buf::<_, WorkerMsg>(stdout, read_buf, MAX_IPC_FRAME_BYTES)
    {
        Ok(Some((WorkerMsg::Ready { protocol, version }, _))) => {
            if !is_compatible_protocol(protocol, &version) {
                Some(format!(
                    "V8 worker version mismatch (got protocol {protocol}/{version}, expected {PROTOCOL_VERSION}/{})",
                    env!("CARGO_PKG_VERSION")
                ))
            } else if ready_tx.send(Ok(())).is_err() {
                None
            } else {
                return Some((waiter, stderr_handle));
            }
        }
        Ok(Some((WorkerMsg::Fatal { message }, _))) => Some(sanitize_worker_error(&message)),
        Ok(Some(_)) => Some("V8 worker sent unexpected handshake frame".to_string()),
        Ok(None) => {
            let exit_code = waiter();
            let stderr_bytes = stderr_handle.join().unwrap_or_default();
            let stderr_text = String::from_utf8_lossy(&stderr_bytes);
            let _ = ready_tx.send(Err(classify_worker_exit(exit_code, &stderr_text, None)));
            return None;
        }
        Err(err) => {
            reader_stopper();
            let exit_code = waiter();
            let stderr_bytes = stderr_handle.join().unwrap_or_default();
            let stderr_text = String::from_utf8_lossy(&stderr_bytes);
            let _ = ready_tx.send(Err(classify_worker_exit(
                exit_code,
                &stderr_text,
                Some(&err.to_string()),
            )));
            return None;
        }
    };
    if let Some(msg) = fail_msg {
        let _ = ready_tx.send(Err(msg));
    }
    reader_stopper();
    let _ = waiter();
    let _ = stderr_handle.join();
    None
}

pub(super) struct CellFrameOutcome {
    pub(super) saw_terminal: bool,
    pub(super) protocol_err: Option<String>,
    pub(super) want_reuse: bool,
}

pub(super) struct CellFrameCtx<'a> {
    pub(super) worker_gen: u64,
    pub(super) active_cell_seq: u64,
    pub(super) event_tx: &'a tokio_mpsc::UnboundedSender<RuntimeEvent>,
    pub(super) reader_terminated: &'a Arc<AtomicBool>,
    pub(super) yield_queued: &'a Arc<AtomicBool>,
    pub(super) cell_active: &'a Arc<AtomicBool>,
    pub(super) reader_stopper: &'a Arc<dyn Fn() + Send + Sync>,
    pub(super) reuse_cmd_tx: &'a tokio_mpsc::Sender<WriterCmd>,
    pub(super) pool_weak: &'a Weak<WorkerPool>,
    pub(super) created_at: Instant,
}

pub(super) fn drive_cell_frames(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    ctx: &CellFrameCtx<'_>,
    cells_used: &mut usize,
) -> CellFrameOutcome {
    let CellFrameCtx {
        worker_gen,
        active_cell_seq,
        event_tx,
        reader_terminated,
        yield_queued,
        cell_active,
        reader_stopper,
        reuse_cmd_tx,
        pool_weak,
        created_at,
    } = *ctx;
    let mut saw_terminal = false;
    let mut protocol_err: Option<String> = None;
    let mut want_reuse = false;

    loop {
        match read_frame_with_buf::<_, WorkerMsg>(stdout, read_buf, MAX_IPC_FRAME_BYTES) {
            Ok(Some((msg, frame_len))) => {
                if let Some(seq) = msg.cell_seq()
                    && seq != active_cell_seq
                {
                    let err_msg = format!(
                        "V8 worker gen={worker_gen} cell_seq mismatch (expected {active_cell_seq}, got {seq})"
                    );
                    protocol_err = Some(err_msg.clone());
                    let _ = event_tx.send(RuntimeEvent::WorkerFailed(err_msg));
                    saw_terminal = true;
                    reader_stopper();
                    break;
                }
                match msg {
                    WorkerMsg::Ready { .. } => {
                        let _ = event_tx.send(RuntimeEvent::WorkerFailed(
                            "V8 worker sent unexpected Ready frame during cell execution"
                                .to_string(),
                        ));
                        saw_terminal = true;
                        reader_stopper();
                        break;
                    }
                    WorkerMsg::Fatal { message } => {
                        let safe = sanitize_worker_error(&message);
                        let _ = event_tx.send(RuntimeEvent::WorkerFailed(safe));
                        saw_terminal = true;
                        reader_stopper();
                        break;
                    }
                    WorkerMsg::OutputBatch { items, .. } => {
                        let mut broken = false;
                        for item in items {
                            if event_tx.send(RuntimeEvent::Output(item)).is_err() {
                                broken = true;
                                break;
                            }
                        }
                        if broken {
                            break;
                        }
                    }
                    WorkerMsg::OutputText { text, .. } => {
                        if event_tx
                            .send(RuntimeEvent::Output(OutputItem::Text { text }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    WorkerMsg::OutputImage {
                        data,
                        mime_type,
                        bytes,
                        ..
                    } => {
                        if event_tx
                            .send(RuntimeEvent::Output(OutputItem::Image {
                                data,
                                mime_type,
                                bytes,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    WorkerMsg::OutputAudio {
                        data,
                        mime_type,
                        bytes,
                        ..
                    } => {
                        if event_tx
                            .send(RuntimeEvent::Output(OutputItem::Audio {
                                data,
                                mime_type,
                                bytes,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    WorkerMsg::OutputBlob {
                        uri,
                        data,
                        mime_type,
                        bytes,
                        ..
                    } => {
                        if event_tx
                            .send(RuntimeEvent::Output(OutputItem::ResourceBlob {
                                uri,
                                data,
                                mime_type,
                                bytes,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    WorkerMsg::OutputTruncated { .. } => {
                        let _ = event_tx.send(RuntimeEvent::OutputTruncated);
                    }
                    WorkerMsg::YieldRequested { .. } => {
                        if !yield_queued.swap(true, Ordering::AcqRel) {
                            let _ = event_tx.send(RuntimeEvent::YieldRequested);
                        }
                    }
                    WorkerMsg::ToolCall {
                        id, op_name, input, ..
                    } => {
                        // Charge actual IPC frame size so a faulty worker cannot under-report.
                        if event_tx
                            .send(RuntimeEvent::ToolCall {
                                id,
                                op_name,
                                input,
                                input_bytes: frame_len,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    WorkerMsg::ToolAck { id, .. } => {
                        let _ = event_tx.send(RuntimeEvent::ToolAck { id });
                    }
                    WorkerMsg::Result {
                        stored_writes,
                        error_text,
                        spill_reads,
                        ..
                    } => {
                        saw_terminal = true;
                        *cells_used += 1;
                        // Atomically claim ownership of the worker slot against `terminate()`'s
                        // `cell_active.swap(false, AcqRel)` so old cell Drop cannot kill a reused worker.
                        let clean_result = error_text.is_none()
                            && !reader_terminated.load(Ordering::Acquire)
                            && cell_active.swap(false, Ordering::AcqRel);
                        let writes: Vec<StoredWrite> = stored_writes
                            .into_iter()
                            .map(|(k, opt)| (k, opt.map(|(v, bytes)| (Arc::new(v), bytes))))
                            .collect();
                        let _ = event_tx.send(RuntimeEvent::Result {
                            stored_writes: writes,
                            error_text,
                            spill_reads,
                        });
                        want_reuse = clean_result
                            && *cells_used < MAX_WORKER_REUSE_CELLS
                            && created_at.elapsed() < MAX_WORKER_REUSE_AGE
                            && !reuse_cmd_tx.is_closed()
                            && pool_weak.upgrade().is_some_and(|p| !p.is_closed());
                        break;
                    }
                    WorkerMsg::ThreadPanicked => {
                        saw_terminal = true;
                        let _ = event_tx.send(RuntimeEvent::ThreadPanicked);
                        break;
                    }
                }
            }
            Ok(None) => break,
            Err(err) => {
                if !reader_terminated.load(Ordering::Acquire) {
                    protocol_err = Some(err.to_string());
                }
                reader_stopper();
                break;
            }
        }
    }

    CellFrameOutcome {
        saw_terminal,
        protocol_err,
        want_reuse,
    }
}

pub(super) struct StopperWatchdog {
    cancel_tx: Option<std_mpsc::SyncSender<()>>,
    handle: Option<thread::JoinHandle<()>>,
    timed_out: Arc<AtomicBool>,
}

impl StopperWatchdog {
    fn start(timeout: Duration, stopper: &Arc<dyn Fn() + Send + Sync>) -> io::Result<Self> {
        let timed_out = Arc::new(AtomicBool::new(false));
        let (cancel_tx, cancel_rx) = std_mpsc::sync_channel::<()>(1);
        let wd_stopper = Arc::clone(stopper);
        let wd_timed_out = Arc::clone(&timed_out);
        let handle = thread::Builder::new()
            .name("reach-cm-wd".to_string())
            .spawn(move || {
                if matches!(
                    cancel_rx.recv_timeout(timeout),
                    Err(std_mpsc::RecvTimeoutError::Timeout)
                ) {
                    wd_timed_out.store(true, Ordering::Release);
                    wd_stopper();
                }
            })?;
        Ok(Self {
            cancel_tx: Some(cancel_tx),
            handle: Some(handle),
            timed_out,
        })
    }

    fn finish(mut self) -> bool {
        self.cancel_tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.timed_out.load(Ordering::Acquire)
    }
}

impl Drop for StopperWatchdog {
    fn drop(&mut self) {
        self.cancel_tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub(super) struct ReuseWaitCtx<'a> {
    pub(super) pool_weak: &'a Weak<WorkerPool>,
    pub(super) reuse_cmd_tx: &'a tokio_mpsc::Sender<WriterCmd>,
    pub(super) reuse_attach_tx: &'a std_mpsc::SyncSender<Option<AttachPayload>>,
    pub(super) reader_stopper: &'a Arc<dyn Fn() + Send + Sync>,
    pub(super) reuse_is_alive: &'a Arc<dyn Fn() -> bool + Send + Sync>,
    pub(super) worker_gen: u64,
    pub(super) owner: String,
    pub(super) cells_used: usize,
    pub(super) created_at: Instant,
}

pub(super) fn await_reuse_ready(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    ctx: ReuseWaitCtx<'_>,
) -> bool {
    let ReuseWaitCtx {
        pool_weak,
        reuse_cmd_tx,
        reuse_attach_tx,
        reader_stopper,
        reuse_is_alive,
        worker_gen,
        owner,
        cells_used,
        created_at,
    } = ctx;
    let Ok(wd) = StopperWatchdog::start(WORKER_READY_TIMEOUT, reader_stopper) else {
        reader_stopper();
        return false;
    };
    let next_ready = read_frame_with_buf::<_, WorkerMsg>(stdout, read_buf, MAX_IPC_FRAME_BYTES);
    if wd.finish() {
        reader_stopper();
        return false;
    }
    match next_ready {
        Ok(Some((WorkerMsg::Ready { protocol, version }, _)))
            if is_compatible_protocol(protocol, &version) =>
        {
            if let Some(pool) = pool_weak.upgrade() {
                let reused = WarmWorker {
                    cmd_tx: reuse_cmd_tx.clone(),
                    attach_tx: Some(reuse_attach_tx.clone()),
                    stopper: Arc::clone(reader_stopper),
                    is_alive: Arc::clone(reuse_is_alive),
                    worker_gen,
                    owner: Some(owner),
                    cells_used,
                    created_at,
                    idle_since: Instant::now(),
                    armed: true,
                };
                if pool.return_reusable(reused) {
                    return true;
                }
            }
            reader_stopper();
            false
        }
        _ => {
            reader_stopper();
            false
        }
    }
}

pub(super) struct ReaderThreadArgs {
    pub(super) stdout: std::fs::File,
    pub(super) ready_tx: std_mpsc::SyncSender<std::result::Result<(), String>>,
    pub(super) attach_rx: std_mpsc::Receiver<Option<AttachPayload>>,
    pub(super) reuse_attach_tx: std_mpsc::SyncSender<Option<AttachPayload>>,
    pub(super) reuse_cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    pub(super) reader_stopper: Arc<dyn Fn() + Send + Sync>,
    pub(super) reuse_is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    pub(super) waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
    pub(super) stderr_handle: thread::JoinHandle<Vec<u8>>,
    pub(super) pool_weak: Weak<WorkerPool>,
    pub(super) worker_gen: u64,
    pub(super) created_at: Instant,
}

pub(super) fn run_reader_thread(args: ReaderThreadArgs) {
    let ReaderThreadArgs {
        stdout,
        ready_tx,
        attach_rx,
        reuse_attach_tx,
        reuse_cmd_tx,
        reader_stopper,
        reuse_is_alive,
        waiter,
        stderr_handle,
        pool_weak,
        worker_gen,
        created_at,
    } = args;
    let mut stdout = BufReader::with_capacity(PIPE_BUF_CAP, stdout);
    let mut read_buf = Vec::with_capacity(4096);

    // Phase 1: Wait for initial WorkerMsg::Ready before entering the pool.
    let Some((waiter, stderr_handle)) = await_initial_ready(
        &mut stdout,
        &mut read_buf,
        &ready_tx,
        &reader_stopper,
        waiter,
        stderr_handle,
    ) else {
        return;
    };

    let mut cells_used = 0usize;
    let mut last_event_tx: Option<tokio_mpsc::UnboundedSender<RuntimeEvent>> = None;
    let mut last_terminated: Option<Arc<AtomicBool>> = None;
    let mut last_saw_terminal = true;
    let mut last_protocol_err: Option<String> = None;
    let mut sent_graceful_term = false;

    // Reuse loop: execute cells serially for the same principal (each with a brand-new Isolate).
    loop {
        let payload = match attach_rx.recv() {
            Ok(Some(p)) => p,
            _ => {
                reader_stopper();
                break;
            }
        };
        let AttachPayload {
            owner,
            cell_seq,
            event_tx,
            terminated_flag: reader_terminated,
            yield_queued,
            cell_active,
        } = payload;

        let frame_ctx = CellFrameCtx {
            worker_gen,
            active_cell_seq: cell_seq,
            event_tx: &event_tx,
            reader_terminated: &reader_terminated,
            yield_queued: &yield_queued,
            cell_active: &cell_active,
            reader_stopper: &reader_stopper,
            reuse_cmd_tx: &reuse_cmd_tx,
            pool_weak: &pool_weak,
            created_at,
        };
        let outcome = drive_cell_frames(&mut stdout, &mut read_buf, &frame_ctx, &mut cells_used);

        last_event_tx = Some(event_tx);
        last_terminated = Some(reader_terminated);
        last_saw_terminal = outcome.saw_terminal;
        last_protocol_err = outcome.protocol_err;

        if !outcome.want_reuse {
            if !outcome.saw_terminal
                || reuse_cmd_tx
                    .try_send(WriterCmd::Msg(ParentMsg::Terminate { cell_seq: None }))
                    .is_err()
            {
                reader_stopper();
            } else {
                sent_graceful_term = true;
            }
            break;
        }

        // Wait for the child to spin up its fresh Isolate and emit the next Ready frame.
        if !await_reuse_ready(
            &mut stdout,
            &mut read_buf,
            ReuseWaitCtx {
                pool_weak: &pool_weak,
                reuse_cmd_tx: &reuse_cmd_tx,
                reuse_attach_tx: &reuse_attach_tx,
                reader_stopper: &reader_stopper,
                reuse_is_alive: &reuse_is_alive,
                worker_gen,
                owner,
                cells_used,
                created_at,
            },
        ) {
            break;
        }
    }

    drop(reuse_cmd_tx);
    drop(reuse_attach_tx);
    let exit_code = if sent_graceful_term {
        match StopperWatchdog::start(WORKER_EXIT_GRACE, &reader_stopper) {
            Ok(wd) => {
                let code = waiter();
                let _ = wd.finish();
                code
            }
            Err(_) => {
                reader_stopper();
                waiter()
            }
        }
    } else {
        waiter()
    };
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    let was_terminated = last_terminated
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire));
    if !last_saw_terminal && !was_terminated {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        if !stderr_text.trim().is_empty() || last_protocol_err.is_some() {
            eprintln!(
                "reach v8-worker gen={worker_gen} exited unexpectedly (code={exit_code:?}, proto={last_protocol_err:?}): {}",
                stderr_text.trim()
            );
        }
        let msg = classify_worker_exit(exit_code, &stderr_text, last_protocol_err.as_deref());
        if let Some(tx) = last_event_tx {
            let _ = tx.send(RuntimeEvent::WorkerFailed(msg));
        }
    }
}

#[cfg(test)]
mod seq_mismatch_tests {
    use super::*;
    use crate::code_mode::worker::protocol::write_frame_buf;
    use std::io::{Seek, SeekFrom};

    #[test]
    fn drive_cell_frames_rejects_mismatched_cell_seq_and_disables_reuse() {
        let mut f = tempfile::tempfile().expect("tempfile");
        let mut wbuf = Vec::new();
        write_frame_buf(
            &mut f,
            &mut wbuf,
            &WorkerMsg::OutputText {
                cell_seq: 99,
                text: "stale".into(),
            },
        )
        .expect("write frame");
        f.seek(SeekFrom::Start(0)).expect("seek");

        let mut stdout = BufReader::new(f);
        let mut read_buf = Vec::new();
        let (event_tx, mut event_rx) = tokio_mpsc::unbounded_channel();
        let (cmd_tx, _cmd_rx) = tokio_mpsc::channel(4);
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_clone = Arc::clone(&stopped);
        let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            stopped_clone.store(true, Ordering::SeqCst);
        });
        let ctx = CellFrameCtx {
            worker_gen: 7,
            active_cell_seq: 42,
            event_tx: &event_tx,
            reader_terminated: &Arc::new(AtomicBool::new(false)),
            yield_queued: &Arc::new(AtomicBool::new(false)),
            cell_active: &Arc::new(AtomicBool::new(true)),
            reader_stopper: &stopper,
            reuse_cmd_tx: &cmd_tx,
            pool_weak: &Weak::new(),
            created_at: Instant::now(),
        };
        let mut cells_used = 0usize;
        let outcome = drive_cell_frames(&mut stdout, &mut read_buf, &ctx, &mut cells_used);
        assert!(outcome.saw_terminal);
        assert!(!outcome.want_reuse);
        assert!(stopped.load(Ordering::SeqCst));
        let err = outcome.protocol_err.expect("expected protocol_err");
        assert!(
            err.contains("gen=7") && err.contains("cell_seq mismatch"),
            "{err}"
        );
        let ev = event_rx.try_recv().expect("expected WorkerFailed event");
        assert!(matches!(ev, RuntimeEvent::WorkerFailed(m) if m.contains("cell_seq mismatch")));
    }

    #[test]
    fn drive_cell_frames_refuses_reuse_when_cell_active_already_claimed_by_terminate() {
        let mut f = tempfile::tempfile().expect("tempfile");
        let mut frame_buf = Vec::new();
        write_frame_buf(
            &mut f,
            &mut frame_buf,
            &WorkerMsg::Result {
                cell_seq: 1,
                stored_writes: Vec::new(),
                error_text: None,
                spill_reads: 0,
            },
        )
        .expect("write frame");
        f.seek(SeekFrom::Start(0)).expect("seek");

        let mut stdout = BufReader::new(f);
        let mut read_buf = Vec::new();
        let (event_tx, _event_rx) = tokio_mpsc::unbounded_channel();
        let (cmd_tx, _cmd_rx) = tokio_mpsc::channel(4);
        let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let pool = WorkerPool::new(Some(PathBuf::from("reach-test")), 2);
        let pool_weak = Arc::downgrade(&pool);
        // Simulate terminate() winning `cell_active.swap(false, AcqRel)` right after
        // reader checked `reader_terminated` (still false here).
        let cell_active = Arc::new(AtomicBool::new(false));
        let ctx = CellFrameCtx {
            worker_gen: 1,
            active_cell_seq: 1,
            event_tx: &event_tx,
            reader_terminated: &Arc::new(AtomicBool::new(false)),
            yield_queued: &Arc::new(AtomicBool::new(false)),
            cell_active: &cell_active,
            reader_stopper: &stopper,
            reuse_cmd_tx: &cmd_tx,
            pool_weak: &pool_weak,
            created_at: Instant::now(),
        };
        let mut cells_used = 0usize;
        let outcome = drive_cell_frames(&mut stdout, &mut read_buf, &ctx, &mut cells_used);
        assert!(outcome.saw_terminal);
        assert!(
            !outcome.want_reuse,
            "worker must not be returned to pool once terminate() claimed cell_active"
        );
    }
}
