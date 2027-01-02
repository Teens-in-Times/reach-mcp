//! Worker subprocess IPC transport: initial `Ready` handshake, writer thread, reader dispatch loop,
//! and per-cell frame routing.

use super::*;

pub(in crate::code_mode::worker::pool) struct AttachPayload {
    pub(in crate::code_mode::worker::pool) owner: String,
    pub(in crate::code_mode::worker::pool) cell_seq: u64,
    pub(in crate::code_mode::worker::pool) event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    pub(in crate::code_mode::worker::pool) terminated_flag: Arc<AtomicBool>,
    pub(in crate::code_mode::worker::pool) yield_queued: Arc<AtomicBool>,
    pub(in crate::code_mode::worker::pool) inflight_output_bytes:
        Arc<std::sync::atomic::AtomicUsize>,
    pub(in crate::code_mode::worker::pool) cell_active: Arc<AtomicBool>,
}

pub(in crate::code_mode::worker::pool) fn spawn_writer_thread(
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

pub(in crate::code_mode::worker::pool) fn await_initial_ready(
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

pub(in crate::code_mode::worker::pool) struct StopperWatchdog {
    cancel_tx: Option<std_mpsc::SyncSender<()>>,
    handle: Option<thread::JoinHandle<()>>,
    timed_out: Arc<AtomicBool>,
}

impl StopperWatchdog {
    pub(super) fn start(
        timeout: Duration,
        stopper: &Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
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

    pub(super) fn finish(mut self) -> bool {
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

pub(in crate::code_mode::worker::pool) struct ReuseWaitCtx<'a> {
    pub(in crate::code_mode::worker::pool) pool_weak: &'a Weak<WorkerPool>,
    pub(in crate::code_mode::worker::pool) reuse_cmd_tx: &'a tokio_mpsc::Sender<WriterCmd>,
    pub(in crate::code_mode::worker::pool) reuse_attach_tx:
        &'a std_mpsc::SyncSender<Option<AttachPayload>>,
    pub(in crate::code_mode::worker::pool) reader_stopper: &'a Arc<dyn Fn() + Send + Sync>,
    pub(in crate::code_mode::worker::pool) reuse_is_alive: &'a Arc<dyn Fn() -> bool + Send + Sync>,
    pub(in crate::code_mode::worker::pool) reuse_synced_revs: &'a Arc<Mutex<HashMap<String, u64>>>,
    pub(in crate::code_mode::worker::pool) reuse_synced_tools_hash: &'a Arc<AtomicU64>,
    pub(in crate::code_mode::worker::pool) worker_gen: u64,
    pub(in crate::code_mode::worker::pool) owner: String,
    pub(in crate::code_mode::worker::pool) cells_used: usize,
    pub(in crate::code_mode::worker::pool) created_at: Instant,
    pub(in crate::code_mode::worker::pool) recycling_guard: Option<RecyclingGuard>,
}

pub(in crate::code_mode::worker::pool) fn await_reuse_ready(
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
        reuse_synced_revs,
        reuse_synced_tools_hash,
        worker_gen,
        owner,
        cells_used,
        created_at,
        recycling_guard,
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
                    synced_revs: Arc::clone(reuse_synced_revs),
                    synced_tools_hash: Arc::clone(reuse_synced_tools_hash),
                    worker_gen,
                    owner: Some(owner),
                    cells_used,
                    created_at,
                    idle_since: Instant::now(),
                    armed: true,
                };
                if pool.return_reusable(reused, recycling_guard) {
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

pub(in crate::code_mode::worker::pool) struct ReaderThreadArgs {
    pub(in crate::code_mode::worker::pool) stdout: std::fs::File,
    pub(in crate::code_mode::worker::pool) ready_tx:
        std_mpsc::SyncSender<std::result::Result<(), String>>,
    pub(in crate::code_mode::worker::pool) attach_rx: std_mpsc::Receiver<Option<AttachPayload>>,
    pub(in crate::code_mode::worker::pool) reuse_attach_tx:
        std_mpsc::SyncSender<Option<AttachPayload>>,
    pub(in crate::code_mode::worker::pool) reuse_cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    pub(in crate::code_mode::worker::pool) reader_stopper: Arc<dyn Fn() + Send + Sync>,
    pub(in crate::code_mode::worker::pool) reuse_is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    pub(in crate::code_mode::worker::pool) reuse_synced_revs: Arc<Mutex<HashMap<String, u64>>>,
    pub(in crate::code_mode::worker::pool) reuse_synced_tools_hash: Arc<AtomicU64>,
    pub(in crate::code_mode::worker::pool) waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
    pub(in crate::code_mode::worker::pool) stderr_handle: thread::JoinHandle<Vec<u8>>,
    pub(in crate::code_mode::worker::pool) pool_weak: Weak<WorkerPool>,
    pub(in crate::code_mode::worker::pool) worker_gen: u64,
    pub(in crate::code_mode::worker::pool) created_at: Instant,
}

pub(in crate::code_mode::worker::pool) fn run_reader_thread(args: ReaderThreadArgs) {
    let ReaderThreadArgs {
        stdout,
        ready_tx,
        attach_rx,
        reuse_attach_tx,
        reuse_cmd_tx,
        reader_stopper,
        reuse_is_alive,
        reuse_synced_revs,
        reuse_synced_tools_hash,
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
            inflight_output_bytes,
            cell_active,
        } = payload;

        let frame_ctx = CellFrameCtx {
            worker_gen,
            active_cell_seq: cell_seq,
            owner: &owner,
            event_tx: &event_tx,
            reader_terminated: &reader_terminated,
            yield_queued: &yield_queued,
            inflight_output_bytes: &inflight_output_bytes,
            output_budget_bytes: crate::code_mode::common::MAX_INFLIGHT_OUTPUT_BYTES,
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
                reuse_synced_revs: &reuse_synced_revs,
                reuse_synced_tools_hash: &reuse_synced_tools_hash,
                worker_gen,
                owner,
                cells_used,
                created_at,
                recycling_guard: outcome.recycling_guard,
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
    let stderr_bytes = join_stderr_bounded(stderr_handle, WORKER_EXIT_GRACE);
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

fn join_stderr_bounded(handle: thread::JoinHandle<Vec<u8>>, timeout: Duration) -> Vec<u8> {
    if handle.is_finished() {
        return handle.join().unwrap_or_default();
    }
    let deadline = Instant::now() + timeout;
    let mut step = Duration::from_micros(250);
    loop {
        let now = Instant::now();
        if now >= deadline {
            // Detach `handle` on drop without spawning an extra joiner thread when a grandchild
            // process holds the inherited stderr pipe open past `WORKER_EXIT_GRACE`.
            return Vec::new();
        }
        thread::sleep(step.min(deadline.saturating_duration_since(now)));
        if handle.is_finished() {
            return handle.join().unwrap_or_default();
        }
        step = (step * 2).min(Duration::from_millis(5));
    }
}

pub(in crate::code_mode::worker::pool) struct CellFrameOutcome {
    pub(in crate::code_mode::worker::pool) saw_terminal: bool,
    pub(in crate::code_mode::worker::pool) protocol_err: Option<String>,
    pub(in crate::code_mode::worker::pool) want_reuse: bool,
    pub(in crate::code_mode::worker::pool) recycling_guard: Option<RecyclingGuard>,
}

pub(in crate::code_mode::worker::pool) struct CellFrameCtx<'a> {
    pub(in crate::code_mode::worker::pool) worker_gen: u64,
    pub(in crate::code_mode::worker::pool) active_cell_seq: u64,
    pub(in crate::code_mode::worker::pool) owner: &'a str,
    pub(in crate::code_mode::worker::pool) event_tx: &'a tokio_mpsc::UnboundedSender<RuntimeEvent>,
    pub(in crate::code_mode::worker::pool) reader_terminated: &'a Arc<AtomicBool>,
    pub(in crate::code_mode::worker::pool) yield_queued: &'a Arc<AtomicBool>,
    pub(in crate::code_mode::worker::pool) inflight_output_bytes:
        &'a Arc<std::sync::atomic::AtomicUsize>,
    pub(in crate::code_mode::worker::pool) output_budget_bytes: usize,
    pub(in crate::code_mode::worker::pool) cell_active: &'a Arc<AtomicBool>,
    pub(in crate::code_mode::worker::pool) reader_stopper: &'a Arc<dyn Fn() + Send + Sync>,
    pub(in crate::code_mode::worker::pool) reuse_cmd_tx: &'a tokio_mpsc::Sender<WriterCmd>,
    pub(in crate::code_mode::worker::pool) pool_weak: &'a Weak<WorkerPool>,
    pub(in crate::code_mode::worker::pool) created_at: Instant,
}

fn forward_output_items(
    items: impl IntoIterator<Item = crate::code_mode::common::OutputItem>,
    inflight_output_bytes: &std::sync::atomic::AtomicUsize,
    output_budget_bytes: usize,
    output_truncated_sent: &mut bool,
    event_tx: &tokio::sync::mpsc::UnboundedSender<RuntimeEvent>,
) -> bool {
    if *output_truncated_sent {
        return true;
    }
    for item in items {
        let bytes = item.inflight_bytes().max(1);
        if !try_reserve_output_bytes(inflight_output_bytes, bytes, output_budget_bytes) {
            if !*output_truncated_sent {
                *output_truncated_sent = true;
                if event_tx.send(RuntimeEvent::OutputTruncated).is_err() {
                    return false;
                }
            }
            break;
        }
        if event_tx.send(RuntimeEvent::Output(item)).is_err() {
            let _ = inflight_output_bytes.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(bytes))
            });
            return false;
        }
    }
    true
}

fn try_reserve_output_bytes(
    counter: &std::sync::atomic::AtomicUsize,
    bytes: usize,
    budget: usize,
) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(bytes) else {
            return false;
        };
        if next > budget {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

pub(in crate::code_mode::worker::pool) fn drive_cell_frames(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    ctx: &CellFrameCtx<'_>,
    cells_used: &mut usize,
) -> CellFrameOutcome {
    let CellFrameCtx {
        worker_gen,
        active_cell_seq,
        owner,
        event_tx,
        reader_terminated,
        yield_queued,
        inflight_output_bytes,
        output_budget_bytes,
        cell_active,
        reader_stopper,
        reuse_cmd_tx,
        pool_weak,
        created_at,
    } = *ctx;
    let mut saw_terminal = false;
    let mut protocol_err: Option<String> = None;
    let mut want_reuse = false;
    let mut recycling_guard: Option<RecyclingGuard> = None;
    let mut output_truncated_sent = false;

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
                        if !forward_output_items(
                            items,
                            inflight_output_bytes,
                            output_budget_bytes,
                            &mut output_truncated_sent,
                            event_tx,
                        ) {
                            break;
                        }
                    }
                    WorkerMsg::OutputText { text, .. } => {
                        if !forward_output_items(
                            std::iter::once(crate::code_mode::common::OutputItem::Text { text }),
                            inflight_output_bytes,
                            output_budget_bytes,
                            &mut output_truncated_sent,
                            event_tx,
                        ) {
                            break;
                        }
                    }
                    WorkerMsg::OutputTextContinuation { text, .. } => {
                        if !output_truncated_sent {
                            let bytes = text.len().max(1);
                            if !try_reserve_output_bytes(
                                inflight_output_bytes,
                                bytes,
                                output_budget_bytes,
                            ) {
                                output_truncated_sent = true;
                                if event_tx.send(RuntimeEvent::OutputTruncated).is_err() {
                                    break;
                                }
                            } else if event_tx
                                .send(RuntimeEvent::OutputTextContinuation(text))
                                .is_err()
                            {
                                let _ = inflight_output_bytes.try_update(
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                    |cur| Some(cur.saturating_sub(bytes)),
                                );
                                break;
                            }
                        }
                    }
                    WorkerMsg::OutputImage {
                        data,
                        mime_type,
                        bytes,
                        ..
                    } => {
                        if !forward_output_items(
                            std::iter::once(crate::code_mode::common::OutputItem::Image {
                                data,
                                mime_type,
                                bytes,
                            }),
                            inflight_output_bytes,
                            output_budget_bytes,
                            &mut output_truncated_sent,
                            event_tx,
                        ) {
                            break;
                        }
                    }
                    WorkerMsg::OutputAudio {
                        data,
                        mime_type,
                        bytes,
                        ..
                    } => {
                        if !forward_output_items(
                            std::iter::once(crate::code_mode::common::OutputItem::Audio {
                                data,
                                mime_type,
                                bytes,
                            }),
                            inflight_output_bytes,
                            output_budget_bytes,
                            &mut output_truncated_sent,
                            event_tx,
                        ) {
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
                        if !forward_output_items(
                            std::iter::once(crate::code_mode::common::OutputItem::ResourceBlob {
                                uri,
                                data,
                                mime_type,
                                bytes,
                            }),
                            inflight_output_bytes,
                            output_budget_bytes,
                            &mut output_truncated_sent,
                            event_tx,
                        ) {
                            break;
                        }
                    }
                    WorkerMsg::OutputTruncated { .. } => {
                        if !output_truncated_sent {
                            output_truncated_sent = true;
                            let _ = event_tx.send(RuntimeEvent::OutputTruncated);
                        }
                    }
                    WorkerMsg::YieldRequested { .. } => {
                        if !yield_queued.swap(true, Ordering::AcqRel) {
                            let _ = event_tx.send(RuntimeEvent::YieldRequested);
                        }
                    }
                    WorkerMsg::ToolCall {
                        id,
                        op_name,
                        input,
                        positional,
                        ..
                    } => {
                        // Charge actual IPC frame size so a faulty worker cannot under-report.
                        if event_tx
                            .send(RuntimeEvent::ToolCall {
                                id,
                                op_name,
                                input,
                                input_bytes: frame_len,
                                positional,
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
                        let reuse_pool = if clean_result
                            && *cells_used < MAX_WORKER_REUSE_CELLS
                            && created_at.elapsed() < MAX_WORKER_REUSE_AGE
                            && !reuse_cmd_tx.is_closed()
                        {
                            pool_weak.upgrade().filter(|p| !p.is_closed())
                        } else {
                            None
                        };
                        if let Some(pool) = reuse_pool {
                            want_reuse = true;
                            // Register recycling BEFORE sending terminal Result so a tight next
                            // `acquire(owner)` sees `recycling_by_owner > 0` with zero race window.
                            recycling_guard = Some(pool.begin_recycling(owner));
                        }
                        let _ = event_tx.send(RuntimeEvent::Result {
                            stored_writes: writes,
                            error_text,
                            spill_reads,
                        });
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
        recycling_guard,
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;

    #[test]
    fn bug13_join_stderr_bounded_returns_promptly_when_grandchild_holds_pipe_open() {
        // Fast path: finished stderr handle returns full bytes without timeout.
        let fast = thread::spawn(|| b"fatal oom".to_vec());
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            join_stderr_bounded(fast, Duration::from_millis(50)),
            b"fatal oom".to_vec()
        );

        // Stuck path: thread blocked on channel simulating leaked grandchild stderr pipe handle.
        let (_hold_tx, hold_rx) = std_mpsc::channel::<()>();
        let stuck = thread::spawn(move || {
            let _ = hold_rx.recv();
            b"never".to_vec()
        });
        let started = Instant::now();
        let out = join_stderr_bounded(stuck, Duration::from_millis(30));
        assert!(out.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "join_stderr_bounded must not block indefinitely"
        );
    }
}

#[cfg(test)]
mod seq_mismatch_tests {
    use super::*;
    use crate::code_mode::common::OutputItem;
    use crate::code_mode::worker::protocol::write_frame_buf;
    use std::io::{Seek, SeekFrom};

    #[test]
    fn drive_cell_frames_rejects_mismatched_cell_seq_and_disables_reuse() {
        let mut f = tempfile::tempfile().expect("tempfile");
        let mut wbuf = Vec::new();
        write_frame_buf(
            &mut f,
            &mut wbuf,
            &WorkerMsg::OutputBatch {
                cell_seq: 99,
                items: vec![OutputItem::Text {
                    text: "stale".into(),
                }],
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
        let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = CellFrameCtx {
            worker_gen: 7,
            active_cell_seq: 42,
            owner: "test-owner",
            event_tx: &event_tx,
            reader_terminated: &Arc::new(AtomicBool::new(false)),
            yield_queued: &Arc::new(AtomicBool::new(false)),
            inflight_output_bytes: &inflight,
            output_budget_bytes: crate::code_mode::common::MAX_INFLIGHT_OUTPUT_BYTES,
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
        let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = CellFrameCtx {
            worker_gen: 1,
            active_cell_seq: 1,
            owner: "test-owner",
            event_tx: &event_tx,
            reader_terminated: &Arc::new(AtomicBool::new(false)),
            yield_queued: &Arc::new(AtomicBool::new(false)),
            inflight_output_bytes: &inflight,
            output_budget_bytes: crate::code_mode::common::MAX_INFLIGHT_OUTPUT_BYTES,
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

    #[test]
    fn drive_cell_frames_bounds_inflight_output_and_preserves_result() {
        let mut f = tempfile::tempfile().expect("tempfile");
        let mut frame_buf = Vec::new();
        write_frame_buf(
            &mut f,
            &mut frame_buf,
            &WorkerMsg::OutputBatch {
                cell_seq: 1,
                items: vec![
                    OutputItem::Text {
                        text: "123456".into(),
                    },
                    OutputItem::Text {
                        text: "abcdef".into(),
                    },
                ],
            },
        )
        .expect("write first batch");
        write_frame_buf(
            &mut f,
            &mut frame_buf,
            &WorkerMsg::OutputBatch {
                cell_seq: 1,
                items: vec![OutputItem::Text {
                    text: "zzzzzz".into(),
                }],
            },
        )
        .expect("write second batch");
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
        .expect("write result");
        f.seek(SeekFrom::Start(0)).expect("seek");

        let mut stdout = BufReader::new(f);
        let mut read_buf = Vec::new();
        let (event_tx, mut event_rx) = tokio_mpsc::unbounded_channel();
        let (cmd_tx, _cmd_rx) = tokio_mpsc::channel(4);
        let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = CellFrameCtx {
            worker_gen: 1,
            active_cell_seq: 1,
            owner: "test-owner",
            event_tx: &event_tx,
            reader_terminated: &Arc::new(AtomicBool::new(false)),
            yield_queued: &Arc::new(AtomicBool::new(false)),
            inflight_output_bytes: &inflight,
            output_budget_bytes: 8,
            cell_active: &Arc::new(AtomicBool::new(true)),
            reader_stopper: &stopper,
            reuse_cmd_tx: &cmd_tx,
            pool_weak: &Weak::new(),
            created_at: Instant::now(),
        };
        let mut cells_used = 0usize;
        let outcome = drive_cell_frames(&mut stdout, &mut read_buf, &ctx, &mut cells_used);
        assert!(outcome.saw_terminal);
        assert_eq!(inflight.load(Ordering::Acquire), 6);

        let ev1 = event_rx.try_recv().expect("first output item");
        assert!(matches!(ev1, RuntimeEvent::Output(OutputItem::Text { text }) if text == "123456"));
        let ev2 = event_rx.try_recv().expect("single truncation marker");
        assert!(matches!(ev2, RuntimeEvent::OutputTruncated));
        let ev3 = event_rx.try_recv().expect("intact result frame");
        assert!(matches!(
            ev3,
            RuntimeEvent::Result {
                error_text: None,
                ..
            }
        ));
        assert!(event_rx.try_recv().is_err());
    }
}
