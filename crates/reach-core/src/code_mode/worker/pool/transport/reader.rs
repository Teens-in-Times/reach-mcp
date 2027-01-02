use super::*;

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
