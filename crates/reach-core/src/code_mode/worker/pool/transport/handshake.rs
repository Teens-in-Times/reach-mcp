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
