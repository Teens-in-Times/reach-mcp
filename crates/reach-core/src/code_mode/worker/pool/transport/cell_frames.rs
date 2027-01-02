use super::*;

pub(in crate::code_mode::worker::pool) struct CellFrameOutcome {
    pub(in crate::code_mode::worker::pool) saw_terminal: bool,
    pub(in crate::code_mode::worker::pool) protocol_err: Option<String>,
    pub(in crate::code_mode::worker::pool) want_reuse: bool,
}

pub(in crate::code_mode::worker::pool) struct CellFrameCtx<'a> {
    pub(in crate::code_mode::worker::pool) worker_gen: u64,
    pub(in crate::code_mode::worker::pool) active_cell_seq: u64,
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
