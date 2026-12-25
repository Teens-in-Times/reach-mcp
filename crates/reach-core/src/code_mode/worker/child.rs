//! Subprocess entry point (`reach __v8-worker`) and V8 isolate cell execution loop.
use super::{
    MAX_INIT_FRAME_BYTES, MAX_WORKER_REUSE_CELLS, PIPE_BUF_CAP, PROTOCOL_VERSION,
    protocol::{
        ParentMsg, WorkerMsg, is_compatible_protocol, maybe_shrink_ipc_buf, read_frame_with_buf,
        write_frame_buf,
    },
};
use crate::code_mode::{
    common::{
        EventSink, MAX_INPUT_TOTAL_BYTES, OutputItem, RuntimeCommand, RuntimeEvent, RuntimeSpec,
        SharedRawJson, validate_inputs,
    },
    runtime,
};
use crate::util::lock_or_recover;
use anyhow::Result;
use std::{
    collections::HashMap,
    io::{self, BufReader},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc as std_mpsc,
    },
    thread,
};

const MAX_WORKER_TOOLS: usize = 64;
const OUTPUT_BATCH_MAX_ITEMS: usize = 64;
const OUTPUT_BATCH_MAX_BYTES: usize = 32 * 1024;

#[derive(Default)]
struct ActiveCellCtrl {
    pending_cell_seq: Option<u64>,
    command_tx: Option<(u64, std_mpsc::Sender<RuntimeCommand>)>,
    isolate_handle: Option<v8::IsolateHandle>,
    terminated: Option<Arc<AtomicBool>>,
    shutdown: bool,
}

/// Suppress Windows Error Reporting / CRT abort popups inside the isolated `__v8-worker` child
/// so intentional V8 OOM aborts (`STATUS_BREAKPOINT` / `abort()`) terminate silently for the
/// parent daemon to classify cleanly without flashing desktop crash dialogs.
#[cfg(windows)]
fn suppress_windows_crash_dialogs() {
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
    }
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }
    #[cfg(target_env = "msvc")]
    {
        const WRITE_ABORT_MSG: u32 = 0x1;
        const CALL_REPORTFAULT: u32 = 0x2;
        unsafe extern "C" {
            fn _set_abort_behavior(flags: u32, mask: u32) -> u32;
        }
        unsafe {
            _set_abort_behavior(0, WRITE_ABORT_MSG | CALL_REPORTFAULT);
        }
    }
}

/// Entry point for the hidden `reach __v8-worker` child process.
/// Creates a fresh `v8::Isolate` + `Context` + `helpers.js` BEFORE signaling `Ready` for each cell
/// (reusable serially by the same principal up to `MAX_WORKER_REUSE_CELLS`, always fresh Isolate).
fn dispatch_if_active_cell(ctrl: &Mutex<ActiveCellCtrl>, cell_seq: u64, cmd: RuntimeCommand) {
    if let Some((active_seq, tx)) = lock_or_recover(ctrl).command_tx.as_ref()
        && *active_seq == cell_seq
    {
        let _ = tx.send(cmd);
    }
}

fn spawn_worker_stdin_thread(
    in_ctrl: Arc<Mutex<ActiveCellCtrl>>,
    init_tx: std_mpsc::SyncSender<ParentMsg>,
) {
    let _ = thread::Builder::new()
        .name("reach-cm-in".to_string())
        .spawn(move || {
            let mut stdin_reader = BufReader::with_capacity(PIPE_BUF_CAP, io::stdin());
            let mut buf = Vec::with_capacity(4096);
            loop {
                match read_frame_with_buf::<_, ParentMsg>(
                    &mut stdin_reader,
                    &mut buf,
                    MAX_INIT_FRAME_BYTES,
                ) {
                    Ok(Some((msg @ ParentMsg::Init { cell_seq, .. }, _))) => {
                        {
                            let mut c = lock_or_recover(&in_ctrl);
                            if c.shutdown {
                                break;
                            }
                            c.pending_cell_seq = Some(cell_seq);
                        }
                        if init_tx.send(msg).is_err() {
                            break;
                        }
                    }
                    Ok(Some((
                        ParentMsg::ToolResponse {
                            cell_seq,
                            id,
                            value,
                        },
                        _,
                    ))) => {
                        dispatch_if_active_cell(
                            &in_ctrl,
                            cell_seq,
                            RuntimeCommand::ToolResponse { id, value },
                        );
                    }
                    Ok(Some((
                        ParentMsg::ToolError {
                            cell_seq,
                            id,
                            error_text,
                            code,
                            recovery,
                        },
                        _,
                    ))) => {
                        dispatch_if_active_cell(
                            &in_ctrl,
                            cell_seq,
                            RuntimeCommand::ToolError {
                                id,
                                error_text,
                                code,
                                recovery,
                            },
                        );
                    }
                    Ok(Some((
                        ParentMsg::InjectSpill {
                            cell_seq,
                            key,
                            value,
                            bytes,
                        },
                        _,
                    ))) => {
                        dispatch_if_active_cell(
                            &in_ctrl,
                            cell_seq,
                            RuntimeCommand::InjectSpill {
                                key,
                                value: Arc::new(value),
                                bytes,
                            },
                        );
                    }
                    Ok(Some((ParentMsg::Terminate { cell_seq }, _))) => {
                        let mut c = lock_or_recover(&in_ctrl);
                        if !apply_terminate_control(&mut c, cell_seq) {
                            continue;
                        }
                        break;
                    }
                    Ok(None) | Err(_) => {
                        let mut c = lock_or_recover(&in_ctrl);
                        c.shutdown = true;
                        if let Some(f) = c.terminated.as_ref() {
                            f.store(true, Ordering::SeqCst);
                        }
                        if let Some(h) = c.isolate_handle.as_ref() {
                            h.terminate_execution();
                        }
                        if let Some((_, tx)) = c.command_tx.as_ref() {
                            let _ = tx.send(RuntimeCommand::Terminate);
                        }
                        break;
                    }
                }
            }
            drop(init_tx);
        });
}

struct WorkerOutputBatcher {
    items: Vec<OutputItem>,
    bytes: usize,
    buf: Vec<u8>,
}

impl WorkerOutputBatcher {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
            buf: Vec::with_capacity(4096),
        }
    }

    fn flush(&mut self, w: &mut io::StdoutLock<'_>, cell_seq: u64) {
        if !self.items.is_empty() {
            let items = std::mem::take(&mut self.items);
            self.bytes = 0;
            if write_frame_buf(
                w,
                &mut self.buf,
                &WorkerMsg::OutputBatch { cell_seq, items },
            )
            .is_err()
            {
                std::process::exit(1);
            }
        }
    }

    fn push_text(&mut self, w: &mut io::StdoutLock<'_>, cell_seq: u64, text: String) {
        self.bytes += text.len();
        self.items.push(OutputItem::Text { text });
        if self.items.len() >= OUTPUT_BATCH_MAX_ITEMS || self.bytes >= OUTPUT_BATCH_MAX_BYTES {
            self.flush(w, cell_seq);
        }
    }
}

fn runtime_event_to_worker_msg(cell_seq: u64, ev: RuntimeEvent) -> WorkerMsg {
    match ev {
        RuntimeEvent::Output(OutputItem::Text { text }) => {
            debug_assert!(
                false,
                "text output should be batched before runtime_event_to_worker_msg"
            );
            WorkerMsg::OutputBatch {
                cell_seq,
                items: vec![OutputItem::Text { text }],
            }
        }
        RuntimeEvent::Output(OutputItem::Image {
            data,
            mime_type,
            bytes,
        }) => WorkerMsg::OutputImage {
            cell_seq,
            data,
            mime_type,
            bytes,
        },
        RuntimeEvent::Output(OutputItem::Audio {
            data,
            mime_type,
            bytes,
        }) => WorkerMsg::OutputAudio {
            cell_seq,
            data,
            mime_type,
            bytes,
        },
        RuntimeEvent::Output(OutputItem::ResourceBlob {
            uri,
            data,
            mime_type,
            bytes,
        }) => WorkerMsg::OutputBlob {
            cell_seq,
            uri,
            data,
            mime_type,
            bytes,
        },
        RuntimeEvent::OutputTruncated => WorkerMsg::OutputTruncated { cell_seq },
        RuntimeEvent::YieldRequested => WorkerMsg::YieldRequested { cell_seq },
        RuntimeEvent::ToolCall {
            id, op_name, input, ..
        } => WorkerMsg::ToolCall {
            cell_seq,
            id,
            op_name,
            input,
        },
        RuntimeEvent::ToolAck { id } => WorkerMsg::ToolAck { cell_seq, id },
        RuntimeEvent::Result {
            stored_writes,
            error_text,
            spill_reads,
        } => WorkerMsg::Result {
            cell_seq,
            stored_writes: stored_writes
                .into_iter()
                .map(|(k, opt)| {
                    (
                        k,
                        opt.map(|(v, bytes)| {
                            (
                                Arc::try_unwrap(v).unwrap_or_else(|a| (**a).to_owned()),
                                bytes,
                            )
                        }),
                    )
                })
                .collect(),
            error_text,
            spill_reads,
        },
        RuntimeEvent::ThreadPanicked => WorkerMsg::ThreadPanicked,
        RuntimeEvent::WorkerFailed(message) => WorkerMsg::Fatal { message },
    }
}

fn make_worker_event_sink(active_cell_seq: Arc<AtomicU64>) -> EventSink {
    let mut batcher = WorkerOutputBatcher::new();
    let cell_sink_out = io::stdout();
    EventSink::Callback(Box::new(move |ev: Option<RuntimeEvent>| {
        let mut w = cell_sink_out.lock();
        let cell_seq = active_cell_seq.load(Ordering::Acquire);
        let Some(ev) = ev else {
            batcher.flush(&mut w, cell_seq);
            return;
        };
        if let RuntimeEvent::Output(OutputItem::Text { text }) = ev {
            batcher.push_text(&mut w, cell_seq, text);
            return;
        }
        batcher.flush(&mut w, cell_seq);
        let msg = runtime_event_to_worker_msg(cell_seq, ev);
        if write_frame_buf(&mut w, &mut batcher.buf, &msg).is_err() {
            std::process::exit(1);
        }
        maybe_shrink_ipc_buf(&mut batcher.buf);
    }))
}

fn await_cell_init(
    ctrl: &Mutex<ActiveCellCtrl>,
    term_for_cell: Arc<AtomicBool>,
    active_cell_seq: &AtomicU64,
    isolate_handle: v8::IsolateHandle,
    init_rx: &std_mpsc::Receiver<ParentMsg>,
    command_tx: std_mpsc::Sender<RuntimeCommand>,
) -> std::result::Result<Option<RuntimeSpec>, String> {
    {
        let mut c = lock_or_recover(ctrl);
        if c.shutdown {
            return Ok(None);
        }
        c.isolate_handle = Some(isolate_handle);
        c.terminated = Some(term_for_cell);
    }
    // Signal Ready once the fresh V8 Isolate + Context + helpers.js are hot.
    let mut stdout = io::stdout();
    let mut ready_buf = Vec::with_capacity(128);
    if write_frame_buf(
        &mut stdout,
        &mut ready_buf,
        &WorkerMsg::Ready {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
    )
    .is_err()
    {
        return Ok(None);
    }

    // Block waiting for Init frame (or EOF/Terminate if evicted).
    let first = match init_rx.recv() {
        Ok(msg) => msg,
        Err(_) => return Ok(None),
    };
    let (protocol, version, cell_seq, source, enabled_tools, stored_values, inputs, tool_surface) =
        match first {
            ParentMsg::Init {
                protocol,
                version,
                cell_seq,
                source,
                enabled_tools,
                stored_values,
                inputs,
                tool_surface,
            } => (
                protocol,
                version,
                cell_seq,
                source,
                enabled_tools,
                stored_values,
                inputs,
                tool_surface,
            ),
            ParentMsg::Terminate { .. } => return Ok(None),
            _ => return Err("expected Init frame".to_string()),
        };

    if !is_compatible_protocol(protocol, &version) {
        return Err(format!(
            "protocol mismatch (got {protocol} {version}, expected {PROTOCOL_VERSION} {})",
            env!("CARGO_PKG_VERSION")
        ));
    }
    if enabled_tools.len() > MAX_WORKER_TOOLS {
        return Err("too many enabled tools in Init frame".to_string());
    }
    if source.len() > MAX_INPUT_TOTAL_BYTES {
        return Err(format!("code exceeds {MAX_INPUT_TOTAL_BYTES}-byte limit"));
    }
    validate_inputs(inputs.iter().map(|(k, v)| (k.as_str(), v.as_str())))?;

    {
        let mut c = lock_or_recover(ctrl);
        if c.shutdown {
            return Ok(None);
        }
        c.pending_cell_seq = None;
        active_cell_seq.store(cell_seq, Ordering::Release);
        c.command_tx = Some((cell_seq, command_tx));
    }

    let stored_map: HashMap<String, (SharedRawJson, usize)> = stored_values
        .into_iter()
        .map(|(k, v, bytes)| (k, (Arc::new(v), bytes)))
        .collect();

    Ok(Some(RuntimeSpec {
        source,
        enabled_tools: Arc::new(enabled_tools),
        stored_values: stored_map,
        inputs,
        tool_surface,
    }))
}

pub fn run_worker() -> Result<()> {
    #[cfg(windows)]
    suppress_windows_crash_dialogs();
    let ctrl = Arc::new(Mutex::new(ActiveCellCtrl::default()));
    let (init_tx, init_rx) = std_mpsc::sync_channel::<ParentMsg>(1);

    spawn_worker_stdin_thread(Arc::clone(&ctrl), init_tx);

    let mut out_sink = io::stdout();
    let mut out_buf = Vec::with_capacity(4096);

    for cell_idx in 0..MAX_WORKER_REUSE_CELLS {
        let terminated_flag = Arc::new(AtomicBool::new(false));
        let active_cell_seq = Arc::new(AtomicU64::new(0));
        let (command_tx, command_rx) = std_mpsc::channel::<RuntimeCommand>();
        let event_sink = make_worker_event_sink(Arc::clone(&active_cell_seq));

        let ctrl_for_cell = Arc::clone(&ctrl);
        let term_for_cell = Arc::clone(&terminated_flag);
        let init_rx_ref = &init_rx;

        let run_res = catch_unwind(AssertUnwindSafe(move || {
            runtime::run_warm_isolate(
                terminated_flag,
                None,
                command_rx,
                move |isolate_handle| {
                    await_cell_init(
                        &ctrl_for_cell,
                        term_for_cell,
                        &active_cell_seq,
                        isolate_handle,
                        init_rx_ref,
                        command_tx,
                    )
                },
                event_sink,
            )
        }));

        {
            let mut c = lock_or_recover(&ctrl);
            c.pending_cell_seq = None;
            c.command_tx = None;
            c.isolate_handle = None;
            c.terminated = None;
        }

        match run_res {
            Ok(Ok(outcome)) => {
                let is_shutdown = lock_or_recover(&ctrl).shutdown;
                if !outcome.clean || is_shutdown || cell_idx + 1 >= MAX_WORKER_REUSE_CELLS {
                    break;
                }
            }
            Ok(Err(message)) => {
                let _ = write_frame_buf(&mut out_sink, &mut out_buf, &WorkerMsg::Fatal { message });
                std::process::exit(2);
            }
            Err(_) => {
                let _ = write_frame_buf(&mut out_sink, &mut out_buf, &WorkerMsg::ThreadPanicked);
                std::process::exit(1);
            }
        }
    }

    // Exit immediately so the stdin reader thread parked in read() cannot keep the worker alive.
    std::process::exit(0);
}

fn apply_terminate_control(c: &mut ActiveCellCtrl, cell_seq: Option<u64>) -> bool {
    if let Some(target_seq) = cell_seq {
        let matches_active = c
            .command_tx
            .as_ref()
            .is_some_and(|(active_seq, _)| *active_seq == target_seq);
        let matches_pending = c.pending_cell_seq == Some(target_seq);
        if !matches_active && !matches_pending {
            return false;
        }
    }
    c.shutdown = true;
    if let Some(f) = c.terminated.as_ref() {
        f.store(true, Ordering::SeqCst);
    }
    if let Some(h) = c.isolate_handle.as_ref() {
        h.terminate_execution();
    }
    if let Some((_, tx)) = c.command_tx.as_ref() {
        let _ = tx.send(RuntimeCommand::Terminate);
    }
    true
}

#[cfg(test)]
mod terminate_control_tests {
    use super::*;

    #[test]
    fn targeted_terminate_is_fail_closed_when_idle_or_mismatched() {
        let (tx, rx) = std_mpsc::channel();
        let term = Arc::new(AtomicBool::new(false));
        let mut idle = ActiveCellCtrl {
            pending_cell_seq: None,
            command_tx: None,
            isolate_handle: None,
            terminated: Some(Arc::clone(&term)),
            shutdown: false,
        };
        assert!(!apply_terminate_control(&mut idle, Some(5)));
        assert!(!idle.shutdown);
        assert!(!term.load(Ordering::SeqCst));

        idle.command_tx = Some((7, tx));
        assert!(!apply_terminate_control(&mut idle, Some(5)));
        assert!(!idle.shutdown);
        assert!(rx.try_recv().is_err());

        assert!(apply_terminate_control(&mut idle, Some(7)));
        assert!(idle.shutdown);
        assert!(term.load(Ordering::SeqCst));
        assert!(matches!(rx.try_recv(), Ok(RuntimeCommand::Terminate)));

        let mut global = ActiveCellCtrl {
            pending_cell_seq: None,
            command_tx: None,
            isolate_handle: None,
            terminated: None,
            shutdown: false,
        };
        assert!(apply_terminate_control(&mut global, None));
        assert!(global.shutdown);
    }

    #[test]
    fn apply_terminate_control_matches_pending_init_cell_seq() {
        let term = Arc::new(AtomicBool::new(false));
        let mut pending = ActiveCellCtrl {
            pending_cell_seq: Some(42),
            command_tx: None,
            isolate_handle: None,
            terminated: Some(Arc::clone(&term)),
            shutdown: false,
        };
        assert!(!apply_terminate_control(&mut pending, Some(41)));
        assert!(!pending.shutdown);
        assert!(!term.load(Ordering::Acquire));

        assert!(apply_terminate_control(&mut pending, Some(42)));
        assert!(pending.shutdown);
        assert!(term.load(Ordering::Acquire));
    }
}
