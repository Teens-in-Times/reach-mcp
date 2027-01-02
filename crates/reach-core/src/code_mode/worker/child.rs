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
    schema::ToolSpecEntry,
};
use crate::util::lock_or_recover;
use anyhow::Result;
use std::{
    collections::HashMap,
    io::{self, BufReader, Write},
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
/// Maximum raw UTF-8 byte length per IPC text chunk (`1 MiB`), ensuring even worst-case 6x
/// JSON control-char escaping (`~6 MiB`) stays safely under `MAX_IPC_FRAME_BYTES` (`24 MiB`).
const MAX_IPC_TEXT_CHUNK_BYTES: usize = 1024 * 1024;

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

/// Split `text` along valid UTF-8 character boundaries into chunks of at most `max_chunk_bytes`
/// (preferring a trailing `\n` boundary inside the upper half of each window so multi-line outputs
/// preserve exact line joins in `render_collected`).
fn split_text_utf8_chunks(text: &str, max_chunk_bytes: usize) -> Vec<String> {
    let cap = max_chunk_bytes.max(4);
    if text.len() <= cap {
        return vec![text.to_owned()];
    }
    let mut chunks = Vec::with_capacity(text.len().div_ceil(cap));
    let mut offset = 0usize;
    while offset < text.len() {
        let rem = &text[offset..];
        if rem.len() <= cap {
            chunks.push(rem.to_owned());
            break;
        }
        let mut cut = cap;
        while cut > 0 && !rem.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            // Single UTF-8 scalar cannot exceed 4 bytes (`cap >= 4`), defensive forward step.
            cut = rem.chars().next().map_or(rem.len(), char::len_utf8);
        } else {
            let nl_floor = cut / 2;
            if let Some(rel_nl) = rem[nl_floor..cut].rfind('\n') {
                cut = nl_floor + rel_nl + 1;
            }
        }
        chunks.push(rem[..cut].to_owned());
        offset += cut;
    }
    chunks
}

/// Format a slash-free (`sanitize_worker_error`-compliant, `<= 240` bytes, zero `/` or `\\`)
/// fatal diagnostic when an indivisible worker frame exceeds `MAX_IPC_FRAME_BYTES` (`24 MiB`).
fn oversized_frame_fatal_message(msg: &WorkerMsg) -> String {
    match msg {
        WorkerMsg::OutputImage { bytes, .. } => {
            format!("Media image output ({bytes} bytes) exceeds 24 MiB IPC frame limit")
        }
        WorkerMsg::OutputAudio { bytes, .. } => {
            format!("Media audio output ({bytes} bytes) exceeds 24 MiB IPC frame limit")
        }
        WorkerMsg::OutputBlob { bytes, .. } => {
            format!("Media blob output ({bytes} bytes) exceeds 24 MiB IPC frame limit")
        }
        WorkerMsg::ToolCall { op_name, .. } => {
            let safe_op: String = op_name
                .chars()
                .filter(|c| *c != '/' && *c != '\\')
                .take(48)
                .collect();
            format!("Tool call ({safe_op}) exceeds 24 MiB IPC frame limit")
        }
        WorkerMsg::Result { .. } => {
            "Cell result payload exceeds 24 MiB IPC frame limit".to_string()
        }
        _ => "Worker IPC frame exceeds 24 MiB limit".to_string(),
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum WorkerOutputBatchOut<'a> {
    OutputBatch {
        cell_seq: u64,
        items: &'a [OutputItem],
    },
}

struct WorkerOutputBatcher {
    items: Vec<OutputItem>,
    bytes: usize,
    buf: Vec<u8>,
    poisoned: bool,
}

impl WorkerOutputBatcher {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
            buf: Vec::with_capacity(4096),
            poisoned: false,
        }
    }

    fn emit_msg<W: Write>(
        &mut self,
        w: &mut W,
        ctrl: &Mutex<ActiveCellCtrl>,
        msg: &WorkerMsg,
    ) -> bool {
        if self.poisoned {
            return false;
        }
        match write_frame_buf(w, &mut self.buf, msg) {
            Ok(()) => {
                maybe_shrink_ipc_buf(&mut self.buf);
                true
            }
            Err(err) => {
                self.poisoned = true;
                self.items.clear();
                self.bytes = 0;
                if err.kind() == io::ErrorKind::InvalidData {
                    let fatal = WorkerMsg::Fatal {
                        message: oversized_frame_fatal_message(msg),
                    };
                    let _ = write_frame_buf(w, &mut self.buf, &fatal);
                }
                maybe_shrink_ipc_buf(&mut self.buf);
                let mut c = lock_or_recover(ctrl);
                let _ = apply_terminate_control(&mut c, None);
                false
            }
        }
    }

    fn flush<W: Write>(&mut self, w: &mut W, ctrl: &Mutex<ActiveCellCtrl>, cell_seq: u64) -> bool {
        if self.poisoned {
            self.items.clear();
            self.bytes = 0;
            return false;
        }
        if self.items.is_empty() {
            return true;
        }
        let items = std::mem::take(&mut self.items);
        self.bytes = 0;
        match write_frame_buf(
            w,
            &mut self.buf,
            &WorkerOutputBatchOut::OutputBatch {
                cell_seq,
                items: &items,
            },
        ) {
            Ok(()) => {
                maybe_shrink_ipc_buf(&mut self.buf);
                return true;
            }
            Err(err) if err.kind() != io::ErrorKind::InvalidData => {
                self.poisoned = true;
                maybe_shrink_ipc_buf(&mut self.buf);
                let mut c = lock_or_recover(ctrl);
                let _ = apply_terminate_control(&mut c, None);
                return false;
            }
            Err(_) => {}
        }
        // Fallback: if multi-item batch JSON-escape expansion exceeded 24 MiB, split item-by-item
        // and chunk any oversized text item to <= 1 MiB so valid text never triggers Fatal/exit(1).
        for item in items {
            match item {
                OutputItem::Text { text } => {
                    for (idx, chunk) in split_text_utf8_chunks(&text, MAX_IPC_TEXT_CHUNK_BYTES)
                        .into_iter()
                        .enumerate()
                    {
                        let single = if idx == 0 {
                            WorkerMsg::OutputBatch {
                                cell_seq,
                                items: vec![OutputItem::Text { text: chunk }],
                            }
                        } else {
                            WorkerMsg::OutputTextContinuation {
                                cell_seq,
                                text: chunk,
                            }
                        };
                        if !self.emit_msg(w, ctrl, &single) {
                            return false;
                        }
                    }
                }
                other => {
                    let single = WorkerMsg::OutputBatch {
                        cell_seq,
                        items: vec![other],
                    };
                    if !self.emit_msg(w, ctrl, &single) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn push_text<W: Write>(
        &mut self,
        w: &mut W,
        ctrl: &Mutex<ActiveCellCtrl>,
        cell_seq: u64,
        text: String,
    ) {
        if self.poisoned {
            return;
        }
        if text.len() > MAX_IPC_TEXT_CHUNK_BYTES {
            if !self.flush(w, ctrl, cell_seq) {
                return;
            }
            for (idx, chunk) in split_text_utf8_chunks(&text, MAX_IPC_TEXT_CHUNK_BYTES)
                .into_iter()
                .enumerate()
            {
                let single = if idx == 0 {
                    WorkerMsg::OutputBatch {
                        cell_seq,
                        items: vec![OutputItem::Text { text: chunk }],
                    }
                } else {
                    WorkerMsg::OutputTextContinuation {
                        cell_seq,
                        text: chunk,
                    }
                };
                if !self.emit_msg(w, ctrl, &single) {
                    return;
                }
            }
            return;
        }
        if !self.items.is_empty()
            && self.bytes.saturating_add(text.len()) > MAX_IPC_TEXT_CHUNK_BYTES
            && !self.flush(w, ctrl, cell_seq)
        {
            return;
        }
        self.bytes = self.bytes.saturating_add(text.len());
        self.items.push(OutputItem::Text { text });
        if self.items.len() >= OUTPUT_BATCH_MAX_ITEMS || self.bytes >= OUTPUT_BATCH_MAX_BYTES {
            let _ = self.flush(w, ctrl, cell_seq);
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
        RuntimeEvent::OutputTextContinuation(text) => {
            WorkerMsg::OutputTextContinuation { cell_seq, text }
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
            id,
            op_name,
            input,
            positional,
            ..
        } => WorkerMsg::ToolCall {
            cell_seq,
            id,
            op_name,
            input,
            positional,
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

fn make_worker_event_sink(
    active_cell_seq: Arc<AtomicU64>,
    ctrl: Arc<Mutex<ActiveCellCtrl>>,
) -> EventSink {
    let mut batcher = WorkerOutputBatcher::new();
    let cell_sink_out = io::stdout();
    EventSink::Callback(Box::new(move |ev: Option<RuntimeEvent>| {
        if batcher.poisoned {
            return;
        }
        let mut w = cell_sink_out.lock();
        let cell_seq = active_cell_seq.load(Ordering::Acquire);
        let Some(ev) = ev else {
            let _ = batcher.flush(&mut w, &ctrl, cell_seq);
            return;
        };
        if let RuntimeEvent::Output(OutputItem::Text { text }) = ev {
            batcher.push_text(&mut w, &ctrl, cell_seq, text);
            return;
        }
        if !batcher.flush(&mut w, &ctrl, cell_seq) {
            return;
        }
        let msg = runtime_event_to_worker_msg(cell_seq, ev);
        let _ = batcher.emit_msg(&mut w, &ctrl, &msg);
    }))
}

struct WorkerCachedStoreEntry {
    rev: u64,
    raw: SharedRawJson,
    bytes: usize,
    spill_cache: Option<Arc<crate::code_mode::output::SpillDecodedCache>>,
}

type WorkerStoreBank = HashMap<String, WorkerCachedStoreEntry>;
type WorkerToolsBank = Option<(u64, Vec<ToolSpecEntry>)>;

#[allow(clippy::too_many_arguments)]
fn await_cell_init(
    ctrl: &Mutex<ActiveCellCtrl>,
    term_for_cell: Arc<AtomicBool>,
    active_cell_seq: &AtomicU64,
    isolate_handle: v8::IsolateHandle,
    init_rx: &std_mpsc::Receiver<ParentMsg>,
    command_tx: std_mpsc::Sender<RuntimeCommand>,
    store_bank: &Mutex<WorkerStoreBank>,
    tools_bank: &Mutex<WorkerToolsBank>,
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
    let (
        protocol,
        version,
        cell_seq,
        source,
        enabled_tools,
        tools_hash,
        stored_values,
        store_upserts,
        store_keep,
        delta_store,
        inputs,
        tool_surface,
    ) = match first {
        ParentMsg::Init {
            protocol,
            version,
            cell_seq,
            source,
            enabled_tools,
            tools_hash,
            stored_values,
            store_upserts,
            store_keep,
            delta_store,
            inputs,
            tool_surface,
        } => (
            protocol,
            version,
            cell_seq,
            source,
            enabled_tools,
            tools_hash,
            stored_values,
            store_upserts,
            store_keep,
            delta_store,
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
    let enabled_tools = match enabled_tools {
        Some(tools) => {
            if tools.len() > MAX_WORKER_TOOLS {
                return Err("too many enabled tools in Init frame".to_string());
            }
            if let Some(h) = tools_hash.filter(|&h| h != 0) {
                *lock_or_recover(tools_bank) = Some((h, tools.clone()));
            }
            tools
        }
        None => {
            let req_hash = tools_hash
                .filter(|&h| h != 0)
                .ok_or_else(|| "missing enabled_tools in Init frame".to_string())?;
            let guard = lock_or_recover(tools_bank);
            match guard.as_ref() {
                Some((cached_hash, tools)) if *cached_hash == req_hash => tools.clone(),
                _ => return Err("worker tools cache miss for delta Init frame".to_string()),
            }
        }
    };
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

    let (stored_map, spill_caches) = {
        let mut bank = lock_or_recover(store_bank);
        if delta_store {
            let keep_map: HashMap<&str, u64> =
                store_keep.iter().map(|(k, r)| (k.as_str(), *r)).collect();
            bank.retain(|k, entry| keep_map.get(k.as_str()).copied() == Some(entry.rev));
            for (k, rev, v, bytes) in store_upserts {
                let raw: SharedRawJson = Arc::new(v);
                let spill_cache = crate::code_mode::store::is_spill_key(&k)
                    .then(|| Arc::new(crate::code_mode::output::SpillDecodedCache::default()));
                bank.insert(
                    k,
                    WorkerCachedStoreEntry {
                        rev,
                        raw,
                        bytes,
                        spill_cache,
                    },
                );
            }
            for (k, exp_rev) in &store_keep {
                if *exp_rev != 0 && !bank.contains_key(k) {
                    return Err(format!(
                        "worker delta store missing retained key {k}@{exp_rev}"
                    ));
                }
            }
            let mut sm = HashMap::with_capacity(bank.len());
            let mut sc = HashMap::new();
            for (k, entry) in bank.iter() {
                sm.insert(k.clone(), (Arc::clone(&entry.raw), entry.bytes));
                if let Some(ref c) = entry.spill_cache {
                    sc.insert(k.clone(), Arc::clone(c));
                }
            }
            (sm, sc)
        } else {
            let sm: HashMap<String, (SharedRawJson, usize)> = stored_values
                .into_iter()
                .map(|(k, v, bytes)| (k, (Arc::new(v), bytes)))
                .collect();
            bank.retain(|k, _| sm.contains_key(k));
            let mut sc = HashMap::new();
            for (k, (raw, bytes)) in &sm {
                let spill_cache = if crate::code_mode::store::is_spill_key(k) {
                    let c = match bank.get(k) {
                        Some(WorkerCachedStoreEntry {
                            raw: prev_raw,
                            spill_cache: Some(prev_cache),
                            ..
                        }) if prev_raw.get() == raw.get() => Arc::clone(prev_cache),
                        _ => Arc::new(crate::code_mode::output::SpillDecodedCache::default()),
                    };
                    sc.insert(k.clone(), Arc::clone(&c));
                    Some(c)
                } else {
                    None
                };
                bank.insert(
                    k.clone(),
                    WorkerCachedStoreEntry {
                        rev: 0,
                        raw: Arc::clone(raw),
                        bytes: *bytes,
                        spill_cache,
                    },
                );
            }
            (sm, sc)
        }
    };

    Ok(Some(RuntimeSpec {
        source,
        enabled_tools: Arc::new(enabled_tools),
        stored_values: stored_map,
        store_revs: HashMap::new(),
        spill_caches,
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
    let spill_cache_bank = Arc::new(Mutex::new(WorkerStoreBank::new()));
    let tools_bank: Arc<Mutex<WorkerToolsBank>> = Arc::new(Mutex::new(None));

    for cell_idx in 0..MAX_WORKER_REUSE_CELLS {
        let terminated_flag = Arc::new(AtomicBool::new(false));
        let active_cell_seq = Arc::new(AtomicU64::new(0));
        let (command_tx, command_rx) = std_mpsc::channel::<RuntimeCommand>();
        let event_sink = make_worker_event_sink(Arc::clone(&active_cell_seq), Arc::clone(&ctrl));

        let ctrl_for_cell = Arc::clone(&ctrl);
        let term_for_cell = Arc::clone(&terminated_flag);
        let bank_for_cell = Arc::clone(&spill_cache_bank);
        let tools_for_cell = Arc::clone(&tools_bank);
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
                        &bank_for_cell,
                        &tools_for_cell,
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
    use crate::code_mode::worker::{MAX_IPC_FRAME_BYTES, protocol::sanitize_worker_error};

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

    #[test]
    fn bug07_oversized_25mib_text_chunks_to_1mib_frames_and_oversized_media_emits_fatal() {
        // 1. Construct a 25 MiB multi-byte UTF-8 text containing CJK + 4-byte emoji straddling 1 MiB boundaries.
        let unit = "行_中文_🚀_payload_0123456789abcdef\n";
        let target_len = 25 * 1024 * 1024 + 333;
        let mut big = String::with_capacity(target_len + unit.len());
        while big.len() < target_len {
            big.push_str(unit);
        }

        let ctrl = Mutex::new(ActiveCellCtrl::default());
        let mut batcher = WorkerOutputBatcher::new();
        let mut pipe_buf = Vec::new();
        batcher.push_text(&mut pipe_buf, &ctrl, 9, big.clone());
        assert!(batcher.flush(&mut pipe_buf, &ctrl, 9));
        assert!(!batcher.poisoned);

        let mut reader = io::Cursor::new(pipe_buf);
        let mut scratch = Vec::new();
        let mut reconstructed = String::with_capacity(big.len());
        let mut frame_count = 0usize;
        while let Some((msg, frame_len)) =
            read_frame_with_buf::<_, WorkerMsg>(&mut reader, &mut scratch, MAX_IPC_FRAME_BYTES)
                .expect("valid IPC frame")
        {
            frame_count += 1;
            assert!(frame_len <= MAX_IPC_FRAME_BYTES);
            match msg {
                WorkerMsg::OutputBatch { cell_seq, items } => {
                    assert_eq!(cell_seq, 9);
                    assert_eq!(
                        frame_count, 1,
                        "only first chunk starts a new logical Text item"
                    );
                    for item in items {
                        let OutputItem::Text { text } = item else {
                            panic!("expected OutputItem::Text");
                        };
                        assert!(text.len() <= MAX_IPC_TEXT_CHUNK_BYTES);
                        reconstructed.push_str(&text);
                    }
                }
                WorkerMsg::OutputTextContinuation { cell_seq, text } => {
                    assert_eq!(cell_seq, 9);
                    assert!(frame_count >= 2);
                    assert!(text.len() <= MAX_IPC_TEXT_CHUNK_BYTES);
                    reconstructed.push_str(&text);
                }
                _ => panic!("expected OutputBatch or OutputTextContinuation"),
            }
        }
        assert!(
            frame_count >= 25,
            "expected >= 25 chunks, got {frame_count}"
        );
        assert_eq!(reconstructed, big);

        // 2. Indivisible > 24 MiB media frame emits slash-free structured WorkerMsg::Fatal
        //    instead of calling std::process::exit(1).
        let term = Arc::new(AtomicBool::new(false));
        let ctrl_media = Mutex::new(ActiveCellCtrl {
            terminated: Some(Arc::clone(&term)),
            ..Default::default()
        });
        let mut media_batcher = WorkerOutputBatcher::new();
        let mut media_pipe = Vec::new();
        let huge_img = WorkerMsg::OutputImage {
            cell_seq: 11,
            data: "A".repeat(MAX_IPC_FRAME_BYTES + 1024),
            mime_type: "image/png".to_string(),
            bytes: 19 * 1024 * 1024,
        };
        assert!(!media_batcher.emit_msg(&mut media_pipe, &ctrl_media, &huge_img));
        assert!(media_batcher.poisoned);
        assert!(term.load(Ordering::Acquire));

        let mut media_reader = io::Cursor::new(media_pipe);
        let (fatal_msg, _) = read_frame_with_buf::<_, WorkerMsg>(
            &mut media_reader,
            &mut scratch,
            MAX_IPC_FRAME_BYTES,
        )
        .expect("read fatal frame")
        .expect("present fatal frame");
        match fatal_msg {
            WorkerMsg::Fatal { message } => {
                assert!(
                    message.contains("exceeds 24 MiB IPC frame limit"),
                    "{message}"
                );
                assert_eq!(
                    sanitize_worker_error(&message),
                    message,
                    "Fatal message must survive parent sanitize_worker_error unchanged"
                );
            }
            _ => panic!("expected WorkerMsg::Fatal"),
        }

        // 3. Single-line >1 MiB OutputItem::Text split across 1 MiB IPC frames reassembles
        //    through OutputBuffer without injecting synthetic `\n` at chunk boundaries,
        //    while two distinct push_text calls still separate with `\n`.
        let single_line = format!(
            "HEAD_NO_NL_{}_TAIL_NO_NL_{}",
            "X".repeat(2400 * 1024),
            "Z".repeat(64)
        );
        let mut sl_batcher = WorkerOutputBatcher::new();
        let mut sl_pipe = Vec::new();
        sl_batcher.push_text(&mut sl_pipe, &ctrl, 12, single_line);
        assert!(sl_batcher.flush(&mut sl_pipe, &ctrl, 12));

        let mut sl_reader = io::Cursor::new(sl_pipe);
        let mut out_buf = crate::code_mode::output::OutputBuffer::default();
        while let Some((msg, _)) =
            read_frame_with_buf::<_, WorkerMsg>(&mut sl_reader, &mut scratch, MAX_IPC_FRAME_BYTES)
                .expect("valid single-line IPC frame")
        {
            match msg {
                WorkerMsg::OutputBatch { items, .. } => {
                    for it in items {
                        out_buf.push(it);
                    }
                }
                WorkerMsg::OutputTextContinuation { text, .. } => {
                    out_buf.push_text_continuation(text);
                }
                _ => panic!("unexpected WorkerMsg frame"),
            }
        }
        let mut spilled_payload = None;
        let mut spill_cb = |raw: &str| {
            spilled_payload = Some(raw.to_owned());
            Some("_out_1".to_owned())
        };
        let (_rendered, truncated) = out_buf.drain(1_000, Some(&mut spill_cb));
        assert!(truncated);
        let spilled = spilled_payload.expect("spilled single-line payload");
        assert!(spilled.starts_with("HEAD_NO_NL_"));
        assert!(spilled.contains("_TAIL_NO_NL_"));
        assert!(
            !spilled.contains('\n'),
            "chunked single-line text must never inject synthetic newline at 1 MiB boundaries"
        );

        let mut two_buf = crate::code_mode::output::OutputBuffer::default();
        two_buf.push(OutputItem::Text {
            text: "first".into(),
        });
        two_buf.push(OutputItem::Text {
            text: "second".into(),
        });
        let (two_items, _) = two_buf.drain(1_000, None);
        assert_eq!(
            two_items,
            vec![
                OutputItem::Text {
                    text: "first".into()
                },
                OutputItem::Text {
                    text: "second".into()
                }
            ]
        );
    }
}
