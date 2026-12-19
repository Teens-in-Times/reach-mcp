//! Out-of-process V8 worker supervisor, lazy warm/reusable pool, and child entry point.
//!
//! Each Code Mode V8 cell runs in a fresh `v8::Isolate` inside a clean-environment `reach __v8-worker`
//! child process (on Windows: `DETACHED_PROCESS`, `KILL_ON_JOB_CLOSE` Job Object, `ActiveProcessLimit = 1`,
//! 384 MiB commit ceiling).
//!
//! Performance & memory model:
//! - Lazy pool (`min_idle = 0` at boot): consumes 0 MB until V8 is actually used, then keeps 1
//!   standby worker (bursting up to 4) and decays back to 0 after 120s of inactivity.
//! - Same-principal serial reuse: a worker that completes a cell cleanly destroys its `v8::Isolate`,
//!   pre-warms a fresh `v8::Isolate` + `helpers.js`, and returns to the pool tagged with its
//!   `owner: principal.id` (up to 32 cells / 5 min). Workers are NEVER shared across principals and
//!   are immediately terminated on JS error, OOM, panic, timeout, or explicit cancellation.
use super::{
    common::{
        EventSink, MAX_INPUT_TOTAL_BYTES, OutputItem, RuntimeCommand, RuntimeEvent, RuntimeSender,
        RuntimeSpec, SharedRawJson, StoredWrite, validate_inputs,
    },
    runtime,
    schema::ToolSpecEntry,
};
use crate::error::{Code, Failure};
use crate::util::lock_or_recover;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::{
    collections::{HashMap, VecDeque},
    io::{self, BufReader, Read, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tokio_mpsc;

/// Hidden first CLI argument that starts a V8 worker before config/runtime init.
pub const WORKER_ARG: &str = "__v8-worker";

const PROTOCOL_VERSION: u32 = 3;
const FRAME_MAGIC: [u8; 4] = *b"RCM3";
const MAX_IPC_FRAME_BYTES: usize = 24 * 1024 * 1024;
const MAX_INIT_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_WORKER_STDERR_BYTES: usize = 4 * 1024;
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(15);
const WORKER_EXIT_GRACE: Duration = Duration::from_secs(2);
const WORKER_CMD_QUEUE_CAP: usize = 64;
const MAX_WORKER_TOOLS: usize = 64;
const PIPE_BUF_CAP: usize = 64 * 1024;
const POOL_BURST_DECAY: Duration = Duration::from_secs(60);
const WORKER_IDLE_TTL: Duration = Duration::from_secs(120);
const MAX_WORKER_REUSE_CELLS: usize = 32;
const MAX_WORKER_REUSE_AGE: Duration = Duration::from_secs(300);
const OUTPUT_BATCH_MAX_ITEMS: usize = 64;
const OUTPUT_BATCH_MAX_BYTES: usize = 32 * 1024;
const STATUS_BREAKPOINT: i32 = 0x8000_0003u32 as i32;
const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
#[cfg(windows)]
const WORKER_MEMORY_LIMIT_MB: u64 = 384;

static CACHED_EXE: OnceLock<PathBuf> = OnceLock::new();
static NEXT_CELL_SEQ: AtomicU64 = AtomicU64::new(1);
static CACHED_TEMP_DIR: OnceLock<PathBuf> = OnceLock::new();

fn resolve_exe(override_exe: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_exe {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = CACHED_EXE.get() {
        return Ok(p.clone());
    }
    let p = std::env::current_exe().context("resolve worker executable")?;
    let _ = CACHED_EXE.set(p.clone());
    Ok(p)
}

fn temp_dir_cached() -> &'static Path {
    CACHED_TEMP_DIR.get_or_init(std::env::temp_dir).as_path()
}

fn is_compatible_protocol(protocol: u32, version: &str) -> bool {
    protocol == PROTOCOL_VERSION && version == env!("CARGO_PKG_VERSION")
}

fn maybe_shrink_ipc_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > 256 * 1024 {
        buf.clear();
        buf.shrink_to(4096);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ParentInitOut<'a> {
    Init {
        protocol: u32,
        version: &'static str,
        cell_seq: u64,
        source: &'a str,
        enabled_tools: &'a RawValue,
        stored_values: Vec<(&'a str, &'a RawValue, usize)>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        inputs: Vec<(&'a str, &'a str)>,
    },
}

/// Externally tagged enum so `Box<RawValue>` deserializes zero-DOM directly from `serde_json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ParentMsg {
    Init {
        protocol: u32,
        version: String,
        cell_seq: u64,
        source: String,
        enabled_tools: Vec<ToolSpecEntry>,
        stored_values: Vec<(String, Box<RawValue>, usize)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inputs: Vec<(String, String)>,
    },
    ToolResponse {
        cell_seq: u64,
        id: String,
        value: Box<RawValue>,
    },
    ToolError {
        cell_seq: u64,
        id: String,
        error_text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery: Option<String>,
    },
    Terminate,
}

type WireStoredWrite = (String, Option<(Box<RawValue>, usize)>);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkerMsg {
    Ready {
        protocol: u32,
        version: String,
    },
    OutputBatch {
        items: Vec<OutputItem>,
    },
    OutputText {
        text: String,
    },
    OutputImage {
        data: String,
        mime_type: String,
        bytes: usize,
    },
    OutputTruncated,
    YieldRequested,
    ToolCall {
        id: String,
        op_name: String,
        input: Box<RawValue>,
    },
    ToolAck {
        id: String,
    },
    Result {
        stored_writes: Vec<WireStoredWrite>,
        error_text: Option<String>,
    },
    ThreadPanicked,
    Fatal {
        message: String,
    },
}

pub(crate) enum WriterCmd {
    RawFrame(Vec<u8>),
    Msg(ParentMsg),
}

struct AttachPayload {
    owner: String,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    cell_active: Arc<AtomicBool>,
}

struct WarmWorker {
    cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    attach_tx: Option<std_mpsc::SyncSender<Option<AttachPayload>>>,
    stopper: Arc<dyn Fn() + Send + Sync>,
    is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    owner: Option<String>,
    cells_used: usize,
    created_at: Instant,
    idle_since: Instant,
    armed: bool,
}

impl WarmWorker {
    fn is_within_limits(&self) -> bool {
        !self.cmd_tx.is_closed()
            && self.cells_used < MAX_WORKER_REUSE_CELLS
            && self.created_at.elapsed() < MAX_WORKER_REUSE_AGE
    }

    fn is_healthy(&self) -> bool {
        self.is_within_limits() && (self.is_alive)()
    }

    fn attach(
        mut self,
        owner: String,
        cell_seq: u64,
        init_bytes: Vec<u8>,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    ) -> std::result::Result<RuntimeSender, Failure> {
        let attach_tx = self
            .attach_tx
            .take()
            .ok_or_else(|| internal_failure("warm worker already attached"))?;
        let cell_active = Arc::new(AtomicBool::new(true));
        attach_tx
            .send(Some(AttachPayload {
                owner,
                event_tx,
                terminated_flag,
                yield_queued,
                cell_active: Arc::clone(&cell_active),
            }))
            .map_err(|_| internal_failure("V8 worker reader exited before attach"))?;
        self.cmd_tx
            .try_send(WriterCmd::RawFrame(init_bytes))
            .map_err(|_| internal_failure("V8 worker writer exited before Init"))?;
        self.armed = false;
        Ok(RuntimeSender::V8Worker {
            tx: self.cmd_tx.clone(),
            stopper: Arc::clone(&self.stopper),
            cell_active,
            cell_seq,
        })
    }
}

impl Drop for WarmWorker {
    fn drop(&mut self) {
        if self.armed {
            if let Some(tx) = self.attach_tx.take() {
                let _ = tx.try_send(None);
            }
            (self.stopper)();
            let _ = self.cmd_tx.try_send(WriterCmd::Msg(ParentMsg::Terminate));
        }
    }
}

struct PoolState {
    idle: VecDeque<WarmWorker>,
    in_flight: usize,
    closed: bool,
    target_idle: usize,
    last_acquire: Option<Instant>,
}

impl PoolState {
    fn drain_expired_limits(&mut self, evicted: &mut Vec<WarmWorker>, check_idle_ttl: bool) {
        let mut i = 0;
        while i < self.idle.len() {
            let keep = self.idle[i].is_within_limits()
                && (!check_idle_ttl || self.idle[i].idle_since.elapsed() < WORKER_IDLE_TTL);
            if keep {
                i += 1;
            } else if let Some(w) = self.idle.remove(i) {
                evicted.push(w);
            }
        }
    }

    fn apply_idle_decay(&mut self, trim_excess: bool, evicted: &mut Vec<WarmWorker>) -> bool {
        if let Some(last) = self.last_acquire {
            let idle_for = last.elapsed();
            if idle_for >= WORKER_IDLE_TTL {
                self.target_idle = 0;
                evicted.extend(self.idle.drain(..));
                return true;
            } else if idle_for >= POOL_BURST_DECAY {
                self.target_idle = self.target_idle.min(1);
                if trim_excess {
                    while self.idle.len() > self.target_idle {
                        if let Some(w) = self.idle.pop_back() {
                            evicted.push(w);
                        }
                    }
                }
            }
        }
        false
    }
}

struct InFlightGuard {
    pool: Arc<WorkerPool>,
    active: bool,
}

impl InFlightGuard {
    fn new(pool: Arc<WorkerPool>) -> Self {
        Self { pool, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active {
            {
                let mut st = lock_or_recover(&self.pool.state);
                st.in_flight = st.in_flight.saturating_sub(1);
            }
            self.pool.ready_notify.notify_waiters();
        }
    }
}

const MAX_CONCURRENT_WARM_SPAWNS: usize = 2;

pub(crate) struct WorkerPool {
    exe: Option<PathBuf>,
    max_idle: usize,
    state: Mutex<PoolState>,
    ready_notify: tokio::sync::Notify,
}

impl WorkerPool {
    /// Create a lazy V8 worker pool (`target_idle = 0` at boot: 0 MB idle memory until first use).
    pub(crate) fn new(exe: Option<PathBuf>, max_idle: usize) -> Arc<Self> {
        Arc::new(Self {
            exe,
            max_idle,
            state: Mutex::new(PoolState {
                idle: VecDeque::with_capacity(max_idle),
                in_flight: 0,
                closed: false,
                target_idle: 0,
                last_acquire: None,
            }),
            ready_notify: tokio::sync::Notify::new(),
        })
    }

    fn is_closed(&self) -> bool {
        lock_or_recover(&self.state).closed
    }

    pub(crate) fn evict_idle(&self) {
        let mut evicted = Vec::new();
        let probes: Vec<Arc<dyn Fn() -> bool + Send + Sync>> = {
            let mut st = lock_or_recover(&self.state);
            st.drain_expired_limits(&mut evicted, true);
            st.apply_idle_decay(true, &mut evicted);
            st.idle.iter().map(|w| Arc::clone(&w.is_alive)).collect()
        };
        drop(evicted);

        let dead: Vec<Arc<dyn Fn() -> bool + Send + Sync>> =
            probes.into_iter().filter(|probe| !(probe)()).collect();
        if !dead.is_empty() {
            let mut dead_workers = Vec::new();
            {
                let mut st = lock_or_recover(&self.state);
                let mut i = 0;
                while i < st.idle.len() {
                    if dead.iter().any(|d| Arc::ptr_eq(&st.idle[i].is_alive, d)) {
                        if let Some(w) = st.idle.remove(i) {
                            dead_workers.push(w);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            drop(dead_workers);
        }
    }

    pub(crate) fn shutdown(&self) {
        let evicted: Vec<WarmWorker> = {
            let mut st = lock_or_recover(&self.state);
            st.closed = true;
            st.idle.drain(..).collect()
        };
        self.ready_notify.notify_waiters();
        drop(evicted);
    }

    fn return_reusable(&self, warm: WarmWorker) -> bool {
        if !warm.is_healthy() {
            drop(warm);
            return false;
        }
        let mut evicted = Vec::new();
        let mut rejected: Option<WarmWorker> = None;
        let accepted = {
            let mut st = lock_or_recover(&self.state);
            if st.closed {
                rejected = Some(warm);
                false
            } else {
                st.drain_expired_limits(&mut evicted, false);
                if st.idle.len() >= self.max_idle
                    && let Some(oldest) = st.idle.pop_back()
                {
                    // Prefer keeping a same-principal warm worker over an oldest idle worker.
                    evicted.push(oldest);
                }
                st.idle.push_front(warm);
                true
            }
        };
        drop(rejected);
        drop(evicted);
        if accepted {
            self.ready_notify.notify_one();
        }
        accepted
    }

    fn ensure_warm(self: &Arc<Self>) {
        let mut evicted = Vec::new();
        let to_spawn = {
            let mut st = lock_or_recover(&self.state);
            if st.closed || st.target_idle == 0 || st.apply_idle_decay(false, &mut evicted) {
                0
            } else {
                st.drain_expired_limits(&mut evicted, false);
                let total = st.idle.len() + st.in_flight;
                let need = st.target_idle.saturating_sub(total);
                let slots = MAX_CONCURRENT_WARM_SPAWNS.saturating_sub(st.in_flight);
                let batch = need.min(slots);
                st.in_flight += batch;
                batch
            }
        };
        drop(evicted);
        for _ in 0..to_spawn {
            let pool = Arc::clone(self);
            let mut in_flight_guard = InFlightGuard::new(Arc::clone(self));
            let spawn_task = move || {
                let res = resolve_exe(pool.exe.as_deref())
                    .and_then(|exe| spawn_and_warm_worker(&exe, Arc::downgrade(&pool)));
                let mut rejected_warm: Option<WarmWorker> = None;
                let (pushed, need_more) = {
                    let mut st = lock_or_recover(&pool.state);
                    st.in_flight = st.in_flight.saturating_sub(1);
                    in_flight_guard.disarm();
                    let pushed = match res {
                        Ok(warm) if !st.closed && st.idle.len() < pool.max_idle => {
                            st.idle.push_back(warm);
                            true
                        }
                        Ok(warm) => {
                            rejected_warm = Some(warm);
                            false
                        }
                        Err(_) => false,
                    };
                    let need_more = !st.closed && (st.idle.len() + st.in_flight) < st.target_idle;
                    (pushed, need_more)
                };
                drop(rejected_warm);
                if pushed {
                    pool.ready_notify.notify_one();
                } else {
                    pool.ready_notify.notify_waiters();
                }
                if pushed && need_more {
                    pool.ensure_warm();
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(spawn_task);
            } else if thread::Builder::new()
                .name("reach-cm-warm".to_string())
                .spawn(spawn_task)
                .is_err()
            {
                // `spawn_task` was dropped on Err, so `in_flight_guard` already rolled back `in_flight`.
            }
        }
    }

    async fn acquire(self: &Arc<Self>, owner: &str) -> std::result::Result<WarmWorker, Failure> {
        loop {
            let notified = self.ready_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut evicted = Vec::new();
            let (popped, has_in_flight) = {
                let mut st = lock_or_recover(&self.state);
                if st.closed {
                    return Err(internal_failure("V8 worker pool is shut down"));
                }
                st.last_acquire = Some(Instant::now());
                st.drain_expired_limits(&mut evicted, false);

                // 1. Prefer a same-principal warm reusable worker.
                // 2. Otherwise take an unassigned fresh worker (NEVER cross-principal).
                let idx = st
                    .idle
                    .iter()
                    .position(|w| w.owner.as_deref() == Some(owner))
                    .or_else(|| st.idle.iter().position(|w| w.owner.is_none()));
                let found = idx.and_then(|i| st.idle.remove(i));

                // Lazy warm target: 0 -> 1 on first use; burst up to `max_idle` only under contention.
                if st.target_idle == 0 {
                    st.target_idle = 1.min(self.max_idle);
                } else if found.is_none() && st.target_idle < self.max_idle {
                    st.target_idle = (st.target_idle + 1).min(self.max_idle);
                }
                (found, st.in_flight > 0)
            };
            drop(evicted);

            if let Some(warm) = popped {
                if !warm.is_healthy() {
                    drop(warm);
                    continue;
                }
                self.ensure_warm();
                return Ok(warm);
            }
            if has_in_flight
                && tokio::time::timeout(Duration::from_millis(250), notified)
                    .await
                    .is_ok()
            {
                continue;
            }
            // Spawn 1 worker directly for this caller without racing a duplicate background spawn.
            let exe = resolve_exe(self.exe.as_deref())
                .map_err(|e| internal_failure(format!("resolve worker executable: {e}")))?;
            let pool_weak = Arc::downgrade(self);
            let warm = tokio::task::spawn_blocking(move || spawn_and_warm_worker(&exe, pool_weak))
                .await
                .map_err(|e| internal_failure(format!("spawn worker task failed: {e}")))?
                .map_err(|e| internal_failure(format!("failed to spawn V8 worker process: {e}")))?;
            return Ok(warm);
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn internal_failure(msg: impl Into<String>) -> Failure {
    Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
}

pub(crate) async fn spawn_worker(
    pool: &Arc<WorkerPool>,
    owner: String,
    spec: RuntimeSpec,
    enabled_tools_raw: &RawValue,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    let cell_seq = NEXT_CELL_SEQ.fetch_add(1, Ordering::Relaxed);
    let inputs: Vec<(&str, &str)> = spec
        .inputs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let stored_values: Vec<(&str, &RawValue, usize)> = spec
        .stored_values
        .iter()
        .map(|(k, (v, bytes))| (k.as_str(), v.as_ref().as_ref(), *bytes))
        .collect();
    let init_msg = ParentInitOut::Init {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION"),
        cell_seq,
        source: &spec.source,
        enabled_tools: enabled_tools_raw,
        stored_values,
        inputs,
    };
    let mut init_bytes = Vec::with_capacity(
        256 + spec.source.len() + enabled_tools_raw.get().len() + spec.inputs.len() * 64,
    );
    encode_frame_into(&mut init_bytes, &init_msg, MAX_INIT_FRAME_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("exceeds") {
            Failure::invalid(format!(
                "Encoded worker init payload is too large ({e}); reduce `code`, `inputs`, or persisted `store` size."
            ))
        } else {
            internal_failure(format!("serialize worker init frame: {e}"))
        }
    })?;

    let warm = pool.acquire(&owner).await?;
    warm.attach(
        owner,
        cell_seq,
        init_bytes,
        terminated_flag,
        yield_queued,
        event_tx,
    )
}

fn spawn_writer_thread(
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
                        let is_term = matches!(msg, ParentMsg::Terminate);
                        let ok = encode_frame_into(&mut frame_buf, &msg, MAX_IPC_FRAME_BYTES)
                            .and_then(|()| stdin.write_all(&frame_buf))
                            .is_ok();
                        maybe_shrink_ipc_buf(&mut frame_buf);
                        if !ok || is_term {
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

fn await_initial_ready(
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

struct CellFrameOutcome {
    saw_terminal: bool,
    protocol_err: Option<String>,
    want_reuse: bool,
}

#[allow(clippy::too_many_arguments)]
fn drive_cell_frames(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    event_tx: &tokio_mpsc::UnboundedSender<RuntimeEvent>,
    reader_terminated: &Arc<AtomicBool>,
    yield_queued: &Arc<AtomicBool>,
    cell_active: &Arc<AtomicBool>,
    reader_stopper: &Arc<dyn Fn() + Send + Sync>,
    reuse_cmd_tx: &tokio_mpsc::Sender<WriterCmd>,
    pool_weak: &Weak<WorkerPool>,
    created_at: Instant,
    cells_used: &mut usize,
) -> CellFrameOutcome {
    let mut saw_terminal = false;
    let mut protocol_err: Option<String> = None;
    let mut want_reuse = false;

    loop {
        match read_frame_with_buf::<_, WorkerMsg>(stdout, read_buf, MAX_IPC_FRAME_BYTES) {
            Ok(Some((msg, frame_len))) => match msg {
                WorkerMsg::Ready { .. } => {
                    let _ = event_tx.send(RuntimeEvent::WorkerFailed(
                        "V8 worker sent unexpected Ready frame during cell execution".to_string(),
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
                WorkerMsg::OutputBatch { items } => {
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
                WorkerMsg::OutputText { text } => {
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
                WorkerMsg::OutputTruncated => {
                    let _ = event_tx.send(RuntimeEvent::OutputTruncated);
                }
                WorkerMsg::YieldRequested => {
                    if !yield_queued.swap(true, Ordering::AcqRel) {
                        let _ = event_tx.send(RuntimeEvent::YieldRequested);
                    }
                }
                WorkerMsg::ToolCall { id, op_name, input } => {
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
                WorkerMsg::ToolAck { id } => {
                    let _ = event_tx.send(RuntimeEvent::ToolAck { id });
                }
                WorkerMsg::Result {
                    stored_writes,
                    error_text,
                } => {
                    saw_terminal = true;
                    *cells_used += 1;
                    let clean_result =
                        error_text.is_none() && !reader_terminated.load(Ordering::Acquire);
                    if clean_result {
                        // Disarm cell's stopper before returning to pool so old cell Drop cannot kill us.
                        cell_active.store(false, Ordering::Release);
                    }
                    let writes: Vec<StoredWrite> = stored_writes
                        .into_iter()
                        .map(|(k, opt)| (k, opt.map(|(v, bytes)| (Arc::new(v), bytes))))
                        .collect();
                    let _ = event_tx.send(RuntimeEvent::Result {
                        stored_writes: writes,
                        error_text,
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
            },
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

struct StopperWatchdog {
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

#[allow(clippy::too_many_arguments)]
fn await_reuse_ready(
    stdout: &mut BufReader<std::fs::File>,
    read_buf: &mut Vec<u8>,
    pool_weak: &Weak<WorkerPool>,
    reuse_cmd_tx: &tokio_mpsc::Sender<WriterCmd>,
    reuse_attach_tx: &std_mpsc::SyncSender<Option<AttachPayload>>,
    reader_stopper: &Arc<dyn Fn() + Send + Sync>,
    reuse_is_alive: &Arc<dyn Fn() -> bool + Send + Sync>,
    owner: String,
    cells_used: usize,
    created_at: Instant,
) -> bool {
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

#[allow(clippy::too_many_arguments)]
fn run_reader_thread(
    stdout: std::fs::File,
    ready_tx: std_mpsc::SyncSender<std::result::Result<(), String>>,
    attach_rx: std_mpsc::Receiver<Option<AttachPayload>>,
    reuse_attach_tx: std_mpsc::SyncSender<Option<AttachPayload>>,
    reuse_cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    reader_stopper: Arc<dyn Fn() + Send + Sync>,
    reuse_is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
    stderr_handle: thread::JoinHandle<Vec<u8>>,
    pool_weak: Weak<WorkerPool>,
    created_at: Instant,
) {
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
            event_tx,
            terminated_flag: reader_terminated,
            yield_queued,
            cell_active,
        } = payload;

        let outcome = drive_cell_frames(
            &mut stdout,
            &mut read_buf,
            &event_tx,
            &reader_terminated,
            &yield_queued,
            &cell_active,
            &reader_stopper,
            &reuse_cmd_tx,
            &pool_weak,
            created_at,
            &mut cells_used,
        );

        last_event_tx = Some(event_tx);
        last_terminated = Some(reader_terminated);
        last_saw_terminal = outcome.saw_terminal;
        last_protocol_err = outcome.protocol_err;

        if !outcome.want_reuse {
            if !outcome.saw_terminal
                || reuse_cmd_tx
                    .try_send(WriterCmd::Msg(ParentMsg::Terminate))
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
            &pool_weak,
            &reuse_cmd_tx,
            &reuse_attach_tx,
            &reader_stopper,
            &reuse_is_alive,
            owner,
            cells_used,
            created_at,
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
                "reach v8-worker exited unexpectedly (code={exit_code:?}, proto={last_protocol_err:?}): {}",
                stderr_text.trim()
            );
        }
        let msg = classify_worker_exit(exit_code, &stderr_text, last_protocol_err.as_deref());
        if let Some(tx) = last_event_tx {
            let _ = tx.send(RuntimeEvent::WorkerFailed(msg));
        }
    }
}

fn spawn_and_warm_worker(exe: &Path, pool_weak: Weak<WorkerPool>) -> Result<WarmWorker> {
    let spawned = spawn_worker_process(exe)?;
    let SpawnedWorker {
        stdin,
        stdout,
        stderr,
        stopper,
        is_alive,
        waiter,
    } = spawned;

    let created_at = Instant::now();
    let (cmd_tx, cmd_rx) = tokio_mpsc::channel::<WriterCmd>(WORKER_CMD_QUEUE_CAP);
    spawn_writer_thread(stdin, cmd_rx, Arc::clone(&stopper))?;

    let stderr_handle = thread::Builder::new()
        .name("reach-cm-e".to_string())
        .spawn(move || drain_bounded(stderr, MAX_WORKER_STDERR_BYTES))
        .context("spawn worker stderr thread")?;

    let (ready_tx, ready_rx) = std_mpsc::sync_channel::<std::result::Result<(), String>>(1);
    let (attach_tx, attach_rx) = std_mpsc::sync_channel::<Option<AttachPayload>>(1);
    let reuse_attach_tx = attach_tx.clone();
    let reuse_cmd_tx = cmd_tx.clone();
    let reader_stopper = Arc::clone(&stopper);
    let reuse_is_alive = Arc::clone(&is_alive);

    thread::Builder::new()
        .name("reach-cm-r".to_string())
        .spawn(move || {
            run_reader_thread(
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
                created_at,
            );
        })
        .context("spawn worker reader thread")?;

    let warm = WarmWorker {
        cmd_tx,
        attach_tx: Some(attach_tx),
        stopper,
        is_alive,
        owner: None,
        cells_used: 0,
        created_at,
        idle_since: Instant::now(),
        armed: true,
    };

    match ready_rx.recv_timeout(WORKER_READY_TIMEOUT) {
        Ok(Ok(())) => Ok(warm),
        Ok(Err(err)) => Err(anyhow!("{err}")),
        Err(std_mpsc::RecvTimeoutError::Disconnected) => {
            Err(anyhow!("V8 worker exited before completing handshake"))
        }
        Err(std_mpsc::RecvTimeoutError::Timeout) => {
            Err(anyhow!("Timed out waiting for V8 worker startup"))
        }
    }
}

struct SpawnedWorker {
    stdin: std::fs::File,
    stdout: std::fs::File,
    stderr: std::fs::File,
    stopper: Arc<dyn Fn() + Send + Sync>,
    is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
}

#[cfg(windows)]
fn spawn_worker_process(exe: &Path) -> Result<SpawnedWorker> {
    use crate::windows_pty::{
        CommandLine, is_process_alive, spawn_piped_in_job_clean, wait_process,
    };
    let mut env = std::collections::BTreeMap::new();
    for key in ["SystemRoot", "SystemDrive", "WINDIR"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    let limits = crate::config::ExecLimits {
        max_processes: 1,
        max_memory_mb: Some(WORKER_MEMORY_LIMIT_MB),
        restricted_token: false,
    };
    let exe_str = exe
        .to_str()
        .ok_or_else(|| anyhow!("worker executable path is not valid UTF-8"))?;
    let proc = spawn_piped_in_job_clean(
        exe_str,
        CommandLine::Args(&[WORKER_ARG]),
        temp_dir_cached(),
        &env,
        true,
        &limits,
    )?;
    let job = proc.job;
    let process = Arc::new(proc.process);
    let alive_proc = Arc::clone(&process);
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = job.terminate();
    });
    let is_alive: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || is_process_alive(&alive_proc));
    let waiter = Box::new(move || wait_process(&process).ok().flatten());
    Ok(SpawnedWorker {
        stdin: proc.stdin.context("missing worker stdin pipe")?,
        stdout: proc.stdout,
        stderr: proc.stderr,
        stopper,
        is_alive,
        waiter,
    })
}

#[cfg(not(windows))]
fn spawn_worker_process(exe: &Path) -> Result<SpawnedWorker> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    let mut child = Command::new(exe)
        .arg(WORKER_ARG)
        .env_clear()
        .current_dir(temp_dir_cached())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin: std::fs::File = OwnedFd::from(child.stdin.take().context("worker stdin")?).into();
    let stdout: std::fs::File = OwnedFd::from(child.stdout.take().context("worker stdout")?).into();
    let stderr: std::fs::File = OwnedFd::from(child.stderr.take().context("worker stderr")?).into();
    struct ReapingChild(Option<std::process::Child>);
    impl Drop for ReapingChild {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    let slot = Arc::new(Mutex::new(ReapingChild(Some(child))));
    let kill_slot = Arc::clone(&slot);
    let alive_slot = Arc::clone(&slot);
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(c) = lock_or_recover(&kill_slot).0.as_mut() {
            let _ = c.kill();
        }
    });
    let is_alive: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        lock_or_recover(&alive_slot)
            .0
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    });
    let waiter = Box::new(move || {
        let mut backoff_ms = 2u64;
        loop {
            {
                let mut guard = lock_or_recover(&slot);
                let Some(c) = guard.0.as_mut() else {
                    return None;
                };
                match c.try_wait() {
                    Ok(Some(status)) => {
                        guard.0.take();
                        return status.code();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        guard.0.take();
                        return None;
                    }
                }
            }
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = match backoff_ms {
                2 => 5,
                5 => 10,
                _ => 25,
            };
        }
    });
    Ok(SpawnedWorker {
        stdin,
        stdout,
        stderr,
        stopper,
        is_alive,
        waiter,
    })
}

#[derive(Default)]
struct ActiveCellCtrl {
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
                    Ok(Some((msg @ ParentMsg::Init { .. }, _))) => {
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
                    Ok(Some((ParentMsg::Terminate, _))) | Ok(None) | Err(_) => {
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

    fn flush(&mut self, w: &mut io::StdoutLock<'_>) {
        if !self.items.is_empty() {
            let items = std::mem::take(&mut self.items);
            self.bytes = 0;
            if write_frame_buf(w, &mut self.buf, &WorkerMsg::OutputBatch { items }).is_err() {
                std::process::exit(1);
            }
        }
    }

    fn push_text(&mut self, w: &mut io::StdoutLock<'_>, text: String) {
        self.bytes += text.len();
        self.items.push(OutputItem::Text { text });
        if self.items.len() >= OUTPUT_BATCH_MAX_ITEMS || self.bytes >= OUTPUT_BATCH_MAX_BYTES {
            self.flush(w);
        }
    }
}

fn runtime_event_to_worker_msg(ev: RuntimeEvent) -> WorkerMsg {
    match ev {
        RuntimeEvent::Output(OutputItem::Text { .. }) => unreachable!(),
        RuntimeEvent::Output(OutputItem::Image {
            data,
            mime_type,
            bytes,
        }) => WorkerMsg::OutputImage {
            data,
            mime_type,
            bytes,
        },
        RuntimeEvent::OutputTruncated => WorkerMsg::OutputTruncated,
        RuntimeEvent::YieldRequested => WorkerMsg::YieldRequested,
        RuntimeEvent::ToolCall {
            id, op_name, input, ..
        } => WorkerMsg::ToolCall { id, op_name, input },
        RuntimeEvent::ToolAck { id } => WorkerMsg::ToolAck { id },
        RuntimeEvent::Result {
            stored_writes,
            error_text,
        } => WorkerMsg::Result {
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
        },
        RuntimeEvent::ThreadPanicked => WorkerMsg::ThreadPanicked,
        RuntimeEvent::WorkerFailed(message) => WorkerMsg::Fatal { message },
    }
}

fn make_worker_event_sink() -> EventSink {
    let mut batcher = WorkerOutputBatcher::new();
    let cell_sink_out = io::stdout();
    EventSink::Callback(Box::new(move |ev: Option<RuntimeEvent>| {
        let mut w = cell_sink_out.lock();
        let Some(ev) = ev else {
            batcher.flush(&mut w);
            return;
        };
        if let RuntimeEvent::Output(OutputItem::Text { text }) = ev {
            batcher.push_text(&mut w, text);
            return;
        }
        batcher.flush(&mut w);
        let msg = runtime_event_to_worker_msg(ev);
        if write_frame_buf(&mut w, &mut batcher.buf, &msg).is_err() {
            std::process::exit(1);
        }
        maybe_shrink_ipc_buf(&mut batcher.buf);
    }))
}

fn await_cell_init(
    ctrl: &Mutex<ActiveCellCtrl>,
    term_for_cell: Arc<AtomicBool>,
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
    let (protocol, version, cell_seq, source, enabled_tools, stored_values, inputs) = match first {
        ParentMsg::Init {
            protocol,
            version,
            cell_seq,
            source,
            enabled_tools,
            stored_values,
            inputs,
        } => (
            protocol,
            version,
            cell_seq,
            source,
            enabled_tools,
            stored_values,
            inputs,
        ),
        ParentMsg::Terminate => return Ok(None),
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
        let (command_tx, command_rx) = std_mpsc::channel::<RuntimeCommand>();
        let event_sink = make_worker_event_sink();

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

struct BoundedFrameWriter<'a> {
    buf: &'a mut Vec<u8>,
    max_total: usize,
    limit: usize,
}

impl Write for BoundedFrameWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IPC frame exceeds {}-byte limit", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_frame_into(buf: &mut Vec<u8>, msg: &impl Serialize, limit: usize) -> io::Result<()> {
    buf.clear();
    buf.extend_from_slice(&FRAME_MAGIC);
    buf.extend_from_slice(&[0u8; 4]);
    let mut writer = BoundedFrameWriter {
        buf,
        max_total: 8usize.saturating_add(limit),
        limit,
    };
    serde_json::to_writer(&mut writer, msg).map_err(|e| {
        if e.is_io() {
            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
        } else {
            io::Error::new(io::ErrorKind::InvalidData, e)
        }
    })?;
    let payload_len = buf.len() - 8;
    buf[4..8].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(())
}

fn write_frame_buf<W: Write>(w: &mut W, buf: &mut Vec<u8>, msg: &impl Serialize) -> io::Result<()> {
    encode_frame_into(buf, msg, MAX_IPC_FRAME_BYTES)?;
    w.write_all(buf)?;
    w.flush()
}

fn read_frame_with_buf<R: Read, T: DeserializeOwned>(
    r: &mut R,
    payload: &mut Vec<u8>,
    limit: usize,
) -> io::Result<Option<(T, usize)>> {
    let mut header = [0u8; 8];
    let mut read = 0usize;
    while read < header.len() {
        match r.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPC header",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe && read == 0 => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    if header[..4] != FRAME_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame magic",
        ));
    }
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame exceeds {limit}-byte limit ({len} bytes)"),
        ));
    }
    payload.resize(len, 0);
    r.read_exact(payload)?;
    let parsed = serde_json::from_slice(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Release unusually large scratch buffers after handling oversized frames.
    maybe_shrink_ipc_buf(payload);
    Ok(Some((parsed, len)))
}

fn drain_bounded(mut r: std::fs::File, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = limit.saturating_sub(out.len()).min(n);
                if take > 0 {
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

fn sanitize_worker_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 240 && !trimmed.contains('\\') && !trimmed.contains('/') {
        trimmed.to_string()
    } else {
        "V8 worker initialization failed".to_string()
    }
}

fn classify_worker_exit(exit_code: Option<i32>, stderr: &str, proto_err: Option<&str>) -> String {
    if matches!(exit_code, Some(STATUS_BREAKPOINT) | Some(STATUS_NO_MEMORY))
        || stderr.contains("FatalProcessOutOfMemory")
        || stderr.contains("heap limit")
        || stderr.contains("out of memory")
        || stderr.contains("Allocation failed")
        || stderr.contains("last resort")
    {
        return "JavaScript worker terminated due to memory limit".to_string();
    }
    if proto_err.is_some() {
        return "V8 worker terminated due to IPC protocol error".to_string();
    }
    match exit_code {
        Some(code) => format!("V8 worker exited unexpectedly (exit 0x{:x})", code as u32),
        None => "V8 worker terminated unexpectedly".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{STATUS_BREAKPOINT, STATUS_NO_MEMORY, classify_worker_exit};

    #[test]
    fn classify_worker_exit_prioritizes_oom_over_ipc_protocol_error() {
        let msg_bp = classify_worker_exit(Some(STATUS_BREAKPOINT), "", Some("truncated frame"));
        assert!(msg_bp.contains("memory limit"), "{msg_bp}");

        let msg_nm = classify_worker_exit(Some(STATUS_NO_MEMORY), "", Some("unexpected eof"));
        assert!(msg_nm.contains("memory limit"), "{msg_nm}");

        let msg_stderr = classify_worker_exit(
            Some(134),
            "FATAL ERROR: Reached heap limit Allocation failed",
            Some("broken pipe"),
        );
        assert!(msg_stderr.contains("memory limit"), "{msg_stderr}");

        let msg_proto = classify_worker_exit(Some(1), "normal stderr", Some("bad json"));
        assert!(msg_proto.contains("IPC protocol error"), "{msg_proto}");
    }
}
