//! Out-of-process one-shot V8 worker supervisor, warm standby pool, and child entry point.
//!
//! Each Code Mode cell runs inside its own one-shot `reach __v8-worker` child process (never reused
//! across cells, clean environment, minimal inherited stdio handles, and on Windows a
//! `KILL_ON_JOB_CLOSE` Job Object with `ActiveProcessLimit = 1` and a 384 MiB commit ceiling).
//! A background warm pool keeps pre-initialized V8 worker processes ready so cell execution avoids
//! ~40–60 ms process/V8 cold start while preserving identical OS-level isolation guarantees.
use super::{
    runtime::{self, EventSink, OutputItem, RuntimeCommand, RuntimeEvent, RuntimeSpec},
    schema::ToolSpecEntry,
};
use crate::error::{Code, Failure};
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::{self, BufReader, Read, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::mpsc as tokio_mpsc;

/// Hidden first CLI argument that starts a one-shot V8 worker before config/runtime init.
pub const WORKER_ARG: &str = "__v8-worker";

const PROTOCOL_VERSION: u32 = 2;
const FRAME_MAGIC: [u8; 4] = *b"RCM2";
const MAX_IPC_FRAME_BYTES: usize = 24 * 1024 * 1024;
const MAX_INIT_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_WORKER_STDERR_BYTES: usize = 4 * 1024;
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(15);
const WORKER_CMD_QUEUE_CAP: usize = 64;
const MAX_WORKER_TOOLS: usize = 64;
const PIPE_BUF_CAP: usize = 64 * 1024;
const POOL_BURST_DECAY: Duration = Duration::from_secs(60);
#[cfg(windows)]
const WORKER_MEMORY_LIMIT_MB: u64 = 384;

static CACHED_EXE: OnceLock<PathBuf> = OnceLock::new();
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

pub(crate) enum RuntimeBackend {
    /// Spawn / acquire one-shot `reach __v8-worker` processes from a warm standby pool.
    Worker(Arc<WorkerPool>),
    #[cfg(test)]
    InProcess,
}

impl RuntimeBackend {
    pub(crate) fn new_worker(override_exe: Option<PathBuf>) -> Self {
        let (min_idle, max_idle) = if override_exe.is_some() {
            (2, 3)
        } else {
            (6, 10)
        };
        Self::Worker(WorkerPool::new(override_exe, min_idle, max_idle))
    }

    pub(crate) fn shutdown(&self) {
        match self {
            Self::Worker(pool) => pool.shutdown(),
            #[cfg(test)]
            Self::InProcess => {}
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ParentInitOut<'a> {
    Init {
        protocol: u32,
        version: &'static str,
        source: &'a str,
        enabled_tools: &'a RawValue,
        stored_values: Vec<(&'a str, &'a RawValue, usize)>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        inputs: BTreeMap<&'a str, &'a str>,
    },
}

/// Externally tagged enum so `Box<RawValue>` deserializes zero-DOM directly from `serde_json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ParentMsg {
    Init {
        protocol: u32,
        version: String,
        source: String,
        enabled_tools: Vec<ToolSpecEntry>,
        stored_values: Vec<(String, Box<RawValue>, usize)>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        inputs: BTreeMap<String, String>,
    },
    ToolResponse {
        id: String,
        value: Box<RawValue>,
    },
    ToolError {
        id: String,
        error_text: String,
    },
    Terminate,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkerMsg {
    Ready {
        protocol: u32,
        version: String,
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
        stored_writes: Vec<(String, Box<RawValue>, usize)>,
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

#[derive(Clone)]
pub(crate) enum RuntimeSender {
    Worker {
        tx: tokio_mpsc::Sender<WriterCmd>,
        stopper: Arc<dyn Fn() + Send + Sync>,
    },
    #[cfg(test)]
    InProcess {
        tx: std_mpsc::Sender<RuntimeCommand>,
        isolate: v8::IsolateHandle,
    },
}

impl RuntimeSender {
    pub(crate) async fn send_response(&self, id: String, value: Box<RawValue>) -> bool {
        match self {
            Self::Worker { tx, .. } => tx
                .send(WriterCmd::Msg(ParentMsg::ToolResponse { id, value }))
                .await
                .is_ok(),
            #[cfg(test)]
            Self::InProcess { tx, .. } => {
                tx.send(RuntimeCommand::ToolResponse { id, value }).is_ok()
            }
        }
    }

    pub(crate) async fn send_error(&self, id: String, error_text: String) -> bool {
        match self {
            Self::Worker { tx, .. } => tx
                .send(WriterCmd::Msg(ParentMsg::ToolError { id, error_text }))
                .await
                .is_ok(),
            #[cfg(test)]
            Self::InProcess { tx, .. } => tx
                .send(RuntimeCommand::ToolError { id, error_text })
                .is_ok(),
        }
    }

    /// Non-blocking error dispatch for the actor event loop (falls back to a spawned send if full).
    pub(crate) fn send_error_nonblocking(&self, id: String, error_text: String) {
        match self {
            Self::Worker { tx, .. } => {
                let cmd = WriterCmd::Msg(ParentMsg::ToolError { id, error_text });
                if let Err(tokio_mpsc::error::TrySendError::Full(msg)) = tx.try_send(cmd) {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let _ = tx.send(msg).await;
                    });
                }
            }
            #[cfg(test)]
            Self::InProcess { tx, .. } => {
                let _ = tx.send(RuntimeCommand::ToolError { id, error_text });
            }
        }
    }

    /// Forcefully terminate the underlying V8 execution without blocking on stdin/channel capacity.
    pub(crate) fn terminate(&self) {
        match self {
            Self::Worker { tx, stopper } => {
                stopper();
                let _ = tx.try_send(WriterCmd::Msg(ParentMsg::Terminate));
            }
            #[cfg(test)]
            Self::InProcess { tx, isolate } => {
                isolate.terminate_execution();
                let _ = tx.send(RuntimeCommand::Terminate);
            }
        }
    }
}

type AttachPayload = (tokio_mpsc::UnboundedSender<RuntimeEvent>, Arc<AtomicBool>);

struct WarmWorker {
    cmd_tx: tokio_mpsc::Sender<WriterCmd>,
    attach_tx: Option<std_mpsc::SyncSender<AttachPayload>>,
    stopper: Arc<dyn Fn() + Send + Sync>,
    is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    armed: bool,
}

impl WarmWorker {
    fn is_healthy(&self) -> bool {
        !self.cmd_tx.is_closed() && (self.is_alive)()
    }

    fn attach(
        mut self,
        init_bytes: Vec<u8>,
        terminated_flag: Arc<AtomicBool>,
        event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
    ) -> std::result::Result<RuntimeSender, Failure> {
        let attach_tx = self
            .attach_tx
            .take()
            .ok_or_else(|| internal_failure("warm worker already attached"))?;
        attach_tx
            .send((event_tx, terminated_flag))
            .map_err(|_| internal_failure("V8 worker reader exited before attach"))?;
        self.cmd_tx
            .try_send(WriterCmd::RawFrame(init_bytes))
            .map_err(|_| internal_failure("V8 worker writer exited before Init"))?;
        self.armed = false;
        Ok(RuntimeSender::Worker {
            tx: self.cmd_tx.clone(),
            stopper: Arc::clone(&self.stopper),
        })
    }
}

impl Drop for WarmWorker {
    fn drop(&mut self) {
        if self.armed {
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
    last_acquire: Instant,
}

const MAX_CONCURRENT_WARM_SPAWNS: usize = 3;

pub(crate) struct WorkerPool {
    exe: Option<PathBuf>,
    min_idle: usize,
    max_idle: usize,
    state: Mutex<PoolState>,
    ready_notify: tokio::sync::Notify,
}

impl WorkerPool {
    fn new(exe: Option<PathBuf>, min_idle: usize, max_idle: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            exe,
            min_idle,
            max_idle,
            state: Mutex::new(PoolState {
                idle: VecDeque::with_capacity(max_idle),
                in_flight: 0,
                closed: false,
                target_idle: min_idle,
                last_acquire: Instant::now(),
            }),
            ready_notify: tokio::sync::Notify::new(),
        });
        pool.ensure_warm();
        pool
    }

    fn shutdown(&self) {
        let mut st = self.state.lock().expect("v8 pool");
        st.closed = true;
        st.idle.clear();
        self.ready_notify.notify_waiters();
    }

    fn ensure_warm(self: &Arc<Self>) {
        let to_spawn = {
            let mut st = self.state.lock().expect("v8 pool");
            if st.closed {
                return;
            }
            if st.target_idle > self.min_idle && st.last_acquire.elapsed() > POOL_BURST_DECAY {
                st.target_idle = self.min_idle;
            }
            // Drop any dead idle workers before computing deficit.
            st.idle.retain(WarmWorker::is_healthy);
            let total = st.idle.len() + st.in_flight;
            let need = st.target_idle.saturating_sub(total);
            let slots = MAX_CONCURRENT_WARM_SPAWNS.saturating_sub(st.in_flight);
            let batch = need.min(slots);
            st.in_flight += batch;
            batch
        };
        for _ in 0..to_spawn {
            let pool = Arc::clone(self);
            let spawn_task = move || {
                let res =
                    resolve_exe(pool.exe.as_deref()).and_then(|exe| spawn_and_warm_worker(&exe));
                let (pushed, need_more) = {
                    let mut st = pool.state.lock().expect("v8 pool");
                    st.in_flight = st.in_flight.saturating_sub(1);
                    let pushed = if let Ok(warm) = res
                        && !st.closed
                        && st.idle.len() < pool.max_idle
                    {
                        st.idle.push_back(warm);
                        true
                    } else {
                        false
                    };
                    let need_more = !st.closed && (st.idle.len() + st.in_flight) < st.target_idle;
                    (pushed, need_more)
                };
                if pushed {
                    pool.ready_notify.notify_one();
                } else {
                    pool.ready_notify.notify_waiters();
                }
                if need_more {
                    pool.ensure_warm();
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(spawn_task);
            } else {
                let _ = thread::Builder::new()
                    .name("reach-cm-warm".to_string())
                    .spawn(spawn_task);
            }
        }
    }

    async fn acquire(self: &Arc<Self>) -> std::result::Result<WarmWorker, Failure> {
        loop {
            let notified = self.ready_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (popped, has_in_flight) = {
                let mut st = self.state.lock().expect("v8 pool");
                if st.closed {
                    return Err(internal_failure("V8 worker pool is shut down"));
                }
                st.last_acquire = Instant::now();
                let mut found = None;
                while let Some(w) = st.idle.pop_front() {
                    if w.is_healthy() {
                        found = Some(w);
                        break;
                    }
                }
                if st.idle.len() <= 1 && st.target_idle < self.max_idle {
                    st.target_idle = (st.target_idle + 2).min(self.max_idle);
                }
                (found, st.in_flight > 0)
            };
            self.ensure_warm();
            if let Some(warm) = popped {
                return Ok(warm);
            }
            if has_in_flight
                && tokio::time::timeout(Duration::from_millis(120), notified)
                    .await
                    .is_ok()
            {
                continue;
            }
            let exe = resolve_exe(self.exe.as_deref())
                .map_err(|e| internal_failure(format!("resolve worker executable: {e}")))?;
            return tokio::task::spawn_blocking(move || spawn_and_warm_worker(&exe))
                .await
                .map_err(|e| internal_failure(format!("spawn worker task failed: {e}")))?
                .map_err(|e| internal_failure(format!("failed to spawn V8 worker process: {e}")));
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

pub(crate) async fn spawn_backend(
    backend: &RuntimeBackend,
    spec: RuntimeSpec,
    enabled_tools_raw: &RawValue,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    match backend {
        RuntimeBackend::Worker(pool) => {
            spawn_worker(pool, spec, enabled_tools_raw, terminated_flag, event_tx).await
        }
        #[cfg(test)]
        RuntimeBackend::InProcess => {
            let (tx, isolate) = runtime::spawn_runtime(spec, terminated_flag, event_tx)
                .await
                .map_err(internal_failure)?;
            Ok(RuntimeSender::InProcess { tx, isolate })
        }
    }
}

async fn spawn_worker(
    pool: &Arc<WorkerPool>,
    spec: RuntimeSpec,
    enabled_tools_raw: &RawValue,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    let inputs: BTreeMap<&str, &str> = spec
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

    let warm = pool.acquire().await?;
    warm.attach(init_bytes, terminated_flag, event_tx)
}

fn spawn_and_warm_worker(exe: &Path) -> Result<WarmWorker> {
    let spawned = spawn_worker_process(exe)?;
    let SpawnedWorker {
        mut stdin,
        stdout,
        stderr,
        stopper,
        is_alive,
        waiter,
    } = spawned;

    let (cmd_tx, mut cmd_rx) = tokio_mpsc::channel::<WriterCmd>(WORKER_CMD_QUEUE_CAP);
    let writer_stopper = Arc::clone(&stopper);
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
                        if !ok || is_term {
                            break;
                        }
                    }
                }
            }
        })
        .context("spawn worker writer thread")?;

    let stderr_handle = thread::Builder::new()
        .name("reach-cm-e".to_string())
        .spawn(move || drain_bounded(stderr, MAX_WORKER_STDERR_BYTES))
        .context("spawn worker stderr thread")?;

    let (ready_tx, ready_rx) = std_mpsc::sync_channel::<std::result::Result<(), String>>(1);
    let (attach_tx, attach_rx) = std_mpsc::sync_channel::<AttachPayload>(1);
    let reader_stopper = Arc::clone(&stopper);
    thread::Builder::new()
        .name("reach-cm-r".to_string())
        .spawn(move || {
            let mut stdout = BufReader::with_capacity(PIPE_BUF_CAP, stdout);
            let mut read_buf = Vec::with_capacity(4096);

            // Phase 1: Wait for WorkerMsg::Ready before the worker enters the warm pool.
            match read_frame_with_buf::<_, WorkerMsg>(&mut stdout, &mut read_buf, MAX_IPC_FRAME_BYTES) {
                Ok(Some((WorkerMsg::Ready { protocol, version }, _))) => {
                    if protocol != PROTOCOL_VERSION || version != env!("CARGO_PKG_VERSION") {
                        let _ = ready_tx.send(Err(format!(
                            "V8 worker version mismatch (got protocol {protocol}/{version}, expected {PROTOCOL_VERSION}/{})",
                            env!("CARGO_PKG_VERSION")
                        )));
                        reader_stopper();
                        let _ = waiter();
                        let _ = stderr_handle.join();
                        return;
                    }
                    if ready_tx.send(Ok(())).is_err() {
                        reader_stopper();
                        let _ = waiter();
                        let _ = stderr_handle.join();
                        return;
                    }
                }
                Ok(Some((WorkerMsg::Fatal { message }, _))) => {
                    let _ = ready_tx.send(Err(sanitize_worker_error(&message)));
                    reader_stopper();
                    let _ = waiter();
                    let _ = stderr_handle.join();
                    return;
                }
                Ok(Some(_)) => {
                    let _ = ready_tx.send(Err("V8 worker sent unexpected handshake frame".to_string()));
                    reader_stopper();
                    let _ = waiter();
                    let _ = stderr_handle.join();
                    return;
                }
                Ok(None) => {
                    let exit_code = waiter();
                    let stderr_bytes = stderr_handle.join().unwrap_or_default();
                    let stderr_text = String::from_utf8_lossy(&stderr_bytes);
                    let _ = ready_tx.send(Err(classify_worker_exit(exit_code, &stderr_text, None)));
                    return;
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
                    return;
                }
            }

            // Phase 2: Park cleanly until attached to a cell (or shut down).
            let Ok((event_tx, reader_terminated)) = attach_rx.recv() else {
                reader_stopper();
                let _ = waiter();
                let _ = stderr_handle.join();
                return;
            };

            // Phase 3: Stream runtime events for this cell.
            let mut saw_terminal = false;
            let mut protocol_err: Option<String> = None;

            loop {
                match read_frame_with_buf::<_, WorkerMsg>(&mut stdout, &mut read_buf, MAX_IPC_FRAME_BYTES) {
                    Ok(Some((msg, frame_len))) => match msg {
                        WorkerMsg::Ready { .. } => {}
                        WorkerMsg::Fatal { message } => {
                            let safe = sanitize_worker_error(&message);
                            let _ = event_tx.send(RuntimeEvent::WorkerFailed(safe));
                            saw_terminal = true;
                            reader_stopper();
                            break;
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
                            let _ = event_tx.send(RuntimeEvent::YieldRequested);
                        }
                        WorkerMsg::ToolCall { id, op_name, input } => {
                            // Charge the actual IPC frame size so a faulty worker cannot under-report input size.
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
                            let writes = stored_writes
                                .into_iter()
                                .map(|(k, v, bytes)| (k, Arc::new(v), bytes))
                                .collect();
                            let _ = event_tx.send(RuntimeEvent::Result {
                                stored_writes: writes,
                                error_text,
                            });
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

            let exit_code = waiter();
            let stderr_bytes = stderr_handle.join().unwrap_or_default();
            let was_terminated = reader_terminated.load(Ordering::Acquire);
            if !saw_terminal && !was_terminated {
                let stderr_text = String::from_utf8_lossy(&stderr_bytes);
                if !stderr_text.trim().is_empty() || protocol_err.is_some() {
                    eprintln!(
                        "reach v8-worker exited unexpectedly (code={exit_code:?}, proto={protocol_err:?}): {}",
                        stderr_text.trim()
                    );
                }
                let msg = classify_worker_exit(exit_code, &stderr_text, protocol_err.as_deref());
                let _ = event_tx.send(RuntimeEvent::WorkerFailed(msg));
            }
        })
        .context("spawn worker reader thread")?;

    let warm = WarmWorker {
        cmd_tx,
        attach_tx: Some(attach_tx),
        stopper,
        is_alive,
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
        if let Some(c) = kill_slot.lock().expect("worker child").0.as_mut() {
            let _ = c.kill();
        }
    });
    let is_alive: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        alive_slot
            .lock()
            .expect("worker child")
            .0
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    });
    let waiter = Box::new(move || {
        slot.lock()
            .expect("worker child")
            .0
            .take()
            .and_then(|mut c| c.wait().ok())
            .and_then(|s| s.code())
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

/// Entry point for the hidden `reach __v8-worker` child process.
/// Initializes V8, Isolate, Context, and `helpers.js` BEFORE signaling `Ready` and blocking on `Init`.
pub fn run_worker() -> Result<()> {
    let terminated_flag = Arc::new(AtomicBool::new(false));
    let (command_tx, command_rx) = std_mpsc::channel::<RuntimeCommand>();

    let mut out_sink = io::stdout();
    let mut out_buf = Vec::with_capacity(4096);

    let event_sink = EventSink::Callback(Box::new(move |ev: RuntimeEvent| {
        let msg = match ev {
            RuntimeEvent::Output(OutputItem::Text { text }) => WorkerMsg::OutputText { text },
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
                    .map(|(k, v, bytes)| {
                        (
                            k,
                            Arc::try_unwrap(v).unwrap_or_else(|a| (**a).to_owned()),
                            bytes,
                        )
                    })
                    .collect(),
                error_text,
            },
            RuntimeEvent::ThreadPanicked => WorkerMsg::ThreadPanicked,
            RuntimeEvent::WorkerFailed(message) => WorkerMsg::Fatal { message },
        };
        let _ = write_frame_buf(&mut out_sink, &mut out_buf, &msg);
    }));

    let in_terminated = Arc::clone(&terminated_flag);
    let run_res = catch_unwind(AssertUnwindSafe(move || {
        runtime::run_warm_isolate(
            terminated_flag,
            command_rx,
            move |isolate_handle| {
                // Signal Ready once V8 Isolate + Context + helpers.js are hot.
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

                // Wait for Init frame (or EOF/Terminate if evicted from warm pool).
                let mut stdin_reader = BufReader::with_capacity(PIPE_BUF_CAP, io::stdin());
                let mut init_buf = Vec::with_capacity(4096);
                let first = match read_frame_with_buf::<_, ParentMsg>(
                    &mut stdin_reader,
                    &mut init_buf,
                    MAX_INIT_FRAME_BYTES,
                ) {
                    Ok(Some((msg, _))) => msg,
                    Ok(None) => return Ok(None),
                    Err(e) => return Err(format!("read Init frame: {e}")),
                };
                let (protocol, version, source, enabled_tools, stored_values, inputs) = match first
                {
                    ParentMsg::Init {
                        protocol,
                        version,
                        source,
                        enabled_tools,
                        stored_values,
                        inputs,
                    } => (
                        protocol,
                        version,
                        source,
                        enabled_tools,
                        stored_values,
                        inputs,
                    ),
                    ParentMsg::Terminate => return Ok(None),
                    _ => return Err("expected Init frame".to_string()),
                };

                if protocol != PROTOCOL_VERSION || version != env!("CARGO_PKG_VERSION") {
                    return Err(format!(
                        "protocol mismatch (got {protocol} {version}, expected {PROTOCOL_VERSION} {})",
                        env!("CARGO_PKG_VERSION")
                    ));
                }
                if enabled_tools.len() > MAX_WORKER_TOOLS {
                    return Err("too many enabled tools in Init frame".to_string());
                }
                if source.len() > runtime::MAX_INPUT_TOTAL_BYTES {
                    return Err(format!(
                        "code exceeds {}-byte limit",
                        runtime::MAX_INPUT_TOTAL_BYTES
                    ));
                }
                runtime::validate_inputs(inputs.iter().map(|(k, v)| (k.as_str(), v.as_str())))?;

                let stored_map: HashMap<String, (runtime::SharedRawJson, usize)> = stored_values
                    .into_iter()
                    .map(|(k, v, bytes)| (k, (Arc::new(v), bytes)))
                    .collect();

                // Hand stdin_reader (preserving any buffered bytes) to the single background reader thread.
                let _ = thread::Builder::new()
                    .name("reach-cm-in".to_string())
                    .spawn(move || {
                        let mut buf = Vec::with_capacity(4096);
                        loop {
                            match read_frame_with_buf::<_, ParentMsg>(
                                &mut stdin_reader,
                                &mut buf,
                                MAX_IPC_FRAME_BYTES,
                            ) {
                                Ok(Some((ParentMsg::ToolResponse { id, value }, _))) => {
                                    if command_tx
                                        .send(RuntimeCommand::ToolResponse { id, value })
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(Some((ParentMsg::ToolError { id, error_text }, _))) => {
                                    if command_tx
                                        .send(RuntimeCommand::ToolError { id, error_text })
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(Some((ParentMsg::Terminate | ParentMsg::Init { .. }, _)))
                                | Ok(None)
                                | Err(_) => {
                                    in_terminated.store(true, Ordering::SeqCst);
                                    isolate_handle.terminate_execution();
                                    let _ = command_tx.send(RuntimeCommand::Terminate);
                                    break;
                                }
                            }
                        }
                    });

                Ok(Some(RuntimeSpec {
                    source,
                    enabled_tools: Arc::new(enabled_tools),
                    stored_values: stored_map,
                    inputs: inputs.into_iter().collect(),
                }))
            },
            event_sink,
        )
    }));

    match run_res {
        Ok(Ok(())) => {}
        Ok(Err(message)) => {
            let mut stdout = io::stdout();
            let mut buf = Vec::with_capacity(256);
            let _ = write_frame_buf(&mut stdout, &mut buf, &WorkerMsg::Fatal { message });
            std::process::exit(2);
        }
        Err(_) => {
            let mut stdout = io::stdout();
            let mut buf = Vec::with_capacity(64);
            let _ = write_frame_buf(&mut stdout, &mut buf, &WorkerMsg::ThreadPanicked);
            std::process::exit(1);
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
    if payload.capacity() > 256 * 1024 {
        payload.clear();
        payload.shrink_to(4096);
    }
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
    if proto_err.is_some() {
        return "V8 worker terminated due to IPC protocol error".to_string();
    }
    const STATUS_BREAKPOINT: i32 = 0x8000_0003u32 as i32;
    const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
    if matches!(exit_code, Some(STATUS_BREAKPOINT) | Some(STATUS_NO_MEMORY))
        || stderr.contains("FatalProcessOutOfMemory")
        || stderr.contains("heap limit")
        || stderr.contains("out of memory")
        || stderr.contains("Allocation failed")
        || stderr.contains("last resort")
    {
        return "JavaScript worker terminated due to memory limit".to_string();
    }
    match exit_code {
        Some(code) => format!("V8 worker exited unexpectedly (exit 0x{:x})", code as u32),
        None => "V8 worker terminated unexpectedly".to_string(),
    }
}
