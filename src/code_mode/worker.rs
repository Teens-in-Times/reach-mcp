//! Out-of-process one-shot V8 worker supervisor and child entry point.
//!
//! Each Code Mode cell runs inside its own `reach __v8-worker` child process (no shared state,
//! clean environment, minimal inherited stdio handles, and on Windows a `KILL_ON_JOB_CLOSE` Job
//! Object with `ActiveProcessLimit = 1` and a 384 MiB commit ceiling). That isolates the host
//! daemon from V8 fatal OOM aborts (e.g. a single oversized JS heap allocation that bypasses
//! near-heap-limit) and caps any off-heap allocator bypasses at the OS level.
use super::{
    runtime::{self, OutputItem, RuntimeCommand, RuntimeEvent, RuntimeSpec},
    schema::ToolSpecEntry,
};
use crate::error::{Code, Failure};
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value as JsonValue;
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    thread,
    time::Duration,
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

/// Hidden first CLI argument that starts a one-shot V8 worker before config/runtime init.
pub const WORKER_ARG: &str = "__v8-worker";

const PROTOCOL_VERSION: u32 = 1;
const FRAME_MAGIC: [u8; 4] = *b"RCM1";
const MAX_IPC_FRAME_BYTES: usize = 24 * 1024 * 1024;
const MAX_INIT_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_WORKER_STDERR_BYTES: usize = 4 * 1024;
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(15);
const WORKER_CMD_QUEUE_CAP: usize = 64;
const WORKER_OUT_QUEUE_CAP: usize = 64;
const MAX_WORKER_TOOLS: usize = 64;
#[cfg(windows)]
const WORKER_MEMORY_LIMIT_MB: u64 = 384;

#[derive(Clone, Debug)]
pub(crate) enum RuntimeBackend {
    /// Spawn `reach __v8-worker` (defaults to `std::env::current_exe()` when `None`).
    Worker(Option<PathBuf>),
    #[cfg(test)]
    InProcess,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum ParentMsg {
    Init {
        protocol: u32,
        version: String,
        source: String,
        enabled_tools: Vec<ToolSpecEntry>,
        stored_values: Vec<(String, JsonValue, usize)>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        inputs: BTreeMap<String, String>,
    },
    ToolResponse {
        id: String,
        value: JsonValue,
    },
    ToolError {
        id: String,
        error_text: String,
    },
    Terminate,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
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
        input: JsonValue,
    },
    ToolAck {
        id: String,
    },
    Result {
        stored_writes: Vec<(String, JsonValue, usize)>,
        error_text: Option<String>,
    },
    ThreadPanicked,
    Fatal {
        message: String,
    },
}

#[derive(Clone)]
pub(crate) enum RuntimeSender {
    Worker {
        tx: tokio_mpsc::Sender<ParentMsg>,
        stopper: Arc<dyn Fn() + Send + Sync>,
    },
    #[cfg(test)]
    InProcess {
        tx: std_mpsc::Sender<RuntimeCommand>,
        isolate: v8::IsolateHandle,
    },
}

impl RuntimeSender {
    pub(crate) async fn send_response(&self, id: String, value: JsonValue) -> bool {
        match self {
            Self::Worker { tx, .. } => tx.send(ParentMsg::ToolResponse { id, value }).await.is_ok(),
            #[cfg(test)]
            Self::InProcess { tx, .. } => {
                tx.send(RuntimeCommand::ToolResponse { id, value }).is_ok()
            }
        }
    }

    pub(crate) async fn send_error(&self, id: String, error_text: String) -> bool {
        match self {
            Self::Worker { tx, .. } => tx
                .send(ParentMsg::ToolError { id, error_text })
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
                if let Err(tokio_mpsc::error::TrySendError::Full(msg)) =
                    tx.try_send(ParentMsg::ToolError { id, error_text })
                {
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
                let _ = tx.try_send(ParentMsg::Terminate);
            }
            #[cfg(test)]
            Self::InProcess { tx, isolate } => {
                isolate.terminate_execution();
                let _ = tx.send(RuntimeCommand::Terminate);
            }
        }
    }
}

struct KillOnDrop {
    stopper: Arc<dyn Fn() + Send + Sync>,
    armed: bool,
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if self.armed {
            (self.stopper)();
        }
    }
}

fn internal_failure(msg: impl Into<String>) -> Failure {
    Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
}

pub(crate) async fn spawn_backend(
    backend: &RuntimeBackend,
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    match backend {
        RuntimeBackend::Worker(override_exe) => {
            spawn_worker(override_exe.clone(), spec, terminated_flag, event_tx).await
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
    override_exe: Option<PathBuf>,
    spec: RuntimeSpec,
    terminated_flag: Arc<AtomicBool>,
    event_tx: tokio_mpsc::UnboundedSender<RuntimeEvent>,
) -> std::result::Result<RuntimeSender, Failure> {
    let exe = match override_exe {
        Some(p) => p,
        None => std::env::current_exe()
            .map_err(|e| internal_failure(format!("resolve worker executable: {e}")))?,
    };
    let init_msg = ParentMsg::Init {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_string(),
        source: spec.source,
        enabled_tools: (*spec.enabled_tools).clone(),
        stored_values: spec
            .stored_values
            .into_iter()
            .map(|(k, (v, bytes))| {
                (
                    k,
                    Arc::try_unwrap(v).unwrap_or_else(|a| (*a).clone()),
                    bytes,
                )
            })
            .collect(),
        inputs: spec.inputs.into_iter().collect(),
    };
    let init_bytes = encode_frame_with_limit(&init_msg, MAX_INIT_FRAME_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("exceeds") {
            Failure::invalid(format!(
                "Encoded worker init payload is too large ({e}); reduce `code`, `inputs`, or persisted `store` size."
            ))
        } else {
            internal_failure(format!("serialize worker init frame: {e}"))
        }
    })?;

    let spawned = tokio::task::spawn_blocking(move || spawn_worker_process(&exe))
        .await
        .map_err(|e| internal_failure(format!("spawn worker task failed: {e}")))?
        .map_err(|e| internal_failure(format!("failed to spawn V8 worker process: {e}")))?;

    let SpawnedWorker {
        mut stdin,
        mut stdout,
        stderr,
        stopper,
        waiter,
    } = spawned;

    let mut kill_guard = KillOnDrop {
        stopper: Arc::clone(&stopper),
        armed: true,
    };

    let (cmd_tx, mut cmd_rx) = tokio_mpsc::channel::<ParentMsg>(WORKER_CMD_QUEUE_CAP);
    let writer_stopper = Arc::clone(&stopper);
    let writer_terminated = Arc::clone(&terminated_flag);
    thread::Builder::new()
        .name("reach-cm-w".to_string())
        .spawn(move || {
            if stdin.write_all(&init_bytes).is_err() || stdin.flush().is_err() {
                if !writer_terminated.load(Ordering::Acquire) {
                    writer_stopper();
                }
                return;
            }
            while let Some(msg) = cmd_rx.blocking_recv() {
                let is_term = matches!(msg, ParentMsg::Terminate);
                let ok = encode_frame(&msg)
                    .and_then(|frame| stdin.write_all(&frame).and_then(|()| stdin.flush()))
                    .is_ok();
                if !ok || is_term {
                    break;
                }
            }
        })
        .map_err(|e| internal_failure(format!("spawn worker writer thread: {e}")))?;

    let stderr_handle = thread::Builder::new()
        .name("reach-cm-e".to_string())
        .spawn(move || drain_bounded(stderr, MAX_WORKER_STDERR_BYTES))
        .map_err(|e| internal_failure(format!("spawn worker stderr thread: {e}")))?;

    let (ready_tx, ready_rx) = oneshot::channel::<std::result::Result<(), String>>();
    let reader_stopper = Arc::clone(&stopper);
    let reader_terminated = Arc::clone(&terminated_flag);
    thread::Builder::new()
        .name("reach-cm-r".to_string())
        .spawn(move || {
            let mut ready_tx = Some(ready_tx);
            let mut saw_terminal = false;
            let mut protocol_err: Option<String> = None;

            loop {
                match read_frame::<_, WorkerMsg>(&mut stdout) {
                    Ok(Some((msg, frame_len))) => match msg {
                        WorkerMsg::Ready { protocol, version } => {
                            if protocol != PROTOCOL_VERSION || version != env!("CARGO_PKG_VERSION")
                            {
                                let err = format!(
                                    "V8 worker version mismatch (got protocol {protocol}/{version}, expected {PROTOCOL_VERSION}/{})",
                                    env!("CARGO_PKG_VERSION")
                                );
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Err(err));
                                }
                                saw_terminal = true;
                                reader_stopper();
                                break;
                            }
                            if let Some(tx) = ready_tx.take() {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        WorkerMsg::Fatal { message } => {
                            let safe = sanitize_worker_error(&message);
                            if let Some(tx) = ready_tx.take() {
                                let _ = tx.send(Err(safe));
                            } else {
                                let _ = event_tx.send(RuntimeEvent::WorkerFailed(safe));
                            }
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
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(msg));
                } else {
                    let _ = event_tx.send(RuntimeEvent::WorkerFailed(msg));
                }
            } else if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err("V8 worker exited before initialization".to_string()));
            }
        })
        .map_err(|e| internal_failure(format!("spawn worker reader thread: {e}")))?;

    match tokio::time::timeout(WORKER_READY_TIMEOUT, ready_rx).await {
        Ok(Ok(Ok(()))) => {
            kill_guard.armed = false;
            Ok(RuntimeSender::Worker {
                tx: cmd_tx,
                stopper,
            })
        }
        Ok(Ok(Err(err))) => Err(internal_failure(err)),
        Ok(Err(_)) => Err(internal_failure(
            "V8 worker exited before completing handshake",
        )),
        Err(_) => Err(internal_failure("Timed out waiting for V8 worker startup")),
    }
}

struct SpawnedWorker {
    stdin: std::fs::File,
    stdout: std::fs::File,
    stderr: std::fs::File,
    stopper: Arc<dyn Fn() + Send + Sync>,
    waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
}

#[cfg(windows)]
fn spawn_worker_process(exe: &std::path::Path) -> Result<SpawnedWorker> {
    use crate::windows_pty::{CommandLine, spawn_piped_in_job_clean, wait_process};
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
    let cwd = std::env::temp_dir();
    let proc = spawn_piped_in_job_clean(
        exe_str,
        CommandLine::Args(&[WORKER_ARG]),
        &cwd,
        &env,
        true,
        &limits,
    )?;
    let job = proc.job;
    let process = proc.process;
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = job.terminate();
    });
    let waiter = Box::new(move || wait_process(&process).ok().flatten());
    Ok(SpawnedWorker {
        stdin: proc.stdin.context("missing worker stdin pipe")?,
        stdout: proc.stdout,
        stderr: proc.stderr,
        stopper,
        waiter,
    })
}

#[cfg(not(windows))]
fn spawn_worker_process(exe: &std::path::Path) -> Result<SpawnedWorker> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    let mut child = Command::new(exe)
        .arg(WORKER_ARG)
        .env_clear()
        .current_dir(std::env::temp_dir())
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
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(c) = kill_slot.lock().expect("worker child").0.as_mut() {
            let _ = c.kill();
        }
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
        waiter,
    })
}

/// Entry point for the hidden `reach __v8-worker` child process.
pub fn run_worker() -> Result<()> {
    let mut stdin = io::stdin();
    let Some((first, _)) = read_frame_with_limit::<_, ParentMsg>(&mut stdin, MAX_INIT_FRAME_BYTES)?
    else {
        return Ok(());
    };
    let (protocol, version, source, enabled_tools, stored_values, inputs) = match first {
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
        _ => anyhow::bail!("expected Init frame"),
    };

    let (out_tx, out_rx) = std_mpsc::sync_channel::<WorkerMsg>(WORKER_OUT_QUEUE_CAP);
    let writer_handle = thread::Builder::new()
        .name("reach-cm-out".to_string())
        .spawn(move || {
            let mut stdout = io::stdout().lock();
            while let Ok(msg) = out_rx.recv() {
                if write_frame(&mut stdout, &msg).is_err() {
                    break;
                }
            }
        })?;

    if protocol != PROTOCOL_VERSION || version != env!("CARGO_PKG_VERSION") {
        finish_fatal(
            out_tx,
            writer_handle,
            format!(
                "protocol mismatch (got {protocol} {version}, expected {PROTOCOL_VERSION} {})",
                env!("CARGO_PKG_VERSION")
            ),
        );
        std::process::exit(2);
    }
    if enabled_tools.len() > MAX_WORKER_TOOLS {
        finish_fatal(
            out_tx,
            writer_handle,
            "too many enabled tools in Init frame".to_string(),
        );
        std::process::exit(2);
    }
    if source.len() > runtime::MAX_INPUT_TOTAL_BYTES {
        finish_fatal(
            out_tx,
            writer_handle,
            format!("code exceeds {}-byte limit", runtime::MAX_INPUT_TOTAL_BYTES),
        );
        std::process::exit(2);
    }
    if let Err(err) = runtime::validate_inputs(inputs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    {
        finish_fatal(out_tx, writer_handle, err);
        std::process::exit(2);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .context("build worker timer runtime")?;

    let stored_map: HashMap<String, (Arc<JsonValue>, usize)> = stored_values
        .into_iter()
        .map(|(k, v, bytes)| (k, (Arc::new(v), bytes)))
        .collect();
    let terminated_flag = Arc::new(AtomicBool::new(false));
    let (event_tx, mut event_rx) = tokio_mpsc::unbounded_channel();

    let spawn_res = rt.block_on(runtime::spawn_runtime(
        RuntimeSpec {
            source,
            enabled_tools: Arc::new(enabled_tools),
            stored_values: stored_map,
            inputs: inputs.into_iter().collect(),
        },
        Arc::clone(&terminated_flag),
        event_tx,
    ));
    let (cmd_tx, isolate_handle) = match spawn_res {
        Ok(pair) => pair,
        Err(err) => {
            finish_fatal(out_tx, writer_handle, err);
            std::process::exit(1);
        }
    };

    if out_tx
        .send(WorkerMsg::Ready {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
        })
        .is_err()
    {
        std::process::exit(0);
    }

    let in_terminated = Arc::clone(&terminated_flag);
    let in_cmd_tx = cmd_tx.clone();
    let _ = thread::Builder::new()
        .name("reach-cm-in".to_string())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            loop {
                match read_frame::<_, ParentMsg>(&mut stdin) {
                    Ok(Some((ParentMsg::ToolResponse { id, value }, _))) => {
                        if in_cmd_tx
                            .send(RuntimeCommand::ToolResponse { id, value })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some((ParentMsg::ToolError { id, error_text }, _))) => {
                        if in_cmd_tx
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
                        let _ = in_cmd_tx.send(RuntimeCommand::Terminate);
                        break;
                    }
                }
            }
        });

    rt.block_on(async {
        while let Some(ev) = event_rx.recv().await {
            let is_terminal = matches!(
                ev,
                RuntimeEvent::Result { .. }
                    | RuntimeEvent::ThreadPanicked
                    | RuntimeEvent::WorkerFailed(_)
            );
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
                                Arc::try_unwrap(v).unwrap_or_else(|a| (*a).clone()),
                                bytes,
                            )
                        })
                        .collect(),
                    error_text,
                },
                RuntimeEvent::ThreadPanicked => WorkerMsg::ThreadPanicked,
                RuntimeEvent::WorkerFailed(message) => WorkerMsg::Fatal { message },
            };
            if out_tx.send(msg).is_err() || is_terminal {
                break;
            }
        }
    });

    drop(out_tx);
    let _ = writer_handle.join();
    // Exit immediately so a stdin reader thread parked in read() cannot keep the worker alive.
    std::process::exit(0);
}

fn finish_fatal(
    out_tx: std_mpsc::SyncSender<WorkerMsg>,
    writer_handle: thread::JoinHandle<()>,
    message: String,
) {
    let _ = out_tx.send(WorkerMsg::Fatal { message });
    drop(out_tx);
    let _ = writer_handle.join();
}

fn encode_frame(msg: &impl Serialize) -> io::Result<Vec<u8>> {
    encode_frame_with_limit(msg, MAX_IPC_FRAME_BYTES)
}

fn encode_frame_with_limit(msg: &impl Serialize, limit: usize) -> io::Result<Vec<u8>> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "IPC frame exceeds {limit}-byte limit ({} bytes)",
                payload.len()
            ),
        ));
    }
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn write_frame<W: Write>(w: &mut W, msg: &impl Serialize) -> io::Result<()> {
    let frame = encode_frame(msg)?;
    w.write_all(&frame)?;
    w.flush()
}

fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<(T, usize)>> {
    read_frame_with_limit(r, MAX_IPC_FRAME_BYTES)
}

fn read_frame_with_limit<R: Read, T: DeserializeOwned>(
    r: &mut R,
    limit: usize,
) -> io::Result<Option<(T, usize)>> {
    let mut magic = [0u8; 4];
    let mut read = 0usize;
    while read < magic.len() {
        match r.read(&mut magic[read..]) {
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
    if magic != FRAME_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame magic",
        ));
    }
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame exceeds {limit}-byte limit ({len} bytes)"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let parsed = serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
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
