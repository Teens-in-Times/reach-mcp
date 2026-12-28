//! Code Mode types, quotas, validators, and host<->V8 channel definitions.
mod js_wrap;
mod js_wrap_tail;
mod validate;

pub(crate) use js_wrap::{
    format_syntax_error_with_location, wrap_cell_expression_fn, wrap_cell_statement_fn,
};
pub(crate) use js_wrap_tail::wrap_cell_tail_return_fn;
pub(crate) use validate::*;

use super::schema::ToolSpecEntry;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
#[cfg(test)]
use std::sync::mpsc as std_mpsc;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicBool},
};
use tokio::sync::mpsc as tokio_mpsc;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputItem {
    Text {
        text: String,
    },
    Image {
        /// Omitted when serialized into JSON so base64 payloads are not duplicated
        /// alongside native MCP `ContentBlock::image` blocks.
        #[serde(default, skip_serializing)]
        data: String,
        mime_type: String,
        bytes: usize,
    },
    Audio {
        #[serde(default, skip_serializing)]
        data: String,
        mime_type: String,
        bytes: usize,
    },
    ResourceBlob {
        uri: String,
        #[serde(default, skip_serializing)]
        data: String,
        mime_type: String,
        bytes: usize,
    },
}

impl std::fmt::Debug for OutputItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text { text } => f.debug_struct("Text").field("text", text).finish(),
            Self::Image {
                data,
                mime_type,
                bytes,
            } => f
                .debug_struct("Image")
                .field("mime_type", mime_type)
                .field("bytes", bytes)
                .field("data_len", &data.len())
                .finish(),
            Self::Audio {
                data,
                mime_type,
                bytes,
            } => f
                .debug_struct("Audio")
                .field("mime_type", mime_type)
                .field("bytes", bytes)
                .field("data_len", &data.len())
                .finish(),
            Self::ResourceBlob {
                uri,
                data,
                mime_type,
                bytes,
            } => f
                .debug_struct("ResourceBlob")
                .field("uri", uri)
                .field("mime_type", mime_type)
                .field("bytes", bytes)
                .field("data_len", &data.len())
                .finish(),
        }
    }
}

impl OutputItem {
    pub(crate) fn media_b64_len(&self) -> Option<usize> {
        match self {
            Self::Text { .. } => None,
            Self::Image { data, .. }
            | Self::Audio { data, .. }
            | Self::ResourceBlob { data, .. } => Some(data.len()),
        }
    }

    pub(crate) fn inflight_bytes(&self) -> usize {
        match self {
            Self::Text { text } => text.len(),
            Self::Image {
                data, mime_type, ..
            }
            | Self::Audio {
                data, mime_type, ..
            } => data.len().saturating_add(mime_type.len()),
            Self::ResourceBlob {
                uri,
                data,
                mime_type,
                ..
            } => uri
                .len()
                .saturating_add(data.len())
                .saturating_add(mime_type.len()),
        }
    }
}

/// Per-cell cap on in-flight output bytes queued between worker reader thread and actor.
pub(crate) const MAX_INFLIGHT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

pub(crate) type SharedRawJson = Arc<Box<RawValue>>;
/// Persisted key update from a cell: `Some((json, bytes))` upserts, `None` deletes the key.
pub(crate) type StoredWrite = (String, Option<(SharedRawJson, usize)>);

#[derive(Debug)]
pub(crate) enum RuntimeCommand {
    ToolResponse {
        id: String,
        value: Box<RawValue>,
    },
    ToolError {
        id: String,
        error_text: String,
        code: Option<String>,
        recovery: Option<String>,
    },
    InjectSpill {
        key: String,
        value: SharedRawJson,
        bytes: usize,
    },
    Terminate,
}

#[derive(Debug)]
pub(crate) enum RuntimeEvent {
    Output(OutputItem),
    /// Continuation chunk of an oversized (>1 MiB) single `OutputItem::Text` emission so
    /// host `BoundedOutput` / `render_collected` never inserts a synthetic `\n` across the
    /// 1 MiB IPC split boundary while keeping `inflight_output_bytes` streaming-bounded.
    OutputTextContinuation(String),
    OutputTruncated,
    YieldRequested,
    ToolCall {
        id: String,
        op_name: String,
        input: Box<RawValue>,
        input_bytes: usize,
    },
    ToolAck {
        id: String,
    },
    Result {
        stored_writes: Vec<StoredWrite>,
        error_text: Option<String>,
        spill_reads: u64,
    },
    ThreadPanicked,
    WorkerFailed(String),
}

pub(crate) enum EventSink {
    #[cfg(test)]
    Channel(tokio_mpsc::UnboundedSender<RuntimeEvent>),
    Callback(Box<dyn FnMut(Option<RuntimeEvent>) + Send>),
}

impl EventSink {
    #[inline]
    pub(crate) fn send(&mut self, ev: RuntimeEvent) {
        match self {
            #[cfg(test)]
            Self::Channel(tx) => {
                let _ = tx.send(ev);
            }
            Self::Callback(cb) => cb(Some(ev)),
        }
    }

    #[inline]
    pub(crate) fn flush(&mut self) {
        match self {
            #[cfg(test)]
            Self::Channel(_) => {}
            Self::Callback(cb) => cb(None),
        }
    }
}

pub(crate) struct RuntimeSpec {
    pub source: String,
    pub enabled_tools: Arc<Vec<ToolSpecEntry>>,
    pub stored_values: HashMap<String, (SharedRawJson, usize)>,
    pub inputs: Vec<(String, String)>,
    pub tool_surface: crate::types::ToolSurface,
}

#[derive(Clone)]
pub(crate) enum RuntimeSender {
    V8Worker {
        tx: tokio_mpsc::Sender<super::worker::WriterCmd>,
        stopper: Arc<dyn Fn() + Send + Sync>,
        cell_active: Arc<AtomicBool>,
        cell_seq: u64,
        retry_inflight: Arc<std::sync::atomic::AtomicUsize>,
    },
    #[cfg(test)]
    V8InProcess {
        tx: std_mpsc::Sender<RuntimeCommand>,
        isolate: v8::IsolateHandle,
    },
}

impl RuntimeSender {
    #[cfg(test)]
    fn sync_tx(&self) -> &std_mpsc::Sender<RuntimeCommand> {
        match self {
            #[cfg(test)]
            Self::V8InProcess { tx, .. } => tx,
            Self::V8Worker { .. } => unreachable!("V8Worker handled by caller"),
        }
    }

    fn to_parent_msg(cell_seq: u64, cmd: RuntimeCommand) -> super::worker::ParentMsg {
        match cmd {
            RuntimeCommand::ToolResponse { id, value } => super::worker::ParentMsg::ToolResponse {
                cell_seq,
                id,
                value,
            },
            RuntimeCommand::ToolError {
                id,
                error_text,
                code,
                recovery,
            } => super::worker::ParentMsg::ToolError {
                cell_seq,
                id,
                error_text,
                code,
                recovery,
            },
            RuntimeCommand::InjectSpill { key, value, bytes } => {
                super::worker::ParentMsg::InjectSpill {
                    cell_seq,
                    key,
                    value: (*value).clone(),
                    bytes,
                }
            }
            RuntimeCommand::Terminate => super::worker::ParentMsg::Terminate {
                cell_seq: Some(cell_seq),
            },
        }
    }

    async fn send_cmd(&self, cmd: RuntimeCommand) -> bool {
        match self {
            Self::V8Worker {
                tx,
                cell_active,
                cell_seq,
                ..
            } => {
                if !cell_active.load(std::sync::atomic::Ordering::Acquire) {
                    return false;
                }
                tx.send(super::worker::WriterCmd::Msg(Self::to_parent_msg(
                    *cell_seq, cmd,
                )))
                .await
                .is_ok()
            }
            #[cfg(test)]
            other => other.sync_tx().send(cmd).is_ok(),
        }
    }

    fn send_cmd_nonblocking(&self, cmd: RuntimeCommand) {
        match self {
            Self::V8Worker {
                tx,
                cell_active,
                cell_seq,
                retry_inflight,
                ..
            } => {
                if !cell_active.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let msg = super::worker::WriterCmd::Msg(Self::to_parent_msg(*cell_seq, cmd));
                if let Err(tokio_mpsc::error::TrySendError::Full(msg)) = tx.try_send(msg) {
                    const MAX_CELL_NONBLOCKING_RETRIES: usize = 16;
                    const MAX_GLOBAL_NONBLOCKING_RETRIES: usize = 256;
                    static GLOBAL_INFLIGHT_RETRIES: std::sync::atomic::AtomicUsize =
                        std::sync::atomic::AtomicUsize::new(0);
                    let is_inject_spill = matches!(
                        msg,
                        super::worker::WriterCmd::Msg(super::worker::ParentMsg::InjectSpill { .. })
                    );
                    let try_reserve =
                        |counter: &std::sync::atomic::AtomicUsize, cap: usize| -> bool {
                            counter
                                .try_update(
                                    std::sync::atomic::Ordering::AcqRel,
                                    std::sync::atomic::Ordering::Acquire,
                                    |cur| (cur < cap).then_some(cur + 1),
                                )
                                .is_ok()
                        };
                    if !try_reserve(retry_inflight, MAX_CELL_NONBLOCKING_RETRIES) {
                        if !is_inject_spill {
                            self.terminate();
                        }
                        return;
                    }
                    if !try_reserve(&GLOBAL_INFLIGHT_RETRIES, MAX_GLOBAL_NONBLOCKING_RETRIES) {
                        retry_inflight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        if !is_inject_spill {
                            // Never silently drop a ToolError: terminate only this stalled cell
                            // so its caller does not hang forever on an unresolved Promise.
                            self.terminate();
                        }
                        return;
                    }
                    struct RetryGuard {
                        cell: Arc<std::sync::atomic::AtomicUsize>,
                    }
                    impl Drop for RetryGuard {
                        fn drop(&mut self) {
                            self.cell.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            GLOBAL_INFLIGHT_RETRIES
                                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                    }
                    // Construct BEFORE `tokio::spawn` so Drop runs even on panic or shutdown.
                    let guard = RetryGuard {
                        cell: Arc::clone(retry_inflight),
                    };
                    let tx = tx.clone();
                    let active = Arc::clone(cell_active);
                    tokio::spawn(async move {
                        let _guard = guard;
                        if active.load(std::sync::atomic::Ordering::Acquire) {
                            let _ = tx.send(msg).await;
                        }
                    });
                }
            }
            #[cfg(test)]
            other => {
                let _ = other.sync_tx().send(cmd);
            }
        }
    }

    pub(crate) async fn send_response(&self, id: String, value: Box<RawValue>) -> bool {
        self.send_cmd(RuntimeCommand::ToolResponse { id, value })
            .await
    }

    pub(crate) async fn send_error(
        &self,
        id: String,
        error_text: String,
        code: Option<String>,
        recovery: Option<String>,
    ) -> bool {
        self.send_cmd(RuntimeCommand::ToolError {
            id,
            error_text,
            code,
            recovery,
        })
        .await
    }

    /// Non-blocking error dispatch for the actor event loop (falls back to a spawned send if full).
    pub(crate) fn send_error_nonblocking(
        &self,
        id: String,
        error_text: String,
        code: Option<String>,
        recovery: Option<String>,
    ) {
        self.send_cmd_nonblocking(RuntimeCommand::ToolError {
            id,
            error_text,
            code,
            recovery,
        });
    }

    pub(crate) async fn send_inject_spill(
        &self,
        key: String,
        value: SharedRawJson,
        bytes: usize,
    ) -> bool {
        self.send_cmd(RuntimeCommand::InjectSpill { key, value, bytes })
            .await
    }

    pub(crate) fn send_inject_spill_nonblocking(
        &self,
        key: String,
        value: SharedRawJson,
        bytes: usize,
    ) {
        self.send_cmd_nonblocking(RuntimeCommand::InjectSpill { key, value, bytes });
    }

    /// Forcefully terminate the underlying JS execution without blocking on channel capacity.
    pub(crate) fn terminate(&self) {
        match self {
            Self::V8Worker {
                tx,
                stopper,
                cell_active,
                cell_seq,
                ..
            } => {
                // Only kill the subprocess if this cell still owns it (never kill a worker
                // that has already completed cleanly and returned to the pool).
                if cell_active.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    stopper();
                    let _ = tx.try_send(super::worker::WriterCmd::Msg(
                        super::worker::ParentMsg::Terminate {
                            cell_seq: Some(*cell_seq),
                        },
                    ));
                }
            }
            #[cfg(test)]
            Self::V8InProcess { tx, isolate } => {
                isolate.terminate_execution();
                let _ = tx.send(RuntimeCommand::Terminate);
            }
        }
    }
}
