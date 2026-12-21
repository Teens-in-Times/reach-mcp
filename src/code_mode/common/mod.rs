//! Engine-agnostic Code Mode types, quotas, validators, and host<->JS channel definitions.
//! Shared between the default QuickJS-NG backend (`js-quickjs`) and optional V8 backend (`js-v8`).
mod js_wrap;
mod validate;

#[cfg(feature = "js-quickjs")]
pub(crate) use js_wrap::parse_quickjs_syntax_location;
#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) use js_wrap::{
    format_syntax_error_with_location, wrap_cell_expression_fn, wrap_cell_statement_fn,
};
pub(crate) use validate::*;

use super::schema::ToolSpecEntry;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
#[cfg(any(feature = "js-quickjs", all(test, feature = "js-v8")))]
use std::sync::mpsc as std_mpsc;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicBool},
};
use tokio::sync::mpsc as tokio_mpsc;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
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
}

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
    #[cfg(any(test, feature = "js-quickjs"))]
    Channel(tokio_mpsc::UnboundedSender<RuntimeEvent>),
    #[cfg(feature = "js-v8")]
    Callback(Box<dyn FnMut(Option<RuntimeEvent>) + Send>),
}

impl EventSink {
    #[inline]
    pub(crate) fn send(&mut self, ev: RuntimeEvent) {
        match self {
            #[cfg(any(test, feature = "js-quickjs"))]
            Self::Channel(tx) => {
                let _ = tx.send(ev);
            }
            #[cfg(feature = "js-v8")]
            Self::Callback(cb) => cb(Some(ev)),
        }
    }

    #[cfg(feature = "js-v8")]
    #[inline]
    pub(crate) fn flush(&mut self) {
        match self {
            #[cfg(any(test, feature = "js-quickjs"))]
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
    #[cfg(feature = "js-quickjs")]
    QuickJs {
        tx: std_mpsc::Sender<RuntimeCommand>,
        interrupt: Arc<AtomicBool>,
    },
    #[cfg(feature = "js-v8")]
    V8Worker {
        tx: tokio_mpsc::Sender<super::worker::WriterCmd>,
        stopper: Arc<dyn Fn() + Send + Sync>,
        cell_active: Arc<AtomicBool>,
        cell_seq: u64,
    },
    #[cfg(all(test, feature = "js-v8"))]
    V8InProcess {
        tx: std_mpsc::Sender<RuntimeCommand>,
        isolate: v8::IsolateHandle,
    },
}

impl RuntimeSender {
    #[cfg(any(feature = "js-quickjs", all(test, feature = "js-v8")))]
    fn sync_tx(&self) -> &std_mpsc::Sender<RuntimeCommand> {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs { tx, .. } => tx,
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess { tx, .. } => tx,
            #[cfg(feature = "js-v8")]
            Self::V8Worker { .. } => unreachable!("V8Worker handled by caller"),
        }
    }

    #[cfg(feature = "js-v8")]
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
            RuntimeCommand::Terminate => super::worker::ParentMsg::Terminate,
        }
    }

    async fn send_cmd(&self, cmd: RuntimeCommand) -> bool {
        match self {
            #[cfg(feature = "js-v8")]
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
            #[cfg(any(feature = "js-quickjs", all(test, feature = "js-v8")))]
            other => other.sync_tx().send(cmd).is_ok(),
        }
    }

    fn send_cmd_nonblocking(&self, cmd: RuntimeCommand) {
        match self {
            #[cfg(feature = "js-v8")]
            Self::V8Worker {
                tx,
                cell_active,
                cell_seq,
                ..
            } => {
                if !cell_active.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                let msg = super::worker::WriterCmd::Msg(Self::to_parent_msg(*cell_seq, cmd));
                if let Err(tokio_mpsc::error::TrySendError::Full(msg)) = tx.try_send(msg) {
                    let tx = tx.clone();
                    let active = Arc::clone(cell_active);
                    tokio::spawn(async move {
                        if active.load(std::sync::atomic::Ordering::Acquire) {
                            let _ = tx.send(msg).await;
                        }
                    });
                }
            }
            #[cfg(any(feature = "js-quickjs", all(test, feature = "js-v8")))]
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
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs { tx, interrupt } => {
                interrupt.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = tx.send(RuntimeCommand::Terminate);
            }
            #[cfg(feature = "js-v8")]
            Self::V8Worker {
                tx,
                stopper,
                cell_active,
                ..
            } => {
                // Only kill the subprocess if this cell still owns it (never kill a worker
                // that has already completed cleanly and returned to the pool).
                if cell_active.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    stopper();
                    let _ = tx.try_send(super::worker::WriterCmd::Msg(
                        super::worker::ParentMsg::Terminate,
                    ));
                }
            }
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess { tx, isolate } => {
                isolate.terminate_execution();
                let _ = tx.send(RuntimeCommand::Terminate);
            }
        }
    }
}
