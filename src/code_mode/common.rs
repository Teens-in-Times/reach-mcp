//! Engine-agnostic Code Mode types, quotas, validators, and host<->JS channel definitions.
//! Shared between the default QuickJS-NG backend (`js-quickjs`) and optional V8 backend (`js-v8`).
use super::schema::ToolSpecEntry;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
#[cfg(any(test, feature = "js-quickjs"))]
use std::sync::mpsc as std_mpsc;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicBool},
};
use tokio::sync::mpsc as tokio_mpsc;

pub(crate) const MAX_STORE_KEYS_PER_PRINCIPAL: usize = 64;
pub(crate) const MAX_STORE_BYTES_PER_PRINCIPAL: usize = 4 * 1024 * 1024;
pub(crate) const MAX_STORE_KEY_BYTES: usize = 256;
pub(crate) const MAX_STORED_VALUE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_INPUT_KEYS: usize = 64;
pub(crate) const MAX_INPUT_KEY_BYTES: usize = 256;
pub(crate) const MAX_INPUT_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGE_B64_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGES: usize = 16;
pub(crate) const MAX_TOOL_REPLY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PENDING_HOST_BYTES_PER_CELL: usize = 16 * 1024 * 1024;

#[cfg(feature = "js-v8")]
pub(crate) const MAX_ARRAY_BUFFER_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_NESTED_TOOL_CALLS: usize = 500;
pub(crate) const MAX_PENDING_TIMEOUTS: usize = 256;
pub(crate) const MAX_TOTAL_TIMEOUTS: usize = 4_096;
pub(crate) const MAX_TOOL_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_SINGLE_TEXT_BYTES: usize = 256 * 1024;
pub(crate) const MAX_CELL_TEXT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SINGLE_IMAGE_B64_BYTES: usize = 11 * 1024 * 1024; // ~8 MiB decoded
pub(crate) const MAX_OUTPUT_ITEMS_PER_CELL: usize = 10_000;
pub(crate) const MAX_ERROR_TEXT_BYTES: usize = 16 * 1024;
pub(crate) const ALLOWED_IMAGE_MIMES: &[&str] =
    &["image/png", "image/jpeg", "image/gif", "image/webp"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputItem {
    Text {
        text: String,
    },
    Image {
        /// Omitted when serialized into `structuredContent` so base64 payloads are not duplicated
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
    pub(crate) async fn send_response(&self, id: String, value: Box<RawValue>) -> bool {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs { tx, .. } => tx.send(RuntimeCommand::ToolResponse { id, value }).is_ok(),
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
                tx.send(super::worker::WriterCmd::Msg(
                    super::worker::ParentMsg::ToolResponse {
                        cell_seq: *cell_seq,
                        id,
                        value,
                    },
                ))
                .await
                .is_ok()
            }
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess { tx, .. } => {
                tx.send(RuntimeCommand::ToolResponse { id, value }).is_ok()
            }
        }
    }

    pub(crate) async fn send_error(
        &self,
        id: String,
        error_text: String,
        code: Option<String>,
        recovery: Option<String>,
    ) -> bool {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs { tx, .. } => tx
                .send(RuntimeCommand::ToolError {
                    id,
                    error_text,
                    code,
                    recovery,
                })
                .is_ok(),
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
                tx.send(super::worker::WriterCmd::Msg(
                    super::worker::ParentMsg::ToolError {
                        cell_seq: *cell_seq,
                        id,
                        error_text,
                        code,
                        recovery,
                    },
                ))
                .await
                .is_ok()
            }
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess { tx, .. } => tx
                .send(RuntimeCommand::ToolError {
                    id,
                    error_text,
                    code,
                    recovery,
                })
                .is_ok(),
        }
    }

    /// Non-blocking error dispatch for the actor event loop (falls back to a spawned send if full).
    pub(crate) fn send_error_nonblocking(
        &self,
        id: String,
        error_text: String,
        code: Option<String>,
        recovery: Option<String>,
    ) {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs { tx, .. } => {
                let _ = tx.send(RuntimeCommand::ToolError {
                    id,
                    error_text,
                    code,
                    recovery,
                });
            }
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
                let cmd = super::worker::WriterCmd::Msg(super::worker::ParentMsg::ToolError {
                    cell_seq: *cell_seq,
                    id,
                    error_text,
                    code,
                    recovery,
                });
                if let Err(tokio_mpsc::error::TrySendError::Full(msg)) = tx.try_send(cmd) {
                    let tx = tx.clone();
                    let active = Arc::clone(cell_active);
                    tokio::spawn(async move {
                        if active.load(std::sync::atomic::Ordering::Acquire) {
                            let _ = tx.send(msg).await;
                        }
                    });
                }
            }
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess { tx, .. } => {
                let _ = tx.send(RuntimeCommand::ToolError {
                    id,
                    error_text,
                    code,
                    recovery,
                });
            }
        }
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

pub(crate) fn empty_raw_object() -> Box<RawValue> {
    RawValue::from_string("{}".to_string()).expect("empty object json")
}

pub(crate) fn contains_reserved_serde_key(json: &str) -> bool {
    json.contains("$serde_json::private::")
        && [
            r#"{"$serde_json::private::RawValue":"#,
            r#","$serde_json::private::RawValue":"#,
            r#"{"$serde_json::private::Number":"#,
            r#","$serde_json::private::Number":"#,
        ]
        .iter()
        .any(|k| json.contains(k))
}

#[cfg(any(feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

pub(crate) fn validate_inputs<'a>(
    inputs: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    if inputs.len() > MAX_INPUT_KEYS {
        return Err(format!("`inputs` exceeds {MAX_INPUT_KEYS}-key limit"));
    }
    let mut seen = std::collections::HashSet::with_capacity(inputs.len());
    let mut total = 0usize;
    for (k, v) in inputs {
        if k.len() > MAX_INPUT_KEY_BYTES {
            return Err(format!(
                "`inputs` key exceeds {MAX_INPUT_KEY_BYTES}-byte limit"
            ));
        }
        if !seen.insert(k) {
            return Err(format!("duplicate `inputs` key `{k}`"));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
        if total > MAX_INPUT_TOTAL_BYTES {
            return Err(format!(
                "`inputs` total size exceeds {MAX_INPUT_TOTAL_BYTES}-byte limit"
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_image_item(mime: &str, data: &str) -> Result<OutputItem, String> {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if !ALLOWED_IMAGE_MIMES.contains(&mime_lower.as_str()) {
        return Err(format!(
            "unsupported image MIME `{mime}` (allowed: png, jpeg, gif, webp)"
        ));
    }
    if data.is_empty() || data.len() > MAX_SINGLE_IMAGE_B64_BYTES {
        return Err("image() payload must be non-empty and <= 8 MiB decoded".to_string());
    }
    let mut decoded_len = 0usize;
    let mut scratch = [0u8; 3072];
    let bytes = data.as_bytes();
    let chunks = bytes.chunks(4096);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        if idx + 1 < total_chunks && chunk.ends_with(b"=") {
            return Err("image() payload is not valid base64".to_string());
        }
        let n = base64::engine::general_purpose::STANDARD
            .decode_slice(chunk, &mut scratch)
            .map_err(|_| "image() payload is not valid base64".to_string())?;
        decoded_len += n;
        if decoded_len > 8 * 1024 * 1024 {
            return Err("image() payload exceeds 8 MiB decoded".to_string());
        }
    }
    Ok(OutputItem::Image {
        data: data.to_string(),
        mime_type: mime_lower,
        bytes: decoded_len,
    })
}

pub(crate) fn parse_data_uri(uri: &str) -> Result<OutputItem, String> {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    };
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        return Err("remote http(s) image URLs are not supported; pass a data: URI".to_string());
    }
    if !scheme.eq_ignore_ascii_case("data") {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    }
    let (meta, data) = rest
        .split_once(',')
        .ok_or("invalid data: URI (missing comma)")?;
    let (mime, _) = meta
        .rsplit_once(';')
        .filter(|(_, enc)| enc.eq_ignore_ascii_case("base64"))
        .ok_or("data: URI must be base64-encoded")?;
    validate_image_item(mime, data)
}

pub(crate) const MAX_TRACKED_UNHANDLED_REJECTIONS: usize = 64;
pub(crate) const MAX_OVERFLOW_UNHANDLED_KEYS: usize = 8192;

#[derive(Default)]
pub(crate) struct UnhandledRejections {
    entries: Vec<(u64, String)>,
    overflow_keys: std::collections::HashMap<u64, usize>,
    untracked_overflow: usize,
}

impl UnhandledRejections {
    /// Record a rejected promise key before formatting any JS error string so re-entrant
    /// `.catch()` handlers inside exception getters find and remove the key cleanly.
    /// Returns `true` if a formatted message slot was reserved in `entries`.
    pub(crate) fn record_pending(&mut self, key: u64) -> bool {
        if self.entries.len() < MAX_TRACKED_UNHANDLED_REJECTIONS {
            self.entries.push((key, "Promise rejected".to_string()));
            true
        } else if let Some(count) = self.overflow_keys.get_mut(&key) {
            *count = count.saturating_add(1);
            false
        } else if self.overflow_keys.len() < MAX_OVERFLOW_UNHANDLED_KEYS {
            self.overflow_keys.insert(key, 1);
            false
        } else {
            self.untracked_overflow = self.untracked_overflow.saturating_add(1);
            false
        }
    }

    pub(crate) fn set_message(&mut self, key: u64, message: String) {
        if let Some((_, slot)) = self.entries.iter_mut().rev().find(|(k, _)| *k == key) {
            *slot = message;
        }
    }

    #[cfg(test)]
    pub(crate) fn record(&mut self, key: u64, message: String) {
        if self.record_pending(key) {
            self.set_message(key, message);
        }
    }

    pub(crate) fn mark_handled(&mut self, key: u64) {
        if let Some(pos) = self.entries.iter().rposition(|(k, _)| *k == key) {
            self.entries.remove(pos);
        } else if let Some(count) = self.overflow_keys.get_mut(&key) {
            if *count <= 1 {
                self.overflow_keys.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }

    pub(crate) fn take_error(&mut self) -> Option<String> {
        let overflow_total = self
            .overflow_keys
            .values()
            .copied()
            .fold(0usize, usize::saturating_add)
            .saturating_add(self.untracked_overflow);
        let total = self.entries.len().saturating_add(overflow_total);
        if total == 0 {
            return None;
        }
        let first = self.entries.first().map(|(_, m)| m.clone());
        self.entries.clear();
        self.overflow_keys.clear();
        self.untracked_overflow = 0;
        let msg = match first {
            Some(first) if total > 1 => format!(
                "Unhandled promise rejection: {first} (+{} more unhandled rejection(s))",
                total - 1
            ),
            Some(first) => format!("Unhandled promise rejection: {first}"),
            None => format!("Unhandled promise rejection ({total} unhandled rejection(s))"),
        };
        Some(truncate_utf8(&msg, MAX_ERROR_TEXT_BYTES).0)
    }
}
