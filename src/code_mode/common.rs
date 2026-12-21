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

pub(crate) fn empty_raw_object() -> Box<RawValue> {
    RawValue::from_string("{}".to_string()).expect("empty object json")
}

pub(crate) fn contains_reserved_serde_key(json: &str) -> bool {
    if !json.contains("serde_json::private::") && !json.contains(r"\u") {
        return false;
    }
    let bytes = json.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let quote_start = i;
        i += 1;
        let mut has_escape = false;
        while i < len {
            if bytes[i] == b'\\' {
                has_escape = true;
                i = (i + 2).min(len);
            } else if bytes[i] == b'"' {
                break;
            } else {
                i += 1;
            }
        }
        if i >= len {
            break;
        }
        let quote_end = i;
        i += 1;

        // Only inspect strings in JSON object-key position (followed by optional whitespace + ':').
        let mut j = i;
        while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if j >= len || bytes[j] != b':' {
            continue;
        }

        let inner = &json[quote_start + 1..quote_end];
        if !has_escape {
            if inner == "$serde_json::private::RawValue" || inner == "$serde_json::private::Number"
            {
                return true;
            }
        } else if quote_end - quote_start <= 256
            && let Ok(decoded) = serde_json::from_str::<String>(&json[quote_start..=quote_end])
            && (decoded == "$serde_json::private::RawValue"
                || decoded == "$serde_json::private::Number")
        {
            return true;
        }
    }
    false
}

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

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn is_js_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn skip_leading_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if s.starts_with("//") {
            let rest = &s[2..];
            match rest.find(is_js_line_terminator) {
                Some(pos) => {
                    let Some(ch) = rest[pos..].chars().next() else {
                        return "";
                    };
                    s = &rest[pos + ch.len_utf8()..];
                }
                None => return "",
            }
        } else if s.starts_with("/*") {
            let rest = &s[2..];
            match rest.find("*/") {
                Some(pos) => {
                    s = &rest[pos + 2..];
                }
                None => return "",
            }
        } else {
            return s;
        }
    }
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn leading_ident(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .unwrap_or(s.len());
    (&s[..end], &s[end..])
}

/// Strip trailing whitespace, trailing `//` / `/* */` comments, and at most one
/// trailing `;`, while respecting strings and template literals.
#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
fn strip_trailing_comments_and_semi(source: &str) -> Option<&str> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut last_code_end = 0usize;
    let mut last_semi_pos: Option<usize> = None;

    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut in_template = false;

    while i < len {
        if in_template {
            let b = bytes[i];
            if b == b'\\' {
                i += 1;
                if let Some(ch) = source[i..].chars().next() {
                    i += ch.len_utf8();
                }
            } else if b == b'`' {
                i += 1;
                in_template = false;
                last_code_end = i;
                last_semi_pos = None;
            } else if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                i += 2;
                in_template = false;
                template_brace_depths.push(1);
                last_code_end = i;
                last_semi_pos = None;
            } else {
                let Some(ch) = source[i..].chars().next() else {
                    break;
                };
                i += ch.len_utf8();
            }
            continue;
        }

        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while let Some(ch) = source[i..].chars().next() {
                i += ch.len_utf8();
                if is_js_line_terminator(ch) {
                    break;
                }
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let rest = &source[i + 2..];
            let end = rest.find("*/")?;
            i = i + 2 + end + 2;
            continue;
        }
        let Some(ch) = source[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            while i < len {
                let sb = bytes[i];
                if sb == b'\\' {
                    i += 1;
                    if let Some(esc) = source[i..].chars().next() {
                        i += esc.len_utf8();
                    }
                } else if sb == quote {
                    i += 1;
                    break;
                } else {
                    let Some(sc) = source[i..].chars().next() else {
                        break;
                    };
                    i += sc.len_utf8();
                }
            }
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if b == b'`' {
            i += 1;
            in_template = true;
            last_code_end = i;
            last_semi_pos = None;
            continue;
        }
        if let Some(depth) = template_brace_depths.last_mut() {
            if b == b'{' {
                *depth += 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                continue;
            } else if b == b'}' {
                *depth -= 1;
                i += 1;
                last_code_end = i;
                last_semi_pos = None;
                if *depth == 0 {
                    template_brace_depths.pop();
                    in_template = true;
                }
                continue;
            }
        }
        if b == b';' {
            last_semi_pos = Some(i);
            i += 1;
            last_code_end = i;
            continue;
        }
        i += ch.len_utf8();
        last_code_end = i;
        last_semi_pos = None;
    }

    if in_template || !template_brace_depths.is_empty() {
        return None;
    }

    let end = match last_semi_pos {
        Some(semi_pos) => semi_pos,
        None => last_code_end,
    };
    let sliced = source[..end].trim();
    if skip_leading_ws_and_comments(sliced).is_empty() {
        None
    } else {
        Some(sliced)
    }
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn wrap_cell_expression_fn(source: &str) -> Option<String> {
    let head = skip_leading_ws_and_comments(source);
    if head.is_empty() {
        return None;
    }
    let (first_word, after_first) = leading_ident(head);
    if matches!(
        first_word,
        "function"
            | "class"
            | "import"
            | "export"
            | "const"
            | "let"
            | "var"
            | "if"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "try"
            | "throw"
            | "return"
            | "break"
            | "continue"
            | "debugger"
            | "with"
    ) {
        return None;
    }
    if first_word == "async" {
        let rest = skip_leading_ws_and_comments(after_first);
        let (next_word, _) = leading_ident(rest);
        if next_word == "function" {
            return None;
        }
    }
    let expr = strip_trailing_comments_and_semi(source)?;
    Some(format!(
        "(async () => {{\n\"use strict\";\nreturn (\n{expr}\n);\n}})"
    ))
}

#[cfg(any(test, feature = "js-quickjs", feature = "js-v8"))]
pub(crate) fn wrap_cell_statement_fn(source: &str) -> String {
    format!("(async () => {{\n\"use strict\";\n{source}\n}})")
}

#[cfg(test)]
mod tests {
    use super::wrap_cell_expression_fn;

    #[test]
    fn wrap_cell_expression_handles_trailing_comments_and_semicolon() {
        let wrapped = wrap_cell_expression_fn(r#"await tools.read("a.rs"); // check"#)
            .expect("should wrap expression with trailing line comment");
        assert!(
            wrapped.contains("return (\nawait tools.read(\"a.rs\")\n);"),
            "{wrapped}"
        );

        let wrapped_block = wrap_cell_expression_fn(r#"await tools.read("a.rs"); /* check */"#)
            .expect("should wrap expression with trailing block comment");
        assert!(
            wrapped_block.contains("return (\nawait tools.read(\"a.rs\")\n);"),
            "{wrapped_block}"
        );

        let wrapped_url = wrap_cell_expression_fn(r#""http://example.com"; // url"#)
            .expect("should not confuse // inside string literal with comment");
        assert!(
            wrapped_url.contains("return (\n\"http://example.com\"\n);"),
            "{wrapped_url}"
        );

        let wrapped_tpl = wrap_cell_expression_fn(r#"`a // ${1 + 2};`; // trailing"#)
            .expect("should preserve template literal with // and ;");
        assert!(
            wrapped_tpl.contains("return (\n`a // ${1 + 2};`\n);"),
            "{wrapped_tpl}"
        );

        let wrapped_double_semi =
            wrap_cell_expression_fn("1 + 2;;").expect("strips at most one trailing semicolon");
        assert!(
            wrapped_double_semi.contains("return (\n1 + 2;\n);"),
            "{wrapped_double_semi}"
        );
    }

    #[test]
    fn wrap_cell_expression_rejects_declarations_after_leading_comments() {
        for src in [
            "// comment\nfunction f() { return 1; }",
            "/* block */\nasync function f() { return 1; }",
            "async /* note */ function f() {}",
            "// note\nclass Foo {}",
            "/* c */ const x = 1;",
            "let y = 2;",
            "var z = 3;",
            "if (true) { 1 }",
            "for (let i = 0; i < 1; i++) {}",
            "try { 1 } catch {}",
            "return 42;",
            "// only a comment",
            "/* unclosed comment",
            "   ; // empty statement",
        ] {
            assert!(
                wrap_cell_expression_fn(src).is_none(),
                "expected None for `{src}`"
            );
        }
    }

    #[test]
    fn contains_reserved_serde_key_blocks_whitespace_and_unicode_escapes() {
        use super::contains_reserved_serde_key;

        for blocked in [
            r#"{"$serde_json::private::RawValue":"1"}"#,
            r#"{"a":1,"$serde_json::private::Number":"2"}"#,
            r#"{ "$serde_json::private::RawValue" : "1" }"#,
            "{\n\t\"$serde_json::private::Number\"\r\n:\t\"2\"\n}",
            r#"{"\u0024serde_json::private::RawValue":"1"}"#,
            r#"{ "\u0024serde_json::private::RawValue" : "1" }"#,
            r#"{"a":1, "\u0024serde_json::private::Number" : "2"}"#,
            r#"{"\u0024\u0073erde_json\u003a\u003aprivate\u003a\u003aRawValue":"1"}"#,
        ] {
            assert!(
                contains_reserved_serde_key(blocked),
                "expected reserved key detection for `{blocked}`"
            );
        }

        for allowed in [
            r#"{"normal":"value"}"#,
            r#"{"msg":"$serde_json::private::RawValue"}"#,
            r#"{"msg":"{\"$serde_json::private::RawValue\":1}"}"#,
            r#"{"msg":"\u0024serde_json::private::RawValue"}"#,
            r#"{"text":"\u4e2d\u6587"}"#,
        ] {
            assert!(
                !contains_reserved_serde_key(allowed),
                "unexpected reserved key detection for `{allowed}`"
            );
        }
    }
}
