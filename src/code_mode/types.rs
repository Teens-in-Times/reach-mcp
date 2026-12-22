//! Pure DTOs, state types, limits, and host trait for Code Mode.
use crate::{
    audit::Audit,
    auth::Principal,
    code_mode::{CodeMode, common, output},
    error::{Code, Failure, Result},
    process::{LiveTail, LiveTailSnapshot},
};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{
    collections::VecDeque,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};
use uuid::Uuid;

pub(super) const MAX_ACTIVE_CELLS_GLOBAL: usize = 16;
pub(super) const MAX_ACTIVE_CELLS_PER_PRINCIPAL: usize = 8;
pub(super) const MAX_CELL_LIFETIME: Duration = Duration::from_secs(600);
/// Retention window for unclaimed finished yielded-cell outputs after the JS runtime/worker exits.
/// Long enough that deep-thinking models (often 60–300s between tool calls) never lose cell results.
pub(super) const FINISHED_CELL_TTL: Duration = Duration::from_secs(900);
pub(super) const MAX_FINISHED_CELLS_PER_PRINCIPAL: usize = 32;
pub(super) const MAX_FINISHED_CELLS_GLOBAL: usize = 128;
pub(super) const MAX_FINISHED_CELL_BYTES_GLOBAL: usize = 32 * 1024 * 1024;
pub(super) const MAX_INFLIGHT_TOOLS_GLOBAL: usize = 32;
pub(super) const MAX_INFLIGHT_TOOLS_PER_CELL: usize = 8;
pub(super) const MAX_STORE_BUCKETS_GLOBAL: usize = 16;
pub(super) const MAX_IMAGES_PER_RESPONSE: usize = 8;
pub(super) const BYTES_PER_TOKEN: usize = 4;
pub(super) const REPLY_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_CELL_OUTPUT_ITEMS: usize = 10_000;
pub(super) const MAX_CELL_OUTPUT_TEXT_BYTES: usize = 1024 * 1024;
pub(super) const CELL_MISSING_RECOVERY: &str =
    "Only active yielded cells owned by your principal can be accessed.";

pub trait CodeModeHost: Send + Sync + 'static {
    fn audit(&self) -> &Arc<Audit>;
    fn code_mode(&self) -> &Arc<CodeMode>;
    fn resolve_tool_surface(&self, principal: &Principal) -> crate::types::ToolSurface {
        principal
            .request_tool_surface
            .or(principal.tool_surface)
            .unwrap_or_default()
    }
    fn resolve_cwd_checked<'a>(
        &'a self,
        requested: Option<PathBuf>,
        default_cwd: Option<PathBuf>,
        principal: &'a Principal,
        enforce_policy: bool,
    ) -> Pin<Box<dyn Future<Output = Result<PathBuf>> + Send + 'a>>;
    fn refresh_principal<'a>(
        &'a self,
        cred_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<Principal>> + Send + 'a>>;
    fn is_task_running(&self, owner: &str, task_id: Uuid) -> bool;
    fn cancel_task(&self, owner: &str, task_id: Uuid);
    fn load_spill(&self, _store_key: &str, _key: &str) -> Option<(common::SharedRawJson, usize)> {
        None
    }
    #[allow(clippy::too_many_arguments)]
    fn execute_for_cancellable_raw<'a>(
        &'a self,
        principal: &'a Principal,
        name: &'a str,
        args_json: &'a str,
        cancel: Arc<AtomicBool>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&'a Path>,
        live_tail: Option<Arc<LiveTail>>,
    ) -> Pin<Box<dyn Future<Output = Result<crate::results::Reply>> + Send + 'a>>;
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InputEntry {
    pub key: String,
    pub value: String,
}

/// Dual-format inputs wrapper: JSON Schema exposes OpenAI-strict `[{ key, value }]`,
/// while deserialization ALSO accepts plain JSON objects `{ "k": "v" }` (flagging `from_object`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputsArg {
    pub entries: Vec<InputEntry>,
    pub from_object: bool,
}

impl From<Vec<InputEntry>> for InputsArg {
    fn from(entries: Vec<InputEntry>) -> Self {
        Self {
            entries,
            from_object: false,
        }
    }
}

impl Serialize for InputsArg {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.entries.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InputsArg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct InputsVisitor;
        impl<'de> de::Visitor<'de> for InputsVisitor {
            type Value = InputsArg;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of { key, value } entries or a key-value JSON object")
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(item) = seq.next_element::<InputEntry>()? {
                    entries.push(item);
                }
                Ok(InputsArg {
                    entries,
                    from_object: false,
                })
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
                    let value = match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    entries.push(InputEntry { key: k, value });
                }
                let from_object = !entries.is_empty();
                Ok(InputsArg {
                    entries,
                    from_object,
                })
            }
        }
        deserializer.deserialize_any(InputsVisitor)
    }
}

impl JsonSchema for InputsArg {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        <Vec<InputEntry> as JsonSchema>::schema_name()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <Vec<InputEntry> as JsonSchema>::json_schema(generator)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecArgs {
    /// Async JS.
    pub code: String,
    /// Frozen INPUTS (`[{key,value}]` or `{k:v}`).
    #[serde(default)]
    pub inputs: InputsArg,
    /// Default existing working dir.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Yield ms (15000, max 300000).
    #[serde(default, alias = "yield_time_ms")]
    pub yield_ms: Option<u64>,
    /// Max tokens.
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitArgs {
    /// `c_*` or `p_*` ID; omit to list active.
    #[serde(default, alias = "cell_id")]
    pub id: Option<String>,
    /// Wait ms (0..300000).
    #[serde(default, alias = "yield_time_ms")]
    pub wait_ms: Option<u64>,
    /// Max tokens.
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
    /// Include closed history when listing.
    #[serde(default)]
    pub include_closed: bool,
}

pub use crate::results::{CellStatus, CellSummary};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CellOutput {
    pub cell_id: String,
    pub status: CellStatus,
    pub wall_time_ms: u64,
    pub items: Vec<common::OutputItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "crate::util::is_false")]
    pub truncated: bool,
    #[serde(skip)]
    pub live_tail: Option<LiveTailSnapshot>,
}

impl CellOutput {
    /// Render the concise text header + collected text output, plus separate native image items.
    pub fn render(&self) -> (String, Vec<(String, String)>) {
        let header = match self.status {
            CellStatus::Yielded => format!(
                "Script running with id {}. Call Wait({{ id: \"{}\" }}) or Cancel({{ id: \"{}\" }}).",
                self.cell_id, self.cell_id, self.cell_id
            ),
            CellStatus::Completed => "Script succeeded".to_string(),
            CellStatus::Failed => "Script failed".to_string(),
            CellStatus::Terminated => "Script terminated".to_string(),
        };
        let wall = if self.wall_time_ms < 1000 {
            format!("{}ms", self.wall_time_ms)
        } else {
            format!("{:.1}s", (self.wall_time_ms as f64) / 1000.0)
        };
        let mut text = format!("{header}\nWall time {wall}\nOutput:\n");
        let mut images = Vec::new();
        for item in &self.items {
            match item {
                common::OutputItem::Text { text: t } => {
                    text.push_str(t);
                    if !t.ends_with('\n') {
                        text.push('\n');
                    }
                }
                common::OutputItem::Image {
                    data, mime_type, ..
                } => {
                    images.push((data.clone(), mime_type.clone()));
                }
            }
        }
        if self.status == CellStatus::Yielded
            && let Some(ref lt) = self.live_tail
        {
            if let Some(ref delta) = lt.delta {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!("[live shell delta]\n{delta}"));
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            if let Some(ref warn) = lt.idle_warning {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!("[live shell] {warn}\n"));
            }
        }
        if let Some(err) = &self.error {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            if !output::has_js_error_prefix(err) {
                text.push_str("Error: ");
            }
            text.push_str(err);
            text.push('\n');
        }
        if self.status == CellStatus::Completed
            && self.items.is_empty()
            && self.error.is_none()
            && !self.truncated
        {
            text.push_str("[no output; return a value or call text(...) / console.log(...)]\n");
        }
        if self.truncated {
            text.push_str("[output truncated to token budget]\n");
        }
        (text.trim_end_matches('\n').to_string(), images)
    }

    pub fn is_error(&self) -> bool {
        matches!(self.status, CellStatus::Failed) || self.error.is_some()
    }
}

pub(super) enum ActorRequest {
    Observe {
        yield_time: Duration,
        max_tokens: usize,
        reply: oneshot::Sender<CellOutput>,
    },
    Terminate {
        max_tokens: usize,
        reply: Option<oneshot::Sender<CellOutput>>,
    },
}

pub(super) const MAX_RECENT_CLOSED_CELLS: usize = 32;

pub(super) fn encode_cell_status(s: CellStatus) -> u8 {
    match s {
        CellStatus::Yielded => 0,
        CellStatus::Completed => 1,
        CellStatus::Failed => 2,
        CellStatus::Terminated => 3,
    }
}

pub(super) fn decode_cell_status(v: u8) -> CellStatus {
    match v {
        1 => CellStatus::Completed,
        2 => CellStatus::Failed,
        3 => CellStatus::Terminated,
        _ => CellStatus::Yielded,
    }
}

pub(super) struct CellHandle {
    pub(super) owner: String,
    pub(super) started_at: tokio::time::Instant,
    pub(super) status: Arc<AtomicU8>,
    pub(super) req_tx: tokio_mpsc::UnboundedSender<ActorRequest>,
}

impl CellHandle {
    pub(super) fn status(&self) -> CellStatus {
        decode_cell_status(self.status.load(Ordering::Acquire))
    }
}

pub(super) struct PendingObserver {
    pub(super) deadline: tokio::time::Instant,
    pub(super) started: tokio::time::Instant,
    pub(super) max_tokens: usize,
    pub(super) reply: oneshot::Sender<CellOutput>,
}

pub(super) struct TerminalState {
    pub(super) status: CellStatus,
    pub(super) error: Option<String>,
    pub(super) at: tokio::time::Instant,
}

pub(super) struct FinishedCell {
    pub(super) owner: String,
    pub(super) cell_id: String,
    pub(super) status: CellStatus,
    pub(super) error: Option<String>,
    pub(super) raw_items: Vec<common::OutputItem>,
    pub(super) runtime_truncated: bool,
    pub(super) approx_bytes: usize,
    pub(super) finished_at: tokio::time::Instant,
    pub(super) audit: Option<Arc<Audit>>,
}

/// Bounded per-principal + global FIFO cache holding finished yielded-cell outputs after their
/// JS runtime/worker and `cells` slot have already been released.
#[derive(Default)]
pub(super) struct FinishedCellRegistry {
    entries: VecDeque<FinishedCell>,
    total_bytes: usize,
}

impl FinishedCellRegistry {
    pub(super) fn prune_expired(&mut self, now: tokio::time::Instant, ttl: Duration) {
        let mut retained = VecDeque::with_capacity(self.entries.len());
        let mut bytes = 0usize;
        while let Some(entry) = self.entries.pop_front() {
            if now.saturating_duration_since(entry.finished_at) < ttl {
                bytes = bytes.saturating_add(entry.approx_bytes);
                retained.push_back(entry);
            }
        }
        self.entries = retained;
        self.total_bytes = bytes;
    }

    pub(super) fn insert(&mut self, cell: FinishedCell, ttl: Duration) {
        self.prune_expired(cell.finished_at, ttl);
        if let Some(pos) = self.entries.iter().position(|e| e.cell_id == cell.cell_id)
            && let Some(prev) = self.entries.remove(pos)
        {
            self.total_bytes = self.total_bytes.saturating_sub(prev.approx_bytes);
        }
        let mut owned_count = self
            .entries
            .iter()
            .filter(|e| e.owner == cell.owner)
            .count();
        while owned_count >= MAX_FINISHED_CELLS_PER_PRINCIPAL {
            let Some(pos) = self.entries.iter().position(|e| e.owner == cell.owner) else {
                break;
            };
            if let Some(evicted) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
                owned_count = owned_count.saturating_sub(1);
            }
        }
        while self.entries.len() >= MAX_FINISHED_CELLS_GLOBAL {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }
        while !self.entries.is_empty()
            && self.total_bytes.saturating_add(cell.approx_bytes) > MAX_FINISHED_CELL_BYTES_GLOBAL
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(cell.approx_bytes);
        self.entries.push_back(cell);
    }

    pub(super) fn take_owned(
        &mut self,
        owner: &str,
        cell_id: &str,
        now: tokio::time::Instant,
        ttl: Duration,
    ) -> Option<FinishedCell> {
        self.prune_expired(now, ttl);
        let pos = self
            .entries
            .iter()
            .position(|e| e.cell_id == cell_id && e.owner == owner)?;
        let entry = self.entries.remove(pos)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.approx_bytes);
        Some(entry)
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Default)]
pub(super) struct TaskTracker {
    pub(super) terminated: bool,
    pub(super) ids: Vec<Uuid>,
}

pub(super) struct CachedSpecs {
    pub(super) specs: Arc<Vec<super::schema::ToolSpecEntry>>,
    pub(super) raw_json: Arc<Box<serde_json::value::RawValue>>,
    pub(super) allowed_mask: u64,
}

pub(super) fn scopes_mask(scopes: &[String]) -> u8 {
    let mut mask = 0u8;
    for s in scopes {
        match s.as_str() {
            "*" => return 0x3F,
            "read" => mask |= 1,
            "write" => mask |= 2,
            "exec" => mask |= 4,
            "terminal" => mask |= 8,
            "tasks" => mask |= 16,
            _ => {}
        }
    }
    mask
}

pub(super) fn cell_missing(cell_id: &str) -> Failure {
    Failure::new(
        Code::NotFound,
        format!("Unknown or already closed cell `{cell_id}`"),
        CELL_MISSING_RECOVERY,
    )
}
