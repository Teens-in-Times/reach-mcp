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

pub(super) const MAX_ACTIVE_CELLS_GLOBAL: usize = 48;
pub(super) const MAX_ACTIVE_CELLS_PER_PRINCIPAL: usize = 24;
pub(super) const MAX_CELL_LIFETIME: Duration = Duration::from_secs(600);
pub(super) const MAX_INFLIGHT_TOOLS_GLOBAL: usize = 64;
pub(super) const MAX_INFLIGHT_TOOLS_PER_CELL: usize = 8;
pub(super) const MAX_STORE_BUCKETS_GLOBAL: usize = 16;
pub(super) const MAX_IMAGES_PER_RESPONSE: usize = 8;
pub(crate) const BYTES_PER_TOKEN: usize = 4;
pub(super) const REPLY_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const CELL_MISSING_RECOVERY: &str =
    "Only active yielded cells owned by your principal can be accessed.";

#[derive(Clone, Debug, Default)]
pub struct InnerCallV2Outcome {
    pub op_pascal: Option<&'static str>,
    pub op_call: Option<crate::audit::telemetry_db::TelemetryOpCallInsert>,
    pub shell_saved_bytes: u64,
    pub tip_emitted: Option<crate::audit::telemetry_v2::TipEmitted>,
}

pub struct CancellableRawCall<'a> {
    pub principal: &'a Principal,
    pub name: &'a str,
    pub args_json: &'a str,
    pub cancel: Arc<AtomicBool>,
    pub internal_task_id: Option<Uuid>,
    pub default_cwd: Option<&'a Path>,
    pub live_tail: Option<Arc<LiveTail>>,
    pub cell_id: Option<&'a str>,
}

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
        allow_missing: bool,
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
    fn execute_for_cancellable_raw<'a>(
        &'a self,
        call: CancellableRawCall<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<crate::results::Reply>> + Send + 'a>>;

    fn execute_for_cancellable_raw_v2<'a>(
        &'a self,
        call: CancellableRawCall<'a>,
        _positional: bool,
    ) -> Pin<
        Box<dyn Future<Output = (Result<crate::results::Reply>, InnerCallV2Outcome)> + Send + 'a>,
    > {
        Box::pin(async move {
            (
                self.execute_for_cancellable_raw(call).await,
                InnerCallV2Outcome::default(),
            )
        })
    }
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
    /// Default existing dir.
    #[serde(default, alias = "workdir")]
    pub cwd: Option<PathBuf>,
    /// Yield ms (<=300000).
    #[serde(default, alias = "yield_time_ms", alias = "timeout_ms")]
    pub yield_ms: Option<u64>,
    /// Max tokens.
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitArgs {
    /// Cell (`c_*`) or proc (`p_*`) ID (omit to list).
    #[serde(default, alias = "cell_id", alias = "proc_id", alias = "session_id")]
    pub id: Option<String>,
    /// Wait ms (<=300000).
    #[serde(default, alias = "yield_time_ms", alias = "timeout_ms")]
    pub wait_ms: Option<u64>,
    /// Max tokens.
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
    /// Include closed history.
    #[serde(default)]
    pub include_closed: bool,
    /// `p_*` match: literal, `@exit`, `port:<N>`, `/re/ims`.
    #[serde(default)]
    pub wait_for: Option<String>,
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
    #[serde(default, skip_serializing_if = "crate::util::is_false")]
    pub already_finished: bool,
    #[serde(skip)]
    pub live_tail: Option<LiveTailSnapshot>,
}

impl CellOutput {
    /// Render the concise text header + collected text output, plus separate native image items.
    pub fn render(&self) -> (String, Vec<(String, String)>) {
        self.render_for_dialect(crate::operation::dialect::DialectKind::Canonical)
    }

    /// Dialect-aware variant of [`Self::render`] that interpolates the active `Wait`/`Cancel` handle parameter name.
    pub fn render_for_dialect(
        &self,
        dialect: crate::operation::dialect::DialectKind,
    ) -> (String, Vec<(String, String)>) {
        let overlay = dialect.overlay();
        let wait_id = overlay.outer_param(crate::operation::dialect::OuterToolKind::Wait, "id");
        let cancel_id = overlay.outer_param(crate::operation::dialect::OuterToolKind::Cancel, "id");
        let header = if self.already_finished {
            format!(
                "Cell {} already finished (already_finished: true, status: {:?})",
                self.cell_id, self.status
            )
        } else {
            match self.status {
                CellStatus::Yielded => format!(
                    "Script running with id {}. Call Wait({{ {wait_id}: \"{}\" }}) or Cancel({{ {cancel_id}: \"{}\" }}).",
                    self.cell_id, self.cell_id, self.cell_id
                ),
                CellStatus::Completed => "Script succeeded".to_string(),
                CellStatus::Failed => "Script failed".to_string(),
                CellStatus::Terminated => "Script terminated".to_string(),
            }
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
                common::OutputItem::Audio { .. } | common::OutputItem::ResourceBlob { .. } => {}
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
        !self.already_finished
            && (matches!(self.status, CellStatus::Failed) || self.error.is_some())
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
    pub(super) stage: Arc<super::stage::CellStageTracker>,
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
    pub(super) sync_grace_remaining: Option<Duration>,
    pub(super) reply: oneshot::Sender<CellOutput>,
}

pub(super) struct TerminalState {
    pub(super) status: CellStatus,
    pub(super) error: Option<String>,
    pub(super) at: tokio::time::Instant,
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
