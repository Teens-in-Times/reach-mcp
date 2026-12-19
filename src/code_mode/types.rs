//! Pure DTOs, state types, limits, and host trait for Code Mode.
use crate::{
    audit::Audit,
    auth::Principal,
    code_mode::{CodeMode, common, output},
    error::{Code, Failure, Result},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};
use uuid::Uuid;

pub(super) const MAX_ACTIVE_CELLS_GLOBAL: usize = 16;
pub(super) const MAX_ACTIVE_CELLS_PER_PRINCIPAL: usize = 8;
pub(super) const MAX_CELL_LIFETIME: Duration = Duration::from_secs(600);
pub(super) const TERMINAL_GRACE_TTL: Duration = Duration::from_secs(60);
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
    #[allow(clippy::too_many_arguments)]
    fn execute_for_cancellable_raw<'a>(
        &'a self,
        principal: &'a Principal,
        name: &'a str,
        args_json: &'a str,
        cancel: Arc<AtomicBool>,
        internal_task_id: Option<Uuid>,
        default_cwd: Option<&'a Path>,
        default_shell_wait_secs: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<crate::results::Reply>> + Send + 'a>>;
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InputEntry {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecArgs {
    /// ES module JS.
    pub code: String,
    /// Frozen INPUTS pairs.
    #[serde(default)]
    pub inputs: Vec<InputEntry>,
    /// Default existing working dir.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Wait ms before yield (10000, max 300000).
    #[serde(default)]
    pub yield_time_ms: Option<u64>,
    /// Max tokens (10000).
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaitArgs {
    /// Cell ID.
    pub cell_id: String,
    /// Wait ms (10000, max 300000).
    #[serde(default)]
    pub yield_time_ms: Option<u64>,
    /// Max tokens (10000).
    #[serde(default)]
    pub max_output_tokens: Option<usize>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    Yielded,
    Completed,
    Failed,
    Terminated,
}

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
    pub background_shell_tasks: Vec<(String, bool)>,
}

impl CellOutput {
    /// Render the Codex-style concise text header + collected text output, plus separate native image items.
    pub fn render(&self) -> (String, Vec<(String, String)>) {
        let header = match self.status {
            CellStatus::Yielded => format!(
                "Script running with cell ID {}. Call Wait({{ cell_id }}) or Cancel({{ cell_id }}).",
                self.cell_id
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
            text.push_str("[no output; call text(...) or console.log(...) to emit results]\n");
        }
        if self.truncated {
            text.push_str("[output truncated to token budget]\n");
        }
        if matches!(self.status, CellStatus::Completed | CellStatus::Failed)
            && !self.background_shell_tasks.is_empty()
        {
            if !text.ends_with('\n') {
                text.push('\n');
            }
            for (tid, still_running) in &self.background_shell_tasks {
                let state = if *still_running {
                    "is still running in background"
                } else {
                    "finished in background"
                };
                text.push_str(&format!(
                    "[note: Shell task {tid} {state}; inspect via Tasks({{ task_id: \"{tid}\" }}) or tools.poll({{ task_id: \"{tid}\", tail: true }})]\n"
                ));
            }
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

pub(super) struct CellHandle {
    pub(super) owner: String,
    pub(super) req_tx: tokio_mpsc::UnboundedSender<ActorRequest>,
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
