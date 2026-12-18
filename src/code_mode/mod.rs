//! OpenAI Codex-style Code Mode runtime for Reach (default QuickJS-NG, optional V8 worker).
//!
//! Each `Explore` / `Exec` call runs raw ES module JavaScript in a fresh isolated JS sandbox with:
//! - top-level `await` and concurrent `Promise.all` nested tool calls routed through `Hand`
//! - `store(key, value)` / `load(key)` deterministic-LRU persistence scoped by `credential_id`
//! - `yield_control()` and `yield_time_ms` yielding random `cell_id`s resumed via `Wait`
//! - `exit()` early successful termination, `setTimeout`/`clearTimeout`, `text`/`image`/`content`
//! - `as_settled`/`stream_settled` promise combinators and `ALL_TOOLS` metadata
pub(crate) mod common;
#[cfg(feature = "js-quickjs")]
pub(crate) mod quickjs_runtime;
#[cfg(feature = "js-v8")]
pub(crate) mod runtime;
pub mod schema;
#[cfg(feature = "js-v8")]
mod v8_init;
#[cfg(feature = "js-v8")]
pub mod worker;

use crate::{
    audit::Audit,
    auth::Principal,
    catalog,
    config::JsEngine,
    engine::Hand,
    error::{Code, Failure, Result},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, value::RawValue};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc, oneshot};
use uuid::Uuid;

pub use common::OutputItem;
pub use schema::{
    DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_YIELD_TIME_MS, ToolSpecEntry, parse_exec_source,
    parse_exec_source_with_default, render_exec_incremental_description, render_tool_description,
    render_tool_description_with_env, render_wait_description,
};
#[cfg(feature = "js-v8")]
pub use worker::{WORKER_ARG, run_worker};

const MAX_ACTIVE_CELLS_GLOBAL: usize = 16;
const MAX_ACTIVE_CELLS_PER_PRINCIPAL: usize = 8;
const MAX_CELL_LIFETIME: Duration = Duration::from_secs(600);
const TERMINAL_GRACE_TTL: Duration = Duration::from_secs(60);
const MAX_INFLIGHT_TOOLS_GLOBAL: usize = 32;
const MAX_INFLIGHT_TOOLS_PER_CELL: usize = 8;
const MAX_STORE_BUCKETS_GLOBAL: usize = 16;
const MAX_IMAGES_PER_RESPONSE: usize = 8;
const BYTES_PER_TOKEN: usize = 4;
const REPLY_BACKPRESSURE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CELL_OUTPUT_ITEMS: usize = 10_000;
const MAX_CELL_OUTPUT_TEXT_BYTES: usize = 1024 * 1024;
const CELL_MISSING_RECOVERY: &str =
    "Only active yielded cells owned by your principal can be accessed.";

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
    /// Yield ms (10000, max 300000).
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
    pub items: Vec<OutputItem>,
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
                OutputItem::Text { text: t } => {
                    text.push_str(t);
                    if !t.ends_with('\n') {
                        text.push('\n');
                    }
                }
                OutputItem::Image {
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
            if !has_js_error_prefix(err) {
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

    /// Compact metadata-only projection for MCP `structuredContent` so full text payloads are not
    /// duplicated alongside `content[0].text`.
    pub fn structured_meta(&self) -> CellMeta<'_> {
        let mut text_bytes = 0usize;
        let mut image_count = 0usize;
        let mut pending_implicit_nl = false;
        for item in &self.items {
            match item {
                OutputItem::Text { text } => {
                    if pending_implicit_nl {
                        text_bytes = text_bytes.saturating_add(1);
                    }
                    text_bytes = text_bytes.saturating_add(text.len());
                    pending_implicit_nl = !text.ends_with('\n');
                }
                OutputItem::Image { .. } => image_count += 1,
            }
        }
        CellMeta {
            cell_id: &self.cell_id,
            status: self.status,
            wall_time_ms: self.wall_time_ms,
            truncated: self.truncated,
            text_bytes,
            image_count,
            error: self.error.as_deref(),
        }
    }
}

#[derive(Serialize)]
pub struct CellMeta<'a> {
    pub cell_id: &'a str,
    pub status: CellStatus,
    pub wall_time_ms: u64,
    #[serde(skip_serializing_if = "crate::util::is_false")]
    pub truncated: bool,
    pub text_bytes: usize,
    #[serde(skip_serializing_if = "crate::util::is_zero")]
    pub image_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

fn has_js_error_prefix(err: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Error:",
        "TypeError:",
        "ReferenceError:",
        "SyntaxError:",
        "RangeError:",
        "URIError:",
        "EvalError:",
        "AggregateError:",
    ];
    PREFIXES.iter().any(|p| {
        err.starts_with(p)
            || err == p.trim_end_matches(':')
            || err.starts_with(&format!("{}\n", p.trim_end_matches(':')))
    })
}

enum ActorRequest {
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

struct CellHandle {
    owner: String,
    req_tx: tokio_mpsc::UnboundedSender<ActorRequest>,
}

/// Deterministic LRU bucket for `store()` / `load()`.
#[derive(Default)]
struct StoreBucket {
    entries: HashMap<String, StoredEntry>,
    total_bytes: usize,
    seq: u64,
    last_touched: u64,
}

struct StoredEntry {
    value: common::SharedRawJson,
    bytes: usize,
    seq: u64,
}

enum RuntimeBackend {
    #[cfg(feature = "js-quickjs")]
    QuickJs,
    #[cfg(feature = "js-v8")]
    V8Worker(Arc<worker::WorkerPool>),
    #[cfg(all(test, feature = "js-v8"))]
    V8InProcess,
}

impl RuntimeBackend {
    fn for_engine(engine: JsEngine) -> Self {
        match engine {
            JsEngine::QuickJs => {
                #[cfg(feature = "js-quickjs")]
                {
                    Self::QuickJs
                }
                #[cfg(all(not(feature = "js-quickjs"), feature = "js-v8"))]
                {
                    Self::for_v8_default()
                }
                #[cfg(not(any(feature = "js-quickjs", feature = "js-v8")))]
                {
                    panic!(
                        "At least one of Cargo features `js-quickjs` or `js-v8` must be enabled"
                    );
                }
            }
            JsEngine::V8 => {
                #[cfg(feature = "js-v8")]
                {
                    Self::for_v8_default()
                }
                #[cfg(all(not(feature = "js-v8"), feature = "js-quickjs"))]
                {
                    Self::QuickJs
                }
                #[cfg(not(any(feature = "js-quickjs", feature = "js-v8")))]
                {
                    panic!(
                        "At least one of Cargo features `js-quickjs` or `js-v8` must be enabled"
                    );
                }
            }
        }
    }

    #[cfg(feature = "js-v8")]
    fn for_v8_default() -> Self {
        #[cfg(test)]
        {
            Self::V8InProcess
        }
        #[cfg(not(test))]
        {
            Self::V8Worker(worker::WorkerPool::new(None, 4))
        }
    }

    fn engine(&self) -> JsEngine {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => JsEngine::QuickJs,
            #[cfg(feature = "js-v8")]
            Self::V8Worker(_) => JsEngine::V8,
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => JsEngine::V8,
        }
    }

    fn evict_idle(&self) {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {}
            #[cfg(feature = "js-v8")]
            Self::V8Worker(pool) => pool.evict_idle(),
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => {}
        }
    }

    fn shutdown(&self) {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {}
            #[cfg(feature = "js-v8")]
            Self::V8Worker(pool) => pool.shutdown(),
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => {}
        }
    }

    async fn spawn(
        &self,
        owner: String,
        spec: common::RuntimeSpec,
        enabled_tools_raw: &RawValue,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        event_tx: tokio_mpsc::UnboundedSender<common::RuntimeEvent>,
    ) -> Result<common::RuntimeSender> {
        let _ = (&owner, enabled_tools_raw);
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {
                quickjs_runtime::spawn_runtime(spec, terminated_flag, yield_queued, event_tx)
                    .map_err(|msg| {
                        Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
                    })
            }
            #[cfg(feature = "js-v8")]
            Self::V8Worker(pool) => {
                worker::spawn_worker(
                    pool,
                    owner,
                    spec,
                    enabled_tools_raw,
                    terminated_flag,
                    yield_queued,
                    event_tx,
                )
                .await
            }
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => {
                let (tx, isolate) =
                    runtime::spawn_runtime(spec, terminated_flag, yield_queued, event_tx)
                        .await
                        .map_err(|msg| {
                            Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
                        })?;
                Ok(common::RuntimeSender::V8InProcess { tx, isolate })
            }
        }
    }
}

#[derive(Default)]
struct StoreRegistry {
    /// Keyed by `principal.credential_id` so distinct credentials sharing the same `principal.id`
    /// never cross-contaminate `store()`/`load()`, while a single read-write credential shares
    /// `store()`/`load()` seamlessly between its `Explore` and `Exec` calls.
    buckets: HashMap<String, StoreBucket>,
    global_seq: u64,
}

struct CachedSpecs {
    specs: Arc<Vec<ToolSpecEntry>>,
    raw_json: Arc<Box<RawValue>>,
    allowed_mask: u64,
}

fn scopes_mask(scopes: &[String]) -> u8 {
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

/// Owned by `Hand`; manages active JS cells and per-credential `store()`/`load()` state.
pub struct CodeMode {
    cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    stores: Arc<Mutex<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
    all_specs: Vec<ToolSpecEntry>,
    specs_cache: Mutex<HashMap<(u8, bool), Arc<CachedSpecs>>>,
    backend: RuntimeBackend,
    default_max_output_tokens: usize,
    #[cfg(test)]
    cell_lifetime_override: Mutex<Option<Duration>>,
}

impl Default for CodeMode {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeMode {
    pub fn new() -> Self {
        Self::new_with_engine(JsEngine::default())
    }

    pub fn new_with_engine(engine: JsEngine) -> Self {
        Self::with_backend(RuntimeBackend::for_engine(engine))
    }

    /// Construct a `CodeMode` service backed by an explicit `reach` worker executable path
    /// (useful for integration tests invoking `CARGO_BIN_EXE_reach`).
    #[cfg(feature = "js-v8")]
    pub fn with_worker_exe(exe: PathBuf) -> Self {
        Self::with_backend(RuntimeBackend::V8Worker(worker::WorkerPool::new(
            Some(exe),
            2,
        )))
    }

    #[cfg(not(feature = "js-v8"))]
    pub fn with_worker_exe(_exe: PathBuf) -> Self {
        Self::new_with_engine(JsEngine::QuickJs)
    }

    pub fn engine_name(&self) -> &'static str {
        self.backend.engine().as_str()
    }

    pub fn with_default_max_output_tokens(mut self, tokens: Option<usize>) -> Self {
        if let Some(t) = tokens {
            self.default_max_output_tokens =
                t.clamp(schema::MIN_MAX_OUTPUT_TOKENS, schema::MAX_MAX_OUTPUT_TOKENS);
        }
        self
    }

    pub fn evict_idle(&self) {
        self.backend.evict_idle();
    }

    fn with_backend(backend: RuntimeBackend) -> Self {
        let all_specs = schema::build_specs(&catalog::tools());
        Self {
            cells: Arc::new(Mutex::new(HashMap::new())),
            stores: Arc::new(Mutex::new(StoreRegistry::default())),
            global_tool_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_TOOLS_GLOBAL)),
            all_specs,
            specs_cache: Mutex::new(HashMap::new()),
            backend,
            default_max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            #[cfg(test)]
            cell_lifetime_override: Mutex::new(None),
        }
    }

    fn cached_specs(&self, principal: &Principal, read_only: bool) -> Arc<CachedSpecs> {
        let key = (scopes_mask(&principal.scopes), read_only);
        if let Some(hit) = self
            .specs_cache
            .lock()
            .expect("specs cache")
            .get(&key)
            .cloned()
        {
            return hit;
        }
        let mut list = Vec::with_capacity(self.all_specs.len());
        let mut mask = 0u64;
        for (i, s) in self.all_specs.iter().enumerate() {
            if principal.allows(&s.op_name) && (!read_only || s.read_only) {
                if i < 64 {
                    mask |= 1u64 << i;
                }
                list.push(s.clone());
            }
        }
        let raw = RawValue::from_string(
            serde_json::to_string(&list).expect("serialize enabled_tools specs"),
        )
        .expect("valid specs raw json");
        let entry = Arc::new(CachedSpecs {
            specs: Arc::new(list),
            raw_json: Arc::new(raw),
            allowed_mask: mask,
        });
        self.specs_cache
            .lock()
            .expect("specs cache")
            .insert(key, Arc::clone(&entry));
        entry
    }

    fn op_bit(&self, op_name: &str) -> u64 {
        self.all_specs
            .iter()
            .position(|s| s.op_name == op_name)
            .filter(|&i| i < 64)
            .map_or(0, |i| 1u64 << i)
    }

    #[cfg(test)]
    pub(crate) fn set_cell_lifetime_for_test(&self, lifetime: Duration) {
        *self.cell_lifetime_override.lock().expect("lifetime") = Some(lifetime);
    }

    fn cell_lifetime(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = *self.cell_lifetime_override.lock().expect("lifetime") {
            return d;
        }
        MAX_CELL_LIFETIME
    }

    pub fn active_count(&self) -> usize {
        let mut map = self.cells.lock().expect("code_mode cells");
        map.retain(|_, h| !h.req_tx.is_closed());
        map.len()
    }

    /// Terminate all currently active JS cells and idle warm workers (called on graceful shutdown).
    pub fn shutdown(&self) {
        self.backend.shutdown();
        let handles: Vec<tokio_mpsc::UnboundedSender<ActorRequest>> = {
            let mut map = self.cells.lock().expect("code_mode cells");
            map.drain().map(|(_, h)| h.req_tx).collect()
        };
        for tx in handles {
            let _ = tx.send(ActorRequest::Terminate {
                max_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
                reply: None,
            });
        }
    }

    /// Filter cached tool specs to those permitted by `principal` (and optionally read-only).
    pub fn enabled_specs(&self, principal: &Principal, read_only: bool) -> Vec<ToolSpecEntry> {
        self.all_specs
            .iter()
            .filter(|s| principal.allows(&s.op_name) && (!read_only || s.read_only))
            .cloned()
            .collect()
    }

    /// Start a fresh isolated JS cell and wait up to `yield_time_ms` for output or completion.
    pub async fn execute(
        &self,
        hand: Hand,
        principal: Principal,
        read_only: bool,
        args: ExecArgs,
    ) -> Result<CellOutput> {
        if args.code.len() > common::MAX_INPUT_TOTAL_BYTES {
            return Err(Failure::invalid(format!(
                "`code` exceeds {}-byte limit",
                common::MAX_INPUT_TOTAL_BYTES
            )));
        }
        common::validate_inputs(
            args.inputs
                .iter()
                .map(|e| (e.key.as_str(), e.value.as_str())),
        )
        .map_err(Failure::invalid)?;
        let parsed = schema::parse_exec_source_with_default(
            &args.code,
            args.yield_time_ms,
            args.max_output_tokens,
            self.default_max_output_tokens,
        )
        .map_err(Failure::invalid)?;
        let cell_cwd = match args.cwd {
            Some(c) => {
                // Validate upfront before reserving a cell slot, but retain the raw path so
                // relative `cwd` re-resolves against live `principal.roots` on nested calls.
                let _ = hand
                    .resolve_cwd_checked(
                        Some(c.clone()),
                        None,
                        &principal,
                        !principal.allows("Shell") && !principal.allows("TerminalOpen"),
                    )
                    .await?;
                Some(c)
            }
            None => None,
        };
        let inputs: Vec<(String, String)> =
            args.inputs.into_iter().map(|e| (e.key, e.value)).collect();

        let cached = self.cached_specs(&principal, read_only);
        let specs = Arc::clone(&cached.specs);
        let allowed_mask = cached.allowed_mask;
        let store_key = principal.credential_id.clone();

        // Non-sequential random cell_id prevents cross-credential cell count/ID enumeration.
        let cell_id = format!("cell-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (req_tx, req_rx) = tokio_mpsc::unbounded_channel();
        {
            let mut cells = self.cells.lock().expect("code_mode cells");
            cells.retain(|_, h| !h.req_tx.is_closed());
            if cells.len() >= MAX_ACTIVE_CELLS_GLOBAL {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    format!("Too many active code-mode cells (limit {MAX_ACTIVE_CELLS_GLOBAL})"),
                    "Wait for or Cancel({ cell_id }) an existing cell before starting a new one.",
                ));
            }
            let owned = cells
                .values()
                .filter(|h| h.owner == principal.credential_id)
                .count();
            if owned >= MAX_ACTIVE_CELLS_PER_PRINCIPAL {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    format!(
                        "Too many active code-mode cells for this principal (limit {MAX_ACTIVE_CELLS_PER_PRINCIPAL})"
                    ),
                    "Call Cancel({ cell_id }) on finished or unneeded cells.",
                ));
            }
            cells.insert(
                cell_id.clone(),
                CellHandle {
                    owner: principal.credential_id.clone(),
                    req_tx,
                },
            );
        }

        let initial_store = {
            let mut reg = self.stores.lock().expect("code_mode stores");
            reg.global_seq += 1;
            let gseq = reg.global_seq;
            if let Some(bucket) = reg.buckets.get_mut(&store_key) {
                bucket.last_touched = gseq;
                bucket
                    .entries
                    .iter()
                    .map(|(k, e)| (k.clone(), (Arc::clone(&e.value), e.bytes)))
                    .collect()
            } else {
                HashMap::new()
            }
        };

        let terminated_flag = Arc::new(AtomicBool::new(false));
        let yield_queued = Arc::new(AtomicBool::new(false));
        let (event_tx, event_rx) = tokio_mpsc::unbounded_channel();
        let cmd_tx = match self
            .backend
            .spawn(
                principal.credential_id.clone(),
                common::RuntimeSpec {
                    source: parsed.code,
                    enabled_tools: specs,
                    stored_values: initial_store,
                    inputs,
                },
                cached.raw_json.as_ref(),
                Arc::clone(&terminated_flag),
                Arc::clone(&yield_queued),
                event_tx,
            )
            .await
        {
            Ok(sender) => sender,
            Err(err) => {
                self.cells.lock().expect("code_mode cells").remove(&cell_id);
                return Err(err);
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        let now = tokio::time::Instant::now();
        let initial_observer = PendingObserver {
            deadline: now + Duration::from_millis(parsed.yield_time_ms),
            started: now,
            max_tokens: parsed.max_output_tokens,
            reply: reply_tx,
        };
        let cell_lifetime = self.cell_lifetime();
        tokio::spawn(run_cell_actor(
            cell_id.clone(),
            hand,
            principal,
            read_only,
            cell_cwd,
            store_key,
            allowed_mask,
            cmd_tx,
            terminated_flag,
            yield_queued,
            event_rx,
            req_rx,
            initial_observer,
            cell_lifetime,
            Arc::clone(&self.cells),
            Arc::clone(&self.stores),
            Arc::clone(&self.global_tool_slots),
        ));

        reply_rx.await.map_err(|_| {
            Failure::new(
                Code::Internal,
                format!("Cell `{cell_id}` exited unexpectedly"),
                "Retry the call.",
            )
        })
    }

    fn lookup_owned_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
    ) -> Result<tokio_mpsc::UnboundedSender<ActorRequest>> {
        let missing = || {
            Failure::new(
                Code::NotFound,
                format!("Unknown or already closed cell `{cell_id}`"),
                CELL_MISSING_RECOVERY,
            )
        };
        let mut cells = self.cells.lock().expect("code_mode cells");
        cells.retain(|_, h| !h.req_tx.is_closed());
        let Some(handle) = cells.get(cell_id) else {
            return Err(missing());
        };
        if handle.owner != principal.credential_id {
            return Err(missing());
        }
        Ok(handle.req_tx.clone())
    }

    /// Read-only wait on a yielded cell, strictly verifying principal ownership with a
    /// uniform error hint so callers cannot distinguish missing vs other-principal cell IDs.
    pub async fn wait(&self, principal: &Principal, args: WaitArgs) -> Result<CellOutput> {
        let missing = || {
            Failure::new(
                Code::NotFound,
                format!("Unknown or already closed cell `{}`", args.cell_id),
                CELL_MISSING_RECOVERY,
            )
        };
        let req_tx = self.lookup_owned_cell(principal, &args.cell_id)?;
        let max_tokens = args
            .max_output_tokens
            .unwrap_or(self.default_max_output_tokens)
            .clamp(schema::MIN_MAX_OUTPUT_TOKENS, schema::MAX_MAX_OUTPUT_TOKENS);
        let yield_ms = args
            .yield_time_ms
            .unwrap_or(DEFAULT_YIELD_TIME_MS)
            .clamp(1, schema::MAX_YIELD_TIME_MS);
        let (reply_tx, reply_rx) = oneshot::channel();
        req_tx
            .send(ActorRequest::Observe {
                yield_time: Duration::from_millis(yield_ms),
                max_tokens,
                reply: reply_tx,
            })
            .map_err(|_| missing())?;
        reply_rx.await.map_err(|_| missing())
    }

    /// Terminate an active yielded cell and cancel its pending nested tasks, strictly verifying
    /// principal ownership with a uniform error hint.
    pub async fn cancel_cell(&self, principal: &Principal, cell_id: &str) -> Result<CellOutput> {
        let missing = || {
            Failure::new(
                Code::NotFound,
                format!("Unknown or already closed cell `{cell_id}`"),
                CELL_MISSING_RECOVERY,
            )
        };
        let req_tx = self.lookup_owned_cell(principal, cell_id)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        req_tx
            .send(ActorRequest::Terminate {
                max_tokens: self.default_max_output_tokens,
                reply: Some(reply_tx),
            })
            .map_err(|_| missing())?;
        reply_rx.await.map_err(|_| missing())
    }
}

struct PendingObserver {
    deadline: tokio::time::Instant,
    started: tokio::time::Instant,
    max_tokens: usize,
    reply: oneshot::Sender<CellOutput>,
}

struct TerminalState {
    status: CellStatus,
    error: Option<String>,
    at: tokio::time::Instant,
}

#[derive(Default)]
struct TaskTracker {
    terminated: bool,
    ids: Vec<Uuid>,
}

struct ByteReservation {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

fn try_reserve_bytes(
    counter: &Arc<AtomicUsize>,
    bytes: usize,
    limit: usize,
) -> Option<ByteReservation> {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            cur.checked_add(bytes).filter(|&next| next <= limit)
        })
        .ok()
        .map(|_| ByteReservation {
            counter: Arc::clone(counter),
            bytes,
        })
}

fn record_audit_sync(audit: &Audit, principal: &Principal, op: &str, started: Instant, ok: bool) {
    audit.try_record(principal, op, started, ok);
}

struct AuditGuard {
    audit: Arc<Audit>,
    principal: Option<Principal>,
    op: String,
    started: Instant,
}

impl AuditGuard {
    fn new(audit: Arc<Audit>, principal: Principal, op: String, started: Instant) -> Self {
        Self {
            audit,
            principal: Some(principal),
            op,
            started,
        }
    }

    fn finish(mut self, ok: bool) {
        if let Some(p) = self.principal.take() {
            record_audit_sync(&self.audit, &p, &self.op, self.started, ok);
        }
    }
}

impl Drop for AuditGuard {
    fn drop(&mut self) {
        if let Some(p) = self.principal.take() {
            record_audit_sync(&self.audit, &p, &self.op, self.started, false);
        }
    }
}

/// Ensures the JS runtime and any tracked in-flight/queued tasks are always terminated/cancelled
/// even if `run_cell_actor` is cancelled or panics.
struct ActorDropGuard {
    cell_id: String,
    owner: String,
    hand: Hand,
    terminated_flag: Arc<AtomicBool>,
    tools_cancelled: Arc<AtomicBool>,
    cmd_tx: common::RuntimeSender,
    active_tasks: Arc<Mutex<TaskTracker>>,
    cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    completed_cleanly: AtomicBool,
}

impl ActorDropGuard {
    fn cancel_active_tasks(&self) {
        self.tools_cancelled.store(true, Ordering::SeqCst);
        let task_ids = {
            let mut st = self.active_tasks.lock().expect("active tasks");
            st.terminated = true;
            std::mem::take(&mut st.ids)
        };
        for tid in task_ids {
            if let Ok(task) = self.hand.jobs.get_owned(&self.owner, tid) {
                // `jobs.cancel` stops running/queued Shell tasks and queued file mutations, while
                // refusing to interrupt an already-running file commit (preserving atomicity).
                let _ = self.hand.jobs.cancel(&task);
            }
        }
    }

    fn finish_cleanly(&self) {
        self.completed_cleanly.store(true, Ordering::Release);
        self.cancel_active_tasks();
    }

    fn stop_runtime_and_tasks(&self) {
        if !self.completed_cleanly.load(Ordering::Acquire) {
            self.terminated_flag.store(true, Ordering::SeqCst);
            self.cmd_tx.terminate();
        }
        self.cancel_active_tasks();
    }
}

impl Drop for ActorDropGuard {
    fn drop(&mut self) {
        self.stop_runtime_and_tasks();
        self.cells
            .lock()
            .expect("code_mode cells")
            .remove(&self.cell_id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cell_actor(
    cell_id: String,
    hand: Hand,
    initial_principal: Principal,
    read_only: bool,
    cell_cwd: Option<PathBuf>,
    store_key: String,
    allowed_mask: u64,
    cmd_tx: common::RuntimeSender,
    terminated_flag: Arc<AtomicBool>,
    yield_queued: Arc<AtomicBool>,
    mut event_rx: tokio_mpsc::UnboundedReceiver<common::RuntimeEvent>,
    mut req_rx: tokio_mpsc::UnboundedReceiver<ActorRequest>,
    initial_observer: PendingObserver,
    cell_lifetime: Duration,
    cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    stores: Arc<Mutex<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
) {
    let active_tasks: Arc<Mutex<TaskTracker>> = Arc::new(Mutex::new(TaskTracker::default()));
    let tools_cancelled = Arc::new(AtomicBool::new(false));
    let guard = ActorDropGuard {
        cell_id: cell_id.clone(),
        owner: initial_principal.id.clone(),
        hand: hand.clone(),
        terminated_flag: Arc::clone(&terminated_flag),
        tools_cancelled: Arc::clone(&tools_cancelled),
        cmd_tx: cmd_tx.clone(),
        active_tasks: Arc::clone(&active_tasks),
        cells: Arc::clone(&cells),
        completed_cleanly: AtomicBool::new(false),
    };

    let cell_tool_slots = Arc::new(Semaphore::new(MAX_INFLIGHT_TOOLS_PER_CELL));
    let pending_input_bytes = Arc::new(AtomicUsize::new(0));
    let reply_budget_kib = common::MAX_PENDING_HOST_BYTES_PER_CELL.div_ceil(1024);
    let reply_sem = Arc::new(Semaphore::new(reply_budget_kib));
    let inflight_reply_kib: Arc<Mutex<HashMap<String, usize>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let running_shell_tasks: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let mut buffer: VecDeque<OutputItem> = VecDeque::new();
    let mut emitted_items_total = 0usize;
    let mut emitted_text_total = 0usize;
    let mut emitted_images_total = 0usize;
    let mut emitted_image_bytes_total = 0usize;
    let mut cell_capped = false;
    let mut observer: Option<PendingObserver> = Some(initial_observer);
    let mut terminal: Option<TerminalState> = None;
    let mut yield_pending = false;
    let mut cell_id_delivered = false;
    let mut tool_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let hard_deadline = tokio::time::Instant::now() + cell_lifetime;

    let abort_tools = |tasks: &mut Vec<tokio::task::JoinHandle<()>>| {
        for t in tasks.drain(..) {
            t.abort();
        }
    };

    let mut armed_wake = observer
        .as_ref()
        .map(|o| o.deadline.min(hard_deadline))
        .unwrap_or(hard_deadline);
    let sleep = tokio::time::sleep_until(armed_wake);
    tokio::pin!(sleep);
    let mut sleep_elapsed = false;

    loop {
        // 1. Always deliver an already-reached terminal state to an attached observer first.
        if let Some(ref term) = terminal
            && let Some(obs) = observer.take()
        {
            if obs.reply.is_closed() {
                if !cell_id_delivered {
                    break;
                }
            } else {
                let (items, truncated) = drain_budgeted(&mut buffer, obs.max_tokens, cell_capped);
                let bg = if matches!(term.status, CellStatus::Completed | CellStatus::Failed) {
                    collect_background_shells(&hand, &initial_principal.id, &running_shell_tasks)
                } else {
                    Vec::new()
                };
                match obs.reply.send(CellOutput {
                    cell_id: cell_id.clone(),
                    status: term.status,
                    wall_time_ms: obs.started.elapsed().as_millis() as u64,
                    items,
                    error: term.error.clone(),
                    truncated,
                    background_shell_tasks: bg,
                }) {
                    Ok(()) => break,
                    Err(unsent) => {
                        if !cell_id_delivered {
                            break;
                        }
                        for item in unsent.items.into_iter().rev() {
                            buffer.push_front(item);
                        }
                    }
                }
            }
        }

        // 2. Check hard lifetime / terminal grace TTL BEFORE flushing `yield_pending` so a cell
        //    at its deadline returns `Terminated` (+ error) instead of `Yielded` + `NotFound`.
        let now = tokio::time::Instant::now();
        let effective_deadline = terminal
            .as_ref()
            .map(|t| (t.at + TERMINAL_GRACE_TTL).min(hard_deadline))
            .unwrap_or(hard_deadline);
        if now >= effective_deadline {
            abort_tools(&mut tool_tasks);
            guard.stop_runtime_and_tasks();
            if terminal.is_none() {
                cancel_background_shells(&hand, &initial_principal.id, &running_shell_tasks);
            }
            if let Some(obs) = observer.take() {
                let (items, truncated) = drain_budgeted(&mut buffer, obs.max_tokens, cell_capped);
                let _ = obs.reply.send(CellOutput {
                    cell_id: cell_id.clone(),
                    status: CellStatus::Terminated,
                    wall_time_ms: obs.started.elapsed().as_millis() as u64,
                    items,
                    error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                    truncated,
                    background_shell_tasks: Vec::new(),
                });
            }
            break;
        }

        // 3. Flush observer if `yield_control()` was requested while observing.
        if yield_pending && let Some(obs) = observer.take() {
            yield_pending = false;
            if obs.reply.is_closed() {
                if !cell_id_delivered {
                    abort_tools(&mut tool_tasks);
                    break;
                }
            } else {
                let (items, truncated) = drain_budgeted(&mut buffer, obs.max_tokens, cell_capped);
                match obs.reply.send(CellOutput {
                    cell_id: cell_id.clone(),
                    status: CellStatus::Yielded,
                    wall_time_ms: obs.started.elapsed().as_millis() as u64,
                    items,
                    error: None,
                    truncated,
                    background_shell_tasks: Vec::new(),
                }) {
                    Ok(()) => {
                        cell_id_delivered = true;
                    }
                    Err(unsent) => {
                        if !cell_id_delivered {
                            // Caller disconnected before ever receiving `cell_id`; do not leak quota.
                            abort_tools(&mut tool_tasks);
                            break;
                        }
                        for item in unsent.items.into_iter().rev() {
                            buffer.push_front(item);
                        }
                    }
                }
            }
        }

        let next_wake = observer
            .as_ref()
            .map(|o| o.deadline.min(effective_deadline))
            .unwrap_or(effective_deadline);
        if next_wake != armed_wake {
            armed_wake = next_wake;
            sleep.as_mut().reset(armed_wake);
            sleep_elapsed = false;
        }

        tokio::select! {
            biased;
            event = event_rx.recv(), if terminal.is_none() => {
                match event {
                    Some(common::RuntimeEvent::Output(item)) => {
                        if emitted_items_total >= MAX_CELL_OUTPUT_ITEMS {
                            cell_capped = true;
                            continue;
                        }
                        match &item {
                            OutputItem::Text { text } => {
                                if emitted_text_total.saturating_add(text.len())
                                    > MAX_CELL_OUTPUT_TEXT_BYTES
                                {
                                    cell_capped = true;
                                    continue;
                                }
                                emitted_text_total += text.len();
                            }
                            OutputItem::Image { data, .. } => {
                                if emitted_images_total >= common::MAX_CELL_IMAGES
                                    || emitted_image_bytes_total.saturating_add(data.len())
                                        > common::MAX_CELL_IMAGE_B64_BYTES
                                {
                                    cell_capped = true;
                                    continue;
                                }
                                emitted_images_total += 1;
                                emitted_image_bytes_total += data.len();
                            }
                        }
                        emitted_items_total += 1;
                        buffer.push_back(item);
                    }
                    Some(common::RuntimeEvent::OutputTruncated) => {
                        cell_capped = true;
                    }
                    Some(common::RuntimeEvent::YieldRequested) => {
                        yield_queued.store(false, Ordering::Release);
                        // Ignore stale yield requests when nobody is currently observing.
                        if observer.is_some() {
                            yield_pending = true;
                        }
                    }
                    Some(common::RuntimeEvent::ToolAck { id }) => {
                        if let Some(kib) = inflight_reply_kib
                            .lock()
                            .expect("inflight replies")
                            .remove(&id)
                        {
                            reply_sem.add_permits(kib);
                        }
                    }
                    Some(common::RuntimeEvent::ToolCall {
                        id,
                        op_name,
                        input,
                        input_bytes,
                    }) => {
                        let started = Instant::now();
                        let audit_op = format!("code:{op_name}");
                        let bit = hand.code_mode.op_bit(&op_name);
                        if bit == 0 || (allowed_mask & bit) == 0 {
                            record_audit_sync(
                                &hand.audit,
                                &initial_principal,
                                &audit_op,
                                started,
                                false,
                            );
                            cmd_tx.send_error_nonblocking(
                                id,
                                format!("Operation `{op_name}` is not permitted in this cell"),
                                Some("permission_denied".to_string()),
                                Some("Inspect your token scopes or `ALL_TOOLS`.".to_string()),
                            );
                            continue;
                        }
                        let Some(input_reservation) = try_reserve_bytes(
                            &pending_input_bytes,
                            input_bytes.max(1),
                            common::MAX_PENDING_HOST_BYTES_PER_CELL,
                        ) else {
                            drop(input);
                            record_audit_sync(
                                &hand.audit,
                                &initial_principal,
                                &audit_op,
                                started,
                                false,
                            );
                            cmd_tx.send_error_nonblocking(
                                id,
                                format!(
                                    "Pending nested tool input buffer exceeded ({} bytes); await existing calls first",
                                    common::MAX_PENDING_HOST_BYTES_PER_CELL
                                ),
                                Some("capacity_exceeded".to_string()),
                                Some("Await existing nested tool calls before queuing more.".to_string()),
                            );
                            continue;
                        };
                        let h = hand.clone();
                        let fallback_principal = initial_principal.clone();
                        let cred_id = initial_principal.credential_id.clone();
                        let tx = cmd_tx.clone();
                        let cell_sem = Arc::clone(&cell_tool_slots);
                        let global_sem = Arc::clone(&global_tool_slots);
                        let reply_slots = Arc::clone(&reply_sem);
                        let inflight_replies = Arc::clone(&inflight_reply_kib);
                        let tasks = Arc::clone(&active_tasks);
                        let cancelled = Arc::clone(&tools_cancelled);
                        let default_cwd = cell_cwd.clone();
                        let obs_deadline = if op_name == "Shell" {
                            observer.as_ref().map(|obs| obs.deadline)
                        } else {
                            None
                        };
                        let bg_shells = Arc::clone(&running_shell_tasks);
                        let is_durable_task = matches!(
                            op_name.as_str(),
                            "Shell" | "Edit" | "Write" | "ApplyPatch" | "Delete" | "Rename" | "Recover"
                        );
                        tool_tasks.retain(|t| !t.is_finished());
                        tool_tasks.push(tokio::spawn(async move {
                            let _input_res = input_reservation;
                            // Re-validate credential on every nested call so revocation & live root updates apply immediately.
                            let refreshed = match h.auth_cache.load().await {
                                Ok(store) => store.refresh_principal(&cred_id),
                                Err(_) => None,
                            };
                            let Some(p) = refreshed else {
                                AuditGuard::new(h.audit.clone(), fallback_principal, audit_op, started)
                                    .finish(false);
                                let _ = tx
                                    .send_error(
                                        id,
                                        "Credential revoked or expired".to_string(),
                                        Some("permission_denied".to_string()),
                                        None,
                                    )
                                    .await;
                                return;
                            };
                            if !p.allows(&op_name)
                                || (read_only && !h.code_mode.is_read_only_op(&op_name))
                            {
                                AuditGuard::new(h.audit.clone(), p, audit_op, started)
                                    .finish(false);
                                let _ = tx
                                    .send_error(
                                        id,
                                        format!("Operation `{op_name}` is not permitted"),
                                        Some("permission_denied".to_string()),
                                        None,
                                    )
                                    .await;
                                return;
                            }
                            let audit_guard =
                                AuditGuard::new(h.audit.clone(), p.clone(), audit_op, started);
                            // Acquire per-cell permit BEFORE global permit so one cell can hold at
                            // most `MAX_INFLIGHT_TOOLS_PER_CELL` (8) of the 32 global slots.
                            let Ok(_c_permit) = cell_sem.acquire_owned().await else { return; };
                            let Ok(_g_permit) = global_sem.acquire_owned().await else { return; };
                            if cancelled.load(Ordering::Acquire) {
                                return;
                            }
                            let default_shell_wait_secs = obs_deadline.map(|deadline| {
                                deadline
                                    .saturating_duration_since(tokio::time::Instant::now())
                                    .saturating_sub(Duration::from_millis(500))
                                    .as_secs()
                                    .clamp(1, 300)
                            });

                            // Track in-flight/queued durable tasks without mutating `input["operation_id"]`,
                            // so calls lacking an explicit `operation_id` stay ephemeral (`caller_id = false`)
                            // and are reclaimed after expiry instead of consuming permanent ledger tombstones.
                            let (tracked_task_id, internal_task_id) = if is_durable_task {
                                #[derive(Deserialize)]
                                struct OpIdOnly<'a> {
                                    #[serde(default)]
                                    operation_id: Option<&'a str>,
                                }
                                let raw_str = input.get();
                                let explicit = if raw_str.contains("\"operation_id\"") {
                                    serde_json::from_str::<OpIdOnly<'_>>(raw_str)
                                        .ok()
                                        .and_then(|o| o.operation_id)
                                        .and_then(|s| Uuid::parse_str(s).ok())
                                } else {
                                    None
                                };
                                let (tid, synth) = match explicit {
                                    Some(id) => (id, None),
                                    None => {
                                        let id = Uuid::new_v4();
                                        (id, Some(id))
                                    }
                                };
                                {
                                    let mut st = tasks.lock().expect("active tasks");
                                    if st.terminated {
                                        return;
                                    }
                                    st.ids.push(tid);
                                }
                                (Some(tid), synth)
                            } else {
                                (None, None)
                            };

                            let res = h
                                .execute_for_cancellable_raw(
                                    &p,
                                    &op_name,
                                    input.get(),
                                    cancelled,
                                    internal_task_id,
                                    default_cwd.as_deref(),
                                    default_shell_wait_secs,
                                )
                                .await;
                            drop(_input_res);
                            if let Some(tid) = tracked_task_id {
                                tasks
                                    .lock()
                                    .expect("active tasks")
                                    .ids
                                    .retain(|x| *x != tid);
                            }

                            let audit_ok = match &res {
                                Ok(reply) => !reply.execution_failed(),
                                Err(_) => false,
                            };
                            audit_guard.finish(audit_ok);

                            match res {
                                Ok(reply) if reply.execution_failed() => {
                                    update_running_shell_tasks(&bg_shells, &reply);
                                    let (code, mut recovery) = reply_failure_meta(&reply);
                                    if code.as_deref() == Some("invalid_arguments")
                                        && let Some(sig) = h.code_mode.ts_signature_for_op(&op_name)
                                    {
                                        let sig_hint = format!("Signature: tools.{sig}");
                                        recovery = Some(match recovery {
                                            Some(r) => format!("{r} {sig_hint}"),
                                            None => sig_hint,
                                        });
                                    }
                                    let _ = tx
                                        .send_error(id, crate::format::reply(&reply), code, recovery)
                                        .await;
                                }
                                Ok(reply) => {
                                    update_running_shell_tasks(&bg_shells, &reply);
                                    let encoded_json = if reply.images().is_empty() {
                                        serde_json::to_string(&reply)
                                    } else {
                                        serde_json::to_value(&reply).and_then(|mut value| {
                                            inject_reply_images(&reply, &mut value);
                                            serde_json::to_string(&value)
                                        })
                                    };
                                    match encoded_json {
                                        Ok(json_str) => {
                                            let reply_bytes = json_str.len();
                                            if reply_bytes > common::MAX_TOOL_REPLY_BYTES {
                                                let _ = tx
                                                    .send_error(
                                                        id,
                                                        format!(
                                                            "Tool reply exceeds {}-byte Code Mode budget; narrow the request or read fewer/smaller images.",
                                                            common::MAX_TOOL_REPLY_BYTES
                                                        ),
                                                        Some("capacity_exceeded".to_string()),
                                                        None,
                                                    )
                                                    .await;
                                                return;
                                            }
                                            let raw_val = match RawValue::from_string(json_str) {
                                                Ok(v) => v,
                                                Err(err) => {
                                                    let _ = tx
                                                        .send_error(
                                                            id,
                                                            format!("Failed to serialize tool reply: {err}"),
                                                            Some("internal".to_string()),
                                                            None,
                                                        )
                                                        .await;
                                                    return;
                                                }
                                            };
                                            let kib =
                                                reply_bytes.div_ceil(1024).clamp(1, reply_budget_kib);
                                            match tokio::time::timeout(
                                                REPLY_BACKPRESSURE_TIMEOUT,
                                                reply_slots.acquire_many(kib as u32),
                                            )
                                            .await
                                            {
                                                Ok(Ok(permit)) => {
                                                    inflight_replies
                                                        .lock()
                                                        .expect("inflight replies")
                                                        .insert(id.clone(), kib);
                                                    permit.forget();
                                                    if !tx.send_response(id.clone(), raw_val).await
                                                        && let Some(n) = inflight_replies
                                                            .lock()
                                                            .expect("inflight replies")
                                                            .remove(&id)
                                                    {
                                                        reply_slots.add_permits(n);
                                                    }
                                                }
                                                Ok(Err(_)) => {}
                                                Err(_) => {
                                                    drop(raw_val);
                                                    let _ = tx
                                                        .send_error(
                                                            id,
                                                            "Pending tool reply buffer is full; await previous calls without blocking the event loop.".to_string(),
                                                            Some("capacity_exceeded".to_string()),
                                                            None,
                                                        )
                                                        .await;
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            let _ = tx
                                                .send_error(
                                                    id,
                                                    format!("Failed to serialize tool reply: {err}"),
                                                    Some("internal".to_string()),
                                                    None,
                                                )
                                                .await;
                                        }
                                    }
                                }
                                Err(mut err) => {
                                    if err.code == Code::InvalidArguments
                                        && let Some(sig) = h.code_mode.ts_signature_for_op(&op_name)
                                    {
                                        if !err.recovery.is_empty() {
                                            err.recovery.push(' ');
                                        }
                                        err.recovery.push_str("Signature: tools.");
                                        err.recovery.push_str(sig);
                                    }
                                    let code = serde_json::to_value(err.code)
                                        .ok()
                                        .and_then(|v| v.as_str().map(str::to_owned));
                                    let recovery = (!err.recovery.is_empty()).then(|| err.recovery.clone());
                                    let _ = tx
                                        .send_error(id, crate::format::failure(&err), code, recovery)
                                        .await;
                                }
                            }
                        }));
                    }
                    Some(common::RuntimeEvent::Result { stored_writes, error_text }) => {
                        if !stored_writes.is_empty() {
                            let still_valid = match hand.auth_cache.load().await {
                                Ok(store) => store
                                    .refresh_principal(&initial_principal.credential_id)
                                    .is_some(),
                                Err(_) => false,
                            };
                            if still_valid {
                                merge_store(&stores, &store_key, stored_writes);
                            }
                        }
                        abort_tools(&mut tool_tasks);
                        if error_text.is_none() {
                            guard.finish_cleanly();
                        } else {
                            guard.stop_runtime_and_tasks();
                        }
                        terminal = Some(TerminalState {
                            status: if error_text.is_some() { CellStatus::Failed } else { CellStatus::Completed },
                            error: error_text,
                            at: tokio::time::Instant::now(),
                        });
                    }
                    Some(common::RuntimeEvent::ThreadPanicked) => {
                        abort_tools(&mut tool_tasks);
                        guard.stop_runtime_and_tasks();
                        terminal = Some(TerminalState {
                            status: CellStatus::Failed,
                            error: Some("JS runtime worker thread panicked".to_string()),
                            at: tokio::time::Instant::now(),
                        });
                    }
                    Some(common::RuntimeEvent::WorkerFailed(msg)) => {
                        abort_tools(&mut tool_tasks);
                        guard.stop_runtime_and_tasks();
                        terminal = Some(TerminalState {
                            status: CellStatus::Failed,
                            error: Some(msg),
                            at: tokio::time::Instant::now(),
                        });
                    }
                    None => {
                        abort_tools(&mut tool_tasks);
                        guard.stop_runtime_and_tasks();
                        terminal = Some(TerminalState {
                            status: CellStatus::Failed,
                            error: Some("JS runtime ended without returning a result".to_string()),
                            at: tokio::time::Instant::now(),
                        });
                    }
                }
            }
            req = req_rx.recv() => {
                match req {
                    Some(ActorRequest::Observe { yield_time, max_tokens, reply }) => {
                        let started = tokio::time::Instant::now();
                        if let Some(ref term) = terminal {
                            if !reply.is_closed() {
                                let (items, truncated) =
                                    drain_budgeted(&mut buffer, max_tokens, cell_capped);
                                let bg = if matches!(
                                    term.status,
                                    CellStatus::Completed | CellStatus::Failed
                                ) {
                                    collect_background_shells(
                                        &hand,
                                        &initial_principal.id,
                                        &running_shell_tasks,
                                    )
                                } else {
                                    Vec::new()
                                };
                                match reply.send(CellOutput {
                                    cell_id: cell_id.clone(),
                                    status: term.status,
                                    wall_time_ms: 0,
                                    items,
                                    error: term.error.clone(),
                                    truncated,
                                    background_shell_tasks: bg,
                                }) {
                                    Ok(()) => break,
                                    Err(unsent) => {
                                        for item in unsent.items.into_iter().rev() {
                                            buffer.push_front(item);
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if let Some(prev) = observer.take()
                            && !prev.reply.is_closed()
                        {
                            let (items, truncated) =
                                drain_budgeted(&mut buffer, prev.max_tokens, cell_capped);
                            if let Err(unsent) = prev.reply.send(CellOutput {
                                cell_id: cell_id.clone(),
                                status: CellStatus::Yielded,
                                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                                items,
                                error: None,
                                truncated,
                                background_shell_tasks: Vec::new(),
                            }) {
                                for item in unsent.items.into_iter().rev() {
                                    buffer.push_front(item);
                                }
                            }
                        }
                        yield_pending = false;
                        observer = Some(PendingObserver {
                            deadline: started + yield_time,
                            started,
                            max_tokens,
                            reply,
                        });
                    }
                    Some(ActorRequest::Terminate { max_tokens, reply }) => {
                        abort_tools(&mut tool_tasks);
                        guard.stop_runtime_and_tasks();
                        if terminal.is_none() {
                            cancel_background_shells(
                                &hand,
                                &initial_principal.id,
                                &running_shell_tasks,
                            );
                        }
                        let (status, error) = match &terminal {
                            Some(term) => (term.status, term.error.clone()),
                            None => (CellStatus::Terminated, None),
                        };
                        if let Some(prev) = observer.take() {
                            let _ = prev.reply.send(CellOutput {
                                cell_id: cell_id.clone(),
                                status,
                                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                                items: Vec::new(),
                                error: error.clone(),
                                truncated: false,
                                background_shell_tasks: Vec::new(),
                            });
                        }
                        if let Some(reply) = reply {
                            let (items, truncated) =
                                drain_budgeted(&mut buffer, max_tokens, cell_capped);
                            let bg = if matches!(
                                status,
                                CellStatus::Completed | CellStatus::Failed
                            ) {
                                collect_background_shells(
                                    &hand,
                                    &initial_principal.id,
                                    &running_shell_tasks,
                                )
                            } else {
                                Vec::new()
                            };
                            let _ = reply.send(CellOutput {
                                cell_id: cell_id.clone(),
                                status,
                                wall_time_ms: 0,
                                items,
                                error,
                                truncated,
                                background_shell_tasks: bg,
                            });
                        }
                        break;
                    }
                    None => {
                        abort_tools(&mut tool_tasks);
                        break;
                    }
                }
            }
            () = async {
                if let Some(obs) = observer.as_mut() {
                    obs.reply.closed().await;
                }
            }, if observer.is_some() => {
                observer = None;
                if !cell_id_delivered {
                    // Initial caller disconnected before ever receiving `cell_id`; do not leak quota.
                    abort_tools(&mut tool_tasks);
                    break;
                }
            }
            () = &mut sleep, if !sleep_elapsed => {
                sleep_elapsed = true;
                // If the hard lifetime or grace TTL fired, let the top of the loop emit
                // `Terminated` (+ error) rather than falsely returning `Yielded`.
                if tokio::time::Instant::now() >= effective_deadline {
                    continue;
                }
                if let Some(obs) = observer.take() {
                    yield_pending = false;
                    if obs.reply.is_closed() {
                        if !cell_id_delivered {
                            abort_tools(&mut tool_tasks);
                            break;
                        }
                    } else {
                        let (items, truncated) =
                            drain_budgeted(&mut buffer, obs.max_tokens, cell_capped);
                        match obs.reply.send(CellOutput {
                            cell_id: cell_id.clone(),
                            status: CellStatus::Yielded,
                            wall_time_ms: obs.started.elapsed().as_millis() as u64,
                            items,
                            error: None,
                            truncated,
                            background_shell_tasks: Vec::new(),
                        }) {
                            Ok(()) => {
                                cell_id_delivered = true;
                            }
                            Err(unsent) => {
                                if !cell_id_delivered {
                                    abort_tools(&mut tool_tasks);
                                    break;
                                }
                                for item in unsent.items.into_iter().rev() {
                                    buffer.push_front(item);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    req_rx.close();
    drop(guard);
}

impl CodeMode {
    fn is_read_only_op(&self, op_name: &str) -> bool {
        self.all_specs
            .iter()
            .find(|s| s.op_name == op_name)
            .is_some_and(|s| s.read_only)
    }

    fn ts_signature_for_op(&self, op_name: &str) -> Option<&str> {
        self.all_specs
            .iter()
            .find(|s| s.op_name == op_name)
            .map(|s| {
                if !s.full_ts_signature.is_empty() {
                    s.full_ts_signature.as_str()
                } else {
                    s.ts_signature.as_str()
                }
            })
    }
}

fn collect_background_shells(
    hand: &Hand,
    owner: &str,
    running: &Mutex<Vec<String>>,
) -> Vec<(String, bool)> {
    let ids = running.lock().expect("running shell tasks").clone();
    ids.into_iter()
        .map(|tid_str| {
            let still_running = Uuid::parse_str(&tid_str)
                .ok()
                .and_then(|tid| hand.jobs.get_owned(owner, tid).ok())
                .is_some_and(|task| !task.record.lock().expect("task").phase.is_terminal());
            (tid_str, still_running)
        })
        .collect()
}

fn cancel_background_shells(hand: &Hand, owner: &str, running: &Mutex<Vec<String>>) {
    let ids = std::mem::take(&mut *running.lock().expect("running shell tasks"));
    for tid_str in ids {
        if let Ok(tid) = Uuid::parse_str(&tid_str)
            && let Ok(task) = hand.jobs.get_owned(owner, tid)
        {
            let _ = hand.jobs.cancel(&task);
        }
    }
}

fn update_running_shell_tasks(running: &Mutex<Vec<String>>, reply: &crate::operation::Reply) {
    match reply {
        crate::operation::Reply::Shell(shell_reply) => {
            let report = &shell_reply.0;
            let tid = report.task_id.to_string();
            let mut list = running.lock().expect("running shell tasks");
            if !report.phase.is_terminal() {
                if !list.contains(&tid) {
                    list.push(tid);
                }
            } else {
                list.retain(|x| x != &tid);
            }
        }
        crate::operation::Reply::Poll(poll) => {
            if poll.task.phase.is_terminal() {
                let tid = poll.task.task_id.to_string();
                running
                    .lock()
                    .expect("running shell tasks")
                    .retain(|x| x != &tid);
            }
        }
        crate::operation::Reply::Cancel(cancel_reply) => {
            let report = &cancel_reply.0;
            if report.phase.is_terminal() {
                let tid = report.task_id.to_string();
                running
                    .lock()
                    .expect("running shell tasks")
                    .retain(|x| x != &tid);
            }
        }
        crate::operation::Reply::Tasks(crate::results::TasksReply::Task(report)) => {
            if report.phase.is_terminal() {
                let tid = report.task_id.to_string();
                running
                    .lock()
                    .expect("running shell tasks")
                    .retain(|x| x != &tid);
            }
        }
        crate::operation::Reply::Tasks(crate::results::TasksReply::List(list_reply)) => {
            let mut list = running.lock().expect("running shell tasks");
            if list.is_empty() {
                return;
            }
            for s in &list_reply.tasks {
                if !matches!(
                    s.status,
                    crate::jobs::State::Queued | crate::jobs::State::Running
                ) {
                    let tid = s.task_id.to_string();
                    list.retain(|x| x != &tid);
                }
            }
        }
        _ => {}
    }
}

fn inject_image_fields(
    obj: &mut serde_json::Map<String, JsonValue>,
    img: &crate::image::Image,
    count: &mut usize,
    total_b64_bytes: &mut usize,
    budget_bytes: usize,
) {
    let charge = img.data.len().saturating_add(64);
    if *count >= common::MAX_CELL_IMAGES || total_b64_bytes.saturating_add(charge) > budget_bytes {
        obj.insert("data_omitted".into(), JsonValue::Bool(true));
        return;
    }
    *count += 1;
    *total_b64_bytes += charge;
    obj.insert("data".into(), JsonValue::String(img.data.clone()));
}

fn reply_failure_meta(reply: &crate::operation::Reply) -> (Option<String>, Option<String>) {
    let extract_failure = |f: &Failure| {
        let code = serde_json::to_value(f.code)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned));
        let recovery = (!f.recovery.is_empty()).then(|| f.recovery.clone());
        (code, recovery)
    };
    let from_report = |r: &crate::jobs::Report| match &r.phase {
        crate::jobs::Phase::Failed { error, .. }
        | crate::jobs::Phase::Interrupted { error }
        | crate::jobs::Phase::Unknown { error, .. } => extract_failure(error),
        crate::jobs::Phase::TimedOut { .. } => (Some("timed_out".to_string()), None),
        crate::jobs::Phase::Cancelled { .. } => (Some("cancelled".to_string()), None),
        _ => (None, None),
    };
    let from_mutation = |m: &crate::results::MutationReply| match m {
        crate::results::MutationReply::Preview(rec) => rec
            .error
            .as_ref()
            .or_else(|| rec.files.iter().find_map(|f| f.error.as_ref()))
            .map(extract_failure)
            .unwrap_or((None, None)),
        crate::results::MutationReply::Task(r) => from_report(r),
    };
    match reply {
        crate::operation::Reply::Write(m)
        | crate::operation::Reply::Edit(m)
        | crate::operation::Reply::ApplyPatch(m)
        | crate::operation::Reply::Delete(m)
        | crate::operation::Reply::Rename(m)
        | crate::operation::Reply::Recover(crate::results::RecoveryReply::Mutation(m)) => {
            from_mutation(m)
        }
        crate::operation::Reply::Shell(s) => from_report(&s.0),
        crate::operation::Reply::Cancel(r) => from_report(&r.0),
        crate::operation::Reply::TerminalOpen(r) | crate::operation::Reply::TerminalClose(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if r.state == crate::terminal::State::Interrupted {
                (Some("interrupted".to_string()), None)
            } else {
                (None, None)
            }
        }
        crate::operation::Reply::TerminalInput(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if matches!(r.delivery, crate::terminal::Delivery::Unknown) {
                (Some("delivery_unknown".to_string()), None)
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

fn inject_reply_images(reply: &crate::operation::Reply, value: &mut JsonValue) {
    let base_bytes = serde_json::to_string(value).map_or(0, |s| s.len());
    // Reserve headroom for the surrounding JSON envelope so injected images never push
    // the serialized tool reply over `MAX_TOOL_REPLY_BYTES` (16 MiB).
    let budget_bytes = common::MAX_TOOL_REPLY_BYTES
        .min(common::MAX_CELL_IMAGE_B64_BYTES)
        .saturating_sub(base_bytes)
        .saturating_sub(64 * 1024);
    let mut count = 0usize;
    let mut total_b64_bytes = 0usize;
    match reply {
        crate::operation::Reply::Read(crate::files::ReadEntry::Image(img)) => {
            if let Some(obj) = value.as_object_mut() {
                inject_image_fields(obj, img, &mut count, &mut total_b64_bytes, budget_bytes);
            }
        }
        crate::operation::Reply::ReadMany(batch) => {
            if let Some(arr) = value.get_mut("files").and_then(JsonValue::as_array_mut) {
                for (entry, slot) in batch.files.iter().zip(arr.iter_mut()) {
                    if let crate::files::ReadEntry::Image(img) = entry
                        && let Some(obj) = slot.as_object_mut()
                    {
                        inject_image_fields(
                            obj,
                            img,
                            &mut count,
                            &mut total_b64_bytes,
                            budget_bytes,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Truncate `s` to strictly `<= max_bytes` by keeping ~60% head and ~40% tail
/// (preferring newline boundaries and strictly respecting UTF-8 char boundaries).
fn truncate_head_tail(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let max_marker_len = format!(
        "\n... [{} bytes omitted to fit output token budget] ...\n",
        s.len()
    )
    .len();
    if max_bytes < max_marker_len + 2 {
        let end = floor_char_boundary(s, max_bytes);
        return s[..end].to_owned();
    }
    let content_budget = max_bytes - max_marker_len;
    let head_budget = (content_budget * 3) / 5;
    let tail_budget = content_budget - head_budget;

    let raw_head_end = floor_char_boundary(s, head_budget);
    let head_end = match s[..raw_head_end].rfind('\n') {
        Some(nl) if nl >= raw_head_end / 2 => nl,
        _ => raw_head_end,
    };

    let min_tail_start = s.len().saturating_sub(tail_budget).max(head_end);
    let raw_tail_start = ceil_char_boundary(s, min_tail_start);
    let tail_start = match s[raw_tail_start..].find('\n') {
        Some(rel) => {
            let candidate = raw_tail_start + rel + 1;
            let raw_tail_len = s.len().saturating_sub(raw_tail_start);
            if s.len().saturating_sub(candidate) >= raw_tail_len / 2 {
                candidate
            } else {
                raw_tail_start
            }
        }
        None => raw_tail_start,
    };
    let tail_start = tail_start.max(head_end);
    let omitted = tail_start - head_end;
    let marker = format!("\n... [{omitted} bytes omitted to fit output token budget] ...\n");
    let mut out = String::with_capacity(head_end + marker.len() + (s.len() - tail_start));
    out.push_str(&s[..head_end]);
    out.push_str(&marker);
    out.push_str(&s[tail_start..]);
    out
}

/// Drain the current observation's buffer within `max_tokens` (text) and `MAX_IMAGES_PER_RESPONSE`
/// (images) independently so overflowing images never discard text. When text exceeds `max_bytes`,
/// keeps ~60% head and ~40% tail so trailing build/test summaries are preserved.
fn drain_budgeted(
    buffer: &mut VecDeque<OutputItem>,
    max_tokens: usize,
    runtime_truncated: bool,
) -> (Vec<OutputItem>, bool) {
    let max_bytes = max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let mut total_text_bytes = 0usize;
    let mut images = 0usize;
    let mut images_truncated = false;
    let mut kept = Vec::with_capacity(buffer.len());

    while let Some(item) = buffer.pop_front() {
        match item {
            OutputItem::Text { text } => {
                total_text_bytes = total_text_bytes
                    .saturating_add(text.len())
                    .saturating_add(usize::from(!text.ends_with('\n')));
                kept.push(OutputItem::Text { text });
            }
            OutputItem::Image {
                data,
                mime_type,
                bytes,
            } => {
                if images < MAX_IMAGES_PER_RESPONSE {
                    images += 1;
                    kept.push(OutputItem::Image {
                        data,
                        mime_type,
                        bytes,
                    });
                } else {
                    images_truncated = true;
                }
            }
        }
    }

    if total_text_bytes <= max_bytes {
        return (kept, runtime_truncated || images_truncated);
    }

    let mut combined = String::with_capacity(total_text_bytes);
    let mut kept_images = Vec::with_capacity(images);
    for item in kept {
        match item {
            OutputItem::Text { text } => {
                combined.push_str(&text);
                if !text.ends_with('\n') {
                    combined.push('\n');
                }
            }
            img @ OutputItem::Image { .. } => kept_images.push(img),
        }
    }

    let trimmed = combined.trim_end_matches('\n');
    let text_truncated = trimmed.len() > max_bytes;
    let final_text = if text_truncated {
        truncate_head_tail(trimmed, max_bytes)
    } else {
        trimmed.to_owned()
    };
    let mut items = Vec::with_capacity(1 + kept_images.len());
    if !final_text.is_empty() {
        items.push(OutputItem::Text { text: final_text });
    }
    items.extend(kept_images);
    (
        items,
        runtime_truncated || images_truncated || text_truncated,
    )
}

fn merge_store(stores: &Arc<Mutex<StoreRegistry>>, key: &str, writes: Vec<common::StoredWrite>) {
    let mut deletes: Vec<String> = Vec::new();
    let mut upserts: Vec<(String, common::SharedRawJson, usize)> = Vec::new();
    for (k, val_opt) in writes
        .into_iter()
        .take(common::MAX_STORE_KEYS_PER_PRINCIPAL * 2)
    {
        if k.len() > common::MAX_STORE_KEY_BYTES {
            continue;
        }
        match val_opt {
            None => deletes.push(k),
            Some((v, _reported_bytes)) => {
                // Use actual parent-observed raw JSON byte length so a compromised worker cannot bypass caps.
                let v_bytes = v.get().len();
                let entry_bytes = k.len().saturating_add(v_bytes);
                if v_bytes <= common::MAX_STORED_VALUE_BYTES
                    && entry_bytes <= common::MAX_STORE_BYTES_PER_PRINCIPAL
                {
                    upserts.push((k, v, v_bytes));
                }
            }
        }
    }
    if deletes.is_empty() && upserts.is_empty() {
        return;
    }

    let mut reg = stores.lock().expect("code_mode stores");
    let bucket_exists = reg.buckets.contains_key(key);
    let has_effective_delete = bucket_exists
        && reg
            .buckets
            .get(key)
            .is_some_and(|b| deletes.iter().any(|k| b.entries.contains_key(k)));
    if upserts.is_empty() && !has_effective_delete {
        return;
    }

    reg.global_seq += 1;
    let gseq = reg.global_seq;

    if !bucket_exists
        && reg.buckets.len() >= MAX_STORE_BUCKETS_GLOBAL
        && let Some(oldest_bucket) = reg
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_touched)
            .map(|(k, _)| k.clone())
    {
        reg.buckets.remove(&oldest_bucket);
    }

    let bucket = reg.buckets.entry(key.to_owned()).or_default();
    bucket.last_touched = gseq;

    for k in deletes {
        if let Some(prev) = bucket.entries.remove(&k) {
            bucket.total_bytes = bucket.total_bytes.saturating_sub(k.len() + prev.bytes);
        }
    }

    for (k, v, v_bytes) in upserts {
        let entry_bytes = k.len().saturating_add(v_bytes);
        bucket.seq += 1;
        let eseq = bucket.seq;
        if let Some(prev) = bucket.entries.remove(&k) {
            bucket.total_bytes = bucket.total_bytes.saturating_sub(k.len() + prev.bytes);
        }
        while bucket.entries.len() >= common::MAX_STORE_KEYS_PER_PRINCIPAL
            || (bucket.total_bytes.saturating_add(entry_bytes)
                > common::MAX_STORE_BYTES_PER_PRINCIPAL
                && !bucket.entries.is_empty())
        {
            if let Some(oldest_k) = bucket
                .entries
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(ek, _)| ek.clone())
                && let Some(removed) = bucket.entries.remove(&oldest_k)
            {
                bucket.total_bytes = bucket
                    .total_bytes
                    .saturating_sub(oldest_k.len() + removed.bytes);
            } else {
                break;
            }
        }
        bucket.total_bytes += k.len() + v_bytes;
        bucket.entries.insert(
            k,
            StoredEntry {
                value: v,
                bytes: v_bytes,
                seq: eseq,
            },
        );
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod drain_tests {
    use super::*;

    #[test]
    fn drain_budgeted_preserves_head_and_tail_with_utf8_and_tiny_budgets() {
        // 1. Over-budget multi-line output keeps both head and tail + marker, strictly <= max_bytes.
        let mut buf = VecDeque::new();
        buf.push_back(OutputItem::Text {
            text: "HEAD_MARKER_START\n".to_string(),
        });
        for i in 0..80 {
            buf.push_back(OutputItem::Text {
                text: format!("middle_line_{i:03}_payload_abcdefghij\n"),
            });
        }
        buf.push_back(OutputItem::Text {
            text: "TAIL_SUMMARY_ERROR: 2 failed".to_string(),
        });
        let max_tokens = 80; // 320 bytes
        let max_bytes = max_tokens * BYTES_PER_TOKEN;
        let (items, truncated) = drain_budgeted(&mut buf, max_tokens, false);
        assert!(truncated);
        assert_eq!(items.len(), 1);
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text");
        };
        assert!(text.len() <= max_bytes, "len={} > {max_bytes}", text.len());
        assert!(text.contains("HEAD_MARKER_START"), "{text}");
        assert!(text.contains("TAIL_SUMMARY_ERROR: 2 failed"), "{text}");
        assert!(
            text.contains("bytes omitted to fit output token budget"),
            "{text}"
        );

        // 2. Multi-byte UTF-8 (Chinese + emoji) and tiny budgets never panic and stay <= max_bytes.
        let utf8_body = format!(
            "开头日志🚀\n{}结尾错误🔥",
            "中文测试行🎯这是一段较长的多字节输出内容\n".repeat(40)
        );
        for tiny_tokens in [0usize, 1, 2, 5, 16, 40, 100] {
            let mut b = VecDeque::new();
            b.push_back(OutputItem::Text {
                text: utf8_body.clone(),
            });
            let cap = tiny_tokens * BYTES_PER_TOKEN;
            let (out, trunc) = drain_budgeted(&mut b, tiny_tokens, false);
            assert!(trunc);
            let total: usize = out
                .iter()
                .map(|it| match it {
                    OutputItem::Text { text } => text.len(),
                    _ => 0,
                })
                .sum();
            assert!(total <= cap, "tiny_tokens={tiny_tokens}: {total} > {cap}");
        }

        // 3. Image quota remains independent even when text is truncated.
        let mut b = VecDeque::new();
        b.push_back(OutputItem::Text {
            text: "x".repeat(2000),
        });
        for i in 0..(MAX_IMAGES_PER_RESPONSE + 2) {
            b.push_back(OutputItem::Image {
                data: format!("img{i}"),
                mime_type: "image/png".into(),
                bytes: 4,
            });
        }
        let (out, trunc) = drain_budgeted(&mut b, 50, false);
        assert!(trunc);
        let img_count = out
            .iter()
            .filter(|it| matches!(it, OutputItem::Image { .. }))
            .count();
        assert_eq!(img_count, MAX_IMAGES_PER_RESPONSE);
    }
}
