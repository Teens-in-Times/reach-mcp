//! OpenAI Codex-style Code Mode runtime for Reach (default QuickJS-NG, optional V8 worker).
//!
//! Each `Explore` / `Exec` call runs raw ES module JavaScript in a fresh isolated JS sandbox with:
//! - top-level `await` and concurrent `Promise.all` nested tool calls routed through `Hand`
//! - `store(key, value)` / `load(key)` deterministic-LRU persistence scoped by `credential_id`
//! - isolated `_out_N` spill ring for truncated outputs
//! - `yield_control()` and `yield_ms` yielding random `c_<hex>` IDs resumed via `Wait`
//! - `exit()` early successful termination, `setTimeout`/`clearTimeout`, `text`/`image`/`content`
//! - `as_settled`/`stream_settled` promise combinators and `ALL_TOOLS` metadata
#[cfg(not(any(feature = "js-quickjs", feature = "js-v8")))]
compile_error!("At least one of Cargo features `js-quickjs` or `js-v8` must be enabled");

mod actor;
pub(crate) mod common;
mod host_bridge;
mod js;
mod nested_call;
pub(crate) mod output;
#[cfg(feature = "js-quickjs")]
pub(crate) mod quickjs_runtime;
#[cfg(feature = "js-v8")]
pub(crate) mod runtime;
pub mod schema;
pub(crate) mod store;
mod types;
#[cfg(feature = "js-v8")]
mod v8_init;
#[cfg(feature = "js-v8")]
pub mod worker;

use crate::{
    auth::Principal,
    config::JsEngine,
    error::{Code, Failure, Result},
    util::lock_or_recover,
};
use serde_json::value::RawValue;
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc, oneshot};
use uuid::Uuid;

pub use common::OutputItem;
pub use schema::{
    DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_YIELD_TIME_MS, ToolSpecEntry, parse_exec_source,
    parse_exec_source_with_default, render_exec_incremental_description, render_tool_description,
    render_tool_description_with_env, render_tool_description_with_env_and_mode,
    render_wait_description, render_wait_description_for_surface,
};
pub use types::{
    CellOutput, CellStatus, CellSummary, CodeModeHost, ExecArgs, InputEntry, InputsArg, WaitArgs,
};
#[cfg(feature = "js-v8")]
pub use worker::{WORKER_ARG, run_worker};

use actor::{
    CellActorArgs,
    delivery::{items_byte_len, prepare_delivery_snapshot},
    run_cell_actor,
};
#[cfg(test)]
use output::drain_budgeted;
#[cfg(test)]
use store::merge_store;
use store::{StoreRegistry, snapshot_store};
#[cfg(test)]
use types::MAX_STORE_BUCKETS_GLOBAL;
use types::{
    ActorRequest, CachedSpecs, CellHandle, FINISHED_CELL_TTL, FinishedCellRegistry,
    MAX_ACTIVE_CELLS_GLOBAL, MAX_ACTIVE_CELLS_PER_PRINCIPAL, MAX_CELL_LIFETIME,
    MAX_INFLIGHT_TOOLS_GLOBAL, PendingObserver, cell_missing, scopes_mask,
};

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

/// Owned by `Hand`; manages active JS cells and per-credential `store()`/`load()` state.
pub struct CodeMode {
    // Lock discipline: single-lock critical sections only; no lock nesting.
    cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    finished_cells: Arc<Mutex<FinishedCellRegistry>>,
    recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    stores: Arc<Mutex<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
    all_specs: Vec<ToolSpecEntry>,
    specs_cache: Mutex<HashMap<(u8, bool), Arc<CachedSpecs>>>,
    backend: RuntimeBackend,
    default_max_output_tokens: usize,
    #[cfg(test)]
    cell_lifetime_override: Mutex<Option<Duration>>,
    #[cfg(test)]
    finished_cell_ttl_override: Mutex<Option<Duration>>,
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
        let ttl = self.finished_cell_ttl();
        lock_or_recover(&self.finished_cells).prune_expired(tokio::time::Instant::now(), ttl);
    }

    /// Spill oversized text into this principal's isolated `_out_N` FIFO ring.
    pub fn spill_text(&self, store_key: &str, text: &str) -> Option<String> {
        store::spill_text(&self.stores, store_key, text)
    }

    /// Fetch a spilled `_out_N` value for live same-cell injection.
    pub fn load_spill(&self, store_key: &str, key: &str) -> Option<(common::SharedRawJson, usize)> {
        store::get_spill(&self.stores, store_key, key)
    }

    fn with_backend(backend: RuntimeBackend) -> Self {
        let all_specs = schema::build_specs(crate::operation::tool_definitions());
        Self {
            cells: Arc::new(Mutex::new(HashMap::new())),
            finished_cells: Arc::new(Mutex::new(FinishedCellRegistry::default())),
            recent_closed: Arc::new(Mutex::new(VecDeque::new())),
            stores: Arc::new(Mutex::new(StoreRegistry::default())),
            global_tool_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_TOOLS_GLOBAL)),
            all_specs,
            specs_cache: Mutex::new(HashMap::new()),
            backend,
            default_max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            #[cfg(test)]
            cell_lifetime_override: Mutex::new(None),
            #[cfg(test)]
            finished_cell_ttl_override: Mutex::new(None),
        }
    }

    fn cached_specs(&self, principal: &Principal, read_only: bool) -> Arc<CachedSpecs> {
        let key = (scopes_mask(&principal.scopes), read_only);
        if let Some(hit) = lock_or_recover(&self.specs_cache).get(&key).cloned() {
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
        lock_or_recover(&self.specs_cache).insert(key, Arc::clone(&entry));
        entry
    }

    pub(super) fn op_bit(&self, op_name: &str) -> u64 {
        self.all_specs
            .iter()
            .position(|s| s.op_name == op_name)
            .filter(|&i| i < 64)
            .map_or(0, |i| 1u64 << i)
    }

    #[cfg(test)]
    pub(crate) fn set_cell_lifetime_for_test(&self, lifetime: Duration) {
        *lock_or_recover(&self.cell_lifetime_override) = Some(lifetime);
    }

    #[cfg(test)]
    pub(crate) fn set_finished_cell_ttl_for_test(&self, ttl: Duration) {
        *lock_or_recover(&self.finished_cell_ttl_override) = Some(ttl);
    }

    fn cell_lifetime(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = *lock_or_recover(&self.cell_lifetime_override) {
            return d;
        }
        MAX_CELL_LIFETIME
    }

    fn finished_cell_ttl(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = *lock_or_recover(&self.finished_cell_ttl_override) {
            return d;
        }
        FINISHED_CELL_TTL
    }

    pub fn active_count(&self) -> usize {
        let mut map = lock_or_recover(&self.cells);
        map.retain(|_, h| !h.req_tx.is_closed());
        map.len()
    }

    pub fn inflight_tool_calls(&self) -> usize {
        MAX_INFLIGHT_TOOLS_GLOBAL.saturating_sub(self.global_tool_slots.available_permits())
    }

    /// List yielded cells owned by `credential_id` for `Wait({})` (active-only unless `include_closed`).
    pub fn list_cells(&self, owner: &str, include_closed: bool) -> Vec<CellSummary> {
        let mut map = lock_or_recover(&self.cells);
        map.retain(|_, h| !h.req_tx.is_closed());
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<CellSummary> = map
            .iter()
            .filter(|(_, h)| {
                h.owner == owner && (include_closed || h.status() == CellStatus::Yielded)
            })
            .map(|(id, h)| {
                seen.insert(id.clone());
                CellSummary {
                    id: id.clone(),
                    status: h.status(),
                    wall_time_ms: h.started_at.elapsed().as_millis() as u64,
                }
            })
            .collect();
        drop(map);
        if include_closed {
            let closed = lock_or_recover(&self.recent_closed);
            for (c_owner, summary) in closed.iter().rev() {
                if c_owner == owner && !seen.contains(&summary.id) {
                    out.push(summary.clone());
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Terminate all currently active JS cells and idle warm workers (called on graceful shutdown).
    pub fn shutdown(&self) {
        self.backend.shutdown();
        lock_or_recover(&self.finished_cells).clear();
        let handles: Vec<tokio_mpsc::UnboundedSender<ActorRequest>> = {
            let mut map = lock_or_recover(&self.cells);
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

    /// Start a fresh isolated JS cell and wait up to `yield_ms` for output or completion.
    pub async fn execute(
        &self,
        hand: Arc<dyn CodeModeHost>,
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
        if args.inputs.from_object {
            hand.audit().telemetry().record_alias_rewrite();
        }
        common::validate_inputs(
            args.inputs
                .entries
                .iter()
                .map(|e| (e.key.as_str(), e.value.as_str())),
        )
        .map_err(Failure::invalid)?;
        let parsed = schema::parse_exec_source_with_default(
            &args.code,
            args.yield_ms,
            args.max_output_tokens,
            self.default_max_output_tokens,
        )
        .map_err(Failure::invalid)?;
        let cell_cwd = match args.cwd {
            Some(c) => {
                let _ = hand
                    .resolve_cwd_checked(
                        Some(c.clone()),
                        None,
                        &principal,
                        !principal.allows("Shell") && !principal.allows("ProcOpen"),
                    )
                    .await?;
                Some(c)
            }
            None => None,
        };
        let inputs: Vec<(String, String)> = args
            .inputs
            .entries
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();

        let cached = self.cached_specs(&principal, read_only);
        let specs = Arc::clone(&cached.specs);
        let allowed_mask = cached.allowed_mask;
        let store_key = principal.credential_id.clone();

        // Unified v2.0 ID space: `c_<hex>` for cells, `p_<uuid>` for persistent procs.
        let cell_id = format!("c_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (req_tx, req_rx) = tokio_mpsc::unbounded_channel();
        let started_at = tokio::time::Instant::now();
        let cell_status = Arc::new(AtomicU8::new(0));
        {
            let mut cells = lock_or_recover(&self.cells);
            cells.retain(|_, h| !h.req_tx.is_closed());
            if cells.len() >= MAX_ACTIVE_CELLS_GLOBAL {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    format!("Too many active code-mode cells (limit {MAX_ACTIVE_CELLS_GLOBAL})"),
                    "Wait for or Cancel({ id }) an existing cell before starting a new one.",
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
                    "Call Cancel({ id }) on finished or unneeded cells.",
                ));
            }
            cells.insert(
                cell_id.clone(),
                CellHandle {
                    owner: principal.credential_id.clone(),
                    started_at,
                    status: Arc::clone(&cell_status),
                    req_tx,
                },
            );
        }
        // Roll back the `cells` entry if `execute` is cancelled, returns early, or panics
        // before ownership is handed off to `run_cell_actor`.
        struct CellInsertGuard<'a> {
            cells: &'a Mutex<HashMap<String, CellHandle>>,
            cell_id: String,
            active: bool,
        }
        impl Drop for CellInsertGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    lock_or_recover(self.cells).remove(&self.cell_id);
                }
            }
        }
        let mut cell_guard = CellInsertGuard {
            cells: &self.cells,
            cell_id: cell_id.clone(),
            active: true,
        };

        let initial_store = snapshot_store(&self.stores, &store_key);

        let tool_surface = hand.resolve_tool_surface(&principal);
        let terminated_flag = Arc::new(AtomicBool::new(false));
        let yield_queued = Arc::new(AtomicBool::new(false));
        let (event_tx, event_rx) = tokio_mpsc::unbounded_channel();
        let cmd_tx = self
            .backend
            .spawn(
                principal.credential_id.clone(),
                common::RuntimeSpec {
                    source: parsed.code,
                    enabled_tools: specs,
                    stored_values: initial_store,
                    inputs,
                    tool_surface,
                },
                cached.raw_json.as_ref(),
                Arc::clone(&terminated_flag),
                Arc::clone(&yield_queued),
                event_tx,
            )
            .await?;

        let (reply_tx, reply_rx) = oneshot::channel();
        let now = tokio::time::Instant::now();
        let initial_observer = PendingObserver {
            deadline: now + Duration::from_millis(parsed.yield_time_ms),
            started: now,
            max_tokens: parsed.max_output_tokens,
            reply: reply_tx,
        };
        let cell_lifetime = self.cell_lifetime();
        let finished_cell_ttl = self.finished_cell_ttl();
        tokio::spawn(run_cell_actor(CellActorArgs {
            cell_id: cell_id.clone(),
            hand,
            initial_principal: principal,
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
            finished_cell_ttl,
            cells: Arc::clone(&self.cells),
            finished_cells: Arc::clone(&self.finished_cells),
            recent_closed: Arc::clone(&self.recent_closed),
            cell_status,
            started_at,
            stores: Arc::clone(&self.stores),
            global_tool_slots: Arc::clone(&self.global_tool_slots),
        }));
        cell_guard.active = false;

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
        let mut cells = lock_or_recover(&self.cells);
        cells.retain(|_, h| !h.req_tx.is_closed());
        let Some(handle) = cells.get(cell_id) else {
            return Err(cell_missing(cell_id));
        };
        if handle.owner != principal.credential_id {
            return Err(cell_missing(cell_id));
        }
        Ok(handle.req_tx.clone())
    }

    /// Read-only wait on a yielded cell, strictly verifying principal ownership with a
    /// uniform error hint so callers cannot distinguish missing vs other-principal cell IDs.
    pub async fn wait(&self, principal: &Principal, args: WaitArgs) -> Result<CellOutput> {
        let cell_id = args
            .id
            .as_deref()
            .ok_or_else(|| Failure::invalid("Wait on cell requires `id`"))?;
        self.wait_cell(principal, cell_id, args.wait_ms, args.max_output_tokens)
            .await
    }

    fn consume_finished_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
        max_tokens: usize,
    ) -> Result<CellOutput> {
        let ttl = self.finished_cell_ttl();
        let fc = {
            let mut reg = lock_or_recover(&self.finished_cells);
            reg.take_owned(
                &principal.credential_id,
                cell_id,
                tokio::time::Instant::now(),
                ttl,
            )
        }
        .ok_or_else(|| cell_missing(cell_id))?;
        let (items, truncated, pending_spill, _) = prepare_delivery_snapshot(
            &self.stores,
            &fc.owner,
            fc.raw_items,
            fc.runtime_truncated,
            max_tokens,
        );
        let bytes = items_byte_len(&items);
        if let Some(ref audit) = fc.audit {
            if pending_spill.is_some() {
                audit.telemetry().record_spill_to_store();
            }
            audit.telemetry().record_cell_output_bytes(bytes as u64);
        }
        Ok(CellOutput {
            cell_id: fc.cell_id,
            status: fc.status,
            wall_time_ms: 0,
            items,
            error: fc.error,
            truncated,
            live_tail: None,
        })
    }

    pub async fn wait_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
    ) -> Result<CellOutput> {
        let max_tokens = max_output_tokens
            .unwrap_or(self.default_max_output_tokens)
            .clamp(schema::MIN_MAX_OUTPUT_TOKENS, schema::MAX_MAX_OUTPUT_TOKENS);
        let yield_ms = wait_ms
            .unwrap_or(DEFAULT_YIELD_TIME_MS)
            .clamp(1, schema::MAX_YIELD_TIME_MS);
        if let Ok(req_tx) = self.lookup_owned_cell(principal, cell_id) {
            let (reply_tx, reply_rx) = oneshot::channel();
            if req_tx
                .send(ActorRequest::Observe {
                    yield_time: Duration::from_millis(yield_ms),
                    max_tokens,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(out) = reply_rx.await
            {
                return Ok(out);
            }
        }
        self.consume_finished_cell(principal, cell_id, max_tokens)
    }

    /// Terminate an active yielded cell and cancel its pending nested tasks, strictly verifying
    /// principal ownership with a uniform error hint.
    pub async fn cancel_cell(&self, principal: &Principal, cell_id: &str) -> Result<CellOutput> {
        let max_tokens = self.default_max_output_tokens;
        if let Ok(req_tx) = self.lookup_owned_cell(principal, cell_id) {
            let (reply_tx, reply_rx) = oneshot::channel();
            if req_tx
                .send(ActorRequest::Terminate {
                    max_tokens,
                    reply: Some(reply_tx),
                })
                .is_ok()
                && let Ok(out) = reply_rx.await
            {
                return Ok(out);
            }
        }
        self.consume_finished_cell(principal, cell_id, max_tokens)
    }

    pub(super) fn is_read_only_op(&self, op_name: &str) -> bool {
        self.all_specs
            .iter()
            .find(|s| s.op_name == op_name)
            .is_some_and(|s| s.read_only)
    }

    pub(super) fn ts_signature_for_op(&self, op_name: &str) -> Option<&str> {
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

#[cfg(test)]
use nested_call::{inject_reply_images, reply_failure_meta};
#[cfg(test)]
mod tests;
