//! OpenAI Codex-style Code Mode runtime for Reach (V8 worker isolate engine).
//!
//! Each `Explore` / `Exec` call runs raw ES module JavaScript in a fresh isolated JS sandbox with:
//! - top-level `await` and concurrent `Promise.all` nested tool calls routed through `Hand`
//! - `store(key, value)` / `load(key)` deterministic-LRU persistence scoped by `credential_id`
//! - isolated `_out_N` spill ring for truncated outputs
//! - `yield_control()` and `yield_ms` yielding random `c_<hex>` IDs resumed via `Wait`
//! - `exit()` early successful termination, `setTimeout`/`clearTimeout`, `text`/`image`/`content`
//! - `as_settled`/`stream_settled` promise combinators and `ALL_TOOLS` metadata

mod actor;
mod backend;
pub(crate) mod common;
mod control;
mod finished;
mod host_bridge;
mod js;
mod nested_call;
pub(crate) mod output;
pub(crate) mod runtime;
pub mod schema;
pub(crate) mod stage;
pub(crate) mod store;
pub mod telemetry;
mod twin;
mod types;
mod v8_init;
pub mod worker;

use crate::{
    auth::Principal,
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
    DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_YIELD_TIME_MS, DISPLAY_CWD_MAX_BYTES, ToolSpecEntry,
    format_display_cwd, parse_exec_source, parse_exec_source_with_default,
    render_exec_incremental_description, render_exec_incremental_description_with_style,
    render_tool_description, render_tool_description_with_env,
    render_tool_description_with_env_and_mode, render_tool_description_with_options,
    render_wait_description, render_wait_description_for_dialect,
    render_wait_description_for_surface,
};
pub(crate) use stage::CellStageTracker;
pub(crate) use types::BYTES_PER_TOKEN;
pub use types::{
    CancellableRawCall, CellOutput, CellStatus, CellSummary, CodeModeHost, ExecArgs,
    InnerCallV2Outcome, InputEntry, InputsArg, WaitArgs,
};
pub use worker::{WORKER_ARG, run_worker};

use actor::{CellActorArgs, run_cell_actor};
use backend::RuntimeBackend;
use finished::{FINISHED_CELL_TTL, FinishedCellRegistry};
#[cfg(test)]
use output::drain_budgeted;
#[cfg(test)]
use store::merge_store;
#[cfg(test)]
use store::snapshot_store;
use store::{StoreRegistry, snapshot_store_with_caches};
#[cfg(test)]
use types::MAX_STORE_BUCKETS_GLOBAL;
use types::{
    ActorRequest, CachedSpecs, CellHandle, MAX_ACTIVE_CELLS_GLOBAL, MAX_ACTIVE_CELLS_PER_PRINCIPAL,
    MAX_CELL_LIFETIME, MAX_INFLIGHT_TOOLS_GLOBAL, PendingObserver, cell_missing, scopes_mask,
};

/// Owned by `Hand`; manages active JS cells and per-credential `store()`/`load()` state.
pub struct CodeMode {
    // Lock discipline: single-lock critical sections only; no lock nesting.
    cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    twin_index: Arc<Mutex<HashMap<String, twin::TwinEntry>>>,
    finished_cells: Arc<Mutex<FinishedCellRegistry>>,
    recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    stores: Arc<std::sync::RwLock<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
    specs_by_dialect: [Vec<ToolSpecEntry>; 4],
    specs_cache:
        Mutex<HashMap<(u8, bool, crate::operation::dialect::DialectKind), Arc<CachedSpecs>>>,
    backend: RuntimeBackend,
    default_max_output_tokens: usize,
    redact_secrets: bool,
    telemetry: Arc<telemetry::CellTelemetryStore>,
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
        Self::with_backend(RuntimeBackend::for_v8_default())
    }

    /// Construct a `CodeMode` service backed by an explicit `reach` worker executable path
    /// (useful for integration tests invoking `CARGO_BIN_EXE_reach`).
    pub fn with_worker_exe(exe: PathBuf) -> Self {
        Self::with_backend(RuntimeBackend::V8Worker(worker::WorkerPool::new(
            Some(exe),
            2,
        )))
    }

    #[doc(hidden)]
    pub fn last_worker_init_frame_bytes(&self) -> usize {
        self.backend.last_worker_init_frame_bytes()
    }

    pub fn engine_name(&self) -> &'static str {
        self.backend.engine_name()
    }

    pub fn with_default_max_output_tokens(mut self, tokens: Option<usize>) -> Self {
        if let Some(t) = tokens {
            self.default_max_output_tokens =
                t.clamp(schema::MIN_MAX_OUTPUT_TOKENS, schema::MAX_MAX_OUTPUT_TOKENS);
        }
        self
    }

    pub fn with_redact_secrets(mut self, enabled: bool) -> Self {
        self.redact_secrets = enabled;
        self
    }

    pub fn telemetry_snapshot(&self, limit: usize) -> telemetry::CellTelemetrySnapshot {
        self.telemetry.snapshot(limit)
    }

    pub(crate) fn take_v2_delta(&self, cell_id: &str) -> telemetry::CellV2TelemetryDelta {
        self.telemetry.take_v2_delta(cell_id)
    }

    pub fn v2_delta_overflows(&self) -> u64 {
        self.telemetry.v2_delta_overflows()
    }

    pub fn reset_v2_overflows(&self) {
        self.telemetry.reset_v2_overflows();
    }

    pub fn evict_idle(&self) {
        self.backend.evict_idle();
        let ttl = self.finished_cell_ttl();
        lock_or_recover(&self.finished_cells).prune_expired(tokio::time::Instant::now(), ttl);
        let live: std::collections::HashSet<String> = {
            let mut map = lock_or_recover(&self.cells);
            map.retain(|_, h| !h.req_tx.is_closed());
            map.keys().cloned().collect()
        };
        lock_or_recover(&self.twin_index).retain(|id, _| live.contains(id));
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
        use crate::operation::dialect::DialectKind;
        let defs = crate::operation::tool_definitions();
        let specs_by_dialect = [
            schema::build_specs_for_dialect(defs, DialectKind::Canonical),
            schema::build_specs_for_dialect(defs, DialectKind::ClaudeCode),
            schema::build_specs_for_dialect(defs, DialectKind::Codex),
            schema::build_specs_for_dialect(defs, DialectKind::Antigravity),
        ];
        Self {
            cells: Arc::new(Mutex::new(HashMap::new())),
            twin_index: Arc::new(Mutex::new(HashMap::new())),
            finished_cells: Arc::new(Mutex::new(FinishedCellRegistry::default())),
            recent_closed: Arc::new(Mutex::new(VecDeque::new())),
            stores: Arc::new(std::sync::RwLock::new(StoreRegistry::default())),
            global_tool_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_TOOLS_GLOBAL)),
            specs_by_dialect,
            specs_cache: Mutex::new(HashMap::new()),
            backend,
            default_max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            redact_secrets: false,
            telemetry: Arc::new(telemetry::CellTelemetryStore::default()),
            #[cfg(test)]
            cell_lifetime_override: Mutex::new(None),
            #[cfg(test)]
            finished_cell_ttl_override: Mutex::new(None),
        }
    }

    pub(super) const fn dialect_slot(dialect: crate::operation::dialect::DialectKind) -> usize {
        match dialect {
            crate::operation::dialect::DialectKind::Canonical => 0,
            crate::operation::dialect::DialectKind::ClaudeCode => 1,
            crate::operation::dialect::DialectKind::Codex => 2,
            crate::operation::dialect::DialectKind::Antigravity => 3,
        }
    }

    pub(super) fn specs_for_dialect(
        &self,
        dialect: crate::operation::dialect::DialectKind,
    ) -> &[ToolSpecEntry] {
        &self.specs_by_dialect[Self::dialect_slot(dialect)]
    }

    fn cached_specs(&self, principal: &Principal, read_only: bool) -> Arc<CachedSpecs> {
        let key = (scopes_mask(&principal.scopes), read_only, principal.dialect);
        if let Some(hit) = lock_or_recover(&self.specs_cache).get(&key).cloned() {
            return hit;
        }
        let dialect_specs = self.specs_for_dialect(principal.dialect);
        let mut list = Vec::with_capacity(dialect_specs.len());
        let mut mask = 0u64;
        for (i, s) in dialect_specs.iter().enumerate() {
            if principal.allows(&s.op_name) && (!read_only || s.read_only) {
                if i < 64 {
                    mask |= 1u64 << i;
                }
                list.push(s.clone());
            }
        }
        let raw = serde_json::value::to_raw_value(&list)
            .or_else(|_| RawValue::from_string("[]".to_owned()))
            .unwrap_or_else(|_| RawValue::NULL.to_owned());
        let entry = Arc::new(CachedSpecs {
            specs: Arc::new(list),
            raw_json: Arc::new(raw),
            allowed_mask: mask,
        });
        lock_or_recover(&self.specs_cache).insert(key, Arc::clone(&entry));
        entry
    }

    pub(super) fn op_bit(&self, op_name: &str) -> u64 {
        self.specs_by_dialect[0]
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
    pub fn list_cells(
        &self,
        owner: &str,
        include_closed: bool,
    ) -> Vec<crate::results::CellSummary> {
        let mut map = lock_or_recover(&self.cells);
        map.retain(|_, h| !h.req_tx.is_closed());
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<crate::results::CellSummary> = map
            .iter()
            .filter(|(_, h)| {
                h.owner == owner && (include_closed || h.status() == CellStatus::Yielded)
            })
            .map(|(id, h)| {
                seen.insert(id.clone());
                crate::results::CellSummary {
                    id: id.clone(),
                    status: h.status(),
                    wall_time_ms: h.started_at.elapsed().as_millis() as u64,
                    error_summary: None,
                }
            })
            .collect();
        drop(map);
        if include_closed {
            let closed = lock_or_recover(&self.recent_closed);
            for (c_owner, summary) in closed.iter().rev() {
                if c_owner == owner && !seen.contains(&summary.id) {
                    out.push(crate::results::CellSummary {
                        id: summary.id.clone(),
                        status: summary.status,
                        wall_time_ms: summary.wall_time_ms,
                        error_summary: summary.error_summary.clone(),
                    });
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
        lock_or_recover(&self.twin_index).clear();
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
        self.specs_for_dialect(principal.dialect)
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
        self.execute_with_grace(hand, principal, read_only, args, true)
            .await
    }

    pub async fn execute_with_grace(
        &self,
        hand: Arc<dyn CodeModeHost>,
        principal: Principal,
        read_only: bool,
        args: ExecArgs,
        allow_sync_grace: bool,
    ) -> Result<CellOutput> {
        self.execute_with_grace_and_deadline(
            hand,
            principal,
            read_only,
            args,
            allow_sync_grace,
            None,
        )
        .await
    }

    pub async fn execute_with_grace_and_deadline(
        &self,
        hand: Arc<dyn CodeModeHost>,
        principal: Principal,
        read_only: bool,
        args: ExecArgs,
        allow_sync_grace: bool,
        host_max_wait_ms: Option<u64>,
    ) -> Result<CellOutput> {
        self.execute_with_grace_deadline_and_stage(
            hand,
            principal,
            read_only,
            args,
            allow_sync_grace,
            host_max_wait_ms,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_with_grace_deadline_and_stage(
        &self,
        hand: Arc<dyn CodeModeHost>,
        principal: Principal,
        read_only: bool,
        args: ExecArgs,
        allow_sync_grace: bool,
        host_max_wait_ms: Option<u64>,
        on_stage: Option<&(dyn Fn(Arc<CellStageTracker>) + Send + Sync)>,
    ) -> Result<CellOutput> {
        if args.code.len() > common::MAX_INPUT_TOTAL_BYTES {
            return Err(Failure::invalid(format!(
                "`code` exceeds {}-byte limit",
                common::MAX_INPUT_TOTAL_BYTES
            )));
        }
        if args.inputs.from_object {
            hand.audit().telemetry().record_alias_rewrite_key(
                principal.client_kind,
                "Exec",
                "inputs",
            );
        }
        common::validate_inputs(
            args.inputs
                .entries
                .iter()
                .map(|e| (e.key.as_str(), e.value.as_str())),
        )
        .map_err(Failure::invalid)?;
        let effective_default =
            principal.effective_max_output_tokens(self.default_max_output_tokens);
        let parsed = schema::parse_exec_source_with_default(
            &args.code,
            args.yield_ms,
            principal.cap_explicit_max_output_tokens_with_default(
                args.max_output_tokens,
                self.default_max_output_tokens,
            ),
            effective_default,
        )
        .map_err(Failure::invalid)?;
        let cell_cwd = match args.cwd {
            Some(c) => {
                let allow_missing = !read_only
                    && (principal.allows("Write")
                        || principal.allows("Shell")
                        || principal.allows("ProcOpen"));
                let _ = hand
                    .resolve_cwd_checked(
                        Some(c.clone()),
                        None,
                        &principal,
                        !principal.allows("Shell") && !principal.allows("ProcOpen"),
                        allow_missing,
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

        let (req_tx, req_rx) = tokio_mpsc::unbounded_channel();
        let started_at = tokio::time::Instant::now();
        let cell_status = Arc::new(AtomicU8::new(0));
        let stage = CellStageTracker::new();
        let mut req_tx = Some(req_tx);
        let mut cell_id = String::new();
        let mut live_active_ids = std::collections::HashSet::new();
        for attempt in 0..=64 {
            let cand = if attempt < 64 {
                format!("c_{}", &Uuid::new_v4().simple().to_string()[..6])
            } else {
                format!("c_{}", &Uuid::new_v4().simple().to_string()[..12])
            };
            if attempt < 64
                && (lock_or_recover(&self.finished_cells).contains_id(&cand)
                    || lock_or_recover(&self.recent_closed)
                        .iter()
                        .any(|(_, s)| s.id == cand))
            {
                continue;
            }
            let mut cells = lock_or_recover(&self.cells);
            cells.retain(|_, h| !h.req_tx.is_closed());
            if attempt < 64 && cells.contains_key(&cand) {
                continue;
            }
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
                    "Wait briefly for concurrent cells to finish, or call Wait({}) / Cancel({ id }) on unneeded cells.",
                ));
            }
            live_active_ids.extend(
                cells
                    .iter()
                    .filter(|(_, h)| h.status() == CellStatus::Yielded)
                    .map(|(id, _)| id.clone()),
            );
            if let Some(tx) = req_tx.take() {
                cell_id = cand;
                cells.insert(
                    cell_id.clone(),
                    CellHandle {
                        owner: principal.credential_id.clone(),
                        started_at,
                        status: Arc::clone(&cell_status),
                        stage: Arc::clone(&stage),
                        req_tx: tx,
                    },
                );
            }
            break;
        }
        // Roll back the `cells` and `twin_index` entries if `execute` is cancelled, returns early,
        // or panics before ownership is handed off to `run_cell_actor`.
        let (cells_ref, twin_ref) = (&self.cells, &self.twin_index);
        let cell_guard = scopeguard::guard(cell_id.clone(), |id| {
            lock_or_recover(cells_ref).remove(&id);
            lock_or_recover(twin_ref).remove(&id);
        });

        let code_hash = twin::code_fingerprint(&parsed.code);
        let effective_cwd = cell_cwd
            .as_deref()
            .or(principal.request_default_cwd.as_deref())
            .or(principal.default_cwd.as_deref());
        let cwd_hash = twin::cwd_fingerprint(effective_cwd);
        let inputs_hash = twin::inputs_fingerprint(&inputs);
        let twin_id = {
            let mut idx = lock_or_recover(&self.twin_index);
            twin::check_and_register(
                &mut idx,
                &live_active_ids,
                &cell_id,
                &principal.credential_id,
                read_only,
                code_hash,
                cwd_hash,
                inputs_hash,
                started_at,
            )
        };

        let (initial_store, initial_store_revs, initial_spill_caches) =
            snapshot_store_with_caches(&self.stores, &store_key);

        let tool_surface = hand.resolve_tool_surface(&principal);
        let terminated_flag = Arc::new(AtomicBool::new(false));
        let yield_queued = Arc::new(AtomicBool::new(false));
        let inflight_output_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (event_tx, event_rx) = tokio_mpsc::unbounded_channel();
        let cmd_tx = self
            .backend
            .spawn(
                principal.credential_id.clone(),
                common::RuntimeSpec {
                    source: parsed.code,
                    enabled_tools: specs,
                    stored_values: initial_store,
                    store_revs: initial_store_revs,
                    spill_caches: initial_spill_caches,
                    inputs,
                    tool_surface,
                },
                cached.raw_json.as_ref(),
                Arc::clone(&terminated_flag),
                Arc::clone(&yield_queued),
                Arc::clone(&inflight_output_bytes),
                event_tx,
            )
            .await?;

        let (reply_tx, reply_rx) = oneshot::channel();
        let now = tokio::time::Instant::now();
        let base_yield_ms = parsed.yield_time_ms;
        let effective_yield_ms = match host_max_wait_ms {
            Some(cap) => base_yield_ms.min(cap.max(1)),
            None => base_yield_ms,
        };
        let base_sync_grace = (allow_sync_grace
            && args.yield_ms.is_none()
            && base_yield_ms == schema::DEFAULT_YIELD_TIME_MS)
            .then_some(Duration::from_secs(15));
        let sync_grace_remaining = match host_max_wait_ms {
            Some(cap) if cap <= effective_yield_ms => None,
            Some(cap) => {
                let remaining = Duration::from_millis(cap.saturating_sub(effective_yield_ms));
                base_sync_grace.map(|g| g.min(remaining))
            }
            None => base_sync_grace,
        };
        let initial_observer = PendingObserver {
            deadline: now + Duration::from_millis(effective_yield_ms),
            started: now,
            max_tokens: parsed.max_output_tokens,
            sync_grace_remaining,
            reply: reply_tx,
        };
        if let Some(bind) = on_stage {
            bind(Arc::clone(&stage));
        }
        let cell_lifetime = self.cell_lifetime();
        let finished_cell_ttl = self.finished_cell_ttl();
        let sleep_guard = crate::sleep::acquire();
        let actor_args = CellActorArgs {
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
            inflight_output_bytes,
            event_rx,
            req_rx,
            initial_observer,
            cell_lifetime,
            finished_cell_ttl,
            cells: Arc::clone(&self.cells),
            finished_cells: Arc::clone(&self.finished_cells),
            recent_closed: Arc::clone(&self.recent_closed),
            cell_status,
            stage,
            started_at,
            stores: Arc::clone(&self.stores),
            global_tool_slots: Arc::clone(&self.global_tool_slots),
            redact_secrets: self.redact_secrets,
            telemetry: Arc::clone(&self.telemetry),
        };
        tokio::spawn(async move {
            let _sleep_guard = sleep_guard;
            run_cell_actor(actor_args).await;
        });
        scopeguard::ScopeGuard::into_inner(cell_guard);

        let mut out = reply_rx.await.map_err(|_| {
            Failure::new(
                Code::Internal,
                format!("Cell `{cell_id}` exited unexpectedly"),
                "Retry the call.",
            )
        })?;
        if let Some(twin_id) = twin_id {
            out.items.push(common::OutputItem::Text {
                text: twin::format_twin_notice(&twin_id),
            });
        }
        Ok(out)
    }

    fn lookup_owned_cell_with_stage(
        &self,
        principal: &Principal,
        cell_id: &str,
    ) -> Result<(
        tokio_mpsc::UnboundedSender<ActorRequest>,
        Arc<CellStageTracker>,
    )> {
        let mut cells = lock_or_recover(&self.cells);
        cells.retain(|_, h| !h.req_tx.is_closed());
        let Some(handle) = cells.get(cell_id) else {
            return Err(cell_missing(cell_id));
        };
        if handle.owner != principal.credential_id {
            return Err(cell_missing(cell_id));
        }
        Ok((handle.req_tx.clone(), Arc::clone(&handle.stage)))
    }

    fn lookup_owned_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
    ) -> Result<tokio_mpsc::UnboundedSender<ActorRequest>> {
        self.lookup_owned_cell_with_stage(principal, cell_id)
            .map(|(tx, _)| tx)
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
}

#[cfg(test)]
use nested_call::{inject_reply_images, reply_failure_meta};
#[cfg(test)]
mod tests;
