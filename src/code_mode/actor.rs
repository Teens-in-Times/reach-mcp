//! Cell actor lifecycle, event-loop dispatch, spill-to-store, live tail, and structured cleanup guard.
use crate::{
    audit::telemetry::CellOutcome,
    auth::Principal,
    code_mode::{
        common, host_bridge,
        nested_call::{
            NestedToolCall, execute_nested_tool_call, record_audit_sync, try_reserve_bytes,
        },
        output::OutputBuffer,
        store::{StoreRegistry, merge_store, spill_text_entry},
        types::{
            ActorRequest, CellHandle, CellOutput, CellStatus, CellSummary, CodeModeHost,
            MAX_INFLIGHT_TOOLS_PER_CELL, MAX_RECENT_CLOSED_CELLS, PendingObserver,
            TERMINAL_GRACE_TTL, TaskTracker, TerminalState, encode_cell_status,
        },
    },
    process::{LiveTail, LiveTailSnapshot},
    util::lock_or_recover,
};
use serde_json::value::RawValue;
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc, oneshot};

const LIVE_TAIL_DELTA_BYTES: usize = 1024;

/// Ensures the JS runtime and any tracked in-flight/queued tasks are always terminated/cancelled
/// even if `run_cell_actor` is cancelled or panics.
struct ActorDropGuard {
    cell_id: String,
    owner: String,
    hand: Arc<dyn CodeModeHost>,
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
            let mut st = lock_or_recover(&self.active_tasks);
            st.terminated = true;
            std::mem::take(&mut st.ids)
        };
        for tid in task_ids {
            self.hand.cancel_task(&self.owner, tid);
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
        lock_or_recover(&self.cells).remove(&self.cell_id);
    }
}

pub(super) struct CellActorArgs {
    pub(super) cell_id: String,
    pub(super) hand: Arc<dyn CodeModeHost>,
    pub(super) initial_principal: Principal,
    pub(super) read_only: bool,
    pub(super) cell_cwd: Option<PathBuf>,
    pub(super) store_key: String,
    pub(super) allowed_mask: u64,
    pub(super) cmd_tx: common::RuntimeSender,
    pub(super) terminated_flag: Arc<AtomicBool>,
    pub(super) yield_queued: Arc<AtomicBool>,
    pub(super) event_rx: tokio_mpsc::UnboundedReceiver<common::RuntimeEvent>,
    pub(super) req_rx: tokio_mpsc::UnboundedReceiver<ActorRequest>,
    pub(super) initial_observer: PendingObserver,
    pub(super) cell_lifetime: Duration,
    pub(super) cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    pub(super) recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    pub(super) cell_status: Arc<AtomicU8>,
    pub(super) started_at: tokio::time::Instant,
    pub(super) stores: Arc<Mutex<StoreRegistry>>,
    pub(super) global_tool_slots: Arc<Semaphore>,
}

fn items_byte_len(items: &[common::OutputItem]) -> usize {
    items
        .iter()
        .map(|i| match i {
            common::OutputItem::Text { text } => text.len(),
            common::OutputItem::Image { bytes, .. } => *bytes,
        })
        .sum()
}

struct CellActor {
    cell_id: String,
    hand: Arc<dyn CodeModeHost>,
    initial_principal: Principal,
    read_only: bool,
    cell_cwd: Option<PathBuf>,
    store_key: String,
    allowed_mask: u64,
    cmd_tx: common::RuntimeSender,
    yield_queued: Arc<AtomicBool>,
    recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    cell_status: Arc<AtomicU8>,
    started_at: tokio::time::Instant,
    stores: Arc<Mutex<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
    active_tasks: Arc<Mutex<TaskTracker>>,
    tools_cancelled: Arc<AtomicBool>,
    guard: ActorDropGuard,
    cell_tool_slots: Arc<Semaphore>,
    pending_input_bytes: Arc<AtomicUsize>,
    reply_budget_kib: usize,
    reply_sem: Arc<Semaphore>,
    inflight_reply_kib: Arc<Mutex<HashMap<String, usize>>>,
    active_live_tail: Arc<Mutex<Vec<Arc<LiveTail>>>>,
    out: OutputBuffer,
    observer: Option<PendingObserver>,
    terminal: Option<TerminalState>,
    yield_pending: bool,
    cell_id_delivered: bool,
    outcome_recorded: bool,
    tool_tasks: Vec<tokio::task::JoinHandle<()>>,
    hard_deadline: tokio::time::Instant,
}

impl CellActor {
    fn new(
        args: CellActorArgs,
    ) -> (
        Self,
        tokio_mpsc::UnboundedReceiver<common::RuntimeEvent>,
        tokio_mpsc::UnboundedReceiver<ActorRequest>,
    ) {
        let active_tasks: Arc<Mutex<TaskTracker>> = Arc::new(Mutex::new(TaskTracker::default()));
        let tools_cancelled = Arc::new(AtomicBool::new(false));
        let guard = ActorDropGuard {
            cell_id: args.cell_id.clone(),
            owner: args.initial_principal.id.clone(),
            hand: args.hand.clone(),
            terminated_flag: Arc::clone(&args.terminated_flag),
            tools_cancelled: Arc::clone(&tools_cancelled),
            cmd_tx: args.cmd_tx.clone(),
            active_tasks: Arc::clone(&active_tasks),
            cells: Arc::clone(&args.cells),
            completed_cleanly: AtomicBool::new(false),
        };
        let reply_budget_kib = common::MAX_PENDING_HOST_BYTES_PER_CELL.div_ceil(1024);
        args.hand.audit().telemetry().record_cell_start();
        let actor = Self {
            cell_id: args.cell_id,
            hand: args.hand,
            initial_principal: args.initial_principal,
            read_only: args.read_only,
            cell_cwd: args.cell_cwd,
            store_key: args.store_key,
            allowed_mask: args.allowed_mask,
            cmd_tx: args.cmd_tx,
            yield_queued: args.yield_queued,
            recent_closed: args.recent_closed,
            cell_status: args.cell_status,
            started_at: args.started_at,
            stores: args.stores,
            global_tool_slots: args.global_tool_slots,
            active_tasks,
            tools_cancelled,
            guard,
            cell_tool_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_TOOLS_PER_CELL)),
            pending_input_bytes: Arc::new(AtomicUsize::new(0)),
            reply_budget_kib,
            reply_sem: Arc::new(Semaphore::new(reply_budget_kib)),
            inflight_reply_kib: Arc::new(Mutex::new(HashMap::new())),
            active_live_tail: Arc::new(Mutex::new(Vec::new())),
            out: OutputBuffer::default(),
            observer: Some(args.initial_observer),
            terminal: None,
            yield_pending: false,
            cell_id_delivered: false,
            outcome_recorded: false,
            tool_tasks: Vec::new(),
            hard_deadline: tokio::time::Instant::now() + args.cell_lifetime,
        };
        (actor, args.event_rx, args.req_rx)
    }

    fn drain_with_spill(&mut self, max_tokens: usize) -> (Vec<common::OutputItem>, bool) {
        let stores = Arc::clone(&self.stores);
        let store_key = self.store_key.clone();
        let hand = Arc::clone(&self.hand);
        let inject_tx = self.terminal.is_none().then(|| self.cmd_tx.clone());
        let mut cb = move |raw: &str| {
            let (key, val, bytes) = spill_text_entry(&stores, &store_key, raw)?;
            hand.audit().telemetry().record_spill_to_store();
            if let Some(ref tx) = inject_tx {
                tx.send_inject_spill_nonblocking(key.clone(), val, bytes);
            }
            Some(key)
        };
        self.out.drain(max_tokens, Some(&mut cb))
    }

    fn snapshot_live_tail(&self) -> Option<LiveTailSnapshot> {
        let tails: Vec<Arc<LiveTail>> = lock_or_recover(&self.active_live_tail).clone();
        if tails.is_empty() {
            return None;
        }
        let mut combined_delta = String::new();
        let mut first_warning = None;
        let mut max_elapsed = 0u64;
        let mut sum_bytes = 0u64;
        let per_budget = (LIVE_TAIL_DELTA_BYTES / tails.len()).max(128);
        for lt in &tails {
            let snap = lt.read_delta(per_budget);
            max_elapsed = max_elapsed.max(snap.elapsed_ms);
            sum_bytes = sum_bytes.saturating_add(snap.total_bytes);
            if let Some(d) = snap.delta {
                if !combined_delta.is_empty() {
                    combined_delta.push('\n');
                }
                combined_delta.push_str(&d);
            }
            if first_warning.is_none() {
                first_warning = snap.idle_warning;
            }
        }
        if combined_delta.len() > LIVE_TAIL_DELTA_BYTES {
            let mut end = LIVE_TAIL_DELTA_BYTES;
            while end > 0 && !combined_delta.is_char_boundary(end) {
                end -= 1;
            }
            combined_delta.truncate(end);
        }
        let delta = (!combined_delta.is_empty()).then_some(combined_delta);
        let idle_warning = first_warning;
        if delta.is_some() || idle_warning.is_some() {
            Some(LiveTailSnapshot {
                elapsed_ms: max_elapsed,
                total_bytes: sum_bytes,
                delta,
                idle_warning,
            })
        } else {
            None
        }
    }

    fn deliver_yielded(&mut self, obs: PendingObserver) -> bool {
        if obs.reply.is_closed() {
            return self.cell_id_delivered;
        }
        let (items, truncated) = self.drain_with_spill(obs.max_tokens);
        let bytes = items_byte_len(&items);
        let live_tail = self.snapshot_live_tail();
        match obs.reply.send(CellOutput {
            cell_id: self.cell_id.clone(),
            status: CellStatus::Yielded,
            wall_time_ms: obs.started.elapsed().as_millis() as u64,
            items,
            error: None,
            truncated,
            live_tail,
        }) {
            Ok(()) => {
                self.cell_id_delivered = true;
                let tel = self.hand.audit().telemetry();
                tel.record_cell_output_bytes((bytes) as u64);
                tel.record_cell_outcome(CellOutcome::Yielded, truncated);
                true
            }
            Err(unsent) => {
                if !self.cell_id_delivered {
                    return false;
                }
                self.out.restore_front(unsent.items);
                true
            }
        }
    }

    fn record_terminal_outcome(&mut self, status: CellStatus, truncated: bool) {
        if self.outcome_recorded {
            return;
        }
        self.outcome_recorded = true;
        self.cell_status
            .store(encode_cell_status(status), Ordering::Release);
        let mut closed = lock_or_recover(&self.recent_closed);
        if closed.len() >= MAX_RECENT_CLOSED_CELLS {
            closed.pop_front();
        }
        closed.push_back((
            self.store_key.clone(),
            CellSummary {
                id: self.cell_id.clone(),
                status,
                wall_time_ms: self.started_at.elapsed().as_millis() as u64,
            },
        ));
        drop(closed);
        let outcome = match status {
            CellStatus::Completed => CellOutcome::Completed,
            CellStatus::Failed => CellOutcome::Failed,
            CellStatus::Terminated => CellOutcome::Cancelled,
            CellStatus::Yielded => CellOutcome::Yielded,
        };
        self.hand
            .audit()
            .telemetry()
            .record_cell_outcome(outcome, truncated);
    }

    fn abort_tools(&mut self) {
        for t in self.tool_tasks.drain(..) {
            t.abort();
        }
    }

    fn effective_deadline(&self) -> tokio::time::Instant {
        self.terminal
            .as_ref()
            .map(|t| (t.at + TERMINAL_GRACE_TTL).min(self.hard_deadline))
            .unwrap_or(self.hard_deadline)
    }

    /// Always deliver an already-reached terminal state to an attached observer first.
    /// Returns `true` when the actor loop should terminate.
    fn try_deliver_terminal(&mut self) -> bool {
        let Some(ref term) = self.terminal else {
            return false;
        };
        let Some(obs) = self.observer.take() else {
            return false;
        };
        if obs.reply.is_closed() {
            return !self.cell_id_delivered;
        }
        let term_status = term.status;
        let term_error = term.error.clone();
        let (items, truncated) = self.drain_with_spill(obs.max_tokens);
        let bytes = items_byte_len(&items);
        match obs.reply.send(CellOutput {
            cell_id: self.cell_id.clone(),
            status: term_status,
            wall_time_ms: obs.started.elapsed().as_millis() as u64,
            items,
            error: term_error,
            truncated,
            live_tail: None,
        }) {
            Ok(()) => {
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_output_bytes((bytes) as u64);
                self.record_terminal_outcome(term_status, truncated);
                true
            }
            Err(unsent) => {
                if !self.cell_id_delivered {
                    return true;
                }
                self.out.restore_front(unsent.items);
                false
            }
        }
    }

    fn handle_deadline_expired(&mut self) {
        self.abort_tools();
        self.guard.stop_runtime_and_tasks();
        let mut was_truncated = false;
        if let Some(obs) = self.observer.take()
            && !obs.reply.is_closed()
        {
            let (items, truncated) = self.drain_with_spill(obs.max_tokens);
            let bytes = items_byte_len(&items);
            was_truncated = truncated;
            if obs
                .reply
                .send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status: CellStatus::Terminated,
                    wall_time_ms: obs.started.elapsed().as_millis() as u64,
                    items,
                    error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                    truncated,
                    live_tail: None,
                })
                .is_ok()
            {
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_output_bytes((bytes) as u64);
            }
        }
        let final_status = self
            .terminal
            .as_ref()
            .map_or(CellStatus::Terminated, |t| t.status);
        self.record_terminal_outcome(final_status, was_truncated);
    }

    async fn handle_runtime_event(&mut self, event: Option<common::RuntimeEvent>) {
        match event {
            Some(common::RuntimeEvent::Output(item)) => self.out.push(item),
            Some(common::RuntimeEvent::OutputTruncated) => self.out.mark_truncated(),
            Some(common::RuntimeEvent::YieldRequested) => {
                self.yield_queued.store(false, Ordering::Release);
                if self.observer.is_some() {
                    self.yield_pending = true;
                }
            }
            Some(common::RuntimeEvent::ToolAck { id }) => {
                if let Some(kib) = lock_or_recover(&self.inflight_reply_kib).remove(&id) {
                    self.reply_sem.add_permits(kib);
                }
            }
            Some(common::RuntimeEvent::ToolCall {
                id,
                op_name,
                input,
                input_bytes,
            }) => self.handle_tool_call(id, op_name, input, input_bytes),
            Some(common::RuntimeEvent::Result {
                stored_writes,
                error_text,
                spill_reads,
            }) => {
                self.handle_runtime_result(stored_writes, error_text, spill_reads)
                    .await
            }
            ev @ (Some(common::RuntimeEvent::ThreadPanicked)
            | Some(common::RuntimeEvent::WorkerFailed(_))
            | None) => self.handle_runtime_failure(ev),
        }
    }

    fn handle_tool_call(
        &mut self,
        id: String,
        op_name: String,
        input: Box<RawValue>,
        input_bytes: usize,
    ) {
        let started = Instant::now();
        let audit_op = format!("code:{op_name}");
        let bit = self.hand.code_mode().op_bit(&op_name);
        if bit == 0 || (self.allowed_mask & bit) == 0 {
            record_audit_sync(
                self.hand.audit(),
                &self.initial_principal,
                &audit_op,
                started,
                false,
            );
            self.cmd_tx.send_error_nonblocking(
                id,
                format!("Operation `{op_name}` is not permitted in this cell"),
                Some("permission_denied".to_string()),
                Some("Inspect your token scopes or call help().".to_string()),
            );
            return;
        }
        let Some(input_reservation) = try_reserve_bytes(
            &self.pending_input_bytes,
            input_bytes.max(1),
            common::MAX_PENDING_HOST_BYTES_PER_CELL,
        ) else {
            drop(input);
            record_audit_sync(
                self.hand.audit(),
                &self.initial_principal,
                &audit_op,
                started,
                false,
            );
            self.cmd_tx.send_error_nonblocking(
                id,
                format!(
                    "Pending nested tool input buffer exceeded ({} bytes); await existing calls first",
                    common::MAX_PENDING_HOST_BYTES_PER_CELL
                ),
                Some("capacity_exceeded".to_string()),
                Some("Await existing nested tool calls before queuing more.".to_string()),
            );
            return;
        };
        let is_durable_task = matches!(
            op_name.as_str(),
            "Edit" | "Write" | "ApplyPatch" | "Delete" | "Rename" | "Recover"
        );
        let call = NestedToolCall {
            id,
            op_name,
            input,
            audit_op,
            started,
            hand: self.hand.clone(),
            fallback_principal: self.initial_principal.clone(),
            cred_id: self.initial_principal.credential_id.clone(),
            read_only: self.read_only,
            tx: self.cmd_tx.clone(),
            cell_sem: Arc::clone(&self.cell_tool_slots),
            global_sem: Arc::clone(&self.global_tool_slots),
            reply_slots: Arc::clone(&self.reply_sem),
            reply_budget_kib: self.reply_budget_kib,
            inflight_replies: Arc::clone(&self.inflight_reply_kib),
            tasks: Arc::clone(&self.active_tasks),
            cancelled: Arc::clone(&self.tools_cancelled),
            default_cwd: self.cell_cwd.clone(),
            active_live_tail: Arc::clone(&self.active_live_tail),
            is_durable_task,
        };
        self.tool_tasks.retain(|t| !t.is_finished());
        self.tool_tasks.push(tokio::spawn(execute_nested_tool_call(
            call,
            input_reservation,
        )));
    }

    async fn handle_runtime_result(
        &mut self,
        stored_writes: Vec<common::StoredWrite>,
        error_text: Option<String>,
        spill_reads: u64,
    ) {
        if spill_reads > 0 {
            self.hand
                .audit()
                .telemetry()
                .record_spill_reads(spill_reads);
        }
        if !stored_writes.is_empty() {
            let still_valid = self
                .hand
                .refresh_principal(&self.initial_principal.credential_id)
                .await
                .is_some();
            if still_valid {
                merge_store(&self.stores, &self.store_key, stored_writes);
            }
        }
        if let Some(ref err) = error_text
            && host_bridge::has_sandbox_tip(err)
        {
            self.hand.audit().telemetry().record_sandbox_tip();
        }
        self.abort_tools();
        if error_text.is_none() {
            self.guard.finish_cleanly();
        } else {
            self.guard.stop_runtime_and_tasks();
        }
        let status = if error_text.is_some() {
            CellStatus::Failed
        } else {
            CellStatus::Completed
        };
        self.cell_status
            .store(encode_cell_status(status), Ordering::Release);
        self.terminal = Some(TerminalState {
            status,
            error: error_text,
            at: tokio::time::Instant::now(),
        });
    }

    fn handle_runtime_failure(&mut self, ev: Option<common::RuntimeEvent>) {
        let msg = match ev {
            Some(common::RuntimeEvent::ThreadPanicked) => {
                "JS runtime worker thread panicked".to_string()
            }
            Some(common::RuntimeEvent::WorkerFailed(msg)) => msg,
            None => "JS runtime ended without returning a result".to_string(),
            _ => unreachable!(),
        };
        self.abort_tools();
        self.guard.stop_runtime_and_tasks();
        self.cell_status
            .store(encode_cell_status(CellStatus::Failed), Ordering::Release);
        self.terminal = Some(TerminalState {
            status: CellStatus::Failed,
            error: Some(msg),
            at: tokio::time::Instant::now(),
        });
    }

    /// Returns `true` when the actor loop should break.
    fn handle_actor_request(&mut self, req: Option<ActorRequest>) -> bool {
        match req {
            Some(ActorRequest::Observe {
                yield_time,
                max_tokens,
                reply,
            }) => self.handle_observe(yield_time, max_tokens, reply),
            Some(ActorRequest::Terminate { max_tokens, reply }) => {
                self.handle_terminate(max_tokens, reply);
                true
            }
            None => {
                self.abort_tools();
                true
            }
        }
    }

    fn handle_observe(
        &mut self,
        yield_time: Duration,
        max_tokens: usize,
        reply: oneshot::Sender<CellOutput>,
    ) -> bool {
        let started = tokio::time::Instant::now();
        if let Some(ref term) = self.terminal {
            if !reply.is_closed() {
                let term_status = term.status;
                let term_error = term.error.clone();
                let (items, truncated) = self.drain_with_spill(max_tokens);
                let bytes = items_byte_len(&items);
                match reply.send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status: term_status,
                    wall_time_ms: 0,
                    items,
                    error: term_error,
                    truncated,
                    live_tail: None,
                }) {
                    Ok(()) => {
                        self.hand
                            .audit()
                            .telemetry()
                            .record_cell_output_bytes((bytes) as u64);
                        self.record_terminal_outcome(term_status, truncated);
                        return true;
                    }
                    Err(unsent) => self.out.restore_front(unsent.items),
                }
            }
            return false;
        }
        if let Some(prev) = self.observer.take()
            && !prev.reply.is_closed()
        {
            let (items, truncated) = self.drain_with_spill(prev.max_tokens);
            let bytes = items_byte_len(&items);
            let live_tail = self.snapshot_live_tail();
            match prev.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Yielded,
                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                items,
                error: None,
                truncated,
                live_tail,
            }) {
                Ok(()) => {
                    let tel = self.hand.audit().telemetry();
                    tel.record_cell_output_bytes((bytes) as u64);
                    tel.record_cell_outcome(CellOutcome::Yielded, truncated);
                }
                Err(unsent) => self.out.restore_front(unsent.items),
            }
        }
        self.yield_pending = false;
        self.observer = Some(PendingObserver {
            deadline: started + yield_time,
            started,
            max_tokens,
            reply,
        });
        false
    }

    fn handle_terminate(&mut self, max_tokens: usize, reply: Option<oneshot::Sender<CellOutput>>) {
        self.abort_tools();
        self.guard.stop_runtime_and_tasks();
        let (status, error) = match &self.terminal {
            Some(term) => (term.status, term.error.clone()),
            None => (CellStatus::Terminated, None),
        };
        if let Some(prev) = self.observer.take() {
            let _ = prev.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status,
                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                items: Vec::new(),
                error: error.clone(),
                truncated: false,
                live_tail: None,
            });
        }
        let mut was_truncated = false;
        if let Some(reply) = reply {
            let (items, truncated) = self.drain_with_spill(max_tokens);
            let bytes = items_byte_len(&items);
            was_truncated = truncated;
            if reply
                .send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status,
                    wall_time_ms: 0,
                    items,
                    error,
                    truncated,
                    live_tail: None,
                })
                .is_ok()
            {
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_output_bytes((bytes) as u64);
            }
        }
        self.record_terminal_outcome(status, was_truncated);
    }

    async fn run(
        mut self,
        mut event_rx: tokio_mpsc::UnboundedReceiver<common::RuntimeEvent>,
        mut req_rx: tokio_mpsc::UnboundedReceiver<ActorRequest>,
    ) {
        let mut armed_wake = self
            .observer
            .as_ref()
            .map(|o| o.deadline.min(self.hard_deadline))
            .unwrap_or(self.hard_deadline);
        let sleep = tokio::time::sleep_until(armed_wake);
        tokio::pin!(sleep);
        let mut sleep_elapsed = false;

        loop {
            if self.try_deliver_terminal() {
                break;
            }

            let now = tokio::time::Instant::now();
            let effective_deadline = self.effective_deadline();
            if now >= effective_deadline {
                self.handle_deadline_expired();
                break;
            }

            if self.yield_pending
                && let Some(obs) = self.observer.take()
            {
                self.yield_pending = false;
                if !self.deliver_yielded(obs) {
                    self.abort_tools();
                    break;
                }
            }

            let next_wake = self
                .observer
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
                event = event_rx.recv(), if self.terminal.is_none() => {
                    self.handle_runtime_event(event).await;
                }
                req = req_rx.recv() => {
                    if self.handle_actor_request(req) {
                        break;
                    }
                }
                () = async {
                    if let Some(obs) = self.observer.as_mut() {
                        obs.reply.closed().await;
                    }
                }, if self.observer.is_some() => {
                    self.observer = None;
                    if !self.cell_id_delivered {
                        self.abort_tools();
                        break;
                    }
                }
                () = &mut sleep, if !sleep_elapsed => {
                    sleep_elapsed = true;
                    if tokio::time::Instant::now() >= effective_deadline {
                        continue;
                    }
                    if let Some(obs) = self.observer.take() {
                        self.yield_pending = false;
                        if !self.deliver_yielded(obs) {
                            self.abort_tools();
                            break;
                        }
                    }
                }
            }
        }

        let final_status = self
            .terminal
            .as_ref()
            .map_or(CellStatus::Terminated, |t| t.status);
        self.record_terminal_outcome(final_status, false);

        req_rx.close();
        drop(self.guard);
    }
}

pub(super) async fn run_cell_actor(args: CellActorArgs) {
    let (actor, event_rx, req_rx) = CellActor::new(args);
    actor.run(event_rx, req_rx).await;
}
