//! Cell actor lifecycle, event-loop dispatch, and structured cleanup guard.
use crate::{
    audit::telemetry::CellOutcome,
    auth::Principal,
    code_mode::{
        common, host_bridge,
        nested_call::{
            NestedToolCall, cancel_background_shells, collect_terminal_bg_shells,
            execute_nested_tool_call, record_audit_sync, try_reserve_bytes,
        },
        output::OutputBuffer,
        store::{StoreRegistry, merge_store},
        types::{
            ActorRequest, CellHandle, CellOutput, CellStatus, CodeModeHost,
            MAX_INFLIGHT_TOOLS_PER_CELL, PendingObserver, TERMINAL_GRACE_TTL, TaskTracker,
            TerminalState,
        },
    },
    util::lock_or_recover,
};
use serde_json::value::RawValue;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc, oneshot};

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
    pub(super) stores: Arc<Mutex<StoreRegistry>>,
    pub(super) global_tool_slots: Arc<Semaphore>,
}

fn deliver_yielded(
    cell_id: &str,
    hand: &dyn CodeModeHost,
    out: &mut OutputBuffer,
    obs: PendingObserver,
    cell_id_delivered: &mut bool,
) -> bool {
    if obs.reply.is_closed() {
        return *cell_id_delivered;
    }
    let (items, truncated) = out.drain(obs.max_tokens);
    match obs.reply.send(CellOutput {
        cell_id: cell_id.to_owned(),
        status: CellStatus::Yielded,
        wall_time_ms: obs.started.elapsed().as_millis() as u64,
        items,
        error: None,
        truncated,
        background_shell_tasks: Vec::new(),
    }) {
        Ok(()) => {
            *cell_id_delivered = true;
            hand.audit()
                .telemetry()
                .record_cell_outcome(CellOutcome::Yielded, truncated);
            true
        }
        Err(unsent) => {
            if !*cell_id_delivered {
                // Caller disconnected before ever receiving `cell_id`; do not leak quota.
                return false;
            }
            out.restore_front(unsent.items);
            true
        }
    }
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
    running_shell_tasks: Arc<Mutex<Vec<String>>>,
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
            running_shell_tasks: Arc::new(Mutex::new(Vec::new())),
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

    fn record_terminal_outcome(&mut self, status: CellStatus, truncated: bool) {
        if self.outcome_recorded {
            return;
        }
        self.outcome_recorded = true;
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
        let (items, truncated) = self.out.drain(obs.max_tokens);
        let bg = collect_terminal_bg_shells(
            term.status,
            self.hand.as_ref(),
            &self.initial_principal.id,
            &self.running_shell_tasks,
        );
        let term_status = term.status;
        match obs.reply.send(CellOutput {
            cell_id: self.cell_id.clone(),
            status: term_status,
            wall_time_ms: obs.started.elapsed().as_millis() as u64,
            items,
            error: term.error.clone(),
            truncated,
            background_shell_tasks: bg,
        }) {
            Ok(()) => {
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
        if self.terminal.is_none() {
            cancel_background_shells(
                self.hand.as_ref(),
                &self.initial_principal.id,
                &self.running_shell_tasks,
            );
        }
        let mut was_truncated = false;
        if let Some(obs) = self.observer.take() {
            let (items, truncated) = self.out.drain(obs.max_tokens);
            was_truncated = truncated;
            let _ = obs.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Terminated,
                wall_time_ms: obs.started.elapsed().as_millis() as u64,
                items,
                error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                truncated,
                background_shell_tasks: Vec::new(),
            });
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
                // Ignore stale yield requests when nobody is currently observing.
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
            }) => self.handle_runtime_result(stored_writes, error_text).await,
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
        let obs_deadline = if op_name == "Shell" {
            self.observer.as_ref().map(|obs| obs.deadline)
        } else {
            None
        };
        let is_durable_task = matches!(
            op_name.as_str(),
            "Shell" | "Edit" | "Write" | "ApplyPatch" | "Delete" | "Rename" | "Recover"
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
            obs_deadline,
            bg_shells: Arc::clone(&self.running_shell_tasks),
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
    ) {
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
        self.terminal = Some(TerminalState {
            status: if error_text.is_some() {
                CellStatus::Failed
            } else {
                CellStatus::Completed
            },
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
                let (items, truncated) = self.out.drain(max_tokens);
                let bg = collect_terminal_bg_shells(
                    term.status,
                    self.hand.as_ref(),
                    &self.initial_principal.id,
                    &self.running_shell_tasks,
                );
                let term_status = term.status;
                match reply.send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status: term_status,
                    wall_time_ms: 0,
                    items,
                    error: term.error.clone(),
                    truncated,
                    background_shell_tasks: bg,
                }) {
                    Ok(()) => {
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
            let (items, truncated) = self.out.drain(prev.max_tokens);
            match prev.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Yielded,
                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                items,
                error: None,
                truncated,
                background_shell_tasks: Vec::new(),
            }) {
                Ok(()) => {
                    self.hand
                        .audit()
                        .telemetry()
                        .record_cell_outcome(CellOutcome::Yielded, truncated);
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
        if self.terminal.is_none() {
            cancel_background_shells(
                self.hand.as_ref(),
                &self.initial_principal.id,
                &self.running_shell_tasks,
            );
        }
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
                background_shell_tasks: Vec::new(),
            });
        }
        let mut was_truncated = false;
        if let Some(reply) = reply {
            let (items, truncated) = self.out.drain(max_tokens);
            was_truncated = truncated;
            let bg = collect_terminal_bg_shells(
                status,
                self.hand.as_ref(),
                &self.initial_principal.id,
                &self.running_shell_tasks,
            );
            let _ = reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status,
                wall_time_ms: 0,
                items,
                error,
                truncated,
                background_shell_tasks: bg,
            });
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
            // 1. Always deliver an already-reached terminal state to an attached observer first.
            if self.try_deliver_terminal() {
                break;
            }

            // 2. Check hard lifetime / terminal grace TTL BEFORE flushing `yield_pending` so a cell
            //    at its deadline returns `Terminated` (+ error) instead of `Yielded` + `NotFound`.
            let now = tokio::time::Instant::now();
            let effective_deadline = self.effective_deadline();
            if now >= effective_deadline {
                self.handle_deadline_expired();
                break;
            }

            // 3. Flush observer if `yield_control()` was requested while observing.
            if self.yield_pending
                && let Some(obs) = self.observer.take()
            {
                self.yield_pending = false;
                if !deliver_yielded(
                    &self.cell_id,
                    self.hand.as_ref(),
                    &mut self.out,
                    obs,
                    &mut self.cell_id_delivered,
                ) {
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
                        // Initial caller disconnected before ever receiving `cell_id`; do not leak quota.
                        self.abort_tools();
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
                    if let Some(obs) = self.observer.take() {
                        self.yield_pending = false;
                        if !deliver_yielded(&self.cell_id, self.hand.as_ref(), &mut self.out, obs, &mut self.cell_id_delivered) {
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
