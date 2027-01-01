//! Cell actor lifecycle, event-loop dispatch, spill-to-store, live tail, and structured cleanup guard.
pub(super) mod delivery;
mod events;
pub(super) mod payload;

use crate::{
    auth::Principal,
    code_mode::{
        common,
        finished::FinishedCellRegistry,
        output::OutputBuffer,
        store::StoreRegistry,
        telemetry::{CellTelemetryStore, InnerToolCallStat},
        types::{
            ActorRequest, CellHandle, CellStatus, CellSummary, CodeModeHost,
            MAX_INFLIGHT_TOOLS_PER_CELL, PendingObserver, TaskTracker, TerminalState,
        },
    },
    process::LiveTail,
    util::lock_or_recover,
};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc as tokio_mpsc};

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
    pub(super) inflight_output_bytes: Arc<AtomicUsize>,
    pub(super) event_rx: tokio_mpsc::UnboundedReceiver<common::RuntimeEvent>,
    pub(super) req_rx: tokio_mpsc::UnboundedReceiver<ActorRequest>,
    pub(super) initial_observer: PendingObserver,
    pub(super) cell_lifetime: Duration,
    pub(super) finished_cell_ttl: Duration,
    pub(super) cells: Arc<Mutex<HashMap<String, CellHandle>>>,
    pub(super) finished_cells: Arc<Mutex<FinishedCellRegistry>>,
    pub(super) recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    pub(super) cell_status: Arc<AtomicU8>,
    pub(super) stage: Arc<crate::code_mode::stage::CellStageTracker>,
    pub(super) started_at: tokio::time::Instant,
    pub(super) stores: Arc<RwLock<StoreRegistry>>,
    pub(super) global_tool_slots: Arc<Semaphore>,
    pub(super) redact_secrets: bool,
    pub(super) telemetry: Arc<CellTelemetryStore>,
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
    inflight_output_bytes: Arc<AtomicUsize>,
    finished_cells: Arc<Mutex<FinishedCellRegistry>>,
    finished_cell_ttl: Duration,
    recent_closed: Arc<Mutex<VecDeque<(String, CellSummary)>>>,
    cell_status: Arc<AtomicU8>,
    stage: Arc<crate::code_mode::stage::CellStageTracker>,
    started_at: tokio::time::Instant,
    stores: Arc<RwLock<StoreRegistry>>,
    global_tool_slots: Arc<Semaphore>,
    redact_secrets: bool,
    telemetry: Arc<CellTelemetryStore>,
    recorded_calls: Arc<Mutex<Vec<InnerToolCallStat>>>,
    returned_bytes_total: usize,
    spilled_any: bool,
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
        args.hand
            .audit()
            .telemetry()
            .record_cell_start_for_agent(args.initial_principal.client_kind);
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
            inflight_output_bytes: args.inflight_output_bytes,
            finished_cells: args.finished_cells,
            finished_cell_ttl: args.finished_cell_ttl,
            recent_closed: args.recent_closed,
            cell_status: args.cell_status,
            stage: args.stage,
            started_at: args.started_at,
            stores: args.stores,
            global_tool_slots: args.global_tool_slots,
            redact_secrets: args.redact_secrets,
            telemetry: args.telemetry,
            recorded_calls: Arc::new(Mutex::new(Vec::new())),
            returned_bytes_total: 0,
            spilled_any: false,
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

    fn abort_tools(&mut self) {
        for t in self.tool_tasks.drain(..) {
            t.abort();
        }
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
            if self.terminal.is_some() {
                self.park_terminal_and_drain(&mut req_rx);
                break;
            }

            let now = tokio::time::Instant::now();
            let effective_deadline = self.hard_deadline;
            if now >= effective_deadline {
                self.handle_deadline_expired(&mut req_rx);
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
                event = event_rx.recv(), if self.terminal.is_none() => {
                    self.handle_runtime_event(event).await;
                }
                req = req_rx.recv() => {
                    if self.handle_actor_request(req, &mut req_rx) {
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
                    if let Some(mut obs) = self.observer.take() {
                        if let Some(grace) = obs.sync_grace_remaining.take()
                            && !self.yield_pending
                            && self.has_recent_live_tail(2_000)
                        {
                            obs.deadline =
                                (tokio::time::Instant::now() + grace).min(effective_deadline);
                            self.observer = Some(obs);
                            continue;
                        }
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
