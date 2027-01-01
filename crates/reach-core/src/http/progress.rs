//! Lightweight MCP `notifications/progress` stage heartbeat for long-running `Exec` / `Wait` calls.
//!
//! Emits periodic progress updates ONLY when the client supplies a `progressToken` AND the call
//! runs longer than 2 seconds, keeping fast calls and token-less requests on zero-overhead JSON
//! responses (zero task spawn, zero heap allocation when `progressToken` is absent).

use crate::{
    audit::Telemetry, code_mode::CellStageTracker, terminal::Terminals, util::lock_or_recover,
};
use rmcp::{
    model::ProgressNotificationParam,
    service::{RequestContext, RoleServer},
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub(crate) const MAX_PROGRESS_MESSAGE_LEN: usize = 120;

/// Request-scoped stage slot decoupling SSE keepalive lifetime from `CellHandle` yield/resume.
///
/// Created ONLY when `_meta.progressToken` is present on an incoming MCP `tools/call` request.
/// When `Exec` yields `c_<hex>`, dropping the request's keepalive guard releases only this slot
/// without touching `CellHandle.stage`; a subsequent `Wait({ id: "c_<hex>" })` creates a fresh
/// `ProgressStageSlot` and rebinds the same `Arc<CellStageTracker>` seamlessly.
pub(crate) struct ProgressStageSlot {
    owner_id: String,
    terminals: Arc<Terminals>,
    cell_stage: Mutex<Option<Arc<CellStageTracker>>>,
}

impl ProgressStageSlot {
    pub(crate) fn new(owner_id: String, terminals: Arc<Terminals>) -> Self {
        Self {
            owner_id,
            terminals,
            cell_stage: Mutex::new(None),
        }
    }

    pub(crate) fn bind_cell(&self, stage: Arc<CellStageTracker>) {
        *lock_or_recover(&self.cell_stage) = Some(stage);
    }

    pub(crate) fn sample_status_hint(&self) -> Option<String> {
        let bound = lock_or_recover(&self.cell_stage).clone();
        if let Some(stage) = bound {
            return stage.format_stage_hint();
        }
        let active = self.terminals.active_count_for(&self.owner_id);
        (active > 0).then(|| format!("active_procs={active}"))
    }
}

/// Format an ASCII-only `<= 120`-byte progress status message.
pub(crate) fn format_progress_message(op_label: &str, elapsed: u64, extra: Option<&str>) -> String {
    let clean_op: String = op_label
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect();
    let clean_extra: String = extra
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect();

    let raw = if clean_extra.is_empty() {
        format!("{clean_op} running ({elapsed}s)")
    } else {
        format!("{clean_op} running ({elapsed}s, {clean_extra})")
    };

    if raw.len() <= MAX_PROGRESS_MESSAGE_LEN {
        raw
    } else {
        let mut out = raw[..MAX_PROGRESS_MESSAGE_LEN.saturating_sub(4)].to_owned();
        out.push_str("...)");
        out
    }
}

pub(super) async fn progress_keepalive_loop<F, Fut>(
    stop: CancellationToken,
    ct: CancellationToken,
    initial_delay: Duration,
    period: Duration,
    mut on_tick: F,
) where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started_at = Instant::now();
    tokio::select! {
        _ = stop.cancelled() => return,
        _ = ct.cancelled() => return,
        _ = tokio::time::sleep(initial_delay) => {}
    }
    let mut interval = tokio::time::interval(period);
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ct.cancelled() => break,
            _ = interval.tick() => {
                let elapsed = started_at.elapsed().as_secs();
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = ct.cancelled() => break,
                    keep_going = on_tick(elapsed) => {
                        if !keep_going {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Emit SSE progress heartbeats ONLY when the client supplied a `progressToken` AND the
/// operation runs > 2s, reporting zero-PII integer-templated stage milestones.
/// When `progressToken` is absent, allocates zero slots and spawns zero tasks.
pub(super) fn spawn_progress_keepalive(
    ctx: &RequestContext<RoleServer>,
    op_label: String,
    telemetry: Arc<Telemetry>,
    owner_id: &str,
    terminals: &Arc<Terminals>,
) -> (
    Option<Arc<ProgressStageSlot>>,
    Option<CancellationToken>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let Some(token) = ctx.meta.get_progress_token() else {
        return (None, None, None);
    };
    let stop = CancellationToken::new();

    let slot = Arc::new(ProgressStageSlot::new(
        owner_id.to_owned(),
        Arc::clone(terminals),
    ));
    let slot_for_task = Arc::clone(&slot);
    let stop_inner = stop.clone();
    let ct_inner = ctx.ct.clone();
    let peer_inner = ctx.peer.clone();

    let handle = tokio::spawn(async move {
        progress_keepalive_loop(
            stop_inner,
            ct_inner,
            Duration::from_secs(2),
            Duration::from_secs(3),
            |elapsed| {
                let extra = slot_for_task.sample_status_hint();
                let msg = format_progress_message(&op_label, elapsed, extra.as_deref());
                let param =
                    ProgressNotificationParam::new(token.clone(), elapsed as f64).with_message(msg);
                let peer = peer_inner.clone();
                let tel = Arc::clone(&telemetry);
                async move {
                    if peer.notify_progress(param).await.is_ok() {
                        tel.record_progress_notification();
                        true
                    } else {
                        false
                    }
                }
            },
        )
        .await;
    });

    (Some(slot), Some(stop), Some(handle))
}
