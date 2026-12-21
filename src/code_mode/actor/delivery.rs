//! Output draining with spill-to-store, live-tail snapshots, observer delivery, and termination.
use super::CellActor;
use crate::{
    audit::telemetry::CellOutcome,
    code_mode::{
        common,
        store::spill_text_entry,
        types::{
            CellOutput, CellStatus, CellSummary, MAX_RECENT_CLOSED_CELLS, PendingObserver,
            encode_cell_status,
        },
    },
    process::{LiveTail, LiveTailSnapshot},
    util::lock_or_recover,
};
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::oneshot;

const LIVE_TAIL_DELTA_BYTES: usize = 1024;

pub(super) fn items_byte_len(items: &[common::OutputItem]) -> usize {
    items
        .iter()
        .map(|i| match i {
            common::OutputItem::Text { text } => text.len(),
            common::OutputItem::Image { bytes, .. } => *bytes,
        })
        .sum()
}

impl CellActor {
    pub(super) fn drain_with_spill(
        &mut self,
        max_tokens: usize,
    ) -> (Vec<common::OutputItem>, bool) {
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

    pub(super) fn snapshot_live_tail(&self) -> Option<LiveTailSnapshot> {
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

    pub(super) fn deliver_yielded(&mut self, obs: PendingObserver) -> bool {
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

    pub(super) fn record_terminal_outcome(&mut self, status: CellStatus, truncated: bool) {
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

    /// Always deliver an already-reached terminal state to an attached observer first.
    /// Returns `true` when the actor loop should terminate.
    pub(super) fn try_deliver_terminal(&mut self) -> bool {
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

    pub(super) fn handle_deadline_expired(&mut self) {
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

    pub(super) fn handle_terminate(
        &mut self,
        max_tokens: usize,
        reply: Option<oneshot::Sender<CellOutput>>,
    ) {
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
}
