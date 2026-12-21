//! Output draining with spill-to-store, live-tail snapshots, observer delivery, and termination.
use super::CellActor;
use crate::{
    audit::telemetry::CellOutcome,
    code_mode::{
        common, output,
        store::spill_text_entry,
        types::{
            CellOutput, CellStatus, CellSummary, MAX_IMAGES_PER_RESPONSE, MAX_RECENT_CLOSED_CELLS,
            PendingObserver, encode_cell_status,
        },
    },
    process::{LiveTail, LiveTailSnapshot},
    util::lock_or_recover,
};
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::oneshot;

const LIVE_TAIL_DELTA_BYTES: usize = 1024;

struct PendingSpill {
    key: String,
    val: common::SharedRawJson,
    bytes: usize,
}

fn drain_raw_snapshot(out: &mut output::OutputBuffer) -> (Vec<common::OutputItem>, bool) {
    let (mut raw_items, first_trunc) = out.drain(usize::MAX / 4, None);
    let first_img_count = raw_items
        .iter()
        .filter(|i| matches!(i, common::OutputItem::Image { .. }))
        .count();
    let runtime_truncated = if first_img_count >= MAX_IMAGES_PER_RESPONSE {
        let (mut more, second_trunc) = out.drain(usize::MAX / 4, None);
        raw_items.append(&mut more);
        second_trunc
    } else {
        first_trunc
    };
    (raw_items, runtime_truncated)
}

fn drain_snapshot_with_deferred_spill(
    stores: &Arc<std::sync::Mutex<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    raw_items: &[common::OutputItem],
    runtime_truncated: bool,
    max_tokens: usize,
) -> (Vec<common::OutputItem>, bool, Option<PendingSpill>) {
    let mut working: VecDeque<common::OutputItem> = raw_items.iter().cloned().collect();
    let mut pending: Option<PendingSpill> = None;
    let mut cb = |raw: &str| {
        let (key, val, bytes) = spill_text_entry(stores, store_key, raw)?;
        pending = Some(PendingSpill {
            key: key.clone(),
            val,
            bytes,
        });
        Some(key)
    };
    let (items, truncated) =
        output::drain_budgeted(&mut working, max_tokens, runtime_truncated, Some(&mut cb));
    (items, truncated, pending)
}

fn rollback_spill_entry(
    stores: &Arc<std::sync::Mutex<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    key: &str,
) {
    let mut reg = lock_or_recover(stores);
    if let Some(bucket) = reg.buckets.get_mut(store_key) {
        let before = bucket.spills.len();
        bucket.spills.retain(|e| e.key != key);
        if bucket.spills.len() < before
            && key.strip_prefix("_out_").and_then(|n| n.parse::<u64>().ok())
                == Some(bucket.spill_seq)
        {
            bucket.spill_seq = bucket.spill_seq.saturating_sub(1);
        }
    }
}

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
    fn commit_spill(&self, pending: PendingSpill) {
        self.hand.audit().telemetry().record_spill_to_store();
        if self.terminal.is_none() {
            self.cmd_tx
                .send_inject_spill_nonblocking(pending.key, pending.val, pending.bytes);
        }
    }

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
        let (raw_items, runtime_truncated) = drain_raw_snapshot(&mut self.out);
        let (items, truncated, pending_spill) = drain_snapshot_with_deferred_spill(
            &self.stores,
            &self.store_key,
            &raw_items,
            runtime_truncated,
            obs.max_tokens,
        );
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
                if let Some(pending) = pending_spill {
                    self.commit_spill(pending);
                }
                self.cell_id_delivered = true;
                let tel = self.hand.audit().telemetry();
                tel.record_cell_output_bytes((bytes) as u64);
                tel.record_cell_outcome(CellOutcome::Yielded, truncated);
                true
            }
            Err(_) => {
                if let Some(pending) = pending_spill {
                    rollback_spill_entry(&self.stores, &self.store_key, &pending.key);
                }
                if !self.cell_id_delivered {
                    return false;
                }
                self.out.restore_front(raw_items);
                if runtime_truncated {
                    self.out.mark_truncated();
                }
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
        let (raw_items, runtime_truncated) = drain_raw_snapshot(&mut self.out);
        let (items, truncated, pending_spill) = drain_snapshot_with_deferred_spill(
            &self.stores,
            &self.store_key,
            &raw_items,
            runtime_truncated,
            obs.max_tokens,
        );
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
                if let Some(pending) = pending_spill {
                    self.commit_spill(pending);
                }
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_output_bytes((bytes) as u64);
                self.record_terminal_outcome(term_status, truncated);
                true
            }
            Err(_) => {
                if let Some(pending) = pending_spill {
                    rollback_spill_entry(&self.stores, &self.store_key, &pending.key);
                }
                if !self.cell_id_delivered {
                    return true;
                }
                self.out.restore_front(raw_items);
                if runtime_truncated {
                    self.out.mark_truncated();
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_mode::store::{StoreRegistry, get_spill};
    use std::sync::Mutex;

    #[test]
    fn deferred_spill_rollback_preserves_seq_and_raw_snapshot() {
        let stores = Arc::new(Mutex::new(StoreRegistry::default()));
        let mut out = output::OutputBuffer::default();
        let payload = "HEAD_LINE\n".to_string()
            + &"middle_payload_line_0123456789\n".repeat(40)
            + "TAIL_LINE";
        out.push(common::OutputItem::Text {
            text: payload.clone(),
        });

        let (raw_items, runtime_truncated) = drain_raw_snapshot(&mut out);
        assert!(!runtime_truncated);
        let (items, truncated, pending) =
            drain_snapshot_with_deferred_spill(&stores, "cred-rb", &raw_items, runtime_truncated, 80);
        assert!(truncated);
        let Some(pending) = pending else {
            panic!("expected pending spill");
        };
        assert_eq!(pending.key, "_out_1");
        assert_eq!(items.len(), 1);
        assert!(get_spill(&stores, "cred-rb", "_out_1").is_some());

        // Simulate failed delivery: rollback spill and restore original untruncated snapshot.
        rollback_spill_entry(&stores, "cred-rb", &pending.key);
        out.restore_front(raw_items);
        if runtime_truncated {
            out.mark_truncated();
        }

        assert!(get_spill(&stores, "cred-rb", "_out_1").is_none());
        let seq = lock_or_recover(&stores)
            .buckets
            .get("cred-rb")
            .map_or(0, |b| b.spill_seq);
        assert_eq!(seq, 0);

        let (restored, restored_trunc) = out.drain(usize::MAX / 4, None);
        assert!(!restored_trunc);
        assert_eq!(restored.len(), 1);
        match &restored[0] {
            common::OutputItem::Text { text } => {
                assert_eq!(text, &payload);
                assert!(!text.contains("saved in load(\"_out_"));
            }
            _ => panic!("expected text item"),
        }
    }
}
