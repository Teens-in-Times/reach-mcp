//! Output draining with spill-to-store, live-tail snapshots, observer delivery, and termination.
use super::CellActor;
use crate::{
    audit::telemetry::CellOutcome,
    code_mode::{
        common, output,
        store::{SpillCommit, rollback_spill_commit, spill_text_entry_reversible},
        types::{
            ActorRequest, BYTES_PER_TOKEN, CellOutput, CellStatus, CellSummary, FinishedCell,
            MAX_IMAGES_PER_RESPONSE, MAX_RECENT_CLOSED_CELLS, PendingObserver, TerminalState,
            encode_cell_status,
        },
    },
    process::{LiveTail, LiveTailSnapshot},
    util::lock_or_recover,
};
use std::{
    collections::VecDeque,
    sync::{Arc, atomic::Ordering},
};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

const LIVE_TAIL_DELTA_BYTES: usize = 1024;

type PendingSpill = SpillCommit;

fn drain_raw_snapshot(out: &mut output::OutputBuffer) -> (Vec<common::OutputItem>, bool) {
    out.drain_raw()
}

fn fits_budget_without_mutation(raw_items: &[common::OutputItem], max_tokens: usize) -> bool {
    let max_bytes = max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let mut total_text_bytes = 0usize;
    let mut images = 0usize;
    for item in raw_items {
        match item {
            common::OutputItem::Text { text } => {
                total_text_bytes = total_text_bytes
                    .saturating_add(text.len())
                    .saturating_add(usize::from(!text.ends_with('\n')));
                if total_text_bytes > max_bytes {
                    return false;
                }
            }
            common::OutputItem::Image { .. } => {
                images += 1;
                if images > MAX_IMAGES_PER_RESPONSE {
                    return false;
                }
            }
        }
    }
    true
}

/// Apply token/image budgeting with deferred spill without cloning `raw_items` on the common
/// in-budget path. Returns `(items_to_send, truncated, pending_spill, rollback_original)`:
/// - `rollback_original == None` means `items_to_send` is the unmodified `raw_items` and can be
///   recovered directly from `Err(failed_output.items)` on a failed `oneshot::send`.
/// - `rollback_original == Some(orig)` means truncation/spill ran and `orig` holds the lossless
///   pre-truncation snapshot for rollback.
pub(in crate::code_mode) fn prepare_delivery_snapshot(
    stores: &Arc<std::sync::Mutex<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    raw_items: Vec<common::OutputItem>,
    runtime_truncated: bool,
    max_tokens: usize,
) -> (
    Vec<common::OutputItem>,
    bool,
    Option<PendingSpill>,
    Option<Vec<common::OutputItem>>,
) {
    if fits_budget_without_mutation(&raw_items, max_tokens) {
        return (raw_items, runtime_truncated, None, None);
    }
    let mut working: VecDeque<common::OutputItem> = raw_items.iter().cloned().collect();
    let mut pending: Option<PendingSpill> = None;
    let mut cb = |raw: &str| {
        let commit = spill_text_entry_reversible(stores, store_key, raw)?;
        let key = commit.key.clone();
        pending = Some(commit);
        Some(key)
    };
    let (items, truncated) =
        output::drain_budgeted(&mut working, max_tokens, runtime_truncated, Some(&mut cb));
    (items, truncated, pending, Some(raw_items))
}

#[cfg(test)]
fn drain_snapshot_with_deferred_spill(
    stores: &Arc<std::sync::Mutex<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    raw_items: &[common::OutputItem],
    runtime_truncated: bool,
    max_tokens: usize,
) -> (Vec<common::OutputItem>, bool, Option<PendingSpill>) {
    let (items, truncated, pending, _) = prepare_delivery_snapshot(
        stores,
        store_key,
        raw_items.to_vec(),
        runtime_truncated,
        max_tokens,
    );
    (items, truncated, pending)
}

pub(in crate::code_mode) fn items_byte_len(items: &[common::OutputItem]) -> usize {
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

    pub(super) fn drain_snapshot_deferred(
        &mut self,
        max_tokens: usize,
    ) -> (
        Vec<common::OutputItem>,
        bool,
        Option<PendingSpill>,
        Option<Vec<common::OutputItem>>,
        bool,
    ) {
        let (raw_items, runtime_truncated) = drain_raw_snapshot(&mut self.out);
        let (items, truncated, pending_spill, rollback_items) = prepare_delivery_snapshot(
            &self.stores,
            &self.store_key,
            raw_items,
            runtime_truncated,
            max_tokens,
        );
        (
            items,
            truncated,
            pending_spill,
            rollback_items,
            runtime_truncated,
        )
    }

    pub(super) fn commit_pending_spill(&self, pending: Option<PendingSpill>) {
        if let Some(p) = pending {
            self.commit_spill(p);
        }
    }

    pub(super) fn rollback_pending_spill(
        &mut self,
        pending: Option<PendingSpill>,
        rollback_items: Option<Vec<common::OutputItem>>,
        failed_output: CellOutput,
        runtime_truncated: bool,
    ) {
        if let Some(p) = pending {
            rollback_spill_commit(&self.stores, &self.store_key, p);
        }
        let restore = rollback_items.unwrap_or(failed_output.items);
        self.out.restore_front(restore);
        if runtime_truncated {
            self.out.mark_truncated();
        }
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
        let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
            self.drain_snapshot_deferred(obs.max_tokens);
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
                self.commit_pending_spill(pending_spill);
                self.cell_id_delivered = true;
                let tel = self.hand.audit().telemetry();
                tel.record_cell_output_bytes((bytes) as u64);
                tel.record_cell_outcome(CellOutcome::Yielded, truncated);
                true
            }
            Err(failed_output) => {
                self.rollback_pending_spill(
                    pending_spill,
                    rollback_items,
                    failed_output,
                    runtime_truncated,
                );
                self.cell_id_delivered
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
        let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
            self.drain_snapshot_deferred(obs.max_tokens);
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
                self.commit_pending_spill(pending_spill);
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_output_bytes((bytes) as u64);
                self.record_terminal_outcome(term_status, truncated);
                true
            }
            Err(failed_output) => {
                self.rollback_pending_spill(
                    pending_spill,
                    rollback_items,
                    failed_output,
                    runtime_truncated,
                );
                !self.cell_id_delivered
            }
        }
    }

    /// Park an unclaimed terminal cell into `finished_cells` before closing `req_rx` and removing
    /// the active `cells` handle, then drain any racing `Observe`/`Terminate` requests cleanly.
    ///
    /// Ordering (`finished_cells.insert` -> `req_rx.close` -> `cells.remove` -> `req_rx.try_recv`)
    /// uses strictly single-lock critical sections while guaranteeing zero race window for
    /// concurrent `Wait`/`Cancel` callers.
    pub(super) fn park_terminal_and_drain(
        &mut self,
        req_rx: &mut tokio_mpsc::UnboundedReceiver<ActorRequest>,
    ) {
        let Some(ref term) = self.terminal else {
            return;
        };
        let status = term.status;
        let error = term.error.clone();
        let finished_at = term.at;
        if !self.cell_id_delivered {
            req_rx.close();
            self.record_terminal_outcome(status, false);
            return;
        }
        let (raw_items, runtime_truncated) = drain_raw_snapshot(&mut self.out);
        let approx_bytes = items_byte_len(&raw_items);
        let ttl = self.finished_cell_ttl;
        {
            let mut reg = lock_or_recover(&self.finished_cells);
            reg.insert(
                FinishedCell {
                    owner: self.store_key.clone(),
                    cell_id: self.cell_id.clone(),
                    status,
                    error,
                    raw_items,
                    runtime_truncated,
                    approx_bytes,
                    finished_at,
                    audit: Some(Arc::clone(self.hand.audit())),
                },
                ttl,
            );
        }
        req_rx.close();
        lock_or_recover(&self.guard.cells).remove(&self.cell_id);

        while let Ok(req) = req_rx.try_recv() {
            let (max_tokens, reply) = match req {
                ActorRequest::Observe {
                    max_tokens, reply, ..
                } => (max_tokens, Some(reply)),
                ActorRequest::Terminate { max_tokens, reply } => (max_tokens, reply),
            };
            let Some(reply) = reply else {
                continue;
            };
            if reply.is_closed() {
                continue;
            }
            let maybe_fc = {
                let mut reg = lock_or_recover(&self.finished_cells);
                reg.take_owned(
                    &self.store_key,
                    &self.cell_id,
                    tokio::time::Instant::now(),
                    ttl,
                )
            };
            let Some(fc) = maybe_fc else {
                continue;
            };
            let (items, truncated, pending_spill, rollback_items) = prepare_delivery_snapshot(
                &self.stores,
                &fc.owner,
                fc.raw_items,
                fc.runtime_truncated,
                max_tokens,
            );
            let bytes = items_byte_len(&items);
            match reply.send(CellOutput {
                cell_id: fc.cell_id.clone(),
                status: fc.status,
                wall_time_ms: 0,
                items,
                error: fc.error.clone(),
                truncated,
                live_tail: None,
            }) {
                Ok(()) => {
                    self.commit_pending_spill(pending_spill);
                    if let Some(ref audit) = fc.audit {
                        audit.telemetry().record_cell_output_bytes(bytes as u64);
                    }
                    self.record_terminal_outcome(fc.status, truncated);
                }
                Err(failed_output) => {
                    if let Some(p) = pending_spill {
                        rollback_spill_commit(&self.stores, &fc.owner, p);
                    }
                    let restored = rollback_items.unwrap_or(failed_output.items);
                    let restored_bytes = items_byte_len(&restored);
                    let mut reg = lock_or_recover(&self.finished_cells);
                    reg.insert(
                        FinishedCell {
                            owner: fc.owner,
                            cell_id: fc.cell_id,
                            status: fc.status,
                            error: fc.error,
                            raw_items: restored,
                            runtime_truncated: fc.runtime_truncated,
                            approx_bytes: restored_bytes,
                            finished_at: fc.finished_at,
                            audit: fc.audit,
                        },
                        ttl,
                    );
                }
            }
        }
        self.record_terminal_outcome(status, false);
    }

    pub(super) fn handle_deadline_expired(
        &mut self,
        req_rx: &mut tokio_mpsc::UnboundedReceiver<ActorRequest>,
    ) {
        self.abort_tools();
        self.guard.stop_runtime_and_tasks();
        let mut delivered = false;
        let mut was_truncated = false;
        if let Some(obs) = self.observer.take()
            && !obs.reply.is_closed()
        {
            let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
                self.drain_snapshot_deferred(obs.max_tokens);
            let bytes = items_byte_len(&items);
            was_truncated = truncated;
            match obs.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Terminated,
                wall_time_ms: obs.started.elapsed().as_millis() as u64,
                items,
                error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                truncated,
                live_tail: None,
            }) {
                Ok(()) => {
                    self.commit_pending_spill(pending_spill);
                    self.hand
                        .audit()
                        .telemetry()
                        .record_cell_output_bytes((bytes) as u64);
                    delivered = true;
                }
                Err(failed_output) => {
                    self.rollback_pending_spill(
                        pending_spill,
                        rollback_items,
                        failed_output,
                        runtime_truncated,
                    );
                }
            }
        }
        if !delivered && self.cell_id_delivered {
            if self.terminal.is_none() {
                self.terminal = Some(TerminalState {
                    status: CellStatus::Terminated,
                    error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                    at: tokio::time::Instant::now(),
                });
            }
            self.park_terminal_and_drain(req_rx);
            return;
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
            let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
                self.drain_snapshot_deferred(max_tokens);
            let bytes = items_byte_len(&items);
            was_truncated = truncated;
            match reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status,
                wall_time_ms: 0,
                items,
                error,
                truncated,
                live_tail: None,
            }) {
                Ok(()) => {
                    self.commit_pending_spill(pending_spill);
                    self.hand
                        .audit()
                        .telemetry()
                        .record_cell_output_bytes((bytes) as u64);
                }
                Err(failed_output) => {
                    self.rollback_pending_spill(
                        pending_spill,
                        rollback_items,
                        failed_output,
                        runtime_truncated,
                    );
                }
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
        let (items, truncated, pending) = drain_snapshot_with_deferred_spill(
            &stores,
            "cred-rb",
            &raw_items,
            runtime_truncated,
            80,
        );
        assert!(truncated);
        let Some(pending) = pending else {
            panic!("expected pending spill");
        };
        assert_eq!(pending.key, "_out_1");
        assert_eq!(items.len(), 1);
        assert!(get_spill(&stores, "cred-rb", "_out_1").is_some());

        // Simulate failed delivery: rollback spill and restore original untruncated snapshot.
        rollback_spill_commit(&stores, "cred-rb", pending);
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

    #[test]
    fn drain_raw_snapshot_preserves_all_ten_images_and_truncated_flag() {
        let mut out = crate::code_mode::output::OutputBuffer::default();
        for i in 0..10 {
            out.push(common::OutputItem::Image {
                mime_type: "image/png".to_string(),
                data: format!("img{i}"),
                bytes: 4,
            });
        }
        let (items, runtime_truncated) = drain_raw_snapshot(&mut out);
        assert_eq!(items.len(), 10);
        assert!(!runtime_truncated);
        let stores = Arc::new(std::sync::Mutex::new(
            crate::code_mode::store::StoreRegistry::default(),
        ));
        let (delivered, delivered_trunc, _) = drain_snapshot_with_deferred_spill(
            &stores,
            "cred-img",
            &items,
            runtime_truncated,
            usize::MAX / 4,
        );
        assert_eq!(delivered.len(), 8);
        assert!(delivered_trunc);
        out.restore_front(items);
        if runtime_truncated {
            out.mark_truncated();
        }
        let (restored, restored_trunc) = drain_raw_snapshot(&mut out);
        assert_eq!(restored.len(), 10);
        assert!(!restored_trunc);
    }
}
