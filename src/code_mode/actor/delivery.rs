//! Observer delivery, terminal parking, and deferred spill commit/rollback state flow.
use super::{
    CellActor,
    payload::{PendingSpill, drain_raw_snapshot, items_byte_len, prepare_delivery_snapshot},
};
use crate::{
    audit::telemetry::CellOutcome,
    code_mode::{
        common,
        finished::FinishedCell,
        output::{CollectedOutput, RawSnapshot},
        store::rollback_spill_commit,
        types::{
            ActorRequest, CellOutput, CellStatus, CellSummary, MAX_RECENT_CLOSED_CELLS,
            PendingObserver, TerminalState, encode_cell_status,
        },
    },
    util::lock_or_recover,
};
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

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
        Option<RawSnapshot>,
        bool,
    ) {
        let raw = drain_raw_snapshot(&mut self.out);
        let runtime_truncated = raw.runtime_truncated;
        let (items, truncated, pending_spill, rollback_snapshot) =
            prepare_delivery_snapshot(&self.stores, &self.store_key, raw, max_tokens);
        (
            items,
            truncated,
            pending_spill,
            rollback_snapshot,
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
        rollback_snapshot: Option<RawSnapshot>,
        failed_output: CellOutput,
        runtime_truncated: bool,
    ) {
        if let Some(p) = pending {
            rollback_spill_commit(&self.stores, &self.store_key, p);
        }
        let restore = rollback_snapshot.unwrap_or_else(|| RawSnapshot {
            collected: CollectedOutput {
                items: failed_output.items,
                gaps: Vec::new(),
            },
            runtime_truncated,
        });
        self.out.restore_front(restore);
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
        let raw = drain_raw_snapshot(&mut self.out);
        let approx_bytes = raw.approx_bytes();
        let ttl = self.finished_cell_ttl;
        {
            let mut reg = lock_or_recover(&self.finished_cells);
            reg.insert(
                FinishedCell {
                    owner: self.store_key.clone(),
                    cell_id: self.cell_id.clone(),
                    status,
                    error,
                    raw,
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
            let fc_runtime_truncated = fc.raw.runtime_truncated;
            let (items, truncated, pending_spill, rollback_snapshot) =
                prepare_delivery_snapshot(&self.stores, &fc.owner, fc.raw, max_tokens);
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
                    let restored = rollback_snapshot.unwrap_or_else(|| RawSnapshot {
                        collected: CollectedOutput {
                            items: failed_output.items,
                            gaps: Vec::new(),
                        },
                        runtime_truncated: fc_runtime_truncated,
                    });
                    let restored_bytes = restored.approx_bytes();
                    let mut reg = lock_or_recover(&self.finished_cells);
                    reg.insert(
                        FinishedCell {
                            owner: fc.owner,
                            cell_id: fc.cell_id,
                            status: fc.status,
                            error: fc.error,
                            raw: restored,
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
        let mut was_truncated = false;
        let reply_open = reply.as_ref().is_some_and(|r| !r.is_closed());
        if let Some(prev) = self.observer.take() {
            if !reply_open && !prev.reply.is_closed() {
                let (items, truncated, pending_spill, rollback_snapshot, runtime_truncated) =
                    self.drain_snapshot_deferred(prev.max_tokens);
                let bytes = items_byte_len(&items);
                was_truncated = truncated;
                match prev.reply.send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status,
                    wall_time_ms: prev.started.elapsed().as_millis() as u64,
                    items,
                    error: error.clone(),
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
                            rollback_snapshot,
                            failed_output,
                            runtime_truncated,
                        );
                    }
                }
            } else {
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
        }
        if reply_open && let Some(reply) = reply {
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
