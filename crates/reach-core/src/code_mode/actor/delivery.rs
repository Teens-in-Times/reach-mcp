//! Observer delivery, terminal parking, and deferred spill commit/rollback state flow.
use super::{
    CellActor,
    payload::{
        PendingSpill, drain_raw_snapshot, items_byte_len, prepare_delivery_snapshot_with_redaction,
        saved_delivery_bytes,
    },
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

fn truncate_error_summary(err: &str) -> String {
    const MAX_BYTES: usize = 200;
    if err.len() <= MAX_BYTES {
        return err.to_string();
    }
    let mut end = MAX_BYTES;
    while end > 0 && !err.is_char_boundary(end) {
        end -= 1;
    }
    err[..end].to_string()
}

impl CellActor {
    fn already_finished_output(&self, status: CellStatus, error: Option<&str>) -> CellOutput {
        let err_summary = error.map(truncate_error_summary);
        let text = match err_summary.as_deref() {
            Some(err_s) => {
                format!("Output was already consumed or expired (last error: {err_s}).")
            }
            None => "Output was already consumed or expired from the retention buffer.".to_string(),
        };
        CellOutput {
            cell_id: self.cell_id.clone(),
            status,
            wall_time_ms: self.started_at.elapsed().as_millis() as u64,
            items: vec![common::OutputItem::Text { text }],
            error: None,
            truncated: false,
            already_finished: true,
            live_tail: None,
        }
    }

    fn close_and_drain_consumed_requests(
        &self,
        req_rx: &mut tokio_mpsc::UnboundedReceiver<ActorRequest>,
        status: CellStatus,
        error: Option<&str>,
    ) {
        req_rx.close();
        lock_or_recover(&self.guard.cells).remove(&self.cell_id);
        while let Ok(req) = req_rx.try_recv() {
            let reply = match req {
                ActorRequest::Observe { reply, .. } => Some(reply),
                ActorRequest::Terminate { reply, .. } => reply,
            };
            if let Some(reply) = reply
                && !reply.is_closed()
            {
                let _ = reply.send(self.already_finished_output(status, error));
            }
        }
    }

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
            prepare_delivery_snapshot_with_redaction(
                &self.stores,
                &self.store_key,
                raw,
                max_tokens,
                self.redact_secrets,
            );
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
        let saved_bytes = saved_delivery_bytes(bytes, rollback_items.as_ref());
        let live_tail = self.snapshot_live_tail();
        match obs.reply.send(CellOutput {
            cell_id: self.cell_id.clone(),
            status: CellStatus::Yielded,
            wall_time_ms: obs.started.elapsed().as_millis() as u64,
            items,
            error: None,
            truncated,
            already_finished: false,
            live_tail,
        }) {
            Ok(()) => {
                if pending_spill.is_some() {
                    self.spilled_any = true;
                }
                self.returned_bytes_total = self.returned_bytes_total.saturating_add(bytes);
                self.commit_pending_spill(pending_spill);
                self.cell_id_delivered = true;
                let tel = self.hand.audit().telemetry();
                tel.record_cell_delivery_for_agent(
                    self.initial_principal.client_kind,
                    bytes as u64,
                    saved_bytes,
                );
                tel.record_cell_outcome_for_agent(
                    self.initial_principal.client_kind,
                    CellOutcome::Yielded,
                    truncated,
                );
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

    fn publish_recent_closed_once(&self, status: CellStatus, error: Option<&str>) {
        self.cell_status
            .store(encode_cell_status(status), Ordering::Release);
        let mut closed = lock_or_recover(&self.recent_closed);
        if closed
            .iter()
            .rev()
            .any(|(owner, s)| owner == &self.store_key && s.id == self.cell_id)
        {
            return;
        }
        let error_summary = error.map(truncate_error_summary);
        if closed.len() >= MAX_RECENT_CLOSED_CELLS {
            closed.pop_front();
        }
        closed.push_back((
            self.store_key.clone(),
            CellSummary {
                id: self.cell_id.clone(),
                status,
                wall_time_ms: self.started_at.elapsed().as_millis() as u64,
                error_summary,
            },
        ));
    }

    pub(super) fn record_terminal_outcome(&mut self, status: CellStatus, truncated: bool) {
        let err = self.terminal.as_ref().and_then(|t| t.error.clone());
        self.record_terminal_outcome_with_error(status, truncated, err.as_deref());
    }

    pub(super) fn record_terminal_outcome_with_error(
        &mut self,
        status: CellStatus,
        truncated: bool,
        error: Option<&str>,
    ) {
        if self.outcome_recorded {
            return;
        }
        self.outcome_recorded = true;
        self.publish_recent_closed_once(status, error);
        let outcome = match status {
            CellStatus::Completed => CellOutcome::Completed,
            CellStatus::Failed => CellOutcome::Failed,
            CellStatus::Terminated => CellOutcome::Cancelled,
            CellStatus::Yielded => CellOutcome::Yielded,
        };
        self.hand.audit().telemetry().record_cell_outcome_for_agent(
            self.initial_principal.client_kind,
            outcome,
            truncated,
        );
        let calls = lock_or_recover(&self.recorded_calls).clone();
        let raw_intermediate_bytes: usize = calls
            .iter()
            .map(|c| c.raw_bytes)
            .fold(0usize, usize::saturating_add)
            .max(self.returned_bytes_total);
        self.telemetry
            .record(crate::code_mode::telemetry::CellTelemetryRecord {
                cell_id: self.cell_id.clone(),
                principal: self.initial_principal.id.clone(),
                read_only: self.read_only,
                ok: status == CellStatus::Completed,
                spilled: self.spilled_any,
                duration_ms: self.started_at.elapsed().as_millis() as u64,
                tool_call_count: calls.len(),
                raw_intermediate_bytes,
                returned_bytes: self.returned_bytes_total,
                estimated_tokens_saved: 0,
                ts_unix: crate::util::now_secs(),
                calls,
            });
    }

    pub(super) fn scrub_error(&self, msg: String) -> String {
        if self.redact_secrets {
            crate::util::redact::redact_secrets(&msg).into_owned()
        } else {
            msg
        }
    }

    pub(super) fn record_delivered_bytes(&mut self, bytes: usize, spilled: bool) {
        if spilled {
            self.spilled_any = true;
        }
        self.returned_bytes_total = self.returned_bytes_total.saturating_add(bytes);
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
        let term_error = term.error.clone().map(|e| self.scrub_error(e));
        let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
            self.drain_snapshot_deferred(obs.max_tokens);
        let bytes = items_byte_len(&items);
        let saved_bytes = saved_delivery_bytes(bytes, rollback_items.as_ref());
        match obs.reply.send(CellOutput {
            cell_id: self.cell_id.clone(),
            status: term_status,
            wall_time_ms: obs.started.elapsed().as_millis() as u64,
            items,
            error: term_error,
            truncated,
            already_finished: false,
            live_tail: None,
        }) {
            Ok(()) => {
                self.record_delivered_bytes(bytes, pending_spill.is_some());
                self.commit_pending_spill(pending_spill);
                self.hand
                    .audit()
                    .telemetry()
                    .record_cell_delivery_for_agent(
                        self.initial_principal.client_kind,
                        bytes as u64,
                        saved_bytes,
                    );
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
        let error = term.error.clone().map(|e| self.scrub_error(e));
        let error_for_consumed = error.clone();
        let finished_at = term.at;
        if !self.cell_id_delivered {
            self.record_terminal_outcome(status, false);
            self.close_and_drain_consumed_requests(req_rx, status, error_for_consumed.as_deref());
            return;
        }
        let raw = drain_raw_snapshot(&mut self.out);
        let approx_bytes = raw.approx_bytes();
        let ttl = self.finished_cell_ttl;
        // Defer cell telemetry recording into `FinishedCell` so `returned_bytes` and `spilled`
        // reflect the exact budgeted delivery when `Wait({ id })` consumes it (or actual yielded
        // bytes if it expires/evicts unconsumed).
        let pending_telemetry = if !self.outcome_recorded {
            let calls = lock_or_recover(&self.recorded_calls).clone();
            let raw_intermediate_bytes: usize = calls
                .iter()
                .map(|c| c.raw_bytes)
                .fold(0usize, usize::saturating_add)
                .max(self.returned_bytes_total.saturating_add(approx_bytes));
            Some(crate::code_mode::finished::PendingParkedTelemetry::new(
                Arc::clone(&self.telemetry),
                crate::code_mode::telemetry::CellTelemetryRecord {
                    cell_id: self.cell_id.clone(),
                    principal: self.initial_principal.id.clone(),
                    read_only: self.read_only,
                    ok: status == CellStatus::Completed,
                    spilled: self.spilled_any,
                    duration_ms: self.started_at.elapsed().as_millis() as u64,
                    tool_call_count: calls.len(),
                    raw_intermediate_bytes,
                    returned_bytes: self.returned_bytes_total,
                    estimated_tokens_saved: 0,
                    ts_unix: crate::util::now_secs(),
                    calls,
                },
            ))
        } else {
            None
        };
        {
            let mut reg = lock_or_recover(&self.finished_cells);
            reg.insert(
                FinishedCell {
                    owner: self.store_key.clone(),
                    client_kind: self.initial_principal.client_kind,
                    cell_id: self.cell_id.clone(),
                    status,
                    error,
                    raw,
                    approx_bytes,
                    finished_at,
                    audit: Some(Arc::clone(self.hand.audit())),
                    pending_telemetry,
                },
                ttl,
            );
        }
        self.publish_recent_closed_once(status, error_for_consumed.as_deref());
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
            let Some(mut fc) = maybe_fc else {
                let _ =
                    reply.send(self.already_finished_output(status, error_for_consumed.as_deref()));
                continue;
            };
            let fc_runtime_truncated = fc.raw.runtime_truncated;
            let (items, truncated, pending_spill, rollback_snapshot) =
                prepare_delivery_snapshot_with_redaction(
                    &self.stores,
                    &fc.owner,
                    fc.raw,
                    max_tokens,
                    self.redact_secrets,
                );
            let bytes = items_byte_len(&items);
            let saved_bytes = saved_delivery_bytes(bytes, rollback_snapshot.as_ref());
            match reply.send(CellOutput {
                cell_id: fc.cell_id.clone(),
                status: fc.status,
                wall_time_ms: 0,
                items,
                error: fc.error.clone(),
                truncated,
                already_finished: false,
                live_tail: None,
            }) {
                Ok(()) => {
                    let did_spill = pending_spill.is_some();
                    self.record_delivered_bytes(bytes, did_spill);
                    self.commit_pending_spill(pending_spill);
                    let audit = fc.audit.as_deref().unwrap_or_else(|| self.hand.audit());
                    audit.telemetry().record_cell_delivery_for_agent(
                        fc.client_kind,
                        bytes as u64,
                        saved_bytes,
                    );
                    let outcome = match fc.status {
                        CellStatus::Completed => CellOutcome::Completed,
                        CellStatus::Failed => CellOutcome::Failed,
                        CellStatus::Terminated => CellOutcome::Cancelled,
                        CellStatus::Yielded => CellOutcome::Yielded,
                    };
                    if let Some(mut pt) = fc.pending_telemetry.take() {
                        pt.finish_consumed(bytes, did_spill);
                        self.outcome_recorded = true;
                        audit.telemetry().record_cell_outcome_for_agent(
                            fc.client_kind,
                            outcome,
                            truncated,
                        );
                    } else if !self.outcome_recorded {
                        self.outcome_recorded = true;
                        audit.telemetry().record_cell_outcome_for_agent(
                            fc.client_kind,
                            outcome,
                            truncated,
                        );
                    }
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
                            client_kind: fc.client_kind,
                            cell_id: fc.cell_id,
                            status: fc.status,
                            error: fc.error,
                            raw: restored,
                            approx_bytes: restored_bytes,
                            finished_at: fc.finished_at,
                            audit: fc.audit,
                            pending_telemetry: fc.pending_telemetry,
                        },
                        ttl,
                    );
                }
            }
        }
        if !self.outcome_recorded {
            // Outcome audit counter recorded here; per-cell telemetry ring stays owned by
            // `FinishedCell.pending_telemetry` until consumed or evicted (never double-counted).
            self.outcome_recorded = true;
            let outcome = match status {
                CellStatus::Completed => CellOutcome::Completed,
                CellStatus::Failed => CellOutcome::Failed,
                CellStatus::Terminated => CellOutcome::Cancelled,
                CellStatus::Yielded => CellOutcome::Yielded,
            };
            self.hand.audit().telemetry().record_cell_outcome_for_agent(
                self.initial_principal.client_kind,
                outcome,
                false,
            );
        }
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
            let saved_bytes = saved_delivery_bytes(bytes, rollback_items.as_ref());
            was_truncated = truncated;
            match obs.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Terminated,
                wall_time_ms: obs.started.elapsed().as_millis() as u64,
                items,
                error: Some("Cell exceeded maximum 10-minute lifetime".to_string()),
                truncated,
                already_finished: false,
                live_tail: None,
            }) {
                Ok(()) => {
                    self.record_delivered_bytes(bytes, pending_spill.is_some());
                    self.commit_pending_spill(pending_spill);
                    self.hand
                        .audit()
                        .telemetry()
                        .record_cell_delivery_for_agent(
                            self.initial_principal.client_kind,
                            bytes as u64,
                            saved_bytes,
                        );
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
        let (final_status, final_err) = match self.terminal.as_ref() {
            Some(t) => (t.status, t.error.clone()),
            None => (
                CellStatus::Terminated,
                Some("Cell exceeded maximum 10-minute lifetime".to_string()),
            ),
        };
        self.record_terminal_outcome_with_error(final_status, was_truncated, final_err.as_deref());
        self.close_and_drain_consumed_requests(req_rx, final_status, final_err.as_deref());
    }

    pub(super) fn handle_terminate(
        &mut self,
        max_tokens: usize,
        reply: Option<oneshot::Sender<CellOutput>>,
        req_rx: &mut tokio_mpsc::UnboundedReceiver<ActorRequest>,
    ) {
        self.abort_tools();
        self.guard.stop_runtime_and_tasks();
        let (status, error) = match &self.terminal {
            Some(term) => (term.status, term.error.clone().map(|e| self.scrub_error(e))),
            None => (CellStatus::Terminated, None),
        };
        let mut delivered = false;
        let mut was_truncated = false;
        let reply_open = reply.as_ref().is_some_and(|r| !r.is_closed());
        if let Some(prev) = self.observer.take() {
            if !reply_open && !prev.reply.is_closed() {
                let (items, truncated, pending_spill, rollback_snapshot, runtime_truncated) =
                    self.drain_snapshot_deferred(prev.max_tokens);
                let bytes = items_byte_len(&items);
                let saved_bytes = saved_delivery_bytes(bytes, rollback_snapshot.as_ref());
                was_truncated = truncated;
                match prev.reply.send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status,
                    wall_time_ms: prev.started.elapsed().as_millis() as u64,
                    items,
                    error: error.clone(),
                    truncated,
                    already_finished: false,
                    live_tail: None,
                }) {
                    Ok(()) => {
                        self.record_delivered_bytes(bytes, pending_spill.is_some());
                        self.commit_pending_spill(pending_spill);
                        self.hand
                            .audit()
                            .telemetry()
                            .record_cell_delivery_for_agent(
                                self.initial_principal.client_kind,
                                bytes as u64,
                                saved_bytes,
                            );
                        delivered = true;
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
                    already_finished: false,
                    live_tail: None,
                });
            }
        }
        if reply_open && let Some(reply) = reply {
            let (items, truncated, pending_spill, rollback_items, runtime_truncated) =
                self.drain_snapshot_deferred(max_tokens);
            let bytes = items_byte_len(&items);
            let saved_bytes = saved_delivery_bytes(bytes, rollback_items.as_ref());
            was_truncated = truncated;
            match reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status,
                wall_time_ms: 0,
                items,
                error: error.clone(),
                truncated,
                already_finished: false,
                live_tail: None,
            }) {
                Ok(()) => {
                    self.record_delivered_bytes(bytes, pending_spill.is_some());
                    self.commit_pending_spill(pending_spill);
                    self.hand
                        .audit()
                        .telemetry()
                        .record_cell_delivery_for_agent(
                            self.initial_principal.client_kind,
                            bytes as u64,
                            saved_bytes,
                        );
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
                    status,
                    error,
                    at: tokio::time::Instant::now(),
                });
            }
            self.park_terminal_and_drain(req_rx);
            return;
        }
        self.record_terminal_outcome(status, was_truncated);
        self.close_and_drain_consumed_requests(req_rx, status, error.as_deref());
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CellActor, CellActorArgs};
    use super::*;
    use crate::code_mode::{
        finished::FinishedCellRegistry,
        store::StoreRegistry,
        types::{CodeModeHost, PendingObserver},
    };
    use std::{
        collections::{HashMap, VecDeque},
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU8},
        },
        time::Duration,
    };
    use tokio::sync::Semaphore;

    fn make_actor_with_output(
        cell_id: &str,
        cell_id_delivered: bool,
        text: &str,
    ) -> (
        CellActor,
        tokio_mpsc::UnboundedReceiver<ActorRequest>,
        oneshot::Receiver<CellOutput>,
        Arc<Mutex<FinishedCellRegistry>>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("auth.json");
        crate::auth::Store::default().save(&auth_file).unwrap();
        let cfg = crate::Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            default_cwd: dir.path().to_path_buf(),
            shell: crate::ShellKind::Auto,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (dir.path().join("state")).clone(),
            config_file: Default::default(),
            auth_file: auth_file.clone(),
            state_dir: dir.path().join("state"),
            tickets_file: (dir.path().join("state")).join("login-tickets.json"),
        };
        let hand: Arc<dyn CodeModeHost> = Arc::new(crate::engine::Hand::open(cfg).unwrap());
        let (writer_tx, _writer_rx) = tokio_mpsc::channel(4);
        let cmd_tx = common::RuntimeSender::V8Worker {
            tx: writer_tx,
            stopper: Arc::new(|| {}),
            cell_active: Arc::new(AtomicBool::new(true)),
            cell_seq: 1,
            retry_inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let (_event_tx, event_rx) = tokio_mpsc::unbounded_channel();
        let (_req_tx, req_rx) = tokio_mpsc::unbounded_channel();
        let (obs_tx, obs_rx) = oneshot::channel();
        let finished_cells = Arc::new(Mutex::new(FinishedCellRegistry::default()));
        let principal = crate::auth::Principal {
            credential_id: "cred-1".into(),
            id: "dev".into(),
            scopes: vec!["read".into()],
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            default_cwd: None,
            request_default_cwd: None,
            client_kind: crate::types::CodingAgentKind::Generic,
        };
        let (mut actor, _event_rx, req_rx) = CellActor::new(CellActorArgs {
            cell_id: cell_id.into(),
            hand,
            initial_principal: principal,
            read_only: true,
            cell_cwd: None,
            store_key: "dev".into(),
            allowed_mask: 0,
            cmd_tx,
            terminated_flag: Arc::new(AtomicBool::new(false)),
            yield_queued: Arc::new(AtomicBool::new(false)),
            inflight_output_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            event_rx,
            req_rx,
            initial_observer: PendingObserver {
                deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                started: tokio::time::Instant::now(),
                max_tokens: 4096,
                reply: obs_tx,
                sync_grace_remaining: None,
            },
            cell_lifetime: Duration::from_secs(60),
            finished_cell_ttl: Duration::from_secs(60),
            cells: Arc::new(Mutex::new(HashMap::new())),
            finished_cells: Arc::clone(&finished_cells),
            recent_closed: Arc::new(Mutex::new(VecDeque::new())),
            cell_status: Arc::new(AtomicU8::new(0)),
            stage: crate::code_mode::stage::CellStageTracker::new(),
            started_at: tokio::time::Instant::now(),
            stores: Arc::new(std::sync::RwLock::new(StoreRegistry::default())),
            global_tool_slots: Arc::new(Semaphore::new(4)),
            redact_secrets: false,
            telemetry: Arc::new(crate::code_mode::telemetry::CellTelemetryStore::default()),
        });
        actor.cell_id_delivered = cell_id_delivered;
        actor.out.push(common::OutputItem::Text {
            text: text.to_string(),
        });
        (actor, req_rx, obs_rx, finished_cells, dir)
    }

    #[tokio::test]
    async fn handle_terminate_parks_buffered_output_when_prev_observer_dropped() {
        let (mut actor, mut req_rx, obs_rx, finished_cells, _dir) =
            make_actor_with_output("cell-park-prev", true, "saved-prev-output");
        drop(obs_rx);
        actor.handle_terminate(4096, None, &mut req_rx);

        let fc = lock_or_recover(&finished_cells)
            .take_owned(
                "dev",
                "cell-park-prev",
                tokio::time::Instant::now(),
                Duration::from_secs(60),
            )
            .expect("buffered output must be parked in finished_cells");
        assert_eq!(fc.status, CellStatus::Terminated);
        assert!(fc.raw.collected.items.iter().any(|item| matches!(
            item,
            common::OutputItem::Text { text } if text == "saved-prev-output"
        )));
    }

    #[tokio::test]
    async fn handle_terminate_parks_buffered_output_when_reply_dropped() {
        let (mut actor, mut req_rx, obs_rx, finished_cells, _dir) =
            make_actor_with_output("cell-park-reply", true, "saved-reply-output");
        let (reply_tx, reply_rx) = oneshot::channel();
        drop(obs_rx);
        drop(reply_rx);
        actor.handle_terminate(4096, Some(reply_tx), &mut req_rx);

        let fc = lock_or_recover(&finished_cells)
            .take_owned(
                "dev",
                "cell-park-reply",
                tokio::time::Instant::now(),
                Duration::from_secs(60),
            )
            .expect("buffered output must be parked in finished_cells");
        assert_eq!(fc.status, CellStatus::Terminated);
        assert!(fc.raw.collected.items.iter().any(|item| matches!(
            item,
            common::OutputItem::Text { text } if text == "saved-reply-output"
        )));
    }

    #[tokio::test]
    async fn handle_terminate_does_not_park_when_cell_id_undelivered() {
        let (mut actor, mut req_rx, obs_rx, finished_cells, _dir) =
            make_actor_with_output("cell-no-park", false, "ephemeral-output");
        drop(obs_rx);
        actor.handle_terminate(4096, None, &mut req_rx);

        assert!(
            lock_or_recover(&finished_cells)
                .take_owned(
                    "dev",
                    "cell-no-park",
                    tokio::time::Instant::now(),
                    Duration::from_secs(60),
                )
                .is_none()
        );
    }

    #[tokio::test]
    async fn bug08_park_terminal_and_drain_replies_structured_already_finished_to_second_observer()
    {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("auth.json");
        crate::auth::Store::default().save(&auth_file).unwrap();
        let cfg = crate::Config {
            listen: "127.0.0.1:42374".parse().unwrap(),
            default_cwd: dir.path().to_path_buf(),
            shell: crate::ShellKind::Auto,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: dir.path().join("state"),
            config_file: Default::default(),
            auth_file,
            state_dir: dir.path().join("state"),
            tickets_file: dir.path().join("state").join("login-tickets.json"),
        };
        let hand: Arc<dyn CodeModeHost> = Arc::new(crate::engine::Hand::open(cfg).unwrap());
        let (writer_tx, _writer_rx) = tokio_mpsc::channel(4);
        let cmd_tx = common::RuntimeSender::V8Worker {
            tx: writer_tx,
            stopper: Arc::new(|| {}),
            cell_active: Arc::new(AtomicBool::new(true)),
            cell_seq: 1,
            retry_inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let (_event_tx, event_rx) = tokio_mpsc::unbounded_channel();
        let (req_tx, req_rx) = tokio_mpsc::unbounded_channel();
        let (obs_tx, obs_rx) = oneshot::channel();
        let finished_cells = Arc::new(Mutex::new(FinishedCellRegistry::default()));
        let principal = crate::auth::Principal {
            credential_id: "cred-1".into(),
            id: "dev".into(),
            scopes: vec!["read".into()],
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            default_cwd: None,
            request_default_cwd: None,
            client_kind: crate::types::CodingAgentKind::Generic,
        };
        let (mut actor, _event_rx, mut req_rx) = CellActor::new(CellActorArgs {
            cell_id: "cell-bug08".into(),
            hand,
            initial_principal: principal,
            read_only: true,
            cell_cwd: None,
            store_key: "dev".into(),
            allowed_mask: 0,
            cmd_tx,
            terminated_flag: Arc::new(AtomicBool::new(false)),
            yield_queued: Arc::new(AtomicBool::new(false)),
            inflight_output_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            event_rx,
            req_rx,
            initial_observer: PendingObserver {
                deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                started: tokio::time::Instant::now(),
                max_tokens: 4096,
                reply: obs_tx,
                sync_grace_remaining: None,
            },
            cell_lifetime: Duration::from_secs(60),
            finished_cell_ttl: Duration::from_secs(60),
            cells: Arc::new(Mutex::new(HashMap::new())),
            finished_cells,
            recent_closed: Arc::new(Mutex::new(VecDeque::new())),
            cell_status: Arc::new(AtomicU8::new(0)),
            stage: crate::code_mode::stage::CellStageTracker::new(),
            started_at: tokio::time::Instant::now(),
            stores: Arc::new(std::sync::RwLock::new(StoreRegistry::default())),
            global_tool_slots: Arc::new(Semaphore::new(4)),
            redact_secrets: false,
            telemetry: Arc::new(crate::code_mode::telemetry::CellTelemetryStore::default()),
        });
        drop(obs_rx);
        let _ = actor.observer.take();
        actor.cell_id_delivered = true;
        actor.out.push(common::OutputItem::Text {
            text: "final-cell-payload".to_string(),
        });
        actor.terminal = Some(TerminalState {
            status: CellStatus::Completed,
            error: None,
            at: tokio::time::Instant::now(),
        });

        let (r1_tx, r1_rx) = oneshot::channel();
        let (r2_tx, r2_rx) = oneshot::channel();
        req_tx
            .send(ActorRequest::Observe {
                yield_time: Duration::from_millis(100),
                max_tokens: 4096,
                reply: r1_tx,
            })
            .unwrap();
        req_tx
            .send(ActorRequest::Observe {
                yield_time: Duration::from_millis(100),
                max_tokens: 4096,
                reply: r2_tx,
            })
            .unwrap();

        actor.park_terminal_and_drain(&mut req_rx);

        let out1 = r1_rx.await.expect("first observer gets final output");
        assert_eq!(out1.status, CellStatus::Completed);
        assert!(!out1.already_finished);
        assert!(matches!(
            out1.items.first(),
            Some(common::OutputItem::Text { text }) if text == "final-cell-payload"
        ));

        let out2 = r2_rx
            .await
            .expect("second concurrent observer must NOT have its oneshot dropped");
        assert_eq!(out2.status, CellStatus::Completed);
        assert!(out2.already_finished);
        assert!(matches!(
            out2.items.first(),
            Some(common::OutputItem::Text { text }) if text.contains("already consumed")
        ));
    }
}
