//! Runtime event handling, nested tool call dispatch, and actor request observation.
use super::{
    CellActor,
    payload::{items_byte_len, saved_delivery_bytes},
};
use crate::{
    audit::telemetry::CellOutcome,
    code_mode::{
        common, host_bridge,
        nested_call::{
            NestedToolCall, execute_nested_tool_call, record_audit_sync, try_reserve_bytes,
        },
        store::merge_store,
        types::{
            ActorRequest, CellOutput, CellStatus, PendingObserver, TerminalState,
            encode_cell_status,
        },
    },
    util::lock_or_recover,
};
use serde_json::value::RawValue;
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

impl CellActor {
    pub(super) async fn handle_runtime_event(&mut self, event: Option<common::RuntimeEvent>) {
        match event {
            Some(common::RuntimeEvent::Output(item)) => {
                let bytes = item.inflight_bytes().max(1);
                let _ = self.inflight_output_bytes.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |cur| Some(cur.saturating_sub(bytes)),
                );
                self.out.push(item);
            }
            Some(common::RuntimeEvent::OutputTextContinuation(text)) => {
                let bytes = text.len().max(1);
                let _ = self.inflight_output_bytes.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |cur| Some(cur.saturating_sub(bytes)),
                );
                self.out.push_text_continuation(text);
            }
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
                positional,
            }) => self.handle_tool_call(id, op_name, input, input_bytes, positional),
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
        positional: bool,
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
        let is_durable_task = matches!(op_name.as_str(), "Edit" | "Write" | "Delete" | "Recover");
        let call = NestedToolCall {
            cell_id: self.cell_id.clone(),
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
            stage: Arc::clone(&self.stage),
            positional,
            is_durable_task,
            recorded_calls: Arc::clone(&self.recorded_calls),
            telemetry_store: Arc::clone(&self.telemetry),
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
            self.telemetry
                .add_v2_delivery_meta(&self.cell_id, 0, spill_reads);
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
            error: error_text
                .map(|e| self.scrub_error(crate::code_mode::output::bound_error_text(&e))),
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
            error: Some(self.scrub_error(crate::code_mode::output::bound_error_text(&msg))),
            at: tokio::time::Instant::now(),
        });
    }

    /// Returns `true` when the actor loop should break.
    pub(super) fn handle_actor_request(
        &mut self,
        req: Option<ActorRequest>,
        req_rx: &mut tokio::sync::mpsc::UnboundedReceiver<ActorRequest>,
    ) -> bool {
        match req {
            Some(ActorRequest::Observe {
                yield_time,
                max_tokens,
                reply,
            }) => self.handle_observe(yield_time, max_tokens, reply),
            Some(ActorRequest::Terminate { max_tokens, reply }) => {
                self.handle_terminate(max_tokens, reply, req_rx);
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
                let (items, truncated, pending_spill, raw_items, runtime_truncated) =
                    self.drain_snapshot_deferred(max_tokens);
                let bytes = items_byte_len(&items);
                let saved_bytes = saved_delivery_bytes(bytes, raw_items.as_ref());
                match reply.send(CellOutput {
                    cell_id: self.cell_id.clone(),
                    status: term_status,
                    wall_time_ms: 0,
                    items,
                    error: term_error,
                    truncated,
                    already_finished: false,
                    live_tail: None,
                }) {
                    Ok(()) => {
                        self.record_delivered_bytes(bytes, pending_spill.is_some());
                        self.commit_pending_spill(pending_spill);
                        self.telemetry
                            .add_v2_delivery_meta(&self.cell_id, saved_bytes, 0);
                        self.hand
                            .audit()
                            .telemetry()
                            .record_cell_delivery_for_agent(
                                self.initial_principal.client_kind,
                                bytes as u64,
                                saved_bytes,
                            );
                        self.record_terminal_outcome(term_status, truncated);
                        return true;
                    }
                    Err(failed) => {
                        self.rollback_pending_spill(
                            pending_spill,
                            raw_items,
                            failed,
                            runtime_truncated,
                        );
                    }
                }
            }
            return false;
        }
        if let Some(prev) = self.observer.take()
            && !prev.reply.is_closed()
        {
            let (items, truncated, pending_spill, raw_items, runtime_truncated) =
                self.drain_snapshot_deferred(prev.max_tokens);
            let bytes = items_byte_len(&items);
            let saved_bytes = saved_delivery_bytes(bytes, raw_items.as_ref());
            let live_tail = self.snapshot_live_tail();
            match prev.reply.send(CellOutput {
                cell_id: self.cell_id.clone(),
                status: CellStatus::Yielded,
                wall_time_ms: prev.started.elapsed().as_millis() as u64,
                items,
                error: None,
                truncated,
                already_finished: false,
                live_tail,
            }) {
                Ok(()) => {
                    self.record_delivered_bytes(bytes, pending_spill.is_some());
                    self.commit_pending_spill(pending_spill);
                    self.telemetry
                        .add_v2_delivery_meta(&self.cell_id, saved_bytes, 0);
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
                }
                Err(failed) => {
                    self.rollback_pending_spill(
                        pending_spill,
                        raw_items,
                        failed,
                        runtime_truncated,
                    );
                }
            }
        }
        self.yield_pending = false;
        self.observer = Some(PendingObserver {
            deadline: started + yield_time,
            started,
            max_tokens,
            sync_grace_remaining: None,
            reply,
        });
        false
    }
}
