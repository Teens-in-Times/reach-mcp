//! Cell observation (`wait_cell`), termination (`cancel_cell`), finished-cell consumption,
//! and operation metadata lookup helpers for `CodeMode`.
use super::{
    CodeMode,
    actor::payload::{
        items_byte_len, prepare_delivery_snapshot_with_redaction, saved_delivery_bytes,
    },
    common,
    schema::{self, DEFAULT_YIELD_TIME_MS},
    stage::CellStageTracker,
    types::{ActorRequest, CellOutput, cell_missing},
};
use crate::{
    auth::Principal,
    error::{Code, Result},
    util::lock_or_recover,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::oneshot;

impl CodeMode {
    fn consume_finished_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
        max_tokens: usize,
    ) -> Result<CellOutput> {
        let ttl = self.finished_cell_ttl();
        let mut fc = {
            let mut reg = lock_or_recover(&self.finished_cells);
            reg.take_owned(
                &principal.credential_id,
                cell_id,
                tokio::time::Instant::now(),
                ttl,
            )
        }
        .ok_or_else(|| cell_missing(cell_id))?;
        let (items, truncated, pending_spill, rollback_snap) =
            prepare_delivery_snapshot_with_redaction(
                &self.stores,
                &fc.owner,
                fc.raw,
                max_tokens,
                self.redact_secrets,
            );
        let bytes = items_byte_len(&items);
        let saved_bytes = saved_delivery_bytes(bytes, rollback_snap.as_ref());
        let did_spill = pending_spill.is_some();
        if let Some(ref audit) = fc.audit {
            if did_spill {
                audit.telemetry().record_spill_to_store();
            }
            if truncated && !fc.truncated_recorded {
                audit.telemetry().record_output_truncated_cell();
            }
            self.telemetry
                .add_v2_delivery_meta(&fc.cell_id, saved_bytes, 0);
            audit.telemetry().record_cell_delivery_for_agent(
                fc.client_kind,
                bytes as u64,
                saved_bytes,
            );
        }
        if let Some(mut pt) = fc.pending_telemetry.take() {
            pt.finish_consumed(bytes, did_spill);
        }
        let error = fc.error.map(|e| {
            if self.redact_secrets {
                crate::util::redact::redact_secrets(&e).into_owned()
            } else {
                e
            }
        });
        Ok(CellOutput {
            cell_id: fc.cell_id,
            status: fc.status,
            wall_time_ms: 0,
            items,
            error,
            truncated,
            already_finished: false,
            live_tail: None,
        })
    }

    pub async fn wait_cell(
        &self,
        principal: &Principal,
        cell_id: &str,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
    ) -> Result<CellOutput> {
        self.wait_cell_with_deadline(principal, cell_id, wait_ms, max_output_tokens, None)
            .await
    }

    pub async fn wait_cell_with_deadline(
        &self,
        principal: &Principal,
        cell_id: &str,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
        host_max_wait_ms: Option<u64>,
    ) -> Result<CellOutput> {
        self.wait_cell_with_deadline_and_stage(
            principal,
            cell_id,
            wait_ms,
            max_output_tokens,
            host_max_wait_ms,
            None,
        )
        .await
    }

    pub(crate) async fn wait_cell_with_deadline_and_stage(
        &self,
        principal: &Principal,
        cell_id: &str,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
        host_max_wait_ms: Option<u64>,
        on_stage: Option<&(dyn Fn(Arc<CellStageTracker>) + Send + Sync)>,
    ) -> Result<CellOutput> {
        let effective_default =
            principal.effective_max_output_tokens(self.default_max_output_tokens);
        let max_tokens = principal
            .cap_explicit_max_output_tokens_with_default(
                max_output_tokens,
                self.default_max_output_tokens,
            )
            .unwrap_or(effective_default)
            .clamp(schema::MIN_MAX_OUTPUT_TOKENS, schema::MAX_MAX_OUTPUT_TOKENS);
        let mut yield_ms = wait_ms
            .map(|n| if n > 0 { n.max(250) } else { 0 })
            .unwrap_or(DEFAULT_YIELD_TIME_MS)
            .min(schema::MAX_YIELD_TIME_MS);
        if let Some(cap) = host_max_wait_ms {
            yield_ms = yield_ms.min(cap);
        }
        if let Ok((req_tx, stage)) = self.lookup_owned_cell_with_stage(principal, cell_id) {
            if let Some(bind) = on_stage {
                bind(stage);
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            if req_tx
                .send(ActorRequest::Observe {
                    yield_time: Duration::from_millis(yield_ms),
                    max_tokens,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(out) = reply_rx.await
            {
                return Ok(out);
            }
        }
        match self.consume_finished_cell(principal, cell_id, max_tokens) {
            Ok(out) => return Ok(out),
            Err(e) if e.code == Code::NotFound => {}
            Err(e) => return Err(e),
        }
        self.lookup_recent_closed(principal, cell_id)
            .ok_or_else(|| cell_missing(cell_id))
    }

    fn lookup_recent_closed(&self, principal: &Principal, cell_id: &str) -> Option<CellOutput> {
        let closed = lock_or_recover(&self.recent_closed);
        closed
            .iter()
            .rev()
            .find(|(owner, s)| owner == &principal.credential_id && s.id == cell_id)
            .map(|(_, summary)| {
                let text = match summary.error_summary.as_deref() {
                    Some(err_s) => {
                        format!("Output was already consumed or expired (last error: {err_s}).")
                    }
                    None => "Output was already consumed or expired from the retention buffer. If oversized output was spilled, read it via load(\"_out_N\")."
                        .to_string(),
                };
                CellOutput {
                    cell_id: summary.id.clone(),
                    status: summary.status,
                    wall_time_ms: summary.wall_time_ms,
                    items: vec![common::OutputItem::Text { text }],
                    error: None,
                    truncated: false,
                    already_finished: true,
                    live_tail: None,
                }
            })
    }

    /// Terminate an active yielded cell and cancel its pending nested tasks, strictly verifying
    /// principal ownership with a uniform error hint.
    pub async fn cancel_cell(&self, principal: &Principal, cell_id: &str) -> Result<CellOutput> {
        let max_tokens = principal.effective_max_output_tokens(self.default_max_output_tokens);
        if let Ok(req_tx) = self.lookup_owned_cell(principal, cell_id) {
            let (reply_tx, reply_rx) = oneshot::channel();
            if req_tx
                .send(ActorRequest::Terminate {
                    max_tokens,
                    reply: Some(reply_tx),
                })
                .is_ok()
                && let Ok(out) = reply_rx.await
            {
                return Ok(out);
            }
        }
        match self.consume_finished_cell(principal, cell_id, max_tokens) {
            Ok(mut out) => {
                out.already_finished = true;
                return Ok(out);
            }
            Err(e) if e.code == Code::NotFound => {}
            Err(e) => return Err(e),
        }
        self.lookup_recent_closed(principal, cell_id)
            .ok_or_else(|| cell_missing(cell_id))
    }

    pub(super) fn is_read_only_op(&self, op_name: &str) -> bool {
        self.specs_by_dialect[0]
            .iter()
            .find(|s| s.op_name == op_name)
            .is_some_and(|s| s.read_only)
    }

    pub(super) fn ts_signature_for_op_in_dialect(
        &self,
        op_name: &str,
        dialect: crate::operation::dialect::DialectKind,
    ) -> Option<&str> {
        self.specs_for_dialect(dialect)
            .iter()
            .find(|s| s.op_name == op_name)
            .map(|s| {
                if !s.full_ts_signature.is_empty() {
                    s.full_ts_signature.as_str()
                } else {
                    s.ts_signature.as_str()
                }
            })
    }
}
