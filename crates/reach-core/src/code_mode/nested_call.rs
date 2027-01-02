//! Nested tool call execution, reply delivery, image injection, and live-tail attachment.
use crate::{
    audit::Audit,
    auth::Principal,
    code_mode::{
        common,
        types::{CodeModeHost, REPLY_BACKPRESSURE_TIMEOUT, TaskTracker},
    },
    error::{Code, Failure},
    process::LiveTail,
    util::lock_or_recover,
};
use serde::Deserialize;
#[cfg(test)]
use serde_json::Value as JsonValue;
use serde_json::value::RawValue;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub(super) struct ByteReservation {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

pub(super) fn try_reserve_bytes(
    counter: &Arc<AtomicUsize>,
    bytes: usize,
    limit: usize,
) -> Option<ByteReservation> {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            cur.checked_add(bytes).filter(|&next| next <= limit)
        })
        .ok()
        .map(|_| ByteReservation {
            counter: Arc::clone(counter),
            bytes,
        })
}

pub(super) fn record_audit_sync(
    audit: &Audit,
    principal: &Principal,
    op: &str,
    started: Instant,
    ok: bool,
) {
    audit.try_record(principal, op, started, ok);
}

struct AuditGuard {
    audit: Arc<Audit>,
    principal: Option<Principal>,
    op: String,
    started: Instant,
}

impl AuditGuard {
    fn new(audit: Arc<Audit>, principal: Principal, op: String, started: Instant) -> Self {
        Self {
            audit,
            principal: Some(principal),
            op,
            started,
        }
    }

    fn finish(mut self, ok: bool) {
        if let Some(p) = self.principal.take() {
            record_audit_sync(&self.audit, &p, &self.op, self.started, ok);
        }
    }
}

impl Drop for AuditGuard {
    fn drop(&mut self) {
        if let Some(p) = self.principal.take() {
            record_audit_sync(&self.audit, &p, &self.op, self.started, false);
        }
    }
}

pub(super) struct NestedToolCall {
    pub(super) cell_id: String,
    pub(super) id: String,
    pub(super) op_name: String,
    pub(super) input: Box<RawValue>,
    pub(super) audit_op: String,
    pub(super) started: Instant,
    pub(super) hand: Arc<dyn CodeModeHost>,
    pub(super) fallback_principal: Principal,
    pub(super) cred_id: String,
    pub(super) read_only: bool,
    pub(super) tx: common::RuntimeSender,
    pub(super) cell_sem: Arc<Semaphore>,
    pub(super) global_sem: Arc<Semaphore>,
    pub(super) reply_slots: Arc<Semaphore>,
    pub(super) reply_budget_kib: usize,
    pub(super) inflight_replies: Arc<Mutex<HashMap<String, usize>>>,
    pub(super) tasks: Arc<Mutex<TaskTracker>>,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) default_cwd: Option<PathBuf>,
    pub(super) active_live_tail: Arc<Mutex<Vec<Arc<LiveTail>>>>,
    pub(super) stage: Arc<crate::code_mode::stage::CellStageTracker>,
    pub(super) positional: bool,
    pub(super) is_durable_task: bool,
    pub(super) recorded_calls: Arc<Mutex<Vec<crate::code_mode::telemetry::InnerToolCallStat>>>,
    pub(super) telemetry_store: Arc<crate::code_mode::telemetry::CellTelemetryStore>,
}

fn failure_code_and_recovery(f: &Failure) -> (Option<String>, Option<String>) {
    let code = Some(f.code.as_str().to_owned());
    let recovery = (!f.recovery.is_empty()).then(|| f.recovery.clone());
    (code, recovery)
}

fn append_ts_signature(
    recovery: Option<String>,
    hand: &dyn CodeModeHost,
    op_name: &str,
    dialect: crate::operation::dialect::DialectKind,
) -> Option<String> {
    if recovery
        .as_deref()
        .is_some_and(|r| r.contains("Signature:"))
    {
        return recovery;
    }
    let Some(sig) = hand
        .code_mode()
        .ts_signature_for_op_in_dialect(op_name, dialect)
    else {
        return recovery;
    };
    let sig_hint = format!("Signature: tools.{sig}");
    Some(match recovery {
        Some(r) => format!("{r} {sig_hint}"),
        None => sig_hint,
    })
}

/// Track in-flight/queued durable tasks without mutating `input["operation_id"]`,
/// so calls lacking an explicit `operation_id` stay ephemeral (`caller_id = false`)
/// and are reclaimed after expiry instead of consuming permanent ledger tombstones.
pub(super) fn track_durable_task(
    tasks: &Mutex<TaskTracker>,
    raw_str: &str,
) -> Option<(Uuid, Option<Uuid>)> {
    #[derive(Deserialize)]
    struct OpIdOnly<'a> {
        #[serde(default)]
        operation_id: Option<&'a str>,
    }
    let explicit = if raw_str.contains("\"operation_id\"") {
        serde_json::from_str::<OpIdOnly<'_>>(raw_str)
            .ok()
            .and_then(|o| o.operation_id)
            .and_then(|s| Uuid::parse_str(s).ok())
    } else {
        None
    };
    let (tid, synth) = match explicit {
        Some(id) => (id, None),
        None => {
            let id = Uuid::new_v4();
            (id, Some(id))
        }
    };
    let mut st = lock_or_recover(tasks);
    if st.terminated {
        return None;
    }
    st.ids.push(tid);
    Some((tid, synth))
}

fn encode_image_reply(img: &crate::image::Image) -> serde_json::Result<String> {
    let base = serde_json::to_string(img)?;
    let base_bytes = base.len();
    let budget_bytes = common::MAX_TOOL_REPLY_BYTES
        .min(common::MAX_CELL_IMAGE_B64_BYTES)
        .saturating_sub(base_bytes)
        .saturating_sub(64 * 1024);
    let charge = img.data.len().saturating_add(64);
    let omit_data = common::MAX_CELL_IMAGES == 0 || charge > budget_bytes;

    let mut buf = base.into_bytes();
    debug_assert_eq!(buf.last(), Some(&b'}'));
    if buf.last() == Some(&b'}') {
        buf.pop();
    }
    if omit_data {
        buf.extend_from_slice(br#","data_omitted":true}"#);
    } else {
        buf.reserve(img.data.len() + 12);
        buf.extend_from_slice(br#","data":"#);
        serde_json::to_writer(&mut buf, img.data.as_str())?;
        buf.push(b'}');
    }
    String::from_utf8(buf)
        .map_err(|e| serde_json::Error::io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}

async fn deliver_tool_reply(call: &NestedToolCall, reply: crate::results::Reply) {
    let encoded_json = match &reply {
        crate::results::Reply::Read(crate::files::ReadEntry::Image(img)) => encode_image_reply(img),
        _ => serde_json::to_string(&reply),
    };
    let json_str = match encoded_json {
        Ok(s) => s,
        Err(err) => {
            let _ = call
                .tx
                .send_error(
                    call.id.clone(),
                    format!("Failed to serialize tool reply: {err}"),
                    Some("internal".to_string()),
                    None,
                )
                .await;
            return;
        }
    };
    let reply_bytes = json_str.len();
    if reply_bytes > common::MAX_TOOL_REPLY_BYTES {
        let _ = call
            .tx
            .send_error(
                call.id.clone(),
                format!(
                    "Tool reply exceeds {}-byte Code Mode budget; narrow the request or read fewer/smaller images.",
                    common::MAX_TOOL_REPLY_BYTES
                ),
                Some("capacity_exceeded".to_string()),
                None,
            )
            .await;
        return;
    }
    let raw_val = match RawValue::from_string(json_str) {
        Ok(v) => v,
        Err(err) => {
            let _ = call
                .tx
                .send_error(
                    call.id.clone(),
                    format!("Failed to serialize tool reply: {err}"),
                    Some("internal".to_string()),
                    None,
                )
                .await;
            return;
        }
    };
    let kib = reply_bytes.div_ceil(1024).clamp(1, call.reply_budget_kib);
    lock_or_recover(&call.recorded_calls).push(crate::code_mode::telemetry::InnerToolCallStat {
        tool: call.op_name.clone(),
        ok: true,
        duration_ms: call.started.elapsed().as_millis() as u64,
        raw_bytes: reply_bytes,
    });
    let permit = match tokio::time::timeout(
        REPLY_BACKPRESSURE_TIMEOUT,
        call.reply_slots.acquire_many(kib as u32),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => return,
        Err(_) => {
            drop(raw_val);
            let _ = call
                .tx
                .send_error(
                    call.id.clone(),
                    "Pending tool reply buffer is full; await calls in smaller batches without blocking the event loop.".to_string(),
                    Some("capacity_exceeded".to_string()),
                    None,
                )
                .await;
            return;
        }
    };
    if let Some(prev_kib) = lock_or_recover(&call.inflight_replies).insert(call.id.clone(), kib) {
        call.reply_slots.add_permits(prev_kib);
    }
    permit.forget();
    let guard = scopeguard::guard((), |()| {
        if let Some(n) = lock_or_recover(&call.inflight_replies).remove(&call.id) {
            call.reply_slots.add_permits(n);
        }
    });
    if call.tx.send_response(call.id.clone(), raw_val).await {
        scopeguard::ScopeGuard::into_inner(guard);
    }
}

pub(super) async fn execute_nested_tool_call(
    call: NestedToolCall,
    input_reservation: ByteReservation,
) {
    let _input_res = input_reservation;
    let Some(mut p) = call.hand.refresh_principal(&call.cred_id).await else {
        AuditGuard::new(
            call.hand.audit().clone(),
            call.fallback_principal,
            call.audit_op,
            call.started,
        )
        .finish(false);
        let _ = call
            .tx
            .send_error(
                call.id,
                "Credential revoked or expired".to_string(),
                Some("permission_denied".to_string()),
                None,
            )
            .await;
        return;
    };
    if let Some(mode) = call.fallback_principal.request_prompt_mode {
        p.request_prompt_mode = Some(mode);
        p.prompt_mode = Some(mode);
    }
    if let Some(surface) = call.fallback_principal.request_tool_surface {
        p.request_tool_surface = Some(surface);
    }
    if let Some(tokens) = call.fallback_principal.request_max_output_tokens {
        p.request_max_output_tokens = Some(tokens);
    }
    if let Some(tokens) = call.fallback_principal.client_default_max_output_tokens {
        p.client_default_max_output_tokens = Some(tokens);
    }
    if let Some(cap) = call.fallback_principal.client_max_output_tokens_cap {
        p.client_max_output_tokens_cap = Some(cap);
    }
    if let Some(ref cwd) = call.fallback_principal.request_default_cwd {
        p.request_default_cwd = Some(cwd.clone());
    }
    p.client_kind = call.fallback_principal.client_kind;
    p.request_dialect = call.fallback_principal.request_dialect;
    p.dialect = call.fallback_principal.dialect;
    p.request_prompt_style = call.fallback_principal.request_prompt_style;
    p.prompt_style = call.fallback_principal.prompt_style;
    if !p.allows(&call.op_name)
        || (call.read_only && !call.hand.code_mode().is_read_only_op(&call.op_name))
    {
        AuditGuard::new(call.hand.audit().clone(), p, call.audit_op, call.started).finish(false);
        let _ = call
            .tx
            .send_error(
                call.id,
                format!("Operation `{}` is not permitted", call.op_name),
                Some("permission_denied".to_string()),
                None,
            )
            .await;
        return;
    }
    let audit_guard = AuditGuard::new(
        call.hand.audit().clone(),
        p.clone(),
        call.audit_op.clone(),
        call.started,
    );
    let Ok(_c_permit) = call.cell_sem.clone().acquire_owned().await else {
        return;
    };
    let Ok(_g_permit) = call.global_sem.clone().acquire_owned().await else {
        return;
    };
    if call.cancelled.load(Ordering::Acquire) {
        return;
    }

    let (tracked_task_id, internal_task_id) = if call.is_durable_task {
        let Some((tid, synth)) = track_durable_task(&call.tasks, call.input.get()) else {
            return;
        };
        (Some(tid), synth)
    } else {
        (None, None)
    };

    let op_kind = crate::operation::OperationKind::from_name(&call.op_name);
    let (live_tail, _live_tail_guard) =
        if matches!(op_kind, Some(crate::operation::OperationKind::Shell)) {
            let lt = Arc::new(LiveTail::new());
            lock_or_recover(&call.active_live_tail).push(Arc::clone(&lt));
            let guard = scopeguard::guard(
                (Arc::clone(&call.active_live_tail), Arc::clone(&lt)),
                |(slot, handle)| {
                    lock_or_recover(&slot).retain(|cur| !Arc::ptr_eq(cur, &handle));
                },
            );
            (Some(lt), Some(guard))
        } else {
            (None, None)
        };

    let stage_guard = op_kind.map(|kind| call.stage.enter(kind, live_tail.clone()));

    let (res, v2_out) = call
        .hand
        .execute_for_cancellable_raw_v2(
            crate::code_mode::CancellableRawCall {
                principal: &p,
                name: &call.op_name,
                args_json: call.input.get(),
                cancel: Arc::clone(&call.cancelled),
                internal_task_id,
                default_cwd: call.default_cwd.as_deref(),
                live_tail,
                cell_id: Some(call.cell_id.as_str()),
            },
            call.positional,
        )
        .await;
    if let Some(op_row) = v2_out.op_call {
        call.telemetry_store.push_v2_op(
            &call.cell_id,
            v2_out.op_pascal,
            op_row,
            v2_out.shell_saved_bytes,
            v2_out.tip_emitted,
        );
    }
    drop(stage_guard);
    drop(_live_tail_guard);
    drop(_input_res);
    if let Some(tid) = tracked_task_id {
        let mut st = lock_or_recover(&call.tasks);
        if let Some(pos) = st.ids.iter().position(|x| *x == tid) {
            st.ids.remove(pos);
        }
    }

    let audit_ok = match &res {
        Ok(reply) => !reply.execution_failed(),
        Err(_) => false,
    };
    audit_guard.finish(audit_ok);

    match res {
        Ok(reply) if reply.execution_failed() => {
            let formatted = crate::format::reply(&reply);
            lock_or_recover(&call.recorded_calls).push(
                crate::code_mode::telemetry::InnerToolCallStat {
                    tool: call.op_name.clone(),
                    ok: false,
                    duration_ms: call.started.elapsed().as_millis() as u64,
                    raw_bytes: formatted.len(),
                },
            );
            let (code, mut recovery) = reply_failure_meta(&reply);
            if code.as_deref() == Some("invalid_arguments") {
                recovery =
                    append_ts_signature(recovery, call.hand.as_ref(), &call.op_name, p.dialect);
            }
            let _ = call.tx.send_error(call.id, formatted, code, recovery).await;
        }
        Ok(reply) => {
            if let crate::results::Reply::Shell(ref s) = reply
                && let Some(ref spill_key) = s.spill_key
                && let Some((val, bytes)) = call.hand.load_spill(&call.cred_id, spill_key)
            {
                let _ = call
                    .tx
                    .send_inject_spill(spill_key.clone(), val, bytes)
                    .await;
            }
            deliver_tool_reply(&call, reply).await;
        }
        Err(err) => {
            let formatted = crate::format::failure(&err);
            lock_or_recover(&call.recorded_calls).push(
                crate::code_mode::telemetry::InnerToolCallStat {
                    tool: call.op_name.clone(),
                    ok: false,
                    duration_ms: call.started.elapsed().as_millis() as u64,
                    raw_bytes: formatted.len(),
                },
            );
            let (code, mut recovery) = failure_code_and_recovery(&err);
            if err.code == Code::InvalidArguments {
                recovery =
                    append_ts_signature(recovery, call.hand.as_ref(), &call.op_name, p.dialect);
            }
            let _ = call.tx.send_error(call.id, formatted, code, recovery).await;
        }
    }
}

#[cfg(test)]
fn inject_image_fields(
    obj: &mut serde_json::Map<String, JsonValue>,
    img: &crate::image::Image,
    count: &mut usize,
    total_b64_bytes: &mut usize,
    budget_bytes: usize,
) {
    let charge = img.data.len().saturating_add(64);
    if *count >= common::MAX_CELL_IMAGES || total_b64_bytes.saturating_add(charge) > budget_bytes {
        obj.insert("data_omitted".into(), JsonValue::Bool(true));
        return;
    }
    *count += 1;
    *total_b64_bytes += charge;
    obj.insert("data".into(), JsonValue::String(img.data.clone()));
}

pub(super) fn reply_failure_meta(
    reply: &crate::results::Reply,
) -> (Option<String>, Option<String>) {
    let extract_failure = failure_code_and_recovery;
    let from_report = |r: &crate::jobs::Report| match &r.phase {
        crate::jobs::Phase::Failed { error, .. }
        | crate::jobs::Phase::Interrupted { error }
        | crate::jobs::Phase::Unknown { error, .. } => extract_failure(error),
        crate::jobs::Phase::TimedOut { .. } => (Some("timed_out".to_string()), None),
        crate::jobs::Phase::Cancelled { .. } => (Some("cancelled".to_string()), None),
        _ => (None, None),
    };
    let from_mutation = |m: &crate::results::MutationReply| match m {
        crate::results::MutationReply::Preview(rec) => rec
            .error
            .as_ref()
            .or_else(|| rec.files.iter().find_map(|f| f.error.as_ref()))
            .map(extract_failure)
            .unwrap_or((None, None)),
        crate::results::MutationReply::Task(r) => from_report(r),
    };
    match reply {
        crate::results::Reply::Write(m)
        | crate::results::Reply::Edit(m)
        | crate::results::Reply::Delete(m)
        | crate::results::Reply::Recover(crate::results::RecoveryReply::Mutation(m)) => {
            from_mutation(m)
        }
        crate::results::Reply::Shell(s) => s
            .error
            .as_ref()
            .map(extract_failure)
            .unwrap_or((None, None)),
        crate::results::Reply::ProcOpen(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if r.state == crate::terminal::State::Interrupted {
                (Some("interrupted".to_string()), None)
            } else {
                (None, None)
            }
        }
        crate::results::Reply::ProcSend(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if matches!(r.delivery, Some(crate::terminal::Delivery::Unknown)) {
                (Some("delivery_unknown".to_string()), None)
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

#[cfg(test)]
pub(super) fn inject_reply_images(reply: &crate::results::Reply, value: &mut JsonValue) {
    let base_bytes = serde_json::to_string(value).map_or(0, |s| s.len());
    let budget_bytes = common::MAX_TOOL_REPLY_BYTES
        .min(common::MAX_CELL_IMAGE_B64_BYTES)
        .saturating_sub(base_bytes)
        .saturating_sub(64 * 1024);
    let mut count = 0usize;
    let mut total_b64_bytes = 0usize;
    if let crate::results::Reply::Read(crate::files::ReadEntry::Image(img)) = reply
        && let Some(obj) = value.as_object_mut()
    {
        inject_image_fields(obj, img, &mut count, &mut total_b64_bytes, budget_bytes);
    }
}
