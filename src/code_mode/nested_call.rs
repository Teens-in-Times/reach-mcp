//! Nested tool call execution, reply delivery, image injection, and background shell tracking.
use crate::{
    audit::Audit,
    auth::Principal,
    code_mode::{
        common,
        types::{CellStatus, CodeModeHost, REPLY_BACKPRESSURE_TIMEOUT, TaskTracker},
    },
    error::{Code, Failure},
    util::lock_or_recover,
};
use serde::Deserialize;
use serde_json::{Value as JsonValue, value::RawValue};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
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
    pub(super) obs_deadline: Option<tokio::time::Instant>,
    pub(super) bg_shells: Arc<Mutex<Vec<String>>>,
    pub(super) is_durable_task: bool,
}

fn failure_code_and_recovery(f: &Failure) -> (Option<String>, Option<String>) {
    let code = serde_json::to_value(f.code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned));
    let recovery = (!f.recovery.is_empty()).then(|| f.recovery.clone());
    (code, recovery)
}

fn append_ts_signature(
    recovery: Option<String>,
    hand: &dyn CodeModeHost,
    op_name: &str,
) -> Option<String> {
    let Some(sig) = hand.code_mode().ts_signature_for_op(op_name) else {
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

async fn deliver_tool_reply(call: &NestedToolCall, reply: crate::results::Reply) {
    let encoded_json = if reply.images().is_empty() {
        serde_json::to_string(&reply)
    } else {
        serde_json::to_value(&reply).and_then(|mut value| {
            inject_reply_images(&reply, &mut value);
            serde_json::to_string(&value)
        })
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
                    "Pending tool reply buffer is full; await previous calls without blocking the event loop.".to_string(),
                    Some("capacity_exceeded".to_string()),
                    None,
                )
                .await;
            return;
        }
    };
    lock_or_recover(&call.inflight_replies).insert(call.id.clone(), kib);
    permit.forget();
    if !call.tx.send_response(call.id.clone(), raw_val).await
        && let Some(n) = lock_or_recover(&call.inflight_replies).remove(&call.id)
    {
        call.reply_slots.add_permits(n);
    }
}

pub(super) async fn execute_nested_tool_call(
    call: NestedToolCall,
    input_reservation: ByteReservation,
) {
    let _input_res = input_reservation;
    // Re-validate credential on every nested call so revocation & live root updates apply immediately.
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
    // Preserve per-request HTTP prompt mode override (X-Reach-Mode / ?mode=) across nested tool calls.
    if let Some(mode) = call.fallback_principal.request_prompt_mode {
        p.request_prompt_mode = Some(mode);
        p.prompt_mode = Some(mode);
    }
    // Preserve per-request HTTP tool surface override (X-Reach-Surface / ?surface=) across nested tool calls.
    if let Some(surface) = call.fallback_principal.request_tool_surface {
        p.request_tool_surface = Some(surface);
    }
    // Preserve per-request HTTP default cwd override (X-Reach-Cwd / ?cwd=) across nested tool calls.
    if let Some(ref cwd) = call.fallback_principal.request_default_cwd {
        p.request_default_cwd = Some(cwd.clone());
    }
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
    // Acquire per-cell permit BEFORE global permit so one cell can hold at
    // most `MAX_INFLIGHT_TOOLS_PER_CELL` (8) of the 32 global slots.
    let Ok(_c_permit) = call.cell_sem.clone().acquire_owned().await else {
        return;
    };
    let Ok(_g_permit) = call.global_sem.clone().acquire_owned().await else {
        return;
    };
    if call.cancelled.load(Ordering::Acquire) {
        return;
    }
    let default_shell_wait_secs = call.obs_deadline.map(|deadline| {
        deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_sub(Duration::from_millis(500))
            .as_secs()
            .clamp(1, 300)
    });

    let (tracked_task_id, internal_task_id) = if call.is_durable_task {
        let Some((tid, synth)) = track_durable_task(&call.tasks, call.input.get()) else {
            return;
        };
        (Some(tid), synth)
    } else {
        (None, None)
    };

    let res = call
        .hand
        .execute_for_cancellable_raw(
            &p,
            &call.op_name,
            call.input.get(),
            Arc::clone(&call.cancelled),
            internal_task_id,
            call.default_cwd.as_deref(),
            default_shell_wait_secs,
        )
        .await;
    drop(_input_res);
    if let Some(tid) = tracked_task_id {
        lock_or_recover(&call.tasks).ids.retain(|x| *x != tid);
    }

    let audit_ok = match &res {
        Ok(reply) => !reply.execution_failed(),
        Err(_) => false,
    };
    audit_guard.finish(audit_ok);

    match res {
        Ok(reply) if reply.execution_failed() => {
            update_running_shell_tasks(&call.bg_shells, &reply);
            let (code, mut recovery) = reply_failure_meta(&reply);
            if code.as_deref() == Some("invalid_arguments") {
                recovery = append_ts_signature(recovery, call.hand.as_ref(), &call.op_name);
            }
            let _ = call
                .tx
                .send_error(call.id, crate::format::reply(&reply), code, recovery)
                .await;
        }
        Ok(reply) => {
            update_running_shell_tasks(&call.bg_shells, &reply);
            deliver_tool_reply(&call, reply).await;
        }
        Err(err) => {
            let (code, mut recovery) = failure_code_and_recovery(&err);
            if err.code == Code::InvalidArguments {
                recovery = append_ts_signature(recovery, call.hand.as_ref(), &call.op_name);
            }
            let _ = call
                .tx
                .send_error(call.id, crate::format::failure(&err), code, recovery)
                .await;
        }
    }
}

pub(super) fn collect_terminal_bg_shells(
    status: CellStatus,
    hand: &dyn CodeModeHost,
    owner: &str,
    running: &Mutex<Vec<String>>,
) -> Vec<(String, bool)> {
    if matches!(status, CellStatus::Completed | CellStatus::Failed) {
        collect_background_shells(hand, owner, running)
    } else {
        Vec::new()
    }
}

fn collect_background_shells(
    hand: &dyn CodeModeHost,
    owner: &str,
    running: &Mutex<Vec<String>>,
) -> Vec<(String, bool)> {
    let ids = lock_or_recover(running).clone();
    ids.into_iter()
        .map(|tid_str| {
            let still_running = Uuid::parse_str(&tid_str)
                .ok()
                .is_some_and(|tid| hand.is_task_running(owner, tid));
            (tid_str, still_running)
        })
        .collect()
}

pub(super) fn cancel_background_shells(
    hand: &dyn CodeModeHost,
    owner: &str,
    running: &Mutex<Vec<String>>,
) {
    let ids = std::mem::take(&mut *lock_or_recover(running));
    for tid_str in ids {
        if let Ok(tid) = Uuid::parse_str(&tid_str) {
            hand.cancel_task(owner, tid);
        }
    }
}

fn update_running_shell_tasks(running: &Mutex<Vec<String>>, reply: &crate::results::Reply) {
    let report = match reply {
        crate::results::Reply::Shell(shell_reply) => {
            let report = &shell_reply.0;
            let tid = report.task_id.to_string();
            let mut list = lock_or_recover(running);
            if !report.phase.is_terminal() {
                if !list.contains(&tid) {
                    list.push(tid);
                }
            } else {
                list.retain(|x| x != &tid);
            }
            return;
        }
        crate::results::Reply::Poll(poll) => &poll.task,
        crate::results::Reply::Cancel(cancel_reply) => &cancel_reply.0,
        crate::results::Reply::Tasks(crate::results::TasksReply::Task(report)) => report.as_ref(),
        crate::results::Reply::Tasks(crate::results::TasksReply::List(list_reply)) => {
            let mut list = lock_or_recover(running);
            if list.is_empty() {
                return;
            }
            for s in &list_reply.tasks {
                if !matches!(
                    s.status,
                    crate::jobs::State::Queued | crate::jobs::State::Running
                ) {
                    let tid = s.task_id.to_string();
                    list.retain(|x| x != &tid);
                }
            }
            return;
        }
        _ => return,
    };
    if report.phase.is_terminal() {
        let tid = report.task_id.to_string();
        lock_or_recover(running).retain(|x| x != &tid);
    }
}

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
        | crate::results::Reply::ApplyPatch(m)
        | crate::results::Reply::Delete(m)
        | crate::results::Reply::Rename(m)
        | crate::results::Reply::Recover(crate::results::RecoveryReply::Mutation(m)) => {
            from_mutation(m)
        }
        crate::results::Reply::Shell(s) => from_report(&s.0),
        crate::results::Reply::Cancel(r) => from_report(&r.0),
        crate::results::Reply::TerminalOpen(r) | crate::results::Reply::TerminalClose(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if r.state == crate::terminal::State::Interrupted {
                (Some("interrupted".to_string()), None)
            } else {
                (None, None)
            }
        }
        crate::results::Reply::TerminalInput(r) => {
            if let Some(err) = &r.error {
                extract_failure(err)
            } else if matches!(r.delivery, crate::terminal::Delivery::Unknown) {
                (Some("delivery_unknown".to_string()), None)
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

pub(super) fn inject_reply_images(reply: &crate::results::Reply, value: &mut JsonValue) {
    let base_bytes = serde_json::to_string(value).map_or(0, |s| s.len());
    // Reserve headroom for the surrounding JSON envelope so injected images never push
    // the serialized tool reply over `MAX_TOOL_REPLY_BYTES` (16 MiB).
    let budget_bytes = common::MAX_TOOL_REPLY_BYTES
        .min(common::MAX_CELL_IMAGE_B64_BYTES)
        .saturating_sub(base_bytes)
        .saturating_sub(64 * 1024);
    let mut count = 0usize;
    let mut total_b64_bytes = 0usize;
    match reply {
        crate::results::Reply::Read(crate::files::ReadEntry::Image(img)) => {
            if let Some(obj) = value.as_object_mut() {
                inject_image_fields(obj, img, &mut count, &mut total_b64_bytes, budget_bytes);
            }
        }
        crate::results::Reply::ReadMany(batch) => {
            if let Some(arr) = value.get_mut("files").and_then(JsonValue::as_array_mut) {
                for (entry, slot) in batch.files.iter().zip(arr.iter_mut()) {
                    if let crate::files::ReadEntry::Image(img) = entry
                        && let Some(obj) = slot.as_object_mut()
                    {
                        inject_image_fields(
                            obj,
                            img,
                            &mut count,
                            &mut total_b64_bytes,
                            budget_bytes,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}
