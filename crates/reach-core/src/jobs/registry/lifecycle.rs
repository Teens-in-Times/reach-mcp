//! Task submission, lock-free initial persistence, state transitions, lookup, and reporting.
use super::{Jobs, Registry, StartTaskSpec, Task, task};
use crate::{
    error::{Code, Failure, Result},
    jobs::{
        output::read_live_preview,
        record::{
            Completion, Phase, Record, Report, State, Summary, TaskOutput, now, summary_of,
            verify_operation_dedup,
        },
        streams::hash_json,
    },
    operation::Kind,
    util::lock_or_recover,
};
use serde::Serialize;
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn decrement_active(reg: &mut Registry, owner: &str) {
    reg.active_total = reg.active_total.saturating_sub(1);
    if let Some(cnt) = reg.active_by_owner.get_mut(owner) {
        *cnt = cnt.saturating_sub(1);
        if *cnt == 0 {
            reg.active_by_owner.remove(owner);
        }
    }
}

struct PendingGuard<'a> {
    jobs: &'a Jobs,
    id: Uuid,
    owner: &'a str,
    armed: bool,
}
impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut reg = lock_or_recover(&self.jobs.registry);
            reg.pending.remove(&self.id);
            decrement_active(&mut reg, self.owner);
            drop(reg);
            self.jobs.persist_cv.notify_all();
        }
    }
}

impl Jobs {
    pub fn start_owned(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
    ) -> Result<(Arc<Task>, bool)> {
        self.start_owned_with_spec(StartTaskSpec {
            owner,
            tool,
            cwd,
            args,
            id,
            internal_id: None,
            start_running: false,
            cell_id: None,
        })
    }

    fn has_reclaimable_entries(&self, reg: &Registry, has_pending: bool) -> bool {
        let retention_ms = self.limits.retention.as_millis() as u64;
        let now_ms = now();
        self.cleanup_running.load(Ordering::Acquire)
            || has_pending
            || reg.retained_count > self.limits.retained
            || reg.retained_log_bytes > self.limits.log_bytes
            || reg.retained_recovery_bytes > self.limits.recovery_bytes
            || now_ms.saturating_sub(reg.retained_oldest_ms) > retention_ms
            || reg.tasks.values().any(|t| {
                let r = lock_or_recover(&t.record);
                !r.caller_id && matches!(r.phase, Phase::Expired { .. })
            })
    }

    /// Reserve/dedup using `StartTaskSpec`; `persist_new` runs outside `registry` via `pending`.
    pub(crate) fn start_owned_with_spec<A: Serialize>(
        &self,
        spec: StartTaskSpec<'_, A>,
    ) -> Result<(Arc<Task>, bool)> {
        if !lock_or_recover(&self.cleanup_pending).is_empty() {
            self.cleanup()?;
        }
        let fingerprint = hash_json(&(spec.owner, spec.tool, spec.cwd, spec.args))?;
        let caller_id = spec.id.is_some();
        let id = spec.id.or(spec.internal_id).unwrap_or_else(Uuid::new_v4);
        let mut retried_cleanup = false;
        let r = loop {
            let has_pending = !lock_or_recover(&self.cleanup_pending).is_empty();
            let mut reg = lock_or_recover(&self.registry);
            while reg.pending.contains(&id) {
                reg = self.persist_cv.wait(reg).unwrap_or_else(|e| e.into_inner());
            }
            if self.stopped.load(Ordering::Acquire) {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Executor is shutting down",
                    "Reconnect after the executor restarts.",
                ));
            }
            if let Some(t) = reg.tasks.get(&id) {
                let r = lock_or_recover(&t.record);
                verify_operation_dedup(&r.owner, &r.fingerprint, spec.owner, &fingerprint)?;
                return Ok((t.clone(), false));
            }
            if let Some(tomb) = reg.tombstones.get(&id) {
                verify_operation_dedup(&tomb.owner, &tomb.fingerprint, spec.owner, &fingerprint)?;
                return Ok((task(tomb.to_record(id)), false));
            }
            let owned = reg.active_by_owner.get(spec.owner).copied().unwrap_or(0);
            if reg.ledger_len() >= self.limits.ledger
                && reg.active_total < self.limits.active
                && owned < self.limits.per_owner
                && !retried_cleanup
                && self.has_reclaimable_entries(&reg, has_pending)
            {
                retried_cleanup = true;
                drop(reg);
                let _ = self.cleanup_sync();
                continue;
            }
            if reg.ledger_len() >= self.limits.ledger
                || reg.active_total >= self.limits.active
                || owned >= self.limits.per_owner
            {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task or durable retry-ledger capacity reached",
                    "Wait/cancel pending work. A full identity ledger requires an explicitly new state namespace; old IDs must not be retried there.",
                ));
            }
            let r = Record {
                version: 3,
                owner: spec.owner.into(),
                task_id: id,
                tool: spec.tool,
                cwd: spec.cwd.to_owned(),
                phase: if spec.start_running {
                    Phase::Running
                } else {
                    Phase::Queued
                },
                submitted_ms: now(),
                finished_ms: None,
                fingerprint,
                caller_id,
                cell_id: spec.cell_id.map(str::to_owned),
            };
            reg.pending.insert(id);
            reg.active_total += 1;
            *reg.active_by_owner
                .entry(spec.owner.to_owned())
                .or_insert(0) += 1;
            break r;
        };

        // RAII guard rolls back `pending` and active quota if `persist_new` panics.
        let mut pending = PendingGuard {
            jobs: self,
            id,
            owner: spec.owner,
            armed: true,
        };
        let persist_res = self.persist_new(&r);
        let result = {
            let mut reg = lock_or_recover(&self.registry);
            reg.pending.remove(&id);
            pending.armed = false;
            match persist_res {
                Ok(()) => {
                    let t = task(r);
                    if self.stopped.load(Ordering::Acquire) {
                        t.cancel.cancel();
                    }
                    reg.tasks.insert(id, t.clone());
                    Ok((t, true))
                }
                Err(e) => {
                    decrement_active(&mut reg, spec.owner);
                    Err(e)
                }
            }
        };
        self.persist_cv.notify_all();
        result
    }

    pub fn running(&self, t: &Task) -> Result<bool> {
        let _persist = lock_or_recover(&t.persist_lock);
        let next = {
            let r = lock_or_recover(&t.record);
            if !matches!(r.phase, Phase::Queued) {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Task is not queued",
                    "Inspect its state.",
                ));
            }
            if t.cancel.is_cancelled() {
                return Ok(false);
            }
            let mut next = r.clone();
            next.phase = Phase::Running;
            next
        };
        self.persist_delta(&next)?;
        let cancelled = {
            let mut r = lock_or_recover(&t.record);
            if t.cancel.is_cancelled() {
                true
            } else {
                r.phase = Phase::Running;
                false
            }
        };
        if cancelled {
            let mut rollback = next;
            rollback.phase = Phase::Queued;
            self.persist_delta(&rollback)?;
            drop(_persist);
            t.changed.notify_waiters();
            return Ok(false);
        }
        drop(_persist);
        t.changed.notify_waiters();
        Ok(true)
    }

    pub fn finish(&self, t: &Task, completion: Completion) {
        if matches!(
            completion,
            Completion::Cancelled {
                not_started: true,
                ..
            }
        ) {
            t.log_sizes_known.store(true, Ordering::Release);
        }
        let (owner, when) = {
            let _persist = lock_or_recover(&t.persist_lock);
            let (snapshot, owner, when) = {
                let r = lock_or_recover(&t.record);
                if r.phase.is_terminal() {
                    return;
                }
                let finished = now();
                let mut next = r.clone();
                next.phase = completion.into();
                next.finished_ms = Some(finished);
                let owner = next.owner.clone();
                (next, owner, finished)
            };
            let persist_res = self.persist_delta(&snapshot);
            let seq = self.completion_seq.fetch_add(1, Ordering::AcqRel) + 1;
            {
                let mut r = lock_or_recover(&t.record);
                r.finished_ms = Some(when);
                t.finished_seq.store(seq, Ordering::Release);
                r.phase = match persist_res {
                    Ok(()) => snapshot.phase,
                    Err(e) => {
                        let result = match snapshot.phase {
                            Phase::Completed { result }
                            | Phase::Failed {
                                result: Some(result),
                                ..
                            }
                            | Phase::Unknown {
                                result: Some(result),
                                ..
                            } => Some(result),
                            Phase::Cancelled {
                                result: Some(c), ..
                            }
                            | Phase::TimedOut { result: c } => Some(TaskOutput::Command(c)),
                            _ => None,
                        };
                        Phase::Unknown {
                            error: Failure::new(
                                Code::DurabilityLost,
                                format!("Outcome could not be saved: {e}"),
                                "Inspect files, logs and Recover. Never blindly resubmit unknown work.",
                            ),
                            result,
                        }
                    }
                };
            }
            (owner, when)
        };
        {
            let mut reg = lock_or_recover(&self.registry);
            decrement_active(&mut reg, &owner);
            if !t.accounted.swap(true, Ordering::AcqRel) {
                reg.retained_count += 1;
                reg.retained_log_bytes += t.log_bytes.load(Ordering::Acquire);
                reg.retained_recovery_bytes += t.recovery_bytes.load(Ordering::Acquire);
                reg.retained_oldest_ms = reg.retained_oldest_ms.min(when);
                if !t.log_sizes_known.load(Ordering::Acquire) {
                    reg.unknown_log_tasks += 1;
                }
            }
        }
        t.changed.notify_waiters();
        if let Err(e) = self.cleanup() {
            eprintln!("Task cleanup failed: {e}");
        }
    }

    pub(crate) fn finish_and_snapshot(&self, t: &Task, completion: Completion) -> Report {
        self.finish(t, completion);
        self.snapshot(t)
    }

    pub fn resolve_recovery_task(&self, owner: &str, raw: &str) -> crate::error::Result<Uuid> {
        let trimmed = raw.trim();
        let prefix: String = if let Ok(u) = Uuid::parse_str(trimmed) {
            u.simple().to_string()
        } else {
            if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.contains("--") {
                return Err(crate::error::Failure::invalid(format!(
                    "Invalid recovery task id `{trimmed}`; expected UUID or 6+ hex prefix"
                )));
            }
            let hex: String = trimmed
                .chars()
                .filter(|&c| c != '-')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if !(6..=32).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(crate::error::Failure::invalid(format!(
                    "Invalid recovery task id `{trimmed}`; expected UUID or 6+ hex prefix"
                )));
            }
            hex
        };
        let reg = lock_or_recover(&self.registry);
        let mut matches = Vec::new();
        for (id, t) in &reg.tasks {
            if !t.recovery.load(Ordering::Acquire) {
                continue;
            }
            let r = lock_or_recover(&t.record);
            if r.owner == owner
                && r.phase.is_terminal()
                && r.tool != crate::operation::Kind::Recover
                && id.simple().to_string().starts_with(&prefix)
            {
                matches.push(*id);
            }
        }
        match matches.len() {
            0 => Err(crate::error::Failure::new(
                crate::error::Code::NotFound,
                "Recovery source task not found",
                "Use recover({ last: true }) or pass an owned task id.",
            )),
            1 => Ok(matches[0]),
            n => Err(crate::error::Failure::invalid(format!(
                "Ambiguous task id prefix `{trimmed}` matches {n} owned tasks; provide a longer prefix"
            ))),
        }
    }

    pub fn latest_recovery_task(&self, owner: &str) -> Option<Uuid> {
        let reg = lock_or_recover(&self.registry);
        reg.tasks
            .values()
            .filter_map(|t| {
                if !t.recovery.load(Ordering::Acquire) {
                    return None;
                }
                let r = lock_or_recover(&t.record);
                if r.owner != owner
                    || !r.phase.is_terminal()
                    || matches!(r.phase, Phase::Expired { .. })
                {
                    return None;
                }
                Some((
                    r.finished_ms.unwrap_or(r.submitted_ms),
                    t.finished_seq.load(Ordering::Acquire),
                    r.task_id,
                ))
            })
            .max_by_key(|(when, seq, id)| (*when, *seq, *id))
            .map(|(_, _, id)| id)
    }

    pub(in crate::jobs) fn snapshot(&self, t: &Task) -> Report {
        let r = lock_or_recover(&t.record);
        Report {
            task_id: r.task_id,
            tool: r.tool,
            cwd: crate::util::clean_path(&r.cwd),
            phase: r.phase.clone(),
            submitted_ms: r.submitted_ms,
            finished_ms: r.finished_ms,
            recovery_available: t.recovery.load(Ordering::Acquire),
            live: None,
        }
    }

    pub async fn report(&self, t: &Task, wait: u64) -> Report {
        self.report_cancellable(t, wait, None).await
    }

    pub async fn report_cancellable(
        &self,
        t: &Task,
        wait: u64,
        ct: Option<&CancellationToken>,
    ) -> Report {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        let mut r = loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.snapshot(t);
            if r.phase.is_terminal()
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                break r;
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => break self.snapshot(t),
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        };
        if r.tool == Kind::Shell
            && matches!(r.phase, Phase::Running)
            && !ct.is_some_and(CancellationToken::is_cancelled)
        {
            let paths = self.logs(r.task_id);
            let streams = *lock_or_recover(&t.streams);
            let submitted_ms = r.submitted_ms;
            if let Ok(live) = tokio::task::spawn_blocking(move || {
                read_live_preview(&paths.0, &paths.1, streams, submitted_ms)
            })
            .await
            {
                r.live = Some(Box::new(live));
            }
        }
        r
    }

    pub fn summaries(&self, limit: usize) -> Vec<Summary> {
        let reg = lock_or_recover(&self.registry);
        let mut rows: Vec<Summary> = reg
            .tasks
            .values()
            .map(|t| summary_of(&lock_or_recover(&t.record)))
            .chain(reg.tombstones.iter().map(|(&id, tomb)| tomb.summary(id)))
            .collect();
        drop(reg);
        rows.sort_by_key(|r| {
            (
                !matches!(r.status, State::Queued | State::Running),
                std::cmp::Reverse(r.submitted_ms),
            )
        });
        rows.truncate(limit);
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::registry::Limits;

    #[test]
    fn running_returns_false_when_cancelled_before_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let jobs = Jobs::with_limits(dir.path(), Limits::default()).expect("open jobs");
        let (t, is_new) = jobs
            .start_owned("a", Kind::Write, dir.path(), &("k", 1), None)
            .expect("start task");
        assert!(is_new);
        jobs.cancel(&t).expect("cancel queued file write");
        let started = jobs.running(&t).expect("running check");
        assert!(!started);
        assert!(matches!(lock_or_recover(&t.record).phase, Phase::Queued));
    }
}
