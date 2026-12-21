//! In-memory task registry, lifecycle transitions, submission, lookup, listing, and shutdown.
use super::{
    output::read_live_preview,
    record::{
        Completion, ExpiredTombstone, List, Phase, Record, Report, State, StreamStats, Summary,
        TaskOutput, not_found, now, summary_of, verify_operation_dedup,
    },
    store::load_validated_record,
    streams::{Stdin, hash_json, log_files_bytes},
};
use crate::{
    error::{Code, Failure, Result},
    operation::Kind,
    types::Durability,
    util::lock_or_recover,
};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Task {
    pub record: Mutex<Record>,
    /// Serializes per-task state transitions and disk persistence so `running()` and `finish()`
    /// cannot race out of order on disk while readers of `record` never block on storage I/O.
    persist_lock: Mutex<()>,
    pub cancel: CancellationToken,
    pub stdin: Arc<tokio::sync::Mutex<Option<Stdin>>>,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Seeded once at startup and set after a successful journal prepare, so reports
    /// never stat the recovery directory on the hot path.
    pub recovery: AtomicBool,
    /// Cached byte sizes for O(1) `cleanup_pass` accounting without per-task disk scans.
    pub log_bytes: AtomicU64,
    pub log_sizes_known: AtomicBool,
    pub recovery_bytes: AtomicU64,
    /// True once `finish()` Phase 2 (or startup recovery) has accounted this terminal task
    /// in `Registry`'s retained counters. Prevents `cleanup_pass()` / `recount_retained()`
    /// from racing with `finish()` between Phase 1 (disk persist) and Phase 2 (registry update).
    pub accounted: AtomicBool,
    /// Monotonic in-process completion sequence for deterministic tie-breaking in `latest_recovery_task`.
    pub finished_seq: AtomicU64,
}

/// RAII guard that finishes an unfinished task with `Completion::Failed` on drop
/// (e.g. if a worker task panics or is aborted), preventing active-quota leaks.
pub(crate) struct ActiveTaskGuard {
    jobs: Arc<Jobs>,
    task: Option<Arc<Task>>,
}
#[allow(dead_code)]
impl ActiveTaskGuard {
    pub(crate) fn new(jobs: Arc<Jobs>, task: Arc<Task>) -> Self {
        Self {
            jobs,
            task: Some(task),
        }
    }
    pub(crate) fn disarm(&mut self) {
        self.task = None;
    }
}
impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let terminal = lock_or_recover(&task.record).phase.is_terminal();
            if !terminal {
                self.jobs.finish(
                    &task,
                    Completion::Failed {
                        error: Failure::new(
                            Code::Internal,
                            "Task aborted unexpectedly before recording an outcome",
                            "Inspect files, logs, and Recover before retrying.",
                        ),
                        result: None,
                    },
                );
            }
        }
    }
}

#[derive(Clone)]
pub struct Limits {
    pub active: usize,
    pub per_owner: usize,
    pub workers: usize,
    pub ledger: usize,
    pub retained: usize,
    pub log_bytes: u64,
    pub recovery_bytes: u64,
    pub retention: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 32,
            per_owner: 8,
            workers: 4,
            ledger: 10000,
            retained: 128,
            log_bytes: 256 * 1024 * 1024,
            recovery_bytes: 256 * 1024 * 1024,
            retention: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

pub(super) type ExpiredTaskBatch = (Vec<(Uuid, ExpiredTombstone)>, Vec<(Uuid, Arc<Task>)>);

pub(super) struct Registry {
    pub(super) tasks: HashMap<Uuid, Arc<Task>>,
    pub(super) tombstones: HashMap<Uuid, ExpiredTombstone>,
    pub(super) active_total: usize,
    pub(super) active_by_owner: HashMap<String, usize>,
    pub(super) retained_count: usize,
    pub(super) retained_log_bytes: u64,
    pub(super) retained_recovery_bytes: u64,
    pub(super) retained_oldest_ms: u64,
    pub(super) unknown_log_tasks: usize,
}

impl Registry {
    pub(super) fn ledger_len(&self) -> usize {
        self.tasks.len() + self.tombstones.len()
    }
    pub(super) fn recount_retained(&mut self) {
        let mut count = 0usize;
        let mut log_bytes = 0u64;
        let mut rec_bytes = 0u64;
        let mut oldest = u64::MAX;
        let mut unknown = 0usize;
        for t in self.tasks.values() {
            if !t.accounted.load(Ordering::Acquire) {
                continue;
            }
            let r = lock_or_recover(&t.record);
            if !r.phase.is_terminal() || matches!(r.phase, Phase::Expired { .. }) {
                continue;
            }
            let when = r.finished_ms.unwrap_or(r.submitted_ms);
            count += 1;
            log_bytes = log_bytes.saturating_add(t.log_bytes.load(Ordering::Acquire));
            if t.recovery.load(Ordering::Acquire) {
                rec_bytes = rec_bytes.saturating_add(t.recovery_bytes.load(Ordering::Acquire));
            }
            oldest = oldest.min(when);
            if !t.log_sizes_known.load(Ordering::Acquire) {
                unknown += 1;
            }
        }
        self.retained_count = count;
        self.retained_log_bytes = log_bytes;
        self.retained_recovery_bytes = rec_bytes;
        self.retained_oldest_ms = oldest;
        self.unknown_log_tasks = unknown;
    }
}

pub struct Jobs {
    pub(super) root: PathBuf,
    pub(super) recovery_root: PathBuf,
    pub(super) durability: Durability,
    pub(super) registry: Mutex<Registry>,
    pub(super) cleanup_pending: Mutex<HashSet<Uuid>>,
    pub(super) cleanup_lock: Mutex<()>,
    pub(super) cleanup_running: AtomicBool,
    pub(super) cleanup_dirty: AtomicBool,
    pub(super) stopped: AtomicBool,
    pub(super) limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
    completion_seq: AtomicU64,
}

fn task(record: Record) -> Arc<Task> {
    let is_shell = record.tool == Kind::Shell;
    let streams = record
        .phase
        .command()
        .map(|c| {
            [
                Some(StreamStats {
                    total: c.stdout_bytes,
                    stored: c.stdout_stored,
                }),
                Some(StreamStats {
                    total: c.stderr_bytes,
                    stored: c.stderr_stored,
                }),
            ]
        })
        .unwrap_or([None, None]);
    Arc::new(Task {
        record: Mutex::new(record),
        persist_lock: Mutex::new(()),
        cancel: CancellationToken::new(),
        stdin: Arc::new(tokio::sync::Mutex::new(None)),
        changed: Notify::new(),
        streams: Mutex::new(streams),
        recovery: AtomicBool::new(false),
        log_bytes: AtomicU64::new(0),
        log_sizes_known: AtomicBool::new(!is_shell),
        recovery_bytes: AtomicU64::new(0),
        accounted: AtomicBool::new(false),
        finished_seq: AtomicU64::new(0),
    })
}

impl Jobs {
    pub fn open(state: &Path) -> Result<Self> {
        Self::with_limits_and_durability(state, Limits::default(), Durability::Balanced)
    }
    pub fn open_with_durability(state: &Path, durability: Durability) -> Result<Self> {
        Self::with_limits_and_durability(state, Limits::default(), durability)
    }
    pub fn with_limits(state: &Path, limits: Limits) -> Result<Self> {
        Self::with_limits_and_durability(state, limits, Durability::Balanced)
    }
    pub fn with_limits_and_durability(
        state: &Path,
        limits: Limits,
        durability: Durability,
    ) -> Result<Self> {
        let root = state.join("tasks");
        let recovery_root = root.join("recovery");
        fs::create_dir_all(&recovery_root)?;
        let mut tasks = HashMap::new();
        let mut tombstones = HashMap::new();
        let mut retained_count = 0usize;
        let mut retained_log_bytes = 0u64;
        let mut retained_recovery_bytes = 0u64;
        let mut retained_oldest_ms = u64::MAX;
        let mut cleanup_pending = HashSet::new();
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if tasks.len() + tombstones.len() >= limits.ledger {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task ledger exceeds configured capacity",
                    "Archive this state namespace before accepting new work.",
                ));
            }
            let record = load_validated_record(&path, &root, durability)?;
            let id = record.task_id;
            let is_expired = matches!(record.phase, Phase::Expired { .. });
            if is_expired && record.caller_id {
                tombstones.insert(id, ExpiredTombstone::from_record(&record));
                cleanup_pending.insert(id);
                continue;
            }
            let is_shell = record.tool == Kind::Shell;
            let when = record.finished_ms.unwrap_or(record.submitted_ms);
            let t = task(record);
            if is_expired {
                cleanup_pending.insert(id);
            } else {
                let has_rec = crate::journal::exists(&recovery_root, id);
                t.recovery.store(has_rec, Ordering::Release);
                let rec_bytes = if has_rec {
                    crate::journal::disk_usage_for(&recovery_root, id).unwrap_or(0)
                } else {
                    0
                };
                t.recovery_bytes.store(rec_bytes, Ordering::Release);
                let log_bytes = if is_shell {
                    log_files_bytes(&root, id)
                } else {
                    0
                };
                t.log_bytes.store(log_bytes, Ordering::Release);
                t.log_sizes_known.store(true, Ordering::Release);
                t.accounted.store(true, Ordering::Release);
                retained_count += 1;
                retained_log_bytes += log_bytes;
                retained_recovery_bytes += rec_bytes;
                retained_oldest_ms = retained_oldest_ms.min(when);
            }
            tasks.insert(id, t);
        }
        let known_live_ids: HashSet<Uuid> = tasks
            .iter()
            .filter_map(|(&id, t)| {
                let expired = matches!(lock_or_recover(&t.record).phase, Phase::Expired { .. });
                (!expired).then_some(id)
            })
            .collect();
        crate::journal::sweep_orphans(&root, &recovery_root, &known_live_ids);
        let jobs = Self {
            root,
            recovery_root,
            durability,
            registry: Mutex::new(Registry {
                tasks,
                tombstones,
                active_total: 0,
                active_by_owner: HashMap::new(),
                retained_count,
                retained_log_bytes,
                retained_recovery_bytes,
                retained_oldest_ms,
                unknown_log_tasks: 0,
            }),
            cleanup_pending: Mutex::new(cleanup_pending),
            cleanup_lock: Mutex::new(()),
            cleanup_running: AtomicBool::new(false),
            cleanup_dirty: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            slots: Arc::new(tokio::sync::Semaphore::new(limits.workers)),
            mutation_gate: Arc::new(tokio::sync::Mutex::new(())),
            limits,
            completion_seq: AtomicU64::new(0),
        };
        jobs.cleanup()?;
        Ok(jobs)
    }

    pub fn start_owned(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
    ) -> Result<(Arc<Task>, bool)> {
        self.start_owned_with_phase(owner, tool, cwd, args, id, false)
    }

    /// Reserve a new task or deduplicate an existing `operation_id`.
    /// When `start_running` is true (worker slot + mutation gate already acquired), reserves
    /// directly in `Phase::Running` to avoid a redundant `Queued -> Running` fsync pair.
    pub fn start_owned_with_phase(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
        start_running: bool,
    ) -> Result<(Arc<Task>, bool)> {
        self.start_owned_with_phase_internal(owner, tool, cwd, args, id, None, start_running)
    }

    fn has_reclaimable_entries(&self, reg: &Registry) -> bool {
        let retention_ms = self.limits.retention.as_millis() as u64;
        let now_ms = now();
        self.cleanup_running.load(Ordering::Acquire)
            || !lock_or_recover(&self.cleanup_pending).is_empty()
            || reg.retained_count > self.limits.retained
            || reg.retained_log_bytes > self.limits.log_bytes
            || reg.retained_recovery_bytes > self.limits.recovery_bytes
            || now_ms.saturating_sub(reg.retained_oldest_ms) > retention_ms
            || reg.tasks.values().any(|t| {
                let r = lock_or_recover(&t.record);
                !r.caller_id && matches!(r.phase, Phase::Expired { .. })
            })
    }

    /// Like `start_owned_with_phase`, allowing an internal tracking `internal_id` when the caller
    /// did not supply an explicit `operation_id` so the task remains ephemeral (`caller_id = false`)
    /// and can be reclaimed after expiry instead of consuming permanent retry-ledger quota.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_owned_with_phase_internal(
        &self,
        owner: &str,
        tool: Kind,
        cwd: &Path,
        args: &impl Serialize,
        id: Option<Uuid>,
        internal_id: Option<Uuid>,
        start_running: bool,
    ) -> Result<(Arc<Task>, bool)> {
        if !lock_or_recover(&self.cleanup_pending).is_empty() {
            self.cleanup()?;
        }
        let fingerprint = hash_json(&(owner, tool, cwd, args))?;
        let caller_id = id.is_some();
        let id = id.or(internal_id).unwrap_or_else(Uuid::new_v4);
        let mut retried_cleanup = false;
        loop {
            let mut reg = lock_or_recover(&self.registry);
            if self.stopped.load(Ordering::Acquire) {
                return Err(Failure::new(
                    Code::InvalidState,
                    "Executor is shutting down",
                    "Reconnect after the executor restarts.",
                ));
            }
            if let Some(t) = reg.tasks.get(&id) {
                let r = lock_or_recover(&t.record);
                verify_operation_dedup(&r.owner, &r.fingerprint, owner, &fingerprint)?;
                return Ok((t.clone(), false));
            }
            if let Some(tomb) = reg.tombstones.get(&id) {
                verify_operation_dedup(&tomb.owner, &tomb.fingerprint, owner, &fingerprint)?;
                return Ok((task(tomb.to_record(id)), false));
            }
            let owned = reg.active_by_owner.get(owner).copied().unwrap_or(0);
            if reg.ledger_len() >= self.limits.ledger
                && reg.active_total < self.limits.active
                && owned < self.limits.per_owner
                && !retried_cleanup
                && self.has_reclaimable_entries(&reg)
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
                owner: owner.into(),
                task_id: id,
                tool,
                cwd: cwd.to_owned(),
                phase: if start_running {
                    Phase::Running
                } else {
                    Phase::Queued
                },
                submitted_ms: now(),
                finished_ms: None,
                fingerprint,
                caller_id,
            };
            self.persist_new(&r)?;
            let t = task(r);
            reg.tasks.insert(id, t.clone());
            reg.active_total += 1;
            *reg.active_by_owner.entry(owner.to_owned()).or_insert(0) += 1;
            return Ok((t, true));
        }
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
        {
            let mut r = lock_or_recover(&t.record);
            r.phase = Phase::Running;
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
            reg.active_total = reg.active_total.saturating_sub(1);
            if let Some(cnt) = reg.active_by_owner.get_mut(&owner) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    reg.active_by_owner.remove(&owner);
                }
            }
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

    pub fn get(&self, id: Uuid) -> Result<Arc<Task>> {
        let reg = lock_or_recover(&self.registry);
        if let Some(t) = reg.tasks.get(&id) {
            return Ok(t.clone());
        }
        if let Some(tomb) = reg.tombstones.get(&id) {
            return Ok(task(tomb.to_record(id)));
        }
        Err(not_found())
    }

    pub fn get_owned(&self, owner: &str, id: Uuid) -> Result<Arc<Task>> {
        let t = self.get(id)?;
        if lock_or_recover(&t.record).owner != owner {
            return Err(not_found());
        }
        Ok(t)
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

    pub fn owned_tool(&self, owner: &str, id: Uuid) -> Option<Kind> {
        let t = self.get(id).ok()?;
        let r = lock_or_recover(&t.record);
        (r.owner == owner).then_some(r.tool)
    }

    pub(super) fn snapshot(&self, t: &Task) -> Report {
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

    pub fn list(&self, owner: &str, cwd: Option<&Path>, limit: usize) -> List {
        let reg = lock_or_recover(&self.registry);
        let mut records: Vec<Summary> = reg
            .tasks
            .values()
            .filter_map(|t| {
                let r = lock_or_recover(&t.record);
                (r.owner == owner && cwd.is_none_or(|cwd| r.cwd == cwd)).then(|| summary_of(&r))
            })
            .chain(
                reg.tombstones
                    .iter()
                    .filter(|&(&_, tomb)| {
                        tomb.owner == owner && cwd.is_none_or(|cwd| tomb.cwd == cwd)
                    })
                    .map(|(&id, tomb)| tomb.summary(id)),
            )
            .collect();
        drop(reg);
        records.sort_by_key(|r| std::cmp::Reverse(r.submitted_ms));
        let total = records.len();
        records.truncate(limit);
        List {
            cwd: cwd.map(crate::util::clean_path),
            tasks: records,
            total,
        }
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
                matches!(r.status, State::Queued | State::Running)
                    .then_some(0)
                    .unwrap_or(1),
                std::cmp::Reverse(r.submitted_ms),
            )
        });
        rows.truncate(limit);
        rows
    }

    pub fn recovery_root(&self) -> PathBuf {
        self.recovery_root.clone()
    }

    pub fn durability(&self) -> Durability {
        self.durability
    }

    pub fn cancel(&self, t: &Task) -> Result<()> {
        let r = lock_or_recover(&t.record);
        if matches!(r.phase, Phase::Running) && r.tool != Kind::Shell {
            return Err(Failure::new(
                Code::InvalidState,
                "A running file commit cannot be cancelled",
                "Wait for its per-file outcome and inspect Recover if interrupted.",
            ));
        }
        t.cancel.cancel();
        Ok(())
    }

    pub fn cancel_all(&self) {
        for t in lock_or_recover(&self.registry).tasks.values() {
            t.cancel.cancel();
        }
    }

    pub fn shutdown(&self) {
        let reg = lock_or_recover(&self.registry);
        self.stopped.store(true, Ordering::Release);
        self.slots.close();
        for t in reg.tasks.values() {
            t.cancel.cancel();
        }
    }

    pub fn active_count(&self) -> usize {
        lock_or_recover(&self.registry).active_total
    }

    pub fn ledger_stats(&self) -> (usize, usize) {
        (
            lock_or_recover(&self.registry).ledger_len(),
            self.limits.ledger,
        )
    }
}
