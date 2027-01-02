//! In-memory task registry, secondary owner index, startup hydration, lifecycle transitions,
//! and cell-grouped recovery queries.

use super::{
    output::read_live_preview,
    record::{
        Completion, ExpiredTombstone, Phase, Record, Report, State, StreamStats, Summary,
        TaskOutput, not_found, now, summary_of, verify_operation_dedup,
    },
    store::load_validated_record,
    streams::{hash_json, log_files_bytes},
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
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Task {
    pub task_id: Uuid,
    pub owner: Arc<str>,
    pub tool: Kind,
    pub cell_id: Option<Arc<str>>,
    pub submitted_ms: u64,
    pub record: Mutex<Record>,
    /// Serializes per-task transitions and disk writes without blocking `record` readers.
    persist_lock: Mutex<()>,
    pub cancel: CancellationToken,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Cached journal existence to avoid hot-path recovery directory stats.
    pub recovery: AtomicBool,
    /// Cached journal reverted marker to avoid disk stats while holding `Jobs.registry`.
    pub reverted: AtomicBool,
    pub log_bytes: AtomicU64,
    pub log_sizes_known: AtomicBool,
    pub recovery_bytes: AtomicU64,
    /// True once `finish()` Phase 2 or startup accounted this terminal task in `Registry`.
    pub accounted: AtomicBool,
    /// Monotonic completion sequence for tie-breaking `latest_recovery_task`.
    pub finished_seq: AtomicU64,
    /// Set when a partial `persist_delta` write fails to truncate back; forces the next
    /// `persist_delta` to atomically rewrite the full record instead of appending onto torn JSON.
    needs_rewrite: AtomicBool,
}

/// Parameters for reserving or deduplicating a task via `Jobs::start_owned_with_spec`.
pub(crate) struct StartTaskSpec<'a, A: Serialize> {
    pub owner: &'a str,
    pub tool: Kind,
    pub cwd: &'a Path,
    pub args: &'a A,
    pub id: Option<Uuid>,
    pub internal_id: Option<Uuid>,
    pub start_running: bool,
    pub cell_id: Option<&'a str>,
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

pub(in crate::jobs) type ExpiredTaskBatch = (Vec<(Uuid, ExpiredTombstone)>, Vec<(Uuid, Arc<Task>)>);

/// Fixed lock ordering (must be respected across all `Jobs` methods to prevent deadlocks):
/// - `cleanup_lock -> cleanup_pending / registry / t.record`
/// - `registry -> t.record`
/// - `t.persist_lock -> t.record`
/// - Never nest `registry -> cleanup_pending`.
pub struct Jobs {
    pub(in crate::jobs) root: PathBuf,
    pub(in crate::jobs) recovery_root: PathBuf,
    pub(in crate::jobs) durability: Durability,
    pub(in crate::jobs) registry: Mutex<Registry>,
    persist_cv: Condvar,
    pub(in crate::jobs) cleanup_pending: Mutex<HashSet<Uuid>>,
    pub(in crate::jobs) cleanup_lock: Mutex<()>,
    pub(in crate::jobs) cleanup_running: AtomicBool,
    pub(in crate::jobs) cleanup_dirty: AtomicBool,
    pub(in crate::jobs) stopped: AtomicBool,
    pub(in crate::jobs) limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
    completion_seq: AtomicU64,
}

/// Encapsulated owner-to-task-IDs secondary index preventing scattered bookkeeping.
#[derive(Default)]
pub(in crate::jobs) struct OwnerIndex {
    entries: HashMap<String, Vec<Uuid>>,
}

impl OwnerIndex {
    pub(in crate::jobs) fn new() -> Self {
        Self::default()
    }

    pub(in crate::jobs) fn insert(&mut self, owner: &str, id: Uuid) {
        if let Some(ids) = self.entries.get_mut(owner) {
            ids.push(id);
        } else {
            self.entries.insert(owner.to_owned(), vec![id]);
        }
    }

    pub(in crate::jobs) fn remove(&mut self, owner: &str, id: &Uuid) {
        if let Some(ids) = self.entries.get_mut(owner) {
            if let Some(pos) = ids.iter().position(|x| x == id) {
                ids.swap_remove(pos);
            }
            if ids.is_empty() {
                self.entries.remove(owner);
            }
        }
    }

    pub(in crate::jobs) fn get(&self, owner: &str) -> &[Uuid] {
        self.entries.get(owner).map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub(in crate::jobs) fn values(&self) -> impl Iterator<Item = &[Uuid]> {
        self.entries.values().map(Vec::as_slice)
    }
}

pub(in crate::jobs) struct Registry {
    pub(in crate::jobs) tasks: HashMap<Uuid, Arc<Task>>,
    pub(in crate::jobs) by_owner: OwnerIndex,
    pub(in crate::jobs) tombstones: HashMap<Uuid, ExpiredTombstone>,
    /// Task IDs whose initial `persist_new` is currently running outside the registry lock.
    pending: HashSet<Uuid>,
    pub(in crate::jobs) active_total: usize,
    pub(in crate::jobs) active_by_owner: HashMap<String, usize>,
    pub(in crate::jobs) retained_count: usize,
    pub(in crate::jobs) retained_log_bytes: u64,
    pub(in crate::jobs) retained_recovery_bytes: u64,
    pub(in crate::jobs) retained_oldest_ms: u64,
    pub(in crate::jobs) unknown_log_tasks: usize,
}

impl Registry {
    pub(in crate::jobs) fn insert_task(&mut self, id: Uuid, t: Arc<Task>) {
        self.by_owner.insert(t.owner.as_ref(), id);
        self.tasks.insert(id, t);
    }

    pub(in crate::jobs) fn remove_task(&mut self, id: &Uuid) -> Option<Arc<Task>> {
        let t = self.tasks.remove(id)?;
        self.by_owner.remove(t.owner.as_ref(), id);
        Some(t)
    }

    pub(in crate::jobs) fn ledger_len(&self) -> usize {
        self.tasks.len() + self.tombstones.len() + self.pending.len()
    }

    pub(in crate::jobs) fn recount_retained(&mut self) {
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
            let when = r.finished_ms.unwrap_or(t.submitted_ms);
            count += 1;
            log_bytes = log_bytes.saturating_add(t.log_bytes.load(Ordering::Acquire));
            rec_bytes = rec_bytes.saturating_add(
                u64::from(t.recovery.load(Ordering::Acquire))
                    * t.recovery_bytes.load(Ordering::Acquire),
            );
            oldest = oldest.min(when);
            unknown += usize::from(!t.log_sizes_known.load(Ordering::Acquire));
        }
        self.retained_count = count;
        self.retained_log_bytes = log_bytes;
        self.retained_recovery_bytes = rec_bytes;
        self.retained_oldest_ms = oldest;
        self.unknown_log_tasks = unknown;
    }
}

/// RAII guard that finishes an unfinished task with `Completion::Failed` on drop
/// (e.g. if a worker task panics or is aborted), preventing active-quota leaks.
pub(crate) struct ActiveTaskGuard {
    jobs: Arc<super::Jobs>,
    task: Option<Arc<Task>>,
    _sleep_guard: crate::sleep::SleepGuard,
}
impl ActiveTaskGuard {
    pub(crate) fn new(jobs: Arc<super::Jobs>, task: Arc<Task>) -> Self {
        Self {
            jobs,
            task: Some(task),
            _sleep_guard: crate::sleep::acquire(),
        }
    }
}
impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take()
            && !lock_or_recover(&task.record).phase.is_terminal()
        {
            let jobs = self.jobs.clone();
            let completion = crate::jobs::record::Completion::Failed {
                error: crate::error::Failure::new(
                    crate::error::Code::Internal,
                    "Task aborted unexpectedly before recording an outcome",
                    "Inspect files, logs, and Recover before retrying.",
                ),
                result: None,
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || jobs.finish(&task, completion));
            } else {
                jobs.finish(&task, completion);
            }
        }
    }
}

pub(in crate::jobs) fn task(record: crate::jobs::record::Record) -> Arc<Task> {
    let task_id = record.task_id;
    let owner: Arc<str> = Arc::from(record.owner.as_str());
    let tool = record.tool;
    let cell_id: Option<Arc<str>> = record.cell_id.as_deref().map(Arc::from);
    let submitted_ms = record.submitted_ms;
    let finished_seq = record.finished_seq;
    let is_shell = tool == crate::operation::Kind::Shell;
    let streams = record.phase.command().map_or([None, None], |c| {
        [
            Some(crate::jobs::record::StreamStats {
                total: c.stdout_bytes,
                stored: c.stdout_stored,
            }),
            Some(crate::jobs::record::StreamStats {
                total: c.stderr_bytes,
                stored: c.stderr_stored,
            }),
        ]
    });
    Arc::new(Task {
        task_id,
        owner,
        tool,
        cell_id,
        submitted_ms,
        record: std::sync::Mutex::new(record),
        persist_lock: std::sync::Mutex::new(()),
        cancel: tokio_util::sync::CancellationToken::new(),
        changed: tokio::sync::Notify::new(),
        streams: std::sync::Mutex::new(streams),
        recovery: std::sync::atomic::AtomicBool::new(false),
        reverted: std::sync::atomic::AtomicBool::new(false),
        log_bytes: std::sync::atomic::AtomicU64::new(0),
        log_sizes_known: std::sync::atomic::AtomicBool::new(!is_shell),
        recovery_bytes: std::sync::atomic::AtomicU64::new(0),
        accounted: std::sync::atomic::AtomicBool::new(false),
        finished_seq: std::sync::atomic::AtomicU64::new(finished_seq),
        needs_rewrite: std::sync::atomic::AtomicBool::new(false),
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
        let mut by_owner = OwnerIndex::new();
        let mut tombstones = HashMap::new();
        let mut retained_count = 0usize;
        let mut retained_log_bytes = 0u64;
        let mut retained_recovery_bytes = 0u64;
        let mut retained_oldest_ms = u64::MAX;
        let mut cleanup_pending = HashSet::new();
        let mut ledger_count = 0usize;
        let mut max_finished_seq = 0u64;

        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let record = load_validated_record(&path, &root, durability)?;
            max_finished_seq = max_finished_seq.max(record.finished_seq);
            let id = record.task_id;
            let is_expired = matches!(record.phase, Phase::Expired { .. });
            if is_expired && !record.caller_id {
                // Expired ephemeral records are queued for immediate reclamation by `cleanup()`
                // and must not trigger `limits.ledger` rejection during startup.
                cleanup_pending.insert(id);
                let t = task(record);
                by_owner.insert(t.owner.as_ref(), id);
                tasks.insert(id, t);
                continue;
            }
            if ledger_count >= limits.ledger {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    "Task ledger exceeds configured capacity",
                    "Archive this state namespace before accepting new work.",
                ));
            }
            ledger_count += 1;
            if is_expired && record.caller_id {
                tombstones.insert(id, ExpiredTombstone::from_record(&record));
                cleanup_pending.insert(id);
                continue;
            }
            let is_shell = record.tool == Kind::Shell;
            let when = record.finished_ms.unwrap_or(record.submitted_ms);
            let t = task(record);
            let has_rec = crate::journal::exists(&recovery_root, id);
            t.recovery.store(has_rec, Ordering::Release);
            if has_rec {
                t.reverted.store(
                    crate::journal::is_reverted(&recovery_root, id),
                    Ordering::Release,
                );
            }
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
            by_owner.insert(t.owner.as_ref(), id);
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
                by_owner,
                tombstones,
                pending: HashSet::new(),
                active_total: 0,
                active_by_owner: HashMap::new(),
                retained_count,
                retained_log_bytes,
                retained_recovery_bytes,
                retained_oldest_ms,
                unknown_log_tasks: 0,
            }),
            persist_cv: Condvar::new(),
            cleanup_pending: Mutex::new(cleanup_pending),
            cleanup_lock: Mutex::new(()),
            cleanup_running: AtomicBool::new(false),
            cleanup_dirty: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            slots: Arc::new(tokio::sync::Semaphore::new(limits.workers)),
            mutation_gate: Arc::new(tokio::sync::Mutex::new(())),
            limits,
            completion_seq: AtomicU64::new(max_finished_seq),
        };
        jobs.cleanup()?;
        Ok(jobs)
    }

    pub fn get(&self, id: Uuid) -> Result<Arc<super::Task>> {
        let reg = lock_or_recover(&self.registry);
        if let Some(t) = reg.tasks.get(&id) {
            return Ok(t.clone());
        }
        if let Some(tomb) = reg.tombstones.get(&id) {
            return Ok(task(tomb.to_record(id)));
        }
        Err(not_found())
    }

    pub fn get_owned(&self, owner: &str, id: Uuid) -> Result<Arc<super::Task>> {
        let t = self.get(id)?;
        if t.owner.as_ref() != owner {
            return Err(not_found());
        }
        Ok(t)
    }

    pub fn owned_tool(&self, owner: &str, id: Uuid) -> Option<Kind> {
        let t = self.get(id).ok()?;
        (t.owner.as_ref() == owner).then_some(t.tool)
    }

    pub fn recovery_root(&self) -> PathBuf {
        self.recovery_root.clone()
    }

    pub fn durability(&self) -> Durability {
        self.durability
    }

    pub fn cancel(&self, t: &super::Task) -> Result<()> {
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

#[cfg(test)]
mod open_tests {
    use super::*;
    use crate::jobs::record::Record;

    #[test]
    fn open_reclaims_expired_ephemeral_records_before_ledger_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tasks_dir = dir.path().join("tasks");
        fs::create_dir_all(&tasks_dir).expect("create tasks dir");
        let limits = Limits {
            ledger: 1,
            ..Default::default()
        };
        for i in 0..2u8 {
            let id = Uuid::new_v4();
            let rec = Record {
                version: 3,
                owner: "a".into(),
                task_id: id,
                tool: Kind::Shell,
                cwd: dir.path().to_path_buf(),
                phase: Phase::Expired {},
                submitted_ms: 1 + u64::from(i),
                finished_ms: Some(2 + u64::from(i)),
                finished_seq: 0,
                fingerprint: format!("fp-{i}"),
                caller_id: false,
                cell_id: None,
            };
            let mut bytes = serde_json::to_vec(&rec).expect("serialize");
            bytes.push(b'\n');
            fs::write(tasks_dir.join(format!("{id}.json")), bytes).expect("write record");
        }
        let jobs = Jobs::with_limits(dir.path(), limits).expect("Jobs::open must reclaim expired");
        assert_eq!(jobs.ledger_stats().0, 0);
    }

    #[test]
    fn open_preserves_same_millisecond_recovery_order_across_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tasks_dir = dir.path().join("tasks");
        let rec_dir = tasks_dir.join("recovery");
        fs::create_dir_all(&rec_dir).expect("create recovery dir");

        // Earlier commit has a numerically larger UUID than the later commit, and both share the
        // exact same submitted_ms / finished_ms timestamp.
        let older_id = Uuid::parse_str("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap();
        let newer_id = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let ts = crate::jobs::record::now();
        for (id, seq) in [(older_id, 1u64), (newer_id, 2u64)] {
            let rec = Record {
                version: 3,
                owner: "wo".into(),
                task_id: id,
                tool: Kind::Write,
                cwd: dir.path().to_path_buf(),
                phase: Phase::Completed {
                    result: crate::results::TaskOutput::Files(crate::changes::Receipt {
                        preview: false,
                        success: true,
                        crash_atomic: true,
                        files: Vec::new(),
                        error: None,
                        not_found: false,
                        cwd: None,
                    }),
                },
                submitted_ms: ts,
                finished_ms: Some(ts),
                finished_seq: seq,
                fingerprint: format!("fp-{seq}"),
                caller_id: false,
                cell_id: None,
            };
            let mut bytes = serde_json::to_vec(&rec).expect("serialize");
            bytes.push(b'\n');
            fs::write(tasks_dir.join(format!("{id}.json")), bytes).expect("write record");
            // Create journal artifact marker so `journal::exists` returns true.
            fs::write(rec_dir.join(format!("{id}.json")), b"{}").expect("write journal");
        }

        let jobs = Jobs::open(dir.path()).expect("reopen jobs");
        let (latest_id, _, _) = jobs
            .latest_recovery_group("wo")
            .expect("latest recovery group");
        assert_eq!(
            latest_id, newer_id,
            "persisted finished_seq must order same-ms commits across restart"
        );
        assert_eq!(jobs.latest_recovery_task("wo"), Some(newer_id));
        assert!(jobs.completion_seq.load(Ordering::Acquire) >= 2);
    }
}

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
                finished_seq: 0,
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
                    reg.insert_task(id, t.clone());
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
        self.persist_delta(&next, &t.needs_rewrite)?;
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
            if let Err(e) = self.persist_delta(&rollback, &t.needs_rewrite) {
                eprintln!(
                    "Failed to roll back task {} to Queued after cancel race: {e}",
                    rollback.task_id
                );
                drop(_persist);
                t.changed.notify_waiters();
                return Err(Failure::new(
                    e.code,
                    format!(
                        "Task {} cancel-race rollback to Queued could not be persisted (disk may still show Running): {}",
                        rollback.task_id, e.message
                    ),
                    e.recovery,
                ));
            }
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
            let (snapshot, owner, when, seq) = {
                let r = lock_or_recover(&t.record);
                if r.phase.is_terminal() {
                    return;
                }
                let finished = now();
                let seq = self.completion_seq.fetch_add(1, Ordering::AcqRel) + 1;
                let mut next = r.clone();
                next.phase = completion.into();
                next.finished_ms = Some(finished);
                next.finished_seq = seq;
                let owner = next.owner.clone();
                (next, owner, finished, seq)
            };
            let persist_res = self.persist_delta(&snapshot, &t.needs_rewrite);
            {
                let mut r = lock_or_recover(&t.record);
                r.finished_ms = Some(when);
                r.finished_seq = seq;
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
                std::cmp::Reverse(r.finished_ms.unwrap_or(0)),
                r.task_id,
            )
        });
        rows.truncate(limit);
        rows
    }
}

#[cfg(test)]
mod lifecycle_tests {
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

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryGroupSummary {
    pub group_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell_id: Option<String>,
    pub owner: String,
    pub latest_task_id: Uuid,
    pub task_ids: Vec<Uuid>,
    pub tools: Vec<String>,
    pub timestamp_ms: u64,
}

impl Jobs {
    /// Persist reverted markers for a group of rolled-back file-mutation tasks so subsequent
    /// `last: true` rollbacks and Admin recent-change listings advance to earlier commits.
    pub fn mark_recovery_reverted(&self, ids: &[Uuid]) {
        if ids.is_empty() {
            return;
        }
        // Persist durable `.reverted` markers outside `self.registry` BEFORE updating
        // in-memory state so a failed disk write never splits memory from disk on restart.
        let (persisted, failed) = crate::journal::mark_reverted(&self.recovery_root(), ids);
        for (id, err) in &failed {
            eprintln!("Failed to persist recovery reverted marker for {id}: {err}");
        }
        if persisted.is_empty() {
            return;
        }
        let reg = lock_or_recover(&self.registry);
        for id in persisted {
            if let Some(t) = reg.tasks.get(&id) {
                t.reverted.store(true, Ordering::Release);
            }
        }
    }

    pub fn resolve_recovery_task(&self, owner: &str, raw: &str) -> Result<Uuid> {
        let trimmed = raw.trim();
        let prefix: String = if let Ok(u) = Uuid::parse_str(trimmed) {
            u.simple().to_string()
        } else {
            if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.contains("--") {
                return Err(Failure::invalid(format!(
                    "Invalid recovery task id `{trimmed}`; expected UUID or 6+ hex prefix"
                )));
            }
            let hex: String = trimmed
                .chars()
                .filter(|&c| c != '-')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if !(6..=32).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Failure::invalid(format!(
                    "Invalid recovery task id `{trimmed}`; expected UUID or 6+ hex prefix"
                )));
            }
            hex
        };
        let matches: Vec<Uuid> = {
            let reg = lock_or_recover(&self.registry);
            reg.by_owner
                .get(owner)
                .iter()
                .filter_map(|id| {
                    let t = reg.tasks.get(id)?;
                    if !t.recovery.load(Ordering::Acquire)
                        || t.owner.as_ref() != owner
                        || t.tool == Kind::Recover
                        || !t.task_id.simple().to_string().starts_with(&prefix)
                    {
                        return None;
                    }
                    lock_or_recover(&t.record)
                        .phase
                        .is_terminal()
                        .then_some(t.task_id)
                })
                .collect()
        };
        match matches.len() {
            0 => Err(Failure::new(
                Code::NotFound,
                "Recovery source task not found",
                "Use recover({ last: true }) or pass an owned task id.",
            )),
            1 => Ok(matches[0]),
            n => Err(Failure::invalid(format!(
                "Ambiguous task id prefix `{trimmed}` matches {n} owned tasks; provide a longer prefix"
            ))),
        }
    }

    pub fn latest_recovery_task(&self, owner: &str) -> Option<Uuid> {
        let reg = lock_or_recover(&self.registry);
        reg.by_owner
            .get(owner)
            .iter()
            .filter_map(|id| {
                let t = reg.tasks.get(id)?;
                if !t.recovery.load(Ordering::Acquire)
                    || t.owner.as_ref() != owner
                    || t.tool == Kind::Recover
                    || t.reverted.load(Ordering::Acquire)
                {
                    return None;
                }
                let r = lock_or_recover(&t.record);
                if !r.phase.is_terminal() || matches!(r.phase, Phase::Expired { .. }) {
                    return None;
                }
                Some((
                    t.finished_seq.load(Ordering::Acquire),
                    r.finished_ms.unwrap_or(t.submitted_ms),
                    t.task_id,
                ))
            })
            .max_by_key(|(seq, when, id)| (*seq, *when, *id))
            .map(|(_, _, id)| id)
    }

    /// Return `(latest_task_id, cell_id, task_ids_newest_first)` for the principal's latest
    /// journaled file-mutation commit (aggregated by `cell_id` when executed inside a cell).
    pub fn latest_recovery_group(&self, owner: &str) -> Option<(Uuid, Option<String>, Vec<Uuid>)> {
        let root = self.recovery_root();
        type OwnedCommitRow = (u64, u64, u64, Uuid, Option<Arc<str>>);
        let mut owned_commits: Vec<OwnedCommitRow> = {
            let reg = lock_or_recover(&self.registry);
            let ids = reg.by_owner.get(owner);
            if ids.is_empty() {
                return None;
            }
            ids.iter()
                .filter_map(|id| {
                    let t = reg.tasks.get(id)?;
                    if t.owner.as_ref() != owner
                        || t.tool == Kind::Recover
                        || !t.recovery.load(Ordering::Acquire)
                        || t.reverted.load(Ordering::Acquire)
                    {
                        return None;
                    }
                    let (is_terminal, finished_ms) = {
                        let r = lock_or_recover(&t.record);
                        (r.phase.is_terminal(), r.finished_ms)
                    };
                    if !is_terminal {
                        return None;
                    }
                    let fseq = t.finished_seq.load(Ordering::Acquire);
                    let ts = finished_ms.unwrap_or(t.submitted_ms);
                    Some((fseq, ts, t.submitted_ms, t.task_id, t.cell_id.clone()))
                })
                .collect()
        };
        if owned_commits.is_empty() {
            return None;
        }
        owned_commits.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });
        let mut iter = owned_commits
            .into_iter()
            .filter(|(_, _, _, id, _)| crate::journal::exists(&root, *id));
        let (_, _, _, latest_id, cell_arc) = iter.next()?;
        let cell_id = cell_arc.as_deref().map(str::to_owned);
        let group_ids: Vec<Uuid> = match cell_arc.as_deref() {
            Some(cid) => std::iter::once(latest_id)
                .chain(
                    iter.filter_map(|(_, _, _, id, c)| (c.as_deref() == Some(cid)).then_some(id)),
                )
                .collect(),
            None => vec![latest_id],
        };
        Some((latest_id, cell_id, group_ids))
    }

    /// Find all recoverable groups matching `group_id` (and optional `owner`) without capping
    /// to a recent window, so older groups and cross-owner 8-hex collisions are never missed.
    pub fn find_recovery_groups_by_id(
        &self,
        group_id: &str,
        owner: Option<&str>,
    ) -> Vec<RecoveryGroupSummary> {
        self.list_recovery_groups_inner(None, Some(group_id), owner, false)
    }

    /// Check whether `group_id` matches an already-reverted recovery group.
    pub fn has_reverted_recovery_group(&self, group_id: &str, owner: Option<&str>) -> bool {
        !self
            .list_recovery_groups_inner(Some(1), Some(group_id), owner, true)
            .is_empty()
    }

    /// Return the latest recoverable group matching optional `owner` without a global cap
    /// that could hide older owned groups behind other tenants' newer commits.
    pub fn find_latest_recovery_group(&self, owner: Option<&str>) -> Option<RecoveryGroupSummary> {
        self.list_recovery_groups_inner(Some(1), None, owner, false)
            .into_iter()
            .next()
    }

    /// List recent recoverable file-mutation groups across all owners (Admin Control Center).
    pub fn list_recent_recovery_groups(&self, limit: usize) -> Vec<RecoveryGroupSummary> {
        self.list_recovery_groups_inner(Some(limit), None, None, false)
    }

    fn list_recovery_groups_inner(
        &self,
        limit: Option<usize>,
        group_id_filter: Option<&str>,
        owner_filter: Option<&str>,
        only_reverted: bool,
    ) -> Vec<RecoveryGroupSummary> {
        let root = self.recovery_root();
        type RecoveryRow = (u64, u64, u64, Uuid, Arc<str>, Option<Arc<str>>, Kind);
        let mut rows: Vec<RecoveryRow> = {
            let reg = lock_or_recover(&self.registry);
            let collect_task = |t: &Task| -> Option<RecoveryRow> {
                if t.tool == Kind::Recover
                    || !t.recovery.load(Ordering::Acquire)
                    || t.reverted.load(Ordering::Acquire) != only_reverted
                    || owner_filter.is_some_and(|o| t.owner.as_ref() != o)
                {
                    return None;
                }
                let (is_terminal, finished_ms) = {
                    let r = lock_or_recover(&t.record);
                    (r.phase.is_terminal(), r.finished_ms)
                };
                if !is_terminal {
                    return None;
                }
                let fseq = t.finished_seq.load(Ordering::Acquire);
                let ts = finished_ms.unwrap_or(t.submitted_ms);
                Some((
                    fseq,
                    ts,
                    t.submitted_ms,
                    t.task_id,
                    t.owner.clone(),
                    t.cell_id.clone(),
                    t.tool,
                ))
            };
            match owner_filter {
                Some(owner) => reg
                    .by_owner
                    .get(owner)
                    .iter()
                    .filter_map(|id| reg.tasks.get(id).and_then(|t| collect_task(t)))
                    .collect(),
                None => reg.tasks.values().filter_map(|t| collect_task(t)).collect(),
            }
        };
        rows.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
        });

        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, RecoveryGroupSummary> = HashMap::new();
        for (_, ts, _, id, owner_arc, cell_arc, tool) in rows {
            let owner_str = owner_arc.as_ref();
            let group_id_candidate = cell_arc
                .as_deref()
                .map(str::to_owned)
                .unwrap_or_else(|| id.simple().to_string()[..8].to_owned());
            if group_id_filter.is_some_and(|gid| group_id_candidate != gid) {
                continue;
            }
            let key = match cell_arc.as_deref() {
                Some(cid) => format!("{owner_str}::{cid}"),
                None => format!("{owner_str}::{id}"),
            };
            if limit.is_some_and(|n| groups.len() >= n) && !groups.contains_key(&key) {
                continue;
            }
            if !crate::journal::exists(&root, id) {
                continue;
            }
            let tool_name = tool.as_str().to_owned();
            if let Some(g) = groups.get_mut(&key) {
                g.task_ids.push(id);
                if !g.tools.contains(&tool_name) {
                    g.tools.push(tool_name);
                }
            } else {
                order.push(key.clone());
                groups.insert(
                    key,
                    RecoveryGroupSummary {
                        group_id: group_id_candidate,
                        cell_id: cell_arc.as_deref().map(str::to_owned),
                        owner: owner_str.to_owned(),
                        latest_task_id: id,
                        task_ids: vec![id],
                        tools: vec![tool_name],
                        timestamp_ms: ts,
                    },
                );
            }
        }
        let iter = order.into_iter().filter_map(|k| groups.remove(&k));
        match limit {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        }
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::jobs::{
        record::{Completion, TaskOutput},
        registry::{Limits, StartTaskSpec},
    };
    use std::fs;

    fn write_dummy_journal(jobs: &Jobs, id: Uuid) {
        let path = jobs.recovery_root().join(format!("{id}.json"));
        fs::write(&path, b"{}\n").expect("write journal entry");
    }

    fn finish_write(jobs: &Jobs, owner: &str, cell_id: Option<&str>, label: &str) -> Uuid {
        let dir = jobs.root.parent().expect("state dir");
        let (t, is_new) = jobs
            .start_owned_with_spec(StartTaskSpec {
                owner,
                tool: Kind::Write,
                cwd: dir,
                args: &label,
                id: None,
                internal_id: None,
                start_running: true,
                cell_id,
            })
            .expect("start task");
        assert!(is_new);
        let id = t.task_id;
        write_dummy_journal(jobs, id);
        t.recovery.store(true, Ordering::Release);
        t.recovery_bytes.store(3, Ordering::Release);
        jobs.finish(
            &t,
            Completion::Completed {
                result: TaskOutput::Files(crate::changes::Receipt {
                    preview: false,
                    success: true,
                    crash_atomic: false,
                    files: Vec::new(),
                    error: None,
                    not_found: false,
                    cwd: None,
                }),
            },
        );
        id
    }

    #[test]
    fn by_owner_index_and_eviction_pruning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let limits = Limits {
            retained: 1,
            ..Default::default()
        };
        let jobs = Jobs::with_limits(dir.path(), limits).expect("open jobs");
        let first = finish_write(&jobs, "alice", None, "first");
        assert_eq!(
            lock_or_recover(&jobs.registry).by_owner.get("alice"),
            &[first]
        );
        let first_ts = crate::jobs::now();
        while crate::jobs::now() <= first_ts {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let second = finish_write(&jobs, "alice", None, "second");
        jobs.cleanup().expect("cleanup");
        let reg = lock_or_recover(&jobs.registry);
        assert!(!reg.tasks.contains_key(&first));
        assert!(reg.tasks.contains_key(&second));
        assert_eq!(reg.by_owner.get("alice"), &[second]);
        assert!(reg.by_owner.values().all(|ids| !ids.contains(&first)));
    }

    #[test]
    fn mark_recovery_reverted_updates_memory_and_persists_across_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first_id;
        let second_id;
        {
            let jobs = Jobs::open(dir.path()).expect("open jobs");
            first_id = finish_write(&jobs, "alice", Some("c_111111"), "a");
            second_id = finish_write(&jobs, "alice", Some("c_222222"), "b");

            let (latest, cid, group) = jobs
                .latest_recovery_group("alice")
                .expect("latest group before revert");
            assert_eq!(latest, second_id);
            assert_eq!(cid.as_deref(), Some("c_222222"));
            assert_eq!(group, vec![second_id]);

            jobs.mark_recovery_reverted(&[second_id]);
            let t2 = jobs.get(second_id).expect("get second");
            assert!(t2.reverted.load(Ordering::Acquire));

            let (after, after_cid, _) = jobs
                .latest_recovery_group("alice")
                .expect("latest group after revert");
            assert_eq!(after, first_id);
            assert_eq!(after_cid.as_deref(), Some("c_111111"));
            assert!(jobs.has_reverted_recovery_group("c_222222", Some("alice")));
        }

        let reloaded = Jobs::open(dir.path()).expect("reopen jobs");
        let t2 = reloaded.get(second_id).expect("get reverted after reload");
        assert!(t2.reverted.load(Ordering::Acquire));
        let t1 = reloaded.get(first_id).expect("get active after reload");
        assert!(!t1.reverted.load(Ordering::Acquire));
        assert_eq!(
            reloaded.latest_recovery_group("alice").map(|g| g.0),
            Some(first_id)
        );
        assert!(reloaded.has_reverted_recovery_group("c_222222", Some("alice")));
    }

    #[test]
    fn recovery_queries_isolate_multiple_owners() {
        let dir = tempfile::tempdir().expect("tempdir");
        let jobs = Jobs::open(dir.path()).expect("open jobs");
        let alice_id = finish_write(&jobs, "alice", Some("c_aaaaaa"), "alice");
        let bob_id = finish_write(&jobs, "bob", Some("c_bbbbbb"), "bob");

        assert_eq!(
            jobs.latest_recovery_group("alice").map(|g| g.0),
            Some(alice_id)
        );
        assert_eq!(jobs.latest_recovery_group("bob").map(|g| g.0), Some(bob_id));
        assert!(jobs.latest_recovery_group("carol").is_none());
        assert_eq!(
            jobs.find_latest_recovery_group(Some("alice"))
                .map(|g| g.latest_task_id),
            Some(alice_id)
        );
        assert!(
            jobs.find_recovery_groups_by_id("c_bbbbbb", Some("alice"))
                .is_empty()
        );
        assert_eq!(
            jobs.resolve_recovery_task("alice", &alice_id.to_string())
                .expect("resolve alice"),
            alice_id
        );
        assert!(
            jobs.resolve_recovery_task("alice", &bob_id.to_string())
                .is_err()
        );
        assert_eq!(jobs.latest_recovery_task("alice"), Some(alice_id));
        assert_eq!(jobs.latest_recovery_task("bob"), Some(bob_id));
        assert_eq!(jobs.owned_tool("alice", alice_id), Some(Kind::Write));
        assert_eq!(jobs.owned_tool("alice", bob_id), None);
        assert!(jobs.get_owned("alice", bob_id).is_err());
    }
}
