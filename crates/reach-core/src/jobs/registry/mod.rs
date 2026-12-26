//! In-memory task registry, initialization, guards, and shutdown.
mod lifecycle;
mod recovery;

use super::{
    record::{ExpiredTombstone, Phase, Record, StreamStats, not_found},
    store::load_validated_record,
    streams::log_files_bytes,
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
    pub record: Mutex<Record>,
    /// Serializes per-task transitions and disk writes without blocking `record` readers.
    pub(super) persist_lock: Mutex<()>,
    pub cancel: CancellationToken,
    pub changed: Notify,
    pub streams: Mutex<[Option<StreamStats>; 2]>,
    /// Cached journal existence to avoid hot-path recovery directory stats.
    pub recovery: AtomicBool,
    pub log_bytes: AtomicU64,
    pub log_sizes_known: AtomicBool,
    pub recovery_bytes: AtomicU64,
    /// True once `finish()` Phase 2 or startup accounted this terminal task in `Registry`.
    pub accounted: AtomicBool,
    /// Monotonic completion sequence for tie-breaking `latest_recovery_task`.
    pub finished_seq: AtomicU64,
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

/// RAII guard that finishes an unfinished task with `Completion::Failed` on drop
/// (e.g. if a worker task panics or is aborted), preventing active-quota leaks.
pub(crate) struct ActiveTaskGuard {
    jobs: Arc<Jobs>,
    task: Option<Arc<Task>>,
    _sleep_guard: crate::sleep::SleepGuard,
}
impl ActiveTaskGuard {
    pub(crate) fn new(jobs: Arc<Jobs>, task: Arc<Task>) -> Self {
        Self {
            jobs,
            task: Some(task),
            _sleep_guard: crate::sleep::acquire(),
        }
    }
}
impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let terminal = lock_or_recover(&task.record).phase.is_terminal();
            if !terminal {
                let jobs = self.jobs.clone();
                let completion = super::record::Completion::Failed {
                    error: Failure::new(
                        Code::Internal,
                        "Task aborted unexpectedly before recording an outcome",
                        "Inspect files, logs, and Recover before retrying.",
                    ),
                    result: None,
                };
                // Offload blocking persist off Tokio threads; teardown skips are recovered as Interrupted.
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn_blocking(move || jobs.finish(&task, completion));
                } else {
                    jobs.finish(&task, completion);
                }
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

pub(in crate::jobs) type ExpiredTaskBatch = (Vec<(Uuid, ExpiredTombstone)>, Vec<(Uuid, Arc<Task>)>);

pub(in crate::jobs) struct Registry {
    pub(in crate::jobs) tasks: HashMap<Uuid, Arc<Task>>,
    pub(in crate::jobs) tombstones: HashMap<Uuid, ExpiredTombstone>,
    /// Task IDs whose initial `persist_new` is currently running outside the registry lock.
    pub(super) pending: HashSet<Uuid>,
    pub(in crate::jobs) active_total: usize,
    pub(in crate::jobs) active_by_owner: HashMap<String, usize>,
    pub(in crate::jobs) retained_count: usize,
    pub(in crate::jobs) retained_log_bytes: u64,
    pub(in crate::jobs) retained_recovery_bytes: u64,
    pub(in crate::jobs) retained_oldest_ms: u64,
    pub(in crate::jobs) unknown_log_tasks: usize,
}

impl Registry {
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
            let when = r.finished_ms.unwrap_or(r.submitted_ms);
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
    pub(super) persist_cv: Condvar,
    pub(in crate::jobs) cleanup_pending: Mutex<HashSet<Uuid>>,
    pub(in crate::jobs) cleanup_lock: Mutex<()>,
    pub(in crate::jobs) cleanup_running: AtomicBool,
    pub(in crate::jobs) cleanup_dirty: AtomicBool,
    pub(in crate::jobs) stopped: AtomicBool,
    pub(in crate::jobs) limits: Limits,
    pub mutation_gate: Arc<tokio::sync::Mutex<()>>,
    pub slots: Arc<tokio::sync::Semaphore>,
    pub(super) completion_seq: AtomicU64,
}

pub(super) fn task(record: Record) -> Arc<Task> {
    let is_shell = record.tool == Kind::Shell;
    let streams = record.phase.command().map_or([None, None], |c| {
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
    });
    Arc::new(Task {
        record: Mutex::new(record),
        persist_lock: Mutex::new(()),
        cancel: CancellationToken::new(),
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
        let mut ledger_count = 0usize;
        for entry in fs::read_dir(&root)? {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let record = load_validated_record(&path, &root, durability)?;
            let id = record.task_id;
            let is_expired = matches!(record.phase, Phase::Expired { .. });
            if is_expired && !record.caller_id {
                // Expired ephemeral records are queued for immediate reclamation by `cleanup()`
                // and must not trigger `limits.ledger` rejection during startup.
                cleanup_pending.insert(id);
                tasks.insert(id, task(record));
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
            {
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
            completion_seq: AtomicU64::new(0),
        };
        jobs.cleanup()?;
        Ok(jobs)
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

    pub fn owned_tool(&self, owner: &str, id: Uuid) -> Option<Kind> {
        let t = self.get(id).ok()?;
        let r = lock_or_recover(&t.record);
        (r.owner == owner).then_some(r.tool)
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
mod tests {
    use super::*;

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
}
