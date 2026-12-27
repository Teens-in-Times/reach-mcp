//! In-memory registry state and encapsulated `by_owner` secondary index.
use super::Task;
use crate::{
    jobs::record::{ExpiredTombstone, Phase},
    util::lock_or_recover,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
};
use uuid::Uuid;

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
