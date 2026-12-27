//! `Jobs` startup reload, journal hydration, ownership lookups, cancellation, and shutdown.
use super::{Jobs, Limits, Registry, index::OwnerIndex, task};
use crate::{
    error::{Code, Failure, Result},
    jobs::{
        record::{ExpiredTombstone, Phase, not_found},
        store::load_validated_record,
        streams::log_files_bytes,
    },
    operation::Kind,
    types::Durability,
    util::lock_or_recover,
};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use uuid::Uuid;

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
mod tests {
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
