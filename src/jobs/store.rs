//! Durable NDJSON task ledger persistence, crash recovery, and ephemeral expiration/reclamation.
use super::{
    record::{ExpiredTombstone, Phase, Record, RecordDelta, now},
    registry::{ExpiredTaskBatch, Jobs, Task},
    streams::{log_files_bytes, remove_file_if_exists},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    types::Durability,
    util::lock_or_recover,
};
use std::{
    collections::HashSet,
    fmt::Display,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

const RECOVERY_HINT: &str = "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.";

fn corrupt_record_err(path: &Path, e: impl Display) -> Failure {
    Failure::new(
        Code::InvalidState,
        format!("Cannot recover task {}: {e}", path.display()),
        RECOVERY_HINT,
    )
}

pub(crate) fn load_record(path: &Path) -> Result<Record> {
    let bytes = fs::read(path)?;
    let raw_lines: Vec<&[u8]> = bytes
        .split(|&b| b == b'\n')
        .map(|l| l.trim_ascii())
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&first_bytes, rest)) = raw_lines.split_first() else {
        return Err(Failure::new(
            Code::InvalidState,
            format!("Cannot recover empty task {}", path.display()),
            RECOVERY_HINT,
        ));
    };
    let first = std::str::from_utf8(first_bytes).map_err(|e| corrupt_record_err(path, e))?;
    let mut record: Record =
        serde_json::from_str(first).map_err(|e| corrupt_record_err(path, e))?;
    for (idx, line_bytes) in rest.iter().enumerate() {
        let is_last = idx + 1 == rest.len();
        let line = match std::str::from_utf8(line_bytes) {
            Ok(s) => s,
            Err(_) if is_last => {
                // Ignore a truncated trailing UTF-8 sequence from an abrupt crash.
                break;
            }
            Err(e) => return Err(corrupt_record_err(path, e)),
        };
        match serde_json::from_str::<RecordDelta>(line) {
            Ok(delta) => {
                record.phase = delta.phase;
                record.finished_ms = delta.finished_ms;
            }
            Err(_) if is_last => {
                // Ignore a truncated trailing delta line from an abrupt crash.
                break;
            }
            Err(e) => return Err(corrupt_record_err(path, e)),
        }
    }
    Ok(record)
}

pub(super) fn load_validated_record(
    path: &Path,
    root: &Path,
    durability: Durability,
) -> Result<Record> {
    if fs::metadata(path)?.len() > 2 * 1024 * 1024 {
        return Err(Failure::new(
            Code::InvalidState,
            "Oversized task record",
            "Inspect state storage before starting.",
        ));
    }
    let mut record = load_record(path)?;
    if record.version != 3 {
        return Err(Failure::new(
            Code::InvalidState,
            "Unsupported task storage version",
            "Use the matching executor or a fresh state directory.",
        ));
    }
    if !record.phase.is_terminal() {
        record.phase = Phase::Interrupted {
            error: Failure::new(
                Code::Interrupted,
                "Executor stopped before a durable outcome was recorded",
                "Inspect logs and Recover before deciding whether to retry; this operation will not replay.",
            ),
        };
        record.finished_ms = Some(now());
        persist_rewrite(root, &record, durability)?;
    }
    Ok(record)
}

pub(super) fn persist_rewrite(root: &Path, r: &Record, durability: Durability) -> Result<()> {
    let strict = durability.is_strict();
    let mut bytes = serde_json::to_vec(r)
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
    bytes.push(b'\n');
    let (tmp, mut f) = changes::create_temp_file(root)?;
    let write_res = f
        .write_all(&bytes)
        .and_then(|()| if strict { f.sync_all() } else { Ok(()) });
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    let target = root.join(format!("{}.json", r.task_id));
    #[cfg(windows)]
    let move_res = changes::atomic_replace_existing(&target, &tmp, strict);
    #[cfg(not(windows))]
    let move_res = fs::rename(&tmp, &target);
    if let Err(e) = move_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(not(windows))]
    if strict {
        fs::File::open(root)?.sync_all()?;
    }
    Ok(())
}

impl Jobs {
    pub(super) fn persist_new(&self, r: &Record) -> Result<()> {
        if self.durability.is_strict() {
            return persist_rewrite(&self.root, r, self.durability);
        }
        let mut bytes = serde_json::to_vec(r)
            .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        struct TempCleanup(Option<PathBuf>);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let (tmp, mut f) = changes::create_temp_file(&self.root)?;
        let mut guard = TempCleanup(Some(tmp.clone()));
        let write_res = f.write_all(&bytes);
        drop(f);
        write_res?;
        let target = self.root.join(format!("{}.json", r.task_id));
        fs::rename(&tmp, &target)?;
        guard.0 = None;
        Ok(())
    }

    pub(super) fn persist_delta(&self, r: &Record) -> Result<()> {
        if self.durability.is_strict() {
            return persist_rewrite(&self.root, r, self.durability);
        }
        let mut bytes = serde_json::to_vec(&RecordDelta {
            phase: r.phase.clone(),
            finished_ms: r.finished_ms,
        })
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        let target = self.root.join(format!("{}.json", r.task_id));
        let mut f = OpenOptions::new().append(true).open(&target)?;
        let prev_len = f.metadata()?.len();
        if let Err(e) = f.write_all(&bytes) {
            let _ = f.set_len(prev_len);
            return Err(e.into());
        }
        Ok(())
    }

    fn drain_cleanup_under_lock(&self) -> Result<()> {
        struct ResetRunning<'a>(&'a AtomicBool);
        impl Drop for ResetRunning<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        self.cleanup_running.store(true, Ordering::Release);
        let _reset = ResetRunning(&self.cleanup_running);
        let mut res = Ok(());
        while self.cleanup_dirty.swap(false, Ordering::AcqRel) {
            if let Err(e) = self.cleanup_pass() {
                res = Err(e);
                break;
            }
        }
        res
    }

    /// Expire payloads before deleting data. Retry fingerprints remain durable tombstones.
    /// Serialized via `cleanup_lock` + `cleanup_dirty` so concurrent callers coalesce with zero lost wakeups.
    pub fn cleanup(&self) -> Result<()> {
        self.cleanup_dirty.store(true, Ordering::Release);
        loop {
            let Ok(_guard) = self.cleanup_lock.try_lock() else {
                return Ok(());
            };
            let res = self.drain_cleanup_under_lock();
            drop(_guard);
            if res.is_err() || !self.cleanup_dirty.load(Ordering::Acquire) {
                return res;
            }
        }
    }

    pub(super) fn cleanup_sync(&self) -> Result<()> {
        self.cleanup_dirty.store(true, Ordering::Release);
        let _guard = lock_or_recover(&self.cleanup_lock);
        self.drain_cleanup_under_lock()
    }

    fn remove_task_artifacts(
        &self,
        id: Uuid,
        remove_logs: bool,
        remove_recovery: bool,
    ) -> Result<()> {
        if remove_logs {
            let paths = self.logs(id);
            for p in [paths.0, paths.1] {
                remove_file_if_exists(&p)?;
            }
        }
        if remove_recovery {
            crate::journal::remove(&self.recovery_root, id)?;
        }
        Ok(())
    }

    fn expire_excess_tasks(
        &self,
        ended: Vec<(u64, Uuid, Arc<Task>)>,
        now_ms: u64,
        retention_ms: u64,
        first_err: &mut Option<Failure>,
    ) -> ExpiredTaskBatch {
        let mut logs = 0u64;
        let mut recovery = 0u64;
        let mut retained = 0usize;
        let mut expired_tombstones = Vec::new();
        let mut ephemeral_evict = Vec::new();

        for (when, id, t) in ended {
            let log_size = if t.log_sizes_known.load(Ordering::Acquire) {
                t.log_bytes.load(Ordering::Acquire)
            } else {
                let sz = log_files_bytes(&self.root, id);
                t.log_bytes.store(sz, Ordering::Release);
                t.log_sizes_known.store(true, Ordering::Release);
                sz
            };
            let had_recovery = t.recovery.load(Ordering::Acquire);
            let recovery_size = if had_recovery {
                t.recovery_bytes.load(Ordering::Acquire)
            } else {
                0
            };
            if retained >= self.limits.retained
                || logs + log_size > self.limits.log_bytes
                || recovery + recovery_size > self.limits.recovery_bytes
                || now_ms.saturating_sub(when) > retention_ms
            {
                // Clone and drop `t.record.lock()` BEFORE `persist_rewrite` so readers/waiters
                // never block on disk I/O, and never early-return on error.
                let expired_candidate = {
                    let r = lock_or_recover(&t.record);
                    if r.caller_id {
                        let mut expired_record = r.clone();
                        expired_record.phase = Phase::Expired {};
                        Some(expired_record)
                    } else {
                        None
                    }
                };
                if let Some(expired_record) = expired_candidate {
                    if let Err(e) = persist_rewrite(&self.root, &expired_record, self.durability) {
                        first_err.get_or_insert(e);
                        continue;
                    }
                    let tomb = ExpiredTombstone::from_record(&expired_record);
                    {
                        let mut r = lock_or_recover(&t.record);
                        *r = expired_record;
                    }
                    t.recovery.store(false, Ordering::Release);
                    expired_tombstones.push((id, tomb));
                    t.changed.notify_waiters();
                } else {
                    ephemeral_evict.push((id, t.clone()));
                }
            } else {
                logs += log_size;
                recovery += recovery_size;
                retained += 1;
            }
        }
        (expired_tombstones, ephemeral_evict)
    }

    fn evict_ephemeral_tasks(
        &self,
        ephemeral_evict: Vec<(Uuid, Arc<Task>)>,
        first_err: &mut Option<Failure>,
    ) -> HashSet<Uuid> {
        // Directly reclaim ephemeral tasks: batch-enqueue `cleanup_pending` and mark `Expired` /
        // `recovery = false` BEFORE deleting from disk, then batch-evict from memory on success.
        let mut just_failed = HashSet::new();
        if ephemeral_evict.is_empty() {
            return just_failed;
        }
        {
            let mut pending = lock_or_recover(&self.cleanup_pending);
            for (id, _) in &ephemeral_evict {
                pending.insert(*id);
            }
        }
        let mut succeeded_ids = Vec::with_capacity(ephemeral_evict.len());
        for (id, t) in ephemeral_evict {
            {
                let mut r = lock_or_recover(&t.record);
                r.phase = Phase::Expired {};
            }
            t.recovery.store(false, Ordering::Release);
            t.changed.notify_waiters();
            let res = (|| -> Result<()> {
                self.remove_task_artifacts(id, true, true)?;
                let record_path = self.root.join(format!("{id}.json"));
                remove_file_if_exists(&record_path)
            })();
            match res {
                Ok(()) => succeeded_ids.push(id),
                Err(e) => {
                    just_failed.insert(id);
                    first_err.get_or_insert(e);
                }
            }
        }
        if !succeeded_ids.is_empty() {
            {
                let mut pending = lock_or_recover(&self.cleanup_pending);
                for id in &succeeded_ids {
                    pending.remove(id);
                }
            }
            let mut reg = lock_or_recover(&self.registry);
            for id in &succeeded_ids {
                reg.tasks.remove(id);
            }
        }
        just_failed
    }

    fn drain_pending_cleanup(
        &self,
        expired_ids: Vec<Uuid>,
        just_failed: &HashSet<Uuid>,
        first_err: &mut Option<Failure>,
    ) {
        let pending_ids: Vec<Uuid> = {
            let mut pending = lock_or_recover(&self.cleanup_pending);
            pending.extend(expired_ids);
            pending
                .iter()
                .copied()
                .filter(|id| !just_failed.contains(id))
                .collect()
        };
        if pending_ids.is_empty() {
            return;
        }
        let ephemeral_ids: HashSet<Uuid> = {
            let reg = lock_or_recover(&self.registry);
            pending_ids
                .iter()
                .copied()
                .filter(|id| {
                    reg.tasks
                        .get(id)
                        .is_some_and(|t| !lock_or_recover(&t.record).caller_id)
                })
                .collect()
        };
        let mut removed_ids = Vec::with_capacity(pending_ids.len());
        for id in pending_ids {
            let res = (|| -> Result<()> {
                self.remove_task_artifacts(id, true, true)?;
                if ephemeral_ids.contains(&id) {
                    let record_path = self.root.join(format!("{id}.json"));
                    remove_file_if_exists(&record_path)?;
                }
                Ok(())
            })();
            match res {
                Ok(()) => removed_ids.push(id),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if !removed_ids.is_empty() {
            let mut to_notify = Vec::new();
            {
                let mut reg = lock_or_recover(&self.registry);
                for &id in &removed_ids {
                    if ephemeral_ids.contains(&id)
                        && let Some(t) = reg.tasks.remove(&id)
                    {
                        lock_or_recover(&t.record).phase = Phase::Expired {};
                        t.recovery.store(false, Ordering::Release);
                        to_notify.push(t);
                    }
                }
            }
            for t in to_notify {
                t.changed.notify_waiters();
            }
            let mut pending = lock_or_recover(&self.cleanup_pending);
            for id in &removed_ids {
                pending.remove(id);
            }
        }
    }

    /// Registry access happens in one short snapshot; size accounting uses cached per-task byte
    /// totals (avoiding O(N) disk stats on every finish), ephemeral evictions delete files BEFORE
    /// dropping from memory, and retained counters are always recounted under lock so concurrent
    /// `finish()` calls can never be overwritten with stale snapshots.
    fn cleanup_pass(&self) -> Result<()> {
        let has_pending = !lock_or_recover(&self.cleanup_pending).is_empty();
        let retention_ms = self.limits.retention.as_millis() as u64;
        let now_ms = now();
        let ended = {
            let reg = lock_or_recover(&self.registry);
            if !has_pending
                && reg.unknown_log_tasks == 0
                && reg.retained_count <= self.limits.retained
                && reg.retained_log_bytes <= self.limits.log_bytes
                && reg.retained_recovery_bytes <= self.limits.recovery_bytes
                && now_ms.saturating_sub(reg.retained_oldest_ms) <= retention_ms
            {
                return Ok(());
            }
            let mut ended: Vec<_> =
                reg.tasks
                    .values()
                    .filter_map(|t| {
                        if !t.accounted.load(Ordering::Acquire) {
                            return None;
                        }
                        let r = lock_or_recover(&t.record);
                        (r.phase.is_terminal() && !matches!(r.phase, Phase::Expired { .. }))
                            .then_some((
                                r.finished_ms.unwrap_or(r.submitted_ms),
                                r.task_id,
                                t.clone(),
                            ))
                    })
                    .collect();
            ended.sort_by_key(|(when, id, _)| (std::cmp::Reverse(*when), *id));
            ended
        };

        let mut first_err: Option<Failure> = None;
        let (expired_tombstones, ephemeral_evict) =
            self.expire_excess_tasks(ended, now_ms, retention_ms, &mut first_err);

        // Convert expired caller-ID tasks into lightweight tombstones immediately.
        let mut expired_ids = Vec::with_capacity(expired_tombstones.len());
        if !expired_tombstones.is_empty() {
            let mut reg = lock_or_recover(&self.registry);
            for (id, tomb) in expired_tombstones {
                reg.tasks.remove(&id);
                reg.tombstones.insert(id, tomb);
                expired_ids.push(id);
            }
        }

        let just_failed = self.evict_ephemeral_tasks(ephemeral_evict, &mut first_err);

        // Finish deletions for caller-ID tombstones and any pending/failed tasks.
        if !expired_ids.is_empty() || has_pending {
            self.drain_pending_cleanup(expired_ids, &just_failed, &mut first_err);
        }

        // Recount retained stats under lock from live `reg.tasks` (which excludes tombstones)
        // so concurrent `finish()` calls during disk I/O are never lost or drifted.
        lock_or_recover(&self.registry).recount_retained();

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }
}
