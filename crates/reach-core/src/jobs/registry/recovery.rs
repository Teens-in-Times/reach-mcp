//! Cell-grouped recovery lookups and Admin recent-changes grouping for `Jobs`.
use super::{Jobs, Task};
use crate::{
    error::{Code, Failure, Result},
    jobs::record::Phase,
    operation::Kind,
    util::lock_or_recover,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
};
use uuid::Uuid;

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
mod tests {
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
