//! Cell-grouped recovery lookups and Admin recent-changes grouping for `Jobs`.
use super::Jobs;
use crate::{operation::Kind, util::lock_or_recover};
use serde::Serialize;
use std::{collections::HashMap, sync::atomic::Ordering};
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
        crate::journal::mark_reverted(&self.recovery_root(), ids);
    }

    /// Return `(latest_task_id, cell_id, task_ids_newest_first)` for the principal's latest
    /// journaled file-mutation commit (aggregated by `cell_id` when executed inside a cell).
    pub fn latest_recovery_group(&self, owner: &str) -> Option<(Uuid, Option<String>, Vec<Uuid>)> {
        let root = self.recovery_root();
        let reg = lock_or_recover(&self.registry);
        let mut owned_commits: Vec<(u64, u64, u64, Uuid, Option<String>)> = reg
            .tasks
            .values()
            .filter_map(|t| {
                let r = lock_or_recover(&t.record);
                if r.owner != owner
                    || !r.phase.is_terminal()
                    || r.tool == Kind::Recover
                    || !t.recovery.load(Ordering::Acquire)
                    || !crate::journal::exists(&root, r.task_id)
                    || crate::journal::is_reverted(&root, r.task_id)
                {
                    return None;
                }
                let fseq = t.finished_seq.load(Ordering::Acquire);
                let ts = r.finished_ms.unwrap_or(r.submitted_ms);
                Some((fseq, ts, r.submitted_ms, r.task_id, r.cell_id.clone()))
            })
            .collect();
        drop(reg);
        if owned_commits.is_empty() {
            return None;
        }
        owned_commits.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        let (_, _, _, latest_id, cell_id) = owned_commits[0].clone();
        let group_ids: Vec<Uuid> = match cell_id.as_deref() {
            Some(cid) => owned_commits
                .into_iter()
                .filter(|(_, _, _, _, c)| c.as_deref() == Some(cid))
                .map(|(_, _, _, id, _)| id)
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
        let reg = lock_or_recover(&self.registry);
        type RecoveryRow = (u64, u64, u64, Uuid, String, Option<String>, Kind);
        let mut rows: Vec<RecoveryRow> = reg
            .tasks
            .values()
            .filter_map(|t| {
                let r = lock_or_recover(&t.record);
                if !r.phase.is_terminal()
                    || r.tool == Kind::Recover
                    || !t.recovery.load(Ordering::Acquire)
                    || owner_filter.is_some_and(|o| r.owner != o)
                    || !crate::journal::exists(&root, r.task_id)
                    || crate::journal::is_reverted(&root, r.task_id) != only_reverted
                {
                    return None;
                }
                let fseq = t.finished_seq.load(Ordering::Acquire);
                let ts = r.finished_ms.unwrap_or(r.submitted_ms);
                Some((
                    fseq,
                    ts,
                    r.submitted_ms,
                    r.task_id,
                    r.owner.clone(),
                    r.cell_id.clone(),
                    r.tool,
                ))
            })
            .collect();
        drop(reg);
        rows.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });

        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, RecoveryGroupSummary> = HashMap::new();
        for (_, ts, _, id, owner, cell_id, tool) in rows {
            let key = match cell_id.as_deref() {
                Some(cid) => format!("{owner}::{cid}"),
                None => format!("{owner}::{id}"),
            };
            let tool_name = tool.as_str().to_owned();
            if let Some(g) = groups.get_mut(&key) {
                g.task_ids.push(id);
                if !g.tools.contains(&tool_name) {
                    g.tools.push(tool_name);
                }
            } else {
                let group_id = cell_id
                    .clone()
                    .unwrap_or_else(|| id.simple().to_string()[..8].to_owned());
                if group_id_filter.is_some_and(|gid| group_id != gid) {
                    continue;
                }
                order.push(key.clone());
                groups.insert(
                    key,
                    RecoveryGroupSummary {
                        group_id,
                        cell_id,
                        owner,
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
