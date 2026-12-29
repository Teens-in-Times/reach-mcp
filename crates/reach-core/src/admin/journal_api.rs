//! Loopback Control Center API for listing recent journaled file-change groups
//! and triggering cell-grouped reverse-order rollback.
use super::{Admin, ApiResult, fail, fail_from, internal};
use crate::{auth::Principal, policy::Policy};
use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RollbackReq {
    #[serde(default)]
    pub(super) last: bool,
    #[serde(default)]
    pub(super) group_id: Option<String>,
    #[serde(default)]
    pub(super) owner: Option<String>,
}

pub(super) async fn list_recent(State(admin): State<Admin>) -> ApiResult {
    let jobs = admin.hand.jobs.clone();
    let rows = tokio::task::spawn_blocking(move || {
        let root = jobs.recovery_root();
        let groups = jobs.list_recent_recovery_groups(20);
        groups
            .into_iter()
            .map(|g| {
                let files = crate::journal::group_file_paths(&root, &g.task_ids, &g.owner);
                json!({
                    "group_id": g.group_id,
                    "cell_id": g.cell_id,
                    "owner": g.owner,
                    "latest_task_id": g.latest_task_id,
                    "task_count": g.task_ids.len(),
                    "tools": g.tools,
                    "files": files,
                    "timestamp_ms": g.timestamp_ms,
                })
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(internal)?;

    Ok(Json(json!({ "groups": rows })))
}

pub(super) async fn rollback(
    State(admin): State<Admin>,
    Json(req): Json<RollbackReq>,
) -> ApiResult {
    if !req.last && req.group_id.is_none() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Provide `last: true` or `group_id`",
        ));
    }
    if req.last && req.group_id.is_some() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Specify either `last: true` or `group_id`, not both",
        ));
    }
    let started = std::time::Instant::now();
    let jobs = admin.hand.jobs.clone();
    let _gate = jobs.mutation_gate.clone().lock_owned().await;
    let base_policy = admin.hand.base_policy.clone();
    let config = admin.hand.config.clone();
    let audit = admin.hand.audit.clone();
    let snapshots = admin.hand.snapshots.clone();
    let workspace_cache = admin.hand.workspace_cache.clone();

    let res = tokio::task::spawn_blocking(move || {
        let _gate = _gate;
        let lookup_principal = Principal::admin_for_owner(req.owner.as_deref().unwrap_or("admin"));
        let chosen = if req.last && req.group_id.is_none() {
            jobs.find_latest_recovery_group(req.owner.as_deref())
        } else if let Some(ref gid) = req.group_id {
            let mut matches = jobs.find_recovery_groups_by_id(gid, req.owner.as_deref());
            if matches.is_empty() && jobs.has_reverted_recovery_group(gid, req.owner.as_deref()) {
                let _ = audit.record(&lookup_principal, "admin:journal_rollback", started, false);
                return Err(fail(StatusCode::CONFLICT, "该文件变更分组已回退"));
            }
            if matches.len() > 1 {
                let _ = audit.record(&lookup_principal, "admin:journal_rollback", started, false);
                let first_owner = &matches[0].owner;
                let same_owner = matches.iter().all(|m| &m.owner == first_owner);
                let msg = if same_owner {
                    "Ambiguous group_id matches multiple recovery groups for the same owner"
                } else {
                    "Ambiguous group_id matches multiple owners; specify `owner`"
                };
                return Err(fail(StatusCode::CONFLICT, msg));
            }
            matches.pop()
        } else {
            None
        };
        let Some(group) = chosen else {
            let _ = audit.record(&lookup_principal, "admin:journal_rollback", started, false);
            return Err(fail(StatusCode::NOT_FOUND, "未找到可回退的文件变更分组"));
        };
        let principal = Principal::admin_for_owner(&group.owner);
        let policy = Policy::with_base(&base_policy, &config, &principal).map_err(|e| {
            let _ = audit.record(&principal, "admin:journal_rollback", started, false);
            fail_from(e)
        })?;
        let cwd = config.default_cwd.clone();
        let plan = crate::journal::restore_plan_group_auto(
            &jobs.recovery_root(),
            &group.task_ids,
            &group.owner,
            &cwd,
            &policy,
        )
        .map_err(|e| {
            let _ = audit.record(&principal, "admin:journal_rollback", started, false);
            fail_from(e)
        })?;
        let restore_id = Uuid::new_v4();
        let commit = match crate::journal::commit_with_options(
            &jobs.recovery_root(),
            restore_id,
            &group.owner,
            &plan,
            config.advanced.durability,
            true,
        ) {
            Ok(c) => c,
            Err(e) => {
                for change in &plan {
                    workspace_cache.invalidate_tree(&change.path);
                    snapshots.invalidate_owner_path(&group.owner, &change.path);
                }
                let _ = audit.record(&principal, "admin:journal_rollback", started, false);
                return Err(internal(e));
            }
        };
        for change in &plan {
            workspace_cache.invalidate_tree(&change.path);
            snapshots.invalidate_owner_path(&group.owner, &change.path);
        }
        if !commit.receipt.success {
            let _ = audit.record(&principal, "admin:journal_rollback", started, false);
            let msg = commit
                .receipt
                .error
                .as_ref()
                .map(|e| e.message.as_str())
                .unwrap_or("Rollback commit failed");
            return Err(fail(StatusCode::CONFLICT, msg));
        }
        if let Some(rec_err) = commit.recording_error {
            let _ = audit.record(&principal, "admin:journal_rollback", started, false);
            eprintln!("Management operation failed: {}", rec_err.message);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "Local operation failed; inspect executor logs",
                    "restore_task_id": restore_id,
                })),
            ));
        }
        jobs.mark_recovery_reverted(&group.task_ids);
        let _ = audit.record(&principal, "admin:journal_rollback", started, true);
        if let Err(e) = audit.event(
            "journal.rollback",
            &format!("{}:{}", group.owner, group.group_id),
        ) {
            eprintln!("Management audit failed: {e}");
        }
        let restored_files: Vec<String> = commit
            .receipt
            .files
            .iter()
            .map(|f| {
                crate::util::clean_path(&f.path)
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        Ok(json!({
            "ok": true,
            "group_id": group.group_id,
            "owner": group.owner,
            "restore_task_id": restore_id,
            "restored_files": restored_files,
        }))
    })
    .await
    .map_err(internal)??;

    Ok(Json(res))
}
