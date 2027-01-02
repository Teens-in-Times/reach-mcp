//! Core Workbench read/mutation endpoints: `/health`, `/api/state`, `/api/runtime/cells`,
//! `/api/config`, `/api/journal/*`, `/api/logs/*`, and task/terminal cancellation.

use super::{Admin, ApiResult, audit, fail, fail_from, internal};
use crate::{
    auth::Principal,
    config::{Config, ReachHome},
    ops::{config_store::save_config_atomic, connect_bridge, logs::tail_log_file, upgrade_status},
    policy::Policy,
};
use axum::{
    Json,
    extract::{Path, Query, Request, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use uuid::Uuid;

pub(crate) fn process_boot_id() -> &'static str {
    static BOOT_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT_ID.get_or_init(|| uuid::Uuid::new_v4().to_string())
}

pub(super) async fn health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "name": "Reach",
        "version": env!("CARGO_PKG_VERSION"),
        "boot_id": process_boot_id(),
    }))
}

pub(super) async fn runtime_cells(State(admin): State<Admin>) -> ApiResult {
    let snap = admin.hand.code_mode.telemetry_snapshot(50);
    Ok(Json(json!(snap)))
}

pub(super) async fn state(State(admin): State<Admin>, request: Request) -> ApiResult {
    let store = admin.hand.auth_cache.load().await.map_err(internal)?;
    let clients: Vec<_> = store
        .credentials
        .iter()
        .map(|(id, c)| {
            json!({
                "id": id,
                "principal": c.principal,
                "label": c.label,
                "scopes": c.scopes,
                "path_mode": c.effective_path_mode(),
                "roots": c.roots,
                "denied_paths": c.denied_paths,
                "default_cwd": c.default_cwd.as_ref().map(|p| crate::policy::clean_path(p)),
                "mode": c.mode,
                "surface": c.surface,
                "dialect": c.dialect,
                "prompt_style": c.prompt_style,
                "max_output_tokens": c.max_output_tokens,
                "created_at": c.created_at,
                "expires_at": c.expires_at,
                "revoked": c.revoked
            })
        })
        .collect();
    let (tasks_used, tasks_limit) = admin.hand.jobs.ledger_stats();
    let (terms_used, terms_limit) = admin.hand.terminals.ledger_stats();
    let term_mgr = admin.hand.terminals.clone();
    let raw_terminals = tokio::task::spawn_blocking(move || term_mgr.all_summaries(12))
        .await
        .map_err(internal)?;
    let terminals: Vec<_> = raw_terminals
        .into_iter()
        .map(|t| {
            json!({
                "terminal_id": t.terminal_id,
                "id": t.proc_id(),
                "owner": t.owner,
                "pty": t.pty,
                "cwd": t.cwd,
                "program": t.program,
                "state": t.state,
                "pid": t.pid,
                "rows": t.rows,
                "cols": t.cols,
                "exit_code": t.exit_code,
                "error": t.error
            })
        })
        .collect();
    let cfg_for_connect = admin.hand.config.clone();
    let (connect, connect_binary_available, upgrade_rec, rollback_slot, upgrade_lock_active) =
        tokio::task::spawn_blocking(move || {
            let home = ReachHome::new(cfg_for_connect.home_dir.clone());
            let install_dir = super::service::current_install_dir();
            (
                super::connect_api::read_connect_status(&cfg_for_connect),
                connect_bridge::locate_connect_bin().is_some(),
                upgrade_status::read_upgrade_status(&home),
                install_dir
                    .as_deref()
                    .and_then(upgrade_status::read_rollback_slot_summary),
                upgrade_status::is_upgrade_active(&home),
            )
        })
        .await
        .unwrap_or((None, false, None, None, false));
    let upgrade_active = upgrade_lock_active || admin.service_ops.is_busy_now();
    let detected = crate::config::detected_shells().names();
    Ok(Json(json!({
        "name": "Reach",
        "version": env!("CARGO_PKG_VERSION"),
        "boot_id": process_boot_id(),
        "os": std::env::consts::OS,
        "home_dir": admin.hand.config.home_dir,
        "listen": admin.hand.config.listen.to_string(),
        "admin_listen": admin.listen.to_string(),
        "shell": admin.hand.config.shell.resolve().as_str(),
        "detected_shells": detected,
        "available_shells": detected,
        "connect_binary_available": connect_binary_available,
        "terminal_backend": crate::terminal::backend(),
        "js_engine": admin.hand.code_mode.engine_name(),
        "default_cwd": admin.hand.config.default_cwd,
        "server_mode": admin.hand.config.mode.as_str(),
        "effective_mode": admin.hand.config.resolve_prompt_mode(None, None).as_str(),
        "tool_surface": admin.hand.config.tool_surface.as_str(),
        "effective_surface": admin.hand.config.resolve_tool_surface(None, None).as_str(),
        "server_dialect": admin.hand.config.advanced.dialect.as_str(),
        "server_prompt_style": admin.hand.config.advanced.prompt_style.as_str(),
        "host_label": admin.hand.config.effective_host_label(),
        "local_mcp": format!("http://{}/mcp", admin.hand.config.listen),
        "active_tasks": admin.hand.jobs.active_count(),
        "active_terminals": admin.hand.terminals.active_count(),
        "active_cells": admin.hand.code_mode.active_count(),
        "ledger": {
            "tasks": tasks_used,
            "tasks_limit": tasks_limit,
            "terminals": terms_used,
            "terminals_limit": terms_limit
        },
        "clients": clients,
        "tasks": admin.hand.jobs.summaries(12),
        "terminals": terminals,
        "connect": connect,
        "upgrade_active": upgrade_active,
        "upgrade_status": upgrade_rec,
        "rollback_available": rollback_slot.is_some(),
        "rollback_slot": rollback_slot,
        "csrf": request.extensions().get::<String>()
    })))
}

pub(super) async fn cancel(State(admin): State<Admin>, Path(id): Path<String>) -> ApiResult {
    let id =
        uuid::Uuid::parse_str(&id).map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid task ID"))?;
    let task = admin
        .hand
        .jobs
        .get(id)
        .map_err(|_| fail(StatusCode::NOT_FOUND, "Task not found"))?;
    admin.hand.jobs.cancel(&task).map_err(|_| {
        fail(
            StatusCode::BAD_REQUEST,
            "Running file commits cannot be cancelled",
        )
    })?;
    audit(&admin, "task.cancel", &id.to_string()).await;
    Ok(Json(json!(admin.hand.jobs.report(&task, 0).await)))
}

pub(super) async fn close_terminal(
    State(admin): State<Admin>,
    Path(id): Path<String>,
) -> ApiResult {
    let id = admin.hand.terminals.resolve_admin(&id).map_err(fail_from)?;
    let terminals = admin.hand.terminals.clone();
    let rec = tokio::task::spawn_blocking(move || terminals.admin_close(id))
        .await
        .map_err(internal)?
        .map_err(|_| fail(StatusCode::NOT_FOUND, "Terminal not found"))?;
    audit(&admin, "terminal.close", &id.to_string()).await;
    Ok(Json(json!(rec)))
}

const RESTART_REQUIRED_FIELDS: &[&str] = &[
    "listen",
    "admin_listen",
    "default_cwd",
    "shell",
    "mode",
    "tool_surface",
    "host_label",
    "allowed_hosts",
    "protected_paths",
    "advanced.requests_per_minute",
    "advanced.default_max_output_tokens",
    "advanced.terminal_idle_s",
    "advanced.max_processes",
    "advanced.max_memory_mb",
    "advanced.durability",
    "advanced.protect_sensitive_paths",
    "advanced.protect_sensitive_reads",
    "advanced.redact_secrets",
    "advanced.telemetry",
    "advanced.dialect",
    "advanced.prompt_style",
];

fn home_from_admin(admin: &Admin) -> ReachHome {
    ReachHome::new(admin.hand.config.home_dir.clone())
}

fn serialize_config_with_advanced(cfg: &Config) -> std::result::Result<Value, serde_json::Error> {
    let mut val = serde_json::to_value(cfg)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("advanced".to_owned(), serde_json::to_value(&cfg.advanced)?);
    }
    Ok(val)
}

const CONFIG_PARSE_WARNING: &str =
    "Failed to parse config.json on disk; showing active in-memory config. Inspect executor logs.";
const CONFIG_READ_WARNING: &str =
    "Failed to read config.json on disk; showing active in-memory config. Inspect executor logs.";

fn map_save_config_error(err: anyhow::Error) -> super::ApiError {
    let is_lock_busy = err.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::WouldBlock
                || matches!(io.raw_os_error(), Some(32 | 33));
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("locked") || msg.contains("busy") || msg.contains("timed out")
    });
    if is_lock_busy {
        eprintln!("Management config lock contended: {err:#}");
        fail(
            StatusCode::CONFLICT,
            "config.json is locked by another update; retry shortly",
        )
    } else {
        internal(err)
    }
}

pub(super) async fn get_config(State(admin): State<Admin>) -> ApiResult {
    let home = home_from_admin(&admin);
    let fallback = (*admin.hand.config).clone();
    let (cfg, disk_load_warning) = tokio::task::spawn_blocking(move || {
        let path = home.config_file();
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Config>(&bytes) {
                Ok(mut parsed) => {
                    parsed.bind_home(&home);
                    (parsed, None)
                }
                Err(err) => {
                    eprintln!(
                        "Management config warning: failed to parse {}: {err}",
                        path.display()
                    );
                    (fallback, Some(CONFIG_PARSE_WARNING))
                }
            },
            Err(err) => {
                eprintln!(
                    "Management config warning: failed to read {}: {err}",
                    path.display()
                );
                (fallback, Some(CONFIG_READ_WARNING))
            }
        }
    })
    .await
    .map_err(internal)?;

    let (pending_fields, pending_restart) = if disk_load_warning.is_none() {
        crate::ops::config_store::diff_config_fields(&admin.hand.config, &cfg)
    } else {
        (Vec::new(), false)
    };
    let config_val = serialize_config_with_advanced(&cfg).map_err(internal)?;
    Ok(Json(json!({
        "config": config_val,
        "home_dir": admin.hand.config.home_dir,
        "detected_shells": crate::config::detected_shells().names(),
        "restart_required_fields": RESTART_REQUIRED_FIELDS,
        "disk_load_warning": disk_load_warning,
        "pending_restart": pending_restart,
        "pending_fields": pending_fields,
    })))
}

pub(super) async fn put_config(
    State(admin): State<Admin>,
    Json(mut incoming): Json<Config>,
) -> ApiResult {
    let home = home_from_admin(&admin);
    incoming.bind_home(&home);
    let config_file = home.config_file();
    let _cfg_gate = crate::auth::acquire_in_process_lock_gate(
        &config_file,
        std::time::Duration::from_secs(2),
        "Config lock is busy",
    )
    .await
    .map_err(map_save_config_error)?;
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<_, super::ApiError> {
        incoming
            .validate()
            .map_err(|e| fail(StatusCode::BAD_REQUEST, &format!("Invalid config: {e}")))?;
        save_config_atomic(&home, &incoming).map_err(map_save_config_error)
    })
    .await
    .map_err(internal)??;

    audit(&admin, "config.update", "config.json").await;
    Ok(Json(json!({
        "ok": true,
        "saved": true,
        "restart_required": res.restart_required,
        "changed_fields": res.changed_fields,
    })))
}

#[cfg(test)]
mod config_api_tests {
    use super::*;

    #[test]
    fn disk_load_warnings_do_not_leak_paths() {
        for msg in [CONFIG_PARSE_WARNING, CONFIG_READ_WARNING] {
            assert!(!msg.contains('/'));
            assert!(!msg.contains('\\'));
        }
    }

    #[test]
    fn map_save_config_error_classifies_lock_busy_and_sanitizes_internal() {
        let busy = anyhow::anyhow!("config.json is locked by another update");
        let (status, body) = map_save_config_error(busy);
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!body.0["error"].as_str().unwrap().contains('/'));

        let timeout = anyhow::anyhow!("lock acquisition timed out");
        assert_eq!(map_save_config_error(timeout).0, StatusCode::CONFLICT);

        let would_block = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(map_save_config_error(would_block).0, StatusCode::CONFLICT);

        let io_err = anyhow::anyhow!("os error 13: /secret/home/config.json");
        let (status, body) = map_save_config_error(io_err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.0["error"].as_str().unwrap().contains("/secret/home"));
    }
}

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

const DEFAULT_LOG_LINES: usize = 200;
const MIN_LOG_LINES: usize = 1;
const MAX_LOG_LINES: usize = 500;
const MAX_LOG_TAIL_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
pub(super) struct LogQuery {
    #[serde(default)]
    lines: Option<usize>,
    #[serde(default)]
    q: Option<String>,
}

pub(super) async fn get_logs(
    State(admin): State<Admin>,
    Path(target): Path<String>,
    Query(query): Query<LogQuery>,
) -> ApiResult {
    let home = ReachHome::new(admin.hand.config.home_dir.clone());
    let log_path = match target.as_str() {
        "core" => home.core_log_file(),
        "connect" => home.connect_log_file(),
        "audit" => home.audit_log_file(),
        _ => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Invalid log target; use core, connect, or audit",
            ));
        }
    };

    let lines_limit = query
        .lines
        .unwrap_or(DEFAULT_LOG_LINES)
        .clamp(MIN_LOG_LINES, MAX_LOG_LINES);
    let filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(128).collect::<String>());
    let filter_for_task = filter.clone();

    let lines = tokio::task::spawn_blocking(move || {
        tail_log_file(
            &log_path,
            lines_limit,
            MAX_LOG_TAIL_BYTES,
            filter_for_task.as_deref(),
        )
    })
    .await
    .map_err(internal)?
    .map_err(internal)?;

    Ok(Json(json!({
        "target": target,
        "lines": lines,
        "count": lines.len(),
        "max_lines": lines_limit,
        "query": filter,
    })))
}
