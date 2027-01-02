//! Admin state inspection, health probe, and task/terminal lifecycle routes.
use super::{Admin, ApiResult, audit, connect_status, fail, fail_from, internal, service_api};
use crate::{
    config::ReachHome,
    ops::{connect_bridge, upgrade_status},
};
use axum::{
    Json,
    extract::{Path, Request, State},
    http::StatusCode,
};
use serde_json::{Value, json};

/// Stable per-process boot identifier used by UI/clients to distinguish a restarted Core
/// instance from the pre-restart process when polling `GET /health`.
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
            let install_dir = service_api::current_install_dir();
            (
                connect_status::read_connect_status(&cfg_for_connect),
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
