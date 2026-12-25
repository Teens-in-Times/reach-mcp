//! Admin API handler for bounded, read-only log tailing (`core | connect | audit`).
use super::{Admin, ApiResult, fail, internal};
use crate::{config::ReachHome, ops::logs::tail_log_file};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::json;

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
