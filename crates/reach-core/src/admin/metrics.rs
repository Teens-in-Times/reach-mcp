//! Admin API handlers for privacy-preserving in-memory AI diagnostics and telemetry.
use super::{Admin, ApiResult, audit};
use axum::{Json, extract::State};
use serde_json::json;

pub(super) async fn get_metrics(State(admin): State<Admin>) -> ApiResult {
    let snapshot = admin.hand.audit.telemetry().snapshot();
    Ok(Json(json!(snapshot)))
}

pub(super) async fn reset_metrics(State(admin): State<Admin>) -> ApiResult {
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    tokio::task::spawn_blocking(move || {
        audit_handle.reset_telemetry();
    })
    .await
    .map_err(super::internal)?;
    audit(&admin, "metrics.reset", "telemetry").await;
    let snapshot = admin.hand.audit.telemetry().snapshot();
    Ok(Json(json!({
        "ok": true,
        "metrics": snapshot
    })))
}
