//! Admin API handlers for privacy-preserving in-memory AI diagnostics and telemetry.
use super::{Admin, ApiResult, audit};
use axum::{Json, extract::State};
use serde_json::json;

pub(super) async fn get_metrics(State(admin): State<Admin>) -> ApiResult {
    let snapshot = admin.hand.audit.telemetry().snapshot();
    Ok(Json(json!(snapshot)))
}

pub(super) async fn reset_metrics(State(admin): State<Admin>) -> ApiResult {
    admin.hand.audit.telemetry().reset();
    audit(&admin, "metrics.reset", "telemetry").await;
    let snapshot = admin.hand.audit.telemetry().snapshot();
    Ok(Json(json!({
        "ok": true,
        "metrics": snapshot
    })))
}
