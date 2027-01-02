use super::{Admin, ApiResult, audit, fail, fail_from, internal};
use crate::audit::telemetry_query::{
    RawMetricsCompareParams, RawMetricsQueryParams, TelemetryQueryFilter, build_redacted_export,
    compare_telemetry_db, query_telemetry_db,
};
use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::StatusCode,
};
use serde_json::json;

pub(super) async fn get_metrics(State(admin): State<Admin>) -> ApiResult {
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    let code_mode = std::sync::Arc::clone(&admin.hand.code_mode);
    let snapshot = tokio::task::spawn_blocking(move || {
        if audit_handle.check_and_apply_external_reset() {
            code_mode.reset_v2_overflows();
        }
        audit_handle.telemetry().snapshot()
    })
    .await
    .map_err(internal)?;
    serde_json::to_value(snapshot).map(Json).map_err(internal)
}

pub(super) async fn query_metrics(
    State(admin): State<Admin>,
    raw_query: Result<Query<RawMetricsQueryParams>, QueryRejection>,
) -> ApiResult {
    let Query(raw) =
        raw_query.map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid metrics query parameters"))?;
    let filter = TelemetryQueryFilter::from_raw(&raw).map_err(fail_from)?;
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    let code_mode = std::sync::Arc::clone(&admin.hand.code_mode);
    let resp = tokio::task::spawn_blocking(move || {
        if audit_handle.check_and_apply_external_reset() {
            code_mode.reset_v2_overflows();
        }
        audit_handle.telemetry_db().flush();
        let dropped = audit_handle
            .telemetry_db()
            .dropped_count()
            .saturating_add(code_mode.v2_delta_overflows());
        query_telemetry_db(
            audit_handle.telemetry_db().db_path(),
            audit_handle.telemetry_mode(),
            dropped,
            &filter,
        )
    })
    .await
    .map_err(internal)?
    .map_err(fail_from)?;
    serde_json::to_value(resp).map(Json).map_err(internal)
}

pub(super) async fn compare_metrics(
    State(admin): State<Admin>,
    raw_query: Result<Query<RawMetricsCompareParams>, QueryRejection>,
) -> ApiResult {
    let Query(raw) = raw_query.map_err(|_| {
        fail(
            StatusCode::BAD_REQUEST,
            "Invalid metrics compare parameters",
        )
    })?;
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    let code_mode = std::sync::Arc::clone(&admin.hand.code_mode);
    let resp = tokio::task::spawn_blocking(move || {
        if audit_handle.check_and_apply_external_reset() {
            code_mode.reset_v2_overflows();
        }
        audit_handle.telemetry_db().flush();
        compare_telemetry_db(audit_handle.telemetry_db().db_path(), &raw)
    })
    .await
    .map_err(internal)?
    .map_err(fail_from)?;
    serde_json::to_value(resp).map(Json).map_err(internal)
}

pub(super) async fn export_metrics(
    State(admin): State<Admin>,
    raw_query: Result<Query<RawMetricsQueryParams>, QueryRejection>,
) -> ApiResult {
    let Query(raw) = raw_query
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid metrics export parameters"))?;
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    let code_mode = std::sync::Arc::clone(&admin.hand.code_mode);
    let resp = tokio::task::spawn_blocking(move || {
        if audit_handle.check_and_apply_external_reset() {
            code_mode.reset_v2_overflows();
        }
        audit_handle.telemetry_db().flush();
        let m0_snap = audit_handle.telemetry().snapshot();
        let dropped = audit_handle
            .telemetry_db()
            .dropped_count()
            .saturating_add(code_mode.v2_delta_overflows());
        build_redacted_export(
            audit_handle.telemetry_db().db_path(),
            audit_handle.telemetry_mode(),
            dropped,
            &m0_snap,
            &raw,
        )
    })
    .await
    .map_err(internal)?
    .map_err(fail_from)?;
    serde_json::to_value(resp).map(Json).map_err(internal)
}

pub(super) async fn reset_metrics(State(admin): State<Admin>) -> ApiResult {
    admin.hand.code_mode.reset_v2_overflows();
    let audit_handle = std::sync::Arc::clone(&admin.hand.audit);
    tokio::task::spawn_blocking(move || audit_handle.try_reset_telemetry())
        .await
        .map_err(internal)?
        .map_err(internal)?;
    audit(&admin, "metrics.reset", "telemetry").await;
    let snapshot = admin.hand.audit.telemetry().snapshot();
    Ok(Json(json!({
        "ok": true,
        "metrics": snapshot,
    })))
}
