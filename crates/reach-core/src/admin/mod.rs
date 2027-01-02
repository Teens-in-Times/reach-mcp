//! Optional local-only management. Browser login tickets are issued by the local
//! OS user through the CLI; MCP credentials never authorize this listener.
mod assets;
mod auth;
mod connect_api;
mod core_api;
mod credentials;
mod metrics;
mod service;

pub use auth::{login_url, prepare};

use crate::engine::Hand;
use auth::{DEFAULT_LOGIN_RATE_LIMIT, IpRateLimiter};
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

const DEFAULT_API_BODY_LIMIT: usize = 8 * 1024;
const CONFIG_API_BODY_LIMIT: usize = 64 * 1024;

#[derive(Clone)]
struct Admin {
    hand: Hand,
    listen: SocketAddr,
    sessions: Arc<Mutex<HashMap<String, auth::Session>>>,
    last_session_prune: Arc<std::sync::atomic::AtomicU64>,
    login_lock: Arc<tokio::sync::Mutex<()>>,
    login_attempts: Arc<Mutex<IpRateLimiter>>,
    login_rate_limit: usize,
    service_grace_delay: std::time::Duration,
    restart_hook: Option<service::RestartHook>,
    upgrade_hook: Option<service::UpgradeHook>,
    rollback_hook: Option<service::RollbackHook>,
    service_ops: Arc<service::ServiceOpGate>,
}

type ApiError = (StatusCode, Json<Value>);
type ApiResult = std::result::Result<Json<Value>, ApiError>;

fn fail(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error": message})))
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    eprintln!("Management operation failed: {error}");
    fail(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Local operation failed; inspect executor logs",
    )
}

fn fail_from(err: crate::error::Failure) -> ApiError {
    use crate::error::Code;
    match err.code {
        Code::InvalidArguments => fail(StatusCode::BAD_REQUEST, &err.message),
        Code::PermissionDenied => fail(StatusCode::FORBIDDEN, &err.message),
        Code::NotFound => fail(StatusCode::NOT_FOUND, &err.message),
        Code::Conflict => fail(StatusCode::CONFLICT, &err.message),
        Code::CapacityExceeded => fail(StatusCode::PAYLOAD_TOO_LARGE, &err.message),
        _ => internal(err.message),
    }
}

pub fn router(hand: Hand, listen: SocketAddr) -> Router {
    router_inner(
        hand,
        listen,
        DEFAULT_LOGIN_RATE_LIMIT,
        std::time::Duration::from_millis(service::DEFAULT_SERVICE_GRACE_DELAY_MS),
        None,
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn router_for_test_with_login_limit(
    hand: Hand,
    listen: SocketAddr,
    login_rate_limit: usize,
) -> Router {
    router_inner(
        hand,
        listen,
        login_rate_limit,
        std::time::Duration::from_millis(120),
        None,
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn router_for_test_with_restart_hook(
    hand: Hand,
    listen: SocketAddr,
    hook: Arc<dyn Fn() + Send + Sync>,
) -> Router {
    router_inner(
        hand,
        listen,
        DEFAULT_LOGIN_RATE_LIMIT,
        std::time::Duration::from_millis(120),
        Some(hook),
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn router_for_test_with_service_hooks(
    hand: Hand,
    listen: SocketAddr,
    restart_hook: Option<service::RestartHook>,
    upgrade_hook: Option<service::UpgradeHook>,
    rollback_hook: Option<service::RollbackHook>,
) -> Router {
    router_inner(
        hand,
        listen,
        DEFAULT_LOGIN_RATE_LIMIT,
        std::time::Duration::from_millis(120),
        restart_hook,
        upgrade_hook,
        rollback_hook,
    )
}

fn router_inner(
    hand: Hand,
    listen: SocketAddr,
    login_rate_limit: usize,
    service_grace_delay: std::time::Duration,
    restart_hook: Option<service::RestartHook>,
    upgrade_hook: Option<service::UpgradeHook>,
    rollback_hook: Option<service::RollbackHook>,
) -> Router {
    let admin = Admin {
        hand,
        listen,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        last_session_prune: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        login_lock: Arc::new(tokio::sync::Mutex::new(())),
        login_attempts: Arc::new(Mutex::new(IpRateLimiter::default())),
        login_rate_limit,
        restart_hook,
        upgrade_hook,
        rollback_hook,
        service_ops: Arc::new(service::ServiceOpGate::default()),
        service_grace_delay,
    };

    let config_routes = Router::new()
        .route(
            "/api/config",
            get(core_api::get_config).put(core_api::put_config),
        )
        .route(
            "/api/connect/config",
            get(connect_api::get_connect_config).put(connect_api::put_connect_config),
        )
        .layer(DefaultBodyLimit::max(CONFIG_API_BODY_LIMIT));

    let standard_routes = Router::new()
        .route("/", get(assets::index))
        .route("/health", get(core_api::health))
        .route("/web/css/{name}", get(assets::css))
        .route("/web/js/{name}", get(assets::js))
        .route("/api/login", post(auth::login))
        .route("/api/state", get(core_api::state))
        .route("/api/runtime/cells", get(core_api::runtime_cells))
        .route("/api/journal/recent", get(core_api::list_recent))
        .route("/api/journal/rollback", post(core_api::rollback))
        .route("/api/credentials", post(credentials::issue))
        .route("/api/credentials/{id}/rotate", post(credentials::rotate))
        .route(
            "/api/credentials/{id}/roots",
            post(credentials::update_roots).put(credentials::update_roots),
        )
        .route("/api/credentials/{id}/revoke", post(credentials::revoke))
        .route("/api/connect/start", post(connect_api::connect_start))
        .route("/api/connect/stop", post(connect_api::connect_stop))
        .route("/api/connect/restart", post(connect_api::connect_restart))
        .route("/api/connect/keygen", post(connect_api::connect_keygen))
        .route(
            "/api/connect/gateway/status",
            get(connect_api::gateway_status),
        )
        .route("/api/logs/{target}", get(core_api::get_logs))
        .route("/api/service/restart", post(service::restart_service))
        .route("/api/service/upgrade", post(service::upgrade_service))
        .route("/api/service/rollback", post(service::rollback_service))
        .route("/api/service/upgrade/status", get(service::upgrade_status))
        .route("/api/service/upgrade/check", get(service::upgrade_check))
        .route("/api/metrics", get(metrics::get_metrics))
        .route("/api/metrics/query", get(metrics::query_metrics))
        .route("/api/metrics/compare", get(metrics::compare_metrics))
        .route("/api/metrics/export", get(metrics::export_metrics))
        .route("/api/metrics/reset", post(metrics::reset_metrics))
        .route("/api/tasks/{id}/cancel", post(core_api::cancel))
        .route("/api/terminals/{id}/close", post(core_api::close_terminal))
        .route("/api/logout", post(auth::logout))
        .layer(DefaultBodyLimit::max(DEFAULT_API_BODY_LIMIT));

    standard_routes
        .merge(config_routes)
        .layer(middleware::from_fn_with_state(admin.clone(), auth::guard))
        .with_state(admin)
}

async fn audit(admin: &Admin, action: &str, target: &str) {
    let log = admin.hand.audit.clone();
    let action = action.to_owned();
    let target = target.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(e) = log.event(&action, &target) {
            eprintln!("Management audit failed: {e}");
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Code, Failure};

    #[test]
    fn fail_from_maps_all_error_codes_correctly() {
        let mk = |code| Failure::new(code, "secret-detail", "hint");
        assert_eq!(
            fail_from(mk(Code::InvalidArguments)).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fail_from(mk(Code::PermissionDenied)).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(fail_from(mk(Code::NotFound)).0, StatusCode::NOT_FOUND);
        assert_eq!(fail_from(mk(Code::Conflict)).0, StatusCode::CONFLICT);
        assert_eq!(
            fail_from(mk(Code::CapacityExceeded)).0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        for code in [
            Code::AmbiguousMatch,
            Code::UnsupportedEncoding,
            Code::InvalidState,
            Code::CursorInvalid,
            Code::Io,
            Code::Internal,
            Code::ExecutionFailed,
            Code::Interrupted,
            Code::DurabilityLost,
            Code::OutputExpired,
        ] {
            let (status, body) = fail_from(mk(code));
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(!body.0["error"].as_str().unwrap().contains("secret-detail"));
        }
    }
}
