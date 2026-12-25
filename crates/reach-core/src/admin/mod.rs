//! Optional local-only management. Browser login tickets are issued by the local
//! OS user through the CLI; MCP credentials never authorize this listener.
mod assets;
mod auth;
mod connect_status;
mod credentials;
mod metrics;
mod rate_limit;
mod state_api;

pub use auth::{login_url, prepare};

use crate::engine::Hand;
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use rate_limit::{DEFAULT_LOGIN_RATE_LIMIT, IpRateLimiter};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
struct Admin {
    hand: Hand,
    listen: SocketAddr,
    sessions: Arc<Mutex<HashMap<String, auth::Session>>>,
    login_lock: Arc<tokio::sync::Mutex<()>>,
    login_attempts: Arc<Mutex<IpRateLimiter>>,
    login_rate_limit: usize,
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

pub fn router(hand: Hand, listen: SocketAddr) -> Router {
    router_inner(hand, listen, DEFAULT_LOGIN_RATE_LIMIT)
}

#[cfg(test)]
pub(crate) fn router_for_test_with_login_limit(
    hand: Hand,
    listen: SocketAddr,
    login_rate_limit: usize,
) -> Router {
    router_inner(hand, listen, login_rate_limit)
}

fn router_inner(hand: Hand, listen: SocketAddr, login_rate_limit: usize) -> Router {
    let admin = Admin {
        hand,
        listen,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        login_lock: Arc::new(tokio::sync::Mutex::new(())),
        login_attempts: Arc::new(Mutex::new(IpRateLimiter::default())),
        login_rate_limit,
    };
    Router::new()
        .route("/", get(assets::index))
        .route("/app.js", get(assets::app_js))
        .route("/style.css", get(assets::style_css))
        .route("/api/login", post(auth::login))
        .route("/api/state", get(state_api::state))
        .route("/api/credentials", post(credentials::issue))
        .route("/api/credentials/{id}/rotate", post(credentials::rotate))
        .route(
            "/api/credentials/{id}/roots",
            post(credentials::update_roots).put(credentials::update_roots),
        )
        .route("/api/credentials/{id}/revoke", post(credentials::revoke))
        .route("/api/metrics", get(metrics::get_metrics))
        .route("/api/metrics/reset", post(metrics::reset_metrics))
        .route("/api/tasks/{id}/cancel", post(state_api::cancel))
        .route("/api/terminals/{id}/close", post(state_api::close_terminal))
        .route("/api/logout", post(auth::logout))
        .layer(DefaultBodyLimit::max(8192))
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
