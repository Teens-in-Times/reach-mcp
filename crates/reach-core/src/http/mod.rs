//! HTTP server surface for `reach-core`.
//!
//! Submodule responsibility map:
//! - `mcp_handler`: `rmcp::ServerHandler` implementation for `McpServer` (wrapping `Hand`),
//!   bounded per-credential LRU host profiles (`BoundedClientProfiles`), request identity
//!   extraction, override propagation, and effective default cwd resolution.
//! - `outer_op`: Decoding, dispatch, and media/reply rendering for outer MCP tools
//!   (`Explore`, `Exec`, `Wait`, `Cancel`).
//! - `middleware`: Host allowlist/DNS-rebinding defense, bearer authentication, rate
//!   limiting, and JSON response compression.
//! - `overrides`: Per-request header/query overrides (`prompt_mode`, `tool_surface`,
//!   `cwd`, `max_output_tokens`), client defaults, and duplicate-alias rejection.
//! - `progress`: Periodic MCP progress notification keepalives during long calls.
//! - `transfer`: `/files` and `/transfer/{ticket}` HTTP upload/download handlers.

mod deadline;
mod mcp_handler;
mod middleware;
mod outer_op;
mod overrides;
mod progress;
mod transfer;

#[cfg(test)]
pub(crate) use deadline::{HostDeadlineOverride, HostDeadlinePolicy};
use mcp_handler::{BoundedClientProfiles, McpServer};
use middleware::{Guard, authenticate, compress_json_response};
#[cfg(test)]
pub(crate) use overrides::percent_decode_utf8;

use crate::engine::Hand;
use axum::{Router, middleware as axum_middleware, routing::get};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

pub fn router(hand: Hand, stop: CancellationToken) -> Router {
    let guard = Guard::new(
        hand.config.clone(),
        hand.auth_cache.clone(),
        hand.transfer_tickets.clone(),
    );
    // Legacy `Hand` maps are superseded by unified `BoundedClientProfiles`; keep a silent read
    // reference so `-D warnings` remains zero-warning without touching `engine/mod.rs`.
    let _ = (&hand.client_output_defaults, &hand.client_antigravity_flags);
    // Host allowlist & DNS-rebinding defense (including canonical IPv6 equality, duplicate Host
    // rejection, and `@` userinfo rejection) is strictly enforced by the outer `authenticate`
    // middleware across every route before requests reach `/mcp`.
    let hand_for_files = hand.clone();
    let hand_for_ticket = hand.clone();
    let profiles = Arc::new(Mutex::new(BoundedClientProfiles::new()));
    let service: StreamableHttpService<McpServer, LocalSessionManager> = StreamableHttpService::new(
        move || Ok(McpServer::new(hand.clone(), Arc::clone(&profiles))),
        Default::default(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(Some(Duration::from_secs(15)))
            .with_max_request_body_bytes(16 * 1024 * 1024)
            .with_cancellation_token(stop)
            .disable_allowed_hosts(),
    );
    Router::new()
        .nest_service("/mcp", service)
        .route(
            "/files",
            get(transfer::handle_get_or_head_file)
                .head(transfer::handle_get_or_head_file)
                .put(transfer::handle_put_file)
                .with_state(hand_for_files),
        )
        .route(
            "/transfer/{ticket}",
            get(transfer::handle_transfer_ticket)
                .head(transfer::handle_transfer_ticket)
                .with_state(hand_for_ticket),
        )
        .route(
            "/health",
            get(|| async {
                axum::Json(json!({"status":"ok","server":"reach","version":env!("CARGO_PKG_VERSION"),"stateless":true}))
            }),
        )
        .layer(axum_middleware::from_fn_with_state(guard, authenticate))
        .layer(axum_middleware::from_fn(compress_json_response))
}

#[cfg(test)]
mod tests;
