//! Optional local-only management. Browser login tickets are issued by the local
//! OS user through the CLI; MCP credentials never authorize this listener.
mod credentials;
mod metrics;

use crate::{auth, config::AdminConfig, engine::Hand};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const DEFAULT_LOGIN_RATE_LIMIT: usize = 30;
const LOGIN_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 32;
const MAX_COOKIE_CANDIDATES: usize = 16;

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Default, Serialize, Deserialize)]
struct Tickets {
    tickets: Vec<Ticket>,
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    sha256: String,
    expires: u64,
}

fn read_tickets(path: &std::path::Path) -> Result<Tickets> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Tickets::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn prepare(path: &std::path::Path) -> Result<()> {
    save_tickets(path, &Tickets::default())
}

fn save_tickets(path: &std::path::Path, tickets: &Tickets) -> Result<()> {
    let mut temp =
        auth::create_owner_only_temp_file(path.parent().context("Ticket parent missing")?)?;
    temp.write_all(&serde_json::to_vec(tickets)?)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn login_url(admin: &AdminConfig) -> Result<String> {
    let _lock = auth::acquire_file_lock(&admin.tickets_file, "Login ticket store is busy")?;
    let mut tickets = read_tickets(&admin.tickets_file)?;
    tickets.tickets.retain(|t| t.expires > auth::now());
    ensure!(tickets.tickets.len() < 32, "Too many unused login tickets");
    let secret = auth::secret()?;
    tickets.tickets.push(Ticket {
        sha256: crate::files::hash(secret.as_bytes()),
        expires: auth::now() + 180,
    });
    save_tickets(&admin.tickets_file, &tickets)?;
    Ok(format!("http://{}/#ticket={secret}", admin.listen))
}

struct Session {
    session_sha256: String,
    csrf: String,
    expires: u64,
    last: u64,
}

#[derive(Clone)]
struct MatchedSessionKey(String);

const MAX_LOGIN_IP_BUCKETS: usize = 256;

struct IpLoginBucket {
    hits: VecDeque<Instant>,
    last_seq: u64,
}

#[derive(Default)]
struct IpRateLimiter {
    buckets: HashMap<std::net::IpAddr, IpLoginBucket>,
    seq: u64,
}

fn normalize_rate_limit_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments();
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0,
            ))
        }
    }
}

impl IpRateLimiter {
    fn check(&mut self, ip: std::net::IpAddr, now_inst: Instant, limit: usize) -> Option<u64> {
        if limit == 0 {
            return Some(60);
        }
        let ip = normalize_rate_limit_ip(ip);
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(bucket) = self.buckets.get_mut(&ip) {
            while bucket
                .hits
                .front()
                .is_some_and(|t| now_inst.duration_since(*t) >= LOGIN_RATE_WINDOW)
            {
                bucket.hits.pop_front();
            }
            // Refresh LRU recency even on throttled (429) attempts so active abusers
            // cannot evict themselves and reset their quota.
            bucket.last_seq = seq;
            if bucket.hits.len() >= limit {
                return Some(
                    bucket
                        .hits
                        .front()
                        .and_then(|oldest| {
                            LOGIN_RATE_WINDOW.checked_sub(now_inst.duration_since(*oldest))
                        })
                        .map(|d| d.as_secs().clamp(1, 60))
                        .unwrap_or(60),
                );
            }
            bucket.hits.push_back(now_inst);
            return None;
        }
        if self.buckets.len() >= MAX_LOGIN_IP_BUCKETS {
            self.buckets.retain(|_, b| {
                while b
                    .hits
                    .front()
                    .is_some_and(|t| now_inst.duration_since(*t) >= LOGIN_RATE_WINDOW)
                {
                    b.hits.pop_front();
                }
                !b.hits.is_empty()
            });
        }
        if self.buckets.len() >= MAX_LOGIN_IP_BUCKETS {
            // Fail closed when all buckets are still active so spoofed/distributed IPs
            // cannot evict active rate-limit records.
            return Some(60);
        }
        let mut hits = VecDeque::new();
        hits.push_back(now_inst);
        self.buckets.insert(
            ip,
            IpLoginBucket {
                hits,
                last_seq: seq,
            },
        );
        None
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }
}

#[derive(Clone)]
pub(super) struct Admin {
    pub(super) hand: Hand,
    pub(super) config: AdminConfig,
    tunnel: crate::process::TunnelStatus,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    login_attempts: Arc<Mutex<IpRateLimiter>>,
    login_rate_limit: usize,
}

pub(super) type ApiError = (StatusCode, Json<Value>);
pub(super) type ApiResult = std::result::Result<Json<Value>, ApiError>;

pub(super) fn fail(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error":message})))
}

pub(super) fn internal(error: impl std::fmt::Display) -> ApiError {
    eprintln!("Management operation failed: {error}");
    fail(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Local operation failed; inspect executor logs",
    )
}

fn cookie_name(admin: &Admin) -> String {
    format!("reach_admin_{}", admin.config.listen.port())
}

fn cookie_candidates<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        if let Ok(raw) = value.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some(rest) = trimmed.strip_prefix(name)
                    && let Some(val) = rest.strip_prefix('=')
                    && is_hex_64(val)
                {
                    out.push(val);
                    if out.len() >= MAX_COOKIE_CANDIDATES {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
    else {
        return false;
    };
    let mut parts = raw.split(';');
    let Some(mime) = parts.next() else {
        return false;
    };
    if !mime.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((k, v)) = param.split_once('=') else {
            return false;
        };
        if !k.trim().eq_ignore_ascii_case("charset")
            || !v.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        {
            return false;
        }
    }
    true
}

fn apply_security_headers(mut response: Response) -> Response {
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        response.headers_mut().insert(
            header::HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

fn prune_sessions(sessions: &mut HashMap<String, Session>, now: u64) {
    sessions.retain(|_, s| s.expires > now && s.last + 1800 > now);
}

fn ensure_session_capacity(
    sessions: &mut HashMap<String, Session>,
    now: u64,
) -> std::result::Result<(), ApiError> {
    prune_sessions(sessions, now);
    if sessions.len() >= MAX_SESSIONS {
        return Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many management sessions",
        ));
    }
    Ok(())
}

fn authenticate_api_request(
    admin: &Admin,
    request: &mut Request,
    write: bool,
) -> std::result::Result<(), ApiError> {
    let Some(session_header) = request
        .headers()
        .get("x-reach-session")
        .and_then(|h| h.to_str().ok())
        .filter(|s| is_hex_64(s))
    else {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Run reach ui on this machine to sign in",
        ));
    };
    let cname = cookie_name(admin);
    let candidates = cookie_candidates(request.headers(), &cname);
    if candidates.is_empty() {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Run reach ui on this machine to sign in",
        ));
    }
    let session_digest = crate::files::hash(session_header.as_bytes());
    let candidate_keys: Vec<String> = candidates
        .into_iter()
        .map(|cand| crate::files::hash(cand.as_bytes()))
        .collect();
    let now = auth::now();
    let mut sessions = crate::util::lock_or_recover(&admin.sessions);
    prune_sessions(&mut sessions, now);

    let mut matched_key: Option<String> = None;
    for key in candidate_keys {
        if let Some(s) = sessions.get(&key)
            && bool::from(session_digest.as_bytes().ct_eq(s.session_sha256.as_bytes()))
        {
            matched_key = Some(key);
            break;
        }
    }
    let Some(matched_key) = matched_key else {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Run reach ui on this machine to sign in",
        ));
    };
    let session = sessions
        .get_mut(&matched_key)
        .expect("matched session present");
    if write {
        let csrf_ok = request
            .headers()
            .get("x-reach-csrf")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| bool::from(h.as_bytes().ct_eq(session.csrf.as_bytes())));
        if !csrf_ok {
            return Err(fail(StatusCode::FORBIDDEN, "Invalid CSRF token"));
        }
    }
    session.last = now;
    let csrf = session.csrf.clone();
    drop(sessions);
    request.extensions_mut().insert(csrf);
    request
        .extensions_mut()
        .insert(MatchedSessionKey(matched_key));
    Ok(())
}

async fn guard(State(admin): State<Admin>, request: Request, next: Next) -> Response {
    apply_security_headers(guard_inner(admin, request, next).await)
}

async fn guard_inner(admin: Admin, mut request: Request, next: Next) -> Response {
    let expected = admin.config.listen.to_string();
    if request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        != Some(expected.as_str())
    {
        return fail(StatusCode::FORBIDDEN, "Unexpected management host").into_response();
    }
    if let Some(origin) = request.headers().get(header::ORIGIN)
        && origin.to_str().ok() != Some(format!("http://{expected}").as_str())
    {
        return fail(
            StatusCode::FORBIDDEN,
            "Cross-origin management is forbidden",
        )
        .into_response();
    }
    if !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }
    let write = !matches!(*request.method(), Method::GET | Method::HEAD);
    if write && !is_json_content_type(request.headers()) {
        return fail(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Use application/json").into_response();
    }
    if request.uri().path() == "/api/login" {
        return next.run(request).await;
    }
    if let Err(err) = authenticate_api_request(&admin, &mut request, write) {
        return err.into_response();
    }
    next.run(request).await
}

fn check_login_rate_limit(admin: &Admin, ip: std::net::IpAddr) -> Option<Response> {
    let now_inst = Instant::now();
    let mut attempts = crate::util::lock_or_recover(&admin.login_attempts);
    if let Some(retry_after) = attempts.check(ip, now_inst, admin.login_rate_limit) {
        let mut resp = fail(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts; try again shortly",
        )
        .into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return Some(resp);
    }
    None
}

fn consume_login_ticket(tickets_file: &std::path::Path, ticket: &str) -> Result<bool> {
    let _lock = auth::acquire_file_lock(tickets_file, "Login ticket store is busy")?;
    let mut tickets = read_tickets(tickets_file)?;
    let digest = crate::files::hash(ticket.as_bytes());
    let now = auth::now();
    let before = tickets.tickets.len();
    let valid = tickets.tickets.iter().any(|t| {
        let hash_eq = bool::from(t.sha256.as_bytes().ct_eq(digest.as_bytes()));
        (t.expires > now) & hash_eq
    });
    tickets.tickets.retain(|t| {
        let hash_eq = bool::from(t.sha256.as_bytes().ct_eq(digest.as_bytes()));
        t.expires > now && !hash_eq
    });
    if before != tickets.tickets.len() {
        save_tickets(tickets_file, &tickets)?;
    }
    Ok(valid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    ticket: String,
}

async fn login(
    State(admin): State<Admin>,
    connect_info: Option<
        axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    >,
    Json(input): Json<Login>,
) -> std::result::Result<Response, ApiError> {
    let ip = connect_info
        .map(|axum::extract::Extension(ci)| ci.0.ip().to_canonical())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    if let Some(resp) = check_login_rate_limit(&admin, ip) {
        return Ok(resp);
    }
    if !is_hex_64(&input.ticket) {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Login ticket expired or invalid",
        ));
    }
    // Prune expired sessions and verify capacity BEFORE consuming the on-disk ticket.
    {
        let mut sessions = crate::util::lock_or_recover(&admin.sessions);
        ensure_session_capacity(&mut sessions, auth::now())?;
    }
    let tickets_file = admin.config.tickets_file.clone();
    let ticket = input.ticket;
    let valid = tokio::task::spawn_blocking(move || consume_login_ticket(&tickets_file, &ticket))
        .await
        .map_err(internal)?
        .map_err(internal)?;
    let now = auth::now();
    if !valid {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Login ticket expired or already used",
        ));
    }
    let cookie_secret = auth::secret().map_err(internal)?;
    let session_token = auth::secret().map_err(internal)?;
    let csrf = auth::secret().map_err(internal)?;
    {
        let mut sessions = crate::util::lock_or_recover(&admin.sessions);
        ensure_session_capacity(&mut sessions, now)?;
        sessions.insert(
            crate::files::hash(cookie_secret.as_bytes()),
            Session {
                session_sha256: crate::files::hash(session_token.as_bytes()),
                csrf: csrf.clone(),
                expires: now + 8 * 3600,
                last: now,
            },
        );
    }
    let cname = cookie_name(&admin);
    let mut response = Json(json!({"session": session_token, "csrf": csrf})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{cname}={cookie_secret}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800"
        ))
        .map_err(internal)?,
    );
    Ok(response)
}

async fn state(State(admin): State<Admin>, request: Request) -> ApiResult {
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
    Ok(Json(json!({
        "name": "Reach",
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "shell": admin.hand.config.shell.resolve().as_str(),
        "available_shells": crate::config::detected_shells().names(),
        "terminal_backend": crate::terminal::backend(),
        "default_cwd": admin.hand.config.default_cwd,
        "server_mode": admin.hand.config.mode.as_str(),
        "effective_mode": admin.hand.config.resolve_prompt_mode(None, None).as_str(),
        "tool_surface": admin.hand.config.tool_surface.as_str(),
        "effective_surface": admin.hand.config.resolve_tool_surface(None, None).as_str(),
        "host_label": admin.hand.config.effective_host_label(),
        "local_mcp": format!("http://{}/mcp", admin.hand.config.listen),
        "ssh_mcp": admin.hand.config.ssh.as_ref().map(|s| format!("http://127.0.0.1:{}/mcp", s.remote_port)),
        "tunnel": admin.tunnel.snapshot(),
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
        "csrf": request.extensions().get::<String>()
    })))
}

async fn cancel(State(admin): State<Admin>, Path(id): Path<String>) -> ApiResult {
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

async fn close_terminal(State(admin): State<Admin>, Path(id): Path<String>) -> ApiResult {
    let id = crate::types::parse_proc_or_uuid(&id)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, "Invalid terminal ID"))?;
    let terminals = admin.hand.terminals.clone();
    let rec = tokio::task::spawn_blocking(move || terminals.admin_close(id))
        .await
        .map_err(internal)?
        .map_err(|_| fail(StatusCode::NOT_FOUND, "Terminal not found"))?;
    audit(&admin, "terminal.close", &id.to_string()).await;
    Ok(Json(json!(rec)))
}

async fn logout(State(admin): State<Admin>, request: Request) -> Response {
    if let Some(matched) = request.extensions().get::<MatchedSessionKey>() {
        crate::util::lock_or_recover(&admin.sessions).remove(&matched.0);
    }
    let cname = cookie_name(&admin);
    let mut response = Json(json!({"ok":true})).into_response();
    if let Ok(val) = HeaderValue::from_str(&format!(
        "{cname}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    )) {
        response.headers_mut().insert(header::SET_COOKIE, val);
    }
    response
}

pub fn router(hand: Hand, config: AdminConfig) -> Router {
    let tunnel = hand.tunnel_status();
    router_with_tunnel(hand, config, tunnel)
}

pub fn router_with_tunnel(
    hand: Hand,
    config: AdminConfig,
    tunnel: crate::process::TunnelStatus,
) -> Router {
    router_inner(hand, config, tunnel, DEFAULT_LOGIN_RATE_LIMIT)
}

#[cfg(test)]
pub(crate) fn router_for_test_with_login_limit(
    hand: Hand,
    config: AdminConfig,
    login_rate_limit: usize,
) -> Router {
    let tunnel = hand.tunnel_status();
    router_inner(hand, config, tunnel, login_rate_limit)
}

fn router_inner(
    hand: Hand,
    config: AdminConfig,
    tunnel: crate::process::TunnelStatus,
    login_rate_limit: usize,
) -> Router {
    let admin = Admin {
        hand,
        config,
        tunnel,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        login_attempts: Arc::new(Mutex::new(IpRateLimiter::default())),
        login_rate_limit,
    };
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../../web/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    concat!(
                        include_str!("../../web/js/01_state.js"),
                        "\n",
                        include_str!("../../web/js/02_api.js"),
                        "\n",
                        include_str!("../../web/js/03_credentials.js"),
                        "\n",
                        include_str!("../../web/js/04_metrics.js"),
                        "\n",
                        include_str!("../../web/js/05_operations.js"),
                        "\n",
                        include_str!("../../web/js/06_bootstrap.js"),
                    ),
                )
            }),
        )
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    concat!(
                        include_str!("../../web/css/01_tokens.css"),
                        "\n",
                        include_str!("../../web/css/02_layout.css"),
                        "\n",
                        include_str!("../../web/css/03_components.css"),
                        "\n",
                        include_str!("../../web/css/04_metrics.css"),
                    ),
                )
            }),
        )
        .route("/api/login", post(login))
        .route("/api/state", get(state))
        .route("/api/credentials", post(credentials::issue))
        .route("/api/credentials/{id}/rotate", post(credentials::rotate))
        .route(
            "/api/credentials/{id}/roots",
            post(credentials::update_roots).put(credentials::update_roots),
        )
        .route("/api/credentials/{id}/revoke", post(credentials::revoke))
        .route("/api/metrics", get(metrics::get_metrics))
        .route("/api/metrics/reset", post(metrics::reset_metrics))
        .route("/api/tasks/{id}/cancel", post(cancel))
        .route("/api/terminals/{id}/close", post(close_terminal))
        .route("/api/logout", post(logout))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(admin.clone(), guard))
        .with_state(admin)
}

pub(super) async fn audit(admin: &Admin, action: &str, target: &str) {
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
mod login_rate_limit_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn login_ip_limiter_isolates_ips_and_bounds_lru_to_256() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));

        assert!(limiter.check(ip_a, now, 2).is_none());
        assert!(limiter.check(ip_a, now, 2).is_none());
        assert!(limiter.check(ip_a, now, 2).is_some());

        // Different IP is unaffected.
        assert!(limiter.check(ip_b, now, 2).is_none());
        assert!(limiter.check(ip_b, now, 2).is_none());
        assert!(limiter.check(ip_b, now, 2).is_some());

        // Exceeding 256 distinct IPs remains bounded at <= 256.
        for i in 0..300u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(172, 16, (i / 256) as u8, (i % 256) as u8));
            let _ = limiter.check(ip, now, 2);
            assert!(limiter.len() <= MAX_LOGIN_IP_BUCKETS);
        }
        assert_eq!(limiter.len(), MAX_LOGIN_IP_BUCKETS);
    }

    #[test]
    fn login_ip_limiter_refreshes_lru_on_429_so_active_attacker_is_not_evicted() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        assert!(limiter.check(attacker, now, 1).is_none());
        assert!(limiter.check(attacker, now, 1).is_some());

        for i in 1..256u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i / 256) as u8, (i % 256) as u8));
            assert!(limiter.check(ip, now, 1).is_none());
        }
        assert!(limiter.check(attacker, now, 1).is_some());

        let newcomer = IpAddr::V4(Ipv4Addr::new(198, 51, 200, 1));
        assert!(limiter.check(newcomer, now, 1).is_some());
        assert_eq!(limiter.len(), MAX_LOGIN_IP_BUCKETS);
        assert!(limiter.check(attacker, now, 1).is_some());
    }

    #[test]
    fn login_ip_limiter_rejects_zero_limit_and_normalizes_ipv6_slash64() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let ipv6_a = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0, 0, 0, 1,
        ));
        let ipv6_b = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0012, 0xffff, 0, 0, 0x99,
        ));
        let ipv6_other = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x0013, 0, 0, 0, 1,
        ));

        assert_eq!(limiter.check(ipv6_a, now, 0), Some(60));
        assert_eq!(limiter.len(), 0);

        assert!(limiter.check(ipv6_a, now, 2).is_none());
        assert!(limiter.check(ipv6_b, now, 2).is_none());
        assert!(limiter.check(ipv6_b, now, 2).is_some());
        assert_eq!(limiter.len(), 1);
        assert!(limiter.check(ipv6_other, now, 2).is_none());
        assert_eq!(limiter.len(), 2);
    }
}
