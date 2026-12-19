//! Optional local-only management. Browser login tickets are issued by the local
//! OS user through the CLI; MCP credentials never authorize this listener.
use crate::{
    auth::{self, Store},
    config::AdminConfig,
    engine::Hand,
};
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
    path::PathBuf,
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

#[derive(Clone)]
struct Admin {
    hand: Hand,
    config: AdminConfig,
    tunnel: crate::process::TunnelStatus,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    login_attempts: Arc<Mutex<VecDeque<Instant>>>,
    login_rate_limit: usize,
}
type ApiError = (StatusCode, Json<Value>);
type ApiResult = std::result::Result<Json<Value>, ApiError>;
fn fail(status: StatusCode, message: &str) -> ApiError {
    (status, Json(json!({"error":message})))
}
fn internal(error: impl std::fmt::Display) -> ApiError {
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
fn check_login_rate_limit(admin: &Admin) -> Option<Response> {
    let now_inst = Instant::now();
    let mut attempts = crate::util::lock_or_recover(&admin.login_attempts);
    while attempts
        .front()
        .is_some_and(|t| now_inst.duration_since(*t) >= LOGIN_RATE_WINDOW)
    {
        attempts.pop_front();
    }
    if attempts.len() >= admin.login_rate_limit {
        let retry_after = attempts
            .front()
            .and_then(|oldest| LOGIN_RATE_WINDOW.checked_sub(now_inst.duration_since(*oldest)))
            .map(|d| d.as_secs().clamp(1, 60))
            .unwrap_or(60);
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
    attempts.push_back(now_inst);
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
    Json(input): Json<Login>,
) -> std::result::Result<Response, ApiError> {
    if let Some(resp) = check_login_rate_limit(&admin) {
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
    let terminals = tokio::task::spawn_blocking(move || term_mgr.all_summaries(12))
        .await
        .map_err(internal)?;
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
fn default_yolo_scopes() -> Vec<String> {
    vec!["*".into()]
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    label: String,
    #[serde(default)]
    principal: Option<String>,
    #[serde(default = "default_yolo_scopes")]
    scopes: Vec<String>,
    #[serde(default)]
    path_mode: Option<auth::PathMode>,
    #[serde(default)]
    roots: Vec<PathBuf>,
    #[serde(default)]
    denied_paths: Vec<PathBuf>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    surface: Option<String>,
    ttl_hours: u64,
    #[serde(default)]
    remote: bool,
}
fn parse_optional_prompt_mode(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::config::PromptMode>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::config::PromptMode::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid prompt mode (use auto, code/local, or remote)",
            )
        })
}
fn parse_optional_tool_surface(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::types::ToolSurface>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("auto") || raw.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    crate::types::ToolSurface::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid tool surface (use auto, inherit, split, or unified)",
            )
        })
}
fn endpoint(admin: &Admin, remote: bool) -> String {
    if remote {
        admin
            .hand
            .config
            .ssh
            .as_ref()
            .map(|s| format!("http://127.0.0.1:{}/mcp", s.remote_port))
            .unwrap_or_else(|| format!("http://{}/mcp", admin.hand.config.listen))
    } else {
        format!("http://{}/mcp", admin.hand.config.listen)
    }
}
struct IssuedPolicy {
    scopes: Vec<String>,
    path_mode: auth::PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    mode: Option<crate::config::PromptMode>,
    surface: Option<crate::types::ToolSurface>,
}
fn issued(id: String, token: String, url: String, policy: IssuedPolicy) -> Json<Value> {
    Json(json!({
        "id": id,
        "token": token,
        "scopes": policy.scopes,
        "path_mode": policy.path_mode,
        "roots": policy.roots,
        "denied_paths": policy.denied_paths,
        "mode": policy.mode,
        "surface": policy.surface,
        "config": {
            "mcpServers": {
                "reach": {
                    "type": "http",
                    "url": url,
                    "headers": {
                        "Authorization": format!("Bearer {token}")
                    }
                }
            }
        }
    }))
}
fn validate_roots(roots: Vec<PathBuf>) -> std::result::Result<Vec<PathBuf>, ApiError> {
    for root in &roots {
        if !root.is_absolute() || !root.is_dir() {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Workspace roots must be existing absolute directories",
            ));
        }
    }
    Ok(crate::policy::dedupe_roots(roots))
}
fn validate_denied_paths(paths: Vec<PathBuf>) -> std::result::Result<Vec<PathBuf>, ApiError> {
    for path in &paths {
        if !path.is_absolute() {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Denied paths must be absolute paths",
            ));
        }
    }
    Ok(crate::policy::dedupe_roots(paths))
}
fn resolve_path_policy(
    requested_mode: Option<auth::PathMode>,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
) -> std::result::Result<(auth::PathMode, Vec<PathBuf>, Vec<PathBuf>), ApiError> {
    if !roots.is_empty() && !denied_paths.is_empty() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Cannot combine allowed roots and denied paths on the same credential",
        ));
    }
    let mode = requested_mode.unwrap_or(if !roots.is_empty() {
        auth::PathMode::Allow
    } else if !denied_paths.is_empty() {
        auth::PathMode::Deny
    } else {
        auth::PathMode::All
    });
    match mode {
        auth::PathMode::All => {
            if !roots.is_empty() || !denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'all' does not take allowed roots or denied paths",
                ));
            }
            Ok((auth::PathMode::All, Vec::new(), Vec::new()))
        }
        auth::PathMode::Allow => {
            if !denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'allow' cannot include denied paths",
                ));
            }
            if roots.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Provide at least one existing absolute workspace directory",
                ));
            }
            Ok((auth::PathMode::Allow, validate_roots(roots)?, Vec::new()))
        }
        auth::PathMode::Deny => {
            if !roots.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'deny' cannot include allowed roots",
                ));
            }
            if denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Provide at least one absolute path to deny",
                ));
            }
            Ok((
                auth::PathMode::Deny,
                Vec::new(),
                validate_denied_paths(denied_paths)?,
            ))
        }
    }
}
fn mutate_credential_store<T>(
    auth_file: &std::path::Path,
    auth_cache: &auth::CachedStore,
    mutate: impl FnOnce(&mut Store) -> std::result::Result<T, ApiError>,
) -> std::result::Result<T, ApiError> {
    let _lock = auth::acquire_file_lock(auth_file, "Credential store is busy").map_err(|e| {
        if e.to_string().contains("Credential store is busy") {
            eprintln!("Management lock contended: {e:#}");
            fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential store is busy; retry shortly",
            )
        } else {
            internal(e)
        }
    })?;
    let mut store = Store::load(auth_file).map_err(internal)?;
    let out = mutate(&mut store)?;
    store.save(auth_file).map_err(internal)?;
    auth_cache.invalidate();
    Ok(out)
}
async fn issue(State(admin): State<Admin>, Json(input): Json<Issue>) -> ApiResult {
    if input.label.trim().is_empty()
        || input.label.len() > 100
        || input.ttl_hours == 0
        || input.ttl_hours > 87600
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Use a name and a lifetime between 1 hour and 10 years",
        ));
    }
    let prompt_mode = parse_optional_prompt_mode(input.mode.as_deref())?;
    let tool_surface = parse_optional_tool_surface(input.surface.as_deref())?;
    let auth_file = admin.hand.config.auth_file.clone();
    let auth_cache = admin.hand.auth_cache.clone();
    let (id, token, policy) = tokio::task::spawn_blocking(
        move || -> std::result::Result<(String, String, IssuedPolicy), ApiError> {
            let (path_mode, roots, denied_paths) =
                resolve_path_policy(input.path_mode, input.roots, input.denied_paths)?;
            mutate_credential_store(&auth_file, &auth_cache, |store| {
                let principal = input
                    .principal
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("client-{}", uuid::Uuid::new_v4().simple()));
                let (id, token) = store
                    .issue(
                        &principal,
                        input.label.trim(),
                        input.scopes,
                        Some(input.ttl_hours * 3600),
                    )
                    .map_err(|_| {
                        fail(
                            StatusCode::BAD_REQUEST,
                            "Invalid principal (ASCII letters/digits/-/_/. up to 64 chars) or permissions",
                        )
                    })?;
                let cred = store
                    .credentials
                    .get_mut(&id)
                    .expect("issued credential");
                cred.path_mode = Some(path_mode);
                cred.roots = roots;
                cred.denied_paths = denied_paths;
                cred.mode = prompt_mode;
                cred.surface = tool_surface;
                let policy = IssuedPolicy {
                    scopes: cred.scopes.clone(),
                    path_mode: cred.effective_path_mode(),
                    roots: cred.roots.clone(),
                    denied_paths: cred.denied_paths.clone(),
                    mode: cred.mode,
                    surface: cred.surface,
                };
                Ok((id, token, policy))
            })
        },
    )
    .await
    .map_err(internal)??;
    audit(&admin, "credential.issue", &id).await;
    Ok(issued(id, token, endpoint(&admin, input.remote), policy))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    #[serde(default)]
    remote: bool,
}
async fn rotate(
    State(admin): State<Admin>,
    Path(id): Path<String>,
    Json(input): Json<Rotate>,
) -> ApiResult {
    let auth_file = admin.hand.config.auth_file.clone();
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let target_id = id.clone();
    let (new, token, policy) = tokio::task::spawn_blocking(
        move || -> std::result::Result<(String, String, IssuedPolicy), ApiError> {
            let out = mutate_credential_store(&auth_file, &auth_cache, |store| {
                let now = auth::now();
                let old = store
                    .credentials
                    .get(&target_id)
                    .cloned()
                    .filter(|c| !c.revoked)
                    .ok_or_else(|| {
                        fail(
                            StatusCode::NOT_FOUND,
                            "Credential not found or already revoked",
                        )
                    })?;
                let ttl = old
                    .expires_at
                    .map(|exp| {
                        exp.checked_sub(now).filter(|t| *t > 0).ok_or_else(|| {
                            fail(
                                StatusCode::BAD_REQUEST,
                                "Expired credentials cannot be rotated",
                            )
                        })
                    })
                    .transpose()?;
                let old_path_mode = old.effective_path_mode();
                let (new, token) = store
                    .issue(&old.principal, &old.label, old.scopes, ttl)
                    .map_err(internal)?;
                let new_cred = store.credentials.get_mut(&new).expect("new credential");
                new_cred.path_mode = Some(old_path_mode);
                new_cred.roots = old.roots;
                new_cred.denied_paths = old.denied_paths;
                new_cred.mode = old.mode;
                new_cred.surface = old.surface;
                let policy = IssuedPolicy {
                    scopes: new_cred.scopes.clone(),
                    path_mode: new_cred.effective_path_mode(),
                    roots: new_cred.roots.clone(),
                    denied_paths: new_cred.denied_paths.clone(),
                    mode: new_cred.mode,
                    surface: new_cred.surface,
                };
                store
                    .credentials
                    .get_mut(&target_id)
                    .expect("old credential")
                    .revoked = true;
                Ok((new, token, policy))
            })?;
            base_policy.invalidate_roots();
            Ok(out)
        },
    )
    .await
    .map_err(internal)??;
    audit(&admin, "credential.rotate", &id).await;
    Ok(issued(new, token, endpoint(&admin, input.remote), policy))
}
fn deserialize_double_option<'de, T, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRoots {
    #[serde(default)]
    path_mode: Option<auth::PathMode>,
    #[serde(default)]
    roots: Option<Vec<PathBuf>>,
    #[serde(default)]
    denied_paths: Option<Vec<PathBuf>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mode: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    surface: Option<Option<String>>,
}
struct UpdatedPolicy {
    path_mode: auth::PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    mode: Option<crate::config::PromptMode>,
    surface: Option<crate::types::ToolSurface>,
}
async fn update_roots(
    State(admin): State<Admin>,
    Path(id): Path<String>,
    Json(input): Json<UpdateRoots>,
) -> ApiResult {
    let mode_update = match input.mode {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid prompt mode (use auto, null, code/local, or remote)",
                ));
            }
            Some(parse_optional_prompt_mode(Some(trimmed))?)
        }
    };
    let surface_update = match input.surface {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid tool surface (use auto, inherit, null, split, or unified)",
                ));
            }
            Some(parse_optional_tool_surface(Some(trimmed))?)
        }
    };
    let has_path_update =
        input.path_mode.is_some() || input.roots.is_some() || input.denied_paths.is_some();
    if !has_path_update && mode_update.is_none() && surface_update.is_none() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Provide a path policy, prompt mode, or tool surface update",
        ));
    }
    let auth_file = admin.hand.config.auth_file.clone();
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let target_id = id.clone();
    let updated =
        tokio::task::spawn_blocking(move || -> std::result::Result<UpdatedPolicy, ApiError> {
            let resolved_policy = if has_path_update {
                let effective_requested = input.path_mode.or_else(|| {
                    if input.denied_paths.is_some() && input.roots.is_none() {
                        Some(auth::PathMode::Deny)
                    } else if input.roots.is_some() {
                        Some(auth::PathMode::Allow)
                    } else {
                        None
                    }
                });
                Some(resolve_path_policy(
                    effective_requested,
                    input.roots.unwrap_or_default(),
                    input.denied_paths.unwrap_or_default(),
                )?)
            } else {
                None
            };
            let explicit_path_mode = input.path_mode.is_some();
            let out = mutate_credential_store(&auth_file, &auth_cache, |store| {
                let cred = store
                    .credentials
                    .get_mut(&target_id)
                    .filter(|c| !c.revoked)
                    .ok_or_else(|| {
                        fail(
                            StatusCode::NOT_FOUND,
                            "Credential not found or already revoked",
                        )
                    })?;
                if let Some((pm, r, d)) = resolved_policy {
                    let current_mode = cred.effective_path_mode();
                    if !explicit_path_mode && pm != current_mode {
                        return Err(fail(
                            StatusCode::BAD_REQUEST,
                            "Changing path_mode requires passing 'path_mode' explicitly",
                        ));
                    }
                    cred.path_mode = Some(pm);
                    cred.roots = r;
                    cred.denied_paths = d;
                }
                if let Some(m) = mode_update {
                    cred.mode = m;
                }
                if let Some(s) = surface_update {
                    cred.surface = s;
                }
                Ok(UpdatedPolicy {
                    path_mode: cred.effective_path_mode(),
                    roots: cred.roots.clone(),
                    denied_paths: cred.denied_paths.clone(),
                    mode: cred.mode,
                    surface: cred.surface,
                })
            })?;
            base_policy.invalidate_roots();
            Ok(out)
        })
        .await
        .map_err(internal)??;
    audit(&admin, "credential.roots", &id).await;
    Ok(Json(json!({
        "ok": true,
        "id": id,
        "path_mode": updated.path_mode,
        "roots": updated.roots,
        "denied_paths": updated.denied_paths,
        "mode": updated.mode,
        "surface": updated.surface
    })))
}
async fn revoke(State(admin): State<Admin>, Path(id): Path<String>) -> ApiResult {
    let auth_file = admin.hand.config.auth_file.clone();
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let target_id = id.clone();
    tokio::task::spawn_blocking(move || -> std::result::Result<(), ApiError> {
        mutate_credential_store(&auth_file, &auth_cache, |store| {
            store
                .credentials
                .get_mut(&target_id)
                .ok_or_else(|| fail(StatusCode::NOT_FOUND, "Credential not found"))?
                .revoked = true;
            Ok(())
        })?;
        base_policy.invalidate_roots();
        Ok(())
    })
    .await
    .map_err(internal)??;
    audit(&admin, "credential.revoke", &id).await;
    Ok(Json(json!({"ok":true})))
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
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid terminal ID"))?;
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
        login_attempts: Arc::new(Mutex::new(VecDeque::new())),
        login_rate_limit,
    };
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/style.css"),
                )
            }),
        )
        .route("/api/login", post(login))
        .route("/api/state", get(state))
        .route("/api/credentials", post(issue))
        .route("/api/credentials/{id}/rotate", post(rotate))
        .route("/api/credentials/{id}/roots", post(update_roots))
        .route("/api/credentials/{id}/revoke", post(revoke))
        .route("/api/tasks/{id}/cancel", post(cancel))
        .route("/api/terminals/{id}/close", post(close_terminal))
        .route("/api/logout", post(logout))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::from_fn_with_state(admin.clone(), guard))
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
