//! Admin login tickets, sessions, cookie/CSRF/Host/Origin middleware, and login/logout routes.
use super::{Admin, ApiError, fail, internal, rate_limit::check_login_rate_limit};
use crate::auth as core_auth;
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::HashMap, io::Write, net::SocketAddr, path::Path};
use subtle::ConstantTimeEq;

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

fn read_tickets(path: &Path) -> Result<Tickets> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Tickets::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn prepare(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    save_tickets(path, &Tickets::default())
}

fn save_tickets(path: &Path, tickets: &Tickets) -> Result<()> {
    let parent = path.parent().context("Ticket parent missing")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    std::fs::create_dir_all(parent)?;
    let mut temp = core_auth::create_owner_only_temp_file(parent)?;
    temp.write_all(&serde_json::to_vec(tickets)?)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    {
        let _ = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

pub fn login_url(listen: SocketAddr, tickets_file: &Path) -> Result<String> {
    if let Some(parent) = tickets_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _lock = core_auth::acquire_file_lock(tickets_file, "Login ticket store is busy")?;
    let mut tickets = read_tickets(tickets_file)?;
    tickets.tickets.retain(|t| t.expires > core_auth::now());
    ensure!(tickets.tickets.len() < 32, "Too many unused login tickets");
    let secret = core_auth::secret()?;
    tickets.tickets.push(Ticket {
        sha256: crate::files::hash(secret.as_bytes()),
        expires: core_auth::now() + 180,
    });
    save_tickets(tickets_file, &tickets)?;
    Ok(format!("http://{listen}/#ticket={secret}"))
}

pub(super) struct Session {
    session_sha256: String,
    csrf: String,
    expires: u64,
    last: u64,
}

#[derive(Clone)]
struct MatchedSessionKey(String);

fn cookie_name(admin: &Admin) -> String {
    format!("reach_admin_{}", admin.listen.port())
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
    let now = core_auth::now();
    let mut sessions = crate::util::lock_or_recover(&admin.sessions);
    const SESSION_PRUNE_INTERVAL_SECS: u64 = 10;
    let last_prune = admin
        .last_session_prune
        .load(std::sync::atomic::Ordering::Relaxed);
    if now.saturating_sub(last_prune) >= SESSION_PRUNE_INTERVAL_SECS
        && admin
            .last_session_prune
            .compare_exchange(
                last_prune,
                now,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    {
        prune_sessions(&mut sessions, now);
    }

    let mut matched_key: Option<String> = None;
    let mut hit_expired = false;
    for key in candidate_keys {
        if let Some(s) = sessions.get(&key)
            && bool::from(session_digest.as_bytes().ct_eq(s.session_sha256.as_bytes()))
        {
            if s.expires > now && s.last.saturating_add(1800) > now {
                matched_key = Some(key);
            } else {
                hit_expired = true;
            }
            break;
        }
    }
    if hit_expired {
        admin
            .last_session_prune
            .store(now, std::sync::atomic::Ordering::Relaxed);
        prune_sessions(&mut sessions, now);
    }
    let Some(matched_key) = matched_key else {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Run reach ui on this machine to sign in",
        ));
    };
    let Some(session) = sessions.get_mut(&matched_key) else {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Run reach ui on this machine to sign in",
        ));
    };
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

pub(super) async fn guard(State(admin): State<Admin>, request: Request, next: Next) -> Response {
    apply_security_headers(guard_inner(admin, request, next).await)
}

async fn guard_inner(admin: Admin, mut request: Request, next: Next) -> Response {
    let expected = admin.listen.to_string();
    let mut host_vals = request.headers().get_all(header::HOST).iter();
    let host_ok = matches!(
        (host_vals.next(), host_vals.next()),
        (Some(h), None) if h.to_str().ok() == Some(expected.as_str())
    );
    if !host_ok {
        return fail(StatusCode::FORBIDDEN, "Unexpected management host").into_response();
    }
    let mut origin_vals = request.headers().get_all(header::ORIGIN).iter();
    let expected_origin = format!("http://{expected}");
    let origin_ok = match (origin_vals.next(), origin_vals.next()) {
        (None, None) => true,
        (Some(origin), None) => origin.to_str().ok() == Some(expected_origin.as_str()),
        _ => false,
    };
    if !origin_ok {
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

fn consume_login_ticket(tickets_file: &Path, ticket: &str) -> Result<bool> {
    let _lock = core_auth::acquire_file_lock(tickets_file, "Login ticket store is busy")?;
    let mut tickets = read_tickets(tickets_file)?;
    let digest = crate::files::hash(ticket.as_bytes());
    let now = core_auth::now();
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
pub(super) struct Login {
    ticket: String,
}

pub(super) async fn login(
    State(admin): State<Admin>,
    connect_info: Option<axum::extract::Extension<axum::extract::ConnectInfo<SocketAddr>>>,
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
    let _login_guard = admin.login_lock.lock().await;
    {
        let mut sessions = crate::util::lock_or_recover(&admin.sessions);
        ensure_session_capacity(&mut sessions, core_auth::now())?;
    }
    let tickets_file = admin.hand.config.tickets_file.clone();
    let _tickets_gate = core_auth::acquire_in_process_lock_gate(
        &tickets_file,
        std::time::Duration::from_secs(2),
        "Login ticket store is busy",
    )
    .await
    .map_err(internal)?;
    let ticket = input.ticket;
    let valid = tokio::task::spawn_blocking(move || consume_login_ticket(&tickets_file, &ticket))
        .await
        .map_err(internal)?
        .map_err(internal)?;
    let now = core_auth::now();
    if !valid {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "Login ticket expired or already used",
        ));
    }
    let cookie_secret = core_auth::secret().map_err(internal)?;
    let session_token = core_auth::secret().map_err(internal)?;
    let csrf = core_auth::secret().map_err(internal)?;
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

pub(super) async fn logout(State(admin): State<Admin>, request: Request) -> Response {
    if let Some(matched) = request.extensions().get::<MatchedSessionKey>() {
        crate::util::lock_or_recover(&admin.sessions).remove(&matched.0);
    }
    let cname = cookie_name(&admin);
    let mut response = Json(json!({"ok": true})).into_response();
    if let Ok(val) = HeaderValue::from_str(&format!(
        "{cname}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    )) {
        response.headers_mut().insert(header::SET_COOKIE, val);
    }
    response
}
