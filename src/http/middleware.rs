use crate::auth::CachedStore;
use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestPromptMode(pub(super) Option<crate::config::PromptMode>);

#[derive(Clone, Copy, Debug)]
pub(super) struct RequestToolSurface(pub(super) Option<crate::types::ToolSurface>);

#[derive(Clone, Debug)]
pub(super) struct RequestDefaultCwd(pub(super) Option<std::path::PathBuf>);

fn parse_request_prompt_mode(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::config::PromptMode::parse(trimmed)
        .map(Some)
        .ok_or(err_msg)
}

fn extract_request_prompt_mode(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::config::PromptMode>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Mode header; expected 'auto', 'code' (or 'local'), or 'remote'";
    const QUERY_ERR: &str =
        "Invalid mode query parameter; expected 'auto', 'code' (or 'local'), or 'remote'";

    let mut header_values = headers.get_all("x-reach-mode").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Mode header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_prompt_mode(s, HEADER_ERR);
    }
    if let Some(query) = uri.query() {
        let mut mode_value: Option<&str> = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == "mode" {
                if mode_value.is_some() {
                    return Err("Duplicate mode query parameter; provide at most one value");
                }
                mode_value = Some(v);
            }
        }
        if let Some(v) = mode_value {
            return parse_request_prompt_mode(v, QUERY_ERR);
        }
    }
    Ok(None)
}

fn parse_request_tool_surface(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<crate::types::ToolSurface>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    crate::types::ToolSurface::parse(trimmed)
        .map(Some)
        .ok_or(err_msg)
}

fn extract_request_tool_surface(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<crate::types::ToolSurface>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Surface header; expected 'auto', 'inherit', 'split', or 'unified'";
    const QUERY_ERR: &str =
        "Invalid surface query parameter; expected 'auto', 'inherit', 'split', or 'unified'";

    let mut header_values = headers.get_all("x-reach-surface").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Surface header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_tool_surface(s, HEADER_ERR);
    }
    if let Some(query) = uri.query() {
        let mut surface_value: Option<&str> = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == "surface" {
                if surface_value.is_some() {
                    return Err("Duplicate surface query parameter; provide at most one value");
                }
                surface_value = Some(v);
            }
        }
        if let Some(v) = surface_value {
            return parse_request_tool_surface(v, QUERY_ERR);
        }
    }
    Ok(None)
}
fn is_absolute_request_cwd(s: &str) -> bool {
    std::path::Path::new(s).is_absolute()
}

pub(crate) fn percent_decode_utf8(raw: &str) -> std::result::Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1).ok_or(())?;
            let lo = *bytes.get(i + 2).ok_or(())?;
            let hex = |b: u8| -> std::result::Result<u8, ()> {
                match b {
                    b'0'..=b'9' => Ok(b - b'0'),
                    b'a'..=b'f' => Ok(b - b'a' + 10),
                    b'A'..=b'F' => Ok(b - b'A' + 10),
                    _ => Err(()),
                }
            };
            out.push((hex(hi)? << 4) | hex(lo)?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn parse_request_default_cwd(
    raw: &str,
    err_msg: &'static str,
) -> std::result::Result<Option<std::path::PathBuf>, &'static str> {
    if raw.contains('\0') {
        return Err(err_msg);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_msg);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    if !is_absolute_request_cwd(trimmed) {
        return Err(err_msg);
    }
    Ok(Some(std::path::PathBuf::from(trimmed)))
}

fn extract_request_default_cwd(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> std::result::Result<Option<std::path::PathBuf>, &'static str> {
    const HEADER_ERR: &str =
        "Invalid X-Reach-Cwd header; expected an absolute path, 'auto', or 'inherit'";
    const QUERY_ERR: &str =
        "Invalid cwd query parameter; expected an absolute path, 'auto', or 'inherit'";

    let mut header_values = headers.get_all("x-reach-cwd").iter();
    if let Some(first) = header_values.next() {
        if header_values.next().is_some() {
            return Err("Duplicate X-Reach-Cwd header; provide at most one value");
        }
        let s = first.to_str().map_err(|_| HEADER_ERR)?;
        return parse_request_default_cwd(s, HEADER_ERR);
    }
    if let Some(query) = uri.query() {
        let mut cwd_value: Option<&str> = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k == "cwd" {
                if cwd_value.is_some() {
                    return Err("Duplicate cwd query parameter; provide at most one value");
                }
                cwd_value = Some(v);
            }
        }
        if let Some(v) = cwd_value {
            let decoded = percent_decode_utf8(v).map_err(|_| QUERY_ERR)?;
            return parse_request_default_cwd(&decoded, QUERY_ERR);
        }
    }
    Ok(None)
}

/// RFC 7235 authentication schemes are case-insensitive.
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim_start())
}

#[derive(Clone)]
pub(super) struct Guard {
    pub(super) config: Arc<crate::Config>,
    pub(super) auth: Arc<CachedStore>,
    pub(super) limits: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(super) unauth_limits: Arc<Mutex<VecDeque<Instant>>>,
}

fn prune_window(bucket: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while bucket
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        bucket.pop_front();
    }
}

fn check_window_slot(bucket: &mut VecDeque<Instant>, now: Instant, limit: usize) -> Option<u64> {
    if bucket.len() >= limit {
        let retry_after = bucket
            .front()
            .map(|oldest| 60u64.saturating_sub(now.saturating_duration_since(*oldest).as_secs()))
            .unwrap_or(1)
            .max(1);
        return Some(retry_after);
    }
    bucket.push_back(now);
    None
}

const MAX_UNAUTH_IP_BUCKETS: usize = 256;
const MAX_AUTH_RATE_BUCKETS: usize = 4096;
const AUTH_RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

fn normalize_ip_bucket_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            let prefix = [
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7], 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(prefix))
        }
    }
}

struct IpBucket {
    hits: VecDeque<Instant>,
    last_seq: u64,
}

#[derive(Default)]
struct IpRateLimiter {
    buckets: HashMap<std::net::IpAddr, IpBucket>,
    seq: u64,
}

impl IpRateLimiter {
    fn check(
        &mut self,
        ip: std::net::IpAddr,
        now: Instant,
        window: Duration,
        limit: usize,
    ) -> Option<u64> {
        let key = normalize_ip_bucket_key(ip);
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(bucket) = self.buckets.get_mut(&key) {
            prune_window(&mut bucket.hits, now, window);
            // Refresh LRU recency even on throttled (429) hits so active abusers
            // cannot evict themselves and reset their quota.
            bucket.last_seq = seq;
            return check_window_slot(&mut bucket.hits, now, limit);
        }
        if self.buckets.len() >= MAX_UNAUTH_IP_BUCKETS {
            self.buckets.retain(|_, b| {
                prune_window(&mut b.hits, now, window);
                !b.hits.is_empty()
            });
        }
        // Fail closed when all 256 buckets are still active within the window so
        // distributed/multi-source floods cannot evict active abusers and reset quotas.
        if self.buckets.len() >= MAX_UNAUTH_IP_BUCKETS {
            return Some(60);
        }
        let mut hits = VecDeque::new();
        let res = check_window_slot(&mut hits, now, limit);
        self.buckets.insert(
            key,
            IpBucket {
                hits,
                last_seq: seq,
            },
        );
        res
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }
}

type UnauthLimiterEntry = (std::sync::Weak<Mutex<VecDeque<Instant>>>, IpRateLimiter);

fn unauth_limiters() -> &'static Mutex<Vec<UnauthLimiterEntry>> {
    static LIMITERS: std::sync::OnceLock<Mutex<Vec<UnauthLimiterEntry>>> =
        std::sync::OnceLock::new();
    LIMITERS.get_or_init(|| Mutex::new(Vec::new()))
}

fn client_ip(request: &Request) -> std::net::IpAddr {
    static WARNED_MISSING_CONNECT_INFO: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    match request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        Some(ci) => ci.0.ip().to_canonical(),
        None => {
            if !WARNED_MISSING_CONNECT_INFO.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "Warning: ConnectInfo missing on HTTP request; falling back to shared 0.0.0.0 rate-limit bucket"
                );
            }
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        }
    }
}

fn check_unauth_rate_limit(guard: &Guard, ip: std::net::IpAddr) -> Option<u64> {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let limit = guard.config.requests_per_minute.clamp(1, 60) as usize;
    let key = Arc::downgrade(&guard.unauth_limits);
    let mut entries = crate::util::lock_or_recover(unauth_limiters());
    entries.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, limiter)) = entries.iter_mut().find(|(weak, _)| weak.ptr_eq(&key)) {
        return limiter.check(ip, now, window, limit);
    }
    let mut limiter = IpRateLimiter::default();
    let res = limiter.check(ip, now, window, limit);
    entries.push((key, limiter));
    res
}

type AuthSweepKey = std::sync::Weak<Mutex<HashMap<String, VecDeque<Instant>>>>;
type AuthSweepEntry = (AuthSweepKey, Instant);
type AuthSweepMap = Mutex<Vec<AuthSweepEntry>>;

fn last_auth_sweep_map() -> &'static AuthSweepMap {
    static SWEEPS: std::sync::OnceLock<AuthSweepMap> = std::sync::OnceLock::new();
    SWEEPS.get_or_init(|| Mutex::new(Vec::new()))
}

fn should_sweep_auth_limits(
    limits_arc: &Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    current_len: usize,
    now: Instant,
) -> bool {
    let key = Arc::downgrade(limits_arc);
    let mut sweeps = crate::util::lock_or_recover(last_auth_sweep_map());
    sweeps.retain(|(weak, _)| weak.strong_count() > 0);
    if let Some((_, last)) = sweeps.iter_mut().find(|(weak, _)| weak.ptr_eq(&key)) {
        if current_len >= MAX_AUTH_RATE_BUCKETS
            || now.saturating_duration_since(*last) >= AUTH_RATE_SWEEP_INTERVAL
        {
            *last = now;
            return true;
        }
        return false;
    }
    sweeps.push((key, now));
    current_len >= MAX_AUTH_RATE_BUCKETS
}

fn check_auth_rate_limit(guard: &Guard, credential_id: &str) -> Option<u64> {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let mut limits = crate::util::lock_or_recover(&guard.limits);
    if should_sweep_auth_limits(&guard.limits, limits.len(), now) {
        limits.retain(|_, q| {
            prune_window(q, now, window);
            !q.is_empty()
        });
    }
    if !limits.contains_key(credential_id) && limits.len() >= MAX_AUTH_RATE_BUCKETS {
        return Some(60);
    }
    let bucket = limits.entry(credential_id.to_owned()).or_default();
    prune_window(bucket, now, window);
    check_window_slot(bucket, now, guard.config.requests_per_minute as usize)
}

fn reject(status: StatusCode, message: &str, retry_after: Option<u64>) -> Response {
    let mut response = (status, axum::Json(json!({"error":message}))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer realm=\"reach\""),
        );
    }
    if let Some(secs) = retry_after
        && let Ok(val) = header::HeaderValue::from_str(&secs.max(1).to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, val);
    }
    response
}

fn reject_unauthorized(guard: &Guard, ip: std::net::IpAddr) -> Response {
    if let Some(retry_after) = check_unauth_rate_limit(guard, ip) {
        return reject(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many unauthorized requests",
            Some(retry_after),
        );
    }
    reject(StatusCode::UNAUTHORIZED, "Unauthorized", None)
}

pub(super) async fn authenticate(
    State(guard): State<Guard>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.headers().contains_key(header::ORIGIN) {
        return reject(
            StatusCode::FORBIDDEN,
            "Browser origins are not allowed",
            None,
        );
    }
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.contains('@'))
        .and_then(|v| v.parse::<axum::http::uri::Authority>().ok());
    if !host.as_ref().is_some_and(|h| {
        let bare = h.host().trim_matches(['[', ']']);
        bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
    }) {
        return reject(StatusCode::FORBIDDEN, "Invalid local host", None);
    }
    let ip = client_ip(&request);
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token)
        .filter(|t| crate::auth::is_valid_token_format(t));
    let Some(token) = token else {
        return reject_unauthorized(&guard, ip);
    };
    let store = match guard.auth.load().await {
        Ok(s) => s,
        Err(_) => {
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential store unavailable",
                None,
            );
        }
    };
    let Some(p) = store.authenticate(token) else {
        return reject_unauthorized(&guard, ip);
    };
    if let Some(retry_after) = check_auth_rate_limit(&guard, &p.credential_id) {
        return reject(
            StatusCode::TOO_MANY_REQUESTS,
            "Request rate exceeded",
            Some(retry_after),
        );
    }
    let req_mode = match extract_request_prompt_mode(request.headers(), request.uri()) {
        Ok(mode) => mode,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_surface = match extract_request_tool_surface(request.headers(), request.uri()) {
        Ok(surface) => surface,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_default_cwd = match extract_request_default_cwd(request.headers(), request.uri()) {
        Ok(cwd) => cwd,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let effective_mode = guard.config.resolve_prompt_mode(req_mode, p.prompt_mode);
    let path = request.uri().path();
    let is_mcp_path = path == "/mcp" || path.starts_with("/mcp/");
    // Prevent HTTP/1.1 clients from reusing stale idle connections over long-haul SSH -R tunnels
    // after multi-minute thinking pauses (never set Connection header on HTTP/2 per RFC 9113).
    let close_h1_mcp = is_mcp_path
        && request.version() == axum::http::Version::HTTP_11
        && (guard.config.ssh.is_some() || effective_mode == crate::config::PromptMode::Remote);
    request.extensions_mut().insert(RequestPromptMode(req_mode));
    request
        .extensions_mut()
        .insert(RequestToolSurface(req_surface));
    request
        .extensions_mut()
        .insert(RequestDefaultCwd(req_default_cwd));
    request.extensions_mut().insert(p);
    let mut response = next.run(request).await;
    if close_h1_mcp {
        response.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
    }
    response
}
fn accepts_gzip(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| {
            let mut segs = part.split(';');
            let enc = segs.next().unwrap_or("").trim();
            if !enc.eq_ignore_ascii_case("gzip") {
                return false;
            }
            !segs.any(|p| {
                let p = p.trim();
                p.starts_with("q=0") && !p.starts_with("q=0.")
                    || p == "q=0.0"
                    || p == "q=0.00"
                    || p == "q=0.000"
            })
        })
}

fn gzip_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity((raw.len() / 2).max(256)),
        flate2::Compression::fast(),
    );
    std::io::Write::write_all(&mut encoder, raw).ok()?;
    encoder.finish().ok()
}

/// Transparently gzip-compress JSON responses > 1 KiB when the client sends `Accept-Encoding: gzip`.
/// Never buffers or touches `text/event-stream` SSE responses so progress notifications flush live.
pub(super) async fn compress_json_response(request: Request, next: Next) -> Response {
    let want_gzip = accepts_gzip(request.headers());
    let response = next.run(request).await;
    if !want_gzip || response.headers().contains_key(header::CONTENT_ENCODING) {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.get(..16)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return response;
    }
    const MAX_COMPRESS_BYTES: usize = 32 * 1024 * 1024;
    let content_length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());
    let hint = axum::body::HttpBody::size_hint(response.body());
    let known_bound = content_length.or_else(|| hint.upper().and_then(|u| usize::try_from(u).ok()));
    match known_bound {
        Some(bound) if bound <= MAX_COMPRESS_BYTES => {}
        _ => return response,
    }
    if hint.lower() > MAX_COMPRESS_BYTES as u64 {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_COMPRESS_BYTES).await else {
        return reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Response body error",
            None,
        );
    };
    let compressed = if bytes.len() <= 1024 {
        None
    } else if bytes.len() > 64 * 1024 {
        let raw = bytes.clone();
        tokio::task::spawn_blocking(move || gzip_bytes(&raw))
            .await
            .ok()
            .flatten()
    } else {
        gzip_bytes(&bytes)
    };
    let Some(compressed) = compressed.filter(|c| c.len() < bytes.len()) else {
        return Response::from_parts(parts, axum::body::Body::from(bytes));
    };
    parts.headers.insert(
        header::CONTENT_ENCODING,
        header::HeaderValue::from_static("gzip"),
    );
    parts.headers.append(
        header::VARY,
        header::HeaderValue::from_static("accept-encoding"),
    );
    if let Ok(len) = header::HeaderValue::from_str(&compressed.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len);
    } else {
        parts.headers.remove(header::CONTENT_LENGTH);
    }
    Response::from_parts(parts, axum::body::Body::from(compressed))
}

#[cfg(test)]
mod rate_limit_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn unauth_ip_limiter_isolates_ips_and_bounds_lru_to_256() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Exhaust IP A's quota (limit = 2).
        assert!(limiter.check(ip_a, now, window, 2).is_none());
        assert!(limiter.check(ip_a, now, window, 2).is_none());
        assert!(limiter.check(ip_a, now, window, 2).is_some());

        // IP B is completely unaffected by IP A hitting 429.
        assert!(limiter.check(ip_b, now, window, 2).is_none());
        assert!(limiter.check(ip_b, now, window, 2).is_none());
        assert!(limiter.check(ip_b, now, window, 2).is_some());

        // Flood with > 256 distinct IPs; bucket count must remain bounded at <= 256.
        for i in 0..300u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, (i / 256) as u8, (i % 256) as u8));
            let _ = limiter.check(ip, now, window, 2);
            assert!(limiter.len() <= MAX_UNAUTH_IP_BUCKETS);
        }
        assert_eq!(limiter.len(), MAX_UNAUTH_IP_BUCKETS);
    }

    #[test]
    fn unauth_ip_limiter_refreshes_lru_on_429_so_active_attacker_is_not_evicted() {
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        // Exhaust attacker quota (limit = 1).
        assert!(limiter.check(attacker, now, window, 1).is_none());
        assert!(limiter.check(attacker, now, window, 1).is_some());

        // Fill remaining 255 slots.
        for i in 1..256u16 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i / 256) as u8, (i % 256) as u8));
            assert!(limiter.check(ip, now, window, 1).is_none());
        }
        // Attacker hits 429 again, refreshing its LRU recency.
        assert!(limiter.check(attacker, now, window, 1).is_some());

        // A new IP arrives when all 256 buckets are active: fail closed without evicting attacker.
        let newcomer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(limiter.check(newcomer, now, window, 1), Some(60));
        assert_eq!(limiter.len(), MAX_UNAUTH_IP_BUCKETS);
        assert!(limiter.check(attacker, now, window, 1).is_some());
    }

    #[test]
    fn unauth_ip_limiter_aggregates_ipv6_by_64_prefix() {
        use std::net::Ipv6Addr;
        let mut limiter = IpRateLimiter::default();
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let ip1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let ip2 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 1, 2, 0xffff, 0xffff, 0xffff, 0xfffe,
        ));
        let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));

        assert!(limiter.check(ip1, now, window, 1).is_none());
        assert!(limiter.check(ip2, now, window, 1).is_some());
        assert_eq!(limiter.len(), 1);
        assert!(limiter.check(other, now, window, 1).is_none());
        assert_eq!(limiter.len(), 2);
    }
}
