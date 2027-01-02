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

use super::overrides::{
    RequestCallLimitMs, RequestContextTokens, RequestDefaultCwd, RequestDialect,
    RequestMaxOutputTokens, RequestMcpSessionId, RequestPromptMode, RequestPromptStyle,
    RequestToolSurface, extract_request_call_limit_ms, extract_request_context_tokens,
    extract_request_default_cwd, extract_request_dialect, extract_request_max_output_tokens,
    extract_request_mcp_session_id, extract_request_prompt_mode, extract_request_prompt_style,
    extract_request_tool_surface,
};

/// RFC 7235 authentication schemes are case-insensitive.
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim_start())
}

const AUTH_RATE_SHARDS: usize = 16;
const PER_SHARD_AUTH_RATE_CAP: usize = 384;

struct AuthRateShard {
    buckets: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl AuthRateShard {
    fn new(now: Instant) -> Self {
        Self {
            buckets: HashMap::new(),
            last_sweep: now,
        }
    }

    fn sweep(&mut self, now: Instant, window: Duration) -> usize {
        self.last_sweep = now;
        let before = self.buckets.len();
        self.buckets.retain(|_, q| {
            prune_window(q, now, window);
            !q.is_empty()
        });
        before.saturating_sub(self.buckets.len())
    }
}

/// 16-way SipHash-sharded authenticated credential rate limiter eliminating global lock
/// contention and per-request `String` allocation on the `/mcp` & `/transfer` hit path.
struct ShardedAuthRateLimiter {
    shards: [Mutex<AuthRateShard>; AUTH_RATE_SHARDS],
    hasher: std::collections::hash_map::RandomState,
    total_buckets: std::sync::atomic::AtomicUsize,
    created_at: Instant,
    last_global_sweep_ns: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    global_sweep_runs: std::sync::atomic::AtomicUsize,
}

impl ShardedAuthRateLimiter {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            shards: std::array::from_fn(|_| Mutex::new(AuthRateShard::new(now))),
            hasher: std::collections::hash_map::RandomState::new(),
            total_buckets: std::sync::atomic::AtomicUsize::new(0),
            created_at: now,
            last_global_sweep_ns: std::sync::atomic::AtomicU64::new(u64::MAX),
            #[cfg(test)]
            global_sweep_runs: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard_index(&self, credential_id: &str) -> usize {
        use std::hash::{BuildHasher, Hasher};
        let mut h = self.hasher.build_hasher();
        h.write(credential_id.as_bytes());
        (h.finish() as usize) & (AUTH_RATE_SHARDS - 1)
    }

    fn try_claim_global_sweep(&self, now: Instant, cooldown: Duration) -> bool {
        use std::sync::atomic::Ordering;
        let elapsed_ns = u64::try_from(now.saturating_duration_since(self.created_at).as_nanos())
            .unwrap_or(u64::MAX - 1);
        let cooldown_ns = u64::try_from(cooldown.as_nanos()).unwrap_or(1_000_000_000);
        let mut prev = self.last_global_sweep_ns.load(Ordering::Relaxed);
        loop {
            if prev != u64::MAX && elapsed_ns.saturating_sub(prev) < cooldown_ns {
                return false;
            }
            match self.last_global_sweep_ns.compare_exchange_weak(
                prev,
                elapsed_ns,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => prev = actual,
            }
        }
    }

    fn sweep_all_shards(&self, now: Instant, window: Duration) {
        let cooldown = window.min(Duration::from_secs(1));
        if !self.try_claim_global_sweep(now, cooldown) {
            return;
        }
        #[cfg(test)]
        self.global_sweep_runs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for shard_mu in &self.shards {
            let mut shard = crate::util::lock_or_recover(shard_mu);
            if now.saturating_duration_since(shard.last_sweep) < cooldown {
                continue;
            }
            let removed = shard.sweep(now, window);
            if removed > 0 {
                self.total_buckets
                    .fetch_sub(removed, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    fn check(
        &self,
        credential_id: &str,
        now: Instant,
        window: Duration,
        limit: usize,
    ) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let idx = self.shard_index(credential_id);
        {
            let mut shard = crate::util::lock_or_recover(&self.shards[idx]);
            if shard.buckets.len() >= PER_SHARD_AUTH_RATE_CAP
                || now.saturating_duration_since(shard.last_sweep) >= AUTH_RATE_SWEEP_INTERVAL
            {
                let removed = shard.sweep(now, window);
                if removed > 0 {
                    self.total_buckets.fetch_sub(removed, Ordering::Relaxed);
                }
            }
            // Zero-allocation fast hit path via `&str` lookup.
            if let Some(bucket) = shard.buckets.get_mut(credential_id) {
                prune_window(bucket, now, window);
                return check_window_slot(bucket, now, window, limit);
            }
            if shard.buckets.len() >= PER_SHARD_AUTH_RATE_CAP {
                // Local shard is still at capacity immediately after sweeping itself;
                // sweeping other shards cannot free capacity here.
                return Some(window.as_secs().max(1));
            }
            let mut hits = VecDeque::new();
            let res = check_window_slot(&mut hits, now, window, limit);
            if hits.is_empty() {
                return res;
            }
            if self.try_reserve_global_bucket() {
                shard.buckets.insert(credential_id.to_owned(), hits);
                return res;
            }
        }

        // Global cap reached on a miss: at most once per 1s cooldown, sweep expired buckets across
        // shards one-by-one (never holding two shard locks at once) before failing closed with 429.
        self.sweep_all_shards(now, window);
        let mut shard = crate::util::lock_or_recover(&self.shards[idx]);
        if let Some(bucket) = shard.buckets.get_mut(credential_id) {
            prune_window(bucket, now, window);
            return check_window_slot(bucket, now, window, limit);
        }
        if shard.buckets.len() >= PER_SHARD_AUTH_RATE_CAP {
            return Some(window.as_secs().max(1));
        }
        let mut hits = VecDeque::new();
        let res = check_window_slot(&mut hits, now, window, limit);
        if hits.is_empty() {
            return res;
        }
        if !self.try_reserve_global_bucket() {
            return Some(window.as_secs().max(1));
        }
        shard.buckets.insert(credential_id.to_owned(), hits);
        res
    }

    fn try_reserve_global_bucket(&self) -> bool {
        use std::sync::atomic::Ordering;
        let mut cur = self.total_buckets.load(Ordering::Relaxed);
        while cur < MAX_AUTH_RATE_BUCKETS {
            match self.total_buckets.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    #[cfg(test)]
    fn total_len(&self) -> usize {
        self.total_buckets
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Clone)]
pub(super) struct Guard {
    pub(super) config: Arc<crate::Config>,
    pub(super) auth: Arc<CachedStore>,
    pub(super) transfer_tickets: Arc<crate::transfer::TransferTicketStore>,
    limits: Arc<ShardedAuthRateLimiter>,
    unauth_limiter: Arc<Mutex<IpRateLimiter>>,
}

impl Guard {
    pub(super) fn new(
        config: Arc<crate::Config>,
        auth: Arc<CachedStore>,
        transfer_tickets: Arc<crate::transfer::TransferTicketStore>,
    ) -> Self {
        Self {
            config,
            auth,
            transfer_tickets,
            limits: Arc::new(ShardedAuthRateLimiter::new()),
            unauth_limiter: Arc::new(Mutex::new(IpRateLimiter::default())),
        }
    }
}

fn prune_window(bucket: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while bucket
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        bucket.pop_front();
    }
}

fn check_window_slot(
    bucket: &mut VecDeque<Instant>,
    now: Instant,
    window: Duration,
    limit: usize,
) -> Option<u64> {
    if bucket.len() >= limit {
        let retry_after = bucket
            .front()
            .map(|oldest| {
                window
                    .as_secs()
                    .saturating_sub(now.saturating_duration_since(*oldest).as_secs())
            })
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

struct IpBucket {
    hits: VecDeque<Instant>,
}

#[derive(Default)]
struct IpRateLimiter {
    buckets: HashMap<std::net::IpAddr, IpBucket>,
}

impl IpRateLimiter {
    fn check(
        &mut self,
        ip: std::net::IpAddr,
        now: Instant,
        window: Duration,
        limit: usize,
    ) -> Option<u64> {
        let key = crate::util::normalize_rate_limit_ip(ip);
        if let Some(bucket) = self.buckets.get_mut(&key) {
            prune_window(&mut bucket.hits, now, window);
            return check_window_slot(&mut bucket.hits, now, window, limit);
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
            return Some(window.as_secs().max(1));
        }
        let mut hits = VecDeque::new();
        let res = check_window_slot(&mut hits, now, window, limit);
        self.buckets.insert(key, IpBucket { hits });
        res
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }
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
    let limit = guard.config.advanced.requests_per_minute.clamp(1, 60) as usize;
    let mut limiter = crate::util::lock_or_recover(&guard.unauth_limiter);
    limiter.check(ip, now, window, limit)
}

fn check_auth_rate_limit(guard: &Guard, credential_id: &str) -> Option<u64> {
    guard.limits.check(
        credential_id,
        Instant::now(),
        Duration::from_secs(60),
        guard.config.advanced.requests_per_minute as usize,
    )
}

fn reject(status: StatusCode, message: &str, retry_after: Option<u64>) -> Response {
    let mut response = (status, axum::Json(json!({"error":message}))).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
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
    let mut host_iter = request.headers().get_all(header::HOST).iter();
    let host = match (host_iter.next(), host_iter.next()) {
        (Some(v), None) => v
            .to_str()
            .ok()
            .filter(|v| !v.contains('@'))
            .and_then(|v| v.parse::<axum::http::uri::Authority>().ok()),
        _ => None,
    };
    if !host
        .as_ref()
        .is_some_and(|h| guard.config.is_allowed_host(h.host()))
    {
        return reject(StatusCode::FORBIDDEN, "Invalid local host", None);
    }
    let ip = client_ip(&request);
    let req_path = request.uri().path();
    let is_transfer_ticket = req_path
        .strip_prefix("/transfer/")
        .is_some_and(|s| !s.is_empty() && !s.contains('/'));
    let is_files_route = req_path == "/files";
    if (is_transfer_ticket || is_files_route)
        && super::transfer::has_forbidden_token_query(request.uri())
    {
        return reject(
            StatusCode::BAD_REQUEST,
            "Credentials must not be passed in URL query parameters",
            None,
        );
    }
    if is_transfer_ticket {
        let ticket = req_path
            .strip_prefix("/transfer/")
            .unwrap_or("")
            .trim_end_matches('/');
        if let Some(rec) = guard.transfer_tickets.get(ticket) {
            let Some(cred_id) = rec.credential_id.as_deref() else {
                return reject(
                    StatusCode::UNAUTHORIZED,
                    "Ticket has no credential binding",
                    None,
                );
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
            let Some(principal) = store.refresh_principal(cred_id) else {
                guard.transfer_tickets.revoke_credential(cred_id);
                if let Some(retry_after) = check_unauth_rate_limit(&guard, ip) {
                    return reject(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Too many transfer requests",
                        Some(retry_after),
                    );
                }
                return reject(
                    StatusCode::UNAUTHORIZED,
                    "Issuing credential has been revoked",
                    None,
                );
            };
            if let Some(retry_after) = check_auth_rate_limit(&guard, cred_id) {
                return reject(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many transfer requests",
                    Some(retry_after),
                );
            }
            request.extensions_mut().insert(rec);
            request.extensions_mut().insert(principal);
            return next.run(request).await;
        }
        if let Some(retry_after) = check_unauth_rate_limit(&guard, ip) {
            return reject(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many transfer requests",
                Some(retry_after),
            );
        }
        return reject(
            StatusCode::NOT_FOUND,
            "Download ticket is invalid or expired",
            None,
        );
    }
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
    let req_max_output_tokens =
        match extract_request_max_output_tokens(request.headers(), request.uri()) {
            Ok(tokens) => tokens,
            Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
        };
    let req_call_limit_ms = match extract_request_call_limit_ms(request.headers(), request.uri()) {
        Ok(limit) => limit,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_context_tokens = match extract_request_context_tokens(request.headers()) {
        Ok(toks) => toks,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_dialect = match extract_request_dialect(request.headers(), request.uri()) {
        Ok(dialect) => dialect,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_prompt_style = match extract_request_prompt_style(request.headers(), request.uri()) {
        Ok(style) => style,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let req_mcp_session_id = match extract_request_mcp_session_id(request.headers()) {
        Ok(sid) => sid,
        Err(msg) => return reject(StatusCode::BAD_REQUEST, msg, None),
    };
    let effective_mode = guard.config.resolve_prompt_mode(req_mode, p.prompt_mode);
    let path = request.uri().path();
    let is_mcp_path = path == "/mcp" || path.starts_with("/mcp/");
    // Prevent HTTP/1.1 clients from reusing stale idle connections over long-haul SSH -R tunnels
    // after multi-minute thinking pauses (never set Connection header on HTTP/2 per RFC 9113).
    let close_h1_mcp = is_mcp_path
        && request.version() == axum::http::Version::HTTP_11
        && effective_mode == crate::config::PromptMode::Remote;
    request.extensions_mut().insert(RequestPromptMode(req_mode));
    request
        .extensions_mut()
        .insert(RequestToolSurface(req_surface));
    request
        .extensions_mut()
        .insert(RequestDefaultCwd(req_default_cwd));
    request
        .extensions_mut()
        .insert(RequestMaxOutputTokens(req_max_output_tokens));
    request
        .extensions_mut()
        .insert(RequestContextTokens(req_context_tokens));
    request
        .extensions_mut()
        .insert(RequestCallLimitMs(req_call_limit_ms));
    request.extensions_mut().insert(RequestDialect(req_dialect));
    request
        .extensions_mut()
        .insert(RequestPromptStyle(req_prompt_style));
    request
        .extensions_mut()
        .insert(RequestMcpSessionId(req_mcp_session_id));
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
    const MIN_COMPRESS_BYTES: usize = 1024;
    const MAX_COMPRESS_BYTES: usize = 32 * 1024 * 1024;
    let content_length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());
    let hint = axum::body::HttpBody::size_hint(response.body());
    let known_bound = content_length.or_else(|| hint.upper().and_then(|u| usize::try_from(u).ok()));
    match known_bound {
        Some(bound) if bound > MIN_COMPRESS_BYTES && bound <= MAX_COMPRESS_BYTES => {}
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
#[path = "middleware_tests.rs"]
mod rate_limit_tests;
