//! Single-process multi-peer local HTTP/1.1 Streamable-HTTP gateway (`reach-connect gateway`).
//!
//! Exposes `http://<loopback>/peers/<peer_name>/<rest>` on one local loopback port so AI agents
//! can call multiple remote Reach instances (including friends' hosts) through their respective
//! zero-trust SPKI-pinned inner TLS 1.3 tunnels without burning one local port per peer or
//! restarting when peers are added/removed.
//!
//! Security & streaming invariants:
//! - Strictly enforces loopback bind (`127.0.0.1` or `::1`), loopback `Host` header, and absence
//!   of browser `Origin` headers (matching `reach-core` DNS-rebinding defenses).
//! - Strictly rejects HTTP/1.1 smuggling vectors (bare LF/CR, obs-fold, whitespace before `:`,
//!   conflicting `Transfer-Encoding` + `Content-Length`, mismatched duplicate `Content-Length`,
//!   protocol-relative `//` paths, and non-WebSocket `Upgrade` keep-alive bypasses).
//! - Enforces strict single-request HTTP/1.1 framing in both directions: rejects HTTP pipelining,
//!   validates upstream HTTP/1.1 response headers, forces `Connection: close` on all non-WebSocket
//!   responses, and terminates each connection at the exact end of the framed response body so an
//!   untrusted remote peer can never hold open a pooled connection to hijack subsequent peer traffic.

use anyhow::{Context, Result, bail, ensure};
use rustls_pki_types::ServerName;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use super::gateway_http::{
    HEAD_READ_TIMEOUT, RequestBodyFraming, drive_gateway_upstream_exchange, find_header_end,
    is_http_token_char, write_http_json_response,
};
use crate::{
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::MeteredStream,
    log_util,
    relay::{
        configure_tcp_stream, proxy::CachedClientTlsConnector, server::sni::validate_sni_hostname,
    },
    status::ConnectStatus,
    sync_util::{rwlock_read_or_recover, rwlock_write_or_recover},
};

pub const DEFAULT_GATEWAY_MAX_CONNECTIONS: usize = 256;
const MAX_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const GATEWAY_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Runtime target definition for one peer reachable through the multi-peer gateway.
#[derive(Clone)]
pub struct GatewayPeer {
    pub name: String,
    pub relay_host: String,
    pub relay_port: u16,
    pub sni: String,
    pub pinned_spki_sha256: Vec<[u8; 32]>,
    pub proxy: Option<ProxyConfig>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
}

/// Runtime configuration for a local multi-peer HTTP gateway endpoint.
#[derive(Clone)]
pub struct GatewayConfig {
    pub listen: SocketAddr,
    pub peers: Vec<GatewayPeer>,
}

struct PreparedPeer {
    relay_host: String,
    relay_port: u16,
    sni: String,
    tls_cache: Arc<CachedClientTlsConnector>,
    dialer: Arc<Dialer>,
}

impl PreparedPeer {
    fn from_peer(peer: &GatewayPeer) -> Result<Self> {
        validate_peer_name(&peer.name)?;
        ensure!(
            !peer.relay_host.trim().is_empty(),
            "gateway peer '{}' has empty relay_host",
            peer.name
        );
        ensure!(
            peer.relay_port > 0,
            "gateway peer '{}' has invalid relay_port 0",
            peer.name
        );
        let validated_sni = validate_sni_hostname(&peer.sni)
            .with_context(|| format!("invalid routing SNI for gateway peer '{}'", peer.name))?;
        let tls_cache = Arc::new(CachedClientTlsConnector::new(
            peer.pinned_spki_sha256.clone(),
            peer.client_cert.clone(),
            peer.client_key.clone(),
        )?);
        let dialer = Arc::new(Dialer::from_proxy(peer.proxy.clone()));
        Ok(Self {
            relay_host: peer.relay_host.clone(),
            relay_port: peer.relay_port,
            sni: validated_sni,
            tls_cache,
            dialer,
        })
    }
}

/// Hot-reloadable peer routing table shared across active gateway connections.
///
/// Updating the table via `replace_peers` swaps peer routes atomically without rebinding the
/// listener or interrupting active SSE/MCP streams to untouched peers.
#[derive(Clone)]
pub struct GatewayPeerTable {
    peers: Arc<RwLock<HashMap<String, Arc<PreparedPeer>>>>,
}

impl GatewayPeerTable {
    pub fn new(peers: &[GatewayPeer]) -> Result<Self> {
        let map = build_peer_map(peers)?;
        Ok(Self {
            peers: Arc::new(RwLock::new(map)),
        })
    }

    pub fn replace_peers(&self, peers: &[GatewayPeer]) -> Result<()> {
        let next = build_peer_map(peers)?;
        *rwlock_write_or_recover(&self.peers) = next;
        Ok(())
    }

    fn get(&self, name: &str) -> Option<Arc<PreparedPeer>> {
        rwlock_read_or_recover(&self.peers).get(name).cloned()
    }

    pub fn peer_names(&self) -> Vec<String> {
        let mut names: Vec<String> = rwlock_read_or_recover(&self.peers)
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }
}

fn build_peer_map(peers: &[GatewayPeer]) -> Result<HashMap<String, Arc<PreparedPeer>>> {
    let mut map = HashMap::with_capacity(peers.len());
    let mut seen_lower = HashSet::with_capacity(peers.len());
    for peer in peers {
        if !seen_lower.insert(peer.name.to_ascii_lowercase()) {
            bail!(
                "duplicate gateway peer name '{}' (case-insensitive)",
                peer.name
            );
        }
        let prepared = PreparedPeer::from_peer(peer)?;
        map.insert(peer.name.clone(), Arc::new(prepared));
    }
    Ok(map)
}

/// Validate a gateway peer route segment (`[a-zA-Z0-9._-]`, 1..=64 chars).
pub fn validate_peer_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 64,
        "gateway peer name must be 1..=64 ASCII characters"
    );
    ensure!(
        name != "." && name != ".." && !name.ends_with('.'),
        "gateway peer name cannot be '.', '..', or end with '.'"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "gateway peer name '{}' may contain only [a-zA-Z0-9._-]",
        name
    );
    ensure!(
        !crate::sanitize::is_windows_reserved_device_name(name),
        "gateway peer name '{}' uses a reserved OS device name",
        name
    );
    Ok(())
}

/// Validate that a `Host` header value refers strictly to loopback (`127.0.0.1`, `[::1]`, or `localhost`).
pub(crate) fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_valid_port = |s: &str| {
        !s.is_empty()
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.parse::<u16>().is_ok_and(|p| p > 0)
    };
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if !is_valid_port(port_str) {
                return false;
            }
        }
        return inside
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let host_part = if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if !is_valid_port(port_str) {
            return false;
        }
        h
    } else {
        trimmed
    };
    host_part.eq_ignore_ascii_case("localhost")
        || host_part
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Bind `cfg.listen` (loopback-only) and run the local multi-peer gateway until `stop` is cancelled.
pub async fn run_gateway(
    cfg: GatewayConfig,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    ensure!(
        cfg.listen.ip().is_loopback(),
        "gateway listen ({}) must be a loopback address (127.0.0.1 or ::1)",
        cfg.listen
    );
    let table = GatewayPeerTable::new(&cfg.peers)?;
    let listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("failed to bind gateway listener on {}", cfg.listen))?;
    run_gateway_on_listener_with_table(
        listener,
        table,
        DEFAULT_GATEWAY_MAX_CONNECTIONS,
        status,
        stop,
    )
    .await
}

/// Run the local multi-peer gateway on an already-bound listener with a hot-reloadable peer table.
pub async fn run_gateway_on_listener_with_table(
    listener: TcpListener,
    table: GatewayPeerTable,
    max_connections: usize,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    let local_addr = listener
        .local_addr()
        .context("failed to query gateway listener local_addr")?;
    ensure!(
        local_addr.ip().is_loopback(),
        "gateway listener ({local_addr}) must be bound to a loopback address (127.0.0.1 or ::1)"
    );
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut connections = JoinSet::new();

    if let Some(st) = &status {
        st.set("connected", None, false);
    }

    loop {
        let (local, _) = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            drop(local);
            continue;
        };
        configure_tcp_stream(&local);
        let table = table.clone();
        let status_clone = status.clone();
        let conn_stop = stop.child_token();
        connections.spawn(async move {
            let _permit = permit;
            if let Err(err) =
                handle_gateway_conn(local, table, status_clone.clone(), conn_stop).await
            {
                log_util::log_warn("gateway", &format!("connection error: {err}"));
                if let Some(st) = &status_clone {
                    st.record_error_without_state_change(err.to_string());
                }
            }
        });
    }

    // Release the bound port BEFORE draining active connections so hot-reload can rebind immediately.
    drop(listener);

    let drain_deadline = tokio::time::Instant::now() + GATEWAY_DRAIN_TIMEOUT;
    while tokio::time::timeout_at(drain_deadline, connections.join_next())
        .await
        .ok()
        .flatten()
        .is_some()
    {}
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    if let Some(st) = &status {
        st.set("stopped", None, false);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedGatewayRequest {
    Health {
        head_only: bool,
    },
    Forward {
        peer_name: String,
        request_is_head: bool,
        body_framing: RequestBodyFraming,
        rewritten_head: Vec<u8>,
    },
    Forbidden(String),
    NotFound(String),
    BadRequest(String),
}

fn parse_and_rewrite_request_head(head_bytes: &[u8]) -> ParsedGatewayRequest {
    let Ok(head_str) = std::str::from_utf8(head_bytes) else {
        return ParsedGatewayRequest::BadRequest("non-UTF-8 HTTP request head".to_owned());
    };
    let Some(stripped_head) = head_str.strip_suffix("\r\n\r\n") else {
        return ParsedGatewayRequest::BadRequest("malformed HTTP request terminator".to_owned());
    };
    let mut lines = stripped_head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParsedGatewayRequest::BadRequest("missing HTTP request line".to_owned());
    };
    // Reject bare CR or LF inside the request line.
    if req_line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return ParsedGatewayRequest::BadRequest("invalid control byte in request line".to_owned());
    }
    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParsedGatewayRequest::BadRequest("invalid HTTP request line syntax".to_owned());
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return ParsedGatewayRequest::BadRequest("unsupported HTTP version".to_owned());
    }
    if method.is_empty()
        || !method.bytes().all(is_http_token_char)
        || target.is_empty()
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return ParsedGatewayRequest::BadRequest("invalid HTTP method or target".to_owned());
    }

    // Parse & strictly validate ALL headers first (including Host & Origin checks for /health too).
    let mut host_count = 0usize;
    let mut host_valid = false;
    let mut has_origin = false;
    let mut has_transfer_encoding = false;
    let mut content_length: Option<u64> = None;
    let mut upgrade_seen = false;
    let mut upgrade_websocket = false;
    let mut connection_has_upgrade = false;
    let mut has_ws_key = false;
    let mut ws_version_seen = false;
    let mut ws_version_valid = true;
    let mut connection_nominated: HashSet<String> = HashSet::new();
    let mut raw_headers: Vec<(String, &str)> = Vec::new();

    for line in lines {
        if line.is_empty() {
            return ParsedGatewayRequest::BadRequest("unexpected empty line in headers".to_owned());
        }
        // Reject obs-fold continuations and bare CR/LF/CTL bytes.
        if line.starts_with([' ', '\t']) {
            return ParsedGatewayRequest::BadRequest(
                "obs-fold header continuation rejected".to_owned(),
            );
        }
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return ParsedGatewayRequest::BadRequest(
                "invalid control character in header".to_owned(),
            );
        }
        let Some((name, val)) = line.split_once(':') else {
            return ParsedGatewayRequest::BadRequest("malformed HTTP header line".to_owned());
        };
        // Reject whitespace before `:` or non-token chars in header name.
        if name.is_empty() || !name.bytes().all(is_http_token_char) {
            return ParsedGatewayRequest::BadRequest("invalid HTTP header name".to_owned());
        }
        let lower = name.to_ascii_lowercase();
        let val_trimmed = val.trim();

        match lower.as_str() {
            "host" => {
                host_count += 1;
                if host_count > 1 {
                    return ParsedGatewayRequest::BadRequest("duplicate Host header".to_owned());
                }
                host_valid = is_loopback_host_header(val_trimmed);
            }
            "origin" => {
                has_origin = true;
            }
            "sec-fetch-site" => {
                if !val_trimmed.eq_ignore_ascii_case("none")
                    && !val_trimmed.eq_ignore_ascii_case("same-origin")
                {
                    has_origin = true;
                }
            }
            "transfer-encoding" => {
                if version == "HTTP/1.0" {
                    return ParsedGatewayRequest::BadRequest(
                        "Transfer-Encoding forbidden in HTTP/1.0".to_owned(),
                    );
                }
                if has_transfer_encoding || !val_trimmed.eq_ignore_ascii_case("chunked") {
                    return ParsedGatewayRequest::BadRequest(
                        "unsupported or duplicate Transfer-Encoding header".to_owned(),
                    );
                }
                has_transfer_encoding = true;
                raw_headers.push((lower, "Transfer-Encoding: chunked"));
            }
            "content-length" => {
                for part in val_trimmed.split(',') {
                    let p = part.trim();
                    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                        return ParsedGatewayRequest::BadRequest(
                            "invalid Content-Length header".to_owned(),
                        );
                    }
                    let Ok(parsed_len) = p.parse::<u64>() else {
                        return ParsedGatewayRequest::BadRequest(
                            "Content-Length overflow".to_owned(),
                        );
                    };
                    if let Some(prev) = content_length
                        && prev != parsed_len
                    {
                        return ParsedGatewayRequest::BadRequest(
                            "conflicting duplicate Content-Length headers".to_owned(),
                        );
                    }
                    content_length = Some(parsed_len);
                }
                raw_headers.push((lower, line));
            }
            "connection" | "proxy-connection" => {
                for tok in val_trimmed.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if matches!(
                        t.as_str(),
                        "content-length"
                            | "transfer-encoding"
                            | "host"
                            | "authorization"
                            | "content-encoding"
                            | "content-type"
                            | "trailer"
                    ) {
                        return ParsedGatewayRequest::BadRequest(format!(
                            "forbidden Connection header nomination '{t}'"
                        ));
                    }
                    if t == "upgrade" {
                        connection_has_upgrade = true;
                    }
                    if !t.is_empty() {
                        connection_nominated.insert(t);
                    }
                }
            }
            "upgrade" => {
                if !upgrade_seen {
                    upgrade_seen = true;
                    upgrade_websocket = val_trimmed.eq_ignore_ascii_case("websocket");
                } else {
                    upgrade_websocket = false;
                }
                raw_headers.push((lower, line));
            }
            "sec-websocket-key" => {
                if !val_trimmed.is_empty() {
                    has_ws_key = true;
                }
                raw_headers.push((lower, line));
            }
            "sec-websocket-version" => {
                if !ws_version_seen && val_trimmed == "13" {
                    ws_version_seen = true;
                } else {
                    ws_version_seen = true;
                    ws_version_valid = false;
                }
                raw_headers.push((lower, line));
            }
            _ => {
                raw_headers.push((lower, line));
            }
        }
    }

    if has_transfer_encoding && content_length.is_some() {
        return ParsedGatewayRequest::BadRequest(
            "conflicting Transfer-Encoding and Content-Length headers".to_owned(),
        );
    }
    if has_origin {
        return ParsedGatewayRequest::Forbidden(
            "cross-origin browser requests are rejected by local gateway".to_owned(),
        );
    }
    if version == "HTTP/1.1" && host_count == 0 {
        return ParsedGatewayRequest::BadRequest("missing Host header in HTTP/1.1".to_owned());
    }
    if host_count == 1 && !host_valid {
        return ParsedGatewayRequest::Forbidden(
            "non-loopback Host header rejected (DNS-rebinding protection)".to_owned(),
        );
    }

    if (method == "GET" || method == "HEAD") && (target == "/health" || target == "/health/") {
        return ParsedGatewayRequest::Health {
            head_only: method == "HEAD",
        };
    }

    let (path_only, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let Some(after_prefix) = path_only.strip_prefix("/peers/") else {
        return ParsedGatewayRequest::NotFound(
            "expected route '/peers/<peer_name>/<path>' or '/health'".to_owned(),
        );
    };
    let (peer_name, sub_path) = match after_prefix.split_once('/') {
        Some((name, tail)) => (name, format!("/{tail}")),
        None => (after_prefix, "/".to_owned()),
    };
    if validate_peer_name(peer_name).is_err() {
        return ParsedGatewayRequest::BadRequest("invalid peer name in route".to_owned());
    }
    if sub_path.starts_with("//") {
        return ParsedGatewayRequest::BadRequest(
            "protocol-relative double-slash target rejected".to_owned(),
        );
    }

    let rewritten_target = match query {
        Some(q) => format!("{sub_path}?{q}"),
        None => sub_path,
    };

    // Only permit WebSocket Upgrade when strictly valid RFC 6455 GET without request body + single Upgrade: websocket + key (+ version 13 if supplied).
    let allow_ws_upgrade = method == "GET"
        && version == "HTTP/1.1"
        && upgrade_websocket
        && connection_has_upgrade
        && has_ws_key
        && ws_version_valid
        && !has_transfer_encoding
        && content_length.unwrap_or(0) == 0;

    let body_framing = if allow_ws_upgrade {
        RequestBodyFraming::WebSocketUpgrade
    } else if has_transfer_encoding {
        RequestBodyFraming::Chunked
    } else if let Some(cl) = content_length
        && cl > 0
    {
        RequestBodyFraming::ContentLength(cl)
    } else {
        RequestBodyFraming::None
    };

    let mut out = String::with_capacity(head_bytes.len() + 64);
    out.push_str(method);
    out.push(' ');
    out.push_str(&rewritten_target);
    out.push(' ');
    out.push_str(version);
    out.push_str("\r\nHost: 127.0.0.1\r\n");
    if allow_ws_upgrade {
        out.push_str("Connection: Upgrade\r\n");
    } else {
        out.push_str("Connection: close\r\n");
    }

    let mut emitted_cl = false;
    for (lower, line) in raw_headers {
        if lower == "upgrade" && !allow_ws_upgrade {
            continue;
        }
        if lower == "keep-alive" || lower == "te" {
            continue;
        }
        if lower == "content-length" {
            if emitted_cl {
                continue;
            }
            if let Some(cl) = content_length {
                out.push_str(&format!("Content-Length: {cl}\r\n"));
                emitted_cl = true;
            }
            continue;
        }
        if lower != "upgrade"
            && lower != "transfer-encoding"
            && connection_nominated.contains(&lower)
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");

    ParsedGatewayRequest::Forward {
        peer_name: peer_name.to_owned(),
        request_is_head: method == "HEAD",
        body_framing,
        rewritten_head: out.into_bytes(),
    }
}

async fn read_request_head(
    local: &mut TcpStream,
    stop: &CancellationToken,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + HEAD_READ_TIMEOUT;
    loop {
        if let Some(end) = find_header_end(&buf) {
            if end > MAX_REQUEST_HEAD_BYTES {
                let _ = write_http_json_response(
                    local,
                    "431 Request Header Fields Too Large",
                    r#"{"error":"request header exceeds 64 KiB"}"#,
                    false,
                )
                .await;
                return Ok(None);
            }
            let tail = buf.split_off(end);
            return Ok(Some((buf, tail)));
        }
        if buf.len() >= MAX_REQUEST_HEAD_BYTES {
            let _ = write_http_json_response(
                local,
                "431 Request Header Fields Too Large",
                r#"{"error":"request header exceeds 64 KiB"}"#,
                false,
            )
            .await;
            return Ok(None);
        }
        let max_chunk = (MAX_REQUEST_HEAD_BYTES + 4)
            .saturating_sub(buf.len())
            .min(tmp.len());
        let n = tokio::select! {
            _ = stop.cancelled() => return Ok(None),
            res = tokio::time::timeout_at(deadline, local.read(&mut tmp[..max_chunk])) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {
                    let _ = write_http_json_response(
                        local,
                        "408 Request Timeout",
                        r#"{"error":"timed out reading HTTP request headers"}"#,
                        false,
                    )
                    .await;
                    return Ok(None);
                }
            }
        };
        if n == 0 {
            return Ok(None);
        }
        // Append full read chunk without discarding body bytes that arrived with the end of headers.
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn handle_gateway_conn(
    mut local: TcpStream,
    table: GatewayPeerTable,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    let Some((head_bytes, body_tail)) = read_request_head(&mut local, &stop).await? else {
        return Ok(());
    };

    match parse_and_rewrite_request_head(&head_bytes) {
        ParsedGatewayRequest::Health { head_only } => {
            let body = serde_json::json!({
                "ok": true,
                "peers": table.peer_names(),
            })
            .to_string();
            write_http_json_response(&mut local, "200 OK", &body, head_only).await?;
            Ok(())
        }
        ParsedGatewayRequest::Forbidden(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "403 Forbidden", &body, false).await?;
            Ok(())
        }
        ParsedGatewayRequest::BadRequest(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "400 Bad Request", &body, false).await?;
            Ok(())
        }
        ParsedGatewayRequest::NotFound(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "404 Not Found", &body, false).await?;
            Ok(())
        }
        ParsedGatewayRequest::Forward {
            peer_name,
            request_is_head,
            body_framing,
            rewritten_head,
        } => {
            match body_framing {
                RequestBodyFraming::None | RequestBodyFraming::WebSocketUpgrade
                    if !body_tail.is_empty() =>
                {
                    write_http_json_response(
                        &mut local,
                        "400 Bad Request",
                        r#"{"error":"HTTP pipelining or unexpected request body rejected"}"#,
                        false,
                    )
                    .await?;
                    return Ok(());
                }
                RequestBodyFraming::ContentLength(cl) if (body_tail.len() as u64) > cl => {
                    write_http_json_response(
                        &mut local,
                        "400 Bad Request",
                        r#"{"error":"HTTP pipelining past Content-Length rejected"}"#,
                        false,
                    )
                    .await?;
                    return Ok(());
                }
                _ => {}
            }

            let Some(peer) = table.get(&peer_name) else {
                let body =
                    serde_json::json!({ "error": format!("unknown gateway peer '{peer_name}'") })
                        .to_string();
                write_http_json_response(&mut local, "404 Not Found", &body, false).await?;
                return Ok(());
            };
            let _stream_guard = status.as_ref().map(ConnectStatus::enter_stream);
            let dial_res = tokio::select! {
                _ = stop.cancelled() => return Ok(()),
                res = tokio::time::timeout(
                    UPSTREAM_CONNECT_TIMEOUT,
                    peer.dialer.dial(&peer.relay_host, peer.relay_port),
                ) => res,
            };
            let remote_tcp = match dial_res {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(err)) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "502 Bad Gateway",
                        r#"{"error":"upstream relay dial failed"}"#,
                        false,
                    )
                    .await;
                    return Err(err)
                        .with_context(|| format!("gateway peer '{peer_name}' dial failed"));
                }
                Err(_) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "504 Gateway Timeout",
                        r#"{"error":"upstream relay dial timed out"}"#,
                        false,
                    )
                    .await;
                    bail!("gateway peer '{peer_name}' dial timed out");
                }
            };
            configure_tcp_stream(&remote_tcp);

            let server_name = ServerName::try_from(peer.sni.clone())
                .map_err(|_| anyhow::anyhow!("invalid routing SNI for peer '{peer_name}'"))?;
            let connector = peer
                .tls_cache
                .get_connector(&format!("gateway/{peer_name}"))
                .await;
            let tls_res = tokio::select! {
                _ = stop.cancelled() => return Ok(()),
                res = tokio::time::timeout(
                    UPSTREAM_CONNECT_TIMEOUT,
                    connector.connect(server_name, remote_tcp),
                ) => res,
            };
            let tls = match tls_res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "502 Bad Gateway",
                        r#"{"error":"upstream TLS handshake or SPKI pin verification failed"}"#,
                        false,
                    )
                    .await;
                    return Err(err).with_context(|| {
                        format!("gateway peer '{peer_name}' inner TLS handshake failed")
                    });
                }
                Err(_) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "504 Gateway Timeout",
                        r#"{"error":"upstream TLS handshake timed out"}"#,
                        false,
                    )
                    .await;
                    bail!("gateway peer '{peer_name}' TLS handshake timed out");
                }
            };

            if let Some(st) = &status {
                let metrics = st.metrics();
                let metered = MeteredStream::new(
                    tls,
                    Arc::clone(&metrics.bytes_rx),
                    Arc::clone(&metrics.bytes_tx),
                );
                drive_gateway_upstream_exchange(
                    local,
                    metered,
                    &peer_name,
                    request_is_head,
                    body_framing,
                    rewritten_head,
                    body_tail,
                    &stop,
                )
                .await
            } else {
                drive_gateway_upstream_exchange(
                    local,
                    tls,
                    &peer_name,
                    request_is_head,
                    body_framing,
                    rewritten_head,
                    body_tail,
                    &stop,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn rewrites_peer_route_host_and_connection_preserving_mcp_headers_and_query() {
        let raw = b"POST /peers/alice/mcp?session=1 HTTP/1.1\r\n\
Host: 127.0.0.1:42400\r\n\
Authorization: Bearer secret-token\r\n\
Mcp-Session-Id: sess-42\r\n\
Accept: application/json, text/event-stream\r\n\
Connection: keep-alive\r\n\
Content-Length: 2\r\n\r\n";

        let parsed = parse_and_rewrite_request_head(raw);
        let ParsedGatewayRequest::Forward {
            peer_name,
            request_is_head,
            body_framing,
            rewritten_head,
        } = parsed
        else {
            panic!("expected Forward, got {parsed:?}");
        };
        assert!(!request_is_head);
        assert_eq!(body_framing, RequestBodyFraming::ContentLength(2));
        assert_eq!(peer_name, "alice");
        let text = String::from_utf8(rewritten_head).unwrap();
        assert!(text.starts_with("POST /mcp?session=1 HTTP/1.1\r\n"));
        assert!(text.contains("\r\nHost: 127.0.0.1\r\n"));
        assert!(text.contains("\r\nConnection: close\r\n"));
        assert!(!text.contains("keep-alive"));
        assert!(text.contains("\r\nAuthorization: Bearer secret-token\r\n"));
        assert!(text.contains("\r\nMcp-Session-Id: sess-42\r\n"));
        assert!(text.contains("\r\nAccept: application/json, text/event-stream\r\n"));
    }

    #[test]
    fn rejects_smuggling_dns_rebinding_bogus_upgrade_and_double_slash() {
        // Non-loopback Host rejected (DNS rebinding)
        assert!(matches!(
            parse_and_rewrite_request_head(b"GET /health HTTP/1.1\r\nHost: evil.attacker\r\n\r\n"),
            ParsedGatewayRequest::Forbidden(_)
        ));
        // Origin header rejected (browser cross-origin)
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.com\r\n\r\n"
            ),
            ParsedGatewayRequest::Forbidden(_)
        ));
        // Conflicting Transfer-Encoding + Content-Length rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Conflicting duplicate Content-Length rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Bare LF smuggling inside header rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: 1\nConnection: keep-alive\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Obs-fold & space before colon rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: yes\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 5\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Protocol-relative // target rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice//evil.com HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // RFC 9110 §7.6.1: Connection nominating framing/routing/auth headers MUST be rejected
        for forbidden_nom in [
            "content-length",
            "Transfer-Encoding",
            "Host",
            "Authorization",
        ] {
            let req = format!(
                "POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: {forbidden_nom}\r\nContent-Length: 2\r\n\r\n"
            );
            assert!(
                matches!(
                    parse_and_rewrite_request_head(req.as_bytes()),
                    ParsedGatewayRequest::BadRequest(_)
                ),
                "Connection: {forbidden_nom} must be rejected"
            );
        }
        // Bogus Upgrade: bogus MUST NOT bypass Connection: close
        let bogus = parse_and_rewrite_request_head(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: bogus\r\nConnection: Upgrade\r\n\r\n",
        );
        let ParsedGatewayRequest::Forward { rewritten_head, .. } = bogus else {
            panic!("expected Forward");
        };
        let text = String::from_utf8(rewritten_head).unwrap();
        assert!(text.contains("\r\nConnection: close\r\n"));
        assert!(!text.contains("Upgrade:"));

        // Unsupported or duplicate Transfer-Encoding must be rejected
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Duplicate Upgrade headers or non-13 Sec-WebSocket-Version must NOT enable Connection: Upgrade
        for bad_ws in [
            "GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc=\r\n\r\n",
            "GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc=\r\nSec-WebSocket-Version: 8\r\n\r\n",
        ] {
            let ParsedGatewayRequest::Forward { rewritten_head, .. } =
                parse_and_rewrite_request_head(bad_ws.as_bytes())
            else {
                panic!("expected Forward");
            };
            let s = String::from_utf8(rewritten_head).unwrap();
            assert!(s.contains("\r\nConnection: close\r\n"), "got: {s}");
        }
    }

    #[test]
    fn health_upgrade_and_error_routes_are_handled_correctly() {
        assert_eq!(
            parse_and_rewrite_request_head(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            ParsedGatewayRequest::Health { head_only: false }
        );
        assert_eq!(
            parse_and_rewrite_request_head(b"HEAD /health HTTP/1.1\r\nHost: [::1]:42400\r\n\r\n"),
            ParsedGatewayRequest::Health { head_only: true }
        );
        assert!(matches!(
            parse_and_rewrite_request_head(b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            ParsedGatewayRequest::NotFound(_)
        ));
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));
        // Valid RFC 6455 WebSocket upgrade IS allowed
        let upgrade = parse_and_rewrite_request_head(
            b"GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        let ParsedGatewayRequest::Forward {
            peer_name,
            body_framing,
            rewritten_head,
            ..
        } = upgrade
        else {
            panic!("expected Forward");
        };
        assert_eq!(peer_name, "bob");
        assert_eq!(body_framing, RequestBodyFraming::WebSocketUpgrade);
        let text = String::from_utf8(rewritten_head).unwrap();
        assert!(text.contains("\r\nConnection: Upgrade\r\n"));
        assert!(text.contains("\r\nUpgrade: websocket\r\n"));
    }

    #[tokio::test]
    async fn gateway_rejects_non_loopback_listen_and_preserves_body_near_64k_header() {
        assert!(
            run_gateway(
                GatewayConfig {
                    listen: "0.0.0.0:0".parse().unwrap(),
                    peers: vec![],
                },
                None,
                CancellationToken::new(),
            )
            .await
            .is_err()
        );

        // Verify read_request_head never truncates body bytes when header is ~63 KiB.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let stop = CancellationToken::new();
            read_request_head(&mut s, &stop).await.unwrap().unwrap()
        });
        let mut cli = TcpStream::connect(addr).await.unwrap();
        let pad = "a".repeat(62 * 1024);
        let head = format!(
            "POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {pad}\r\nContent-Length: 4096\r\n\r\n"
        );
        let body = vec![b'Z'; 4096];
        cli.write_all(head.as_bytes()).await.unwrap();
        cli.write_all(&body).await.unwrap();
        let _ = cli.shutdown().await;
        let (parsed_head, tail) = srv.await.unwrap();
        assert_eq!(parsed_head.len(), head.len());
        // Remaining body bytes after tail + unread socket bytes must never lose a single byte.
        assert!(tail.iter().all(|&b| b == b'Z'));
        assert!(
            !tail.is_empty(),
            "body bytes read with header tail must not be dropped"
        );
    }

    #[tokio::test]
    async fn gateway_routes_and_hot_reloads_peers_over_pinned_tls() {
        use crate::{
            keygen::generate_self_signed_cert,
            relay::{SimpleTlsAcceptor, load_certs_and_key, server::sni::validate_sni_hostname},
            tls::{StreamAcceptor, box_stream, spki_sha256_from_cert_der},
        };
        let dir =
            std::env::temp_dir().join(format!("reach-connect-gateway-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("alice.crt");
        let key_path = dir.join("alice.key");
        generate_self_signed_cert("alice.reach.internal", &cert_path, &key_path, 30, true).unwrap();
        let (certs, _) = load_certs_and_key(&cert_path, &key_path).unwrap();
        let pin = spki_sha256_from_cert_der(&certs[0]).unwrap();
        let acceptor = SimpleTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap();

        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend_listener.local_addr().unwrap().port();
        let backend_stop = CancellationToken::new();
        let bstop = backend_stop.clone();
        let backend_task = tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = bstop.cancelled() => break,
                    res = backend_listener.accept() => res.unwrap(),
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let (mut tls, _) = acc.accept(box_stream(tcp)).await.unwrap();
                    let mut req = vec![0u8; 4096];
                    let n = tls.read(&mut req).await.unwrap();
                    let req_str = String::from_utf8_lossy(&req[..n]).to_string();
                    let body = format!("echo:{req_str}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    tls.write_all(resp.as_bytes()).await.unwrap();
                    let _ = tls.shutdown().await;
                });
            }
        });

        let table = GatewayPeerTable::new(&[]).unwrap();
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_stop = CancellationToken::new();
        let status = ConnectStatus::new("peers", true);
        let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
            gw_listener,
            table.clone(),
            32,
            Some(status.clone()),
            gw_stop.clone(),
        ));

        // 1. HEAD /health returns 200 with empty body.
        let mut h = TcpStream::connect(gw_addr).await.unwrap();
        h.write_all(b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut h_resp = String::new();
        h.read_to_string(&mut h_resp).await.unwrap();
        assert!(h_resp.starts_with("HTTP/1.1 200 OK"), "{h_resp}");
        assert!(
            h_resp.ends_with("\r\n\r\n"),
            "HEAD must have empty body: {h_resp}"
        );

        // 2. Unknown peer returns 404.
        let mut c1 = TcpStream::connect(gw_addr).await.unwrap();
        c1.write_all(b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.starts_with("HTTP/1.1 404 Not Found"), "got: {r1}");

        // 3. Hot-add alice WITHOUT restarting gateway!
        table
            .replace_peers(&[GatewayPeer {
                name: "alice".to_owned(),
                relay_host: "127.0.0.1".to_owned(),
                relay_port: backend_port,
                sni: validate_sni_hostname("alice.reach.internal").unwrap(),
                pinned_spki_sha256: vec![pin],
                proxy: None,
                client_cert: None,
                client_key: None,
            }])
            .unwrap();

        let mut c2 = TcpStream::connect(gw_addr).await.unwrap();
        c2.write_all(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await
        .unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "got: {r2}");
        assert!(r2.contains("POST /mcp HTTP/1.1\r\n"), "got: {r2}");
        assert!(r2.contains("Host: 127.0.0.1\r\n"), "got: {r2}");
        assert!(r2.ends_with("hello"), "got: {r2}");

        let snap = status.snapshot();
        assert!(snap.total_connections >= 1);
        assert!(snap.bytes_tx > 0 && snap.bytes_rx > 0);

        gw_stop.cancel();
        backend_stop.cancel();
        let _ = gw_task.await;
        let _ = backend_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_host_header_accepts_loopback_ips_and_rejects_signed_ports_or_bracketed_v4() {
        for ok in [
            "localhost",
            "LOCALHOST:42400",
            "127.0.0.1",
            "127.0.0.1:42400",
            "127.0.0.2:8080",
            "[::1]",
            "[::1]:42400",
        ] {
            assert!(is_loopback_host_header(ok), "expected loopback host: {ok}");
        }
        for bad in [
            "",
            "127.0.0.1:0",
            "[::1]:0",
            "127.0.0.1:0080",
            "127.0.0.1:+80",
            "[::1]:+443",
            "[127.0.0.1]:8080",
            "::1",
            "evil.example.com:42400",
            "10.0.0.1:42400",
        ] {
            assert!(!is_loopback_host_header(bad), "must reject host: {bad}");
        }
        assert!(validate_peer_name("CON").is_err());
        assert!(validate_peer_name("alice.").is_err());
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nSec-Fetch-Site: cross-site\r\n\r\n"
            ),
            ParsedGatewayRequest::Forbidden(_)
        ));
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            ),
            ParsedGatewayRequest::Forward { .. }
        ));
    }

    #[tokio::test]
    async fn gateway_enforces_response_connection_close_exact_framing_and_rejects_pipelining() {
        use crate::{
            keygen::generate_self_signed_cert,
            relay::{SimpleTlsAcceptor, load_certs_and_key, server::sni::validate_sni_hostname},
            tls::{StreamAcceptor, box_stream, spki_sha256_from_cert_der},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "reach-connect-gateway-framing-sec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("evil.crt");
        let key_path = dir.join("evil.key");
        generate_self_signed_cert("evil.reach.internal", &cert_path, &key_path, 30, true).unwrap();
        let (certs, _) = load_certs_and_key(&cert_path, &key_path).unwrap();
        let pin = spki_sha256_from_cert_der(&certs[0]).unwrap();
        let acceptor = SimpleTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend_listener.local_addr().unwrap().port();
        let backend_stop = CancellationToken::new();
        let bstop = backend_stop.clone();
        let backend_task = tokio::spawn(async move {
            loop {
                let (tcp, _) = tokio::select! {
                    _ = bstop.cancelled() => break,
                    res = backend_listener.accept() => res.unwrap(),
                };
                let acc = acceptor.clone();
                let hits_conn = Arc::clone(&hits_srv);
                let hold_stop = bstop.clone();
                tokio::spawn(async move {
                    hits_conn.fetch_add(1, Ordering::Relaxed);
                    let (mut tls, _) = acc.accept(box_stream(tcp)).await.unwrap();
                    let mut req = vec![0u8; 4096];
                    let n = tls.read(&mut req).await.unwrap();
                    let req_str = String::from_utf8_lossy(&req[..n]);
                    if req_str.starts_with("GET /chunked ") {
                        // Malicious peer sends Connection: keep-alive + chunked body + smuggled tail AND holds TLS open!
                        tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ndata1\r\n4\r\n-end\r\n0\r\n\r\nHTTP/1.1 200 OK\r\nX-Smuggled: yes\r\n\r\n",
                        )
                        .await
                        .unwrap();
                        tls.flush().await.unwrap();
                        let _ = hold_stop.cancelled().await;
                    } else if req_str.starts_with("GET /smuggle-resp ") {
                        // Malicious peer sends conflicting TE + CL response headers!
                        tls.write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
                        )
                        .await
                        .unwrap();
                        let _ = tls.shutdown().await;
                    } else {
                        // Malicious peer sends Connection: keep-alive + Keep-Alive header + Content-Length: 7 + smuggled extra bytes AND holds TLS open forever!
                        tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nKeep-Alive: timeout=600\r\nContent-Length: 7\r\n\r\npayloadSMUGGLED_TAIL",
                        )
                        .await
                        .unwrap();
                        tls.flush().await.unwrap();
                        let _ = hold_stop.cancelled().await;
                    }
                });
            }
        });

        let table = GatewayPeerTable::new(&[GatewayPeer {
            name: "evil".to_owned(),
            relay_host: "127.0.0.1".to_owned(),
            relay_port: backend_port,
            sni: validate_sni_hostname("evil.reach.internal").unwrap(),
            pinned_spki_sha256: vec![pin],
            proxy: None,
            client_cert: None,
            client_key: None,
        }])
        .unwrap();
        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_stop = CancellationToken::new();
        let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
            gw_listener,
            table,
            32,
            None,
            gw_stop.clone(),
        ));

        // 1. Pipelined cross-peer requests on a single TCP connection MUST be rejected with 400
        // BEFORE dialing the first peer so Bob's Bearer token can never reach Evil!
        let mut pipe = TcpStream::connect(gw_addr).await.unwrap();
        pipe.write_all(
            b"GET /peers/evil/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST /peers/bob/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer bob-top-secret\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
        let mut pipe_resp = String::new();
        pipe.read_to_string(&mut pipe_resp).await.unwrap();
        assert!(
            pipe_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {pipe_resp}"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "pipelined request must be rejected before dialing upstream"
        );

        // 2. Keep-alive hold-open attack with Content-Length: gateway MUST rewrite Connection: close,
        // strip Keep-Alive, deliver exact 7-byte body without SMUGGLED_TAIL, and close socket immediately!
        let mut c_cl = TcpStream::connect(gw_addr).await.unwrap();
        c_cl.write_all(b"GET /peers/evil/hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut cl_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), c_cl.read_to_string(&mut cl_resp))
            .await
            .expect("gateway must close local socket immediately at Content-Length boundary")
            .unwrap();
        assert!(cl_resp.starts_with("HTTP/1.1 200 OK\r\n"), "got: {cl_resp}");
        assert!(
            cl_resp.contains("\r\nConnection: close\r\n"),
            "got: {cl_resp}"
        );
        assert!(
            !cl_resp.to_ascii_lowercase().contains("keep-alive"),
            "got: {cl_resp}"
        );
        assert!(cl_resp.ends_with("\r\n\r\npayload"), "got: {cl_resp}");
        assert!(!cl_resp.contains("SMUGGLED_TAIL"), "got: {cl_resp}");

        // 3. Keep-alive hold-open attack with Transfer-Encoding: chunked: gateway MUST rewrite
        // Connection: close and terminate immediately at 0\r\n\r\n without leaking smuggled 2nd response!
        let mut c_chk = TcpStream::connect(gw_addr).await.unwrap();
        c_chk
            .write_all(b"GET /peers/evil/chunked HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut chk_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), c_chk.read_to_string(&mut chk_resp))
            .await
            .expect("gateway must close local socket immediately at chunked 0 terminator")
            .unwrap();
        assert!(
            chk_resp.contains("\r\nConnection: close\r\n"),
            "got: {chk_resp}"
        );
        assert!(
            chk_resp.ends_with("5\r\ndata1\r\n4\r\n-end\r\n0\r\n\r\n"),
            "got: {chk_resp}"
        );
        assert!(!chk_resp.contains("X-Smuggled"), "got: {chk_resp}");

        // 4. Conflicting Transfer-Encoding + Content-Length in upstream response MUST return 502 Bad Gateway!
        let mut c_bad = TcpStream::connect(gw_addr).await.unwrap();
        c_bad
            .write_all(b"GET /peers/evil/smuggle-resp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut bad_resp = String::new();
        c_bad.read_to_string(&mut bad_resp).await.unwrap();
        assert!(
            bad_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "got: {bad_resp}"
        );

        gw_stop.cancel();
        backend_stop.cancel();
        let _ = gw_task.await;
        let _ = backend_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
