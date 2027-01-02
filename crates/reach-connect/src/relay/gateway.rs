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
use serde::Serialize;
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

use super::fleet::{FleetConfig, FleetHttpRequest, FleetRuntime, handle_fleet_request};
use super::gateway_auth::{BrokerToken, GatewayAuth, NodePolicy, load_peer_broker_token};
use super::gateway_http::{
    HEAD_READ_TIMEOUT, RequestBodyFraming, drive_gateway_upstream_exchange, find_header_end,
    is_http_token_char, write_http_json_response, write_http_unauthorized_json_response,
};
use super::gateway_routes::{
    GatewayRoute, PreparedRoute, RouteDialOutcome, RouteStatusSnapshot, dial_peer_routes,
    peer_route_snapshots,
};
use crate::{
    forward::MeteredStream,
    log_util,
    relay::configure_tcp_stream,
    status::ConnectStatus,
    sync_util::{rwlock_read_or_recover, rwlock_write_or_recover},
};

pub const DEFAULT_GATEWAY_MAX_CONNECTIONS: usize = 256;
const MAX_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const GATEWAY_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

/// Runtime target definition for one logical L3 Gateway Node reachable through the gateway.
#[derive(Clone)]
pub struct GatewayPeer {
    pub name: String,
    pub description: Option<String>,
    pub policy: NodePolicy,
    pub lease_epoch: u64,
    pub token_file: Option<PathBuf>,
    pub read_only_token_file: Option<PathBuf>,
    pub routes: Vec<GatewayRoute>,
}

impl GatewayPeer {
    /// Convenience constructor for a single SPKI-pinned TLS route peer with default `Full` policy.
    pub fn single_tls(
        name: String,
        host: String,
        port: u16,
        sni: String,
        pinned_spki_sha256: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            name,
            description: None,
            policy: NodePolicy::Full,
            lease_epoch: 0,
            token_file: None,
            read_only_token_file: None,
            routes: vec![GatewayRoute::Tls {
                label: None,
                host,
                port,
                sni,
                pinned_spki_sha256,
                proxy: None,
                client_cert: None,
                client_key: None,
                connect_timeout_ms: None,
            }],
        }
    }
}

/// Runtime configuration for a local multi-peer HTTP gateway endpoint.
#[derive(Clone)]
pub struct GatewayConfig {
    pub listen: SocketAddr,
    pub default_peer: Option<String>,
    pub auth_token_file: Option<PathBuf>,
    pub fleet: Option<FleetConfig>,
    pub peers: Vec<GatewayPeer>,
}

/// Serializable live status snapshot for one logical peer returned by `GET /status`.
#[derive(Clone, Debug, Serialize)]
pub struct PeerStatusSnapshot {
    pub name: String,
    pub policy: &'static str,
    pub lease_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub brokered_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_route: Option<String>,
    pub routes: Vec<RouteStatusSnapshot>,
}

/// Serializable gateway-wide snapshot returned by `GET /status`.
#[derive(Clone, Debug, Serialize)]
pub struct GatewayStatusSnapshot {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_peer: Option<String>,
    pub token_broker: bool,
    pub fleet_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fleet_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fleet_surface: Option<&'static str>,
    pub peers: Vec<PeerStatusSnapshot>,
}

pub(super) struct PreparedPeer {
    pub(super) name: String,
    pub(super) description: Option<String>,
    pub(super) policy: NodePolicy,
    pub(super) lease_epoch: u64,
    pub(super) broker_token: Option<BrokerToken>,
    pub(super) routes: Vec<PreparedRoute>,
}

impl PreparedPeer {
    fn from_peer_with_prev(
        peer: &GatewayPeer,
        gateway_auth_enabled: bool,
        prev: Option<&PreparedPeer>,
    ) -> Result<Self> {
        validate_peer_name(&peer.name)?;
        ensure!(
            !peer.routes.is_empty(),
            "gateway peer '{}' must have at least one route",
            peer.name
        );
        let broker_token = load_peer_broker_token(
            &peer.name,
            peer.policy,
            peer.token_file.as_deref(),
            peer.read_only_token_file.as_deref(),
            gateway_auth_enabled,
        )?;
        let has_fallback = peer.routes.len() > 1;
        let mut claimed = prev
            .map(|p| vec![false; p.routes.len()])
            .unwrap_or_default();
        let mut routes = Vec::with_capacity(peer.routes.len());
        let mut seen_labels = HashSet::with_capacity(peer.routes.len());
        for (idx, r) in peer.routes.iter().enumerate() {
            let prev_arg = prev.map(|p| (p.routes.as_slice(), claimed.as_mut_slice()));
            let prepared =
                PreparedRoute::from_route_with_prev(&peer.name, idx, r, has_fallback, prev_arg)?;
            ensure!(
                seen_labels.insert(prepared.label().to_ascii_lowercase()),
                "gateway peer '{}' has duplicate route label '{}' (case-insensitive)",
                peer.name,
                prepared.label()
            );
            routes.push(prepared);
        }
        Ok(Self {
            name: peer.name.clone(),
            description: peer.description.clone(),
            policy: peer.policy,
            lease_epoch: peer.lease_epoch,
            broker_token,
            routes,
        })
    }

    pub(super) fn status_snapshot(&self) -> PeerStatusSnapshot {
        let (active_route, routes) = peer_route_snapshots(&self.routes);
        PeerStatusSnapshot {
            name: self.name.clone(),
            policy: self.policy.as_str(),
            lease_epoch: self.lease_epoch,
            description: self.description.clone(),
            brokered_token: self.broker_token.is_some(),
            active_route,
            routes,
        }
    }
}

struct GatewayRuntimeState {
    /// Keyed by `peer.name.to_ascii_lowercase()` so case-insensitive peer collision prevention,
    /// `default_peer` resolution, and `/peers/<name>/...` lookups share one canonical domain.
    peers: HashMap<String, Arc<PreparedPeer>>,
    default_peer: Option<String>,
    auth: Option<GatewayAuth>,
    fleet: Option<Arc<FleetRuntime>>,
}

/// Hot-reloadable peer routing table & auth state shared across active gateway connections.
///
/// Updating the table via `replace_config` or `replace_peers` swaps routes, policies, and tokens
/// atomically without rebinding the listener or interrupting active SSE/MCP streams.
#[derive(Clone)]
pub struct GatewayPeerTable {
    state: Arc<RwLock<GatewayRuntimeState>>,
}

impl GatewayPeerTable {
    pub fn new(peers: &[GatewayPeer]) -> Result<Self> {
        let state = build_runtime_state(peers, None, None, None, None, None)?;
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
        })
    }

    pub fn from_config(cfg: &GatewayConfig) -> Result<Self> {
        let state = build_runtime_state(
            &cfg.peers,
            cfg.default_peer.as_deref(),
            cfg.auth_token_file.as_deref(),
            cfg.fleet.as_ref(),
            None,
            None,
        )?;
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
        })
    }

    pub fn replace_peers(&self, peers: &[GatewayPeer]) -> Result<()> {
        let (prev_peers, prev_default, prev_auth, prev_fleet) = {
            let guard = rwlock_read_or_recover(&self.state);
            (
                guard.peers.clone(),
                guard.default_peer.clone(),
                guard.auth.clone(),
                guard.fleet.clone(),
            )
        };
        let retained_default =
            prev_default.filter(|def| peers.iter().any(|p| p.name.eq_ignore_ascii_case(def)));
        let next = build_runtime_state_with_auth(
            peers,
            retained_default.as_deref(),
            prev_auth,
            prev_fleet,
            Some(&prev_peers),
        )?;
        *rwlock_write_or_recover(&self.state) = next;
        Ok(())
    }

    pub fn replace_config(&self, cfg: &GatewayConfig) -> Result<()> {
        let (prev_peers, prev_fleet) = {
            let guard = rwlock_read_or_recover(&self.state);
            (guard.peers.clone(), guard.fleet.clone())
        };
        let next = build_runtime_state(
            &cfg.peers,
            cfg.default_peer.as_deref(),
            cfg.auth_token_file.as_deref(),
            cfg.fleet.as_ref(),
            Some(&prev_peers),
            prev_fleet.as_deref(),
        )?;
        *rwlock_write_or_recover(&self.state) = next;
        Ok(())
    }

    fn snapshot_auth_and_peer(
        &self,
        name: &str,
    ) -> (Option<GatewayAuth>, Option<Arc<PreparedPeer>>) {
        let lower = name.to_ascii_lowercase();
        let guard = rwlock_read_or_recover(&self.state);
        (guard.auth.clone(), guard.peers.get(&lower).cloned())
    }

    pub(super) fn snapshot_auth_and_fleet(
        &self,
    ) -> (Option<GatewayAuth>, Option<Arc<FleetRuntime>>) {
        let guard = rwlock_read_or_recover(&self.state);
        (guard.auth.clone(), guard.fleet.clone())
    }

    pub(super) fn get_peer(&self, name: &str) -> Option<Arc<PreparedPeer>> {
        let lower = name.to_ascii_lowercase();
        rwlock_read_or_recover(&self.state)
            .peers
            .get(&lower)
            .cloned()
    }

    pub(super) fn get_default_peer(&self) -> Option<Arc<PreparedPeer>> {
        let guard = rwlock_read_or_recover(&self.state);
        let def = guard.default_peer.as_deref()?;
        guard.peers.get(&def.to_ascii_lowercase()).cloned()
    }

    fn auth(&self) -> Option<GatewayAuth> {
        rwlock_read_or_recover(&self.state).auth.clone()
    }

    pub fn peer_names(&self) -> Vec<String> {
        let mut names: Vec<String> = rwlock_read_or_recover(&self.state)
            .peers
            .values()
            .map(|p| p.name.clone())
            .collect();
        names.sort();
        names
    }

    pub fn status_snapshot(&self) -> GatewayStatusSnapshot {
        let (default_peer, token_broker, fleet_enabled, fleet_mode, fleet_surface, peer_arcs) = {
            let guard = rwlock_read_or_recover(&self.state);
            let active_fleet = guard.fleet.as_ref().filter(|f| f.config.enabled);
            (
                guard.default_peer.clone(),
                guard.auth.is_some(),
                active_fleet.is_some(),
                active_fleet.map(|f| f.config.mode.as_str()),
                active_fleet.map(|f| f.config.surface.as_str()),
                guard.peers.values().cloned().collect::<Vec<_>>(),
            )
        };
        let mut peers: Vec<PeerStatusSnapshot> =
            peer_arcs.iter().map(|p| p.status_snapshot()).collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        GatewayStatusSnapshot {
            ok: true,
            default_peer,
            token_broker,
            fleet_enabled,
            fleet_mode,
            fleet_surface,
            peers,
        }
    }
}

fn build_runtime_state(
    peers: &[GatewayPeer],
    default_peer: Option<&str>,
    auth_token_file: Option<&std::path::Path>,
    fleet_cfg: Option<&FleetConfig>,
    prev_peers: Option<&HashMap<String, Arc<PreparedPeer>>>,
    prev_fleet: Option<&FleetRuntime>,
) -> Result<GatewayRuntimeState> {
    let auth = auth_token_file.map(GatewayAuth::from_file).transpose()?;
    let fleet = match fleet_cfg {
        Some(fc) if fc.enabled => {
            ensure!(
                auth.is_some(),
                "gateway fleet.enabled requires auth_token_file (Token Broker)"
            );
            Some(Arc::new(FleetRuntime::new(fc.clone(), prev_fleet)?))
        }
        _ => None,
    };
    build_runtime_state_with_auth(peers, default_peer, auth, fleet, prev_peers)
}

fn build_runtime_state_with_auth(
    peers: &[GatewayPeer],
    default_peer: Option<&str>,
    auth: Option<GatewayAuth>,
    fleet: Option<Arc<FleetRuntime>>,
    prev_peers: Option<&HashMap<String, Arc<PreparedPeer>>>,
) -> Result<GatewayRuntimeState> {
    let gateway_auth_enabled = auth.is_some();
    let mut map = HashMap::with_capacity(peers.len());
    for peer in peers {
        let lower = peer.name.to_ascii_lowercase();
        if map.contains_key(&lower) {
            bail!(
                "duplicate gateway peer name '{}' (case-insensitive)",
                peer.name
            );
        }
        let prev_peer = prev_peers.and_then(|m| m.get(&lower).map(Arc::as_ref));
        let prepared = PreparedPeer::from_peer_with_prev(peer, gateway_auth_enabled, prev_peer)?;
        map.insert(lower, Arc::new(prepared));
    }
    let canonical_default = if let Some(def) = default_peer {
        let matched = map.get(&def.to_ascii_lowercase()).ok_or_else(|| {
            anyhow::anyhow!("gateway default_peer '{def}' does not match any configured peer")
        })?;
        Some(matched.name.clone())
    } else {
        None
    };
    Ok(GatewayRuntimeState {
        peers: map,
        default_peer: canonical_default,
        auth,
        fleet,
    })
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
    let table = GatewayPeerTable::from_config(&cfg)?;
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
                let sanitized = crate::sanitize::sanitize_tunnel_error(&format!("{err:#}"));
                log_util::log_warn("gateway", &format!("connection error: {sanitized}"));
                if let Some(st) = &status_clone {
                    st.record_error_without_state_change(sanitized);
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
    Status {
        head_only: bool,
        auth_header: Option<String>,
    },
    Fleet(FleetHttpRequest),
    Forward {
        peer_name: String,
        request_is_head: bool,
        body_framing: RequestBodyFraming,
        auth_header: Option<String>,
        orig_auth_line: Option<String>,
        rewritten_head_prefix: Vec<u8>,
    },
    Forbidden(String),
    NotFound(String),
    BadRequest(String),
}

fn parse_canonical_fleet_dialect_token(raw: &str, allow_http_ows: bool) -> Option<&'static str> {
    if raw.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return None;
    }
    let token = if allow_http_ows {
        raw.trim_matches(' ')
    } else {
        raw
    };
    match token.to_ascii_lowercase().as_str() {
        "auto" => Some("auto"),
        "canonical" => Some("canonical"),
        "claude_code" => Some("claude_code"),
        "codex" => Some("codex"),
        "antigravity" => Some("antigravity"),
        _ => None,
    }
}

fn parse_canonical_fleet_prompt_style_token(
    raw: &str,
    allow_http_ows: bool,
) -> Option<&'static str> {
    if raw.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return None;
    }
    let token = if allow_http_ows {
        raw.trim_matches(' ')
    } else {
        raw
    };
    match token.to_ascii_lowercase().as_str() {
        "guided" => Some("guided"),
        "lean" => Some("lean"),
        _ => None,
    }
}

fn percent_decode_ascii_query_token(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            out.push((hex(hi)? << 4) | hex(lo)?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_fleet_override_query(
    query: &str,
) -> std::result::Result<(Option<&'static str>, Option<&'static str>), &'static str> {
    let mut dialect: Option<&'static str> = None;
    let mut style: Option<&'static str> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(decoded_k) = percent_decode_ascii_query_token(k) else {
            return Err("invalid percent-encoding in /fleet/mcp query parameter name");
        };
        if decoded_k != decoded_k.trim()
            && (decoded_k.trim().eq_ignore_ascii_case("dialect")
                || decoded_k.trim().eq_ignore_ascii_case("prompt_style"))
        {
            return Err("whitespace-padded override query parameter name on /fleet/mcp");
        }
        if decoded_k.eq_ignore_ascii_case("dialect") {
            if dialect.is_some() {
                return Err("duplicate dialect query parameter on /fleet/mcp");
            }
            let Some(decoded_v) = percent_decode_ascii_query_token(v) else {
                return Err("invalid dialect query parameter on /fleet/mcp");
            };
            let Some(parsed) = parse_canonical_fleet_dialect_token(&decoded_v, false) else {
                return Err(
                    "invalid dialect query parameter on /fleet/mcp; expected 'auto', 'canonical', 'claude_code', 'codex', or 'antigravity'",
                );
            };
            dialect = Some(parsed);
        } else if decoded_k.eq_ignore_ascii_case("prompt_style") {
            if style.is_some() {
                return Err("duplicate prompt_style query parameter on /fleet/mcp");
            }
            let Some(decoded_v) = percent_decode_ascii_query_token(v) else {
                return Err("invalid prompt_style query parameter on /fleet/mcp");
            };
            let Some(parsed) = parse_canonical_fleet_prompt_style_token(&decoded_v, false) else {
                return Err(
                    "invalid prompt_style query parameter on /fleet/mcp; expected 'guided' or 'lean'",
                );
            };
            style = Some(parsed);
        }
    }
    Ok((dialect, style))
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
    let mut auth_count = 0usize;
    let mut auth_header: Option<String> = None;
    let mut orig_auth_line: Option<String> = None;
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
            "authorization" => {
                auth_count += 1;
                if auth_count > 1 {
                    return ParsedGatewayRequest::BadRequest(
                        "duplicate Authorization header".to_owned(),
                    );
                }
                auth_header = Some(val_trimmed.to_owned());
                orig_auth_line = Some(line.to_owned());
            }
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
    if (method == "GET" || method == "HEAD") && (target == "/status" || target == "/status/") {
        return ParsedGatewayRequest::Status {
            head_only: method == "HEAD",
            auth_header,
        };
    }

    let (path_only, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if path_only == "/fleet/mcp" || path_only == "/fleet/mcp/" {
        let body_framing = if has_transfer_encoding {
            RequestBodyFraming::Chunked
        } else if let Some(cl) = content_length
            && cl > 0
        {
            RequestBodyFraming::ContentLength(cl)
        } else {
            RequestBodyFraming::None
        };
        let mut forward_headers = Vec::new();
        let mut mcp_session_id: Option<String> = None;
        let mut user_agent: Option<String> = None;
        let mut header_dialect: Option<&'static str> = None;
        let mut header_prompt_style: Option<&'static str> = None;
        let mut seen_other_x_reach = std::collections::HashSet::<String>::new();
        for (lower, line) in &raw_headers {
            // `/fleet/mcp` owns its outer tool surface (`fleet.surface`), so strip client
            // `X-Reach-Surface` overrides to prevent desyncing Split/Unified enforcement.
            if lower == "x-reach-dialect" {
                if header_dialect.is_some() {
                    return ParsedGatewayRequest::BadRequest(
                        "duplicate X-Reach-Dialect header".to_owned(),
                    );
                }
                let Some((_, val)) = line.split_once(':') else {
                    return ParsedGatewayRequest::BadRequest(
                        "malformed HTTP header line".to_owned(),
                    );
                };
                let Some(canonical) = parse_canonical_fleet_dialect_token(val, true) else {
                    return ParsedGatewayRequest::BadRequest(
                        "invalid X-Reach-Dialect header; expected 'auto', 'canonical', 'claude_code', 'codex', or 'antigravity'".to_owned(),
                    );
                };
                header_dialect = Some(canonical);
            } else if lower == "x-reach-prompt-style" {
                if header_prompt_style.is_some() {
                    return ParsedGatewayRequest::BadRequest(
                        "duplicate X-Reach-Prompt-Style header".to_owned(),
                    );
                }
                let Some((_, val)) = line.split_once(':') else {
                    return ParsedGatewayRequest::BadRequest(
                        "malformed HTTP header line".to_owned(),
                    );
                };
                let Some(canonical) = parse_canonical_fleet_prompt_style_token(val, true) else {
                    return ParsedGatewayRequest::BadRequest(
                        "invalid X-Reach-Prompt-Style header; expected 'guided' or 'lean'"
                            .to_owned(),
                    );
                };
                header_prompt_style = Some(canonical);
            } else if matches!(
                lower.as_str(),
                "x-reach-mode"
                    | "x-reach-cwd"
                    | "x-reach-max-output-tokens"
                    | "x-reach-call-limit-ms"
            ) && let Some((name, val)) = line.split_once(':')
            {
                if !seen_other_x_reach.insert(lower.clone()) {
                    return ParsedGatewayRequest::BadRequest(format!(
                        "duplicate {} header",
                        name.trim()
                    ));
                }
                if val.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                    return ParsedGatewayRequest::BadRequest(
                        "invalid control character in forwarded X-Reach-* header".to_owned(),
                    );
                }
                let v = val.trim_matches(' ');
                if !connection_nominated.contains(lower.as_str()) {
                    forward_headers.push((name.trim().to_owned(), v.to_owned()));
                }
            } else if lower == "mcp-session-id" {
                if mcp_session_id.is_some() {
                    return ParsedGatewayRequest::BadRequest(
                        "duplicate Mcp-Session-Id header".to_owned(),
                    );
                }
                let Some((_, val)) = line.split_once(':') else {
                    return ParsedGatewayRequest::BadRequest(
                        "malformed HTTP header line".to_owned(),
                    );
                };
                if val.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                    return ParsedGatewayRequest::BadRequest(
                        "invalid Mcp-Session-Id header; expected visible ASCII (1..=256 bytes)"
                            .to_owned(),
                    );
                }
                let v = val.trim_matches(' ');
                if v.is_empty() || v.len() > 256 || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    return ParsedGatewayRequest::BadRequest(
                        "invalid Mcp-Session-Id header; expected visible ASCII (1..=256 bytes)"
                            .to_owned(),
                    );
                }
                mcp_session_id = Some(v.to_owned());
            } else if lower == "user-agent"
                && user_agent.is_none()
                && let Some((_, val)) = line.split_once(':')
            {
                let v = val.trim();
                if !v.is_empty() && v.len() <= 512 && v.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                    user_agent = Some(v.to_owned());
                }
            }
        }
        let mut query_dialect: Option<&'static str> = None;
        let mut query_prompt_style: Option<&'static str> = None;
        if let Some(q) = query {
            match parse_fleet_override_query(q) {
                Ok((q_dialect, q_style)) => {
                    if let Some(qd) = q_dialect {
                        if let Some(hd) = header_dialect
                            && hd != qd
                        {
                            return ParsedGatewayRequest::BadRequest(
                                "conflicting X-Reach-Dialect header and dialect query parameter"
                                    .to_owned(),
                            );
                        }
                        query_dialect = Some(qd);
                    }
                    if let Some(qs) = q_style {
                        if let Some(hs) = header_prompt_style
                            && hs != qs
                        {
                            return ParsedGatewayRequest::BadRequest(
                                "conflicting X-Reach-Prompt-Style header and prompt_style query parameter"
                                    .to_owned(),
                            );
                        }
                        query_prompt_style = Some(qs);
                    }
                }
                Err(msg) => return ParsedGatewayRequest::BadRequest(msg.to_owned()),
            }
        }
        let effective_dialect = query_dialect.or_else(|| {
            (!connection_nominated.contains("x-reach-dialect"))
                .then_some(header_dialect)
                .flatten()
        });
        let effective_prompt_style = query_prompt_style.or_else(|| {
            (!connection_nominated.contains("x-reach-prompt-style"))
                .then_some(header_prompt_style)
                .flatten()
        });
        if let Some(d) = effective_dialect {
            forward_headers.push(("X-Reach-Dialect".to_owned(), d.to_owned()));
        }
        if let Some(s) = effective_prompt_style {
            forward_headers.push(("X-Reach-Prompt-Style".to_owned(), s.to_owned()));
        }
        return ParsedGatewayRequest::Fleet(FleetHttpRequest {
            method: method.to_owned(),
            body_framing,
            auth_header,
            mcp_session_id,
            user_agent,
            forward_headers,
        });
    }
    let Some(after_prefix) = path_only.strip_prefix("/peers/") else {
        return ParsedGatewayRequest::NotFound(
            "expected route '/peers/<peer_name>/<path>', '/fleet/mcp', '/status', or '/health'"
                .to_owned(),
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

    ParsedGatewayRequest::Forward {
        peer_name: peer_name.to_owned(),
        request_is_head: method == "HEAD",
        body_framing,
        auth_header,
        orig_auth_line,
        rewritten_head_prefix: out.into_bytes(),
    }
}

fn finalize_forwarded_head(
    mut prefix: Vec<u8>,
    broker_token: Option<&BrokerToken>,
    orig_auth_line: Option<&str>,
) -> Vec<u8> {
    if let Some(tok) = broker_token {
        prefix.extend_from_slice(tok.header_line().as_bytes());
    } else if let Some(line) = orig_auth_line {
        prefix.extend_from_slice(line.as_bytes());
        prefix.extend_from_slice(b"\r\n");
    }
    prefix.extend_from_slice(b"\r\n");
    prefix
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
                    buf.starts_with(b"HEAD "),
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
                buf.starts_with(b"HEAD "),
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
                        buf.starts_with(b"HEAD "),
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
    let head_method_prefix = head_bytes.starts_with(b"HEAD ");

    match parse_and_rewrite_request_head(&head_bytes) {
        ParsedGatewayRequest::Health { head_only } => {
            let body = if table.auth().is_some() {
                serde_json::json!({ "ok": true }).to_string()
            } else {
                serde_json::json!({
                    "ok": true,
                    "peers": table.peer_names(),
                })
                .to_string()
            };
            write_http_json_response(&mut local, "200 OK", &body, head_only).await?;
            Ok(())
        }
        ParsedGatewayRequest::Status {
            head_only,
            auth_header,
        } => {
            if let Some(auth) = table.auth()
                && !auth.verify_header(auth_header.as_deref())
            {
                write_http_unauthorized_json_response(
                    &mut local,
                    r#"{"error":"unauthorized gateway request"}"#,
                    head_only,
                )
                .await?;
                return Ok(());
            }
            let body = serde_json::to_string(&table.status_snapshot())
                .unwrap_or_else(|_| r#"{"ok":false}"#.to_owned());
            write_http_json_response(&mut local, "200 OK", &body, head_only).await?;
            Ok(())
        }
        ParsedGatewayRequest::Forbidden(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "403 Forbidden", &body, head_method_prefix)
                .await?;
            Ok(())
        }
        ParsedGatewayRequest::BadRequest(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "400 Bad Request", &body, head_method_prefix)
                .await?;
            Ok(())
        }
        ParsedGatewayRequest::NotFound(msg) => {
            let body = serde_json::json!({ "error": msg }).to_string();
            write_http_json_response(&mut local, "404 Not Found", &body, head_method_prefix)
                .await?;
            Ok(())
        }
        ParsedGatewayRequest::Fleet(fleet_req) => {
            handle_fleet_request(local, table, fleet_req, body_tail, status, stop).await
        }
        ParsedGatewayRequest::Forward {
            peer_name,
            request_is_head,
            body_framing,
            auth_header,
            orig_auth_line,
            rewritten_head_prefix,
        } => {
            match body_framing {
                RequestBodyFraming::None | RequestBodyFraming::WebSocketUpgrade
                    if !body_tail.is_empty() =>
                {
                    write_http_json_response(
                        &mut local,
                        "400 Bad Request",
                        r#"{"error":"HTTP pipelining or unexpected request body rejected"}"#,
                        request_is_head,
                    )
                    .await?;
                    return Ok(());
                }
                RequestBodyFraming::ContentLength(cl) if (body_tail.len() as u64) > cl => {
                    write_http_json_response(
                        &mut local,
                        "400 Bad Request",
                        r#"{"error":"HTTP pipelining past Content-Length rejected"}"#,
                        request_is_head,
                    )
                    .await?;
                    return Ok(());
                }
                _ => {}
            }

            let (auth, peer_opt) = table.snapshot_auth_and_peer(&peer_name);
            if let Some(gw_auth) = &auth
                && !gw_auth.verify_header(auth_header.as_deref())
            {
                write_http_unauthorized_json_response(
                    &mut local,
                    r#"{"error":"unauthorized gateway request"}"#,
                    request_is_head,
                )
                .await?;
                return Ok(());
            }

            let Some(peer) = peer_opt else {
                let body =
                    serde_json::json!({ "error": format!("unknown gateway peer '{peer_name}'") })
                        .to_string();
                write_http_json_response(&mut local, "404 Not Found", &body, request_is_head)
                    .await?;
                return Ok(());
            };

            if peer.policy == NodePolicy::Paused {
                let body = serde_json::json!({
                    "error": format!("gateway peer '{}' is paused", peer.name)
                })
                .to_string();
                write_http_json_response(
                    &mut local,
                    "503 Service Unavailable",
                    &body,
                    request_is_head,
                )
                .await?;
                return Ok(());
            }

            // Never leak the gateway's own Bearer token upstream when gateway auth is active.
            let passthrough_auth = if auth.is_some() {
                None
            } else {
                orig_auth_line.as_deref()
            };
            let rewritten_head = finalize_forwarded_head(
                rewritten_head_prefix,
                peer.broker_token.as_ref(),
                passthrough_auth,
            );

            let _stream_guard = status.as_ref().map(ConnectStatus::enter_stream);
            let upstream = match dial_peer_routes(&peer.name, &peer.routes, &stop).await {
                RouteDialOutcome::Connected(dialed) => dialed.stream,
                RouteDialOutcome::Cancelled => return Ok(()),
                RouteDialOutcome::Failed {
                    timed_out,
                    tls_error,
                    err,
                } => {
                    let (status_line, msg) = if timed_out && tls_error {
                        (
                            "504 Gateway Timeout",
                            r#"{"error":"upstream TLS handshake timed out"}"#,
                        )
                    } else if timed_out {
                        (
                            "504 Gateway Timeout",
                            r#"{"error":"upstream relay dial timed out"}"#,
                        )
                    } else if tls_error {
                        (
                            "502 Bad Gateway",
                            r#"{"error":"upstream TLS handshake or SPKI pin verification failed"}"#,
                        )
                    } else {
                        (
                            "502 Bad Gateway",
                            r#"{"error":"upstream relay dial failed"}"#,
                        )
                    };
                    let _ = write_http_json_response(&mut local, status_line, msg, request_is_head)
                        .await;
                    return Err(err);
                }
            };

            if let Some(st) = &status {
                let metrics = st.metrics();
                let metered = MeteredStream::new(
                    upstream,
                    Arc::clone(&metrics.bytes_rx),
                    Arc::clone(&metrics.bytes_tx),
                );
                drive_gateway_upstream_exchange(
                    local,
                    metered,
                    &peer.name,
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
                    upstream,
                    &peer.name,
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
#[path = "gateway_tests.rs"]
mod tests;
