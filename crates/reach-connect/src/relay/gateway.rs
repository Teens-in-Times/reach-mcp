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
            auth_header,
            orig_auth_line,
            rewritten_head_prefix,
        } = parsed
        else {
            panic!("expected Forward, got {parsed:?}");
        };
        assert!(!request_is_head);
        assert_eq!(body_framing, RequestBodyFraming::ContentLength(2));
        assert_eq!(peer_name, "alice");
        assert_eq!(auth_header.as_deref(), Some("Bearer secret-token"));
        let finalized =
            finalize_forwarded_head(rewritten_head_prefix, None, orig_auth_line.as_deref());
        let text = String::from_utf8(finalized).unwrap();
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
        let ParsedGatewayRequest::Forward {
            rewritten_head_prefix,
            ..
        } = bogus
        else {
            panic!("expected Forward");
        };
        let text = String::from_utf8(rewritten_head_prefix).unwrap();
        assert!(text.contains("\r\nConnection: close\r\n"));
        assert!(!text.contains("Upgrade:"));

        // Duplicate Authorization header MUST be rejected (prevents auth smuggling)
        assert!(matches!(
            parse_and_rewrite_request_head(
                b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n"
            ),
            ParsedGatewayRequest::BadRequest(_)
        ));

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
            let ParsedGatewayRequest::Forward {
                rewritten_head_prefix,
                ..
            } = parse_and_rewrite_request_head(bad_ws.as_bytes())
            else {
                panic!("expected Forward");
            };
            let s = String::from_utf8(rewritten_head_prefix).unwrap();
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
            rewritten_head_prefix,
            ..
        } = upgrade
        else {
            panic!("expected Forward");
        };
        assert_eq!(peer_name, "bob");
        assert_eq!(body_framing, RequestBodyFraming::WebSocketUpgrade);
        let text = String::from_utf8(rewritten_head_prefix).unwrap();
        assert!(text.contains("\r\nConnection: Upgrade\r\n"));
        assert!(text.contains("\r\nUpgrade: websocket\r\n"));
    }

    #[tokio::test]
    async fn gateway_rejects_non_loopback_listen_and_preserves_body_near_64k_header() {
        assert!(
            run_gateway(
                GatewayConfig {
                    listen: "0.0.0.0:0".parse().unwrap(),
                    default_peer: None,
                    auth_token_file: None,
                    fleet: None,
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
            .replace_peers(&[GatewayPeer::single_tls(
                "alice".to_owned(),
                "127.0.0.1".to_owned(),
                backend_port,
                validate_sni_hostname("alice.reach.internal").unwrap(),
                vec![pin],
            )])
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

        let table = GatewayPeerTable::new(&[GatewayPeer::single_tls(
            "evil".to_owned(),
            "127.0.0.1".to_owned(),
            backend_port,
            validate_sni_hostname("evil.reach.internal").unwrap(),
            vec![pin],
        )])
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

    #[tokio::test]
    async fn gateway_preserves_route_health_on_reload_sanitizes_errors_and_aborts_on_client_disconnect()
     {
        use crate::dialer::ProxyConfig;

        // 1. Failing proxy route must sanitize credentials & paths in /status and preserve cooldown across
        // hot-reload when route fingerprint is unchanged, while resetting cooldown when route target changes!
        let fake_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_proxy_port = fake_proxy_listener.local_addr().unwrap().port();
        let _proxy_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = fake_proxy_listener.accept().await {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 407 Denied http://alice:top-secret-pass@proxy.internal /home/alice/secret.key\r\n\r\n",
                    )
                    .await;
                let _ = s.shutdown().await;
            }
        });
        let dead_proxy = ProxyConfig::parse(&format!(
            "http://alice:top-secret-pass@127.0.0.1:{fake_proxy_port}"
        ))
        .unwrap();
        let peer_v1 = GatewayPeer {
            name: "FriendBox".to_owned(),
            description: Some("v1".to_owned()),
            policy: NodePolicy::Full,
            lease_epoch: 0,
            token_file: None,
            read_only_token_file: None,
            routes: vec![GatewayRoute::Tls {
                label: Some("relay".to_owned()),
                host: "relay.example.com".to_owned(),
                port: 443,
                sni: "friend.reach.internal".to_owned(),
                pinned_spki_sha256: vec![[7u8; 32]],
                proxy: Some(dead_proxy.clone()),
                client_cert: None,
                client_key: None,
                connect_timeout_ms: Some(2_000),
            }],
        };
        let table = GatewayPeerTable::from_config(&GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            default_peer: Some("friendbox".to_owned()),
            auth_token_file: None,
            fleet: None,
            peers: vec![peer_v1.clone()],
        })
        .unwrap();
        assert_eq!(
            table.status_snapshot().default_peer.as_deref(),
            Some("FriendBox"),
            "default_peer must canonicalize case-insensitively"
        );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_stop = CancellationToken::new();
        let status = ConnectStatus::new("gateway", true);
        let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
            gw_listener,
            table.clone(),
            32,
            Some(status.clone()),
            gw_stop.clone(),
        ));

        // Case-insensitive route lookup `/peers/FRIENDBOX/mcp` triggers dial failure -> cooldown + sanitized error.
        let mut c_fail = TcpStream::connect(gw_addr).await.unwrap();
        c_fail
            .write_all(b"GET /peers/FRIENDBOX/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut fail_resp = String::new();
        c_fail.read_to_string(&mut fail_resp).await.unwrap();
        assert!(
            fail_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
            "{fail_resp}"
        );

        let snap1 = table.status_snapshot();
        let r1 = &snap1.peers[0].routes[0];
        assert!(!r1.healthy && r1.cooldown_secs > 0);
        let err_msg = r1.last_error.as_deref().unwrap_or("");
        assert!(
            !err_msg.contains("top-secret-pass"),
            "route last_error leaked proxy password: {err_msg}"
        );

        // Hot-reload changing only peer description: route fingerprint is unchanged -> cooldown preserved!
        let mut peer_v2 = peer_v1.clone();
        peer_v2.description = Some("v2-updated".to_owned());
        table
            .replace_config(&GatewayConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                default_peer: Some("FRIENDBOX".to_owned()),
                auth_token_file: None,
                fleet: None,
                peers: vec![peer_v2],
            })
            .unwrap();
        let snap2 = table.status_snapshot();
        assert_eq!(snap2.peers[0].description.as_deref(), Some("v2-updated"));
        assert!(
            !snap2.peers[0].routes[0].healthy && snap2.peers[0].routes[0].cooldown_secs > 0,
            "unchanged route must preserve cooldown across hot-reload"
        );

        // Hot-reload pointing to a live local loopback backend: route fingerprint changed -> cooldown reset!
        let slow_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_backend.local_addr().unwrap();
        let (upstream_accepted_tx, upstream_accepted_rx) = tokio::sync::oneshot::channel();
        let (upstream_closed_tx, upstream_closed_rx) = tokio::sync::oneshot::channel();
        let slow_task = tokio::spawn(async move {
            let (mut sock, _) = slow_backend.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await.unwrap();
            let _ = upstream_accepted_tx.send(());
            let mut drain = [0u8; 64];
            let _ = sock.read(&mut drain).await;
            let _ = upstream_closed_tx.send(());
        });

        let peer_local = GatewayPeer {
            name: "FriendBox".to_owned(),
            description: Some("local".to_owned()),
            policy: NodePolicy::Full,
            lease_epoch: 0,
            token_file: None,
            read_only_token_file: None,
            routes: vec![GatewayRoute::Local {
                label: Some("local".to_owned()),
                target: slow_addr,
                connect_timeout_ms: Some(1_000),
            }],
        };
        table.replace_peers(&[peer_local]).unwrap();
        assert!(
            table.status_snapshot().peers[0].routes[0].healthy,
            "modified route must start with fresh healthy state"
        );

        // 2. Downstream client disconnect while waiting on slow upstream must abort upstream immediately!
        let mut c_slow = TcpStream::connect(gw_addr).await.unwrap();
        c_slow
            .write_all(
                b"POST /peers/friendbox/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        upstream_accepted_rx.await.unwrap();
        drop(c_slow);

        tokio::time::timeout(Duration::from_secs(1), upstream_closed_rx)
            .await
            .expect("gateway must abort upstream stream immediately when local client disconnects")
            .unwrap();

        gw_stop.cancel();
        let _ = gw_task.await;
        let _ = slow_task.await;
    }

    #[test]
    fn replace_peers_preserves_gateway_auth_and_default_peer() {
        let dir = std::env::temp_dir().join(format!(
            "reach-gw-replace-peers-auth-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auth_file = dir.join("gw.token");
        let full_file = dir.join("full.token");
        let ro_file = dir.join("ro.token");
        std::fs::write(&auth_file, "gw-secret-token\n").unwrap();
        std::fs::write(&full_file, "full-secret-token\n").unwrap();
        std::fs::write(&ro_file, "ro-secret-token\n").unwrap();

        let mk_peer = |name: &str, policy: NodePolicy| GatewayPeer {
            name: name.to_owned(),
            description: None,
            policy,
            lease_epoch: 0,
            token_file: Some(full_file.clone()),
            read_only_token_file: Some(ro_file.clone()),
            routes: vec![GatewayRoute::Local {
                label: Some("local".to_owned()),
                target: "127.0.0.1:42373".parse().unwrap(),
                connect_timeout_ms: Some(1_000),
            }],
        };

        let cfg = GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            default_peer: Some("desk".to_owned()),
            auth_token_file: Some(auth_file),
            fleet: None,
            peers: vec![mk_peer("Desk", NodePolicy::ReadOnly)],
        };
        let table = GatewayPeerTable::from_config(&cfg).unwrap();
        assert!(table.auth().is_some());
        assert_eq!(
            table.status_snapshot().default_peer.as_deref(),
            Some("Desk")
        );

        // Unbrokered Full peer must still be rejected during replace_peers because gateway auth remains active!
        let unbrokered_full = GatewayPeer {
            name: "Unbrokered".to_owned(),
            description: None,
            policy: NodePolicy::Full,
            lease_epoch: 0,
            token_file: None,
            read_only_token_file: None,
            routes: vec![GatewayRoute::Local {
                label: Some("local".to_owned()),
                target: "127.0.0.1:42373".parse().unwrap(),
                connect_timeout_ms: Some(1_000),
            }],
        };
        assert!(
            table.replace_peers(&[unbrokered_full]).is_err(),
            "replace_peers must enforce Token Broker requirement when gateway auth is active"
        );

        // Replacing peers keeps auth active (so ReadOnly peer remains valid and token_broker stays true)
        // and retains default_peer while "Desk" is still present.
        table
            .replace_peers(&[
                mk_peer("Desk", NodePolicy::ReadOnly),
                mk_peer("Lab", NodePolicy::Full),
            ])
            .unwrap();
        let snap = table.status_snapshot();
        assert!(
            snap.token_broker,
            "replace_peers must not wipe gateway auth"
        );
        assert_eq!(snap.default_peer.as_deref(), Some("Desk"));
        assert!(
            table
                .auth()
                .unwrap()
                .verify_header(Some("Bearer gw-secret-token"))
        );

        // Removing the default peer clears default_peer cleanly while preserving gateway auth.
        table
            .replace_peers(&[mk_peer("Lab", NodePolicy::Full)])
            .unwrap();
        let snap2 = table.status_snapshot();
        assert!(snap2.token_broker);
        assert_eq!(snap2.default_peer, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn head_error_responses_omit_message_body_across_gateway_paths() {
        // Broken upstream that accepts TCP and immediately closes without sending HTTP headers -> 502.
        let broken_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broken_addr = broken_upstream.local_addr().unwrap();
        let broken_task = tokio::spawn(async move {
            let (sock, _) = broken_upstream.accept().await.unwrap();
            drop(sock);
        });

        let table = GatewayPeerTable::from_config(&GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            default_peer: None,
            auth_token_file: None,
            fleet: None,
            peers: vec![GatewayPeer {
                name: "broken".to_owned(),
                description: None,
                policy: NodePolicy::Full,
                lease_epoch: 0,
                token_file: None,
                read_only_token_file: None,
                routes: vec![GatewayRoute::Local {
                    label: Some("local".to_owned()),
                    target: broken_addr,
                    connect_timeout_ms: Some(1_000),
                }],
            }],
        })
        .unwrap();

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_stop = CancellationToken::new();
        let gw_stop_run = gw_stop.clone();
        let gw_task = tokio::spawn(async move {
            run_gateway_on_listener_with_table(gw_listener, table, 16, None, gw_stop_run)
                .await
                .unwrap();
        });

        async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        }

        // 1. HEAD NotFound (unrouted path)
        let r404 = send_raw(
            gw_addr,
            b"HEAD /unmapped HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(
            r404.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "got: {r404}"
        );
        assert!(
            r404.ends_with("\r\n\r\n"),
            "HEAD 404 must omit body: {r404}"
        );

        // 2. HEAD Forbidden (non-loopback Host)
        let r403 = send_raw(
            gw_addr,
            b"HEAD /peers/broken/health HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
        )
        .await;
        assert!(
            r403.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {r403}"
        );
        assert!(
            r403.ends_with("\r\n\r\n"),
            "HEAD 403 must omit body: {r403}"
        );

        // 3. HEAD Forward pipelining 400
        let r400 = send_raw(
            gw_addr,
            b"HEAD /peers/broken/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nEXTRA",
        )
        .await;
        assert!(
            r400.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {r400}"
        );
        assert!(
            r400.ends_with("\r\n\r\n"),
            "HEAD 400 must omit body: {r400}"
        );

        // 4. HEAD Forward ExchangeFault::Upstream 502
        let r502 = send_raw(
            gw_addr,
            b"HEAD /peers/broken/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(
            r502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "got: {r502}"
        );
        assert!(
            r502.ends_with("\r\n\r\n"),
            "HEAD 502 must omit body: {r502}"
        );

        // 5. HEAD pre-parse 431 Request Header Fields Too Large (> 64 KiB)
        let mut huge_head = b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ".to_vec();
        huge_head.extend(std::iter::repeat_n(b'a', 66 * 1024));
        huge_head.extend_from_slice(b"\r\n\r\n");
        let r431 = send_raw(gw_addr, &huge_head).await;
        assert!(
            r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "got: {r431}"
        );
        assert!(
            r431.ends_with("\r\n\r\n"),
            "HEAD 431 must omit body: {r431}"
        );

        gw_stop.cancel();
        let _ = gw_task.await;
        let _ = broken_task.await;
    }

    #[test]
    fn fleet_gateway_validates_dialect_and_prompt_style_headers() {
        // 1. Valid closed-enum headers (case-insensitive) normalize cleanly into forward_headers.
        let ok_raw = b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok\r\nX-Reach-Dialect: CoDeX\r\nX-Reach-Prompt-Style: LEAN\r\nContent-Length: 2\r\n\r\n";
        match parse_and_rewrite_request_head(ok_raw) {
            ParsedGatewayRequest::Fleet(req) => {
                assert!(
                    req.forward_headers
                        .contains(&("X-Reach-Dialect".to_owned(), "codex".to_owned())),
                    "{:?}",
                    req.forward_headers
                );
                assert!(
                    req.forward_headers
                        .contains(&("X-Reach-Prompt-Style".to_owned(), "lean".to_owned())),
                    "{:?}",
                    req.forward_headers
                );
            }
            other => panic!("expected Fleet, got {other:?}"),
        }

        // 2. Invalid enum values, control chars (tab/CR/LF/NUL/DEL), and duplicate/conflicting headers or query params return BadRequest (HTTP 400).
        let bad_cases: &[&[u8]] = &[
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: cursor_magic\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Prompt-Style: auto\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\t\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\nInjected: 1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\rInjected: 1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x7f\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\r\nX-Reach-Dialect: claude_code\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\r\nX-Reach-Dialect: codex\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Prompt-Style: guided\r\nX-Reach-Prompt-Style: lean\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp?dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: claude_code\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp?dialect=codex%0d%0aX-Test:1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x00\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: \r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x80\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp?dialect=codex&dialect=claude_code HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp?%20dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp?dialect=%20codex HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Mode: code\r\nX-Reach-Mode: remote\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Mode: \tremote\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: sess-a\r\nMcp-Session-Id: sess-b\r\nContent-Length: 2\r\n\r\n",
            b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: bad id\r\nContent-Length: 2\r\n\r\n",
        ];
        for (idx, raw) in bad_cases.iter().enumerate() {
            assert!(
                matches!(
                    parse_and_rewrite_request_head(raw),
                    ParsedGatewayRequest::BadRequest(_)
                ),
                "bad case #{idx} should fail closed with 400 BadRequest"
            );
        }

        // 3. `Connection: x-reach-dialect` strips only hop-by-hop header, preserving explicit URL `?dialect=codex`.
        let query_with_conn = b"POST /fleet/mcp?dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: x-reach-dialect\r\nContent-Length: 2\r\n\r\n";
        match parse_and_rewrite_request_head(query_with_conn) {
            ParsedGatewayRequest::Fleet(req) => {
                assert!(
                    req.forward_headers
                        .contains(&("X-Reach-Dialect".to_owned(), "codex".to_owned())),
                    "{:?}",
                    req.forward_headers
                );
            }
            other => {
                panic!("expected Fleet for query override with Connection header, got {other:?}")
            }
        }
    }
}
