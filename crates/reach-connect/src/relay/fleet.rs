//! Stateless signed-lease multi-node MCP gateway (`POST /fleet/mcp`).
//!
//! Enables a single static MCP mount to target any logical L3 Gateway Node (`gateway.peers[]`)
//! across conversations without global mutable `set_executor` state or breaking client prompt
//! prefix caches:
//! - `SelectNode({ node? })` lists nodes or mints a stateless HMAC-SHA256 signed `lease`:
//!   `<node>.<epoch>.<exp_hex>.<mac16>`.
//! - `Explore` / `Exec` / `Wait` / `Cancel` verify the `lease` (or fall back to `default_peer`
//!   in `auto_default` mode), strip `lease` from arguments, enforce `NodePolicy` (`paused` /
//!   `read_only`), maintain per-`(peer, broker_token)` upstream MCP `Mcp-Session-Id` state,
//!   forward standard JSON-RPC to the target host's `/mcp`, and prefix text output with
//!   `[node=<name>]`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Map, Value, json};
use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

use super::{
    fleet_schema::{FleetMode, FleetSurface, fleet_instructions, fleet_tools_list},
    gateway::{GatewayPeerTable, PreparedPeer, validate_peer_name},
    gateway_auth::{BrokerToken, NodePolicy},
    gateway_http::{
        LOCAL_WRITE_TIMEOUT, RequestBodyFraming, UPSTREAM_WRITE_TIMEOUT, find_header_end,
        write_http_json_response, write_http_unauthorized_json_response,
    },
    gateway_routes::{RouteDialOutcome, dial_peer_routes},
};
use crate::{
    crypto::{ct_eq, hex_decode_fixed, hex_encode, hmac_sha256_sign, random_bytes, sha256},
    forward::MeteredStream,
    fs_util::{read_regular_file_bounded, write_file_atomic},
    status::ConnectStatus,
    sync_util::lock_or_recover,
};

pub const DEFAULT_FLEET_LEASE_TTL_SECS: u64 = 3_600;
pub const MIN_FLEET_LEASE_TTL_SECS: u64 = 60;
pub const MAX_FLEET_LEASE_TTL_SECS: u64 = 86_400;

const LEASE_DOMAIN: &[u8] = b"reach-fleet-lease-v1";
const MAX_FLEET_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const REQUEST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const SELECT_NODE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const SESSION_CACHE_IDLE_TTL: Duration = Duration::from_secs(1_800);
const ENV_CACHE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Runtime configuration for `/fleet/mcp` on a gateway listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetConfig {
    pub enabled: bool,
    pub mode: FleetMode,
    pub surface: FleetSurface,
    pub lease_ttl_secs: u64,
    pub lease_key_file: Option<PathBuf>,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: FleetMode::AutoDefault,
            surface: FleetSurface::Split,
            lease_ttl_secs: DEFAULT_FLEET_LEASE_TTL_SECS,
            lease_key_file: None,
        }
    }
}

/// HMAC-SHA256 stateless lease signer/verifier backed by a `0600` persisted 32-byte secret key.
#[derive(Clone)]
pub struct FleetLeaseSigner {
    key: [u8; 32],
}

impl fmt::Debug for FleetLeaseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FleetLeaseSigner(<redacted>)")
    }
}

/// Parsed and cryptographically verified fleet lease fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLease {
    pub node: String,
    pub epoch: u64,
    pub exp_unix: u64,
}

impl FleetLeaseSigner {
    pub fn from_raw_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn ephemeral() -> Result<Self> {
        Ok(Self {
            key: random_bytes::<32>()?,
        })
    }

    /// Load an existing 32-byte hex key from `path` (refusing symlinks), or generate and persist
    /// a fresh `0600` key atomically if `path` does not yet exist.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let (bytes, _) =
                    read_regular_file_bounded(path, true, 1024, "fleet lease key file")
                        .with_context(|| {
                            format!("failed to read fleet lease key '{}'", path.display())
                        })?;
                let text = std::str::from_utf8(&bytes)
                    .with_context(|| format!("fleet lease key '{}' is not UTF-8", path.display()))?
                    .trim();
                let key = hex_decode_fixed::<32>(text).with_context(|| {
                    format!(
                        "fleet lease key '{}' must contain 64 hex chars",
                        path.display()
                    )
                })?;
                Ok(Self { key })
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let key = random_bytes::<32>()?;
                let mut hex_line = hex_encode(&key);
                hex_line.push('\n');
                write_file_atomic(path, hex_line.as_bytes(), true).with_context(|| {
                    format!("failed to persist fleet lease key '{}'", path.display())
                })?;
                Ok(Self { key })
            }
            Err(err) => Err(anyhow::Error::new(err).context(format!(
                "failed to stat fleet lease key '{}'",
                path.display()
            ))),
        }
    }

    fn compute_mac16(&self, node: &str, epoch: u64, exp_hex: &str) -> [u8; 16] {
        let mut msg = Vec::with_capacity(LEASE_DOMAIN.len() + node.len() + exp_hex.len() + 32);
        msg.extend_from_slice(LEASE_DOMAIN);
        msg.push(0);
        msg.extend_from_slice(node.as_bytes());
        msg.push(0);
        msg.extend_from_slice(epoch.to_string().as_bytes());
        msg.push(0);
        msg.extend_from_slice(exp_hex.as_bytes());
        let full = hmac_sha256_sign(&self.key, &msg);
        let mut mac16 = [0u8; 16];
        mac16.copy_from_slice(&full[..16]);
        mac16
    }

    /// Mint a signed lease token `<node>.<epoch>.<exp_hex>.<mac16>` valid for `ttl_secs`.
    pub fn mint(&self, node: &str, epoch: u64, ttl_secs: u64) -> (String, u64) {
        self.mint_at(node, epoch, now_unix(), ttl_secs)
    }

    pub fn mint_at(&self, node: &str, epoch: u64, now_secs: u64, ttl_secs: u64) -> (String, u64) {
        let exp = now_secs.saturating_add(ttl_secs);
        let exp_hex = format!("{exp:x}");
        let mac16 = self.compute_mac16(node, epoch, &exp_hex);
        let mac_hex = hex_encode(&mac16);
        (format!("{node}.{epoch}.{exp_hex}.{mac_hex}"), exp)
    }

    /// Verify a lease token's format, HMAC-SHA256 signature (constant-time), and expiration.
    pub fn verify(&self, token: &str) -> std::result::Result<VerifiedLease, &'static str> {
        self.verify_at(token, now_unix())
    }

    pub fn verify_at(
        &self,
        token: &str,
        now_secs: u64,
    ) -> std::result::Result<VerifiedLease, &'static str> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err("invalid lease token format");
        }
        // Split from the right so node names containing '.' (e.g. "prod.tokyo") parse cleanly.
        let mut parts = trimmed.rsplitn(4, '.');
        let (Some(mac_hex), Some(exp_hex), Some(epoch_str), Some(node)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed lease token (expected <node>.<epoch>.<exp_hex>.<mac16>)");
        };
        if validate_peer_name(node).is_err() {
            return Err("invalid node name in lease token");
        }
        let Ok(epoch) = epoch_str.parse::<u64>() else {
            return Err("invalid epoch in lease token");
        };
        if exp_hex.is_empty()
            || !exp_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid expiration in lease token");
        }
        let Ok(exp_unix) = u64::from_str_radix(exp_hex, 16) else {
            return Err("expiration overflow in lease token");
        };
        let Ok(provided_mac) = hex_decode_fixed::<16>(mac_hex) else {
            return Err("invalid MAC encoding in lease token");
        };
        let expected_mac = self.compute_mac16(node, epoch, exp_hex);
        if !ct_eq(&provided_mac, &expected_mac) {
            return Err("lease signature verification failed");
        }
        if now_secs > exp_unix {
            return Err("lease token has expired");
        }
        Ok(VerifiedLease {
            node: node.to_owned(),
            epoch,
            exp_unix,
        })
    }
}

const MAX_SESSION_CACHE_ENTRIES: usize = 64;

#[derive(Clone, Debug)]
struct CachedUpstreamSession {
    session_id: String,
    env_summary: Option<String>,
    env_fetched_at: Instant,
    last_used: Instant,
}

type SessionCacheKey = (String, [u8; 32], String, String);
type SessionCacheMap = HashMap<SessionCacheKey, CachedUpstreamSession>;

/// Shared fleet runtime state surviving hot-reloads of peer configs.
#[derive(Clone)]
pub(super) struct FleetRuntime {
    pub(super) config: FleetConfig,
    pub(super) signer: FleetLeaseSigner,
    /// Keyed by `(peer_lower, broker_token_sha256, client_name_lower, routes_sig)` so policy/token
    /// changes, client host-profile switches, or peer route re-pointing never reuse a stale or
    /// differently-privileged upstream MCP session.
    sessions: Arc<Mutex<SessionCacheMap>>,
    /// Most recent `clientInfo` observed from `/fleet/mcp` `initialize`, forwarded upstream so
    /// target `reach-core` hosts apply accurate host-adaptive output token profiles.
    client_info: Arc<Mutex<Option<Value>>>,
}

impl FleetRuntime {
    pub(super) fn new(config: FleetConfig, prev: Option<&FleetRuntime>) -> Result<Self> {
        let signer = if let Some(key_path) = config.lease_key_file.as_deref() {
            // Always re-read persisted key file so on-disk key rotation takes effect on reload.
            FleetLeaseSigner::load_or_create(key_path)?
        } else if let Some(prev_rt) = prev
            && prev_rt.config.lease_key_file.is_none()
        {
            prev_rt.signer.clone()
        } else {
            FleetLeaseSigner::ephemeral()?
        };
        let sessions = prev
            .map(|p| Arc::clone(&p.sessions))
            .unwrap_or_else(|| Arc::new(Mutex::new(HashMap::new())));
        let client_info = prev
            .map(|p| Arc::clone(&p.client_info))
            .unwrap_or_else(|| Arc::new(Mutex::new(None)));
        Ok(Self {
            config,
            signer,
            sessions,
            client_info,
        })
    }

    fn current_client_name_lower(&self) -> String {
        lock_or_recover(&self.client_info)
            .as_ref()
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "reach-fleet-gateway".to_owned())
    }

    fn get_cached_session(&self, key: &SessionCacheKey) -> Option<CachedUpstreamSession> {
        let mut guard = lock_or_recover(&self.sessions);
        let now = Instant::now();
        guard.retain(|_, v| now.duration_since(v.last_used) <= SESSION_CACHE_IDLE_TTL);
        let entry = guard.get_mut(key)?;
        entry.last_used = now;
        Some(entry.clone())
    }

    fn put_cached_session(&self, key: SessionCacheKey, session: CachedUpstreamSession) {
        let mut guard = lock_or_recover(&self.sessions);
        let now = Instant::now();
        guard.retain(|_, v| now.duration_since(v.last_used) <= SESSION_CACHE_IDLE_TTL);
        if guard.len() >= MAX_SESSION_CACHE_ENTRIES
            && !guard.contains_key(&key)
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(key, session);
    }

    fn invalidate_session(&self, key: &SessionCacheKey) {
        lock_or_recover(&self.sessions).remove(key);
    }
}

/// Incoming HTTP metadata for `/fleet/mcp` requests parsed by `gateway.rs`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FleetHttpRequest {
    pub(super) method: String,
    pub(super) body_framing: RequestBodyFraming,
    pub(super) auth_header: Option<String>,
    /// Safe Reach override headers (`X-Reach-{Mode,Surface,Cwd,Max-Output-Tokens}`) forwarded
    /// upstream on `tools/call`.
    pub(super) forward_headers: Vec<(String, String)>,
}

/// Entry point for `/fleet/mcp` connections dispatched from `relay::gateway`.
pub(super) async fn handle_fleet_request(
    mut local: TcpStream,
    table: GatewayPeerTable,
    req: FleetHttpRequest,
    body_tail: Vec<u8>,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    let head_only = req.method == "HEAD";
    let (auth_opt, fleet_opt) = table.snapshot_auth_and_fleet();

    // Verify gateway Bearer auth before revealing whether fleet is enabled or rejecting methods.
    if let Some(gw_auth) = &auth_opt
        && !gw_auth.verify_header(req.auth_header.as_deref())
    {
        write_http_unauthorized_json_response(
            &mut local,
            r#"{"error":"unauthorized gateway request"}"#,
            head_only,
        )
        .await?;
        return Ok(());
    }

    let Some(fleet) = fleet_opt.filter(|f| f.config.enabled) else {
        write_http_json_response(
            &mut local,
            "404 Not Found",
            r#"{"error":"fleet endpoint '/fleet/mcp' is not enabled on this gateway"}"#,
            head_only,
        )
        .await?;
        return Ok(());
    };

    // Fail-closed invariant: `/fleet/mcp` requires Token Broker (`auth_token_file`) enabled.
    if auth_opt.is_none() {
        write_http_json_response(
            &mut local,
            "503 Service Unavailable",
            r#"{"error":"fleet endpoint requires gateway auth_token_file (Token Broker) enabled"}"#,
            head_only,
        )
        .await?;
        return Ok(());
    }

    if req.method == "DELETE" {
        write_http_json_response(&mut local, "200 OK", r#"{"ok":true}"#, false).await?;
        return Ok(());
    }
    if req.method != "POST" {
        let body = r#"{"error":"use POST for /fleet/mcp JSON-RPC"}"#;
        let resp = if head_only {
            format!(
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, DELETE\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
        } else {
            format!(
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, DELETE\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.write_all(resp.as_bytes())).await;
        let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.shutdown()).await;
        return Ok(());
    }

    let body_bytes =
        match read_bounded_request_body(&mut local, req.body_framing, body_tail, &stop).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Ok(()),
            Err(msg) => {
                let err_body = json!({ "error": msg }).to_string();
                write_http_json_response(&mut local, "400 Bad Request", &err_body, false).await?;
                return Ok(());
            }
        };

    let rpc: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(err) => {
            let resp = jsonrpc_error(Value::Null, -32700, format!("Parse error: {err}"));
            write_http_json_response(&mut local, "200 OK", &resp.to_string(), false).await?;
            return Ok(());
        }
    };

    let Some(obj) = rpc.as_object() else {
        let resp = jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC payload must be an object".to_owned(),
        );
        write_http_json_response(&mut local, "200 OK", &resp.to_string(), false).await?;
        return Ok(());
    };

    let id = obj.get("id").cloned();
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notifications (no id, or notifications/*) return 202 Accepted.
    if id.is_none() || method.starts_with("notifications/") {
        let resp = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.write_all(resp.as_bytes())).await;
        let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.shutdown()).await;
        return Ok(());
    }
    let req_id = id.unwrap_or(Value::Null);

    let response_json = match method {
        "initialize" => {
            if let Some(ci) = params.get("clientInfo").filter(|v| v.is_object()) {
                *lock_or_recover(&fleet.client_info) = Some(ci.clone());
            }
            let proto = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "reach-fleet",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": fleet_instructions(fleet.config.mode, fleet.config.surface),
                }
            })
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": fleet_tools_list(fleet.config.surface, fleet.config.mode),
            }
        }),
        "tools/call" => {
            handle_fleet_tool_call(
                req_id,
                params,
                &table,
                &fleet,
                &req.forward_headers,
                status.as_ref(),
                &stop,
            )
            .await
        }
        other => jsonrpc_error(req_id, -32601, format!("Method not found: {other}")),
    };

    write_http_json_response(&mut local, "200 OK", &response_json.to_string(), false).await?;
    Ok(())
}

async fn handle_fleet_tool_call(
    req_id: Value,
    params: Value,
    table: &GatewayPeerTable,
    fleet: &FleetRuntime,
    forward_headers: &[(String, String)],
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Value {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(req_id, -32602, "Missing tool `name`".to_owned());
    };
    let raw_args = params
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    if tool_name == "SelectNode" {
        return handle_select_node(req_id, &raw_args, table, fleet, status, stop).await;
    }

    let allowed_tool = match fleet.config.surface {
        FleetSurface::Split => matches!(tool_name, "Explore" | "Exec" | "Wait" | "Cancel"),
        FleetSurface::Unified => matches!(tool_name, "Exec" | "Wait" | "Cancel"),
    };
    if !allowed_tool {
        return tool_call_error(
            req_id,
            format!("Unknown fleet tool '{tool_name}'. Use SelectNode to list/bind nodes."),
        );
    }

    // Extract and strip `lease` before forwarding clean standard MCP arguments to target `reach-core`.
    let mut clean_args = raw_args;
    let lease_opt = match clean_args.remove("lease") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s),
        Some(Value::String(_)) => None,
        Some(_) => {
            return tool_call_error(
                req_id,
                "Invalid `lease`: must be a string returned by SelectNode.".to_owned(),
            );
        }
    };

    let target_peer: Arc<PreparedPeer> = match lease_opt {
        Some(lease_token) => {
            let verified = match fleet.signer.verify(&lease_token) {
                Ok(v) => v,
                Err(reason) => {
                    return tool_call_error(
                        req_id,
                        format!(
                            "Invalid lease ({reason}). Call SelectNode({{ node: \"<name>\" }}) to obtain a fresh lease."
                        ),
                    );
                }
            };
            let Some(peer) = table.get_peer(&verified.node) else {
                return tool_call_error(
                    req_id,
                    format!(
                        "Leased node '{}' is no longer configured. Call SelectNode({{}}) to list available nodes.",
                        verified.node
                    ),
                );
            };
            if verified.epoch != peer.lease_epoch {
                return tool_call_error(
                    req_id,
                    format!(
                        "Lease for node '{}' was revoked (epoch mismatch). Call SelectNode({{ node: \"{}\" }}) to renew.",
                        peer.name, peer.name
                    ),
                );
            }
            peer
        }
        None => match fleet.config.mode {
            FleetMode::Strict => {
                let nodes = format_node_list(table);
                return tool_call_error(
                    req_id,
                    format!(
                        "Missing required `lease` in strict fleet mode. Call SelectNode({{ node: \"<name>\" }}) first.\n{nodes}"
                    ),
                );
            }
            FleetMode::AutoDefault => {
                let Some(peer) = table.get_default_peer() else {
                    let nodes = format_node_list(table);
                    return tool_call_error(
                        req_id,
                        format!(
                            "No `lease` provided and no `default_peer` is configured. Call SelectNode({{ node: \"<name>\" }}) first.\n{nodes}"
                        ),
                    );
                };
                peer
            }
        },
    };

    if target_peer.policy == NodePolicy::Paused {
        return tool_call_error(
            req_id,
            format!(
                "Node '{}' is paused by administrator policy. Call SelectNode({{}}) to pick another node.",
                target_peer.name
            ),
        );
    }

    // Defense-in-depth for `NodePolicy::ReadOnly`:
    // - On Split surface, deny `Exec` directly at the gateway (caller uses `Explore`).
    // - On Unified surface, rewrite `Exec` -> `Explore` with `X-Reach-Surface: split` so upstream
    //   `reach-core` enforces a read-only sandbox even if `read_only_token_file` is mis-scoped.
    let (upstream_tool_name, forced_surface) = if target_peer.policy == NodePolicy::ReadOnly
        && tool_name == "Exec"
    {
        match fleet.config.surface {
            FleetSurface::Split => {
                return tool_call_error(
                    req_id,
                    format!(
                        "Node '{}' has policy 'read_only': Exec is denied (use Explore, Wait, or Cancel).",
                        target_peer.name
                    ),
                );
            }
            FleetSurface::Unified => ("Explore", FleetSurface::Split),
        }
    } else {
        (tool_name, fleet.config.surface)
    };

    let Some(broker_token) = target_peer.broker_token.as_ref() else {
        return tool_call_error(
            req_id,
            format!(
                "Node '{}' has no brokered backend token configured.",
                target_peer.name
            ),
        );
    };

    match forward_mcp_tool_call(
        &req_id,
        &target_peer,
        broker_token,
        upstream_tool_name,
        forced_surface,
        Value::Object(clean_args),
        fleet,
        forward_headers,
        status,
        stop,
    )
    .await
    {
        Ok(mut resp) => {
            prefix_tool_result_with_node(&mut resp, &target_peer.name);
            resp
        }
        Err(err) => {
            let sanitized = crate::sanitize::sanitize_tunnel_error(&format!("{err:#}"));
            tool_call_error(
                req_id,
                format!(
                    "[node={}] upstream call failed: {sanitized}",
                    target_peer.name
                ),
            )
        }
    }
}

async fn handle_select_node(
    req_id: Value,
    args: &Map<String, Value>,
    table: &GatewayPeerTable,
    fleet: &FleetRuntime,
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Value {
    let requested = args
        .get("node")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(node_name) = requested else {
        let listing = format_node_list(table);
        return tool_call_ok(
            req_id,
            format!(
                "{listing}\nCall SelectNode({{ node: \"<name>\" }}) to mint a conversation lease."
            ),
        );
    };

    let Some(peer) = table.get_peer(node_name) else {
        let listing = format_node_list(table);
        return tool_call_error(
            req_id,
            format!("Unknown fleet node '{node_name}'.\n{listing}"),
        );
    };

    if peer.policy == NodePolicy::Paused {
        return tool_call_error(
            req_id,
            format!(
                "Node '{}' is paused by administrator policy and cannot issue a lease.",
                peer.name
            ),
        );
    }

    let (lease, exp_unix) =
        fleet
            .signer
            .mint(&peer.name, peer.lease_epoch, fleet.config.lease_ttl_secs);

    // Best-effort fast probe of target host metadata (cached 5m) so the caller learns OS/shell/cwd.
    let env_summary = if let Some(tok) = peer.broker_token.as_ref() {
        probe_peer_env_cached(&peer, tok, fleet, status, stop).await
    } else {
        None
    };

    let snap = peer.status_snapshot();
    let route_info = snap.active_route.as_deref().unwrap_or("unprobed");
    let mut lines = vec![format!(
        "[node={}] lease={} policy={} ttl={}s route={}",
        peer.name, lease, snap.policy, fleet.config.lease_ttl_secs, route_info
    )];
    if let Some(desc) = &peer.description {
        lines.push(format!("description: {desc}"));
    }
    if let Some(env_text) = env_summary {
        lines.push(format!("host_env: {env_text}"));
    }
    let _ = exp_unix;
    let tools_hint = match fleet.config.surface {
        FleetSurface::Split => "Explore/Exec/Wait/Cancel",
        FleetSurface::Unified => "Exec/Wait/Cancel",
    };
    lines.push(format!(
        "Pass `lease: \"{lease}\"` on {tools_hint} calls targeting '{}'.",
        peer.name
    ));
    tool_call_ok(req_id, lines.join("\n"))
}

fn format_node_list(table: &GatewayPeerTable) -> String {
    let snap = table.status_snapshot();
    if snap.peers.is_empty() {
        return "Fleet nodes: (none configured)".to_owned();
    }
    let mut lines = Vec::with_capacity(snap.peers.len() + 1);
    lines.push(format!(
        "Fleet nodes ({}, mode={}):",
        snap.peers.len(),
        snap.fleet_mode.unwrap_or("auto_default")
    ));
    for p in &snap.peers {
        let is_def = snap
            .default_peer
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case(&p.name));
        let def_tag = if is_def { " [default]" } else { "" };
        let route_summary = p
            .routes
            .iter()
            .map(|r| match r.last_rtt_ms {
                Some(ms) if r.healthy => format!("{}({} {}ms)", r.label, r.kind, ms),
                _ if r.healthy => format!("{}({})", r.label, r.kind),
                _ => format!(
                    "{}({} cooldown {}s)",
                    r.label, r.circuit_state, r.cooldown_secs
                ),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let desc = p
            .description
            .as_deref()
            .map(|d| format!(" — {d}"))
            .unwrap_or_default();
        lines.push(format!(
            "- {}{def_tag} [policy={} | routes: {}]{desc}",
            p.name, p.policy, route_summary
        ));
    }
    lines.join("\n")
}

fn peer_routes_signature(peer: &PreparedPeer) -> String {
    let snap = peer.status_snapshot();
    snap.routes
        .iter()
        .map(|r| format!("{}={}:{}", r.label, r.kind, r.target))
        .collect::<Vec<_>>()
        .join("|")
}

fn token_cache_key(
    peer: &PreparedPeer,
    token: &BrokerToken,
    fleet: &FleetRuntime,
) -> SessionCacheKey {
    (
        peer.name.to_ascii_lowercase(),
        sha256(token.header_line().as_bytes()),
        fleet.current_client_name_lower(),
        peer_routes_signature(peer),
    )
}

async fn probe_peer_env_cached(
    peer: &PreparedPeer,
    broker_token: &BrokerToken,
    fleet: &FleetRuntime,
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Option<String> {
    let key = token_cache_key(peer, broker_token, fleet);
    if let Some(cached) = fleet.get_cached_session(&key)
        && cached.env_fetched_at.elapsed() <= ENV_CACHE_TTL
        && cached.env_summary.is_some()
    {
        return cached.env_summary;
    }
    match tokio::time::timeout(
        SELECT_NODE_PROBE_TIMEOUT,
        establish_upstream_session(peer, broker_token, fleet, status, stop),
    )
    .await
    {
        Ok(Ok(sess)) => sess.env_summary,
        _ => None,
    }
}

async fn establish_upstream_session(
    peer: &PreparedPeer,
    broker_token: &BrokerToken,
    fleet: &FleetRuntime,
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Result<CachedUpstreamSession> {
    let client_info = lock_or_recover(&fleet.client_info)
        .clone()
        .unwrap_or_else(|| {
            json!({
                "name": "reach-fleet-gateway",
                "version": env!("CARGO_PKG_VERSION"),
            })
        });
    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": DEFAULT_MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": client_info,
        }
    });
    let init_resp =
        send_upstream_mcp_json(peer, broker_token, None, &[], &init_payload, status, stop)
            .await
            .context("upstream MCP initialize failed")?;

    ensure!(
        (200..300).contains(&init_resp.status_code),
        "upstream MCP initialize returned HTTP {}",
        init_resp.status_code
    );
    let session_id = init_resp.session_id.clone().unwrap_or_default();
    let env_summary = extract_rpc_object(&init_resp, Some(&json!(1)))
        .ok()
        .and_then(|v| {
            v.get("result")
                .and_then(|r| r.get("instructions"))
                .and_then(Value::as_str)
                .map(summarize_env_instructions)
        });

    if !session_id.is_empty() {
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        let _ = send_upstream_mcp_json(
            peer,
            broker_token,
            Some(&session_id),
            &[],
            &notif,
            status,
            stop,
        )
        .await;
    }

    let now = Instant::now();
    let cached = CachedUpstreamSession {
        session_id,
        env_summary,
        env_fetched_at: now,
        last_used: now,
    };
    fleet.put_cached_session(token_cache_key(peer, broker_token, fleet), cached.clone());
    Ok(cached)
}

fn summarize_env_instructions(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("").trim();
    if first_line.len() <= 180 {
        first_line.to_owned()
    } else {
        let mut end = 180;
        while end > 0 && !first_line.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &first_line[..end])
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_mcp_tool_call(
    req_id: &Value,
    peer: &PreparedPeer,
    broker_token: &BrokerToken,
    tool_name: &str,
    effective_surface: FleetSurface,
    arguments: Value,
    fleet: &FleetRuntime,
    forward_headers: &[(String, String)],
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Result<Value> {
    let cache_key = token_cache_key(peer, broker_token, fleet);
    let mut session = match fleet.get_cached_session(&cache_key) {
        Some(s) => s,
        None => establish_upstream_session(peer, broker_token, fleet, status, stop).await?,
    };

    let call_payload = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });

    // Always force gateway-owned `X-Reach-Surface` (stripping any client-supplied value).
    let mut effective_headers: Vec<(String, String)> = forward_headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("x-reach-surface"))
        .cloned()
        .collect();
    effective_headers.push((
        "X-Reach-Surface".to_owned(),
        effective_surface.as_str().to_owned(),
    ));

    let sid_opt = (!session.session_id.is_empty()).then_some(session.session_id.as_str());
    let mut resp = send_upstream_mcp_json(
        peer,
        broker_token,
        sid_opt,
        &effective_headers,
        &call_payload,
        status,
        stop,
    )
    .await?;

    // If upstream restarted and evicted our cached Mcp-Session-Id, re-initialize and retry once.
    if (resp.status_code == 400 || resp.status_code == 404) && !session.session_id.is_empty() {
        fleet.invalidate_session(&cache_key);
        session = establish_upstream_session(peer, broker_token, fleet, status, stop).await?;
        let retry_sid = (!session.session_id.is_empty()).then_some(session.session_id.as_str());
        resp = send_upstream_mcp_json(
            peer,
            broker_token,
            retry_sid,
            &effective_headers,
            &call_payload,
            status,
            stop,
        )
        .await?;
    }

    ensure!(
        (200..300).contains(&resp.status_code),
        "upstream /mcp returned HTTP {}",
        resp.status_code
    );
    let mut rpc_val = extract_rpc_object(&resp, Some(req_id))?;
    if let Some(obj) = rpc_val.as_object_mut() {
        obj.insert("id".to_owned(), req_id.clone());
    }
    Ok(rpc_val)
}

struct UpstreamHttpResponse {
    status_code: u16,
    content_type: String,
    session_id: Option<String>,
    body: Vec<u8>,
}

async fn send_upstream_mcp_json(
    peer: &PreparedPeer,
    broker_token: &BrokerToken,
    session_id: Option<&str>,
    forward_headers: &[(String, String)],
    payload: &Value,
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Result<UpstreamHttpResponse> {
    let body_bytes = serde_json::to_vec(payload)?;
    let mut head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n{}",
        body_bytes.len(),
        broker_token.header_line()
    );
    if let Some(sid) = session_id {
        head.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    for (k, v) in forward_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    let _stream_guard = status.map(ConnectStatus::enter_stream);
    let upstream = match dial_peer_routes(&peer.name, &peer.routes, stop).await {
        RouteDialOutcome::Connected(dialed) => dialed.stream,
        RouteDialOutcome::Cancelled => bail!("gateway shutting down"),
        RouteDialOutcome::Failed { err, .. } => return Err(err),
    };

    if let Some(st) = status {
        let metrics = st.metrics();
        let mut metered = MeteredStream::new(
            upstream,
            Arc::clone(&metrics.bytes_rx),
            Arc::clone(&metrics.bytes_tx),
        );
        execute_upstream_http_io(&mut metered, head.as_bytes(), &body_bytes, stop).await
    } else {
        let mut stream = upstream;
        execute_upstream_http_io(&mut stream, head.as_bytes(), &body_bytes, stop).await
    }
}

async fn execute_upstream_http_io<S>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
    stop: &CancellationToken,
) -> Result<UpstreamHttpResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.write_all(head))
        .await
        .context("timed out writing upstream MCP request head")??;
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.write_all(body))
        .await
        .context("timed out writing upstream MCP request body")??;
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.flush())
        .await
        .context("timed out flushing upstream MCP request")??;

    // Read full response head + body (up to MAX_UPSTREAM_RESPONSE_BYTES; no short first-byte
    // timeout because MCP tool calls may run for minutes).
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let head_end;
    loop {
        if let Some(end) = find_header_end(&raw) {
            head_end = end;
            break;
        }
        ensure!(
            raw.len() < 64 * 1024,
            "upstream HTTP response head too large"
        );
        let n = tokio::select! {
            _ = stop.cancelled() => bail!("gateway shutting down"),
            r = stream.read(&mut chunk) => r.context("failed reading upstream MCP response head")?,
        };
        ensure!(
            n > 0,
            "upstream closed connection before sending HTTP headers"
        );
        raw.extend_from_slice(&chunk[..n]);
    }

    let head_str = std::str::from_utf8(&raw[..head_end - 4])
        .context("upstream HTTP response head is not UTF-8")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed upstream HTTP status line"))?;

    let mut content_type = String::new();
    let mut session_id = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let v = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = v.to_ascii_lowercase();
            } else if name.eq_ignore_ascii_case("mcp-session-id")
                && !v.is_empty()
                && v.len() <= 256
                && v.bytes().all(|b| b > 0x20 && b < 0x7f)
            {
                session_id = Some(v.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                let cl = v
                    .parse::<usize>()
                    .context("malformed upstream Content-Length header")?;
                if let Some(prev) = content_length {
                    ensure!(
                        prev == cl,
                        "conflicting duplicate upstream Content-Length headers"
                    );
                }
                content_length = Some(cl);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let mut tail = raw.split_off(head_end);
    let body_out = if is_chunked {
        read_chunked_body(stream, tail, MAX_UPSTREAM_RESPONSE_BYTES, stop).await?
    } else if let Some(cl) = content_length {
        ensure!(
            cl <= MAX_UPSTREAM_RESPONSE_BYTES,
            "upstream MCP response exceeds 16 MiB cap"
        );
        while tail.len() < cl {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway shutting down"),
                r = stream.read(&mut chunk) => r.context("failed reading upstream MCP body")?,
            };
            ensure!(
                n > 0,
                "upstream closed connection before sending full Content-Length body"
            );
            tail.extend_from_slice(&chunk[..n]);
        }
        tail.truncate(cl);
        tail
    } else if matches!(status_code, 202 | 204 | 304) {
        Vec::new()
    } else {
        ensure!(
            tail.len() <= MAX_UPSTREAM_RESPONSE_BYTES,
            "upstream MCP response exceeds 16 MiB cap"
        );
        loop {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway shutting down"),
                r = stream.read(&mut chunk) => r.context("failed reading upstream MCP body")?,
            };
            if n == 0 {
                break;
            }
            ensure!(
                tail.len().saturating_add(n) <= MAX_UPSTREAM_RESPONSE_BYTES,
                "upstream MCP response exceeds 16 MiB cap"
            );
            tail.extend_from_slice(&chunk[..n]);
        }
        tail
    };

    Ok(UpstreamHttpResponse {
        status_code,
        content_type,
        session_id,
        body: body_out,
    })
}

fn extract_rpc_object(resp: &UpstreamHttpResponse, expected_id: Option<&Value>) -> Result<Value> {
    if resp.content_type.contains("text/event-stream") {
        let text =
            std::str::from_utf8(&resp.body).context("upstream SSE response is not valid UTF-8")?;
        let mut last_rpc: Option<Value> = None;
        let mut cur_data = String::new();
        for raw_line in text.lines().chain(std::iter::once("")) {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                let payload = cur_data.trim();
                if !payload.is_empty()
                    && let Ok(val) = serde_json::from_str::<Value>(payload)
                    && (val.get("result").is_some() || val.get("error").is_some())
                {
                    if expected_id.is_some_and(|eid| val.get("id") == Some(eid)) {
                        return Ok(val);
                    }
                    last_rpc = Some(val);
                }
                cur_data.clear();
            } else if let Some(rest) = line.strip_prefix("data:") {
                if !cur_data.is_empty() {
                    cur_data.push('\n');
                }
                cur_data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        last_rpc.ok_or_else(|| anyhow!("upstream SSE stream contained no JSON-RPC response event"))
    } else {
        serde_json::from_slice(&resp.body).context("upstream MCP response is not valid JSON")
    }
}

/// Prefix the first text content block of an MCP `tools/call` result with `[node=<name>]\n`.
pub fn prefix_tool_result_with_node(rpc_response: &mut Value, node_name: &str) {
    let prefix = format!("[node={node_name}]");
    let Some(content) = rpc_response
        .get_mut("result")
        .and_then(|r| r.get_mut("content"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for item in content.iter_mut() {
        let is_text = item
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "text");
        if is_text
            && let Some(text_val) = item.get("text").and_then(Value::as_str)
            && !text_val.starts_with(&prefix)
        {
            let prefixed = if text_val.is_empty() {
                prefix.clone()
            } else {
                format!("{prefix}\n{text_val}")
            };
            if let Some(obj) = item.as_object_mut() {
                obj.insert("text".to_owned(), Value::String(prefixed));
            }
            return;
        }
    }
}

async fn read_bounded_request_body(
    local: &mut TcpStream,
    framing: RequestBodyFraming,
    mut buf: Vec<u8>,
    stop: &CancellationToken,
) -> std::result::Result<Option<Vec<u8>>, String> {
    match framing {
        RequestBodyFraming::None => {
            if !buf.is_empty() {
                return Err("HTTP pipelining or unexpected request body rejected".to_owned());
            }
            Ok(Some(Vec::new()))
        }
        RequestBodyFraming::WebSocketUpgrade => {
            Err("WebSocket Upgrade is not supported on /fleet/mcp".to_owned())
        }
        RequestBodyFraming::ContentLength(cl) => {
            let Ok(target_len) = usize::try_from(cl) else {
                return Err("Content-Length overflow".to_owned());
            };
            if target_len > MAX_FLEET_REQUEST_BODY_BYTES {
                return Err(format!(
                    "request body ({target_len} B) exceeds {MAX_FLEET_REQUEST_BODY_BYTES} B limit"
                ));
            }
            if buf.len() > target_len {
                return Err("HTTP pipelining past Content-Length rejected".to_owned());
            }
            let deadline = tokio::time::Instant::now() + REQUEST_BODY_READ_TIMEOUT;
            let mut tmp = [0u8; 8192];
            while buf.len() < target_len {
                let want = (target_len - buf.len()).min(tmp.len());
                let n = tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    res = tokio::time::timeout_at(deadline, local.read(&mut tmp[..want])) => match res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(format!("request body read error: {e}")),
                        Err(_) => return Err("timed out reading request body".to_owned()),
                    }
                };
                if n == 0 {
                    return Err("truncated HTTP request body".to_owned());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Some(buf))
        }
        RequestBodyFraming::Chunked => {
            match tokio::time::timeout(
                REQUEST_BODY_READ_TIMEOUT,
                read_chunked_body(local, buf, MAX_FLEET_REQUEST_BODY_BYTES, stop),
            )
            .await
            {
                Ok(Ok(out)) => Ok(Some(out)),
                Ok(Err(e)) => Err(format!("chunked request body error: {e}")),
                Err(_) => Err("timed out reading chunked request body".to_owned()),
            }
        }
    }
}

async fn read_chunked_body<S>(
    stream: &mut S,
    mut buf: Vec<u8>,
    max_bytes: usize,
    stop: &CancellationToken,
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        // Read until chunk-size line CRLF.
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            ensure!(buf.len() < 4096, "chunk size line too long");
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("cancelled"),
                r = stream.read(&mut tmp) => r?,
            };
            ensure!(n > 0, "unexpected EOF in chunk size line");
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..crlf])
            .context("non-UTF-8 chunk size line")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_line, 16).context("invalid hex chunk size")?;
        buf.drain(..crlf + 2);

        if chunk_size == 0 {
            // Drain optional trailers ending in CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    break;
                }
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                ensure!(buf.len() < 16 * 1024, "chunked trailer too large");
                let n = tokio::select! {
                    _ = stop.cancelled() => bail!("cancelled"),
                    r = stream.read(&mut tmp) => r?,
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            return Ok(out);
        }

        ensure!(
            out.len().saturating_add(chunk_size) <= max_bytes,
            "chunked body exceeds {max_bytes} B limit"
        );
        let need = chunk_size + 2;
        while buf.len() < need {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("cancelled"),
                r = stream.read(&mut tmp) => r?,
            };
            ensure!(n > 0, "unexpected EOF inside chunk payload");
            buf.extend_from_slice(&tmp[..n]);
        }
        ensure!(
            &buf[chunk_size..chunk_size + 2] == b"\r\n",
            "missing CRLF after chunk payload"
        );
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..need);
    }
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn tool_call_ok(id: Value, text: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }
    })
}

fn tool_call_error(id: Value, text: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": true
        }
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_lease_mint_verify_supports_dotted_nodes_expiry_and_tamper_rejection() {
        let signer = FleetLeaseSigner::from_raw_key([0x42; 32]);
        let (tok, exp) = signer.mint_at("prod.tokyo-1", 7, 1_700_000_000, 3_600);
        assert_eq!(exp, 1_700_003_600);
        let verified = signer.verify_at(&tok, 1_700_000_100).unwrap();
        assert_eq!(verified.node, "prod.tokyo-1");
        assert_eq!(verified.epoch, 7);
        assert_eq!(verified.exp_unix, exp);

        // Expired lease rejected
        assert!(signer.verify_at(&tok, exp + 1).is_err());

        // Tampered node rejected
        let tampered_node = tok.replacen("prod.tokyo-1", "prod.tokyo-2", 1);
        assert!(signer.verify_at(&tampered_node, 1_700_000_100).is_err());

        // Tampered epoch rejected
        let tampered_epoch = tok.replacen(".7.", ".8.", 1);
        assert!(signer.verify_at(&tampered_epoch, 1_700_000_100).is_err());

        // Wrong key rejected
        let other = FleetLeaseSigner::from_raw_key([0x99; 32]);
        assert!(other.verify_at(&tok, 1_700_000_100).is_err());
    }

    #[test]
    fn fleet_lease_key_persists_and_reloads_atomically() {
        let dir = std::env::temp_dir().join(format!("reach-fleet-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key_path = dir.join("fleet-lease.key");

        let s1 = FleetLeaseSigner::load_or_create(&key_path).unwrap();
        let (tok, _) = s1.mint_at("desktop", 2, 1_700_000_000, 600);

        let s2 = FleetLeaseSigner::load_or_create(&key_path).unwrap();
        let v = s2.verify_at(&tok, 1_700_000_100).unwrap();
        assert_eq!(v.node, "desktop");
        assert_eq!(v.epoch, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_tool_result_with_node_prefixes_once() {
        let mut resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{ "type": "text", "text": "hello world" }]
            }
        });
        prefix_tool_result_with_node(&mut resp, "desktop");
        assert_eq!(
            resp["result"]["content"][0]["text"],
            "[node=desktop]\nhello world"
        );
        // Idempotent: second call does not double-prefix.
        prefix_tool_result_with_node(&mut resp, "desktop");
        assert_eq!(
            resp["result"]["content"][0]["text"],
            "[node=desktop]\nhello world"
        );
    }

    #[test]
    fn extract_rpc_object_parses_sse_event_stream() {
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n";
        let resp = UpstreamHttpResponse {
            status_code: 200,
            content_type: "text/event-stream".to_owned(),
            session_id: Some("sess-1".to_owned()),
            body: sse.to_vec(),
        };
        let v = extract_rpc_object(&resp, Some(&json!(7))).unwrap();
        assert_eq!(v["result"]["content"][0]["text"], "ok");
    }
}
