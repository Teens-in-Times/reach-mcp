//! Endpoint configuration types and optional Two-Tier `advanced` structs for `reach-connect`.

use crate::{
    relay::{
        RelayTransport,
        fleet::DEFAULT_FLEET_LEASE_TTL_SECS,
        fleet_schema::{FleetMode, FleetSurface},
        gateway_auth::NodePolicy,
        proto::AuthAlgorithm,
        ws::DEFAULT_WS_PATH,
    },
    tls::{
        cert::DEFAULT_RELOAD_POLL_SECS,
        listener::{DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS},
        mtls::MtlsMode,
    },
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};

pub const DEFAULT_RELAY_PORT: u16 = 443;
pub const DEFAULT_RELAY_MAX_STREAMS: usize = 64;
pub const MAX_RELAY_MAX_STREAMS: usize = crate::forward::MAX_YAMUX_STREAMS;

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    Single(String),
    Multiple(Vec<String>),
}

fn de_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<StringOrVec>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(StringOrVec::Single(s)) => Ok(vec![s]),
        Some(StringOrVec::Multiple(v)) => Ok(v),
    }
}

fn de_string_or_vec_nonempty<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::Single(s) => Ok(vec![s]),
        StringOrVec::Multiple(v) if !v.is_empty() => Ok(v),
        StringOrVec::Multiple(_) => Err(serde::de::Error::custom(
            "pinned_spki_sha256 array must not be empty",
        )),
    }
}

fn ser_single_or_vec<S>(pins: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if pins.len() == 1 {
        serializer.serialize_str(&pins[0])
    } else {
        pins.serialize(serializer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointConfig {
    Ssh(SshEndpointConfig),
    Tls(TlsEndpointConfig),
    Relay(RelayEndpointConfig),
    Proxy(ProxyEndpointConfig),
    Gateway(GatewayEndpointConfig),
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshEndpointConfig {
    #[serde(default = "default_endpoint_name")]
    pub name: String,
    pub host: String,
    pub hostname: String,
    pub host_key_alias: String,
    pub remote_port: u16,
    /// Optional per-endpoint local target override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    /// Optional outbound proxy URI (`socks5://...`, `socks5h://...`, `http://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Optional SSH port override (passes `-p <port>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Optional SSH username override (passes `-l <user>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional SSH private key file override (passes `-i <path>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<PathBuf>,
    /// Optional remote bind address for `-R` forwarding (defaults to `127.0.0.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bind_addr: Option<String>,
    /// Optional `ServerAliveInterval` in seconds (defaults to `10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_alive_interval: Option<u16>,
    /// Optional `ServerAliveCountMax` count (defaults to `4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_alive_count_max: Option<u16>,
}

/// Optional tuning knobs for direct TLS endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsAdvanced {
    #[serde(default = "default_reload_poll_secs")]
    pub reload_poll_secs: u64,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default)]
    pub ipv6_only: bool,
}

impl Default for TlsAdvanced {
    fn default() -> Self {
        Self {
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            ipv6_only: false,
        }
    }
}

impl TlsAdvanced {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsEndpointConfig {
    #[serde(default = "default_tls_endpoint_name")]
    pub name: String,
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub mtls: MtlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_spki_sha256: Vec<String>,
    /// Optional per-endpoint local target override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "TlsAdvanced::is_default")]
    pub advanced: TlsAdvanced,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum RelayAuthConfig {
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
}

impl From<RelayAuthConfig> for AuthAlgorithm {
    fn from(value: RelayAuthConfig) -> Self {
        match value {
            RelayAuthConfig::Ed25519 => Self::Ed25519,
            RelayAuthConfig::HmacSha256 => Self::HmacSha256,
        }
    }
}

/// Optional tuning knobs for outbound relay endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAdvanced {
    #[serde(default = "default_reload_poll_secs")]
    pub reload_poll_secs: u64,
    #[serde(default = "default_max_streams")]
    pub max_streams: usize,
    #[serde(default = "default_ws_path")]
    pub ws_path: String,
    /// Optional per-stream yamux receive window in bytes (`262_144..=4_194_304`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yamux_window_bytes: Option<usize>,
}

impl Default for RelayAdvanced {
    fn default() -> Self {
        Self {
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
            max_streams: DEFAULT_RELAY_MAX_STREAMS,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            yamux_window_bytes: None,
        }
    }
}

impl RelayAdvanced {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEndpointConfig {
    #[serde(default = "default_relay_endpoint_name")]
    pub name: String,
    pub relay_host: String,
    #[serde(default = "default_relay_port")]
    pub relay_port: u16,
    pub control_sni: String,
    pub node_id: String,
    pub sni_label: String,
    #[serde(default)]
    pub auth: RelayAuthConfig,
    pub key_file: PathBuf,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
    #[serde(default)]
    pub mtls: MtlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default)]
    pub transport: RelayTransport,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "de_string_or_vec",
        serialize_with = "ser_single_or_vec"
    )]
    pub relay_spki_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Optional per-endpoint local target override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "RelayAdvanced::is_default")]
    pub advanced: RelayAdvanced,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyEndpointConfig {
    #[serde(default = "default_proxy_endpoint_name")]
    pub name: String,
    pub listen: SocketAddr,
    pub relay_host: String,
    #[serde(default = "default_relay_port")]
    pub relay_port: u16,
    pub sni: String,
    #[serde(
        deserialize_with = "de_string_or_vec_nonempty",
        serialize_with = "ser_single_or_vec"
    )]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
}

fn default_endpoint_name() -> String {
    "ssh".to_owned()
}

fn default_tls_endpoint_name() -> String {
    "tls".to_owned()
}

fn default_relay_endpoint_name() -> String {
    "relay".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayLocalRouteConfig {
    pub target: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayTlsRouteConfig {
    pub host: String,
    #[serde(default = "default_relay_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "de_string_or_vec",
        serialize_with = "ser_single_or_vec"
    )]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GatewayRouteConfig {
    Local(GatewayLocalRouteConfig),
    Tls(GatewayTlsRouteConfig),
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn default_fleet_lease_ttl_secs() -> u64 {
    DEFAULT_FLEET_LEASE_TTL_SECS
}

/// Optional `/fleet/mcp` stateless signed-lease routing configuration on a Gateway endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayFleetConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: FleetMode,
    #[serde(default)]
    pub surface: FleetSurface,
    #[serde(default = "default_fleet_lease_ttl_secs")]
    pub lease_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_key_file: Option<PathBuf>,
}

impl Default for GatewayFleetConfig {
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPeerConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "NodePolicy::is_full")]
    pub policy: NodePolicy,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub lease_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<GatewayRouteConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "de_string_or_vec",
        serialize_with = "ser_single_or_vec"
    )]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayEndpointConfig {
    #[serde(default = "default_gateway_endpoint_name")]
    pub name: String,
    pub listen: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<GatewayFleetConfig>,
    #[serde(default)]
    pub peers: Vec<GatewayPeerConfig>,
}

fn default_proxy_endpoint_name() -> String {
    "proxy".to_owned()
}

fn default_gateway_endpoint_name() -> String {
    "gateway".to_owned()
}

fn default_relay_port() -> u16 {
    DEFAULT_RELAY_PORT
}

fn default_ws_path() -> String {
    DEFAULT_WS_PATH.to_owned()
}

fn default_max_streams() -> usize {
    DEFAULT_RELAY_MAX_STREAMS
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_handshake_timeout_ms() -> u64 {
    DEFAULT_HANDSHAKE_TIMEOUT_MS
}

fn default_reload_poll_secs() -> u64 {
    DEFAULT_RELOAD_POLL_SECS
}
