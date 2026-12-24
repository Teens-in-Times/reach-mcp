//! Configuration types, validation, relative path resolution, and legacy reach config migration.

use crate::{
    crypto::decode_sha256_hex,
    dialer::ProxyConfig,
    relay::{
        RelayTransport, host::RelayHostConfig, proto::AuthAlgorithm, proxy::ProxyClientConfig,
        server::sni::validate_sni_hostname, ws::DEFAULT_WS_PATH,
    },
    sanitize::is_safe_ssh_token,
    tls::{
        cert::{DEFAULT_RELOAD_POLL_SECS, MIN_RELOAD_POLL_SECS},
        listener::{
            DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_MAX_CONNECTIONS, MAX_HANDSHAKE_TIMEOUT_MS,
            MAX_MAX_CONNECTIONS, MIN_HANDSHAKE_TIMEOUT_MS, MIN_MAX_CONNECTIONS, TlsListenerConfig,
        },
        mtls::{MtlsConfig, MtlsMode},
        server::TlsServerConfig,
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

pub const DEFAULT_RELAY_PORT: u16 = 443;
pub const DEFAULT_RELAY_MAX_STREAMS: usize = 64;
pub const MAX_RELAY_MAX_STREAMS: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectConfig {
    /// Default local `reach` MCP target address (e.g. `127.0.0.1:42373`).
    pub target: SocketAddr,
    /// Optional path to persist atomic multi-endpoint status snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_file: Option<PathBuf>,
    /// Optional path to persist the daemon PID file (`serve` / `stop` / `status`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_file: Option<PathBuf>,
    /// One or more reverse-tunnel endpoints managed concurrently.
    pub endpoints: Vec<EndpointConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointConfig {
    Ssh(SshEndpointConfig),
    Tls(TlsEndpointConfig),
    Relay(RelayEndpointConfig),
    Proxy(ProxyEndpointConfig),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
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
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsEndpointConfig {
    #[serde(default = "default_tls_endpoint_name")]
    pub name: String,
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub ipv6_only: bool,
    #[serde(default = "default_tls13_only")]
    pub tls13_only: bool,
    #[serde(default)]
    pub mtls: MtlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_reload_poll_secs")]
    pub reload_poll_secs: u64,
    /// Optional per-endpoint local target override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum RelayAuthConfig {
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "hmac-sha256", alias = "hmac", alias = "psk")]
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

#[derive(Clone, Debug, Deserialize, Serialize)]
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
    #[serde(default = "default_tls13_only")]
    pub tls13_only: bool,
    #[serde(default)]
    pub mtls: MtlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_spki_sha256: Vec<String>,
    #[serde(default = "default_reload_poll_secs")]
    pub reload_poll_secs: u64,
    #[serde(default)]
    pub transport: RelayTransport,
    #[serde(default = "default_ws_path")]
    pub ws_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_spki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_ca: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default = "default_max_streams")]
    pub max_streams: usize,
    /// Optional per-endpoint local target override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SocketAddr>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyEndpointConfig {
    #[serde(default = "default_proxy_endpoint_name")]
    pub name: String,
    pub listen: SocketAddr,
    pub relay_host: String,
    #[serde(default = "default_relay_port")]
    pub relay_port: u16,
    pub sni: String,
    pub pinned_spki_sha256: String,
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

fn default_proxy_endpoint_name() -> String {
    "proxy".to_owned()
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

fn default_tls13_only() -> bool {
    true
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

fn validate_endpoint_name(name: &str) -> Result<()> {
    ensure!(
        !name.trim().is_empty() && !name.chars().any(char::is_control),
        "endpoint name must be non-empty without control characters"
    );
    Ok(())
}

fn validate_host_field(endpoint_name: &str, field: &str, value: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "endpoint '{endpoint_name}': {field} must be non-empty without whitespace or control characters"
    );
    Ok(())
}

fn resolve_rel_path(base_dir: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() && path.is_relative() {
        *path = base_dir.join(&*path);
    }
}

fn resolve_opt_rel_path(base_dir: &Path, path: &mut Option<PathBuf>) {
    if let Some(p) = path.as_mut() {
        resolve_rel_path(base_dir, p);
    }
}

impl SshEndpointConfig {
    pub fn validate(&self, default_target: SocketAddr) -> Result<()> {
        validate_endpoint_name(&self.name)?;
        let effective_target = self.effective_target(default_target);
        ensure!(
            effective_target.port() > 0,
            "endpoint '{}': target port must be positive",
            self.name
        );
        ensure!(
            self.remote_port > 0,
            "endpoint '{}': remote_port must be positive",
            self.name
        );
        for (field, value) in [
            ("host", self.host.as_str()),
            ("hostname", self.hostname.as_str()),
            ("host_key_alias", self.host_key_alias.as_str()),
        ] {
            ensure!(
                is_safe_ssh_token(value),
                "endpoint '{}': {field} must be non-empty, without whitespace/control chars or leading '-'",
                self.name
            );
        }
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw)
                .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        }
        Ok(())
    }

    pub fn effective_target(&self, default_target: SocketAddr) -> SocketAddr {
        self.target.unwrap_or(default_target)
    }
}

impl TlsEndpointConfig {
    pub fn validate(&self, default_target: SocketAddr) -> Result<()> {
        validate_endpoint_name(&self.name)?;
        let effective_target = self.effective_target(default_target);
        ensure!(
            effective_target.port() > 0,
            "endpoint '{}': target port must be positive",
            self.name
        );
        ensure!(
            self.listen.port() > 0,
            "endpoint '{}': listen port must be positive",
            self.name
        );
        ensure!(
            !self.cert.as_os_str().is_empty(),
            "endpoint '{}': cert path must not be empty",
            self.name
        );
        ensure!(
            !self.key.as_os_str().is_empty(),
            "endpoint '{}': key path must not be empty",
            self.name
        );
        ensure!(
            (MIN_MAX_CONNECTIONS..=MAX_MAX_CONNECTIONS).contains(&self.max_connections),
            "endpoint '{}': max_connections must be between {MIN_MAX_CONNECTIONS} and {MAX_MAX_CONNECTIONS}",
            self.name
        );
        ensure!(
            (MIN_HANDSHAKE_TIMEOUT_MS..=MAX_HANDSHAKE_TIMEOUT_MS)
                .contains(&self.handshake_timeout_ms),
            "endpoint '{}': handshake_timeout_ms must be between {MIN_HANDSHAKE_TIMEOUT_MS} and {MAX_HANDSHAKE_TIMEOUT_MS}",
            self.name
        );
        ensure!(
            self.reload_poll_secs >= MIN_RELOAD_POLL_SECS,
            "endpoint '{}': reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}",
            self.name
        );
        self.to_mtls_config()
            .validate_and_parse_pins()
            .with_context(|| format!("endpoint '{}': invalid mTLS configuration", self.name))?;
        Ok(())
    }

    pub fn effective_target(&self, default_target: SocketAddr) -> SocketAddr {
        self.target.unwrap_or(default_target)
    }

    pub fn to_mtls_config(&self) -> MtlsConfig {
        MtlsConfig {
            mode: self.mtls,
            client_ca_path: self.client_ca.clone(),
            pinned_spki_sha256: self.pinned_spki_sha256.clone(),
        }
    }

    pub fn to_server_config(&self) -> TlsServerConfig {
        TlsServerConfig {
            cert_path: self.cert.clone(),
            key_path: self.key.clone(),
            tls13_only: self.tls13_only,
            mtls: self.to_mtls_config(),
            reload_poll_secs: self.reload_poll_secs,
        }
    }

    pub fn to_listener_config(&self, default_target: SocketAddr) -> TlsListenerConfig {
        TlsListenerConfig {
            name: self.name.clone(),
            listen: self.listen,
            target: self.effective_target(default_target),
            ipv6_only: self.ipv6_only,
            max_connections: self.max_connections,
            handshake_timeout: Duration::from_millis(self.handshake_timeout_ms),
        }
    }
}

impl RelayEndpointConfig {
    pub fn validate(&self, default_target: SocketAddr) -> Result<()> {
        validate_endpoint_name(&self.name)?;
        let effective_target = self.effective_target(default_target);
        ensure!(
            effective_target.port() > 0,
            "endpoint '{}': target port must be positive",
            self.name
        );
        validate_host_field(&self.name, "relay_host", &self.relay_host)?;
        ensure!(
            self.relay_port > 0,
            "endpoint '{}': relay_port must be positive",
            self.name
        );
        validate_sni_hostname(&self.control_sni)
            .with_context(|| format!("endpoint '{}': invalid control_sni", self.name))?;
        validate_sni_hostname(&self.sni_label)
            .with_context(|| format!("endpoint '{}': invalid sni_label", self.name))?;
        ensure!(
            !self.node_id.trim().is_empty()
                && !self.node_id.chars().any(char::is_control)
                && !self.node_id.as_bytes().contains(&0),
            "endpoint '{}': node_id must be non-empty without control/NUL characters",
            self.name
        );
        for (field, path) in [
            ("key_file", &self.key_file),
            ("tls_cert", &self.tls_cert),
            ("tls_key", &self.tls_key),
        ] {
            ensure!(
                !path.as_os_str().is_empty(),
                "endpoint '{}': {field} path must not be empty",
                self.name
            );
        }
        ensure!(
            self.reload_poll_secs >= MIN_RELOAD_POLL_SECS,
            "endpoint '{}': reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}",
            self.name
        );
        ensure!(
            self.ws_path.starts_with('/')
                && !self
                    .ws_path
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()),
            "endpoint '{}': ws_path must start with '/' without whitespace or control characters",
            self.name
        );
        if let Some(pin) = &self.relay_spki_sha256 {
            decode_sha256_hex(pin)
                .with_context(|| format!("endpoint '{}': invalid relay_spki_sha256", self.name))?;
        }
        if let Some(ca) = &self.relay_ca {
            ensure!(
                !ca.as_os_str().is_empty(),
                "endpoint '{}': relay_ca path must not be empty",
                self.name
            );
        }
        ensure!(
            self.relay_spki_sha256.is_some() || self.relay_ca.is_some(),
            "endpoint '{}': relay requires at least one of relay_spki_sha256 or relay_ca",
            self.name
        );
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw)
                .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        }
        ensure!(
            (1..=MAX_RELAY_MAX_STREAMS).contains(&self.max_streams),
            "endpoint '{}': max_streams must be between 1 and {MAX_RELAY_MAX_STREAMS}",
            self.name
        );
        self.to_mtls_config()
            .validate_and_parse_pins()
            .with_context(|| format!("endpoint '{}': invalid mTLS configuration", self.name))?;
        Ok(())
    }

    pub fn effective_target(&self, default_target: SocketAddr) -> SocketAddr {
        self.target.unwrap_or(default_target)
    }

    pub fn to_mtls_config(&self) -> MtlsConfig {
        MtlsConfig {
            mode: self.mtls,
            client_ca_path: self.client_ca.clone(),
            pinned_spki_sha256: self.pinned_spki_sha256.clone(),
        }
    }

    pub fn to_server_config(&self) -> TlsServerConfig {
        TlsServerConfig {
            cert_path: self.tls_cert.clone(),
            key_path: self.tls_key.clone(),
            tls13_only: self.tls13_only,
            mtls: self.to_mtls_config(),
            reload_poll_secs: self.reload_poll_secs,
        }
    }

    pub fn to_relay_host_config(&self, default_target: SocketAddr) -> Result<RelayHostConfig> {
        let proxy = self
            .proxy
            .as_deref()
            .map(ProxyConfig::parse)
            .transpose()
            .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        let relay_spki_sha256 = self
            .relay_spki_sha256
            .as_deref()
            .map(decode_sha256_hex)
            .transpose()
            .with_context(|| format!("endpoint '{}': invalid relay_spki_sha256", self.name))?;
        Ok(RelayHostConfig {
            relay_host: self.relay_host.clone(),
            relay_port: self.relay_port,
            control_sni: self.control_sni.clone(),
            node_id: self.node_id.clone(),
            sni_label: self.sni_label.clone(),
            auth_alg: self.auth.into(),
            key_file: self.key_file.clone(),
            transport: self.transport,
            ws_path: self.ws_path.clone(),
            relay_spki_sha256,
            relay_ca_cert: self.relay_ca.clone(),
            proxy,
            target: self.effective_target(default_target),
            max_streams: self.max_streams,
        })
    }
}

impl ProxyEndpointConfig {
    pub fn validate(&self) -> Result<()> {
        validate_endpoint_name(&self.name)?;
        ensure!(
            self.listen.port() > 0,
            "endpoint '{}': listen port must be positive",
            self.name
        );
        validate_host_field(&self.name, "relay_host", &self.relay_host)?;
        ensure!(
            self.relay_port > 0,
            "endpoint '{}': relay_port must be positive",
            self.name
        );
        validate_sni_hostname(&self.sni)
            .with_context(|| format!("endpoint '{}': invalid sni", self.name))?;
        decode_sha256_hex(&self.pinned_spki_sha256)
            .with_context(|| format!("endpoint '{}': invalid pinned_spki_sha256", self.name))?;
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw)
                .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        }
        match (&self.client_cert, &self.client_key) {
            (Some(cert), Some(key)) => {
                ensure!(
                    !cert.as_os_str().is_empty(),
                    "endpoint '{}': client_cert path must not be empty",
                    self.name
                );
                ensure!(
                    !key.as_os_str().is_empty(),
                    "endpoint '{}': client_key path must not be empty",
                    self.name
                );
            }
            (None, None) => {}
            _ => anyhow::bail!(
                "endpoint '{}': client_cert and client_key must be set together",
                self.name
            ),
        }
        Ok(())
    }

    pub fn to_proxy_client_config(&self) -> Result<ProxyClientConfig> {
        let proxy = self
            .proxy
            .as_deref()
            .map(ProxyConfig::parse)
            .transpose()
            .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        let pinned_spki_sha256 = decode_sha256_hex(&self.pinned_spki_sha256)
            .with_context(|| format!("endpoint '{}': invalid pinned_spki_sha256", self.name))?;
        Ok(ProxyClientConfig {
            listen: self.listen,
            relay_host: self.relay_host.clone(),
            relay_port: self.relay_port,
            sni: self.sni.clone(),
            pinned_spki_sha256,
            proxy,
            client_cert: self.client_cert.clone(),
            client_key: self.client_key.clone(),
        })
    }
}

impl ConnectConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read connect config {}", path.display()))?;
        let mut cfg: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse connect config {}", path.display()))?;
        cfg.validate()?;
        if let Some(base_dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            cfg.resolve_relative_paths(base_dir);
        }
        Ok(cfg)
    }

    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        resolve_opt_rel_path(base_dir, &mut self.status_file);
        resolve_opt_rel_path(base_dir, &mut self.pid_file);
        for ep in &mut self.endpoints {
            match ep {
                EndpointConfig::Ssh(_) => {}
                EndpointConfig::Tls(tls) => {
                    resolve_rel_path(base_dir, &mut tls.cert);
                    resolve_rel_path(base_dir, &mut tls.key);
                    resolve_opt_rel_path(base_dir, &mut tls.client_ca);
                }
                EndpointConfig::Relay(relay) => {
                    resolve_rel_path(base_dir, &mut relay.key_file);
                    resolve_rel_path(base_dir, &mut relay.tls_cert);
                    resolve_rel_path(base_dir, &mut relay.tls_key);
                    resolve_opt_rel_path(base_dir, &mut relay.client_ca);
                    resolve_opt_rel_path(base_dir, &mut relay.relay_ca);
                }
                EndpointConfig::Proxy(proxy) => {
                    resolve_opt_rel_path(base_dir, &mut proxy.client_cert);
                    resolve_opt_rel_path(base_dir, &mut proxy.client_key);
                }
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.target.port() > 0, "target port must be positive");
        if let Some(status_file) = &self.status_file {
            ensure!(
                !status_file.as_os_str().is_empty(),
                "status_file path must not be empty"
            );
        }
        if let Some(pid_file) = &self.pid_file {
            ensure!(
                !pid_file.as_os_str().is_empty(),
                "pid_file path must not be empty"
            );
        }
        ensure!(
            !self.endpoints.is_empty(),
            "endpoints must contain at least one endpoint"
        );
        let mut names = BTreeSet::new();
        for ep in &self.endpoints {
            let name = match ep {
                EndpointConfig::Ssh(ssh) => {
                    ssh.validate(self.target)?;
                    &ssh.name
                }
                EndpointConfig::Tls(tls) => {
                    tls.validate(self.target)?;
                    &tls.name
                }
                EndpointConfig::Relay(relay) => {
                    relay.validate(self.target)?;
                    &relay.name
                }
                EndpointConfig::Proxy(proxy) => {
                    proxy.validate()?;
                    &proxy.name
                }
            };
            ensure!(
                names.insert(name.clone()),
                "duplicate endpoint name '{name}'"
            );
        }
        Ok(())
    }

    /// Convert a legacy `reach` `config.json` containing an `"ssh"` object into a `ConnectConfig`.
    pub fn from_legacy_reach_config(path: &Path) -> Result<Self> {
        #[derive(Deserialize)]
        struct LegacyReachConfig {
            listen: SocketAddr,
            ssh: Option<LegacySsh>,
        }
        #[derive(Deserialize)]
        struct LegacySsh {
            host: String,
            hostname: String,
            host_key_alias: String,
            remote_port: u16,
        }
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read legacy reach config {}", path.display()))?;
        let legacy: LegacyReachConfig = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse legacy reach config {}", path.display()))?;
        let ssh = legacy
            .ssh
            .context("legacy reach config does not contain an 'ssh' block; nothing to migrate")?;
        let cfg = Self {
            target: legacy.listen,
            status_file: None,
            pid_file: None,
            endpoints: vec![EndpointConfig::Ssh(SshEndpointConfig {
                name: "legacy-ssh".to_owned(),
                host: ssh.host,
                hostname: ssh.hostname,
                host_key_alias: ssh.host_key_alias,
                remote_port: ssh.remote_port,
                target: None,
                proxy: None,
            })],
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn validates_connect_example_json() {
        let raw = include_str!("../../../connect.example.json");
        let cfg: ConnectConfig = serde_json::from_str(raw).expect("valid connect.example.json");
        cfg.validate().expect("example config must validate");
        assert!(!cfg.endpoints.is_empty());
    }

    #[test]
    fn rejects_empty_endpoints_and_duplicate_names() {
        let empty = ConnectConfig {
            target: "127.0.0.1:42373".parse().unwrap(),
            status_file: None,
            pid_file: None,
            endpoints: vec![],
        };
        assert!(empty.validate().is_err());

        let ep = SshEndpointConfig {
            name: "dup".into(),
            host: "vps".into(),
            hostname: "203.0.113.10".into(),
            host_key_alias: "vps".into(),
            remote_port: 18080,
            target: None,
            proxy: None,
        };
        let dup = ConnectConfig {
            target: "127.0.0.1:42373".parse().unwrap(),
            status_file: None,
            pid_file: None,
            endpoints: vec![EndpointConfig::Ssh(ep.clone()), EndpointConfig::Ssh(ep)],
        };
        assert!(dup.validate().is_err());
    }

    #[test]
    fn rejects_bad_ssh_tokens_and_bad_proxy() {
        let mut ep = SshEndpointConfig {
            name: "main".into(),
            host: "-oProxyCommand=evil".into(),
            hostname: "203.0.113.10".into(),
            host_key_alias: "vps".into(),
            remote_port: 18080,
            target: None,
            proxy: None,
        };
        assert!(ep.validate("127.0.0.1:42373".parse().unwrap()).is_err());

        ep.host = "vps".into();
        ep.proxy = Some("ftp://127.0.0.1:21".into());
        assert!(ep.validate("127.0.0.1:42373".parse().unwrap()).is_err());

        ep.proxy = None;
        ep.hostname = "%h.example.com".into();
        assert!(ep.validate("127.0.0.1:42373".parse().unwrap()).is_err());
    }

    #[test]
    fn validates_all_four_endpoint_kinds_and_relative_path_resolution() {
        let dir = std::env::temp_dir().join(format!("reach-connect-4mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("connect.json");
        let raw = format!(
            r#"{{
                "target": "127.0.0.1:42373",
                "status_file": "state/connect-status.json",
                "pid_file": "state/connect.pid",
                "endpoints": [
                    {{
                        "kind": "ssh",
                        "name": "ssh-main",
                        "host": "vps",
                        "hostname": "203.0.113.10",
                        "host_key_alias": "vps",
                        "remote_port": 18080
                    }},
                    {{
                        "kind": "tls",
                        "name": "tls-direct",
                        "listen": "[::]:8443",
                        "cert": "certs/fullchain.pem",
                        "key": "certs/privkey.pem",
                        "mtls": "required",
                        "pinned_spki_sha256": ["{SAMPLE_PIN}"]
                    }},
                    {{
                        "kind": "relay",
                        "name": "relay-main",
                        "relay_host": "relay.example.com",
                        "control_sni": "ctrl.relay.example.com",
                        "node_id": "node-1",
                        "sni_label": "node-1.reach.internal",
                        "auth": "ed25519",
                        "key_file": "keys/node.key",
                        "tls_cert": "certs/node.pem",
                        "tls_key": "certs/node.key",
                        "transport": "tls-alpn",
                        "relay_spki_sha256": "{SAMPLE_PIN}",
                        "proxy": "socks5://127.0.0.1:7890"
                    }},
                    {{
                        "kind": "proxy",
                        "name": "proxy-b",
                        "listen": "127.0.0.1:42375",
                        "relay_host": "relay.example.com",
                        "sni": "node-1.reach.internal",
                        "pinned_spki_sha256": "{SAMPLE_PIN}",
                        "client_cert": "certs/client.pem",
                        "client_key": "certs/client.key"
                    }}
                ]
            }}"#
        );
        std::fs::write(&cfg_path, raw).unwrap();
        let cfg = ConnectConfig::load(&cfg_path).expect("4-mode config must load");
        assert_eq!(cfg.endpoints.len(), 4);
        assert_eq!(cfg.status_file, Some(dir.join("state/connect-status.json")));
        assert_eq!(cfg.pid_file, Some(dir.join("state/connect.pid")));
        match &cfg.endpoints[2] {
            EndpointConfig::Relay(r) => {
                assert_eq!(r.relay_port, 443);
                assert_eq!(r.transport, RelayTransport::TlsAlpn);
                assert_eq!(r.key_file, dir.join("keys/node.key"));
                assert_eq!(r.tls_cert, dir.join("certs/node.pem"));
                assert_eq!(r.tls_key, dir.join("certs/node.key"));
            }
            _ => panic!("expected relay endpoint"),
        }
        match &cfg.endpoints[3] {
            EndpointConfig::Proxy(p) => {
                assert_eq!(p.client_cert, Some(dir.join("certs/client.pem")));
                assert_eq!(p.client_key, Some(dir.join("certs/client.key")));
            }
            _ => panic!("expected proxy endpoint"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_relay_proxy_and_tls_configs() {
        let default_target: SocketAddr = "127.0.0.1:42373".parse().unwrap();

        let base_relay = RelayEndpointConfig {
            name: "relay-1".into(),
            relay_host: "relay.example.com".into(),
            relay_port: 443,
            control_sni: "ctrl.relay.example.com".into(),
            node_id: "node-1".into(),
            sni_label: "node-1.reach.internal".into(),
            auth: RelayAuthConfig::Ed25519,
            key_file: PathBuf::from("node.key"),
            tls_cert: PathBuf::from("cert.pem"),
            tls_key: PathBuf::from("key.pem"),
            tls13_only: true,
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: vec![],
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.into(),
            relay_spki_sha256: Some(SAMPLE_PIN.into()),
            relay_ca: None,
            proxy: None,
            max_streams: DEFAULT_RELAY_MAX_STREAMS,
            target: None,
        };
        assert!(base_relay.validate(default_target).is_ok());

        let mut no_trust = base_relay.clone();
        no_trust.relay_spki_sha256 = None;
        assert!(no_trust.validate(default_target).is_err());

        let mut bad_sni = base_relay.clone();
        bad_sni.sni_label = "bad host!.internal".into();
        assert!(bad_sni.validate(default_target).is_err());

        let mut bad_ws = base_relay.clone();
        bad_ws.ws_path = "no-leading-slash".into();
        assert!(bad_ws.validate(default_target).is_err());

        let mut bad_streams = base_relay.clone();
        bad_streams.max_streams = 0;
        assert!(bad_streams.validate(default_target).is_err());

        let base_proxy = ProxyEndpointConfig {
            name: "proxy-1".into(),
            listen: "127.0.0.1:42375".parse().unwrap(),
            relay_host: "relay.example.com".into(),
            relay_port: 443,
            sni: "node-1.reach.internal".into(),
            pinned_spki_sha256: SAMPLE_PIN.into(),
            proxy: None,
            client_cert: None,
            client_key: None,
        };
        assert!(base_proxy.validate().is_ok());

        let mut mismatched_mtls = base_proxy.clone();
        mismatched_mtls.client_cert = Some(PathBuf::from("client.pem"));
        assert!(mismatched_mtls.validate().is_err());

        let mut bad_pin = base_proxy.clone();
        bad_pin.pinned_spki_sha256 = "not-hex".into();
        assert!(bad_pin.validate().is_err());

        // Legacy 2-field config without status_file / pid_file remains 100% compatible.
        let legacy_json = r#"{
            "target": "127.0.0.1:42373",
            "endpoints": [{
                "kind": "ssh",
                "name": "ssh-only",
                "host": "vps",
                "hostname": "203.0.113.10",
                "host_key_alias": "vps",
                "remote_port": 18080
            }]
        }"#;
        let legacy_cfg: ConnectConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy_cfg.status_file.is_none());
        assert!(legacy_cfg.pid_file.is_none());
        legacy_cfg.validate().unwrap();
    }

    #[test]
    fn migrates_legacy_reach_config_and_rejects_missing_ssh_block() {
        let dir = std::env::temp_dir().join(format!("reach-connect-cfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let valid_path = dir.join("legacy-valid.json");
        let missing_path = dir.join("legacy-missing.json");
        std::fs::write(
            &valid_path,
            r#"{
                "listen": "127.0.0.1:42373",
                "ssh": {
                    "host": "vps",
                    "hostname": "203.0.113.10",
                    "host_key_alias": "vps",
                    "remote_port": 18080
                }
            }"#,
        )
        .unwrap();
        let migrated = ConnectConfig::from_legacy_reach_config(&valid_path).unwrap();
        assert_eq!(migrated.target, "127.0.0.1:42373".parse().unwrap());
        assert_eq!(migrated.endpoints.len(), 1);

        std::fs::write(&missing_path, r#"{"listen": "127.0.0.1:42373"}"#).unwrap();
        assert!(ConnectConfig::from_legacy_reach_config(&missing_path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
