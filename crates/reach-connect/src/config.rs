//! Configuration types, validation, and legacy reach config migration helpers.

use crate::{
    dialer::ProxyConfig,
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectConfig {
    /// Default local `reach` MCP target address (e.g. `127.0.0.1:42373`).
    pub target: SocketAddr,
    /// One or more reverse-tunnel endpoints managed concurrently.
    pub endpoints: Vec<EndpointConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointConfig {
    Ssh(SshEndpointConfig),
    Tls(TlsEndpointConfig),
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

fn default_endpoint_name() -> String {
    "ssh".to_owned()
}

fn default_tls_endpoint_name() -> String {
    "tls".to_owned()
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

impl SshEndpointConfig {
    pub fn validate(&self, default_target: SocketAddr) -> Result<()> {
        let effective_target = self.effective_target(default_target);
        ensure!(
            effective_target.port() > 0,
            "endpoint '{}': target port must be positive",
            self.name
        );
        ensure!(
            !self.name.trim().is_empty() && !self.name.chars().any(char::is_control),
            "endpoint name must be non-empty without control characters"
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
        let effective_target = self.effective_target(default_target);
        ensure!(
            !self.name.trim().is_empty() && !self.name.chars().any(char::is_control),
            "endpoint name must be non-empty without control characters"
        );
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

impl ConnectConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read connect config {}", path.display()))?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse connect config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.target.port() > 0, "target port must be positive");
        ensure!(
            !self.endpoints.is_empty(),
            "endpoints must contain at least one endpoint"
        );
        let mut names = BTreeSet::new();
        for ep in &self.endpoints {
            match ep {
                EndpointConfig::Ssh(ssh) => {
                    ssh.validate(self.target)?;
                    ensure!(
                        names.insert(ssh.name.clone()),
                        "duplicate endpoint name '{}'",
                        ssh.name
                    );
                }
                EndpointConfig::Tls(tls) => {
                    tls.validate(self.target)?;
                    ensure!(
                        names.insert(tls.name.clone()),
                        "duplicate endpoint name '{}'",
                        tls.name
                    );
                }
            }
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

    #[test]
    fn validates_connect_example_json() {
        let raw = include_str!("../../../connect.example.json");
        let cfg: ConnectConfig = serde_json::from_str(raw).expect("valid connect.example.json");
        cfg.validate().expect("example config must validate");
        assert_eq!(cfg.endpoints.len(), 1);
    }

    #[test]
    fn rejects_empty_endpoints_and_duplicate_names() {
        let empty = ConnectConfig {
            target: "127.0.0.1:42373".parse().unwrap(),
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
    fn validates_tls_endpoint_and_coexistence_with_ssh() {
        let raw = r#"{
            "target": "127.0.0.1:42373",
            "endpoints": [
                {
                    "kind": "ssh",
                    "name": "ssh-main",
                    "host": "vps",
                    "hostname": "203.0.113.10",
                    "host_key_alias": "vps",
                    "remote_port": 18080
                },
                {
                    "kind": "tls",
                    "name": "tls-direct",
                    "listen": "[::]:8443",
                    "cert": "/etc/letsencrypt/live/example/fullchain.pem",
                    "key": "/etc/letsencrypt/live/example/privkey.pem",
                    "mtls": "required",
                    "pinned_spki_sha256": ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
                }
            ]
        }"#;
        let cfg: ConnectConfig = serde_json::from_str(raw).expect("valid mixed config");
        cfg.validate()
            .expect("mixed ssh + tls config must validate");
        assert_eq!(cfg.endpoints.len(), 2);
        match &cfg.endpoints[1] {
            EndpointConfig::Tls(tls) => {
                assert!(tls.tls13_only);
                assert_eq!(tls.max_connections, DEFAULT_MAX_CONNECTIONS);
                assert_eq!(tls.handshake_timeout_ms, DEFAULT_HANDSHAKE_TIMEOUT_MS);
                assert_eq!(tls.reload_poll_secs, DEFAULT_RELOAD_POLL_SECS);
                assert_eq!(tls.mtls, MtlsMode::Required);
            }
            EndpointConfig::Ssh(_) => panic!("expected tls endpoint"),
        }
    }

    #[test]
    fn rejects_invalid_tls_endpoint_configs() {
        let default_target: SocketAddr = "127.0.0.1:42373".parse().unwrap();
        let base = TlsEndpointConfig {
            name: "tls-main".into(),
            listen: "[::]:8443".parse().unwrap(),
            cert: PathBuf::from("fullchain.pem"),
            key: PathBuf::from("privkey.pem"),
            ipv6_only: false,
            tls13_only: true,
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: vec![],
            max_connections: DEFAULT_MAX_CONNECTIONS,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            reload_poll_secs: DEFAULT_RELOAD_POLL_SECS,
            target: None,
        };
        assert!(base.validate(default_target).is_ok());

        let mut bad_port = base.clone();
        bad_port.listen = "[::]:0".parse().unwrap();
        assert!(bad_port.validate(default_target).is_err());

        let mut bad_conns_zero = base.clone();
        bad_conns_zero.max_connections = 0;
        assert!(bad_conns_zero.validate(default_target).is_err());

        let mut bad_conns_high = base.clone();
        bad_conns_high.max_connections = MAX_MAX_CONNECTIONS + 1;
        assert!(bad_conns_high.validate(default_target).is_err());

        let mut bad_timeout_low = base.clone();
        bad_timeout_low.handshake_timeout_ms = MIN_HANDSHAKE_TIMEOUT_MS - 1;
        assert!(bad_timeout_low.validate(default_target).is_err());

        let mut bad_timeout_high = base.clone();
        bad_timeout_high.handshake_timeout_ms = MAX_HANDSHAKE_TIMEOUT_MS + 1;
        assert!(bad_timeout_high.validate(default_target).is_err());

        let mut bad_poll = base.clone();
        bad_poll.reload_poll_secs = MIN_RELOAD_POLL_SECS - 1;
        assert!(bad_poll.validate(default_target).is_err());

        let mut bad_mtls_req = base.clone();
        bad_mtls_req.mtls = MtlsMode::Required;
        assert!(bad_mtls_req.validate(default_target).is_err());

        let mut bad_mtls_opt = base.clone();
        bad_mtls_opt.mtls = MtlsMode::Optional;
        assert!(bad_mtls_opt.validate(default_target).is_err());

        let mut bad_pin = base.clone();
        bad_pin.mtls = MtlsMode::Required;
        bad_pin.pinned_spki_sha256 = vec!["not-valid-hex".into()];
        assert!(bad_pin.validate(default_target).is_err());

        let dup_across_kinds = ConnectConfig {
            target: default_target,
            endpoints: vec![
                EndpointConfig::Ssh(SshEndpointConfig {
                    name: "shared".into(),
                    host: "vps".into(),
                    hostname: "203.0.113.10".into(),
                    host_key_alias: "vps".into(),
                    remote_port: 18080,
                    target: None,
                    proxy: None,
                }),
                EndpointConfig::Tls(TlsEndpointConfig {
                    name: "shared".into(),
                    ..base
                }),
            ],
        };
        assert!(dup_across_kinds.validate().is_err());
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
