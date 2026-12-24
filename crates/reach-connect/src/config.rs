//! Configuration types, validation, and legacy reach config migration helpers.

use crate::{dialer::ProxyConfig, sanitize::is_safe_ssh_token};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::SocketAddr, path::Path};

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

fn default_endpoint_name() -> String {
    "ssh".to_owned()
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
