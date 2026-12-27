//! Zero-baggage Two-Tier v4 configuration for `reach-connect`.
mod endpoints;
mod validate;

pub use endpoints::{
    DEFAULT_RELAY_MAX_STREAMS, DEFAULT_RELAY_PORT, EndpointConfig, MAX_RELAY_MAX_STREAMS,
    ProxyEndpointConfig, RelayAdvanced, RelayAuthConfig, RelayEndpointConfig, SshEndpointConfig,
    TlsAdvanced, TlsEndpointConfig,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
};

pub const DEFAULT_TARGET: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42373));

fn default_target() -> SocketAddr {
    DEFAULT_TARGET
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectConfig {
    /// Default local `reach` MCP target address (defaults to `127.0.0.1:42373`).
    #[serde(default = "default_target")]
    pub target: SocketAddr,
    /// One or more reverse-tunnel endpoints managed concurrently.
    pub endpoints: Vec<EndpointConfig>,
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

const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

impl ConnectConfig {
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read as _;
        let (file, meta) = crate::fs_util::open_regular_file_read(path, false, "connect config")?;
        ensure!(
            meta.len() <= MAX_CONFIG_FILE_BYTES,
            "connect config {} exceeds {MAX_CONFIG_FILE_BYTES}-byte safety limit",
            path.display()
        );
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read connect config {}", path.display()))?;
        ensure!(
            (bytes.len() as u64) <= MAX_CONFIG_FILE_BYTES,
            "connect config {} grew beyond {MAX_CONFIG_FILE_BYTES}-byte safety limit during read",
            path.display()
        );
        let mut cfg: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("failed to parse connect config {}", path.display()))?;
        cfg.validate()?;
        if let Some(base_dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            cfg.resolve_relative_paths(base_dir);
        }
        Ok(cfg)
    }

    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::mtls::MtlsMode;

    #[test]
    fn default_target_and_v4_advanced_roundtrip() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let raw = serde_json::json!({
            "endpoints": [
                {
                    "name": "primary-ssh",
                    "kind": "ssh",
                    "host": "vps",
                    "hostname": "203.0.113.10",
                    "host_key_alias": "vps-key",
                    "remote_port": 18080
                },
                {
                    "name": "direct-tls",
                    "kind": "tls",
                    "listen": "[::]:8443",
                    "cert": "certs/fullchain.pem",
                    "key": "certs/privkey.pem",
                    "mtls": "off"
                },
                {
                    "name": "relay-host",
                    "kind": "relay",
                    "relay_host": "relay.example.com",
                    "control_sni": "ctrl.relay.example.com",
                    "node_id": "node-1",
                    "sni_label": "node-1.reach.internal",
                    "auth": "hmac-sha256",
                    "key_file": "keys/node.psk",
                    "tls_cert": "certs/fullchain.pem",
                    "tls_key": "certs/privkey.pem",
                    "relay_spki_sha256": pin,
                    "advanced": { "max_streams": 128, "ws_path": "/_custom/ws" }
                }
            ]
        });
        let cfg: ConnectConfig = serde_json::from_value(raw).unwrap();
        assert_eq!(cfg.target, DEFAULT_TARGET);
        cfg.validate().unwrap();

        let serialized = serde_json::to_value(&cfg).unwrap();
        // Default TlsAdvanced is omitted on serialization; non-default RelayAdvanced is kept.
        assert!(serialized["endpoints"][1].get("advanced").is_none());
        assert_eq!(serialized["endpoints"][2]["advanced"]["max_streams"], 128);
    }

    #[test]
    fn rejects_deleted_legacy_fields_and_aliases() {
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        // Top-level status_file / pid_file rejected
        for field in ["status_file", "pid_file"] {
            let v = serde_json::json!({
                field: "legacy.path",
                "endpoints": [{
                    "kind": "ssh", "host": "vps", "hostname": "1.2.3.4",
                    "host_key_alias": "k", "remote_port": 18080
                }]
            });
            assert!(
                serde_json::from_value::<ConnectConfig>(v).is_err(),
                "{field} must be rejected"
            );
        }

        // tls13_only rejected on TLS endpoint
        let tls_legacy = serde_json::json!({
            "endpoints": [{
                "kind": "tls",
                "listen": "[::]:8443",
                "cert": "c.pem",
                "key": "k.pem",
                "tls13_only": false
            }]
        });
        assert!(serde_json::from_value::<ConnectConfig>(tls_legacy).is_err());

        // Legacy relay auth aliases `hmac` / `psk` rejected
        for bad_auth in ["hmac", "psk"] {
            let relay_legacy = serde_json::json!({
                "endpoints": [{
                    "kind": "relay",
                    "relay_host": "relay.example.com",
                    "control_sni": "ctrl.relay.example.com",
                    "node_id": "node-1",
                    "sni_label": "node-1.reach.internal",
                    "auth": bad_auth,
                    "key_file": "k",
                    "tls_cert": "c.pem",
                    "tls_key": "k.pem",
                    "relay_spki_sha256": pin
                }]
            });
            assert!(
                serde_json::from_value::<ConnectConfig>(relay_legacy).is_err(),
                "alias {bad_auth} must be rejected"
            );
        }
    }

    #[test]
    fn tls_advanced_bounds_and_mtls_validation() {
        let mut tls = TlsEndpointConfig {
            name: "tls".into(),
            listen: "[::]:8443".parse().unwrap(),
            cert: PathBuf::from("c.pem"),
            key: PathBuf::from("k.pem"),
            mtls: MtlsMode::Off,
            client_ca: None,
            pinned_spki_sha256: vec![],
            target: None,
            advanced: TlsAdvanced::default(),
        };
        assert!(tls.validate(DEFAULT_TARGET).is_ok());
        tls.advanced.reload_poll_secs = 1;
        assert!(tls.validate(DEFAULT_TARGET).is_err());
    }

    #[test]
    fn connect_example_json_deserializes_and_validates() {
        let raw = include_str!("../../../../connect.example.json");
        let cfg: ConnectConfig = serde_json::from_str(raw).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn multi_spki_single_array_and_empty_rejection() {
        let pin1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // Relay single string
        let relay_single: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "relay",
                "relay_host": "relay.example.com",
                "control_sni": "ctrl.relay.example.com",
                "node_id": "n1",
                "sni_label": "n1.reach.internal",
                "key_file": "k", "tls_cert": "c.pem", "tls_key": "k.pem",
                "relay_spki_sha256": pin1
            }]
        }))
        .unwrap();
        relay_single.validate().unwrap();
        let ser_single = serde_json::to_value(&relay_single).unwrap();
        assert_eq!(ser_single["endpoints"][0]["relay_spki_sha256"], pin1);

        // Relay array of pins
        let relay_multi: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "relay",
                "relay_host": "relay.example.com",
                "control_sni": "ctrl.relay.example.com",
                "node_id": "n1",
                "sni_label": "n1.reach.internal",
                "key_file": "k", "tls_cert": "c.pem", "tls_key": "k.pem",
                "relay_spki_sha256": [pin1, pin2]
            }]
        }))
        .unwrap();
        relay_multi.validate().unwrap();

        // Relay empty array without relay_ca must fail validation
        let relay_empty: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "relay",
                "relay_host": "relay.example.com",
                "control_sni": "ctrl.relay.example.com",
                "node_id": "n1",
                "sni_label": "n1.reach.internal",
                "key_file": "k", "tls_cert": "c.pem", "tls_key": "k.pem",
                "relay_spki_sha256": []
            }]
        }))
        .unwrap();
        assert!(relay_empty.validate().is_err());

        // Proxy single, array, and empty array rejection
        let proxy_multi: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "proxy",
                "listen": "127.0.0.1:42375",
                "relay_host": "relay.example.com",
                "sni": "n1.reach.internal",
                "pinned_spki_sha256": [pin1, pin2]
            }]
        }))
        .unwrap();
        proxy_multi.validate().unwrap();

        assert!(
            serde_json::from_value::<ConnectConfig>(serde_json::json!({
                "endpoints": [{
                    "kind": "proxy",
                    "listen": "127.0.0.1:42375",
                    "relay_host": "relay.example.com",
                    "sni": "n1.reach.internal",
                    "pinned_spki_sha256": []
                }]
            }))
            .is_err()
        );
    }

    #[test]
    fn relay_max_streams_and_yamux_window_bounds() {
        assert_eq!(MAX_RELAY_MAX_STREAMS, crate::forward::MAX_YAMUX_STREAMS);
        assert_eq!(MAX_RELAY_MAX_STREAMS, 128);
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let make = |max_streams: usize, window: Option<usize>| {
            let mut adv = serde_json::json!({ "max_streams": max_streams });
            if let Some(w) = window {
                adv["yamux_window_bytes"] = serde_json::json!(w);
            }
            serde_json::from_value::<ConnectConfig>(serde_json::json!({
                "endpoints": [{
                    "kind": "relay",
                    "relay_host": "relay.example.com",
                    "control_sni": "ctrl.relay.example.com",
                    "node_id": "n1",
                    "sni_label": "n1.reach.internal",
                    "key_file": "k", "tls_cert": "c.pem", "tls_key": "k.pem",
                    "relay_spki_sha256": pin,
                    "advanced": adv
                }]
            }))
            .unwrap()
        };
        assert!(make(128, Some(262_144)).validate().is_ok());
        assert!(make(128, Some(4_194_304)).validate().is_ok());
        assert!(make(129, None).validate().is_err());
        assert!(make(64, Some(262_143)).validate().is_err());
        assert!(make(64, Some(4_194_305)).validate().is_err());
    }
}
