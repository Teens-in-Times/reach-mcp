//! Zero-baggage Two-Tier v4 configuration for `reach-connect`.
mod endpoints;
mod validate;

pub use crate::relay::fleet_schema::{FleetMode, FleetSurface};
pub use crate::relay::gateway_auth::NodePolicy;
pub use endpoints::{
    DEFAULT_RELAY_MAX_STREAMS, DEFAULT_RELAY_PORT, EndpointConfig, GatewayEndpointConfig,
    GatewayFleetConfig, GatewayLocalRouteConfig, GatewayPeerConfig, GatewayRouteConfig,
    GatewayTlsRouteConfig, MAX_RELAY_MAX_STREAMS, ProxyEndpointConfig, RelayAdvanced,
    RelayAuthConfig, RelayEndpointConfig, SshEndpointConfig, TlsAdvanced, TlsEndpointConfig,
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

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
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
    /// Load and validate `connect.json` from `path`.
    ///
    /// Read-only config loading intentionally allows `connect.json` itself to be a symlink
    /// (`reject_symlinks = false`) to support dotfile managers and Kubernetes `ConfigMap` mounts;
    /// mutating config writes and secret token file loads (`gateway_auth`) enforce
    /// `reject_symlinks = true`.
    pub fn load(path: &Path) -> Result<Self> {
        let (bytes, _) = crate::fs_util::read_regular_file_bounded(
            path,
            false,
            MAX_CONFIG_FILE_BYTES,
            "connect config",
        )?;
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
                EndpointConfig::Ssh(ssh) => {
                    resolve_opt_rel_path(base_dir, &mut ssh.identity_file);
                }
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
                EndpointConfig::Gateway(gw) => {
                    resolve_opt_rel_path(base_dir, &mut gw.auth_token_file);
                    if let Some(fleet) = gw.fleet.as_mut() {
                        resolve_opt_rel_path(base_dir, &mut fleet.lease_key_file);
                    }
                    for peer in &mut gw.peers {
                        resolve_opt_rel_path(base_dir, &mut peer.client_cert);
                        resolve_opt_rel_path(base_dir, &mut peer.client_key);
                        resolve_opt_rel_path(base_dir, &mut peer.token_file);
                        resolve_opt_rel_path(base_dir, &mut peer.read_only_token_file);
                        for route in &mut peer.routes {
                            if let GatewayRouteConfig::Tls(t) = route {
                                resolve_opt_rel_path(base_dir, &mut t.client_cert);
                                resolve_opt_rel_path(base_dir, &mut t.client_key);
                            }
                        }
                    }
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
                EndpointConfig::Gateway(gw) => {
                    gw.validate()?;
                    &gw.name
                }
            };
            ensure!(
                names.insert(name.to_ascii_lowercase()),
                "duplicate endpoint name '{name}' (case-insensitive)"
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

    #[test]
    fn rejects_case_insensitive_collisions_leading_dash_identity_and_unsafe_names() {
        let dup_ep: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [
                {
                    "kind": "ssh",
                    "name": "Home",
                    "host": "h1",
                    "hostname": "1.2.3.4",
                    "host_key_alias": "k1",
                    "remote_port": 18080
                },
                {
                    "kind": "ssh",
                    "name": "home",
                    "host": "h2",
                    "hostname": "1.2.3.5",
                    "host_key_alias": "k2",
                    "remote_port": 18081
                }
            ]
        }))
        .unwrap();
        assert!(dup_ep.validate().is_err());

        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let dup_peer: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "name": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [
                    { "name": "Alice", "relay_host": "r.test", "sni": "a.reach.internal", "pinned_spki_sha256": pin },
                    { "name": "alice", "relay_host": "r.test", "sni": "b.reach.internal", "pinned_spki_sha256": pin }
                ]
            }]
        }))
        .unwrap();
        assert!(dup_peer.validate().is_err());

        let dash_id: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "ssh",
                "name": "ssh1",
                "host": "h1",
                "hostname": "1.2.3.4",
                "host_key_alias": "k1",
                "remote_port": 18080,
                "identity_file": "-oProxyCommand=calc"
            }]
        }))
        .unwrap();
        assert!(dash_id.validate().is_err());

        for bad_ep in ["CON", "../escape", "a/b", "a\\b", "node."] {
            let cfg: ConnectConfig = serde_json::from_value(serde_json::json!({
                "endpoints": [{
                    "kind": "ssh",
                    "name": bad_ep,
                    "host": "h1",
                    "hostname": "1.2.3.4",
                    "host_key_alias": "k1",
                    "remote_port": 18080
                }]
            }))
            .unwrap();
            assert!(
                cfg.validate().is_err(),
                "must reject endpoint name {bad_ep}"
            );
        }
    }

    #[test]
    fn gateway_v2_multi_route_local_and_token_broker_validation() {
        let pin_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pin_b = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // 1. Valid multi-route + local loopback + fail-closed Token Broker + default_peer.
        let valid: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "name": "gateway",
                "listen": "127.0.0.1:42400",
                "default_peer": "laptop",
                "auth_token_file": "keys/gw.token",
                "peers": [
                    {
                        "name": "laptop",
                        "description": "Local PC",
                        "token_file": "keys/laptop.token",
                        "routes": [
                            { "kind": "local", "label": "loopback", "target": "127.0.0.1:42373" }
                        ]
                    },
                    {
                        "name": "desktop",
                        "policy": "read_only",
                        "token_file": "keys/desk-full.token",
                        "read_only_token_file": "keys/desk-ro.token",
                        "client_cert": "certs/client.crt",
                        "client_key": "certs/client.key",
                        "routes": [
                            { "kind": "tls", "label": "lan", "host": "192.168.101.11", "port": 8443, "sni": "desk.local", "pinned_spki_sha256": pin_a, "connect_timeout_ms": 1500 },
                            { "kind": "tls", "label": "relay", "host": "5.253.17.46", "port": 443, "sni": "desktop.reach.internal", "pinned_spki_sha256": pin_b }
                        ]
                    },
                    {
                        "name": "offline-box",
                        "policy": "paused",
                        "routes": [
                            { "kind": "local", "target": "127.0.0.1:42373" }
                        ]
                    }
                ]
            }]
        }))
        .unwrap();
        valid.validate().unwrap();

        // 2. Reject non-loopback Local route target.
        let bad_local: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [{
                    "name": "lan-plain",
                    "routes": [{ "kind": "local", "target": "192.168.101.11:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(bad_local.validate().is_err());

        // 3. Reject mixing routes[] with legacy relay_host.
        let mixed: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [{
                    "name": "dup",
                    "relay_host": "1.2.3.4",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(mixed.validate().is_err());

        // 4. Fail-closed Token Broker: token_file without gateway auth_token_file MUST fail.
        let broker_no_auth: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [{
                    "name": "laptop",
                    "token_file": "keys/laptop.token",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(broker_no_auth.validate().is_err());

        // 5. Fail-closed Token Broker: gateway auth_token_file with peer missing token_file MUST fail.
        let auth_no_peer_tok: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "auth_token_file": "keys/gw.token",
                "peers": [{
                    "name": "laptop",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(auth_no_peer_tok.validate().is_err());

        // 6. Fail-closed ReadOnly policy: read_only with token_file but NO read_only_token_file MUST fail.
        let ro_missing_tok: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "auth_token_file": "keys/gw.token",
                "peers": [{
                    "name": "desktop",
                    "policy": "read_only",
                    "token_file": "keys/desk-full.token",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(ro_missing_tok.validate().is_err());

        // 7. Unknown default_peer MUST fail.
        let bad_default: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "default_peer": "nonexistent",
                "peers": [{
                    "name": "laptop",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(bad_default.validate().is_err());

        // 8. Fail-closed ReadOnly policy without Token Broker MUST fail (prevents unbrokered full-access passthrough).
        let unbrokered_ro: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [{
                    "name": "laptop",
                    "policy": "read_only",
                    "routes": [{ "kind": "local", "target": "127.0.0.1:42373" }]
                }]
            }]
        }))
        .unwrap();
        assert!(unbrokered_ro.validate().is_err());

        // 9. Duplicate route labels (explicit or colliding with auto-generated default labels) MUST fail.
        let dup_route_labels: ConnectConfig = serde_json::from_value(serde_json::json!({
            "endpoints": [{
                "kind": "gateway",
                "listen": "127.0.0.1:42400",
                "peers": [{
                    "name": "desktop",
                    "routes": [
                        { "kind": "tls", "label": "tls-2", "host": "192.168.1.10", "port": 8443, "sni": "desk.local", "pinned_spki_sha256": pin_a },
                        { "kind": "tls", "host": "5.253.17.46", "port": 443, "sni": "desktop.reach.internal", "pinned_spki_sha256": pin_b }
                    ]
                }]
            }]
        }))
        .unwrap();
        assert!(dup_route_labels.validate().is_err());
    }
}
