//! Validation and runtime config conversions for `reach-connect` v4 endpoints.

use super::endpoints::{
    GatewayEndpointConfig, GatewayPeerConfig, MAX_RELAY_MAX_STREAMS, ProxyEndpointConfig,
    RelayEndpointConfig, SshEndpointConfig, TlsEndpointConfig,
};
use crate::{
    crypto::decode_sha256_hex,
    dialer::ProxyConfig,
    relay::{
        gateway::{GatewayConfig, GatewayPeer, validate_peer_name},
        host::RelayHostConfig,
        proxy::ProxyClientConfig,
        server::sni::validate_sni_hostname,
    },
    sanitize::{is_safe_ssh_token, is_windows_reserved_device_name},
    tls::{
        cert::MIN_RELOAD_POLL_SECS,
        listener::{
            MAX_HANDSHAKE_TIMEOUT_MS, MAX_MAX_CONNECTIONS, MIN_HANDSHAKE_TIMEOUT_MS,
            MIN_MAX_CONNECTIONS, TlsListenerConfig,
        },
        mtls::MtlsConfig,
        server::TlsServerConfig,
    },
};
use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};

fn validate_safe_config_identifier(kind: &str, value: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty()
            && !value.chars().any(char::is_control)
            && !value.as_bytes().contains(&0),
        "{kind} must be non-empty without control/NUL characters"
    );
    ensure!(
        value != "." && value != ".." && !value.ends_with('.') && !value.contains(['/', '\\']),
        "{kind} '{value}' must not contain path separators or relative dot segments"
    );
    ensure!(
        !is_windows_reserved_device_name(value),
        "{kind} '{value}' uses a reserved OS device name"
    );
    Ok(())
}

fn validate_endpoint_name(name: &str) -> Result<()> {
    validate_safe_config_identifier("endpoint name", name)
}

fn validate_host_field(endpoint_name: &str, field: &str, value: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "endpoint '{endpoint_name}': {field} must be non-empty without whitespace or control characters"
    );
    Ok(())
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
        if let Some(port) = self.port {
            ensure!(
                port > 0,
                "endpoint '{}': ssh port must be positive",
                self.name
            );
        }
        if let Some(user) = &self.user {
            ensure!(
                is_safe_ssh_token(user),
                "endpoint '{}': user must be non-empty without whitespace, control chars, or leading '-'",
                self.name
            );
        }
        if let Some(id_file) = &self.identity_file {
            let raw = id_file.to_string_lossy();
            ensure!(
                !id_file.as_os_str().is_empty()
                    && !raw.trim().is_empty()
                    && !raw.trim_start().starts_with('-')
                    && !raw.chars().any(|c| c.is_control()),
                "endpoint '{}': identity_file must be non-empty without leading '-' or control characters",
                self.name
            );
        }
        if let Some(bind) = &self.remote_bind_addr {
            let valid_bind = bind == "*"
                || bind.parse::<std::net::IpAddr>().is_ok()
                || (is_safe_ssh_token(bind)
                    && bind.len() <= 253
                    && bind.is_ascii()
                    && !bind.contains(':')
                    && !bind.contains('[')
                    && !bind.contains(']')
                    && !bind.contains('/')
                    && bind.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }));
            ensure!(
                valid_bind,
                "endpoint '{}': remote_bind_addr must be '*', an IP address, or a valid hostname",
                self.name
            );
        }
        if let Some(interval) = self.server_alive_interval {
            ensure!(
                (5..=300).contains(&interval),
                "endpoint '{}': server_alive_interval must be between 5 and 300 seconds",
                self.name
            );
        }
        if let Some(count) = self.server_alive_count_max {
            ensure!(
                (1..=20).contains(&count),
                "endpoint '{}': server_alive_count_max must be between 1 and 20",
                self.name
            );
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
            (MIN_MAX_CONNECTIONS..=MAX_MAX_CONNECTIONS).contains(&self.advanced.max_connections),
            "endpoint '{}': advanced.max_connections must be between {MIN_MAX_CONNECTIONS} and {MAX_MAX_CONNECTIONS}",
            self.name
        );
        ensure!(
            (MIN_HANDSHAKE_TIMEOUT_MS..=MAX_HANDSHAKE_TIMEOUT_MS)
                .contains(&self.advanced.handshake_timeout_ms),
            "endpoint '{}': advanced.handshake_timeout_ms must be between {MIN_HANDSHAKE_TIMEOUT_MS} and {MAX_HANDSHAKE_TIMEOUT_MS}",
            self.name
        );
        ensure!(
            self.advanced.reload_poll_secs >= MIN_RELOAD_POLL_SECS,
            "endpoint '{}': advanced.reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}",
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
            mtls: self.to_mtls_config(),
            reload_poll_secs: self.advanced.reload_poll_secs,
            alpn_protocols: Vec::new(),
        }
    }

    pub fn to_listener_config(&self, default_target: SocketAddr) -> TlsListenerConfig {
        TlsListenerConfig {
            name: self.name.clone(),
            listen: self.listen,
            target: self.effective_target(default_target),
            ipv6_only: self.advanced.ipv6_only,
            max_connections: self.advanced.max_connections,
            handshake_timeout: Duration::from_millis(self.advanced.handshake_timeout_ms),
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
        validate_safe_config_identifier("node_id", &self.node_id)
            .with_context(|| format!("endpoint '{}': invalid node_id", self.name))?;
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
            self.advanced.reload_poll_secs >= MIN_RELOAD_POLL_SECS,
            "endpoint '{}': advanced.reload_poll_secs must be at least {MIN_RELOAD_POLL_SECS}",
            self.name
        );
        ensure!(
            self.advanced.ws_path.starts_with('/')
                && !self
                    .advanced
                    .ws_path
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control()),
            "endpoint '{}': advanced.ws_path must start with '/' without whitespace or control characters",
            self.name
        );
        for pin in &self.relay_spki_sha256 {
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
            !self.relay_spki_sha256.is_empty() || self.relay_ca.is_some(),
            "endpoint '{}': relay requires at least one of relay_spki_sha256 or relay_ca",
            self.name
        );
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw)
                .with_context(|| format!("endpoint '{}': invalid proxy URI", self.name))?;
        }
        ensure!(
            (1..=MAX_RELAY_MAX_STREAMS).contains(&self.advanced.max_streams),
            "endpoint '{}': advanced.max_streams must be between 1 and {MAX_RELAY_MAX_STREAMS}",
            self.name
        );
        if let Some(window) = self.advanced.yamux_window_bytes {
            use crate::forward::{MAX_YAMUX_WINDOW_PER_STREAM, MIN_YAMUX_WINDOW_PER_STREAM};
            ensure!(
                (MIN_YAMUX_WINDOW_PER_STREAM..=MAX_YAMUX_WINDOW_PER_STREAM).contains(&window),
                "endpoint '{}': advanced.yamux_window_bytes must be between {MIN_YAMUX_WINDOW_PER_STREAM} and {MAX_YAMUX_WINDOW_PER_STREAM}",
                self.name
            );
        }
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
            mtls: self.to_mtls_config(),
            reload_poll_secs: self.advanced.reload_poll_secs,
            alpn_protocols: Vec::new(),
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
            .iter()
            .map(|p| decode_sha256_hex(p))
            .collect::<Result<Vec<_>>>()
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
            ws_path: self.advanced.ws_path.clone(),
            relay_spki_sha256,
            relay_ca_cert: self.relay_ca.clone(),
            proxy,
            target: self.effective_target(default_target),
            max_streams: self.advanced.max_streams,
            yamux_window_bytes: self.advanced.yamux_window_bytes,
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
        ensure!(
            !self.pinned_spki_sha256.is_empty(),
            "endpoint '{}': pinned_spki_sha256 must not be empty",
            self.name
        );
        for pin in &self.pinned_spki_sha256 {
            decode_sha256_hex(pin)
                .with_context(|| format!("endpoint '{}': invalid pinned_spki_sha256", self.name))?;
        }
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
        let pinned_spki_sha256 = self
            .pinned_spki_sha256
            .iter()
            .map(|p| decode_sha256_hex(p))
            .collect::<Result<Vec<_>>>()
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

impl GatewayPeerConfig {
    pub fn validate(&self, endpoint_name: &str) -> Result<()> {
        validate_peer_name(&self.name)
            .with_context(|| format!("endpoint '{endpoint_name}': invalid gateway peer name"))?;
        validate_host_field(endpoint_name, "peer relay_host", &self.relay_host)?;
        ensure!(
            self.relay_port > 0,
            "endpoint '{endpoint_name}', peer '{}': relay_port must be positive",
            self.name
        );
        validate_sni_hostname(&self.sni).with_context(|| {
            format!(
                "endpoint '{endpoint_name}', peer '{}': invalid sni",
                self.name
            )
        })?;
        ensure!(
            !self.pinned_spki_sha256.is_empty(),
            "endpoint '{endpoint_name}', peer '{}': pinned_spki_sha256 must not be empty",
            self.name
        );
        for pin in &self.pinned_spki_sha256 {
            decode_sha256_hex(pin).with_context(|| {
                format!(
                    "endpoint '{endpoint_name}', peer '{}': invalid pinned_spki_sha256",
                    self.name
                )
            })?;
        }
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw).with_context(|| {
                format!(
                    "endpoint '{endpoint_name}', peer '{}': invalid proxy URI",
                    self.name
                )
            })?;
        }
        match (&self.client_cert, &self.client_key) {
            (Some(cert), Some(key)) => {
                ensure!(
                    !cert.as_os_str().is_empty() && !key.as_os_str().is_empty(),
                    "endpoint '{endpoint_name}', peer '{}': client_cert and client_key must be non-empty",
                    self.name
                );
            }
            (None, None) => {}
            _ => anyhow::bail!(
                "endpoint '{endpoint_name}', peer '{}': client_cert and client_key must be set together",
                self.name
            ),
        }
        Ok(())
    }

    pub fn to_gateway_peer(&self, endpoint_name: &str) -> Result<GatewayPeer> {
        let proxy = self
            .proxy
            .as_deref()
            .map(ProxyConfig::parse)
            .transpose()
            .with_context(|| {
                format!(
                    "endpoint '{endpoint_name}', peer '{}': invalid proxy URI",
                    self.name
                )
            })?;
        let pinned_spki_sha256 = self
            .pinned_spki_sha256
            .iter()
            .map(|p| decode_sha256_hex(p))
            .collect::<Result<Vec<_>>>()
            .with_context(|| {
                format!(
                    "endpoint '{endpoint_name}', peer '{}': invalid pinned_spki_sha256",
                    self.name
                )
            })?;
        Ok(GatewayPeer {
            name: self.name.clone(),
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

impl GatewayEndpointConfig {
    pub fn validate(&self) -> Result<()> {
        validate_endpoint_name(&self.name)?;
        ensure!(
            self.listen.ip().is_loopback(),
            "endpoint '{}': gateway listen ({}) must be a loopback address (127.0.0.1 or ::1)",
            self.name,
            self.listen
        );
        ensure!(
            self.listen.port() > 0,
            "endpoint '{}': listen port must be positive",
            self.name
        );
        let mut seen = std::collections::BTreeSet::new();
        for peer in &self.peers {
            peer.validate(&self.name)?;
            ensure!(
                seen.insert(peer.name.to_ascii_lowercase()),
                "endpoint '{}': duplicate gateway peer name '{}' (case-insensitive)",
                self.name,
                peer.name
            );
        }
        Ok(())
    }

    pub fn to_gateway_config(&self) -> Result<GatewayConfig> {
        let peers = self
            .peers
            .iter()
            .map(|p| p.to_gateway_peer(&self.name))
            .collect::<Result<Vec<_>>>()?;
        Ok(GatewayConfig {
            listen: self.listen,
            peers,
        })
    }
}
