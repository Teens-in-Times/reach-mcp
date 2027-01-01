//! Validation and runtime config conversions for `reach-connect` v4 endpoints.

use super::endpoints::{
    DEFAULT_RELAY_PORT, GatewayEndpointConfig, GatewayPeerConfig, GatewayRouteConfig,
    MAX_RELAY_MAX_STREAMS, ProxyEndpointConfig, RelayEndpointConfig, SshEndpointConfig,
    TlsEndpointConfig,
};
use crate::{
    crypto::decode_sha256_hex,
    dialer::ProxyConfig,
    relay::{
        gateway::{GatewayConfig, GatewayPeer, validate_peer_name},
        gateway_auth::NodePolicy,
        gateway_routes::{
            GatewayRoute, MAX_ROUTE_CONNECT_TIMEOUT_MS, MIN_ROUTE_CONNECT_TIMEOUT_MS,
        },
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

fn validate_opt_cert_key_pair(
    context_label: &str,
    cert: Option<&std::path::Path>,
    key: Option<&std::path::Path>,
) -> Result<()> {
    match (cert, key) {
        (Some(c), Some(k)) => {
            ensure!(
                !c.as_os_str().is_empty() && !k.as_os_str().is_empty(),
                "{context_label}: client_cert and client_key must be non-empty"
            );
            Ok(())
        }
        (None, None) => Ok(()),
        _ => anyhow::bail!("{context_label}: client_cert and client_key must be set together"),
    }
}

fn validate_opt_timeout_ms(context_label: &str, timeout_ms: Option<u64>) -> Result<()> {
    if let Some(ms) = timeout_ms {
        ensure!(
            (MIN_ROUTE_CONNECT_TIMEOUT_MS..=MAX_ROUTE_CONNECT_TIMEOUT_MS).contains(&ms),
            "{context_label}: connect_timeout_ms ({ms}) must be between {MIN_ROUTE_CONNECT_TIMEOUT_MS} and {MAX_ROUTE_CONNECT_TIMEOUT_MS}"
        );
    }
    Ok(())
}

impl GatewayPeerConfig {
    /// Resolve either explicit `routes[]` or legacy single-route fields into runtime routes.
    pub fn to_gateway_routes(&self, endpoint_name: &str) -> Result<Vec<GatewayRoute>> {
        let peer_ctx = format!("endpoint '{endpoint_name}', peer '{}'", self.name);
        validate_opt_cert_key_pair(
            &peer_ctx,
            self.client_cert.as_deref(),
            self.client_key.as_deref(),
        )?;
        if let Some(proxy_raw) = &self.proxy {
            ProxyConfig::parse(proxy_raw)
                .with_context(|| format!("{peer_ctx}: invalid proxy URI"))?;
        }

        if self.routes.is_empty() {
            let relay_host = self
                .relay_host
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{peer_ctx}: must specify either non-empty `routes` or `relay_host`"
                    )
                })?;
            validate_host_field(endpoint_name, "peer relay_host", relay_host)?;
            let relay_port = self.relay_port.unwrap_or(DEFAULT_RELAY_PORT);
            ensure!(relay_port > 0, "{peer_ctx}: relay_port must be positive");
            let sni = self
                .sni
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("{peer_ctx}: missing `sni`"))?;
            validate_sni_hostname(sni).with_context(|| format!("{peer_ctx}: invalid sni"))?;
            ensure!(
                !self.pinned_spki_sha256.is_empty(),
                "{peer_ctx}: pinned_spki_sha256 must not be empty"
            );
            let pins = self
                .pinned_spki_sha256
                .iter()
                .map(|p| decode_sha256_hex(p))
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("{peer_ctx}: invalid pinned_spki_sha256"))?;
            let proxy = self
                .proxy
                .as_deref()
                .map(ProxyConfig::parse)
                .transpose()
                .with_context(|| format!("{peer_ctx}: invalid proxy URI"))?;
            return Ok(vec![GatewayRoute::Tls {
                label: None,
                host: relay_host.to_owned(),
                port: relay_port,
                sni: sni.to_owned(),
                pinned_spki_sha256: pins,
                proxy,
                client_cert: self.client_cert.clone(),
                client_key: self.client_key.clone(),
                connect_timeout_ms: None,
            }]);
        }

        ensure!(
            self.relay_host.is_none() && self.relay_port.is_none(),
            "{peer_ctx}: cannot combine `routes` with legacy `relay_host`/`relay_port`"
        );
        let mut seen_labels = std::collections::BTreeSet::new();
        let mut check_route_label = |route_ctx: &str,
                                     raw: Option<&str>,
                                     prefix: &str,
                                     idx: usize|
         -> Result<Option<String>> {
            let (clean_opt, effective) = match raw {
                Some(lbl) => {
                    let trimmed = lbl.trim();
                    ensure!(
                        !trimmed.is_empty(),
                        "{route_ctx}: route label must not be empty"
                    );
                    ensure!(
                        !trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f),
                        "{route_ctx}: route label '{trimmed}' must not contain whitespace or control bytes"
                    );
                    (Some(trimmed.to_owned()), trimmed.to_owned())
                }
                None => (None, format!("{prefix}-{}", idx + 1)),
            };
            ensure!(
                seen_labels.insert(effective.to_ascii_lowercase()),
                "{route_ctx}: duplicate route label '{effective}' in peer '{}' (case-insensitive)",
                self.name
            );
            Ok(clean_opt)
        };
        let mut out = Vec::with_capacity(self.routes.len());
        for (idx, route) in self.routes.iter().enumerate() {
            let route_ctx = format!("{peer_ctx}, route #{}", idx + 1);
            match route {
                GatewayRouteConfig::Local(local) => {
                    let clean_label =
                        check_route_label(&route_ctx, local.label.as_deref(), "local", idx)?;
                    ensure!(
                        local.target.ip().is_loopback(),
                        "{route_ctx}: local route target ({}) must be a loopback address (127.0.0.1 or ::1)",
                        local.target
                    );
                    ensure!(
                        local.target.port() > 0,
                        "{route_ctx}: local route target port must be positive"
                    );
                    validate_opt_timeout_ms(&route_ctx, local.connect_timeout_ms)?;
                    out.push(GatewayRoute::Local {
                        label: clean_label,
                        target: local.target,
                        connect_timeout_ms: local.connect_timeout_ms,
                    });
                }
                GatewayRouteConfig::Tls(tls) => {
                    let clean_label =
                        check_route_label(&route_ctx, tls.label.as_deref(), "tls", idx)?;
                    validate_host_field(endpoint_name, "route host", &tls.host)?;
                    ensure!(tls.port > 0, "{route_ctx}: port must be positive");
                    validate_opt_timeout_ms(&route_ctx, tls.connect_timeout_ms)?;
                    let eff_sni = tls
                        .sni
                        .as_deref()
                        .or(self.sni.as_deref())
                        .ok_or_else(|| anyhow::anyhow!("{route_ctx}: missing `sni`"))?;
                    validate_sni_hostname(eff_sni)
                        .with_context(|| format!("{route_ctx}: invalid sni"))?;
                    let raw_pins = if tls.pinned_spki_sha256.is_empty() {
                        &self.pinned_spki_sha256
                    } else {
                        &tls.pinned_spki_sha256
                    };
                    ensure!(
                        !raw_pins.is_empty(),
                        "{route_ctx}: pinned_spki_sha256 must not be empty"
                    );
                    let pins = raw_pins
                        .iter()
                        .map(|p| decode_sha256_hex(p))
                        .collect::<Result<Vec<_>>>()
                        .with_context(|| format!("{route_ctx}: invalid pinned_spki_sha256"))?;
                    validate_opt_cert_key_pair(
                        &route_ctx,
                        tls.client_cert.as_deref(),
                        tls.client_key.as_deref(),
                    )?;
                    let (eff_cert, eff_key) = match (&tls.client_cert, &tls.client_key) {
                        (Some(c), Some(k)) => (Some(c.clone()), Some(k.clone())),
                        _ => (self.client_cert.clone(), self.client_key.clone()),
                    };
                    let eff_proxy_raw = tls.proxy.as_deref().or(self.proxy.as_deref());
                    let eff_proxy = eff_proxy_raw
                        .map(ProxyConfig::parse)
                        .transpose()
                        .with_context(|| format!("{route_ctx}: invalid proxy URI"))?;
                    out.push(GatewayRoute::Tls {
                        label: clean_label,
                        host: tls.host.clone(),
                        port: tls.port,
                        sni: eff_sni.to_owned(),
                        pinned_spki_sha256: pins,
                        proxy: eff_proxy,
                        client_cert: eff_cert,
                        client_key: eff_key,
                        connect_timeout_ms: tls.connect_timeout_ms,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn validate(&self, endpoint_name: &str, gateway_auth_enabled: bool) -> Result<()> {
        validate_peer_name(&self.name)
            .with_context(|| format!("endpoint '{endpoint_name}': invalid gateway peer name"))?;
        let peer_ctx = format!("endpoint '{endpoint_name}', peer '{}'", self.name);
        if let Some(p) = &self.token_file {
            ensure!(
                !p.as_os_str().is_empty(),
                "{peer_ctx}: token_file path must not be empty"
            );
        }
        if let Some(p) = &self.read_only_token_file {
            ensure!(
                !p.as_os_str().is_empty(),
                "{peer_ctx}: read_only_token_file path must not be empty"
            );
        }
        if (self.token_file.is_some() || self.read_only_token_file.is_some())
            && !gateway_auth_enabled
        {
            anyhow::bail!(
                "{peer_ctx}: gateway must configure `auth_token_file` whenever any peer sets `token_file` or `read_only_token_file` (fail-closed Token Broker)"
            );
        }
        match self.policy {
            NodePolicy::Paused => {}
            NodePolicy::ReadOnly => {
                if self.read_only_token_file.is_none() {
                    anyhow::bail!(
                        "{peer_ctx}: policy 'read_only' requires `read_only_token_file` and gateway `auth_token_file`"
                    );
                }
            }
            NodePolicy::Full => {
                if gateway_auth_enabled && self.token_file.is_none() {
                    anyhow::bail!(
                        "{peer_ctx}: must set `token_file` when gateway `auth_token_file` is enabled (prevents leaking gateway token upstream)"
                    );
                }
            }
        }
        let _ = self.to_gateway_routes(endpoint_name)?;
        Ok(())
    }

    pub fn to_gateway_peer(&self, endpoint_name: &str) -> Result<GatewayPeer> {
        let routes = self.to_gateway_routes(endpoint_name)?;
        Ok(GatewayPeer {
            name: self.name.clone(),
            description: self.description.clone(),
            policy: self.policy,
            lease_epoch: self.lease_epoch,
            token_file: self.token_file.clone(),
            read_only_token_file: self.read_only_token_file.clone(),
            routes,
        })
    }

    /// Compact single-line summary of configured routes for CLI display (`peer list`).
    pub fn routes_summary(&self) -> String {
        if self.routes.is_empty() {
            let host = self.relay_host.as_deref().unwrap_or("<unset>");
            let port = self.relay_port.unwrap_or(DEFAULT_RELAY_PORT);
            let sni = self.sni.as_deref().unwrap_or("<unset>");
            return format!("{host}:{port} ({sni})");
        }
        self.routes
            .iter()
            .map(|r| match r {
                GatewayRouteConfig::Local(l) => match &l.label {
                    Some(lbl) => format!("{lbl}:local({})", l.target),
                    None => format!("local({})", l.target),
                },
                GatewayRouteConfig::Tls(t) => {
                    let sni = t
                        .sni
                        .as_deref()
                        .or(self.sni.as_deref())
                        .unwrap_or("<unset>");
                    match &t.label {
                        Some(lbl) => format!("{lbl}:{}:{} ({sni})", t.host, t.port),
                        None => format!("{}:{} ({sni})", t.host, t.port),
                    }
                }
            })
            .collect::<Vec<_>>()
            .join(" -> ")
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
        if let Some(auth_path) = &self.auth_token_file {
            ensure!(
                !auth_path.as_os_str().is_empty(),
                "endpoint '{}': auth_token_file path must not be empty",
                self.name
            );
        }
        let gateway_auth_enabled = self.auth_token_file.is_some();
        let mut seen = std::collections::BTreeSet::new();
        for peer in &self.peers {
            peer.validate(&self.name, gateway_auth_enabled)?;
            ensure!(
                seen.insert(peer.name.to_ascii_lowercase()),
                "endpoint '{}': duplicate gateway peer name '{}' (case-insensitive)",
                self.name,
                peer.name
            );
        }
        if let Some(fleet) = &self.fleet {
            ensure!(
                (crate::relay::fleet::MIN_FLEET_LEASE_TTL_SECS
                    ..=crate::relay::fleet::MAX_FLEET_LEASE_TTL_SECS)
                    .contains(&fleet.lease_ttl_secs),
                "endpoint '{}': fleet.lease_ttl_secs ({}) must be between {} and {}",
                self.name,
                fleet.lease_ttl_secs,
                crate::relay::fleet::MIN_FLEET_LEASE_TTL_SECS,
                crate::relay::fleet::MAX_FLEET_LEASE_TTL_SECS
            );
            if let Some(kp) = &fleet.lease_key_file {
                ensure!(
                    !kp.as_os_str().is_empty(),
                    "endpoint '{}': fleet.lease_key_file path must not be empty",
                    self.name
                );
            }
            if fleet.enabled {
                ensure!(
                    gateway_auth_enabled,
                    "endpoint '{}': fleet.enabled requires gateway `auth_token_file` (Token Broker)",
                    self.name
                );
            }
        }
        if let Some(def) = &self.default_peer {
            validate_peer_name(def)
                .with_context(|| format!("endpoint '{}': invalid default_peer", self.name))?;
            ensure!(
                self.peers.iter().any(|p| p.name.eq_ignore_ascii_case(def)),
                "endpoint '{}': default_peer '{def}' does not match any configured peer",
                self.name
            );
        }
        Ok(())
    }

    pub fn to_gateway_config(&self) -> Result<GatewayConfig> {
        self.to_gateway_config_with_fleet_key(None)
    }

    pub fn to_gateway_config_with_fleet_key(
        &self,
        default_fleet_key_file: Option<std::path::PathBuf>,
    ) -> Result<GatewayConfig> {
        let peers = self
            .peers
            .iter()
            .map(|p| p.to_gateway_peer(&self.name))
            .collect::<Result<Vec<_>>>()?;
        let fleet = self
            .fleet
            .as_ref()
            .map(|f| crate::relay::fleet::FleetConfig {
                enabled: f.enabled,
                mode: f.mode,
                surface: f.surface,
                lease_ttl_secs: f.lease_ttl_secs,
                lease_key_file: f.lease_key_file.clone().or(default_fleet_key_file),
            });
        Ok(GatewayConfig {
            listen: self.listen,
            default_peer: self.default_peer.clone(),
            auth_token_file: self.auth_token_file.clone(),
            fleet,
            peers,
        })
    }
}
