//! Relay server configuration, WebSocket path validation, and dual-stack listener binding.

use anyhow::{Context, Result, ensure};
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::{
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_server_config, load_certs_and_key,
        server::{
            auth::NodeRegistry,
            limits::{RelayLimits, RelayLimitsConfig},
            reload::ReloadableRegistry,
            sni::validate_sni_hostname,
        },
        ws::DEFAULT_WS_PATH,
    },
    tls::server::TlsStreamAcceptor,
};

/// Bounded shutdown drain window (fits inside `reach-relay`'s 5s exit timeout).
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(4);

/// Validate a custom WebSocket upgrade path (must start with `/` without whitespace or control chars).
pub fn validate_ws_path(ws_path: &str) -> Result<String> {
    ensure!(
        ws_path.starts_with('/') && !ws_path.chars().any(|c| c.is_whitespace() || c.is_control()),
        "ws_path must start with '/' without whitespace or control characters"
    );
    Ok(ws_path.to_owned())
}

#[derive(Clone)]
pub struct RelayServerConfig {
    pub control_sni: String,
    pub tls_acceptor: TlsAcceptor,
    pub registry: NodeRegistry,
    pub transport: RelayTransport,
    pub ws_path: String,
    pub max_streams_per_node: usize,
    pub limits: RelayLimitsConfig,
}

impl RelayServerConfig {
    pub fn from_files(
        control_sni: String,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        nodes_file: &std::path::Path,
        transport: RelayTransport,
        max_streams_per_node: usize,
        limits: RelayLimitsConfig,
    ) -> Result<Self> {
        let control_sni =
            validate_sni_hostname(&control_sni).context("invalid --control-sni hostname")?;
        let (certs, key) = load_certs_and_key(cert_path, key_path)?;
        let alpn = match transport {
            RelayTransport::Wss => vec![b"http/1.1".to_vec()],
            RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
        };
        let tls_cfg = build_tls13_server_config(certs, key, alpn)?;
        let registry = NodeRegistry::load_file(nodes_file)?;
        Ok(Self {
            control_sni,
            tls_acceptor: TlsAcceptor::from(tls_cfg),
            registry,
            transport,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node,
            limits,
        })
    }

    /// Override and validate `ws_path` (defaults to `DEFAULT_WS_PATH`).
    pub fn with_ws_path(mut self, ws_path: &str) -> Result<Self> {
        self.ws_path = validate_ws_path(ws_path)?;
        Ok(self)
    }
}

/// Parameters for launching `reach-relay` with live TLS cert & `nodes.json` hot reload.
pub struct HotReloadRelayParams {
    pub control_sni: String,
    pub tls_acceptor: Arc<TlsStreamAcceptor>,
    pub registry: Arc<ReloadableRegistry>,
    pub transport: RelayTransport,
    pub ws_path: String,
    pub max_streams_per_node: usize,
    pub yamux_window_bytes: Option<usize>,
    pub limits: RelayLimits,
    pub reload_poll_interval: Duration,
    pub reload_req_file: Option<PathBuf>,
}

/// Bind a dual-stack TCP listener (for IPv6 bind addresses).
pub fn bind_dual_stack_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("failed to create TCP listener socket")?;
    // Omit SO_REUSEADDR on Windows where it allows another process to hijack the bound port.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket
            .set_only_v6(false)
            .context("failed to enable dual-stack IPV6_V6ONLY=0 on IPv6 listener")?;
    }
    socket.set_nonblocking(true)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("failed to bind relay listener on {addr}"))?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener).context("failed to wrap TcpListener in tokio")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ws_path_enforces_leading_slash_and_no_whitespace() {
        assert_eq!(
            validate_ws_path("/reach-relay-v1").unwrap(),
            "/reach-relay-v1"
        );
        assert_eq!(validate_ws_path("/_custom/ws").unwrap(), "/_custom/ws");
        assert!(validate_ws_path("").is_err());
        assert!(validate_ws_path("reach-relay-v1").is_err());
        assert!(validate_ws_path("/bad path").is_err());
        assert!(validate_ws_path("/bad\npath").is_err());
    }
}
