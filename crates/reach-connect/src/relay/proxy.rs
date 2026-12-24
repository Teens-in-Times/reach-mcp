//! Mode B remote client proxy (`reach-connect proxy`).
//!
//! Listens on a local loopback address, dials `reach-relay` (optionally via SOCKS5/HTTP CONNECT),
//! establishes inner TLS 1.3 with an opaque routing SNI (e.g. `n-xxx.reach.internal`) and
//! **mandatory** host leaf SPKI SHA-256 pinning, then performs pure L4 bidirectional forwarding.

use anyhow::{Context, Result};
use rustls_pki_types::ServerName;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_bidirectional_with_cancel,
    relay::{
        build_tls13_client_config, configure_tcp_stream, load_certs_and_key,
        server::sni::validate_sni_hostname,
    },
};

#[derive(Clone)]
pub struct ProxyClientConfig {
    pub listen: SocketAddr,
    pub relay_host: String,
    pub relay_port: u16,
    pub sni: String,
    pub pinned_spki_sha256: [u8; 32],
    pub proxy: Option<ProxyConfig>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
}

/// Run the Mode B loopback proxy listening on `cfg.listen` until `stop` is cancelled.
pub async fn run_proxy_client(cfg: ProxyClientConfig, stop: CancellationToken) -> Result<()> {
    let listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("failed to bind proxy listener on {}", cfg.listen))?;
    run_proxy_client_on_listener(listener, cfg, stop).await
}

/// Run the Mode B loopback proxy on an already-bound listener (useful in tests).
const PROXY_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub async fn run_proxy_client_on_listener(
    listener: TcpListener,
    cfg: ProxyClientConfig,
    stop: CancellationToken,
) -> Result<()> {
    let validated_sni = validate_sni_hostname(&cfg.sni).context("invalid proxy routing SNI")?;
    let mut cfg = cfg;
    cfg.sni = validated_sni;
    let client_auth = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert), Some(key)) => Some(load_certs_and_key(cert, key)?),
        (None, None) => None,
        _ => anyhow::bail!("--client-cert and --client-key must be provided together"),
    };
    let tls_cfg =
        build_tls13_client_config(Some(cfg.pinned_spki_sha256), None, client_auth, vec![])?;
    let connector = TlsConnector::from(tls_cfg);
    let dialer = Arc::new(Dialer::from_proxy(cfg.proxy.clone()));
    let cfg = Arc::new(cfg);

    loop {
        let (local, _) = tokio::select! {
            _ = stop.cancelled() => break,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => continue,
                    }
                }
            },
        };
        configure_tcp_stream(&local);
        let cfg = Arc::clone(&cfg);
        let connector = connector.clone();
        let dialer = Arc::clone(&dialer);
        let conn_stop = stop.child_token();
        tokio::spawn(async move {
            let _ = handle_proxy_conn(local, cfg, connector, dialer, conn_stop).await;
        });
    }
    Ok(())
}

async fn handle_proxy_conn(
    mut local: TcpStream,
    cfg: Arc<ProxyClientConfig>,
    connector: TlsConnector,
    dialer: Arc<Dialer>,
    stop: CancellationToken,
) -> Result<()> {
    let remote_tcp = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = tokio::time::timeout(PROXY_CONNECT_TIMEOUT, dialer.dial(&cfg.relay_host, cfg.relay_port)) => res.context("proxy dial timed out")??,
    };
    configure_tcp_stream(&remote_tcp);
    let server_name = ServerName::try_from(cfg.sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid proxy routing SNI"))?;
    let mut tls = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = tokio::time::timeout(PROXY_CONNECT_TIMEOUT, connector.connect(server_name, remote_tcp)) => {
            res.context("inner TLS 1.3 handshake timed out")?.context("inner TLS 1.3 handshake or SPKI pin check failed")?
        }
    };
    let _ = copy_bidirectional_with_cancel(&mut local, &mut tls, &stop).await?;
    Ok(())
}
