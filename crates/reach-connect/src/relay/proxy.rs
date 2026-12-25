//! Mode B remote client proxy (`reach-connect proxy`).
//!
//! Listens on a local loopback address, dials `reach-relay` (optionally via SOCKS5/HTTP CONNECT),
//! establishes inner TLS 1.3 with an opaque routing SNI (e.g. `n-xxx.reach.internal`) and
//! **mandatory** host leaf SPKI SHA-256 pinning, then performs pure L4 bidirectional forwarding.

use anyhow::{Context, Result, ensure};
use rustls_pki_types::ServerName;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_bidirectional_with_cancel,
    relay::{
        build_tls13_client_config_multi, configure_tcp_stream, load_certs_and_key,
        server::sni::validate_sni_hostname,
    },
};

pub const DEFAULT_PROXY_MAX_CONNECTIONS: usize = 256;
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub struct ProxyClientConfig {
    pub listen: SocketAddr,
    pub relay_host: String,
    pub relay_port: u16,
    pub sni: String,
    pub pinned_spki_sha256: Vec<[u8; 32]>,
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
pub async fn run_proxy_client_on_listener(
    listener: TcpListener,
    cfg: ProxyClientConfig,
    stop: CancellationToken,
) -> Result<()> {
    run_proxy_client_on_listener_with_limit(listener, cfg, DEFAULT_PROXY_MAX_CONNECTIONS, stop)
        .await
}

/// Run the Mode B loopback proxy with an explicit concurrent connection cap and graceful drain.
pub async fn run_proxy_client_on_listener_with_limit(
    listener: TcpListener,
    cfg: ProxyClientConfig,
    max_connections: usize,
    stop: CancellationToken,
) -> Result<()> {
    ensure!(
        !cfg.pinned_spki_sha256.is_empty(),
        "proxy endpoint requires at least one pinned_spki_sha256"
    );
    let validated_sni = validate_sni_hostname(&cfg.sni).context("invalid proxy routing SNI")?;
    let mut cfg = cfg;
    cfg.sni = validated_sni;
    let client_auth = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert), Some(key)) => Some(load_certs_and_key(cert, key)?),
        (None, None) => None,
        _ => anyhow::bail!("--client-cert and --client-key must be provided together"),
    };
    let tls_cfg =
        build_tls13_client_config_multi(&cfg.pinned_spki_sha256, None, client_auth, vec![])?;
    let connector = TlsConnector::from(tls_cfg);
    let dialer = Arc::new(Dialer::from_proxy(cfg.proxy.clone()));
    let cfg = Arc::new(cfg);
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut connections = JoinSet::new();

    loop {
        let (local, _) = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            drop(local);
            continue;
        };
        configure_tcp_stream(&local);
        let cfg = Arc::clone(&cfg);
        let connector = connector.clone();
        let dialer = Arc::clone(&dialer);
        let conn_stop = stop.child_token();
        connections.spawn(async move {
            let _permit = permit;
            let _ = handle_proxy_conn(local, cfg, connector, dialer, conn_stop).await;
        });
    }

    // Bounded graceful drain of active connections, then abort stragglers.
    let drain_deadline = tokio::time::Instant::now() + PROXY_DRAIN_TIMEOUT;
    while tokio::time::timeout_at(drain_deadline, connections.join_next())
        .await
        .ok()
        .flatten()
        .is_some()
    {}
    connections.abort_all();
    while connections.join_next().await.is_some() {}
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
