//! Mode B remote client proxy (`reach-connect proxy`).
//!
//! Listens on a local loopback address, dials `reach-relay` (optionally via SOCKS5/HTTP CONNECT),
//! establishes inner TLS 1.3 with an opaque routing SNI (e.g. `n-xxx.reach.internal`) and
//! **mandatory** host leaf SPKI SHA-256 pinning, then performs pure L4 bidirectional forwarding.

use anyhow::{Context, Result, ensure};
use rustls_pki_types::ServerName;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::{MeteredStream, copy_bidirectional_with_cancel},
    log_util,
    relay::{
        build_tls13_client_config_multi, configure_tcp_stream,
        load_certs_and_key_with_fingerprints, server::sni::validate_sni_hostname,
    },
    status::ConnectStatus,
    sync_util::lock_or_recover,
};

pub const DEFAULT_PROXY_MAX_CONNECTIONS: usize = 256;
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_CERT_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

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

/// Hot-reloading inner TLS 1.3 client connector keyed by optional mTLS cert+key SHA-256 hashes.
///
/// Throttles filesystem stat/hash checks to at most once per `CLIENT_CERT_REFRESH_INTERVAL` (5s)
/// so high-concurrency mTLS connections do not repeatedly hash PEM files on async worker threads.
pub(crate) struct CachedClientTlsConnector {
    pins: Vec<[u8; 32]>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    state: Mutex<CachedClientState>,
}

struct CachedClientState {
    connector: TlsConnector,
    fingerprints: Option<([u8; 32], [u8; 32])>,
    last_checked: std::time::Instant,
}

impl CachedClientTlsConnector {
    pub(crate) fn new(
        pins: Vec<[u8; 32]>,
        client_cert: Option<PathBuf>,
        client_key: Option<PathBuf>,
    ) -> Result<Self> {
        ensure!(
            !pins.is_empty(),
            "SPKI-pinned TLS client requires at least one pinned_spki_sha256"
        );
        let (client_auth, fingerprints) = match (&client_cert, &client_key) {
            (Some(cert), Some(key)) => {
                let (certs, priv_key, cfp, kfp) = load_certs_and_key_with_fingerprints(cert, key)?;
                (Some((certs, priv_key)), Some((cfp, kfp)))
            }
            (None, None) => (None, None),
            _ => anyhow::bail!("--client-cert and --client-key must be provided together"),
        };
        let tls_cfg = build_tls13_client_config_multi(&pins, None, client_auth, vec![])?;
        Ok(Self {
            pins,
            client_cert,
            client_key,
            state: Mutex::new(CachedClientState {
                connector: TlsConnector::from(tls_cfg),
                fingerprints,
                last_checked: std::time::Instant::now(),
            }),
        })
    }

    pub(crate) fn get_connector(&self, label: &str) -> TlsConnector {
        let Some((cert_path, key_path)) =
            self.client_cert.as_deref().zip(self.client_key.as_deref())
        else {
            return lock_or_recover(&self.state).connector.clone();
        };
        let now = std::time::Instant::now();
        let (cached_connector, cached_fps) = {
            let mut guard = lock_or_recover(&self.state);
            if now.saturating_duration_since(guard.last_checked) < CLIENT_CERT_REFRESH_INTERVAL {
                return guard.connector.clone();
            }
            guard.last_checked = now;
            (guard.connector.clone(), guard.fingerprints)
        };
        let Some(new_fps) = read_cert_key_fingerprints(cert_path, key_path) else {
            return cached_connector;
        };
        if cached_fps == Some(new_fps) {
            return cached_connector;
        }
        match load_certs_and_key_with_fingerprints(cert_path, key_path).and_then(
            |(certs, key, cfp, kfp)| {
                let cfg =
                    build_tls13_client_config_multi(&self.pins, None, Some((certs, key)), vec![])?;
                Ok((TlsConnector::from(cfg), (cfp, kfp)))
            },
        ) {
            Ok((new_conn, fps)) => {
                let mut guard = lock_or_recover(&self.state);
                guard.connector = new_conn.clone();
                guard.fingerprints = Some(fps);
                guard.last_checked = std::time::Instant::now();
                log_util::log_info(
                    label,
                    &format!(
                        "hot-reloaded mTLS client certificate '{}'",
                        cert_path.display()
                    ),
                );
                new_conn
            }
            Err(err) => {
                log_util::log_warn(
                    label,
                    &format!("keeping previous mTLS client cert after reload failure: {err}"),
                );
                cached_connector
            }
        }
    }
}

fn read_cert_key_fingerprints(cert_path: &Path, key_path: &Path) -> Option<([u8; 32], [u8; 32])> {
    let (_, cfp) = crate::tls::cert::read_canonical_file(cert_path).ok()?;
    let (_, kfp) = crate::tls::cert::read_canonical_file(key_path).ok()?;
    Some((cfp.sha256, kfp.sha256))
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
    run_proxy_client_on_listener_with_status(
        listener,
        cfg,
        DEFAULT_PROXY_MAX_CONNECTIONS,
        None,
        stop,
    )
    .await
}

/// Run the Mode B loopback proxy with an explicit concurrent connection cap and graceful drain.
pub async fn run_proxy_client_on_listener_with_limit(
    listener: TcpListener,
    cfg: ProxyClientConfig,
    max_connections: usize,
    stop: CancellationToken,
) -> Result<()> {
    run_proxy_client_on_listener_with_status(listener, cfg, max_connections, None, stop).await
}

/// Run the Mode B loopback proxy with optional live `ConnectStatus` telemetry and mTLS hot-reload.
pub async fn run_proxy_client_on_listener_with_status(
    listener: TcpListener,
    cfg: ProxyClientConfig,
    max_connections: usize,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    ensure!(
        !cfg.pinned_spki_sha256.is_empty(),
        "proxy endpoint requires at least one pinned_spki_sha256"
    );
    let validated_sni = validate_sni_hostname(&cfg.sni).context("invalid proxy routing SNI")?;
    let mut cfg = cfg;
    cfg.sni = validated_sni;
    let tls_cache = Arc::new(CachedClientTlsConnector::new(
        cfg.pinned_spki_sha256.clone(),
        cfg.client_cert.clone(),
        cfg.client_key.clone(),
    )?);
    let dialer = Arc::new(Dialer::from_proxy(cfg.proxy.clone()));
    let cfg = Arc::new(cfg);
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    let mut connections = JoinSet::new();

    if let Some(st) = &status {
        st.set("connected", None, false);
    }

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
        let tls_cache = Arc::clone(&tls_cache);
        let dialer = Arc::clone(&dialer);
        let status_clone = status.clone();
        let conn_stop = stop.child_token();
        connections.spawn(async move {
            let _permit = permit;
            if let Err(err) = handle_proxy_conn(
                local,
                cfg,
                tls_cache,
                dialer,
                status_clone.clone(),
                conn_stop,
            )
            .await
            {
                log_util::log_warn("proxy", &format!("connection error: {err}"));
                if let Some(st) = &status_clone {
                    st.record_error_without_state_change(err.to_string());
                }
            }
        });
    }

    // Release the listening socket BEFORE draining active connections so hot-reload can rebind cleanly.
    drop(listener);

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
    if let Some(st) = &status {
        st.set("stopped", None, false);
    }
    Ok(())
}

async fn handle_proxy_conn(
    mut local: TcpStream,
    cfg: Arc<ProxyClientConfig>,
    tls_cache: Arc<CachedClientTlsConnector>,
    dialer: Arc<Dialer>,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> Result<()> {
    let _stream_guard = status.as_ref().map(ConnectStatus::enter_stream);
    let remote_tcp = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = tokio::time::timeout(PROXY_CONNECT_TIMEOUT, dialer.dial(&cfg.relay_host, cfg.relay_port)) => res.context("proxy dial timed out")??,
    };
    configure_tcp_stream(&remote_tcp);
    let server_name = ServerName::try_from(cfg.sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid proxy routing SNI"))?;
    let connector = tls_cache.get_connector("proxy");
    let tls = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = tokio::time::timeout(PROXY_CONNECT_TIMEOUT, connector.connect(server_name, remote_tcp)) => {
            res.context("inner TLS 1.3 handshake timed out")?.context("inner TLS 1.3 handshake or SPKI pin check failed")?
        }
    };
    if let Some(st) = &status {
        let metrics = st.metrics();
        let mut metered = MeteredStream::new(
            tls,
            Arc::clone(&metrics.bytes_rx),
            Arc::clone(&metrics.bytes_tx),
        );
        let _ = copy_bidirectional_with_cancel(&mut local, &mut metered, &stop).await?;
    } else {
        let mut tls = tls;
        let _ = copy_bidirectional_with_cancel(&mut local, &mut tls, &stop).await?;
    }
    Ok(())
}
