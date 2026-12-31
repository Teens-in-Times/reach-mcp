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
    tls::cert::{parse_pem_certs, parse_pem_private_key, read_canonical_file},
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
/// Throttles filesystem stat/hash checks to at most one single-flight `spawn_blocking` refresh
/// per `CLIENT_CERT_REFRESH_INTERVAL` (5s), reading each PEM file at most once per refresh and
/// guarding updates with a monotonic `generation` counter so neither Tokio worker threads block
/// on disk I/O nor delayed reloads overwrite newer certificates.
pub(crate) struct CachedClientTlsConnector {
    pins: Vec<[u8; 32]>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    /// Lock-free static connector used when mTLS (`client_cert`/`client_key`) is absent.
    static_connector: Option<TlsConnector>,
    state: Mutex<CachedClientState>,
}

type ClientCertFingerprints = ([u8; 32], [u8; 32]);

struct CachedClientState {
    connector: TlsConnector,
    fingerprints: Option<ClientCertFingerprints>,
    last_checked: std::time::Instant,
    refreshing: bool,
    generation: u64,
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
        let connector = TlsConnector::from(tls_cfg);
        let static_connector =
            (client_cert.is_none() && client_key.is_none()).then(|| connector.clone());
        Ok(Self {
            pins,
            client_cert,
            client_key,
            static_connector,
            state: Mutex::new(CachedClientState {
                connector,
                fingerprints,
                last_checked: std::time::Instant::now(),
                refreshing: false,
                generation: 0,
            }),
        })
    }

    pub(crate) fn current_fingerprints(&self) -> Option<ClientCertFingerprints> {
        if self.static_connector.is_some() {
            None
        } else {
            lock_or_recover(&self.state).fingerprints
        }
    }

    pub(crate) async fn get_connector(self: &Arc<Self>, label: &str) -> TlsConnector {
        if let Some(static_conn) = &self.static_connector {
            return static_conn.clone();
        }
        let Some((cert_path, key_path)) = self.client_cert.as_ref().zip(self.client_key.as_ref())
        else {
            return lock_or_recover(&self.state).connector.clone();
        };
        let now = std::time::Instant::now();
        let (cached_connector, cached_fps, expected_gen) = {
            let mut guard = lock_or_recover(&self.state);
            if guard.refreshing
                || now.saturating_duration_since(guard.last_checked) < CLIENT_CERT_REFRESH_INTERVAL
            {
                return guard.connector.clone();
            }
            guard.refreshing = true;
            guard.last_checked = now;
            (
                guard.connector.clone(),
                guard.fingerprints,
                guard.generation,
            )
        };

        let this = Arc::clone(self);
        let cert_path = cert_path.clone();
        let key_path = key_path.clone();
        let label_owned = label.to_owned();
        // Perform the single-pass disk read, hash check, PEM parse, and state commit inside
        // `spawn_blocking` so `refreshing` is always cleared even if the caller task cancels.
        match tokio::task::spawn_blocking(move || {
            this.refresh_blocking(
                &cert_path,
                &key_path,
                cached_fps,
                expected_gen,
                &label_owned,
            )
        })
        .await
        {
            Ok(Some(updated)) => updated,
            Ok(None) | Err(_) => {
                // Ensure `refreshing` is cleared if `spawn_blocking` panicked.
                let mut guard = lock_or_recover(&self.state);
                if guard.generation == expected_gen {
                    guard.refreshing = false;
                }
                cached_connector
            }
        }
    }

    fn refresh_blocking(
        &self,
        cert_path: &Path,
        key_path: &Path,
        cached_fps: Option<ClientCertFingerprints>,
        expected_gen: u64,
        label: &str,
    ) -> Option<TlsConnector> {
        let outcome =
            reload_client_connector_single_pass(&self.pins, cert_path, key_path, cached_fps);
        let mut guard = lock_or_recover(&self.state);
        if guard.generation == expected_gen {
            guard.refreshing = false;
            let now = std::time::Instant::now();
            // Retry sooner (after ~2s instead of full 5s) when reload fails due to transient cert/key rotation skew.
            guard.last_checked = if outcome.is_err() {
                now.checked_sub(std::time::Duration::from_secs(3))
                    .unwrap_or(now)
            } else {
                now
            };
        }
        match outcome {
            Ok(None) => None,
            Ok(Some((new_conn, fps))) => {
                if guard.generation == expected_gen {
                    guard.connector = new_conn.clone();
                    guard.fingerprints = Some(fps);
                    guard.generation = guard.generation.wrapping_add(1);
                    drop(guard);
                    log_util::log_info(
                        label,
                        &format!(
                            "hot-reloaded mTLS client certificate '{}'",
                            cert_path.display()
                        ),
                    );
                    Some(new_conn)
                } else {
                    Some(guard.connector.clone())
                }
            }
            Err(err) => {
                let current = guard.connector.clone();
                drop(guard);
                log_util::log_warn(
                    label,
                    &format!("keeping previous mTLS client cert after reload failure: {err}"),
                );
                Some(current)
            }
        }
    }
}

fn reload_client_connector_single_pass(
    pins: &[[u8; 32]],
    cert_path: &Path,
    key_path: &Path,
    cached_fps: Option<ClientCertFingerprints>,
) -> Result<Option<(TlsConnector, ClientCertFingerprints)>> {
    let (cert_bytes, cert_fp) = read_canonical_file(cert_path)
        .with_context(|| format!("failed to read certificate PEM '{}'", cert_path.display()))?;
    let (key_bytes, key_fp) = read_canonical_file(key_path)
        .with_context(|| format!("failed to read private key PEM '{}'", key_path.display()))?;
    let new_fps = (cert_fp.sha256, key_fp.sha256);
    if cached_fps == Some(new_fps) {
        return Ok(None);
    }
    let certs = parse_pem_certs(&cert_bytes)
        .with_context(|| format!("failed to parse certificate PEM '{}'", cert_path.display()))?;
    let key = parse_pem_private_key(&key_bytes)
        .with_context(|| format!("failed to parse private key PEM '{}'", key_path.display()))?;
    let cfg = build_tls13_client_config_multi(pins, None, Some((certs, key)), vec![])?;
    Ok(Some((TlsConnector::from(cfg), new_fps)))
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
    let connector = tls_cache.get_connector("proxy").await;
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
