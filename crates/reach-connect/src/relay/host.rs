//! Host-side outbound tunnel supervisor (`reach-connect relay`).
//!
//! Generic over `A: StreamAcceptor` so Phase 2's hot-reloading `TlsStreamAcceptor`
//! drops in without changing this module.

use anyhow::{Context, Result, bail, ensure};
use rustls_pki_types::ServerName;
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::Semaphore};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::random_bytes,
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_bidirectional_with_cancel,
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_client_config_multi, configure_tcp_stream,
        mux::drive_mux_client_with_window,
        proto::{
            AuthAlgorithm, AuthResult, ChallengeFrame, HostAuthKey, build_auth_frame, read_frame,
            write_frame,
        },
        spawn_ws_keepalive,
        ws::{DEFAULT_WS_PATH, client_handshake},
    },
    status::{ConnectStatus, TUNNEL_STABLE_SECS, jittered_backoff, next_backoff_secs},
    tls::{StreamAcceptor, box_stream},
};

const HOST_ACCEPT_RATE_PER_SEC: f64 = 100.0;
const HOST_ACCEPT_BURST: f64 = 200.0;
const SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const INNER_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_EPOCH_FAST_RETRIES: u8 = 3;

#[derive(Clone)]
pub struct RelayHostConfig {
    pub relay_host: String,
    pub relay_port: u16,
    pub control_sni: String,
    pub node_id: String,
    pub sni_label: String,
    pub auth_alg: AuthAlgorithm,
    pub key_file: PathBuf,
    pub transport: RelayTransport,
    pub ws_path: String,
    pub relay_spki_sha256: Vec<[u8; 32]>,
    pub relay_ca_cert: Option<PathBuf>,
    pub proxy: Option<ProxyConfig>,
    pub target: SocketAddr,
    pub max_streams: usize,
    pub yamux_window_bytes: Option<usize>,
}

impl Default for RelayHostConfig {
    fn default() -> Self {
        Self {
            relay_host: String::new(),
            relay_port: 443,
            control_sni: String::new(),
            node_id: String::new(),
            sni_label: String::new(),
            auth_alg: AuthAlgorithm::Ed25519,
            key_file: PathBuf::new(),
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            relay_spki_sha256: Vec::new(),
            relay_ca_cert: None,
            proxy: None,
            target: SocketAddr::from(([127, 0, 0, 1], 42373)),
            max_streams: 64,
            yamux_window_bytes: None,
        }
    }
}

/// Cached `TlsConnector` keyed by `relay_ca` file SHA-256 fingerprint for TLS 1.3 resumption.
pub struct CachedTlsConnector {
    connector: TlsConnector,
    ca_fingerprint: Option<[u8; 32]>,
}

impl CachedTlsConnector {
    pub fn get_or_build(cache: &mut Option<Self>, cfg: &RelayHostConfig) -> Result<TlsConnector> {
        let ca_fp = if cfg.relay_spki_sha256.is_empty() {
            match &cfg.relay_ca_cert {
                Some(path) => {
                    let (_bytes, fp) =
                        crate::tls::cert::read_canonical_file(path).with_context(|| {
                            format!("failed to read relay CA cert '{}'", path.display())
                        })?;
                    Some(fp.sha256)
                }
                None => None,
            }
        } else {
            None
        };
        if let Some(existing) = cache.as_ref()
            && existing.ca_fingerprint == ca_fp
        {
            return Ok(existing.connector.clone());
        }
        let alpn = match cfg.transport {
            RelayTransport::Wss => vec![b"http/1.1".to_vec()],
            RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
        };
        let tls_cfg = build_tls13_client_config_multi(
            &cfg.relay_spki_sha256,
            cfg.relay_ca_cert.as_deref(),
            None,
            alpn,
        )?;
        let connector = TlsConnector::from(tls_cfg);
        *cache = Some(Self {
            connector: connector.clone(),
            ca_fingerprint: ca_fp,
        });
        Ok(connector)
    }
}

#[derive(Debug)]
struct EpochConflictError {
    message: String,
    advanced: bool,
}

impl std::fmt::Display for EpochConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EpochConflictError {}

fn epoch_conflict_advanced(err: &anyhow::Error) -> Option<bool> {
    err.downcast_ref::<EpochConflictError>().map(|e| e.advanced)
}

/// Decides whether a `409` epoch conflict qualifies for an immediate fast retry (up to 3 times)
/// without exponential backoff. Only strictly advancing server epochs (`advanced == true`) earn
/// a fast retry; stalled/regressing conflicts fall back immediately to normal backoff.
pub(crate) fn should_fast_retry_epoch_conflict(advanced: bool, fast_retries_used: &mut u8) -> bool {
    if advanced && *fast_retries_used < MAX_EPOCH_FAST_RETRIES {
        *fast_retries_used += 1;
        true
    } else {
        false
    }
}

/// Extract structured `current_epoch` or fall back to legacy `"current=<N>"` parsing.
pub(crate) fn extract_conflict_epoch(
    code: u16,
    current_epoch: Option<u64>,
    message: &str,
) -> Option<u64> {
    if code != 409 {
        return None;
    }
    if current_epoch.is_some() {
        return current_epoch;
    }
    message
        .split("current=")
        .nth(1)
        .and_then(|raw| raw.trim().parse::<u64>().ok())
}

struct AcceptRateLimiter {
    tokens: f64,
    last_refill: Instant,
}

impl AcceptRateLimiter {
    fn new() -> Self {
        Self {
            tokens: HOST_ACCEPT_BURST,
            last_refill: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * HOST_ACCEPT_RATE_PER_SEC).min(HOST_ACCEPT_BURST);
        self.last_refill = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

/// Supervise the outbound relay tunnel with jittered exponential backoff until `stop` is cancelled.
pub async fn run_relay_host<A: StreamAcceptor>(
    cfg: RelayHostConfig,
    acceptor: Arc<A>,
    stop: CancellationToken,
    status: ConnectStatus,
) -> Result<()> {
    let auth_key = Arc::new(HostAuthKey::load(cfg.auth_alg, &cfg.key_file)?);
    let epoch_hint = Arc::new(AtomicU64::new(0));
    let mut tls_cache: Option<CachedTlsConnector> = None;
    let mut backoff_secs = 1u64;
    let mut fast_retries_used = 0u8;

    loop {
        if stop.is_cancelled() {
            break;
        }
        status.set("connecting", None, true);
        let started = Instant::now();
        match run_single_session_cached(
            &cfg,
            &auth_key,
            &epoch_hint,
            &mut tls_cache,
            Arc::clone(&acceptor),
            &stop,
            &status,
        )
        .await
        {
            Ok(()) => {
                if stop.is_cancelled() {
                    break;
                }
                status.set("reconnecting", None, false);
            }
            Err(err) => {
                if stop.is_cancelled() {
                    break;
                }
                if let Some(advanced) = epoch_conflict_advanced(&err)
                    && should_fast_retry_epoch_conflict(advanced, &mut fast_retries_used)
                {
                    status.set("reconnecting", Some(err.to_string()), false);
                    continue;
                }
                status.set("reconnecting", Some(err.to_string()), false);
            }
        }
        // Entering normal backoff resets the fast-retry counter for the next connection attempt.
        fast_retries_used = 0;
        let sleep_secs = if started.elapsed() >= Duration::from_secs(TUNNEL_STABLE_SECS) {
            // First retry after a stable session always starts at 1s (not immediately 2s).
            backoff_secs = next_backoff_secs(1);
            1
        } else {
            let cur = backoff_secs;
            backoff_secs = next_backoff_secs(backoff_secs);
            cur
        };
        let sleep_dur = jittered_backoff(sleep_secs);
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
    status.set("stopped", None, false);
    Ok(())
}

/// Execute a single authenticated relay tunnel session.
pub async fn run_single_session<A: StreamAcceptor>(
    cfg: &RelayHostConfig,
    auth_key: &Arc<HostAuthKey>,
    epoch_hint: &AtomicU64,
    acceptor: Arc<A>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<()> {
    let mut tls_cache = None;
    run_single_session_cached(
        cfg,
        auth_key,
        epoch_hint,
        &mut tls_cache,
        acceptor,
        stop,
        status,
    )
    .await
}

/// Execute a single authenticated relay tunnel session reusing a cached `TlsConnector`.
pub async fn run_single_session_cached<A: StreamAcceptor>(
    cfg: &RelayHostConfig,
    auth_key: &Arc<HostAuthKey>,
    epoch_hint: &AtomicU64,
    tls_cache: &mut Option<CachedTlsConnector>,
    acceptor: Arc<A>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<()> {
    let dialer = Dialer::from_proxy(cfg.proxy.clone());
    let tcp = tokio::time::timeout(
        SESSION_HANDSHAKE_TIMEOUT,
        dialer.dial(&cfg.relay_host, cfg.relay_port),
    )
    .await
    .context("relay dial timed out")??;
    configure_tcp_stream(&tcp);

    let connector = CachedTlsConnector::get_or_build(tls_cache, cfg)?;
    let server_name = ServerName::try_from(cfg.control_sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid control_sni for TLS handshake"))?;
    let tls = tokio::time::timeout(
        SESSION_HANDSHAKE_TIMEOUT,
        connector.connect(server_name, tcp),
    )
    .await
    .context("outer relay TLS 1.3 handshake timed out")?
    .context("outer relay TLS 1.3 handshake failed")?;

    let stream_sem = Arc::new(Semaphore::new(cfg.max_streams.max(1)));
    let accept_rl = Arc::new(std::sync::Mutex::new(AcceptRateLimiter::new()));

    match cfg.transport {
        RelayTransport::Wss => {
            let mut ws = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                client_handshake(tls, &cfg.control_sni, &cfg.ws_path),
            )
            .await
            .context("WebSocket upgrade timed out")??;
            let accepted = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                perform_control_auth(&mut ws, cfg, auth_key, epoch_hint),
            )
            .await
            .context("control auth timed out")??;
            let _ = epoch_hint.fetch_max(accepted, Ordering::AcqRel);
            status.set("connected", None, false);
            let session_stop = stop.child_token();
            let ka_task = spawn_ws_keepalive(ws.keepalive(), session_stop.clone());
            let target = cfg.target;
            let res = drive_mux_client_with_window(
                ws,
                cfg.max_streams,
                cfg.yamux_window_bytes,
                session_stop.clone(),
                |mux_stream| {
                    spawn_inbound_forward(
                        mux_stream,
                        Arc::clone(&acceptor),
                        target,
                        Arc::clone(&stream_sem),
                        Arc::clone(&accept_rl),
                        session_stop.clone(),
                    );
                },
            )
            .await;
            session_stop.cancel();
            let _ = ka_task.await;
            res
        }
        RelayTransport::TlsAlpn => {
            let mut tls = tls;
            let accepted = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                perform_control_auth(&mut tls, cfg, auth_key, epoch_hint),
            )
            .await
            .context("control auth timed out")??;
            let _ = epoch_hint.fetch_max(accepted, Ordering::AcqRel);
            status.set("connected", None, false);
            let session_stop = stop.child_token();
            let target = cfg.target;
            let res = drive_mux_client_with_window(
                tls,
                cfg.max_streams,
                cfg.yamux_window_bytes,
                session_stop.clone(),
                |mux_stream| {
                    spawn_inbound_forward(
                        mux_stream,
                        Arc::clone(&acceptor),
                        target,
                        Arc::clone(&stream_sem),
                        Arc::clone(&accept_rl),
                        session_stop.clone(),
                    );
                },
            )
            .await;
            session_stop.cancel();
            res
        }
    }
}

pub(crate) async fn perform_control_auth<S>(
    stream: &mut S,
    cfg: &RelayHostConfig,
    auth_key: &HostAuthKey,
    epoch_hint: &AtomicU64,
) -> Result<u64>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let challenge: ChallengeFrame = read_frame(stream).await?;
    ensure!(challenge.v == 1, "unsupported relay protocol version");
    let server_nonce = crate::crypto::hex_decode_fixed::<32>(&challenge.server_nonce)?;
    let client_nonce = random_bytes::<32>()?;
    let prev_hint = epoch_hint.load(Ordering::Acquire);
    let base_epoch = prev_hint.max(challenge.current_epoch);
    let next_epoch = base_epoch.checked_add(1).context("relay epoch overflow")?;
    let auth = build_auth_frame(
        &cfg.control_sni,
        &cfg.node_id,
        &cfg.sni_label,
        next_epoch,
        &server_nonce,
        &client_nonce,
        auth_key,
    )?;
    write_frame(stream, &auth).await?;
    let result: AuthResult = read_frame(stream).await?;
    match result {
        AuthResult::AuthOk { accepted_epoch } => Ok(accepted_epoch),
        AuthResult::AuthErr {
            code,
            message,
            current_epoch,
        } => {
            if let Some(current) = extract_conflict_epoch(code, current_epoch, &message) {
                let prev = epoch_hint.fetch_max(current, Ordering::AcqRel);
                let advanced = current > prev.max(base_epoch);
                return Err(anyhow::Error::new(EpochConflictError {
                    message: format!("relay authentication rejected ({code}): {message}"),
                    advanced,
                }));
            }
            bail!("relay authentication rejected ({code}): {message}")
        }
    }
}

fn spawn_inbound_forward<A: StreamAcceptor>(
    mux_stream: crate::relay::mux::MuxStream,
    acceptor: Arc<A>,
    target: SocketAddr,
    stream_sem: Arc<Semaphore>,
    accept_rl: Arc<std::sync::Mutex<AcceptRateLimiter>>,
    stop: CancellationToken,
) {
    let Ok(permit) = stream_sem.try_acquire_owned() else {
        return;
    };
    let allowed = accept_rl.lock().unwrap_or_else(|p| p.into_inner()).allow();
    if !allowed {
        return;
    }
    tokio::spawn(async move {
        let _permit = permit;
        let accept_res = tokio::select! {
            _ = stop.cancelled() => return,
            res = tokio::time::timeout(INNER_ACCEPT_TIMEOUT, acceptor.accept(box_stream(mux_stream))) => res,
        };
        let Ok(Ok((mut inner_tls, _peer))) = accept_res else {
            return;
        };
        let conn_res = tokio::select! {
            _ = stop.cancelled() => return,
            res = tokio::time::timeout(INNER_ACCEPT_TIMEOUT, TcpStream::connect(target)) => res,
        };
        let Ok(Ok(mut local)) = conn_res else {
            return;
        };
        configure_tcp_stream(&local);
        let _ = copy_bidirectional_with_cancel(&mut inner_tls, &mut local, &stop).await;
    });
}
