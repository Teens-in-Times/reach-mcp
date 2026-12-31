//! Host-side outbound tunnel supervisor (`reach-connect relay`) and one-time enrollment client.
//!
//! Generic over `A: StreamAcceptor` so hot-reloading `TlsStreamAcceptor`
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
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{decode_sha256_hex, random_bytes},
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::{MeteredStream, copy_bidirectional_with_cancel},
    log_util,
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_client_config_from_ca_pem,
        build_tls13_client_config_multi, configure_tcp_stream,
        epoch_store::EpochStore,
        keepalive::{CAP_KEEPALIVE_V1, KeepaliveStream, spawn_keepalive_monitor},
        mux::drive_mux_client_with_window,
        proto::{
            AuthAlgorithm, AuthResult, ChallengeFrame, EnrollFrame, EnrollResult, HostAuthKey,
            InviteTicket, PROTOCOL_VERSION, build_auth_frame, read_frame, write_frame,
        },
        ws::{DEFAULT_WS_PATH, client_handshake},
    },
    status::{ConnectStatus, TUNNEL_STABLE_SECS, jittered_backoff, next_backoff_secs},
    tls::{StreamAcceptor, box_stream},
};

const HOST_ACCEPT_RATE_PER_SEC: f64 = 100.0;
const HOST_ACCEPT_BURST: f64 = 200.0;
const SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const INNER_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const HOST_STREAM_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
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
        let loaded_ca = if cfg.relay_spki_sha256.is_empty() {
            match &cfg.relay_ca_cert {
                Some(path) => {
                    let (bytes, fp) =
                        crate::tls::cert::read_canonical_file(path).with_context(|| {
                            format!("failed to read relay CA cert '{}'", path.display())
                        })?;
                    Some((bytes, fp.sha256))
                }
                None => None,
            }
        } else {
            None
        };
        Self::get_or_build_from_loaded_ca(cache, cfg, loaded_ca)
    }

    async fn get_or_build_async(
        cache: &mut Option<Self>,
        cfg: &RelayHostConfig,
    ) -> Result<TlsConnector> {
        let loaded_ca = if cfg.relay_spki_sha256.is_empty() {
            match &cfg.relay_ca_cert {
                Some(path) => {
                    let p = path.clone();
                    let (bytes, fp) = tokio::task::spawn_blocking(move || {
                        crate::tls::cert::read_canonical_file(&p).with_context(|| {
                            format!("failed to read relay CA cert '{}'", p.display())
                        })
                    })
                    .await
                    .context("relay CA loader task panicked")??;
                    Some((bytes, fp.sha256))
                }
                None => None,
            }
        } else {
            None
        };
        Self::get_or_build_from_loaded_ca(cache, cfg, loaded_ca)
    }

    fn get_or_build_from_loaded_ca(
        cache: &mut Option<Self>,
        cfg: &RelayHostConfig,
        loaded_ca: Option<(Vec<u8>, [u8; 32])>,
    ) -> Result<TlsConnector> {
        let (ca_bytes, ca_fp) = match loaded_ca {
            Some((b, fp)) => (Some(b), Some(fp)),
            None => (None, None),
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
        let tls_cfg = build_tls13_client_config_from_ca_pem(
            &cfg.relay_spki_sha256,
            ca_bytes.as_deref(),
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

struct CachedHostAuthKey {
    key: Arc<HostAuthKey>,
    fingerprint: [u8; 32],
}

impl CachedHostAuthKey {
    fn load_initial(alg: AuthAlgorithm, path: &std::path::Path) -> Result<Self> {
        let (bytes, fp) = crate::tls::cert::read_canonical_file(path)
            .with_context(|| format!("failed to read relay auth key '{}'", path.display()))?;
        let key = Arc::new(HostAuthKey::from_raw_bytes(
            alg,
            &bytes,
            &path.display().to_string(),
        )?);
        Ok(Self {
            key,
            fingerprint: fp.sha256,
        })
    }

    async fn refresh_if_changed_async(
        &mut self,
        alg: AuthAlgorithm,
        path: &std::path::Path,
        node_id: &str,
    ) {
        let prev_fp = self.fingerprint;
        let p = path.to_path_buf();
        let outcome = tokio::task::spawn_blocking(move || {
            let Ok((bytes, fp)) = crate::tls::cert::read_canonical_file(&p) else {
                return None;
            };
            if fp.sha256 == prev_fp {
                return None;
            }
            Some((
                HostAuthKey::from_raw_bytes(alg, &bytes, &p.display().to_string()),
                fp.sha256,
            ))
        })
        .await
        .ok()
        .flatten();

        if let Some((parsed, new_fp)) = outcome {
            match parsed {
                Ok(new_key) => {
                    self.key = Arc::new(new_key);
                    self.fingerprint = new_fp;
                    log_util::log_info(
                        &format!("relay/{node_id}"),
                        &format!("reloaded rotated auth key '{}'", path.display()),
                    );
                }
                Err(err) => {
                    log_util::log_warn(
                        &format!("relay/{node_id}"),
                        &format!("keeping previous auth key after reload failure: {err}"),
                    );
                }
            }
        }
    }
}

#[derive(Debug)]
struct EpochConflictError {
    message: String,
    resynced: bool,
}

impl std::fmt::Display for EpochConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EpochConflictError {}

fn epoch_conflict_resynced(err: &anyhow::Error) -> Option<bool> {
    err.downcast_ref::<EpochConflictError>().map(|e| e.resynced)
}

/// Decides whether a `409` epoch conflict qualifies for an immediate fast retry (up to 3 times)
/// without exponential backoff. Only conflicts that moved the client's epoch cursor to a
/// different authenticated server epoch (`resynced == true`, e.g. catch-up or post-relay-restart
/// `0` reset) earn a fast retry; stalled conflicts fall back immediately to normal backoff.
pub(crate) fn should_fast_retry_epoch_conflict(resynced: bool, fast_retries_used: &mut u8) -> bool {
    if resynced && *fast_retries_used < MAX_EPOCH_FAST_RETRIES {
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
    run_relay_host_with_epoch_store(cfg, acceptor, None, stop, status).await
}

/// Supervise the outbound relay tunnel with optional persisted `EpochStore` and hot-reloaded keys.
pub async fn run_relay_host_with_epoch_store<A: StreamAcceptor>(
    cfg: RelayHostConfig,
    acceptor: Arc<A>,
    epoch_store: Option<Arc<EpochStore>>,
    stop: CancellationToken,
    status: ConnectStatus,
) -> Result<()> {
    let mut cached_key = CachedHostAuthKey::load_initial(cfg.auth_alg, &cfg.key_file)?;
    let initial_epoch = epoch_store
        .as_deref()
        .map(|store| store.get(&cfg.control_sni, &cfg.node_id, &cfg.sni_label))
        .unwrap_or(0);
    let epoch_hint = Arc::new(AtomicU64::new(initial_epoch));
    if initial_epoch > 0 {
        status.set_epoch(initial_epoch);
    }
    let mut tls_cache: Option<CachedTlsConnector> = None;
    let mut backoff_secs = 1u64;
    let mut fast_retries_used = 0u8;

    loop {
        if stop.is_cancelled() {
            break;
        }
        cached_key
            .refresh_if_changed_async(cfg.auth_alg, &cfg.key_file, &cfg.node_id)
            .await;
        status.set("connecting", None, true);
        let started = Instant::now();
        match run_single_session_internal(
            &cfg,
            &cached_key.key,
            &epoch_hint,
            epoch_store.as_deref(),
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
                log_util::log_warn(
                    &format!("relay/{}", cfg.node_id),
                    &format!("session ended: {err}"),
                );
                if let Some(resynced) = epoch_conflict_resynced(&err)
                    && should_fast_retry_epoch_conflict(resynced, &mut fast_retries_used)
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
    run_single_session_internal(
        cfg,
        auth_key,
        epoch_hint,
        None,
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
    run_single_session_internal(
        cfg, auth_key, epoch_hint, None, tls_cache, acceptor, stop, status,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_single_session_internal<A: StreamAcceptor>(
    cfg: &RelayHostConfig,
    auth_key: &Arc<HostAuthKey>,
    epoch_hint: &AtomicU64,
    epoch_store: Option<&EpochStore>,
    tls_cache: &mut Option<CachedTlsConnector>,
    acceptor: Arc<A>,
    stop: &CancellationToken,
    status: &ConnectStatus,
) -> Result<()> {
    let server_name = ServerName::try_from(cfg.control_sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid control_sni for TLS handshake"))?;
    let connector = CachedTlsConnector::get_or_build_async(tls_cache, cfg).await?;

    let dialer = Dialer::from_proxy(cfg.proxy.clone());
    let tcp = tokio::time::timeout(
        SESSION_HANDSHAKE_TIMEOUT,
        dialer.dial(&cfg.relay_host, cfg.relay_port),
    )
    .await
    .context("relay dial timed out")??;
    configure_tcp_stream(&tcp);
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
            let (accepted, _caps) = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                perform_control_auth(&mut ws, cfg, auth_key, epoch_hint, epoch_store, status, &[]),
            )
            .await
            .context("control auth timed out")??;
            record_accepted_epoch(cfg, epoch_hint, epoch_store, status, accepted).await;
            status.set("connected", None, false);
            let session_stop = stop.child_token();
            let ka_task =
                spawn_keepalive_monitor(ws.keepalive(), Some(status.clone()), session_stop.clone());
            let mut active_forwards = JoinSet::new();
            let res = drive_mux_client_with_window(
                ws,
                cfg.max_streams,
                cfg.yamux_window_bytes,
                session_stop.clone(),
                |mux_stream| {
                    spawn_inbound_forward(
                        &mut active_forwards,
                        mux_stream,
                        Arc::clone(&acceptor),
                        cfg.target,
                        &cfg.node_id,
                        Arc::clone(&stream_sem),
                        Arc::clone(&accept_rl),
                        status.clone(),
                        session_stop.clone(),
                    );
                },
            )
            .await;
            session_stop.cancel();
            let _ = ka_task.await;
            drain_forwards(&mut active_forwards).await;
            res
        }
        RelayTransport::TlsAlpn => {
            let mut tls = tls;
            let advertised_caps = [CAP_KEEPALIVE_V1];
            let (accepted, negotiated_caps) = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                perform_control_auth(
                    &mut tls,
                    cfg,
                    auth_key,
                    epoch_hint,
                    epoch_store,
                    status,
                    &advertised_caps,
                ),
            )
            .await
            .context("control auth timed out")??;
            record_accepted_epoch(cfg, epoch_hint, epoch_store, status, accepted).await;
            status.set("connected", None, false);
            let session_stop = stop.child_token();
            let mut active_forwards = JoinSet::new();
            let res = if negotiated_caps.iter().any(|c| c == CAP_KEEPALIVE_V1) {
                let ka_stream = KeepaliveStream::new(tls);
                let ka_task = spawn_keepalive_monitor(
                    ka_stream.keepalive(),
                    Some(status.clone()),
                    session_stop.clone(),
                );
                let mux_res = drive_mux_client_with_window(
                    ka_stream,
                    cfg.max_streams,
                    cfg.yamux_window_bytes,
                    session_stop.clone(),
                    |mux_stream| {
                        spawn_inbound_forward(
                            &mut active_forwards,
                            mux_stream,
                            Arc::clone(&acceptor),
                            cfg.target,
                            &cfg.node_id,
                            Arc::clone(&stream_sem),
                            Arc::clone(&accept_rl),
                            status.clone(),
                            session_stop.clone(),
                        );
                    },
                )
                .await;
                session_stop.cancel();
                let _ = ka_task.await;
                mux_res
            } else {
                let mux_res = drive_mux_client_with_window(
                    tls,
                    cfg.max_streams,
                    cfg.yamux_window_bytes,
                    session_stop.clone(),
                    |mux_stream| {
                        spawn_inbound_forward(
                            &mut active_forwards,
                            mux_stream,
                            Arc::clone(&acceptor),
                            cfg.target,
                            &cfg.node_id,
                            Arc::clone(&stream_sem),
                            Arc::clone(&accept_rl),
                            status.clone(),
                            session_stop.clone(),
                        );
                    },
                )
                .await;
                session_stop.cancel();
                mux_res
            };
            drain_forwards(&mut active_forwards).await;
            res
        }
    }
}

async fn record_accepted_epoch(
    cfg: &RelayHostConfig,
    epoch_hint: &AtomicU64,
    epoch_store: Option<&EpochStore>,
    status: &ConnectStatus,
    accepted: u64,
) {
    let _ = epoch_hint.fetch_max(accepted, Ordering::AcqRel);
    status.set_epoch(accepted);
    if let Some(store) = epoch_store
        && let Err(err) = store
            .record_async(&cfg.control_sni, &cfg.node_id, &cfg.sni_label, accepted)
            .await
    {
        log_util::log_warn(
            &format!("relay/{}", cfg.node_id),
            &format!("failed to persist epoch {accepted}: {err}"),
        );
    }
}

async fn drain_forwards(active_forwards: &mut JoinSet<()>) {
    let deadline = tokio::time::Instant::now() + HOST_STREAM_DRAIN_TIMEOUT;
    while tokio::time::timeout_at(deadline, active_forwards.join_next())
        .await
        .ok()
        .flatten()
        .is_some()
    {}
    active_forwards.abort_all();
    while active_forwards.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn perform_control_auth<S>(
    stream: &mut S,
    cfg: &RelayHostConfig,
    auth_key: &HostAuthKey,
    epoch_hint: &AtomicU64,
    epoch_store: Option<&EpochStore>,
    status: &ConnectStatus,
    advertised_caps: &[&str],
) -> Result<(u64, Vec<String>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let challenge: ChallengeFrame = read_frame(stream).await?;
    ensure!(
        challenge.v == PROTOCOL_VERSION,
        "unsupported relay protocol version"
    );
    let server_nonce = crate::crypto::hex_decode_fixed::<32>(&challenge.server_nonce)?;
    let client_nonce = random_bytes::<32>()?;
    let prev_hint = epoch_hint.load(Ordering::Acquire);
    let base_epoch = prev_hint.max(challenge.current_epoch);
    let next_epoch = base_epoch.checked_add(1).context("relay epoch overflow")?;
    let mut auth = build_auth_frame(
        &cfg.control_sni,
        &cfg.node_id,
        &cfg.sni_label,
        next_epoch,
        &server_nonce,
        &client_nonce,
        auth_key,
    )?;
    auth.caps = advertised_caps.iter().map(|s| (*s).to_owned()).collect();
    write_frame(stream, &auth).await?;
    let result: AuthResult = read_frame(stream).await?;
    match result {
        AuthResult::AuthOk {
            accepted_epoch,
            caps,
        } => Ok((accepted_epoch, caps)),
        AuthResult::AuthErr {
            code,
            message,
            current_epoch,
        } => {
            if let Some(current) = extract_conflict_epoch(code, current_epoch, &message) {
                let resynced = current != base_epoch;
                if resynced || current != prev_hint {
                    epoch_hint.store(current, Ordering::Release);
                    status.set_epoch(current);
                    if let Some(store) = epoch_store
                        && let Err(err) = store
                            .sync_server_epoch_async(
                                &cfg.control_sni,
                                &cfg.node_id,
                                &cfg.sni_label,
                                current,
                            )
                            .await
                    {
                        log_util::log_warn(
                            &format!("relay/{}", cfg.node_id),
                            &format!("failed to resync server epoch {current}: {err}"),
                        );
                    }
                }
                return Err(anyhow::Error::new(EpochConflictError {
                    message: format!("relay authentication rejected ({code}): {message}"),
                    resynced,
                }));
            }
            bail!("relay authentication rejected ({code}): {message}")
        }
    }
}

/// Outcome of a one-time invite enrollment exchange (`reach-connect join`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollOutcome {
    pub node_id: String,
    pub sni_label: String,
}

/// Perform a one-time `EnrollFrame` exchange against `reach-relay` using a decoded `InviteTicket`.
///
/// Always enforces mandatory SPKI pinning against `ticket.relay_spki_sha256` before sending
/// the one-time invite token over TLS 1.3.
pub async fn perform_enrollment(
    ticket: &InviteTicket,
    proxy: Option<ProxyConfig>,
    public_key_hex: &str,
) -> Result<EnrollOutcome> {
    let relay_pin = decode_sha256_hex(&ticket.relay_spki_sha256)
        .context("invalid relay_spki_sha256 in invite ticket")?;
    let dialer = Dialer::from_proxy(proxy);
    let tcp = tokio::time::timeout(
        SESSION_HANDSHAKE_TIMEOUT,
        dialer.dial(&ticket.relay_host, ticket.relay_port),
    )
    .await
    .context("relay enrollment dial timed out")??;
    configure_tcp_stream(&tcp);

    let alpn = match ticket.transport {
        RelayTransport::Wss => vec![b"http/1.1".to_vec()],
        RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
    };
    let tls_cfg = build_tls13_client_config_multi(&[relay_pin], None, None, alpn)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(ticket.control_sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid control_sni in invite ticket"))?;
    let tls = tokio::time::timeout(
        SESSION_HANDSHAKE_TIMEOUT,
        connector.connect(server_name, tcp),
    )
    .await
    .context("relay enrollment TLS handshake timed out")?
    .context("relay enrollment TLS handshake or SPKI pin check failed")?;

    let frame = EnrollFrame {
        v: PROTOCOL_VERSION,
        op: "enroll".to_owned(),
        invite_token: ticket.invite_token.clone(),
        node_id: ticket.node_id.clone(),
        sni_label: ticket.sni_label.clone(),
        public_key_hex: public_key_hex.to_owned(),
    };

    let result: EnrollResult = match ticket.transport {
        RelayTransport::Wss => {
            let mut ws = tokio::time::timeout(
                SESSION_HANDSHAKE_TIMEOUT,
                client_handshake(tls, &ticket.control_sni, &ticket.ws_path),
            )
            .await
            .context("relay enrollment WebSocket upgrade timed out")??;
            tokio::time::timeout(SESSION_HANDSHAKE_TIMEOUT, async {
                let challenge: ChallengeFrame = read_frame(&mut ws).await?;
                ensure!(
                    challenge.v == PROTOCOL_VERSION,
                    "unsupported relay protocol version"
                );
                write_frame(&mut ws, &frame).await?;
                read_frame(&mut ws).await
            })
            .await
            .context("relay enrollment exchange timed out")??
        }
        RelayTransport::TlsAlpn => {
            let mut tls = tls;
            tokio::time::timeout(SESSION_HANDSHAKE_TIMEOUT, async {
                let challenge: ChallengeFrame = read_frame(&mut tls).await?;
                ensure!(
                    challenge.v == PROTOCOL_VERSION,
                    "unsupported relay protocol version"
                );
                write_frame(&mut tls, &frame).await?;
                read_frame(&mut tls).await
            })
            .await
            .context("relay enrollment exchange timed out")??
        }
    };

    match result {
        EnrollResult::EnrollOk { node_id, sni_label } => Ok(EnrollOutcome { node_id, sni_label }),
        EnrollResult::EnrollErr { code, message } => {
            bail!("relay enrollment rejected ({code}): {message}")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_inbound_forward<A: StreamAcceptor>(
    active_forwards: &mut JoinSet<()>,
    mux_stream: crate::relay::mux::MuxStream,
    acceptor: Arc<A>,
    target: SocketAddr,
    node_id: &str,
    stream_sem: Arc<Semaphore>,
    accept_rl: Arc<std::sync::Mutex<AcceptRateLimiter>>,
    status: ConnectStatus,
    stop: CancellationToken,
) {
    // Reap completed tasks synchronously so JoinSet stays bounded to active streams.
    while active_forwards.try_join_next().is_some() {}

    let Ok(permit) = stream_sem.try_acquire_owned() else {
        log_util::log_warn(
            &format!("relay/{node_id}"),
            "rejected inbound stream (max_streams cap reached)",
        );
        return;
    };
    let allowed = crate::sync_util::lock_or_recover(&accept_rl).allow();
    if !allowed {
        log_util::log_warn(
            &format!("relay/{node_id}"),
            "rate-limited inbound stream burst",
        );
        return;
    }
    let node_id = node_id.to_owned();
    active_forwards.spawn(async move {
        let _permit = permit;
        let _stream_guard = status.enter_stream();
        let component = format!("relay/{node_id}");
        let accept_res = tokio::select! {
            _ = stop.cancelled() => return,
            res = tokio::time::timeout(INNER_ACCEPT_TIMEOUT, acceptor.accept(box_stream(mux_stream))) => res,
        };
        let inner_tls = match accept_res {
            Ok(Ok((stream, _peer))) => stream,
            Ok(Err(err)) => {
                log_util::log_warn(&component, &format!("inner TLS accept failed: {err}"));
                return;
            }
            Err(_) => {
                log_util::log_warn(&component, "inner TLS accept timed out");
                return;
            }
        };
        let conn_res = tokio::select! {
            _ = stop.cancelled() => return,
            res = tokio::time::timeout(INNER_ACCEPT_TIMEOUT, TcpStream::connect(target)) => res,
        };
        let mut local = match conn_res {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                let msg = format!("local target {target} dial failed: {err}");
                log_util::log_warn(&component, &msg);
                status.record_error_without_state_change(msg);
                return;
            }
            Err(_) => {
                let msg = format!("local target {target} dial timed out");
                log_util::log_warn(&component, &msg);
                status.record_error_without_state_change(msg);
                return;
            }
        };
        configure_tcp_stream(&local);
        let metrics = status.metrics();
        let mut metered_tls = MeteredStream::new(
            inner_tls,
            Arc::clone(&metrics.bytes_rx),
            Arc::clone(&metrics.bytes_tx),
        );
        let _ = copy_bidirectional_with_cancel(&mut metered_tls, &mut local, &stop).await;
    });
}
