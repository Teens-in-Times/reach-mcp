//! Multi-route upstream dialing, cooldown-based failover, and live route health snapshots
//! for `relay::gateway`.
//!
//! Supports mixing local loopback plain TCP (`Local`) with SPKI-pinned TLS 1.3 (`Tls`) routes
//! (LAN direct, VPN/P2P overlay, or `reach-relay`) under one logical L3 Gateway Node.

use anyhow::{Context, Result, anyhow, ensure};
use rustls_pki_types::ServerName;
use serde::Serialize;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::{
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    relay::{
        configure_tcp_stream, proxy::CachedClientTlsConnector, server::sni::validate_sni_hostname,
    },
    sync_util::lock_or_recover,
};

pub const MIN_ROUTE_CONNECT_TIMEOUT_MS: u64 = 200;
pub const MAX_ROUTE_CONNECT_TIMEOUT_MS: u64 = 30_000;
const FAST_LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
const DEFAULT_PUBLIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const BASE_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_COOLDOWN: Duration = Duration::from_secs(60);

/// Runtime upstream route belonging to a logical `GatewayPeer`.
#[derive(Clone)]
pub enum GatewayRoute {
    /// Direct plain TCP to a strictly loopback `reach-core` address (e.g. `127.0.0.1:42373`).
    Local {
        label: Option<String>,
        target: SocketAddr,
        connect_timeout_ms: Option<u64>,
    },
    /// Zero-trust TLS 1.3 + mandatory SPKI pin (optional mTLS & outbound proxy) route.
    Tls {
        label: Option<String>,
        host: String,
        port: u16,
        sni: String,
        pinned_spki_sha256: Vec<[u8; 32]>,
        proxy: Option<ProxyConfig>,
        client_cert: Option<PathBuf>,
        client_key: Option<PathBuf>,
        connect_timeout_ms: Option<u64>,
    },
}

/// Unified upstream transport stream for `gateway` (loopback plain TCP or inner TLS 1.3).
pub enum GatewayUpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for GatewayUpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GatewayUpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Default)]
struct RouteHealthState {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    half_open_in_flight: bool,
    last_rtt_ms: Option<u64>,
    last_ok_unix: Option<u64>,
    last_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeClaim {
    /// Circuit is closed (healthy) — dial immediately.
    Closed,
    /// Circuit cooldown elapsed and this caller owns the single half-open probe slot.
    HalfOpenProbe,
    /// Circuit is open (in cooldown) — defer behind healthy routes.
    Open,
    /// Another concurrent request is already probing this half-open route — defer.
    HalfOpenBusy,
}

/// RAII guard ensuring `half_open_in_flight` is cleared even if a dial future is cancelled or dropped.
struct HalfOpenProbeGuard {
    health: Arc<Mutex<RouteHealthState>>,
    armed: bool,
}

impl HalfOpenProbeGuard {
    fn new(health: Arc<Mutex<RouteHealthState>>) -> Self {
        Self {
            health,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for HalfOpenProbeGuard {
    fn drop(&mut self) {
        if self.armed {
            lock_or_recover(&self.health).half_open_in_flight = false;
        }
    }
}

impl RouteHealthState {
    fn circuit_state(&self, now: Instant) -> &'static str {
        match self.cooldown_until {
            None => "closed",
            Some(until) if now < until => "open",
            Some(_) => "half_open",
        }
    }

    fn try_claim_probe(&mut self, now: Instant) -> ProbeClaim {
        match self.cooldown_until {
            None => ProbeClaim::Closed,
            Some(until) if now < until => ProbeClaim::Open,
            Some(_) => {
                if self.half_open_in_flight {
                    ProbeClaim::HalfOpenBusy
                } else {
                    self.half_open_in_flight = true;
                    ProbeClaim::HalfOpenProbe
                }
            }
        }
    }

    fn cooldown_remaining_secs(&self, now: Instant) -> u64 {
        self.cooldown_until
            .and_then(|until| until.checked_duration_since(now))
            .map_or(0, |d| d.as_secs().max(u64::from(d.subsec_nanos() > 0)))
    }

    fn record_success(&mut self, rtt_ms: u64) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.half_open_in_flight = false;
        self.last_rtt_ms = Some(rtt_ms);
        self.last_ok_unix = Some(now_unix());
        self.last_error = None;
    }

    fn record_failure(&mut self, raw_err: &str) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = (self.consecutive_failures.saturating_sub(1)).min(1);
        let backoff = BASE_COOLDOWN
            .saturating_mul(1u32 << shift)
            .min(MAX_COOLDOWN);
        self.cooldown_until = Some(Instant::now() + backoff);
        self.half_open_in_flight = false;
        self.last_error = Some(crate::sanitize::sanitize_tunnel_error(raw_err));
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_fast_lan_or_overlay_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return trimmed.eq_ignore_ascii_case("localhost");
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // RFC 6598 CGNAT (Tailscale 100.64.0.0/10)
                || (a == 100 && (64..=127).contains(&b))
                // Radmin VPN virtual subnet (26.0.0.0/8)
                || a == 26
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}

/// Content-addressed proxy identity so credential/host changes invalidate cached route state
/// without keeping plaintext proxy secrets inside fingerprint keys.
#[derive(Clone, PartialEq, Eq)]
struct ProxyFingerprint {
    scheme: crate::dialer::ProxyScheme,
    host: String,
    port: u16,
    auth_sha256: Option<[u8; 32]>,
}

impl ProxyFingerprint {
    fn from_proxy(proxy: &ProxyConfig) -> Self {
        let auth_sha256 = proxy.auth.as_ref().map(|auth| {
            let mut buf = Vec::with_capacity(16 + auth.username.len() + auth.password.len());
            buf.extend_from_slice(&(auth.username.len() as u64).to_le_bytes());
            buf.extend_from_slice(auth.username.as_bytes());
            buf.extend_from_slice(&(auth.password.len() as u64).to_le_bytes());
            buf.extend_from_slice(auth.password.as_bytes());
            crate::crypto::sha256(&buf)
        });
        Self {
            scheme: proxy.scheme,
            host: proxy.host.to_ascii_lowercase(),
            port: proxy.port,
            auth_sha256,
        }
    }
}

/// Exact transport + cryptographic identity for preserving route health & TLS state across reloads.
#[derive(Clone, PartialEq, Eq)]
enum RouteFingerprint {
    Local {
        target: SocketAddr,
        connect_timeout: Duration,
    },
    Tls {
        host: String,
        port: u16,
        sni: String,
        pins: Vec<[u8; 32]>,
        proxy: Option<ProxyFingerprint>,
        cert_fps: Option<([u8; 32], [u8; 32])>,
        connect_timeout: Duration,
    },
}

enum PreparedRouteTransport {
    Local(SocketAddr),
    Tls {
        host: String,
        port: u16,
        sni: String,
        tls_cache: Arc<CachedClientTlsConnector>,
        dialer: Arc<Dialer>,
    },
}

/// Prepared, ready-to-dial route with embedded lock-protected failover health state.
pub(super) struct PreparedRoute {
    label: String,
    dial_label: Arc<str>,
    kind_name: &'static str,
    target_display: String,
    connect_timeout: Duration,
    fingerprint: RouteFingerprint,
    transport: PreparedRouteTransport,
    health: Arc<Mutex<RouteHealthState>>,
}

/// Serializable per-route telemetry exposed by `GET /status`.
#[derive(Clone, Debug, Serialize)]
pub struct RouteStatusSnapshot {
    pub label: String,
    pub kind: &'static str,
    pub target: String,
    pub healthy: bool,
    pub circuit_state: &'static str,
    pub cooldown_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_ok_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub(super) struct DialedRoute {
    pub(super) stream: GatewayUpstreamStream,
    #[allow(dead_code)]
    pub(super) route_label: String,
}

pub(super) enum RouteDialOutcome {
    Connected(DialedRoute),
    Cancelled,
    Failed {
        timed_out: bool,
        tls_error: bool,
        err: anyhow::Error,
    },
}

fn claim_matching_prev_route<'a>(
    prev: Option<(&'a [PreparedRoute], &mut [bool])>,
    route_label: &str,
    fp: &RouteFingerprint,
) -> Option<&'a PreparedRoute> {
    let (prev_routes, claimed) = prev?;
    let match_ok = |r: &PreparedRoute| -> bool {
        if &r.fingerprint != fp {
            return false;
        }
        match (&r.transport, fp) {
            (
                PreparedRouteTransport::Tls { tls_cache, .. },
                RouteFingerprint::Tls { cert_fps, .. },
            ) => tls_cache.current_fingerprints() == *cert_fps,
            _ => true,
        }
    };
    if let Some(i) = prev_routes
        .iter()
        .enumerate()
        .position(|(i, r)| !claimed[i] && r.label == route_label && match_ok(r))
    {
        claimed[i] = true;
        return Some(&prev_routes[i]);
    }
    if let Some(i) = prev_routes
        .iter()
        .enumerate()
        .position(|(i, r)| !claimed[i] && match_ok(r))
    {
        claimed[i] = true;
        return Some(&prev_routes[i]);
    }
    None
}

impl PreparedRoute {
    pub(super) fn from_route_with_prev(
        peer_name: &str,
        idx: usize,
        route: &GatewayRoute,
        has_fallback: bool,
        prev: Option<(&[PreparedRoute], &mut [bool])>,
    ) -> Result<Self> {
        match route {
            GatewayRoute::Local {
                label,
                target,
                connect_timeout_ms,
            } => {
                ensure!(
                    target.ip().is_loopback(),
                    "gateway peer '{peer_name}' local route target ({target}) must be a loopback address"
                );
                ensure!(
                    target.port() > 0,
                    "gateway peer '{peer_name}' local route target port must be positive"
                );
                let timeout = resolve_connect_timeout(*connect_timeout_ms, true)?;
                let route_label = resolve_route_label(peer_name, idx, label.as_deref(), "local")?;
                let dial_label: Arc<str> = Arc::from(format!("gateway/{peer_name}/{route_label}"));
                let fingerprint = RouteFingerprint::Local {
                    target: *target,
                    connect_timeout: timeout,
                };
                let health = claim_matching_prev_route(prev, &route_label, &fingerprint)
                    .map(|old| Arc::clone(&old.health))
                    .unwrap_or_else(|| Arc::new(Mutex::new(RouteHealthState::default())));
                Ok(Self {
                    label: route_label,
                    dial_label,
                    kind_name: "local",
                    target_display: target.to_string(),
                    connect_timeout: timeout,
                    fingerprint,
                    transport: PreparedRouteTransport::Local(*target),
                    health,
                })
            }
            GatewayRoute::Tls {
                label,
                host,
                port,
                sni,
                pinned_spki_sha256,
                proxy,
                client_cert,
                client_key,
                connect_timeout_ms,
            } => {
                ensure!(
                    !host.trim().is_empty(),
                    "gateway peer '{peer_name}' route #{} has empty host",
                    idx + 1
                );
                ensure!(
                    *port > 0,
                    "gateway peer '{peer_name}' route #{} has invalid port 0",
                    idx + 1
                );
                let validated_sni = validate_sni_hostname(sni).with_context(|| {
                    format!(
                        "invalid routing SNI for gateway peer '{peer_name}' route #{}",
                        idx + 1
                    )
                })?;
                let fast_default = has_fallback && is_fast_lan_or_overlay_host(host);
                let timeout = resolve_connect_timeout(*connect_timeout_ms, fast_default)?;
                let route_label = resolve_route_label(peer_name, idx, label.as_deref(), "tls")?;
                let dial_label: Arc<str> = Arc::from(format!("gateway/{peer_name}/{route_label}"));
                let proxy_fp = proxy.as_ref().map(ProxyFingerprint::from_proxy);

                let (tls_cache, health, fingerprint) = if prev.is_some() {
                    let cert_fps = match (client_cert.as_deref(), client_key.as_deref()) {
                        (Some(cert), Some(key)) => {
                            let (_, cfp) = crate::tls::cert::read_canonical_file(cert)
                                .with_context(|| {
                                    format!(
                                        "failed to read client certificate PEM '{}'",
                                        cert.display()
                                    )
                                })?;
                            let (_, kfp) = crate::tls::cert::read_canonical_file(key)
                                .with_context(|| {
                                    format!(
                                        "failed to read client private key PEM '{}'",
                                        key.display()
                                    )
                                })?;
                            Some((cfp.sha256, kfp.sha256))
                        }
                        (None, None) => None,
                        _ => anyhow::bail!(
                            "--client-cert and --client-key must be provided together"
                        ),
                    };
                    let fp = RouteFingerprint::Tls {
                        host: host.trim().to_ascii_lowercase(),
                        port: *port,
                        sni: validated_sni.clone(),
                        pins: pinned_spki_sha256.clone(),
                        proxy: proxy_fp,
                        cert_fps,
                        connect_timeout: timeout,
                    };
                    if let Some(old) = claim_matching_prev_route(prev, &route_label, &fp)
                        && let PreparedRouteTransport::Tls {
                            tls_cache: old_tls, ..
                        } = &old.transport
                    {
                        (Arc::clone(old_tls), Arc::clone(&old.health), fp)
                    } else {
                        let fresh_tls = Arc::new(CachedClientTlsConnector::new(
                            pinned_spki_sha256.clone(),
                            client_cert.clone(),
                            client_key.clone(),
                        )?);
                        (
                            fresh_tls,
                            Arc::new(Mutex::new(RouteHealthState::default())),
                            fp,
                        )
                    }
                } else {
                    let fresh_tls = Arc::new(CachedClientTlsConnector::new(
                        pinned_spki_sha256.clone(),
                        client_cert.clone(),
                        client_key.clone(),
                    )?);
                    let cert_fps = fresh_tls.current_fingerprints();
                    let fp = RouteFingerprint::Tls {
                        host: host.trim().to_ascii_lowercase(),
                        port: *port,
                        sni: validated_sni.clone(),
                        pins: pinned_spki_sha256.clone(),
                        proxy: proxy_fp,
                        cert_fps,
                        connect_timeout: timeout,
                    };
                    (
                        fresh_tls,
                        Arc::new(Mutex::new(RouteHealthState::default())),
                        fp,
                    )
                };

                let dialer = Arc::new(Dialer::from_proxy(proxy.clone()));
                Ok(Self {
                    label: route_label,
                    dial_label,
                    kind_name: "tls",
                    target_display: format!("{host}:{port}"),
                    connect_timeout: timeout,
                    fingerprint,
                    transport: PreparedRouteTransport::Tls {
                        host: host.clone(),
                        port: *port,
                        sni: validated_sni,
                        tls_cache,
                        dialer,
                    },
                    health,
                })
            }
        }
    }

    pub(super) fn label(&self) -> &str {
        &self.label
    }

    fn snapshot(&self, now: Instant) -> RouteStatusSnapshot {
        let guard = lock_or_recover(&self.health);
        let cooldown_secs = guard.cooldown_remaining_secs(now);
        let circuit_state = guard.circuit_state(now);
        RouteStatusSnapshot {
            label: self.label.clone(),
            kind: self.kind_name,
            target: self.target_display.clone(),
            healthy: circuit_state == "closed",
            circuit_state,
            cooldown_secs,
            last_rtt_ms: guard.last_rtt_ms,
            last_ok_unix: guard.last_ok_unix,
            last_error: guard.last_error.clone(),
        }
    }
}

fn resolve_route_label(
    peer_name: &str,
    idx: usize,
    raw: Option<&str>,
    default_prefix: &str,
) -> Result<String> {
    match raw {
        Some(lbl) => {
            let trimmed = lbl.trim();
            ensure!(
                !trimmed.is_empty(),
                "gateway peer '{peer_name}' route #{} label must not be empty",
                idx + 1
            );
            ensure!(
                !trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f),
                "gateway peer '{peer_name}' route #{} label '{trimmed}' must not contain whitespace or control bytes",
                idx + 1
            );
            Ok(trimmed.to_owned())
        }
        None => Ok(format!("{default_prefix}-{}", idx + 1)),
    }
}

fn resolve_connect_timeout(explicit_ms: Option<u64>, fast_default: bool) -> Result<Duration> {
    if let Some(ms) = explicit_ms {
        ensure!(
            (MIN_ROUTE_CONNECT_TIMEOUT_MS..=MAX_ROUTE_CONNECT_TIMEOUT_MS).contains(&ms),
            "route connect_timeout_ms ({ms}) must be between {MIN_ROUTE_CONNECT_TIMEOUT_MS} and {MAX_ROUTE_CONNECT_TIMEOUT_MS}"
        );
        return Ok(Duration::from_millis(ms));
    }
    Ok(if fast_default {
        FAST_LOCAL_CONNECT_TIMEOUT
    } else {
        DEFAULT_PUBLIC_CONNECT_TIMEOUT
    })
}

/// Dial the best available route for `peer_name`, automatically failing over across `routes`.
pub(super) async fn dial_peer_routes(
    peer_name: &str,
    routes: &[PreparedRoute],
    stop: &CancellationToken,
) -> RouteDialOutcome {
    if routes.is_empty() {
        return RouteDialOutcome::Failed {
            timed_out: false,
            tls_error: false,
            err: anyhow!("gateway peer '{peer_name}' has no routes configured"),
        };
    }

    let now = Instant::now();
    // Preserve configured priority order across closed AND half-open routes so primary routes
    // recover automatically once cooldown expires (instead of being permanently stranded behind
    // a closed fallback). Only still-open routes are deferred behind them.
    let mut primary_order: Vec<usize> = Vec::with_capacity(routes.len());
    let mut open_order: Vec<usize> = Vec::new();
    for (idx, r) in routes.iter().enumerate() {
        match lock_or_recover(&r.health).circuit_state(now) {
            "closed" | "half_open" => primary_order.push(idx),
            _ => open_order.push(idx),
        }
    }
    let mut order: Vec<usize> = Vec::with_capacity(routes.len());
    order.extend(primary_order);
    order.extend(open_order);

    let mut last_timed_out = false;
    let mut last_tls_error = false;
    let mut last_err: Option<anyhow::Error> = None;
    let mut hard_tls_err: Option<anyhow::Error> = None;
    let mut saw_half_open_busy = false;

    for idx in order {
        let route = &routes[idx];
        // Lazily claim at most one half-open probe right before dialing this route so secondary
        // half-open routes are not needlessly blocked and concurrent callers never stampede a
        // route whose recovery probe is already in flight.
        let mut probe_guard = match lock_or_recover(&route.health).try_claim_probe(Instant::now()) {
            ProbeClaim::Closed | ProbeClaim::Open => None,
            ProbeClaim::HalfOpenProbe => Some(HalfOpenProbeGuard::new(Arc::clone(&route.health))),
            ProbeClaim::HalfOpenBusy => {
                saw_half_open_busy = true;
                continue;
            }
        };
        let started = Instant::now();
        match dial_single_route(peer_name, route, stop).await {
            RouteDialOutcome::Connected(dialed) => {
                let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                lock_or_recover(&route.health).record_success(rtt_ms);
                if let Some(g) = probe_guard.as_mut() {
                    g.disarm();
                }
                return RouteDialOutcome::Connected(dialed);
            }
            RouteDialOutcome::Cancelled => {
                // Dropping `probe_guard` automatically releases `half_open_in_flight`.
                return RouteDialOutcome::Cancelled;
            }
            RouteDialOutcome::Failed {
                timed_out,
                tls_error,
                err,
            } => {
                lock_or_recover(&route.health).record_failure(&format!("{err:#}"));
                if let Some(g) = probe_guard.as_mut() {
                    g.disarm();
                }
                if tls_error && !timed_out && hard_tls_err.is_none() {
                    hard_tls_err = Some(anyhow!("{err:#}"));
                }
                last_timed_out = timed_out;
                last_tls_error = tls_error;
                last_err = Some(err);
            }
        }
    }

    if let Some(tls_err) = hard_tls_err {
        return RouteDialOutcome::Failed {
            timed_out: false,
            tls_error: true,
            err: tls_err,
        };
    }

    if last_err.is_none() && saw_half_open_busy {
        return RouteDialOutcome::Failed {
            timed_out: false,
            tls_error: false,
            err: anyhow!(
                "gateway peer '{peer_name}' half-open recovery probe already in progress; retry shortly"
            ),
        };
    }

    RouteDialOutcome::Failed {
        timed_out: last_timed_out,
        tls_error: last_tls_error,
        err: last_err.unwrap_or_else(|| anyhow!("all routes failed for peer '{peer_name}'")),
    }
}

async fn dial_single_route(
    peer_name: &str,
    route: &PreparedRoute,
    stop: &CancellationToken,
) -> RouteDialOutcome {
    match &route.transport {
        PreparedRouteTransport::Local(target) => {
            let res = tokio::select! {
                _ = stop.cancelled() => return RouteDialOutcome::Cancelled,
                r = tokio::time::timeout(route.connect_timeout, TcpStream::connect(*target)) => r,
            };
            match res {
                Ok(Ok(tcp)) => {
                    configure_tcp_stream(&tcp);
                    RouteDialOutcome::Connected(DialedRoute {
                        stream: GatewayUpstreamStream::Plain(tcp),
                        route_label: route.label.clone(),
                    })
                }
                Ok(Err(err)) => RouteDialOutcome::Failed {
                    timed_out: false,
                    tls_error: false,
                    err: anyhow::Error::new(err).context(format!(
                        "gateway peer '{peer_name}' local route '{}' dial failed",
                        route.label
                    )),
                },
                Err(_) => RouteDialOutcome::Failed {
                    timed_out: true,
                    tls_error: false,
                    err: anyhow!(
                        "gateway peer '{peer_name}' local route '{}' dial timed out",
                        route.label
                    ),
                },
            }
        }
        PreparedRouteTransport::Tls {
            host,
            port,
            sni,
            tls_cache,
            dialer,
        } => {
            let deadline = tokio::time::Instant::now() + route.connect_timeout;
            let dial_res = tokio::select! {
                _ = stop.cancelled() => return RouteDialOutcome::Cancelled,
                r = tokio::time::timeout_at(deadline, dialer.dial(host, *port)) => r,
            };
            let remote_tcp = match dial_res {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(err)) => {
                    return RouteDialOutcome::Failed {
                        timed_out: false,
                        tls_error: false,
                        err: err.context(format!(
                            "gateway peer '{peer_name}' route '{}' dial failed",
                            route.label
                        )),
                    };
                }
                Err(_) => {
                    return RouteDialOutcome::Failed {
                        timed_out: true,
                        tls_error: false,
                        err: anyhow!(
                            "gateway peer '{peer_name}' route '{}' dial timed out",
                            route.label
                        ),
                    };
                }
            };
            configure_tcp_stream(&remote_tcp);

            let server_name = match ServerName::try_from(sni.clone()) {
                Ok(sn) => sn,
                Err(_) => {
                    return RouteDialOutcome::Failed {
                        timed_out: false,
                        tls_error: true,
                        err: anyhow!(
                            "invalid routing SNI for peer '{peer_name}' route '{}'",
                            route.label
                        ),
                    };
                }
            };
            let connector = match tokio::select! {
                _ = stop.cancelled() => return RouteDialOutcome::Cancelled,
                r = tokio::time::timeout_at(deadline, tls_cache.get_connector(&route.dial_label)) => r,
            } {
                Ok(c) => c,
                Err(_) => {
                    return RouteDialOutcome::Failed {
                        timed_out: true,
                        tls_error: true,
                        err: anyhow!(
                            "gateway peer '{peer_name}' route '{}' TLS config reload timed out",
                            route.label
                        ),
                    };
                }
            };
            let tls_res = tokio::select! {
                _ = stop.cancelled() => return RouteDialOutcome::Cancelled,
                r = tokio::time::timeout_at(deadline, connector.connect(server_name, remote_tcp)) => r,
            };
            match tls_res {
                Ok(Ok(tls)) => RouteDialOutcome::Connected(DialedRoute {
                    stream: GatewayUpstreamStream::Tls(Box::new(tls)),
                    route_label: route.label.clone(),
                }),
                Ok(Err(err)) => RouteDialOutcome::Failed {
                    timed_out: false,
                    tls_error: true,
                    err: anyhow::Error::new(err).context(format!(
                        "gateway peer '{peer_name}' route '{}' inner TLS handshake failed",
                        route.label
                    )),
                },
                Err(_) => RouteDialOutcome::Failed {
                    timed_out: true,
                    tls_error: true,
                    err: anyhow!(
                        "gateway peer '{peer_name}' route '{}' TLS handshake timed out",
                        route.label
                    ),
                },
            }
        }
    }
}

/// Snapshot all routes for `GET /status` and compute the currently preferred active route label.
pub(super) fn peer_route_snapshots(
    routes: &[PreparedRoute],
) -> (Option<String>, Vec<RouteStatusSnapshot>) {
    let now = Instant::now();
    let snaps: Vec<RouteStatusSnapshot> = routes.iter().map(|r| r.snapshot(now)).collect();
    let active = snaps
        .iter()
        .find(|s| s.healthy && s.last_ok_unix.is_some())
        .or_else(|| snaps.iter().find(|s| s.healthy))
        .map(|s| s.label.clone());
    (active, snaps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dial_peer_routes_preserves_hard_tls_failure_across_subsequent_route_failure() {
        // Primary TLS route sends plain non-TLS bytes and closes (triggering immediate TLS record/pin error),
        // while secondary local route points to an unbound loopback port (connection refused, non-TLS error).
        let fake_tls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_tls_addr = fake_tls.local_addr().unwrap();
        let fake_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = fake_tls.accept().await {
                use tokio::io::AsyncWriteExt as _;
                let _ = sock.write_all(b"NOT_TLS_SERVER_HELLO\r\n").await;
            }
        });

        let dead_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_probe.local_addr().unwrap();
        drop(dead_probe);

        let raw_routes = [
            GatewayRoute::Tls {
                label: Some("primary-tls".to_owned()),
                host: "127.0.0.1".to_owned(),
                port: fake_tls_addr.port(),
                sni: "desk.reach.internal".to_owned(),
                pinned_spki_sha256: vec![[0x11; 32]],
                proxy: None,
                client_cert: None,
                client_key: None,
                connect_timeout_ms: Some(1_000),
            },
            GatewayRoute::Local {
                label: Some("fallback-dead".to_owned()),
                target: dead_addr,
                connect_timeout_ms: Some(300),
            },
        ];
        let prepared_routes: Vec<PreparedRoute> = raw_routes
            .iter()
            .enumerate()
            .map(|(i, r)| PreparedRoute::from_route_with_prev("desk", i, r, true, None).unwrap())
            .collect();
        let stop = CancellationToken::new();
        match dial_peer_routes("desk", &prepared_routes, &stop).await {
            RouteDialOutcome::Failed {
                timed_out,
                tls_error,
                err,
            } => {
                assert!(
                    tls_error && !timed_out,
                    "hard TLS error on primary route must not be masked by fallback failure: timed_out={timed_out}, tls_error={tls_error}, err={err:#}"
                );
            }
            _ => panic!("expected RouteDialOutcome::Failed"),
        }
        let _ = fake_task.await;
    }

    #[test]
    fn half_open_single_probe_blocks_thundering_herd_and_releases_on_drop() {
        let health = Arc::new(Mutex::new(RouteHealthState::default()));
        let now = Instant::now();

        // Closed initially
        assert_eq!(lock_or_recover(&health).circuit_state(now), "closed");
        assert_eq!(
            lock_or_recover(&health).try_claim_probe(now),
            ProbeClaim::Closed
        );

        // Transition to open on failure
        lock_or_recover(&health).record_failure("connect timeout");
        let after_fail = Instant::now();
        assert_eq!(lock_or_recover(&health).circuit_state(after_fail), "open");
        assert_eq!(
            lock_or_recover(&health).try_claim_probe(after_fail),
            ProbeClaim::Open
        );

        // Fast-forward past cooldown into half_open
        let past_cooldown = after_fail + MAX_COOLDOWN + Duration::from_secs(1);
        assert_eq!(
            lock_or_recover(&health).circuit_state(past_cooldown),
            "half_open"
        );
        assert_eq!(
            lock_or_recover(&health).try_claim_probe(past_cooldown),
            ProbeClaim::HalfOpenProbe
        );
        let guard = HalfOpenProbeGuard::new(Arc::clone(&health));
        // Second concurrent caller sees HalfOpenBusy instead of piling on.
        assert_eq!(
            lock_or_recover(&health).try_claim_probe(past_cooldown),
            ProbeClaim::HalfOpenBusy
        );
        // Dropping guard without completing releases the half-open slot.
        drop(guard);
        assert_eq!(
            lock_or_recover(&health).try_claim_probe(past_cooldown),
            ProbeClaim::HalfOpenProbe
        );
        // Probe success closes circuit.
        lock_or_recover(&health).record_success(4);
        assert_eq!(
            lock_or_recover(&health).circuit_state(Instant::now()),
            "closed"
        );
    }

    #[tokio::test]
    async fn dial_peer_routes_blocks_concurrent_half_open_stampede() {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let raw_route = GatewayRoute::Local {
            target: dead_addr,
            label: Some("local".to_owned()),
            connect_timeout_ms: Some(250),
        };
        let routes = vec![
            PreparedRoute::from_route_with_prev("stampede-peer", 0, &raw_route, true, None)
                .unwrap(),
        ];

        // Simulate expired cooldown (half_open) with an active recovery probe in flight.
        {
            let mut h = lock_or_recover(&routes[0].health);
            h.cooldown_until = Some(Instant::now() - Duration::from_secs(1));
            h.half_open_in_flight = true;
        }
        // Unprobed half_open route must NOT claim `healthy: true`.
        let snap = routes[0].snapshot(Instant::now());
        assert_eq!(snap.circuit_state, "half_open");
        assert!(
            !snap.healthy,
            "half_open route must not report healthy=true"
        );

        let stop = CancellationToken::new();
        match dial_peer_routes("stampede-peer", &routes, &stop).await {
            RouteDialOutcome::Failed { err, .. } => {
                assert!(
                    err.to_string().contains("half-open recovery probe"),
                    "concurrent caller must fail fast on HalfOpenBusy: {err:#}"
                );
            }
            _ => panic!("expected fail-fast error while half-open probe is in flight"),
        }
    }

    #[tokio::test]
    async fn half_open_primary_route_is_probed_ahead_of_closed_fallback_and_recovers() {
        let lan = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan_addr = lan.local_addr().unwrap();
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();

        let lan_accept = tokio::spawn(async move { lan.accept().await });
        let raw_routes = [
            GatewayRoute::Local {
                target: lan_addr,
                label: Some("lan".to_owned()),
                connect_timeout_ms: Some(500),
            },
            GatewayRoute::Local {
                target: relay_addr,
                label: Some("relay".to_owned()),
                connect_timeout_ms: Some(500),
            },
        ];
        let routes: Vec<PreparedRoute> = raw_routes
            .iter()
            .enumerate()
            .map(|(i, r)| PreparedRoute::from_route_with_prev("desk", i, r, true, None).unwrap())
            .collect();

        // Simulate primary `lan` cooldown expired (`half_open`) while fallback `relay` stays `closed`.
        {
            let mut h = lock_or_recover(&routes[0].health);
            h.cooldown_until = Some(Instant::now() - Duration::from_secs(1));
        }

        let stop = CancellationToken::new();
        match dial_peer_routes("desk", &routes, &stop).await {
            RouteDialOutcome::Connected(dialed) => {
                assert_eq!(
                    dialed.route_label, "lan",
                    "half-open primary route must be probed before closed fallback"
                );
            }
            _ => panic!("expected half-open primary route recovery"),
        }
        let snap = routes[0].snapshot(Instant::now());
        assert_eq!(snap.circuit_state, "closed");
        assert!(snap.healthy);
        let _ = lan_accept.await;
    }
}
