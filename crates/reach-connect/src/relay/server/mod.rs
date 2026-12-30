//! Single-port blind-forwarding `reach-relay` server.
//!
//! Submodule map:
//! - `admin`: optional loopback HTTP `/health` and `/metrics` server.
//! - `auth`: node registry loading and challenge/response authentication.
//! - `config`: `RelayServerConfig`, `HotReloadRelayParams`, `RelayServerExtras`, `ws_path` validation, and listener binding.
//! - `invites`: one-time SHA-256 hashed invite enrollment store and node revocation.
//! - `limits`: per-IP rate/concurrency buckets, pre-auth cap, and global stream semaphore.
//! - `metrics`: lock-free runtime telemetry counters and live per-node RTT/stream gauges.
//! - `proxy_proto`: HAProxy PROXY protocol v2 binary header parser for real client IPs behind L4 proxies.
//! - `reload`: live TLS certificate and `nodes.json` hot-reload loop.
//! - `router`: `RwLock`-backed CAS routing table mapping `sni_label` -> active tunnel handle.
//! - `session`: TCP accept loop, blind L4 SNI forwarding, enrollment, and control session lifecycle.
//! - `sni`: non-destructive ClientHello SNI peeking and hostname validation.

pub mod admin;
pub mod auth;
mod config;
pub mod invites;
pub mod limits;
pub mod metrics;
pub mod proxy_proto;
pub mod reload;
pub mod router;
mod session;
pub mod sni;

pub use config::{
    HotReloadRelayParams, RelayServerConfig, RelayServerExtras, SHUTDOWN_DRAIN_TIMEOUT,
    bind_dual_stack_listener, validate_ws_path,
};

use anyhow::{Context, Result};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::relay::server::{
    limits::RelayLimits,
    metrics::RelayMetrics,
    reload::{RelayHotReloader, RelayTlsSource, ReloadableRegistry},
    session::{RelayRuntime, run_relay_loop},
    sni::validate_sni_hostname,
};

/// Run the blind-forwarding relay server on `addr` until `stop` is cancelled.
pub async fn run_relay_server(
    addr: SocketAddr,
    cfg: RelayServerConfig,
    stop: CancellationToken,
) -> Result<()> {
    let listener = bind_dual_stack_listener(addr)?;
    run_relay_server_on_listener(listener, cfg, stop).await
}

/// Run the blind-forwarding relay server using an already-bound listener (useful in tests).
pub async fn run_relay_server_on_listener(
    listener: TcpListener,
    cfg: RelayServerConfig,
    stop: CancellationToken,
) -> Result<()> {
    let runtime = Arc::new(RelayRuntime {
        control_sni: cfg.control_sni,
        tls_source: RelayTlsSource::Static(cfg.tls_acceptor),
        registry: Arc::new(ReloadableRegistry::from_static(cfg.registry)),
        transport: cfg.transport,
        ws_path: cfg.ws_path,
        max_streams_per_node: cfg.max_streams_per_node,
        yamux_window_bytes: None,
        limits: RelayLimits::new(cfg.limits),
        proxy_protocol: false,
        trusted_proxies: Vec::new(),
        invites: None,
        metrics: Arc::new(RelayMetrics::new()),
    });
    run_relay_loop(listener, runtime, stop, SHUTDOWN_DRAIN_TIMEOUT).await
}

/// Run the blind-forwarding relay server with TLS certificate and `nodes.json` hot reload.
pub async fn run_relay_server_with_reloader(
    listener: TcpListener,
    params: HotReloadRelayParams,
    stop: CancellationToken,
) -> Result<()> {
    run_relay_server_with_reloader_and_extras(listener, params, RelayServerExtras::default(), stop)
        .await
}

/// Run the blind-forwarding relay server with hot reload plus optional PROXY v2, invites,
/// metrics, and loopback `/health` + `/metrics` admin HTTP server.
pub async fn run_relay_server_with_reloader_and_extras(
    listener: TcpListener,
    params: HotReloadRelayParams,
    extras: RelayServerExtras,
    stop: CancellationToken,
) -> Result<()> {
    let control_sni =
        validate_sni_hostname(&params.control_sni).context("invalid --control-sni hostname")?;
    let ws_path = validate_ws_path(&params.ws_path)?;
    let metrics = extras
        .metrics
        .unwrap_or_else(|| Arc::new(RelayMetrics::new()));

    let admin_task = if let Some(admin_addr) = extras.admin_listen {
        let (_bound, handle) = admin::spawn_admin_server(
            admin_addr,
            Arc::clone(&metrics),
            Arc::clone(&params.registry),
            stop.clone(),
        )
        .await?;
        Some(handle)
    } else {
        None
    };

    let reloader = Arc::new(
        RelayHotReloader::new(
            Arc::clone(&params.tls_acceptor),
            Arc::clone(&params.registry),
            params.reload_poll_interval,
            params.reload_req_file,
        )
        .with_metrics(Arc::clone(&metrics)),
    );
    let reload_task = reloader.spawn(stop.clone());
    let trusted_proxies = if extras.proxy_protocol && extras.trusted_proxies.is_empty() {
        proxy_proto::default_loopback_proxies()
    } else {
        extras.trusted_proxies
    };
    let runtime = Arc::new(RelayRuntime {
        control_sni,
        tls_source: RelayTlsSource::HotReload(params.tls_acceptor),
        registry: params.registry,
        transport: params.transport,
        ws_path,
        max_streams_per_node: params.max_streams_per_node,
        yamux_window_bytes: params.yamux_window_bytes,
        limits: params.limits,
        proxy_protocol: extras.proxy_protocol,
        trusted_proxies,
        invites: extras.invites,
        metrics,
    });
    let res = run_relay_loop(listener, runtime, stop, SHUTDOWN_DRAIN_TIMEOUT).await;
    let _ = reload_task.await;
    if let Some(handle) = admin_task {
        let _ = handle.await;
    }
    res
}
