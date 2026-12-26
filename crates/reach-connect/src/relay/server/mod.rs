//! Single-port blind-forwarding `reach-relay` server.
//!
//! Submodule map:
//! - `auth`: node registry loading and challenge/response authentication.
//! - `config`: `RelayServerConfig`, `HotReloadRelayParams`, `ws_path` validation, and listener binding.
//! - `limits`: per-IP rate/concurrency buckets, pre-auth cap, and global stream semaphore.
//! - `reload`: live TLS certificate and `nodes.json` hot-reload loop.
//! - `router`: `RwLock`-backed CAS routing table mapping `sni_label` -> active tunnel handle.
//! - `session`: TCP accept loop, blind L4 SNI forwarding, and control session lifecycle.
//! - `sni`: non-destructive ClientHello SNI peeking and hostname validation.

pub mod auth;
mod config;
pub mod limits;
pub mod reload;
pub mod router;
mod session;
pub mod sni;

pub use config::{
    HotReloadRelayParams, RelayServerConfig, SHUTDOWN_DRAIN_TIMEOUT, bind_dual_stack_listener,
    validate_ws_path,
};

use anyhow::{Context, Result};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::relay::server::{
    limits::RelayLimits,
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
    });
    run_relay_loop(listener, runtime, stop, SHUTDOWN_DRAIN_TIMEOUT).await
}

/// Run the blind-forwarding relay server with TLS certificate and `nodes.json` hot reload.
pub async fn run_relay_server_with_reloader(
    listener: TcpListener,
    params: HotReloadRelayParams,
    stop: CancellationToken,
) -> Result<()> {
    let control_sni =
        validate_sni_hostname(&params.control_sni).context("invalid --control-sni hostname")?;
    let ws_path = validate_ws_path(&params.ws_path)?;
    let reloader = Arc::new(RelayHotReloader::new(
        Arc::clone(&params.tls_acceptor),
        Arc::clone(&params.registry),
        params.reload_poll_interval,
        params.reload_req_file,
    ));
    let reload_task = reloader.spawn(stop.clone());
    let runtime = Arc::new(RelayRuntime {
        control_sni,
        tls_source: RelayTlsSource::HotReload(params.tls_acceptor),
        registry: params.registry,
        transport: params.transport,
        ws_path,
        max_streams_per_node: params.max_streams_per_node,
        yamux_window_bytes: params.yamux_window_bytes,
        limits: params.limits,
    });
    let res = run_relay_loop(listener, runtime, stop, SHUTDOWN_DRAIN_TIMEOUT).await;
    let _ = reload_task.await;
    res
}
