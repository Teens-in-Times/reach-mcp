//! Dual-stack IPv6/IPv4 TLS listener with semaphore concurrency cap,
//! Slowloris handshake timeout, and pure L4 bidirectional forwarding.

use crate::{
    forward::{MeteredStream, copy_bidirectional_with_cancel},
    log_util::log_warn,
    net_util,
    status::ConnectStatus,
    tls::{
        StreamAcceptor, box_stream,
        server::{TlsServerConfig, TlsStreamAcceptor},
    },
};
use anyhow::{Result, ensure};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

/// Default maximum concurrent inbound TLS connections per listener.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

/// Minimum allowed `max_connections` bound.
pub const MIN_MAX_CONNECTIONS: usize = 1;

/// Maximum allowed `max_connections` bound.
pub const MAX_MAX_CONNECTIONS: usize = 4096;

/// Default TLS handshake timeout (milliseconds) to mitigate Slowloris attacks.
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

/// Minimum allowed TLS handshake timeout (milliseconds).
pub const MIN_HANDSHAKE_TIMEOUT_MS: u64 = 1_000;

/// Maximum allowed TLS handshake timeout (milliseconds).
pub const MAX_HANDSHAKE_TIMEOUT_MS: u64 = 30_000;

const TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const RELOADER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Runtime configuration for a `tls-direct` TCP listener.
#[derive(Debug, Clone)]
pub struct TlsListenerConfig {
    pub name: String,
    pub listen: SocketAddr,
    pub target: SocketAddr,
    pub ipv6_only: bool,
    pub max_connections: usize,
    pub handshake_timeout: Duration,
}

impl TlsListenerConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.trim().is_empty() && !self.name.chars().any(char::is_control),
            "listener name must be non-empty without control characters"
        );
        ensure!(self.listen.port() > 0, "listen port must be positive");
        ensure!(self.target.port() > 0, "target port must be positive");
        ensure!(
            (MIN_MAX_CONNECTIONS..=MAX_MAX_CONNECTIONS).contains(&self.max_connections),
            "max_connections must be between {MIN_MAX_CONNECTIONS} and {MAX_MAX_CONNECTIONS}"
        );
        let timeout_ms = self.handshake_timeout.as_millis();
        ensure!(
            (u128::from(MIN_HANDSHAKE_TIMEOUT_MS)..=u128::from(MAX_HANDSHAKE_TIMEOUT_MS))
                .contains(&timeout_ms),
            "handshake_timeout must be between {MIN_HANDSHAKE_TIMEOUT_MS}ms and {MAX_HANDSHAKE_TIMEOUT_MS}ms"
        );
        Ok(())
    }
}

/// Bind a `tokio::net::TcpListener` via `socket2::Socket` with explicit `IPV6_V6ONLY`
/// semantics unified across Windows and Unix, `nonblocking`, and safe address reuse.
pub fn bind_dual_stack_listener(listen: SocketAddr, ipv6_only: bool) -> Result<TcpListener> {
    net_util::bind_dual_stack_listener(listen, ipv6_only)
}

/// Serve inbound TLS connections on an already-bound `TcpListener` using any `StreamAcceptor`.
pub async fn serve_tls_listener<A: StreamAcceptor>(
    listener: TcpListener,
    acceptor: Arc<A>,
    cfg: TlsListenerConfig,
    stop: CancellationToken,
    status: ConnectStatus,
) {
    let semaphore = Arc::new(Semaphore::new(cfg.max_connections));
    let mut connections = tokio::task::JoinSet::new();
    status.set("connected", None, false);

    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            Some(join_res) = connections.join_next(), if !connections.is_empty() => {
                if let Err(join_err) = join_res {
                    log_warn(&format!("tls:{}", cfg.name), &format!("connection task failed: {join_err}"));
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                log_warn(
                    &format!("tls:{}", cfg.name),
                    &format!("accept failed: {err}"),
                );
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                }
            }
        };

        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            drop(tcp);
            continue;
        };

        net_util::configure_tcp_stream(&tcp);
        let acc = Arc::clone(&acceptor);
        let conn_stop = stop.clone();
        let target = cfg.target;
        let handshake_timeout = cfg.handshake_timeout;
        let ep_name = cfg.name.clone();
        let ep_status = status.clone();

        connections.spawn(async move {
            let _permit = permit;
            let _guard = ep_status.enter_stream();
            handle_tls_connection(
                tcp,
                acc,
                target,
                handshake_timeout,
                conn_stop,
                &ep_name,
                &ep_status,
            )
            .await;
        });
    }

    // Release the listening socket BEFORE draining active connections so hot-reload can rebind cleanly.
    drop(listener);

    // Drain active connections briefly on graceful shutdown.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::timeout_at(drain_deadline, connections.join_next())
        .await
        .ok()
        .flatten()
        .is_some()
    {}
    connections.abort_all();
    let abort_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !connections.is_empty() {
        match tokio::time::timeout_at(abort_deadline, connections.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    if !connections.is_empty() {
        log_warn(
            &format!("tls:{}", cfg.name),
            &format!(
                "{} connection task(s) did not finish draining within 2s",
                connections.len()
            ),
        );
    }
    status.set("stopped", None, false);
}

async fn handle_tls_connection<A: StreamAcceptor>(
    tcp: TcpStream,
    acceptor: Arc<A>,
    target: SocketAddr,
    handshake_timeout: Duration,
    stop: CancellationToken,
    ep_name: &str,
    status: &ConnectStatus,
) {
    let tag = format!("tls:{ep_name}");
    let accept_res = tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        res = tokio::time::timeout(handshake_timeout, acceptor.accept(box_stream(tcp))) => res,
    };

    let (mut tls_stream, _peer_info) = match accept_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            log_warn(&tag, &format!("handshake failed: {err}"));
            return;
        }
        Err(_) => {
            log_warn(&tag, "handshake timed out");
            return;
        }
    };

    let connect_res = tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        res = tokio::time::timeout(TARGET_DIAL_TIMEOUT, TcpStream::connect(target)) => res,
    };

    let upstream = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let msg = format!("target dial failed: {err}");
            log_warn(&tag, &msg);
            status.record_error_without_state_change(msg);
            return;
        }
        Err(_) => {
            let msg = "target dial timed out".to_owned();
            log_warn(&tag, &msg);
            status.record_error_without_state_change(msg);
            return;
        }
    };

    net_util::configure_tcp_stream(&upstream);
    let m = status.metrics();
    let mut metered =
        MeteredStream::new(upstream, Arc::clone(&m.bytes_tx), Arc::clone(&m.bytes_rx));
    if let Err(err) = copy_bidirectional_with_cancel(&mut tls_stream, &mut metered, &stop).await {
        log_warn(&tag, &format!("forward error: {err}"));
    }
}

/// Prepare a `tls-direct` endpoint (validating config, loading certs, and binding the socket)
/// so startup errors fail fast before entering the runtime supervisor loop.
pub fn prepare_tls_endpoint(
    server_cfg: TlsServerConfig,
    listener_cfg: TlsListenerConfig,
) -> Result<(TcpListener, Arc<TlsStreamAcceptor>, TlsListenerConfig)> {
    server_cfg.validate()?;
    listener_cfg.validate()?;
    let acceptor = Arc::new(TlsStreamAcceptor::new(server_cfg)?);
    let listener = bind_dual_stack_listener(listener_cfg.listen, listener_cfg.ipv6_only)?;
    Ok((listener, acceptor, listener_cfg))
}

/// Run a prepared `tls-direct` endpoint alongside its hot-reload watcher until `stop` is cancelled.
pub async fn run_prepared_tls_endpoint(
    listener: TcpListener,
    acceptor: Arc<TlsStreamAcceptor>,
    listener_cfg: TlsListenerConfig,
    stop: CancellationToken,
    status: ConnectStatus,
) {
    run_prepared_tls_endpoint_with_trigger(listener, acceptor, listener_cfg, None, stop, status)
        .await;
}

/// Run a prepared `tls-direct` endpoint with an optional external reload wakeup trigger.
pub async fn run_prepared_tls_endpoint_with_trigger(
    listener: TcpListener,
    acceptor: Arc<TlsStreamAcceptor>,
    listener_cfg: TlsListenerConfig,
    reload_trigger: Option<Arc<tokio::sync::Notify>>,
    stop: CancellationToken,
    status: ConnectStatus,
) {
    status.set_cert_expires_at(acceptor.leaf_cert_not_after_unix());
    let poll = acceptor.reload_poll_interval();
    let reloader = acceptor.spawn_reloader_with_trigger_and_status(
        poll,
        reload_trigger,
        Some(status.clone()),
        stop.clone(),
    );
    let ep_name = listener_cfg.name.clone();
    serve_tls_listener(listener, acceptor, listener_cfg, stop, status).await;
    if tokio::time::timeout(RELOADER_SHUTDOWN_TIMEOUT, reloader)
        .await
        .is_err()
    {
        log_warn(&format!("tls:{ep_name}"), "reloader shutdown timed out");
    }
}
