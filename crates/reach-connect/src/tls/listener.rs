//! Dual-stack IPv6/IPv4 TLS listener with semaphore concurrency cap,
//! Slowloris handshake timeout, and pure L4 bidirectional forwarding.

use crate::{
    forward::copy_bidirectional_with_cancel,
    sanitize::sanitize_tunnel_error,
    status::ConnectStatus,
    tls::{
        StreamAcceptor, box_stream,
        server::{TlsServerConfig, TlsStreamAcceptor},
    },
};
use anyhow::{Context, Result, ensure};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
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

const TCP_LISTEN_BACKLOG: i32 = 1024;
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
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
    let domain = Domain::for_address(listen);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("failed to create TCP listener socket")?;

    if listen.is_ipv6() {
        socket
            .set_only_v6(ipv6_only)
            .with_context(|| format!("failed to set IPV6_V6ONLY={ipv6_only} on {listen}"))?;
    }

    socket
        .set_nonblocking(true)
        .context("failed to set nonblocking on TCP listener socket")?;

    // On Unix, SO_REUSEADDR allows rapid rebind across TIME_WAIT.
    // On Windows, SO_REUSEADDR allows port hijacking by other processes, so omit it.
    #[cfg(not(windows))]
    socket
        .set_reuse_address(true)
        .context("failed to set SO_REUSEADDR on TCP listener socket")?;

    socket
        .bind(&SockAddr::from(listen))
        .with_context(|| format!("failed to bind TLS listener on {listen}"))?;
    socket
        .listen(TCP_LISTEN_BACKLOG)
        .with_context(|| format!("failed to listen on {listen}"))?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
        .context("failed to convert std TcpListener into tokio TcpListener")
}

fn configure_tcp_socket(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock_ref = SockRef::from(tcp);
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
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
                    let safe = sanitize_tunnel_error(&join_err.to_string());
                    eprintln!(
                        "reach-connect tls [{}]: connection task failed: {safe}",
                        cfg.name
                    );
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (tcp, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                let safe = sanitize_tunnel_error(&err.to_string());
                eprintln!("reach-connect tls [{}]: accept failed: {safe}", cfg.name);
                // Avoid busy-spinning on transient EMFILE/ENFILE errors.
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

        configure_tcp_socket(&tcp);
        let acc = Arc::clone(&acceptor);
        let conn_stop = stop.clone();
        let target = cfg.target;
        let handshake_timeout = cfg.handshake_timeout;
        let ep_name = cfg.name.clone();

        connections.spawn(async move {
            let _permit = permit;
            handle_tls_connection(tcp, acc, target, handshake_timeout, conn_stop, &ep_name).await;
        });
    }

    // Drain active connections briefly on graceful shutdown.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::timeout_at(drain_deadline, connections.join_next())
        .await
        .ok()
        .flatten()
        .is_some()
    {}
    connections.abort_all();
    status.set("stopped", None, false);
}

async fn handle_tls_connection<A: StreamAcceptor>(
    tcp: TcpStream,
    acceptor: Arc<A>,
    target: SocketAddr,
    handshake_timeout: Duration,
    stop: CancellationToken,
    ep_name: &str,
) {
    let accept_res = tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        res = tokio::time::timeout(handshake_timeout, acceptor.accept(box_stream(tcp))) => res,
    };

    let (mut tls_stream, _peer_info) = match accept_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            let safe = sanitize_tunnel_error(&err.to_string());
            eprintln!("reach-connect tls [{ep_name}]: handshake failed: {safe}");
            return;
        }
        Err(_) => {
            eprintln!("reach-connect tls [{ep_name}]: handshake timed out");
            return;
        }
    };

    let connect_res = tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        res = tokio::time::timeout(TARGET_DIAL_TIMEOUT, TcpStream::connect(target)) => res,
    };

    let mut upstream = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let safe = sanitize_tunnel_error(&err.to_string());
            eprintln!("reach-connect tls [{ep_name}]: target dial failed: {safe}");
            return;
        }
        Err(_) => {
            eprintln!("reach-connect tls [{ep_name}]: target dial timed out");
            return;
        }
    };

    configure_tcp_socket(&upstream);
    if let Err(err) = copy_bidirectional_with_cancel(&mut tls_stream, &mut upstream, &stop).await {
        let safe = sanitize_tunnel_error(&err.to_string());
        eprintln!("reach-connect tls [{ep_name}]: forward error: {safe}");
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
    let reloader = acceptor.spawn_reloader(stop.clone());
    serve_tls_listener(listener, acceptor, listener_cfg, stop, status).await;
    if tokio::time::timeout(RELOADER_SHUTDOWN_TIMEOUT, reloader)
        .await
        .is_err()
    {
        eprintln!("reach-connect tls: reloader shutdown timed out");
    }
}
