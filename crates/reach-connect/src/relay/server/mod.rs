//! Single-port blind-forwarding `reach-relay` server.

pub mod auth;
pub mod limits;
pub mod reload;
pub mod router;
pub mod sni;

use anyhow::{Context, Result, ensure};
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{hex_encode, random_bytes},
    forward::copy_bidirectional_with_cancel,
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_server_config, configure_tcp_stream,
        load_certs_and_key,
        mux::spawn_mux_server_with_window,
        proto::{AuthFrame, AuthResult, ChallengeFrame, PROTOCOL_VERSION, read_frame, write_frame},
        server::{
            auth::NodeRegistry,
            limits::{RelayLimits, RelayLimitsConfig},
            reload::{RelayHotReloader, RelayTlsSource, ReloadableRegistry},
            router::{RelayRouter, RouteConflict},
            sni::{PrefixedStream, peek_client_hello_sni, validate_sni_hostname},
        },
        spawn_ws_keepalive,
        ws::{DEFAULT_WS_PATH, server_handshake},
    },
    tls::server::TlsStreamAcceptor,
};

const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded shutdown drain window (fits inside `reach-relay`'s 5s exit timeout).
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(4);

/// Validate a custom WebSocket upgrade path (must start with `/` without whitespace or control chars).
pub fn validate_ws_path(ws_path: &str) -> Result<String> {
    ensure!(
        ws_path.starts_with('/') && !ws_path.chars().any(|c| c.is_whitespace() || c.is_control()),
        "ws_path must start with '/' without whitespace or control characters"
    );
    Ok(ws_path.to_owned())
}

#[derive(Clone)]
pub struct RelayServerConfig {
    pub control_sni: String,
    pub tls_acceptor: TlsAcceptor,
    pub registry: NodeRegistry,
    pub transport: RelayTransport,
    pub ws_path: String,
    pub max_streams_per_node: usize,
    pub limits: RelayLimitsConfig,
}

impl RelayServerConfig {
    pub fn from_files(
        control_sni: String,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
        nodes_file: &std::path::Path,
        transport: RelayTransport,
        max_streams_per_node: usize,
        limits: RelayLimitsConfig,
    ) -> Result<Self> {
        let control_sni =
            validate_sni_hostname(&control_sni).context("invalid --control-sni hostname")?;
        let (certs, key) = load_certs_and_key(cert_path, key_path)?;
        let alpn = match transport {
            RelayTransport::Wss => vec![b"http/1.1".to_vec()],
            RelayTransport::TlsAlpn => vec![RELAY_ALPN.to_vec()],
        };
        let tls_cfg = build_tls13_server_config(certs, key, alpn)?;
        let registry = NodeRegistry::load_file(nodes_file)?;
        Ok(Self {
            control_sni,
            tls_acceptor: TlsAcceptor::from(tls_cfg),
            registry,
            transport,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node,
            limits,
        })
    }

    /// Override and validate `ws_path` (defaults to `DEFAULT_WS_PATH`).
    pub fn with_ws_path(mut self, ws_path: &str) -> Result<Self> {
        self.ws_path = validate_ws_path(ws_path)?;
        Ok(self)
    }
}

/// Parameters for launching `reach-relay` with live TLS cert & `nodes.json` hot reload.
pub struct HotReloadRelayParams {
    pub control_sni: String,
    pub tls_acceptor: Arc<TlsStreamAcceptor>,
    pub registry: Arc<ReloadableRegistry>,
    pub transport: RelayTransport,
    pub ws_path: String,
    pub max_streams_per_node: usize,
    pub yamux_window_bytes: Option<usize>,
    pub limits: RelayLimits,
    pub reload_poll_interval: Duration,
    pub reload_req_file: Option<PathBuf>,
}

struct RelayRuntime {
    control_sni: String,
    tls_source: RelayTlsSource,
    registry: Arc<ReloadableRegistry>,
    transport: RelayTransport,
    ws_path: String,
    max_streams_per_node: usize,
    yamux_window_bytes: Option<usize>,
    limits: RelayLimits,
}

/// Bind a dual-stack TCP listener (for IPv6 bind addresses).
pub fn bind_dual_stack_listener(addr: SocketAddr) -> Result<TcpListener> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("failed to create TCP listener socket")?;
    // Omit SO_REUSEADDR on Windows where it allows another process to hijack the bound port.
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket
            .set_only_v6(false)
            .context("failed to enable dual-stack IPV6_V6ONLY=0 on IPv6 listener")?;
    }
    socket.set_nonblocking(true)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("failed to bind relay listener on {addr}"))?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener).context("failed to wrap TcpListener in tokio")
}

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

async fn run_relay_loop(
    listener: TcpListener,
    runtime: Arc<RelayRuntime>,
    stop: CancellationToken,
    drain_timeout: Duration,
) -> Result<()> {
    let router = RelayRouter::new();
    let mut tasks = JoinSet::new();

    loop {
        while tasks.try_join_next().is_some() {}
        let (tcp, peer_addr) = tokio::select! {
            _ = stop.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            },
        };
        configure_tcp_stream(&tcp);
        let Some(conn_permit) = runtime.limits.try_acquire_conn(peer_addr.ip()) else {
            drop(tcp);
            continue;
        };
        let rt = Arc::clone(&runtime);
        let router = router.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let _permit = conn_permit;
            let _ = handle_connection(tcp, rt, router, stop).await;
        });
    }

    drain_join_set(&mut tasks, drain_timeout).await;
    Ok(())
}

async fn drain_join_set<T: 'static>(tasks: &mut JoinSet<T>, drain_timeout: Duration) {
    if tasks.is_empty() {
        return;
    }
    let drained = tokio::time::timeout(drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

async fn handle_connection(
    mut tcp: TcpStream,
    rt: Arc<RelayRuntime>,
    router: RelayRouter,
    stop: CancellationToken,
) -> Result<()> {
    let Ok(peek) = peek_client_hello_sni(&mut tcp).await else {
        // Silent fast close on malformed or timed-out ClientHello.
        return Ok(());
    };
    let Some(sni) = peek.sni else {
        return Ok(());
    };

    if sni == rt.control_sni {
        // Dedicated bounded concurrency cap for unauthenticated control_sni handshakes.
        let Some(preauth_permit) = rt.limits.try_acquire_preauth() else {
            return Ok(());
        };
        let prefixed = PrefixedStream::new(peek.raw_buf, tcp);
        let tls_acceptor = rt.tls_source.current();
        let tls = tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, tls_acceptor.accept(prefixed))
            .await??;
        let registry_snapshot = rt.registry.snapshot();
        match rt.transport {
            RelayTransport::Wss => {
                let ws = tokio::time::timeout(
                    CONTROL_HANDSHAKE_TIMEOUT,
                    server_handshake(tls, &rt.ws_path),
                )
                .await??;
                let ka = ws.keepalive();
                let session_stop = stop.child_token();
                let ka_task = spawn_ws_keepalive(ka, session_stop.clone());
                let res = handle_control_session(
                    ws,
                    rt,
                    registry_snapshot,
                    router,
                    preauth_permit,
                    session_stop.clone(),
                )
                .await;
                session_stop.cancel();
                let _ = ka_task.await;
                return res;
            }
            RelayTransport::TlsAlpn => {
                let session_stop = stop.child_token();
                return handle_control_session(
                    tls,
                    rt,
                    registry_snapshot,
                    router,
                    preauth_permit,
                    session_stop,
                )
                .await;
            }
        }
    }

    // Blind L4 forward path: never terminate business TLS.
    let Some(active) = router.lookup(&sni) else {
        // Unregistered SNI: immediate silent close.
        return Ok(());
    };
    let Some(_stream_permit) = rt.limits.try_acquire_stream() else {
        return Ok(());
    };
    let mut mux_stream =
        match tokio::time::timeout(OPEN_STREAM_TIMEOUT, active.mux.open_stream()).await {
            Ok(Ok(s)) => s,
            _ => return Ok(()),
        };
    let active_stop = active.stop.clone();
    let replay_ok = tokio::select! {
        _ = stop.cancelled() => false,
        _ = active_stop.cancelled() => false,
        res = tokio::time::timeout(OPEN_STREAM_TIMEOUT, mux_stream.write_all(&peek.raw_buf)) => {
            matches!(res, Ok(Ok(())))
        }
    };
    if !replay_ok {
        return Ok(());
    }
    let fwd_stop = stop.child_token();
    tokio::select! {
        res = copy_bidirectional_with_cancel(&mut tcp, &mut mux_stream, &fwd_stop) => {
            let _ = res;
        }
        _ = active_stop.cancelled() => {
            fwd_stop.cancel();
        }
    }
    Ok(())
}

async fn handle_control_session<S>(
    mut stream: S,
    rt: Arc<RelayRuntime>,
    registry_snapshot: Arc<NodeRegistry>,
    router: RelayRouter,
    preauth_permit: OwnedSemaphorePermit,
    session_stop: CancellationToken,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let server_nonce = random_bytes::<32>()?;
    let challenge = ChallengeFrame {
        v: PROTOCOL_VERSION,
        server_nonce: hex_encode(&server_nonce),
        current_epoch: 0,
    };
    tokio::time::timeout(
        CONTROL_HANDSHAKE_TIMEOUT,
        write_frame(&mut stream, &challenge),
    )
    .await??;
    let auth: AuthFrame =
        tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await??;

    let sni_label = match registry_snapshot.authenticate(&rt.control_sni, &server_nonce, &auth) {
        Ok(sni) => sni,
        Err((code, msg)) => {
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(
                    &mut stream,
                    &AuthResult::AuthErr {
                        code,
                        message: msg.to_owned(),
                        // Never leak current_epoch before valid signature/HMAC authentication.
                        current_epoch: None,
                    },
                ),
            )
            .await;
            return Ok(());
        }
    };

    // Atomic step 1: reserve the epoch BEFORE sending AuthOk (zero TOCTOU).
    let expected_epoch = router.current_epoch(&sni_label);
    if let Err(RouteConflict::EpochMismatch { current_epoch }) = router.try_reserve_epoch(
        &sni_label,
        expected_epoch,
        auth.next_epoch,
        session_stop.clone(),
    ) {
        let _ = tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                &mut stream,
                &AuthResult::AuthErr {
                    code: 409,
                    message: format!("epoch conflict: current={current_epoch}"),
                    // Only populated AFTER valid authentication.
                    current_epoch: Some(current_epoch),
                },
            ),
        )
        .await;
        return Ok(());
    }

    // Send AuthOk only to the single CAS winner, before starting yamux.
    if !matches!(
        tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                &mut stream,
                &AuthResult::AuthOk {
                    accepted_epoch: auth.next_epoch,
                },
            ),
        )
        .await,
        Ok(Ok(()))
    ) {
        router.remove_if_current(&sni_label, auth.next_epoch);
        return Ok(());
    }

    // Release pre-auth handshake slot now that authentication has succeeded.
    drop(preauth_permit);

    let (mux, mux_task) = spawn_mux_server_with_window(
        stream,
        rt.max_streams_per_node,
        rt.yamux_window_bytes,
        session_stop.clone(),
    );
    if !router.attach_if_current(&sni_label, auth.next_epoch, mux, session_stop.clone()) {
        session_stop.cancel();
        let _ = mux_task.await;
        return Ok(());
    }

    let _ = mux_task.await;
    router.remove_if_current(&sni_label, auth.next_epoch);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ws_path_enforces_leading_slash_and_no_whitespace() {
        assert_eq!(
            validate_ws_path("/reach-relay-v1").unwrap(),
            "/reach-relay-v1"
        );
        assert_eq!(validate_ws_path("/_custom/ws").unwrap(), "/_custom/ws");
        assert!(validate_ws_path("").is_err());
        assert!(validate_ws_path("reach-relay-v1").is_err());
        assert!(validate_ws_path("/bad path").is_err());
        assert!(validate_ws_path("/bad\npath").is_err());
    }

    #[tokio::test]
    async fn join_set_drain_waits_for_finishing_and_aborts_hung_tasks() {
        // Case 1: task finishes within drain window.
        let mut quick = JoinSet::new();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_clone = Arc::clone(&finished);
        quick.spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            finished_clone.store(true, std::sync::atomic::Ordering::Release);
        });
        drain_join_set(&mut quick, Duration::from_secs(1)).await;
        assert!(finished.load(std::sync::atomic::Ordering::Acquire));
        assert!(quick.is_empty());

        // Case 2: hung task is aborted after drain timeout.
        let mut hung = JoinSet::new();
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completed_clone = Arc::clone(&completed);
        hung.spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            completed_clone.store(true, std::sync::atomic::Ordering::Release);
        });
        let start = std::time::Instant::now();
        drain_join_set(&mut hung, Duration::from_millis(60)).await;
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!completed.load(std::sync::atomic::Ordering::Acquire));
        assert!(hung.is_empty());
    }
}
