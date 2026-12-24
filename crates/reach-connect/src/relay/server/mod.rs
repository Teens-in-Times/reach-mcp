//! Single-port blind-forwarding `reach-relay` server.

pub mod auth;
pub mod limits;
pub mod router;
pub mod sni;

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{hex_encode, random_bytes},
    forward::copy_bidirectional_with_cancel,
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_server_config, configure_tcp_stream,
        load_certs_and_key,
        mux::spawn_mux_server,
        proto::{AuthFrame, AuthResult, ChallengeFrame, PROTOCOL_VERSION, read_frame, write_frame},
        server::{
            auth::NodeRegistry,
            limits::{RelayLimits, RelayLimitsConfig},
            router::{RelayRouter, RouteConflict},
            sni::{PrefixedStream, peek_client_hello_sni, validate_sni_hostname},
        },
        spawn_ws_keepalive,
        ws::{DEFAULT_WS_PATH, server_handshake},
    },
};

const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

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
    let cfg = Arc::new(cfg);
    let router = RelayRouter::new();
    let limits = RelayLimits::new(cfg.limits.clone());

    loop {
        let (tcp, peer_addr) = tokio::select! {
            _ = stop.cancelled() => break,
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
        let Some(conn_permit) = limits.try_acquire_conn(peer_addr.ip()) else {
            drop(tcp);
            continue;
        };
        let cfg = Arc::clone(&cfg);
        let router = router.clone();
        let limits = limits.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = conn_permit;
            let _ = handle_connection(tcp, cfg, router, limits, stop).await;
        });
    }
    Ok(())
}

async fn handle_connection(
    mut tcp: TcpStream,
    cfg: Arc<RelayServerConfig>,
    router: RelayRouter,
    limits: RelayLimits,
    stop: CancellationToken,
) -> Result<()> {
    let Ok(peek) = peek_client_hello_sni(&mut tcp).await else {
        // Silent fast close on malformed or timed-out ClientHello.
        return Ok(());
    };
    let Some(sni) = peek.sni else {
        return Ok(());
    };

    if sni == cfg.control_sni {
        let prefixed = PrefixedStream::new(peek.raw_buf, tcp);
        let tls =
            tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, cfg.tls_acceptor.accept(prefixed))
                .await??;
        match cfg.transport {
            RelayTransport::Wss => {
                let ws = tokio::time::timeout(
                    CONTROL_HANDSHAKE_TIMEOUT,
                    server_handshake(tls, &cfg.ws_path),
                )
                .await??;
                let ka = ws.keepalive();
                let session_stop = stop.child_token();
                let ka_task = spawn_ws_keepalive(ka, session_stop.clone());
                let res = handle_control_session(ws, cfg, router, session_stop.clone()).await;
                session_stop.cancel();
                let _ = ka_task.await;
                return res;
            }
            RelayTransport::TlsAlpn => {
                let session_stop = stop.child_token();
                return handle_control_session(tls, cfg, router, session_stop).await;
            }
        }
    }

    // Blind L4 forward path: never terminate business TLS.
    let Some(active) = router.lookup(&sni) else {
        // Unregistered SNI: immediate silent close.
        return Ok(());
    };
    let Some(_stream_permit) = limits.try_acquire_stream() else {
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
    cfg: Arc<RelayServerConfig>,
    router: RelayRouter,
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

    let sni_label = match cfg
        .registry
        .authenticate(&cfg.control_sni, &server_nonce, &auth)
    {
        Ok(sni) => sni,
        Err((code, msg)) => {
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(
                    &mut stream,
                    &AuthResult::AuthErr {
                        code,
                        message: msg.to_owned(),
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

    let (mux, mux_task) = spawn_mux_server(stream, cfg.max_streams_per_node, session_stop.clone());
    if !router.attach_if_current(&sni_label, auth.next_epoch, mux, session_stop.clone()) {
        session_stop.cancel();
        let _ = mux_task.await;
        return Ok(());
    }

    let _ = mux_task.await;
    router.remove_if_current(&sni_label, auth.next_epoch);
    Ok(())
}
