//! Relay accept loop, blind L4 SNI forwarding path, and authenticated control session handler.

use anyhow::Result;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{hex_encode, random_bytes},
    forward::copy_bidirectional_with_cancel,
    relay::{
        RelayTransport, configure_tcp_stream,
        mux::spawn_mux_server_with_window,
        proto::{AuthFrame, AuthResult, ChallengeFrame, PROTOCOL_VERSION, read_frame, write_frame},
        server::{
            auth::NodeRegistry,
            limits::RelayLimits,
            reload::{RelayTlsSource, ReloadableRegistry},
            router::{RelayRouter, RouteConflict},
            sni::{PrefixedStream, peek_client_hello_sni},
        },
        spawn_ws_keepalive,
        ws::server_handshake,
    },
};

const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct RelayRuntime {
    pub(super) control_sni: String,
    pub(super) tls_source: RelayTlsSource,
    pub(super) registry: Arc<ReloadableRegistry>,
    pub(super) transport: RelayTransport,
    pub(super) ws_path: String,
    pub(super) max_streams_per_node: usize,
    pub(super) yamux_window_bytes: Option<usize>,
    pub(super) limits: RelayLimits,
}

pub(super) async fn run_relay_loop(
    listener: TcpListener,
    runtime: Arc<RelayRuntime>,
    stop: CancellationToken,
    drain_timeout: Duration,
) -> Result<()> {
    let router = RelayRouter::new();
    runtime.registry.bind_router(router.clone());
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
        let peer_ip = peer_addr.ip();
        let Some(conn_permit) = runtime.limits.try_acquire_conn(peer_ip) else {
            drop(tcp);
            continue;
        };
        let rt = Arc::clone(&runtime);
        let router = router.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let _permit = conn_permit;
            let _ = handle_connection(tcp, peer_ip, rt, router, stop).await;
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
    peer_ip: IpAddr,
    rt: Arc<RelayRuntime>,
    router: RelayRouter,
    stop: CancellationToken,
) -> Result<()> {
    let Some(pre_sni_permit) = rt.limits.try_acquire_pre_sni_for_ip(peer_ip) else {
        return Ok(());
    };
    let peek = peek_client_hello_sni(&mut tcp).await;
    drop(pre_sni_permit);
    let Ok(peek) = peek else {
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

    // Blind L4 forward path: never terminate business TLS, and drop immediately if `sni`
    // has been removed from the latest `nodes.json` registry snapshot.
    if !rt.registry.snapshot().contains_sni(&sni) {
        return Ok(());
    }
    let Some(active) = router.lookup(&sni) else {
        // Unregistered or offline SNI: immediate silent close.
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

    struct EpochReservationGuard<'a> {
        router: &'a RelayRouter,
        registry: &'a ReloadableRegistry,
        sni_label: &'a str,
        epoch: u64,
    }

    impl Drop for EpochReservationGuard<'_> {
        fn drop(&mut self) {
            self.router.remove_if_current(self.sni_label, self.epoch);
            self.registry.prune_bound_router_idle();
        }
    }

    let _epoch_guard = EpochReservationGuard {
        router: &router,
        registry: &rt.registry,
        sni_label: &sni_label,
        epoch: auth.next_epoch,
    };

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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
