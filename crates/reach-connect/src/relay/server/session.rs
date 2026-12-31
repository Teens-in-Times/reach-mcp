//! Relay accept loop, blind L4 SNI forwarding path, enrollment, and authenticated control session handler.

use anyhow::Result;
use std::{
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::OwnedSemaphorePermit,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{hex_encode, random_bytes},
    forward::{MeteredStream, copy_bidirectional_with_cancel},
    log_util,
    relay::{
        RelayTransport, configure_tcp_stream,
        keepalive::{CAP_KEEPALIVE_V1, KeepaliveStream, spawn_keepalive_monitor},
        mux::spawn_mux_server_with_window,
        proto::{
            AuthFrame, AuthResult, ChallengeFrame, ControlClientFrame, EnrollFrame, EnrollResult,
            PROTOCOL_VERSION, read_frame, write_frame,
        },
        server::{
            invites::InviteStore,
            limits::RelayLimits,
            metrics::{NodeStreamCounters, RelayMetrics},
            proxy_proto::{IpNet, ProxyV2Result, is_trusted_proxy, parse_proxy_v2_header},
            reload::{RelayTlsSource, ReloadableRegistry},
            router::{RelayRouter, RouteConflict},
            sni::{PrefixedStream, peek_client_hello_sni},
        },
        ws::{WsKeepaliveState, server_handshake},
    },
    sanitize::sanitize_tunnel_error,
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
    pub(super) proxy_protocol: bool,
    pub(super) trusted_proxies: Vec<IpNet>,
    pub(super) invites: Option<Arc<InviteStore>>,
    pub(super) metrics: Arc<RelayMetrics>,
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
        runtime
            .metrics
            .total_connections
            .fetch_add(1, Ordering::Relaxed);
        let peer_ip = peer_addr.ip();

        if runtime.proxy_protocol {
            if !is_trusted_proxy(peer_ip, &runtime.trusted_proxies) {
                runtime
                    .metrics
                    .dos_conn_drops
                    .fetch_add(1, Ordering::Relaxed);
                drop(tcp);
                continue;
            }
            // Bound pre-PROXY-v2 tasks via global pre_sni semaphore before resolving real client IP.
            let Some(pre_sni_permit) = runtime.limits.try_acquire_pre_sni() else {
                runtime
                    .metrics
                    .dos_pre_sni_drops
                    .fetch_add(1, Ordering::Relaxed);
                drop(tcp);
                continue;
            };
            let rt = Arc::clone(&runtime);
            let router = router.clone();
            let stop = stop.clone();
            tasks.spawn(async move {
                let _ = handle_proxy_v2_connection(tcp, peer_ip, pre_sni_permit, rt, router, stop)
                    .await;
            });
        } else {
            let Some(conn_permit) = runtime.limits.try_acquire_conn(peer_ip) else {
                runtime
                    .metrics
                    .dos_conn_drops
                    .fetch_add(1, Ordering::Relaxed);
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
    }

    drain_join_set(&mut tasks, drain_timeout).await;
    Ok(())
}

async fn handle_proxy_v2_connection(
    mut tcp: TcpStream,
    socket_ip: IpAddr,
    pre_sni_permit: OwnedSemaphorePermit,
    rt: Arc<RelayRuntime>,
    router: RelayRouter,
    stop: CancellationToken,
) -> Result<()> {
    let real_ip = match parse_proxy_v2_header(&mut tcp).await {
        Ok(ProxyV2Result::Proxy(ip)) => ip,
        Ok(ProxyV2Result::Local) => {
            // Load balancer healthcheck probe: close cleanly without charging rate limits.
            drop(pre_sni_permit);
            return Ok(());
        }
        Ok(ProxyV2Result::Unspec) => socket_ip,
        Err(_) => {
            drop(pre_sni_permit);
            return Ok(());
        }
    };
    drop(pre_sni_permit);
    let Some(conn_permit) = rt.limits.try_acquire_conn(real_ip) else {
        rt.metrics.dos_conn_drops.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let _permit = conn_permit;
    handle_connection(tcp, real_ip, rt, router, stop).await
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
        rt.metrics.dos_pre_sni_drops.fetch_add(1, Ordering::Relaxed);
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
            rt.metrics.dos_preauth_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        let prefixed = PrefixedStream::new(peek.raw_buf, tcp);
        let tls_acceptor = rt.tls_source.current();
        let tls = tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, tls_acceptor.accept(prefixed))
            .await??;
        match rt.transport {
            RelayTransport::Wss => {
                let ws = tokio::time::timeout(
                    CONTROL_HANDSHAKE_TIMEOUT,
                    server_handshake(tls, &rt.ws_path),
                )
                .await??;
                let ka = ws.keepalive();
                let session_stop = stop.child_token();
                let ka_task = spawn_keepalive_monitor(Arc::clone(&ka), None, session_stop.clone());
                let res = handle_control_session(
                    ws,
                    rt,
                    router,
                    preauth_permit,
                    Some(ka),
                    false,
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
                    router,
                    preauth_permit,
                    None,
                    true,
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
        rt.metrics.dos_stream_drops.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    };
    let mut mux_stream =
        match tokio::time::timeout(OPEN_STREAM_TIMEOUT, active.mux.try_open_stream()).await {
            Ok(Ok(Some(s))) => s,
            Ok(Ok(None)) => {
                rt.metrics.dos_stream_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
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
    let _fwd_guard = rt.metrics.enter_forwarded_stream_fast(&active.counters);
    rt.metrics
        .bytes_tx
        .fetch_add(peek.raw_buf.len() as u64, Ordering::Relaxed);
    let mut metered_mux = MeteredStream::new(
        mux_stream,
        Arc::clone(&rt.metrics.bytes_rx),
        Arc::clone(&rt.metrics.bytes_tx),
    );
    tokio::select! {
        res = copy_bidirectional_with_cancel(&mut tcp, &mut metered_mux, &stop) => {
            let _ = res;
        }
        _ = active_stop.cancelled() => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_control_session<S>(
    mut stream: S,
    rt: Arc<RelayRuntime>,
    router: RelayRouter,
    preauth_permit: OwnedSemaphorePermit,
    ws_keepalive: Option<Arc<WsKeepaliveState>>,
    allow_ka_v1: bool,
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
        caps: if allow_ka_v1 {
            vec![CAP_KEEPALIVE_V1.to_owned()]
        } else {
            Vec::new()
        },
    };
    tokio::time::timeout(
        CONTROL_HANDSHAKE_TIMEOUT,
        write_frame(&mut stream, &challenge),
    )
    .await??;

    let client_frame: ControlClientFrame =
        tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await??;

    match client_frame {
        ControlClientFrame::Enroll(enroll) => {
            handle_enroll_request(&mut stream, &rt, enroll).await;
            Ok(())
        }
        ControlClientFrame::Auth(auth) => {
            handle_auth_session(
                stream,
                rt,
                router,
                preauth_permit,
                ws_keepalive,
                allow_ka_v1,
                &server_nonce,
                auth,
                session_stop,
            )
            .await
        }
    }
}

async fn handle_enroll_request<S>(stream: &mut S, rt: &Arc<RelayRuntime>, enroll: EnrollFrame)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(store) = rt.invites.as_ref().map(Arc::clone) else {
        rt.metrics.enroll_failures.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                stream,
                &EnrollResult::EnrollErr {
                    code: 403,
                    message: "invite enrollment is disabled on this relay".to_owned(),
                },
            ),
        )
        .await;
        return;
    };

    // Fast-reject in memory before spawning blocking disk/lock I/O when no active invites exist.
    if !store.may_have_active_invites() {
        rt.metrics.enroll_failures.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                stream,
                &EnrollResult::EnrollErr {
                    code: 403,
                    message: "invalid, expired, or already-used invite token".to_owned(),
                },
            ),
        )
        .await;
        return;
    }

    let enroll_res = tokio::task::spawn_blocking(move || store.consume_and_enroll(&enroll)).await;
    match enroll_res {
        Ok(Ok((node_id, sni_label))) => {
            let reg = Arc::clone(&rt.registry);
            let reload_res = tokio::task::spawn_blocking(move || reg.reload_if_changed()).await;
            let reload_ok = match reload_res {
                Ok(Ok(changed)) => {
                    if changed {
                        rt.metrics.mark_reloaded();
                    }
                    rt.registry.nodes_file().is_none()
                        || rt.registry.snapshot().contains_sni(&sni_label)
                }
                Ok(Err(err)) => {
                    log_util::log_warn(
                        "reach-relay",
                        &format!("post-enroll nodes.json reload failed for '{node_id}': {err}"),
                    );
                    false
                }
                Err(err) => {
                    log_util::log_warn(
                        "reach-relay",
                        &format!(
                            "post-enroll nodes.json reload worker error for '{node_id}': {err}"
                        ),
                    );
                    false
                }
            };
            if !reload_ok {
                rt.metrics.enroll_failures.fetch_add(1, Ordering::Relaxed);
                let _ = tokio::time::timeout(
                    CONTROL_HANDSHAKE_TIMEOUT,
                    write_frame(
                        stream,
                        &EnrollResult::EnrollErr {
                            code: 500,
                            message: "node persisted on relay but live registry reload failed"
                                .to_owned(),
                        },
                    ),
                )
                .await;
                return;
            }
            rt.metrics.enroll_successes.fetch_add(1, Ordering::Relaxed);
            log_util::log_info(
                "reach-relay",
                &format!("enrolled node '{node_id}' ({sni_label}) via one-time invite"),
            );
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(stream, &EnrollResult::EnrollOk { node_id, sni_label }),
            )
            .await;
        }
        Ok(Err(err)) => {
            rt.metrics.enroll_failures.fetch_add(1, Ordering::Relaxed);
            let msg = sanitize_tunnel_error(&err.to_string());
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(
                    stream,
                    &EnrollResult::EnrollErr {
                        code: 403,
                        message: msg,
                    },
                ),
            )
            .await;
        }
        Err(_) => {
            rt.metrics.enroll_failures.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(
                    stream,
                    &EnrollResult::EnrollErr {
                        code: 500,
                        message: "internal enrollment error".to_owned(),
                    },
                ),
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_auth_session<S>(
    mut stream: S,
    rt: Arc<RelayRuntime>,
    router: RelayRouter,
    preauth_permit: OwnedSemaphorePermit,
    ws_keepalive: Option<Arc<WsKeepaliveState>>,
    allow_ka_v1: bool,
    server_nonce: &[u8; 32],
    auth: AuthFrame,
    session_stop: CancellationToken,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    // Capture the freshest registry snapshot right after reading AuthFrame (never before WS/frame I/O).
    let registry_snapshot = rt.registry.snapshot();
    let sni_label = match registry_snapshot.authenticate(&rt.control_sni, server_nonce, &auth) {
        Ok(sni) => sni,
        Err((_code, _msg)) => {
            rt.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::time::timeout(
                CONTROL_HANDSHAKE_TIMEOUT,
                write_frame(
                    &mut stream,
                    &AuthResult::AuthErr {
                        // Return a uniform 401 message to unauthenticated callers so node_id /
                        // sni_label registration cannot be enumerated prior to signature verification.
                        code: 401,
                        message: "authentication failed".to_owned(),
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
        rt.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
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
            self.registry.prune_if_unregistered(self.sni_label);
        }
    }

    let _epoch_guard = EpochReservationGuard {
        router: &router,
        registry: &rt.registry,
        sni_label: &sni_label,
        epoch: auth.next_epoch,
    };

    // Close the revoke-vs-auth TOCTOU window: now that our epoch slot + `session_stop` are visible
    // to `disconnect_and_prune_unregistered`, re-check the live registry before emitting `AuthOk`.
    // Any revoke reload running before `try_reserve_epoch` is caught by `!contains_sni`; any reload
    // running after `try_reserve_epoch` cancels `session_stop` and evicts our router slot.
    if !rt.registry.snapshot().contains_sni(&sni_label) || session_stop.is_cancelled() {
        rt.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
        let _ = tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                &mut stream,
                &AuthResult::AuthErr {
                    code: 403,
                    message: "node has been revoked".to_owned(),
                    current_epoch: None,
                },
            ),
        )
        .await;
        return Ok(());
    }

    let negotiate_ka_v1 = allow_ka_v1 && auth.caps.iter().any(|c| c == CAP_KEEPALIVE_V1);
    let ok_caps = if negotiate_ka_v1 {
        vec![CAP_KEEPALIVE_V1.to_owned()]
    } else {
        Vec::new()
    };

    // Send AuthOk only to the single CAS winner, before starting yamux / ka-v1 framing.
    if !matches!(
        tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            write_frame(
                &mut stream,
                &AuthResult::AuthOk {
                    accepted_epoch: auth.next_epoch,
                    caps: ok_caps,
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
    rt.metrics.auth_successes.fetch_add(1, Ordering::Relaxed);

    if negotiate_ka_v1 {
        let ka_stream = KeepaliveStream::new(stream);
        let ka_state = ka_stream.keepalive();
        let ka_task = spawn_keepalive_monitor(Arc::clone(&ka_state), None, session_stop.clone());
        let (mux, mux_task) = spawn_mux_server_with_window(
            ka_stream,
            rt.max_streams_per_node,
            rt.yamux_window_bytes,
            session_stop.clone(),
        );
        let counters = Arc::new(NodeStreamCounters::default());
        if !router.attach_if_current_with_counters(
            &sni_label,
            auth.next_epoch,
            mux,
            session_stop.clone(),
            Arc::clone(&counters),
        ) {
            session_stop.cancel();
            let _ = ka_task.await;
            let _ = mux_task.await;
            return Ok(());
        }
        let _node_metrics = rt.metrics.register_node_session_with_counters(
            auth.node_id.clone(),
            sni_label.clone(),
            auth.next_epoch,
            Some(ka_state),
            counters,
            Some(&session_stop),
        );
        let _ = mux_task.await;
        session_stop.cancel();
        let _ = ka_task.await;
        Ok(())
    } else {
        let (mux, mux_task) = spawn_mux_server_with_window(
            stream,
            rt.max_streams_per_node,
            rt.yamux_window_bytes,
            session_stop.clone(),
        );
        let counters = Arc::new(NodeStreamCounters::default());
        if !router.attach_if_current_with_counters(
            &sni_label,
            auth.next_epoch,
            mux,
            session_stop.clone(),
            Arc::clone(&counters),
        ) {
            session_stop.cancel();
            let _ = mux_task.await;
            return Ok(());
        }
        let _node_metrics = rt.metrics.register_node_session_with_counters(
            auth.node_id.clone(),
            sni_label.clone(),
            auth.next_epoch,
            ws_keepalive,
            counters,
            Some(&session_stop),
        );
        let _ = mux_task.await;
        session_stop.cancel();
        Ok(())
    }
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
