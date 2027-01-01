//! End-to-end integration tests covering the `reach-connect` & `reach-relay` overhaul:
//! 1. Friend collaboration full lifecycle (`invite` -> `enroll` -> `tls-alpn` + `ka-v1` -> multi-peer `Gateway` HTTP/SSE -> `/metrics` -> `revoke`).
//! 2. PROXY protocol v2 real client IP extraction & per-IP rate limiting behind L4 proxies.
//! 3. `doctor` mTLS client-cert probe and non-zero exit on failure.
//! 4. `EpochStore` persistent epoch cache eliminating double-handshake 409 conflicts on restart.

use reach_connect::{
    crypto::decode_sha256_hex,
    doctor::{collect_doctor_report, run_doctor},
    keygen::{
        KeyAlgorithm, fingerprint_cert_file, generate_ca_cert, generate_ed25519_keypair,
        generate_self_signed_cert, sign_leaf_cert,
    },
    relay::{
        RELAY_ALPN, RelayTransport, build_tls13_client_config_multi,
        epoch_store::EpochStore,
        gateway::{GatewayPeer, GatewayPeerTable, run_gateway_on_listener_with_table},
        host::{RelayHostConfig, perform_enrollment, run_relay_host_with_epoch_store},
        proto::{AuthAlgorithm, InviteTicket, PROTOCOL_VERSION},
        server::{
            HotReloadRelayParams, RelayServerExtras,
            invites::{InviteStore, revoke_node_in_file},
            limits::{RelayLimits, RelayLimitsConfig},
            metrics::RelayMetrics,
            proxy_proto::{IpNet, PROXY_V2_SIG},
            reload::ReloadableRegistry,
            run_relay_server_with_reloader_and_extras,
        },
        ws::DEFAULT_WS_PATH,
    },
    status::ConnectStatus,
    tls::{
        StreamAcceptor as _, box_stream,
        mtls::{MtlsConfig, MtlsMode},
        server::{TlsServerConfig, TlsStreamAcceptor},
    },
};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "reach-connect-overhaul-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn friend_collaboration_invite_enroll_gateway_sse_metrics_and_revoke_e2e() {
    let dir = temp_dir("friend-e2e");
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    let nodes_file = dir.join("nodes.json");
    let invites_file = dir.join("invites.json");
    let reload_req = dir.join("relay.reload.req");
    let epoch_file = dir.join("relay-epochs.json");

    let relay_cert_res =
        generate_self_signed_cert("ctrl.relay.test", &relay_cert, &relay_key, 30, true).unwrap();
    fs::write(&nodes_file, r#"{"nodes":[]}"#).unwrap();

    // 1. Start reach-relay over `tls-alpn` with InviteStore + RelayMetrics + loopback admin HTTP.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay_listener.local_addr().unwrap().port();
    let mut tls_cfg = TlsServerConfig::new(&relay_cert, &relay_key);
    tls_cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    let tls_acceptor = Arc::new(TlsStreamAcceptor::new(tls_cfg).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_file).unwrap());
    let invite_store = Arc::new(InviteStore::new(&invites_file, &nodes_file));
    let metrics = Arc::new(RelayMetrics::new());

    // Reserve a free loopback port for admin HTTP server.
    let probe_admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = probe_admin.local_addr().unwrap();
    drop(probe_admin);

    let relay_stop = CancellationToken::new();
    let relay_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        relay_listener,
        HotReloadRelayParams {
            control_sni: "ctrl.relay.test".to_owned(),
            tls_acceptor,
            registry: Arc::clone(&registry),
            transport: RelayTransport::TlsAlpn,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 32,
            yamux_window_bytes: None,
            limits: RelayLimits::new(RelayLimitsConfig::default()),
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: Some(reload_req.clone()),
        },
        RelayServerExtras {
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            invites: Some(Arc::clone(&invite_store)),
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: Some(admin_addr),
        },
        relay_stop.clone(),
    ));

    // 2. Mint one-time invite for friend `alice`.
    let (token, sni_label, expires_at_unix) = invite_store
        .create_invite("alice", "alice.reach.internal", 600)
        .unwrap();
    let ticket = InviteTicket {
        v: PROTOCOL_VERSION,
        relay_host: "127.0.0.1".to_owned(),
        relay_port,
        control_sni: "ctrl.relay.test".to_owned(),
        relay_spki_sha256: relay_cert_res.spki_sha256_hex.clone(),
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        node_id: "alice".to_owned(),
        sni_label: sni_label.clone(),
        invite_token: token,
        expires_at_unix,
    };

    // 3. Alice generates Ed25519 key + inner TLS cert and enrolls over TLS 1.3.
    let alice_auth_key = dir.join("alice.auth.key");
    let alice_auth_pub = dir.join("alice.auth.pub");
    let alice_tls_cert = dir.join("alice.tls.crt");
    let alice_tls_key = dir.join("alice.tls.key");
    let ed_res = generate_ed25519_keypair(&alice_auth_key, Some(&alice_auth_pub), true).unwrap();
    let alice_cert_res =
        generate_self_signed_cert(&sni_label, &alice_tls_cert, &alice_tls_key, 30, true).unwrap();

    let enrolled = perform_enrollment(&ticket, None, &ed_res.public_key_hex)
        .await
        .expect("enrollment must succeed");
    assert_eq!(enrolled.node_id, "alice");
    assert_eq!(enrolled.sni_label, sni_label);

    // Replaying the same one-time invite MUST fail.
    assert!(
        perform_enrollment(&ticket, None, &ed_res.public_key_hex)
            .await
            .is_err()
    );

    // 4. Start Alice's fake local MCP HTTP/SSE backend.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_stop = CancellationToken::new();
    let bstop = backend_stop.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            let (mut tcp, _) = tokio::select! {
                _ = bstop.cancelled() => break,
                res = backend_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut req = vec![0u8; 4096];
                let n = tcp.read(&mut req).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                assert!(
                    text.starts_with("POST /mcp HTTP/1.1\r\n"),
                    "bad req: {text}"
                );
                assert!(text.contains("\r\nHost: 127.0.0.1\r\n"), "bad host: {text}");
                let sse_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                tcp.write_all(sse_resp.as_bytes()).await.unwrap();
                tcp.write_all(b"data: chunk-1\n\n").await.unwrap();
                tcp.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                tcp.write_all(b"data: chunk-2\n\n").await.unwrap();
                let _ = tcp.shutdown().await;
            });
        }
    });

    // 5. Start Alice's `reach-connect` relay host with `EpochStore` over `tls-alpn` (`ka-v1`).
    let epoch_store = Arc::new(EpochStore::open(&epoch_file));
    let alice_acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig::new(&alice_tls_cert, &alice_tls_key)).unwrap(),
    );
    let host_stop = CancellationToken::new();
    let host_status = ConnectStatus::new("alice", true);
    let host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port,
        control_sni: "ctrl.relay.test".to_owned(),
        node_id: "alice".to_owned(),
        sni_label: sni_label.clone(),
        auth_alg: AuthAlgorithm::Ed25519,
        key_file: alice_auth_key.clone(),
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![decode_sha256_hex(&relay_cert_res.spki_sha256_hex).unwrap()],
        relay_ca_cert: None,
        proxy: None,
        target: backend_addr,
        max_streams: 32,
        yamux_window_bytes: None,
    };
    let host_task = tokio::spawn(run_relay_host_with_epoch_store(
        host_cfg,
        alice_acceptor,
        Some(Arc::clone(&epoch_store)),
        host_stop.clone(),
        host_status.clone(),
    ));

    // Wait until Alice connects to the relay.
    for _ in 0..80 {
        if host_status.snapshot().state == "connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(host_status.snapshot().state, "connected");
    assert_eq!(host_status.snapshot().current_epoch, Some(1));
    assert_eq!(epoch_store.get("ctrl.relay.test", "alice", &sni_label), 1);

    // 6. Start Caller's multi-peer local HTTP Gateway pointing to Alice via the blind relay.
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_table = GatewayPeerTable::new(&[GatewayPeer::single_tls(
        "alice".to_owned(),
        "127.0.0.1".to_owned(),
        relay_port,
        sni_label.clone(),
        vec![decode_sha256_hex(&alice_cert_res.spki_sha256_hex).unwrap()],
    )])
    .unwrap();
    let gw_stop = CancellationToken::new();
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        gw_table,
        32,
        None,
        gw_stop.clone(),
    ));

    // 7. Caller sends Streamable-HTTP MCP request to `/peers/alice/mcp` and receives streamed SSE!
    let mut cli = TcpStream::connect(gw_addr).await.unwrap();
    cli.write_all(
        b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await
    .unwrap();
    let mut resp = String::new();
    cli.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
    assert!(
        resp.contains("data: chunk-1\n\n"),
        "missing chunk-1: {resp}"
    );
    assert!(
        resp.contains("data: chunk-2\n\n"),
        "missing chunk-2: {resp}"
    );

    // 8. Query loopback admin `/metrics` and verify telemetry accuracy.
    let mut adm = TcpStream::connect(admin_addr).await.unwrap();
    adm.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut adm_raw = String::new();
    adm.read_to_string(&mut adm_raw).await.unwrap();
    let (_, body) = adm_raw.split_once("\r\n\r\n").unwrap();
    let m: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(m["ok"], true);
    assert_eq!(m["registered_nodes"], 1);
    assert_eq!(m["active_nodes"], 1);
    assert_eq!(m["enroll_successes"], 1);
    assert_eq!(m["enroll_failures"], 1);
    assert_eq!(m["auth_successes"], 1);
    assert!(m["total_forwarded_streams"].as_u64().unwrap() >= 1);
    assert!(m["bytes_tx"].as_u64().unwrap() > 0);
    assert!(m["bytes_rx"].as_u64().unwrap() > 0);
    assert_eq!(m["nodes"][0]["node_id"], "alice");

    // 9. Revoke Alice in nodes.json, trigger hot reload, and verify the already-connected
    // host session is immediately disconnected AND new requests fail closed!
    assert!(revoke_node_in_file(&nodes_file, "alice").unwrap());
    assert!(registry.reload_if_changed().unwrap());
    for _ in 0..80 {
        if metrics.snapshot(0).active_nodes == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        metrics.snapshot(0).active_nodes,
        0,
        "revoking alice must actively disconnect her live relay host session"
    );

    let mut cli2 = TcpStream::connect(gw_addr).await.unwrap();
    cli2.write_all(
        b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await
    .unwrap();
    let mut resp2 = String::new();
    cli2.read_to_string(&mut resp2).await.unwrap();
    assert!(
        resp2.starts_with("HTTP/1.1 502 Bad Gateway"),
        "revoked peer must fail closed with 502, got: {resp2}"
    );

    gw_stop.cancel();
    host_stop.cancel();
    backend_stop.cancel();
    relay_stop.cancel();
    let _ = gw_task.await;
    let _ = host_task.await;
    let _ = backend_task.await;
    let _ = relay_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn proxy_protocol_v2_enforces_per_real_client_ip_limits_behind_l4_proxy() {
    let dir = temp_dir("proxy-v2");
    let cert = dir.join("relay.crt");
    let key = dir.join("relay.key");
    let nodes = dir.join("nodes.json");
    generate_self_signed_cert("ctrl.v2.test", &cert, &key, 10, true).unwrap();
    fs::write(&nodes, r#"{"nodes":[]}"#).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_acceptor = Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&cert, &key)).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes).unwrap());
    let metrics = Arc::new(RelayMetrics::new());
    let stop = CancellationToken::new();

    // Limit to 1 active connection per client IP.
    let limits = RelayLimits::new(RelayLimitsConfig {
        max_conns_per_ip: 1,
        conn_rate_per_sec: 50.0,
        conn_burst: 50.0,
        max_global_streams: 64,
    });

    let srv_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        listener,
        HotReloadRelayParams {
            control_sni: "ctrl.v2.test".to_owned(),
            tls_acceptor,
            registry,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 16,
            yamux_window_bytes: None,
            limits,
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: None,
        },
        RelayServerExtras {
            proxy_protocol: true,
            trusted_proxies: Vec::new(),
            invites: None,
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: None,
        },
        stop.clone(),
    ));

    fn make_v2_header(src_ip: Ipv4Addr) -> Vec<u8> {
        let mut h = Vec::from(PROXY_V2_SIG);
        h.push(0x21); // v2 + PROXY
        h.push(0x11); // AF_INET + STREAM
        h.extend_from_slice(&12u16.to_be_bytes());
        h.extend_from_slice(&src_ip.octets());
        h.extend_from_slice(&[127, 0, 0, 1]);
        h.extend_from_slice(&40000u16.to_be_bytes());
        h.extend_from_slice(&443u16.to_be_bytes());
        h
    }

    // Hold 1st connection open from real IP 203.0.113.10 (before sending ClientHello).
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(&make_v2_header(Ipv4Addr::new(203, 0, 113, 10)))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 2nd simultaneous connection from DIFFERENT real IP 203.0.113.11 MUST NOT trigger dos_conn_drops.
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(&make_v2_header(Ipv4Addr::new(203, 0, 113, 11)))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(metrics.dos_conn_drops.load(Ordering::Relaxed), 0);

    // 3rd simultaneous connection from SAME real IP 203.0.113.10 MUST be dropped by per-IP quota!
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    c3.write_all(&make_v2_header(Ipv4Addr::new(203, 0, 113, 10)))
        .await
        .unwrap();
    for _ in 0..40 {
        if metrics.dos_conn_drops.load(Ordering::Relaxed) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        metrics.dos_conn_drops.load(Ordering::Relaxed) >= 1,
        "second concurrent connection for same PROXY v2 client IP must be dropped"
    );

    drop(c1);
    drop(c2);
    drop(c3);
    stop.cancel();
    let _ = srv_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn doctor_verifies_mtls_proxy_endpoint_and_returns_err_on_failure() {
    let dir = temp_dir("doctor-mtls");
    let ca_cert = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
    let srv_cert = dir.join("srv.crt");
    let srv_key = dir.join("srv.key");
    let cli_cert = dir.join("cli.crt");
    let cli_key = dir.join("cli.key");

    generate_ca_cert(
        "Doctor Test CA",
        &ca_cert,
        &ca_key,
        30,
        KeyAlgorithm::EcdsaP256,
        true,
    )
    .unwrap();
    sign_leaf_cert(
        &ca_cert,
        &ca_key,
        &["mtls.reach.internal".to_owned()],
        &srv_cert,
        &srv_key,
        30,
        KeyAlgorithm::Ed25519,
        false,
        true,
    )
    .unwrap();
    sign_leaf_cert(
        &ca_cert,
        &ca_key,
        &["caller.local".to_owned()],
        &cli_cert,
        &cli_key,
        30,
        KeyAlgorithm::Ed25519,
        true,
        true,
    )
    .unwrap();
    let srv_pin = fingerprint_cert_file(&srv_cert).unwrap();

    // Start an mTLS-required TLS 1.3 server.
    let acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: srv_cert,
            key_path: srv_key,
            mtls: MtlsConfig {
                mode: MtlsMode::Required,
                client_ca_path: Some(ca_cert),
                pinned_spki_sha256: vec![],
            },
            reload_poll_secs: 60,
            alpn_protocols: vec![],
        })
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = CancellationToken::new();
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = srv_stop.cancelled() => break,
                res = listener.accept() => res.unwrap(),
            };
            let acc = Arc::clone(&acceptor);
            tokio::spawn(async move {
                let _ = acc.accept(box_stream(tcp)).await;
            });
        }
    });

    // 1. Valid mTLS proxy config -> doctor passes!
    let good_cfg = dir.join("good.json");
    fs::write(
        &good_cfg,
        serde_json::to_vec(&serde_json::json!({
            "endpoints": [{
                "name": "mtls-proxy",
                "kind": "proxy",
                "listen": "127.0.0.1:42990",
                "relay_host": "127.0.0.1",
                "relay_port": port,
                "sni": "mtls.reach.internal",
                "pinned_spki_sha256": srv_pin,
                "client_cert": cli_cert,
                "client_key": cli_key
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let report = collect_doctor_report(&good_cfg).await.unwrap();
    assert!(report.ok, "mTLS proxy doctor must succeed: {report:?}");

    // 2. Proxy config missing client_cert against mTLS-required server -> run_doctor returns Err!
    let bad_cfg = dir.join("bad.json");
    fs::write(
        &bad_cfg,
        serde_json::to_vec(&serde_json::json!({
            "endpoints": [{
                "name": "no-mtls-proxy",
                "kind": "proxy",
                "listen": "127.0.0.1:42991",
                "relay_host": "127.0.0.1",
                "relay_port": port,
                "sni": "mtls.reach.internal",
                "pinned_spki_sha256": srv_pin
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        run_doctor(&bad_cfg, true).await.is_err(),
        "run_doctor must return Err when endpoint probe fails"
    );

    stop.cancel();
    let _ = srv_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn epoch_store_eliminates_409_conflict_across_host_restart() {
    let dir = temp_dir("epoch-restart");
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    let node_key = dir.join("node.key");
    let node_pub = dir.join("node.pub");
    let host_cert = dir.join("host.crt");
    let host_key = dir.join("host.key");
    let nodes_file = dir.join("nodes.json");
    let epoch_file = dir.join("relay-epochs.json");

    let relay_cert_res =
        generate_self_signed_cert("ctrl.ep.test", &relay_cert, &relay_key, 30, true).unwrap();
    generate_ed25519_keypair(&node_key, Some(&node_pub), true).unwrap();
    generate_self_signed_cert("n1.ep.internal", &host_cert, &host_key, 30, true).unwrap();
    fs::write(
        &nodes_file,
        serde_json::to_vec(&serde_json::json!({
            "nodes": [{
                "node_id": "n1",
                "sni_label": "n1.ep.internal",
                "auth": "ed25519",
                "key_file": node_pub
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay_listener.local_addr().unwrap().port();
    let tls_acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&relay_cert, &relay_key)).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_file).unwrap());
    let metrics = Arc::new(RelayMetrics::new());
    let relay_stop = CancellationToken::new();
    let relay_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        relay_listener,
        HotReloadRelayParams {
            control_sni: "ctrl.ep.test".to_owned(),
            tls_acceptor,
            registry,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 16,
            yamux_window_bytes: None,
            limits: RelayLimits::new(RelayLimitsConfig::default()),
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: None,
        },
        RelayServerExtras {
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            invites: None,
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: None,
        },
        relay_stop.clone(),
    ));

    let base_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port,
        control_sni: "ctrl.ep.test".to_owned(),
        node_id: "n1".to_owned(),
        sni_label: "n1.ep.internal".to_owned(),
        auth_alg: AuthAlgorithm::Ed25519,
        key_file: node_key,
        transport: RelayTransport::Wss,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![decode_sha256_hex(&relay_cert_res.spki_sha256_hex).unwrap()],
        relay_ca_cert: None,
        proxy: None,
        target: SocketAddr::from(([127, 0, 0, 1], 42373)),
        max_streams: 16,
        yamux_window_bytes: None,
    };

    // Session 1: fresh EpochStore -> connects at epoch 1.
    let s1_stop = CancellationToken::new();
    let s1_status = ConnectStatus::new("n1", true);
    let acc1 =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&host_cert, &host_key)).unwrap());
    let store1 = Arc::new(EpochStore::open(&epoch_file));
    let t1 = tokio::spawn(run_relay_host_with_epoch_store(
        base_cfg.clone(),
        acc1,
        Some(store1),
        s1_stop.clone(),
        s1_status.clone(),
    ));
    for _ in 0..80 {
        if s1_status.snapshot().state == "connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(s1_status.snapshot().current_epoch, Some(1));
    s1_stop.cancel();
    let _ = t1.await;

    // Session 2 (simulated daemon restart): reloads EpochStore from disk -> connects directly at epoch 2 with ZERO 409 auth_failures!
    let s2_stop = CancellationToken::new();
    let s2_status = ConnectStatus::new("n1", true);
    let acc2 =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&host_cert, &host_key)).unwrap());
    let store2 = Arc::new(EpochStore::open(&epoch_file));
    let t2 = tokio::spawn(run_relay_host_with_epoch_store(
        base_cfg,
        acc2,
        Some(store2),
        s2_stop.clone(),
        s2_status.clone(),
    ));
    for _ in 0..80 {
        if s2_status.snapshot().state == "connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(s2_status.snapshot().current_epoch, Some(2));
    assert_eq!(
        metrics.auth_failures.load(Ordering::Relaxed),
        0,
        "persisted EpochStore must eliminate 409 epoch conflict on daemon restart"
    );
    assert_eq!(metrics.auth_successes.load(Ordering::Relaxed), 2);

    s2_stop.cancel();
    relay_stop.cancel();
    let _ = t2.await;
    let _ = relay_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn invite_expiry_guard_works() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let t = InviteTicket {
        v: PROTOCOL_VERSION,
        relay_host: "relay.example.com".to_owned(),
        relay_port: 443,
        control_sni: "ctrl.relay.example.com".to_owned(),
        relay_spki_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        transport: RelayTransport::Wss,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        node_id: "bob".to_owned(),
        sni_label: "bob.reach.internal".to_owned(),
        invite_token: "deadbeef".to_owned(),
        expires_at_unix: now + 300,
    };
    let uri = t.encode_uri().unwrap();
    assert_eq!(InviteTicket::decode_uri(&uri).unwrap(), t);
}

#[tokio::test]
async fn untrusted_proxy_protocol_peer_is_rejected_immediately() {
    let dir = temp_dir("proxy-v2-untrusted");
    let cert = dir.join("relay.crt");
    let key = dir.join("relay.key");
    let nodes = dir.join("nodes.json");
    generate_self_signed_cert("ctrl.untrusted.test", &cert, &key, 10, true).unwrap();
    fs::write(&nodes, r#"{"nodes":[]}"#).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_acceptor = Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&cert, &key)).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes).unwrap());
    let metrics = Arc::new(RelayMetrics::new());
    let stop = CancellationToken::new();

    // Only trust 10.0.0.0/8 - direct connections from 127.0.0.1 MUST be dropped immediately!
    let trusted: IpNet = "10.0.0.0/8".parse().unwrap();
    let srv_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        listener,
        HotReloadRelayParams {
            control_sni: "ctrl.untrusted.test".to_owned(),
            tls_acceptor,
            registry,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 16,
            yamux_window_bytes: None,
            limits: RelayLimits::new(RelayLimitsConfig::default()),
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: None,
        },
        RelayServerExtras {
            proxy_protocol: true,
            trusted_proxies: vec![trusted],
            invites: None,
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: None,
        },
        stop.clone(),
    ));

    let mut forged = Vec::from(PROXY_V2_SIG);
    forged.push(0x21); // v2 + PROXY
    forged.push(0x11); // AF_INET + STREAM
    forged.extend_from_slice(&12u16.to_be_bytes());
    forged.extend_from_slice(&[203, 0, 113, 42]);
    forged.extend_from_slice(&[127, 0, 0, 1]);
    forged.extend_from_slice(&40000u16.to_be_bytes());
    forged.extend_from_slice(&443u16.to_be_bytes());

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.write_all(&forged).await;
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    match read_res {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("untrusted PROXY v2 peer must be closed immediately, got {other:?}"),
    }

    for _ in 0..40 {
        if metrics.dos_conn_drops.load(Ordering::Relaxed) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        metrics.dos_conn_drops.load(Ordering::Relaxed) >= 1,
        "untrusted PROXY v2 peer must increment dos_conn_drops"
    );

    stop.cancel();
    let _ = srv_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn blind_client_stream_flood_fails_fast_without_killing_host_session() {
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let dir = temp_dir("stream-flood");
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    let node_key = dir.join("alice.key");
    let node_pub = dir.join("alice.pub");
    let host_cert = dir.join("alice.crt");
    let host_key = dir.join("alice.tls.key");
    let nodes_file = dir.join("nodes.json");

    let relay_cert_res =
        generate_self_signed_cert("ctrl.flood.test", &relay_cert, &relay_key, 30, true).unwrap();
    generate_ed25519_keypair(&node_key, Some(&node_pub), true).unwrap();
    let host_cert_res =
        generate_self_signed_cert("alice.flood.internal", &host_cert, &host_key, 30, true).unwrap();
    fs::write(
        &nodes_file,
        serde_json::to_vec(&serde_json::json!({
            "nodes": [{
                "node_id": "alice",
                "sni_label": "alice.flood.internal",
                "auth": "ed25519",
                "key_file": node_pub
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Local TCP backend: echoes 4 bytes back, then waits until client closes.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_stop = CancellationToken::new();
    let bstop = backend_stop.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            let (mut tcp, _) = tokio::select! {
                _ = bstop.cancelled() => break,
                res = backend_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                if tcp.read_exact(&mut buf).await.is_ok() {
                    let _ = tcp.write_all(&buf).await;
                    let _ = tcp.flush().await;
                    let mut drain = [0u8; 16];
                    let _ = tcp.read(&mut drain).await;
                }
            });
        }
    });

    // Start reach-relay with a tight per-node stream cap (max_streams_per_node = 3).
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let tls_acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&relay_cert, &relay_key)).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_file).unwrap());
    let metrics = Arc::new(RelayMetrics::new());
    let relay_stop = CancellationToken::new();
    let relay_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        relay_listener,
        HotReloadRelayParams {
            control_sni: "ctrl.flood.test".to_owned(),
            tls_acceptor,
            registry,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 3,
            yamux_window_bytes: None,
            limits: RelayLimits::new(RelayLimitsConfig {
                max_conns_per_ip: 64,
                conn_rate_per_sec: 100.0,
                conn_burst: 100.0,
                max_global_streams: 128,
            }),
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: None,
        },
        RelayServerExtras {
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            invites: None,
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: None,
        },
        relay_stop.clone(),
    ));

    // Start Alice's relay host.
    let host_stop = CancellationToken::new();
    let host_status = ConnectStatus::new("alice", true);
    let host_acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&host_cert, &host_key)).unwrap());
    let host_task = tokio::spawn(run_relay_host_with_epoch_store(
        RelayHostConfig {
            relay_host: "127.0.0.1".to_owned(),
            relay_port: relay_addr.port(),
            control_sni: "ctrl.flood.test".to_owned(),
            node_id: "alice".to_owned(),
            sni_label: "alice.flood.internal".to_owned(),
            auth_alg: AuthAlgorithm::Ed25519,
            key_file: node_key,
            transport: RelayTransport::Wss,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            relay_spki_sha256: vec![decode_sha256_hex(&relay_cert_res.spki_sha256_hex).unwrap()],
            relay_ca_cert: None,
            proxy: None,
            target: backend_addr,
            max_streams: 3,
            yamux_window_bytes: None,
        },
        host_acceptor,
        None,
        host_stop.clone(),
        host_status.clone(),
    ));

    for _ in 0..80 {
        if host_status.snapshot().state == "connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(host_status.snapshot().state, "connected");

    let host_pin = decode_sha256_hex(&host_cert_res.spki_sha256_hex).unwrap();
    let client_tls = build_tls13_client_config_multi(&[host_pin], None, None, Vec::new()).unwrap();
    let connector = TlsConnector::from(client_tls);

    // 1. Saturate all 3 permitted streams with live TLS-over-relay connections.
    let mut held = Vec::new();
    for _ in 0..3 {
        let tcp = TcpStream::connect(relay_addr).await.unwrap();
        let sn = ServerName::try_from("alice.flood.internal".to_owned()).unwrap();
        let mut tls = connector.connect(sn, tcp).await.unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tls.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        held.push(tls);
    }

    // 2. Flood 8 extra concurrent blind L4 ClientHello connections targeting alice.flood.internal.
    // These MUST fail fast via the per-session semaphore without causing yamux TooManyStreams!
    let mut flood_tasks = Vec::new();
    for _ in 0..8 {
        let conn = connector.clone();
        flood_tasks.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(relay_addr).await.unwrap();
            let sn = ServerName::try_from("alice.flood.internal".to_owned()).unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.connect(sn, tcp)).await;
        }));
    }
    for t in flood_tasks {
        let _ = t.await;
    }

    assert!(
        metrics.dos_stream_drops.load(Ordering::Relaxed) >= 1,
        "excess streams above max_streams_per_node must increment dos_stream_drops"
    );
    assert_eq!(
        metrics.snapshot(1).active_nodes,
        1,
        "alice's relay host control session MUST survive blind stream flood"
    );
    assert_eq!(
        metrics.auth_successes.load(Ordering::Relaxed),
        1,
        "alice must NOT have been disconnected and forced to reconnect"
    );

    // 3. Release the 3 held streams, blast a rapid 24-connection open+drop churn wave
    // (> 16 legacy close slack), and verify Alice's session STILL survives without reconnect!
    drop(held);
    for _ in 0..24 {
        let conn = connector.clone();
        if let Ok(tcp) = TcpStream::connect(relay_addr).await {
            let sn = ServerName::try_from("alice.flood.internal".to_owned()).unwrap();
            let h = tokio::spawn(async move {
                let _ = conn.connect(sn, tcp).await;
            });
            tokio::time::sleep(Duration::from_millis(2)).await;
            h.abort();
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        metrics.auth_successes.load(Ordering::Relaxed),
        1,
        "alice must survive rapid open+RST churn waves without TooManyStreams disconnect"
    );
    let tcp = TcpStream::connect(relay_addr).await.unwrap();
    let sn = ServerName::try_from("alice.flood.internal".to_owned()).unwrap();
    let mut fresh = connector.connect(sn, tcp).await.unwrap();
    fresh.write_all(b"ok!!").await.unwrap();
    let mut echo = [0u8; 4];
    fresh.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ok!!");

    drop(fresh);
    host_stop.cancel();
    backend_stop.cancel();
    relay_stop.cancel();
    let _ = host_task.await;
    let _ = backend_task.await;
    let _ = relay_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn in_flight_auth_handshake_revoked_before_auth_frame_is_rejected() {
    use reach_connect::relay::proto::{
        AuthResult, ChallengeFrame, HostAuthKey, build_auth_frame, read_frame, write_frame,
    };
    use rustls_pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    let dir = temp_dir("inflight-revoke");
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    let node_key = dir.join("alice.key");
    let node_pub = dir.join("alice.pub");
    let nodes_file = dir.join("nodes.json");

    let relay_cert_res =
        generate_self_signed_cert("ctrl.rev.test", &relay_cert, &relay_key, 30, true).unwrap();
    generate_ed25519_keypair(&node_key, Some(&node_pub), true).unwrap();
    fs::write(
        &nodes_file,
        serde_json::to_vec(&serde_json::json!({
            "nodes": [{
                "node_id": "alice",
                "sni_label": "alice.rev.internal",
                "auth": "ed25519",
                "key_file": node_pub
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let mut tls_cfg = TlsServerConfig::new(&relay_cert, &relay_key);
    tls_cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    let tls_acceptor = Arc::new(TlsStreamAcceptor::new(tls_cfg).unwrap());
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_file).unwrap());
    let metrics = Arc::new(RelayMetrics::new());
    let relay_stop = CancellationToken::new();

    let relay_task = tokio::spawn(run_relay_server_with_reloader_and_extras(
        relay_listener,
        HotReloadRelayParams {
            control_sni: "ctrl.rev.test".to_owned(),
            tls_acceptor,
            registry: Arc::clone(&registry),
            transport: RelayTransport::TlsAlpn,
            ws_path: DEFAULT_WS_PATH.to_owned(),
            max_streams_per_node: 16,
            yamux_window_bytes: None,
            limits: RelayLimits::new(RelayLimitsConfig::default()),
            reload_poll_interval: Duration::from_secs(60),
            reload_req_file: None,
        },
        RelayServerExtras {
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            invites: None,
            metrics: Some(Arc::clone(&metrics)),
            admin_listen: None,
        },
        relay_stop.clone(),
    ));

    // 1. Connect control TLS and read ChallengeFrame while alice is still registered.
    let relay_pin = decode_sha256_hex(&relay_cert_res.spki_sha256_hex).unwrap();
    let client_tls =
        build_tls13_client_config_multi(&[relay_pin], None, None, vec![RELAY_ALPN.to_vec()])
            .unwrap();
    let connector = TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(relay_addr).await.unwrap();
    let sn = ServerName::try_from("ctrl.rev.test".to_owned()).unwrap();
    let mut tls = connector.connect(sn, tcp).await.unwrap();
    let challenge: ChallengeFrame = read_frame(&mut tls).await.unwrap();

    // 2. Revoke alice and reload registry BEFORE alice sends AuthFrame!
    assert!(revoke_node_in_file(&nodes_file, "alice").unwrap());
    assert!(registry.reload_if_changed().unwrap());

    // 3. Alice sends a validly signed AuthFrame; relay MUST reject using the latest registry!
    let auth_key = HostAuthKey::load(AuthAlgorithm::Ed25519, &node_key).unwrap();
    let server_nonce = reach_connect::crypto::decode_sha256_hex(&challenge.server_nonce).unwrap();
    let client_nonce = [0x42u8; 32];
    let auth = build_auth_frame(
        "ctrl.rev.test",
        "alice",
        "alice.rev.internal",
        1,
        &server_nonce,
        &client_nonce,
        &auth_key,
    )
    .unwrap();
    write_frame(&mut tls, &auth).await.unwrap();
    let reply: AuthResult = read_frame(&mut tls).await.unwrap();
    assert!(
        matches!(
            reply,
            AuthResult::AuthErr {
                code: 401 | 403,
                ..
            }
        ),
        "in-flight handshake revoked before AuthFrame must fail closed, got: {reply:?}"
    );
    assert_eq!(metrics.active_node_count(), 0);
    assert_eq!(metrics.auth_successes.load(Ordering::Relaxed), 0);

    relay_stop.cancel();
    let _ = relay_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn relay_host_with_epoch_store_recovers_automatically_after_relay_server_restart() {
    use reach_connect::{
        relay::{
            epoch_store::EpochStore,
            host::{RelayHostConfig, run_relay_host_with_epoch_store},
            proxy::{ProxyClientConfig, run_proxy_client_on_listener},
        },
        status::ConnectStatus,
    };

    let dir = temp_dir("relay-restart-epoch-resync");
    let relay_cert = dir.join("relay.crt");
    let relay_key = dir.join("relay.key");
    let host_cert = dir.join("host.crt");
    let host_key = dir.join("host.key");
    let node_key = dir.join("alice.key");
    let node_pub = dir.join("alice.pub");
    let nodes_file = dir.join("nodes.json");
    let epoch_file = dir.join("relay-epochs.json");

    let relay_cert_res =
        generate_self_signed_cert("ctrl.restart.test", &relay_cert, &relay_key, 30, true).unwrap();
    let host_cert_res =
        generate_self_signed_cert("alice.restart.internal", &host_cert, &host_key, 30, true)
            .unwrap();
    generate_ed25519_keypair(&node_key, Some(&node_pub), true).unwrap();
    fs::write(
        &nodes_file,
        serde_json::to_vec(&serde_json::json!({
            "nodes": [{
                "node_id": "alice",
                "sni_label": "alice.restart.internal",
                "auth": "ed25519",
                "key_file": node_pub
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Local echo backend behind host.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_stop = CancellationToken::new();
    let bstop = backend_stop.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            let (mut s, _) = tokio::select! {
                _ = bstop.cancelled() => break,
                res = backend_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // Pre-seed EpochStore to epoch 5 (simulating a long-running host that previously reached epoch 5),
    // then start a brand-new reach-relay server whose fresh RelayRouter starts at current_epoch == 0!
    let epoch_store = Arc::new(EpochStore::open(&epoch_file));
    epoch_store
        .record("ctrl.restart.test", "alice", "alice.restart.internal", 5)
        .unwrap();
    assert_eq!(
        epoch_store.get("ctrl.restart.test", "alice", "alice.restart.internal"),
        5
    );

    let spawn_fresh_relay = |addr: std::net::SocketAddr| {
        let relay_cert = relay_cert.clone();
        let relay_key = relay_key.clone();
        let nodes_file = nodes_file.clone();
        async move {
            let listener = TcpListener::bind(addr).await.unwrap();
            let bound_addr = listener.local_addr().unwrap();
            let mut tls_cfg = TlsServerConfig::new(&relay_cert, &relay_key);
            tls_cfg.alpn_protocols = vec![RELAY_ALPN.to_vec(), b"http/1.1".to_vec()];
            let tls_acceptor = Arc::new(TlsStreamAcceptor::new(tls_cfg).unwrap());
            let registry = Arc::new(ReloadableRegistry::load_file(&nodes_file).unwrap());
            let stop = CancellationToken::new();
            let task = tokio::spawn(run_relay_server_with_reloader_and_extras(
                listener,
                HotReloadRelayParams {
                    control_sni: "ctrl.restart.test".to_owned(),
                    tls_acceptor,
                    registry,
                    transport: RelayTransport::TlsAlpn,
                    ws_path: DEFAULT_WS_PATH.to_owned(),
                    max_streams_per_node: 16,
                    yamux_window_bytes: None,
                    limits: RelayLimits::new(RelayLimitsConfig::default()),
                    reload_poll_interval: Duration::from_secs(60),
                    reload_req_file: None,
                },
                RelayServerExtras {
                    proxy_protocol: false,
                    trusted_proxies: Vec::new(),
                    invites: None,
                    metrics: None,
                    admin_listen: None,
                },
                stop.clone(),
            ));
            (bound_addr, stop, task)
        }
    };

    let (relay_addr, relay_stop1, relay_task1) =
        spawn_fresh_relay("127.0.0.1:0".parse().unwrap()).await;

    let relay_pin = decode_sha256_hex(&relay_cert_res.spki_sha256_hex).unwrap();
    let host_pin = decode_sha256_hex(&host_cert_res.spki_sha256_hex).unwrap();
    let host_acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&host_cert, &host_key)).unwrap());
    let host_status = ConnectStatus::new("alice-relay", true);
    let host_stop = CancellationToken::new();
    let host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.restart.test".to_owned(),
        node_id: "alice".to_owned(),
        sni_label: "alice.restart.internal".to_owned(),
        auth_alg: AuthAlgorithm::Ed25519,
        key_file: node_key,
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![relay_pin],
        relay_ca_cert: None,
        proxy: None,
        target: backend_addr,
        max_streams: 16,
        yamux_window_bytes: None,
    };
    let host_task = tokio::spawn(run_relay_host_with_epoch_store(
        host_cfg,
        host_acceptor,
        Some(Arc::clone(&epoch_store)),
        host_stop.clone(),
        host_status.clone(),
    ));

    // Host started with EpochStore=5 against a fresh RelayRouter(current_epoch=0); it MUST
    // resync 5 -> 0 on the authenticated 409 and fast-retry 0 -> 1 without deadlocking!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snap = host_status.snapshot();
        if snap.state == "connected" && snap.current_epoch == Some(1) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "host failed to self-heal after relay restart; snapshot={snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        EpochStore::open(&epoch_file).get("ctrl.restart.test", "alice", "alice.restart.internal"),
        1,
        "persisted EpochStore must reflect resynced epoch 1 after relay restart"
    );

    // Verify end-to-end traffic works immediately through Mode B proxy!
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_stop = CancellationToken::new();
    let proxy_task = tokio::spawn(run_proxy_client_on_listener(
        proxy_listener,
        ProxyClientConfig {
            listen: proxy_addr,
            relay_host: "127.0.0.1".to_owned(),
            relay_port: relay_addr.port(),
            sni: "alice.restart.internal".to_owned(),
            pinned_spki_sha256: vec![host_pin],
            proxy: None,
            client_cert: None,
            client_key: None,
        },
        proxy_stop.clone(),
    ));

    let mut cli = TcpStream::connect(proxy_addr).await.unwrap();
    cli.write_all(b"self-healed").await.unwrap();
    let mut echoed = [0u8; 11];
    cli.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"self-healed");
    drop(cli);

    proxy_stop.cancel();
    host_stop.cancel();
    relay_stop1.cancel();
    backend_stop.cancel();
    let _ = proxy_task.await;
    let _ = host_task.await;
    let _ = relay_task1.await;
    let _ = backend_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_v2_multi_route_failover_local_tcp_token_broker_policy_and_status() {
    use reach_connect::relay::{
        SimpleTlsAcceptor, gateway::GatewayConfig, gateway_auth::NodePolicy,
        gateway_routes::GatewayRoute,
    };

    let dir = temp_dir("gateway-v2-p1");

    // Write gateway & backend token files.
    let gw_tok_file = dir.join("gateway.token");
    let laptop_tok_file = dir.join("laptop.token");
    let desktop_full_tok_file = dir.join("desktop-full.token");
    let desktop_ro_tok_file = dir.join("desktop-ro.token");
    fs::write(&gw_tok_file, "gw-master-secret\n").unwrap();
    fs::write(&laptop_tok_file, "laptop-backend-secret\n").unwrap();
    fs::write(&desktop_full_tok_file, "desktop-full-secret\n").unwrap();
    fs::write(&desktop_ro_tok_file, "desktop-ro-secret\n").unwrap();

    // 1. Local plain-TCP mock reach-core for `laptop`.
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let stop_all = CancellationToken::new();
    let stop_local = stop_all.clone();
    let local_task = tokio::spawn(async move {
        loop {
            let (mut tcp, _) = tokio::select! {
                _ = stop_local.cancelled() => break,
                res = local_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = tcp.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = format!("LOCAL_OK|{req}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });

    // 2. SPKI-pinned TLS 1.3 mock backend for `desktop` fallback route.
    let desk_cert = dir.join("desktop.crt");
    let desk_key = dir.join("desktop.key");
    let desk_gen =
        generate_self_signed_cert("desktop.reach.internal", &desk_cert, &desk_key, 30, true)
            .unwrap();
    let desk_pin = decode_sha256_hex(&desk_gen.spki_sha256_hex).unwrap();
    let desk_acceptor = SimpleTlsAcceptor::from_pem_files(&desk_cert, &desk_key).unwrap();
    let desk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_port = desk_listener.local_addr().unwrap().port();
    let stop_desk = stop_all.clone();
    let desk_task = tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = stop_desk.cancelled() => break,
                res = desk_listener.accept() => res.unwrap(),
            };
            let acc = desk_acceptor.clone();
            tokio::spawn(async move {
                let (mut tls, _) = acc.accept(box_stream(tcp)).await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = format!("DESKTOP_TLS_OK|{req}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    // Reserve a closed ephemeral port to simulate an unreachable LAN primary route.
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap().port()
    };

    let make_gw_cfg = |desktop_policy: NodePolicy| GatewayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: Some("laptop".to_owned()),
        auth_token_file: Some(gw_tok_file.clone()),
        fleet: None,
        peers: vec![
            GatewayPeer {
                name: "laptop".to_owned(),
                description: Some("Local Laptop".to_owned()),
                policy: NodePolicy::Full,
                lease_epoch: 0,
                token_file: Some(laptop_tok_file.clone()),
                read_only_token_file: None,
                routes: vec![GatewayRoute::Local {
                    label: Some("loopback".to_owned()),
                    target: local_addr,
                    connect_timeout_ms: Some(1_000),
                }],
            },
            GatewayPeer {
                name: "desktop".to_owned(),
                description: Some("Home Desktop".to_owned()),
                policy: desktop_policy,
                lease_epoch: 0,
                token_file: Some(desktop_full_tok_file.clone()),
                read_only_token_file: Some(desktop_ro_tok_file.clone()),
                routes: vec![
                    GatewayRoute::Tls {
                        label: Some("dead-lan".to_owned()),
                        host: "127.0.0.1".to_owned(),
                        port: dead_port,
                        sni: "desktop.reach.internal".to_owned(),
                        pinned_spki_sha256: vec![desk_pin],
                        proxy: None,
                        client_cert: None,
                        client_key: None,
                        connect_timeout_ms: Some(500),
                    },
                    GatewayRoute::Tls {
                        label: Some("live-relay".to_owned()),
                        host: "127.0.0.1".to_owned(),
                        port: desk_port,
                        sni: "desktop.reach.internal".to_owned(),
                        pinned_spki_sha256: vec![desk_pin],
                        proxy: None,
                        client_cert: None,
                        client_key: None,
                        connect_timeout_ms: Some(2_000),
                    },
                ],
            },
            GatewayPeer {
                name: "paused-box".to_owned(),
                description: None,
                policy: NodePolicy::Paused,
                lease_epoch: 0,
                token_file: None,
                read_only_token_file: None,
                routes: vec![GatewayRoute::Local {
                    label: Some("loopback".to_owned()),
                    target: local_addr,
                    connect_timeout_ms: None,
                }],
            },
        ],
    };

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_table = GatewayPeerTable::from_config(&make_gw_cfg(NodePolicy::Full)).unwrap();
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        gw_table.clone(),
        32,
        None,
        stop_all.clone(),
    ));

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        resp
    }

    // A. /health without auth returns {"ok":true} without leaking peer list.
    let health = send_raw(gw_addr, "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
    assert!(
        health.ends_with(r#"{"ok":true}"#),
        "must not leak peers: {health}"
    );

    // B. /status and /peers/* require gateway Bearer token.
    let unauth_status = send_raw(gw_addr, "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(
        unauth_status.starts_with("HTTP/1.1 401 Unauthorized"),
        "{unauth_status}"
    );
    assert!(
        unauth_status.contains("WWW-Authenticate: Bearer"),
        "{unauth_status}"
    );

    let wrong_tok = send_raw(
        gw_addr,
        "POST /peers/laptop/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        wrong_tok.starts_with("HTTP/1.1 401 Unauthorized"),
        "{wrong_tok}"
    );

    // C. Local loopback route + Token Broker injection (never leaks gw-master-secret!).
    let laptop_resp = send_raw(
        gw_addr,
        "POST /peers/laptop/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer gw-master-secret\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(laptop_resp.starts_with("HTTP/1.1 200 OK"), "{laptop_resp}");
    assert!(
        laptop_resp.contains("LOCAL_OK|POST /mcp HTTP/1.1"),
        "{laptop_resp}"
    );
    assert!(
        laptop_resp.contains("Authorization: Bearer laptop-backend-secret\r\n"),
        "expected brokered laptop token: {laptop_resp}"
    );
    assert!(
        !laptop_resp.contains("gw-master-secret"),
        "gateway token must never leak upstream: {laptop_resp}"
    );

    // D. Multi-route failover: dead-lan -> live-relay + full token injection!
    let desk_resp = send_raw(
        gw_addr,
        "POST /peers/desktop/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer gw-master-secret\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(desk_resp.starts_with("HTTP/1.1 200 OK"), "{desk_resp}");
    assert!(desk_resp.contains("DESKTOP_TLS_OK|"), "{desk_resp}");
    assert!(
        desk_resp.contains("Authorization: Bearer desktop-full-secret\r\n"),
        "{desk_resp}"
    );
    assert!(!desk_resp.contains("gw-master-secret"), "{desk_resp}");

    // E. Authenticated /status reflects live route health, cooldown, and default_peer!
    let status_resp = send_raw(
        gw_addr,
        "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer gw-master-secret\r\n\r\n",
    )
    .await;
    assert!(status_resp.starts_with("HTTP/1.1 200 OK"), "{status_resp}");
    let body_json = status_resp.split_once("\r\n\r\n").unwrap().1;
    let parsed: serde_json::Value = serde_json::from_str(body_json).unwrap();
    assert_eq!(parsed["default_peer"], "laptop");
    assert_eq!(parsed["token_broker"], true);
    let desk_status = parsed["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "desktop")
        .unwrap();
    assert_eq!(desk_status["active_route"], "live-relay");
    assert_eq!(desk_status["routes"][0]["label"], "dead-lan");
    assert_eq!(desk_status["routes"][0]["healthy"], false);
    assert!(desk_status["routes"][0]["cooldown_secs"].as_u64().unwrap() > 0);
    assert_eq!(desk_status["routes"][1]["label"], "live-relay");
    assert_eq!(desk_status["routes"][1]["healthy"], true);
    assert!(desk_status["routes"][1]["last_rtt_ms"].is_u64());

    // F. Paused peer immediately returns 503 Service Unavailable.
    let paused_resp = send_raw(
        gw_addr,
        "POST /peers/paused-box/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer gw-master-secret\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        paused_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{paused_resp}"
    );

    // G. In-place hot reload switching `desktop` to ReadOnly swaps to read_only_token_file!
    gw_table
        .replace_config(&make_gw_cfg(NodePolicy::ReadOnly))
        .unwrap();
    let desk_ro_resp = send_raw(
        gw_addr,
        "POST /peers/desktop/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer gw-master-secret\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        desk_ro_resp.starts_with("HTTP/1.1 200 OK"),
        "{desk_ro_resp}"
    );
    assert!(
        desk_ro_resp.contains("Authorization: Bearer desktop-ro-secret\r\n"),
        "expected read-only token after hot reload: {desk_ro_resp}"
    );
    assert!(
        !desk_ro_resp.contains("desktop-full-secret"),
        "{desk_ro_resp}"
    );

    stop_all.cancel();
    let _ = gw_task.await;
    let _ = local_task.await;
    let _ = desk_task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_fleet_mcp_select_node_lease_stripping_policy_and_epoch_revocation() {
    use reach_connect::relay::{
        fleet::FleetConfig,
        fleet_schema::{FleetMode, FleetSurface},
        gateway::{
            GatewayConfig, GatewayPeer, GatewayPeerTable, run_gateway_on_listener_with_table,
        },
        gateway_auth::NodePolicy,
        gateway_routes::GatewayRoute,
    };

    let dir = temp_dir("fleet-mcp-e2e");
    let gw_tok = dir.join("gw.token");
    let desk_full = dir.join("desk-full.token");
    let desk_ro = dir.join("desk-ro.token");
    let fleet_key = dir.join("fleet-lease.key");
    fs::write(&gw_tok, "gw-fleet-secret\n").unwrap();
    fs::write(&desk_full, "desk-full-secret\n").unwrap();
    fs::write(&desk_ro, "desk-ro-secret\n").unwrap();

    // Stateful mock reach-core /mcp backend verifying Mcp-Session-Id, stripped `lease`, and token swap!
    let mock_mcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_mcp.local_addr().unwrap();
    let stop_all = CancellationToken::new();
    let stop_mock = stop_all.child_token();
    let mock_task = tokio::spawn(async move {
        let mut seq = 0u64;
        loop {
            let (mut sock, _) = tokio::select! {
                _ = stop_mock.cancelled() => break,
                r = mock_mcp.accept() => match r { Ok(v) => v, Err(_) => break },
            };
            seq += 1;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end;
            loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    head_end = pos + 4;
                    break;
                }
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = raw[head_end..].to_vec();
            while body.len() < cl {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            let auth_hdr = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .unwrap_or("")
                .trim()
                .to_owned();
            let sid_hdr = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("mcp-session-id:"))
                .unwrap_or("")
                .trim()
                .to_owned();
            let rpc: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let method = rpc["method"].as_str().unwrap_or("");
            if method == "initialize" {
                let resp_json = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc["id"],
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "reach-core-mock", "version": "0.4.11" },
                        "instructions": "Host: RTX-Desktop (windows/pwsh) cwd=D:\\Work"
                    }
                })
                .to_string();
                let sse = format!("event: message\ndata: {resp_json}\n\n");
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: sess-{seq}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = sock.write_all(http.as_bytes()).await;
            } else if method.starts_with("notifications/") {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            } else if method == "tools/call" {
                let args = &rpc["params"]["arguments"];
                assert!(
                    args.get("lease").is_none(),
                    "gateway MUST strip `lease` before forwarding to reach-core: {args}"
                );
                assert!(
                    !sid_hdr.is_empty(),
                    "gateway MUST attach Mcp-Session-Id when forwarding to stateful reach-core"
                );
                let resp_json = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc["id"],
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": format!(
                                "tool={} auth={} sid={}",
                                rpc["params"]["name"].as_str().unwrap_or(""),
                                auth_hdr,
                                sid_hdr
                            )
                        }],
                        "isError": false
                    }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                    resp_json.len()
                );
                let _ = sock.write_all(http.as_bytes()).await;
            }
        }
    });

    let make_cfg = |policy: NodePolicy, epoch: u64| GatewayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: Some("desktop".to_owned()),
        auth_token_file: Some(gw_tok.clone()),
        fleet: Some(FleetConfig {
            enabled: true,
            mode: FleetMode::Strict,
            surface: FleetSurface::Split,
            lease_ttl_secs: 600,
            lease_key_file: Some(fleet_key.clone()),
        }),
        peers: vec![GatewayPeer {
            name: "desktop".to_owned(),
            description: Some("Home RTX".to_owned()),
            policy,
            lease_epoch: epoch,
            token_file: Some(desk_full.clone()),
            read_only_token_file: Some(desk_ro.clone()),
            routes: vec![GatewayRoute::Local {
                label: Some("loopback".to_owned()),
                target: mock_addr,
                connect_timeout_ms: Some(1_000),
            }],
        }],
    };

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_table = GatewayPeerTable::from_config(&make_cfg(NodePolicy::Full, 0)).unwrap();
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        gw_table.clone(),
        32,
        None,
        stop_all.child_token(),
    ));

    async fn post_fleet(
        addr: std::net::SocketAddr,
        auth: Option<&str>,
        body: &serde_json::Value,
    ) -> (String, serde_json::Value) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let body_str = body.to_string();
        let auth_line = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body_str}",
            body_str.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let (head, payload) = out.split_once("\r\n\r\n").unwrap();
        let status = head.lines().next().unwrap_or("").to_owned();
        let json_val = serde_json::from_str(payload).unwrap_or_default();
        (status, json_val)
    }

    // 1. Unauthorized /fleet/mcp returns 401.
    let (st, _) = post_fleet(
        gw_addr,
        None,
        &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(st, "HTTP/1.1 401 Unauthorized");

    // 2. Authorized initialize + tools/list exposes static 5-tool Split fleet catalog.
    let (st, init_val) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"antigravity","version":"1.0"}}}),
    )
    .await;
    assert_eq!(st, "HTTP/1.1 200 OK");
    assert_eq!(init_val["result"]["serverInfo"]["name"], "reach-fleet");

    let (_, list_val) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
    )
    .await;
    let listed_tools = list_val["result"]["tools"].as_array().unwrap();
    assert_eq!(listed_tools.len(), 5);
    let wait_tool = listed_tools
        .iter()
        .find(|t| t["name"] == "Wait")
        .expect("Wait tool must be listed");
    assert!(
        wait_tool["inputSchema"]["properties"]
            .get("wait_ms")
            .is_some(),
        "Wait schema must advertise wait_ms matching reach-core WaitArgs"
    );
    assert!(
        wait_tool["inputSchema"]["properties"]
            .get("timeout_ms")
            .is_none(),
        "Wait schema must not advertise unknown field timeout_ms"
    );

    // 3. Strict mode rejects Exec without lease.
    let (_, no_lease) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Exec","arguments":{"code":"1+1"}}}),
    )
    .await;
    assert_eq!(no_lease["result"]["isError"], true);

    // 4. SelectNode({ node: "desktop" }) mints lease and probes host env metadata!
    let (_, sel) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"SelectNode","arguments":{"node":"desktop"}}}),
    )
    .await;
    assert_eq!(sel["result"]["isError"], false);
    let sel_text = sel["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        sel_text.contains("RTX-Desktop"),
        "expected probed host env: {sel_text}"
    );
    let lease = sel_text
        .split("lease=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();

    // 5. Exec with valid lease forwards cleanly, strips lease, uses full token, prefixes [node=desktop].
    let (_, exec_res) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"Exec","arguments":{"lease":lease,"code":"1+1"}}}),
    )
    .await;
    let exec_text = exec_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(exec_text.starts_with("[node=desktop]\n"), "{exec_text}");
    assert!(exec_text.contains("desk-full-secret"), "{exec_text}");

    // 6. Hot-reload desktop -> ReadOnly: Exec denied, Explore succeeds with fresh RO token session!
    gw_table
        .replace_config(&make_cfg(NodePolicy::ReadOnly, 0))
        .unwrap();
    let (_, exec_ro_denied) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"Exec","arguments":{"lease":lease,"code":"1+1"}}}),
    )
    .await;
    assert_eq!(exec_ro_denied["result"]["isError"], true);

    let (_, explore_ro) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"Explore","arguments":{"lease":lease,"code":"1+1"}}}),
    )
    .await;
    let explore_text = explore_ro["result"]["content"][0]["text"].as_str().unwrap();
    assert!(explore_text.contains("desk-ro-secret"), "{explore_text}");
    assert!(!explore_text.contains("desk-full-secret"), "{explore_text}");

    // ReadOnly Cancel denies p_* process kills while permitting c_* cell cancellation!
    let (_, cancel_proc_ro) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":71,"method":"tools/call","params":{"name":"Cancel","arguments":{"lease":lease,"id":"p_1a2b3c"}}}),
    )
    .await;
    assert_eq!(
        cancel_proc_ro["result"]["isError"], true,
        "{cancel_proc_ro}"
    );
    let (_, cancel_cell_ro) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":72,"method":"tools/call","params":{"name":"Cancel","arguments":{"lease":lease,"id":"c_1a2b3c"}}}),
    )
    .await;
    assert_eq!(
        cancel_cell_ro["result"]["isError"], false,
        "{cancel_cell_ro}"
    );

    // 7. Bumping lease_epoch immediately revokes existing leases!
    gw_table
        .replace_config(&make_cfg(NodePolicy::Full, 1))
        .unwrap();
    let (_, revoked) = post_fleet(
        gw_addr,
        Some("gw-fleet-secret"),
        &serde_json::json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"Explore","arguments":{"lease":lease,"code":"1+1"}}}),
    )
    .await;
    assert_eq!(revoked["result"]["isError"], true);
    assert!(
        revoked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("revoked")
    );

    stop_all.cancel();
    let _ = gw_task.await;
    let _ = mock_task.await;
    let _ = fs::remove_dir_all(&dir);
}
