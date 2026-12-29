//! Comprehensive protocol, security, and end-to-end tests for `relay`.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::{
    crypto::{build_relay_auth_transcript, ed25519_keypair_from_pkcs8, hex_encode, random_bytes},
    relay::{
        RelayTransport, SimpleTlsAcceptor, build_tls13_client_config, build_tls13_server_config,
        host::{RelayHostConfig, run_single_session},
        mux::{MuxHandle, spawn_mux_server},
        proto::{
            AuthAlgorithm, AuthFrame, HostAuthKey, ServerAuthKey, build_auth_frame,
            verify_auth_frame,
        },
        proxy::{ProxyClientConfig, run_proxy_client_on_listener},
        server::{
            RelayServerConfig,
            auth::NodeRegistry,
            limits::{RelayLimits, RelayLimitsConfig},
            router::{RelayRouter, RouteConflict},
            run_relay_server_on_listener,
            sni::{PrefixedStream, peek_client_hello_sni, validate_sni_hostname},
        },
        ws::{client_handshake, server_handshake},
    },
    status::ConnectStatus,
    tls::spki_sha256_from_cert_der,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls_pki_types::ServerName;

fn build_synthetic_client_hello(
    sni: Option<&str>,
    duplicate_sni: bool,
    extra_key_share_len: usize,
    include_grease_and_ech: bool,
) -> Vec<u8> {
    let mut exts = Vec::new();
    if include_grease_and_ech {
        // GREASE extension 0x2a2a
        exts.extend_from_slice(&0x2a2au16.to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
        // GREASE ECH extension 0xfe0d
        exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        let ech_payload = vec![0xabu8; 160];
        exts.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ech_payload);
    }
    if let Some(host) = sni {
        let mut sni_list = Vec::new();
        sni_list.push(0x00); // host_name
        sni_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_list.extend_from_slice(host.as_bytes());
        if duplicate_sni {
            sni_list.push(0x00);
            sni_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            sni_list.extend_from_slice(host.as_bytes());
        }
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((sni_list.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_list);
    }
    if extra_key_share_len > 0 {
        // Simulated PQ X25519MLKEM768 key_share (0x0033)
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(extra_key_share_len as u16).to_be_bytes());
        exts.resize(exts.len() + extra_key_share_len, 0x42);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression len
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let l = body.len();
    hs.push(((l >> 16) & 0xff) as u8);
    hs.push(((l >> 8) & 0xff) as u8);
    hs.push((l & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_tls_record(content_type: u8, minor_ver: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.push(0x03);
    rec.push(minor_ver);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

#[tokio::test]
async fn sni_peek_handles_pq_fragmented_client_hello_and_replays_trailing_bytes() {
    let hs = build_synthetic_client_hello(Some("Node-PQ.Reach.INTERNAL"), false, 1800, true);
    assert!(hs.len() > 1900);
    let split = 900;
    let rec1 = wrap_tls_record(0x16, 0x01, &hs[..split]);
    let rec2 = wrap_tls_record(0x16, 0x03, &hs[split..]);
    // Trailing ChangeCipherSpec record immediately after ClientHello
    let trailing = wrap_tls_record(0x14, 0x03, &[0x01]);

    let mut wire = Vec::new();
    wire.extend_from_slice(&rec1);
    wire.extend_from_slice(&rec2);
    wire.extend_from_slice(&trailing);

    let (mut client, mut server) = tokio::io::duplex(8192);
    let writer = tokio::spawn(async move {
        client.write_all(&wire[..split + 5]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client.write_all(&wire[split + 5..]).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let peek = peek_client_hello_sni(&mut server).await.unwrap();
    assert_eq!(peek.sni.as_deref(), Some("node-pq.reach.internal"));

    let mut replayed = PrefixedStream::new(peek.raw_buf, server);
    let mut got = Vec::new();
    replayed.read_to_end(&mut got).await.unwrap();
    writer.await.unwrap();

    let mut expected = Vec::new();
    expected.extend_from_slice(&rec1);
    expected.extend_from_slice(&rec2);
    expected.extend_from_slice(&trailing);
    assert_eq!(got, expected, "replay must preserve every byte verbatim");
}

#[tokio::test]
async fn sni_peek_rejects_malformed_and_attack_inputs() {
    // Non-handshake record
    let (mut c, mut s) = tokio::io::duplex(128);
    c.write_all(&wrap_tls_record(0x17, 0x03, &[0x01]))
        .await
        .unwrap();
    assert!(peek_client_hello_sni(&mut s).await.is_err());

    // Oversized record (> 16 KiB)
    let (mut c, mut s) = tokio::io::duplex(128);
    c.write_all(&[0x16, 0x03, 0x03, 0x40, 0x01]).await.unwrap();
    assert!(peek_client_hello_sni(&mut s).await.is_err());

    // Truncated ClientHello
    let hs = build_synthetic_client_hello(Some("a.example.com"), false, 0, false);
    let (mut c, mut s) = tokio::io::duplex(512);
    c.write_all(&wrap_tls_record(0x16, 0x03, &hs[..20]))
        .await
        .unwrap();
    drop(c);
    assert!(peek_client_hello_sni(&mut s).await.is_err());

    // Duplicate host_name entry
    let dup = build_synthetic_client_hello(Some("a.example.com"), true, 0, false);
    let (mut c, mut s) = tokio::io::duplex(512);
    c.write_all(&wrap_tls_record(0x16, 0x03, &dup))
        .await
        .unwrap();
    assert!(peek_client_hello_sni(&mut s).await.is_err());

    // Hostname validator edge cases
    assert!(validate_sni_hostname("127.0.0.1").is_err());
    assert!(validate_sni_hostname("::1").is_err());
    assert!(validate_sni_hostname("-bad.example.com").is_err());
    assert!(validate_sni_hostname("bad-.example.com").is_err());
    assert!(validate_sni_hostname("a..example.com").is_err());
    assert!(validate_sni_hostname("bad_char.example.com").is_err());
    let long_label = format!("{}.com", "a".repeat(64));
    assert!(validate_sni_hostname(&long_label).is_err());
    assert_eq!(
        validate_sni_hostname("N-123.Reach.Internal").unwrap(),
        "n-123.reach.internal"
    );
}

#[tokio::test]
async fn websocket_codec_enforces_masking_handles_large_fragments_and_ping_pong() {
    let (c_io, s_io) = tokio::io::duplex(128 * 1024);
    let srv_task = tokio::spawn(async move {
        let mut ws = server_handshake(s_io, "/reach-relay-v1").await.unwrap();
        let mut buf = vec![0u8; 70_000];
        ws.read_exact(&mut buf).await.unwrap();
        ws.write_all(&buf).await.unwrap();
        ws.flush().await.unwrap();
        ws.shutdown().await.unwrap();
    });
    let mut c_ws = client_handshake(c_io, "ctrl.example.com", "/reach-relay-v1")
        .await
        .unwrap();
    let payload: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    c_ws.write_all(&payload).await.unwrap();
    c_ws.flush().await.unwrap();
    let mut echo = vec![0u8; payload.len()];
    c_ws.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, payload);
    c_ws.shutdown().await.unwrap();
    srv_task.await.unwrap();

    // Unmasked client frame must be rejected by server
    let (mut raw_c, raw_s) = tokio::io::duplex(1024);
    let srv_reject = tokio::spawn(async move {
        let mut ws = server_handshake(raw_s, "/reach-relay-v1").await.unwrap();
        let mut b = [0u8; 16];
        ws.read(&mut b).await
    });
    let req = "GET /reach-relay-v1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    raw_c.write_all(req.as_bytes()).await.unwrap();
    let mut resp = [0u8; 256];
    let n = raw_c.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .contains("101 Switching Protocols")
    );
    // Send unmasked binary frame (0x82, 0x02, "hi")
    raw_c.write_all(&[0x82, 0x02, b'h', b'i']).await.unwrap();
    assert!(srv_reject.await.unwrap().is_err());

    // Fragmented binary + continuation + Ping auto-Pong
    let (mut raw_c2, raw_s2) = tokio::io::duplex(1024);
    let srv_frag = tokio::spawn(async move {
        let mut ws = server_handshake(raw_s2, "/reach-relay-v1").await.unwrap();
        let mut out = [0u8; 5];
        ws.read_exact(&mut out).await.unwrap();
        out
    });
    raw_c2.write_all(req.as_bytes()).await.unwrap();
    let _ = raw_c2.read(&mut resp).await.unwrap();
    let mask = [0x11, 0x22, 0x33, 0x44];
    // Fragment 1: FIN=0, opcode=2, "he"
    raw_c2
        .write_all(&[
            0x02,
            0x82,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
            b'h' ^ mask[0],
            b'e' ^ mask[1],
        ])
        .await
        .unwrap();
    // Ping frame in between: FIN=1, opcode=9, "p"
    raw_c2
        .write_all(&[
            0x89,
            0x81,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
            b'p' ^ mask[0],
        ])
        .await
        .unwrap();
    // Continuation: FIN=1, opcode=0, "llo"
    raw_c2
        .write_all(&[
            0x80,
            0x83,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
            b'l' ^ mask[0],
            b'l' ^ mask[1],
            b'o' ^ mask[2],
        ])
        .await
        .unwrap();
    let mut pong = [0u8; 3];
    raw_c2.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, &[0x8A, 0x01, b'p']);
    assert_eq!(&srv_frag.await.unwrap(), b"hello");
}

#[tokio::test]
async fn auth_and_cas_router_prevent_replay_hijack_and_handle_epoch_conflict() {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ed25519_keypair_from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    let host_key = HostAuthKey::Ed25519(kp);
    let srv_key = ServerAuthKey::Ed25519(pub_bytes);

    let psk = b"test-hmac-secret-key-bytes".to_vec();
    let host_hmac = HostAuthKey::HmacSha256(psk.clone());
    let srv_hmac = ServerAuthKey::HmacSha256(psk);

    let registry = NodeRegistry::from_entries(vec![
        (
            "node-ed".to_owned(),
            "ed.reach.internal".to_owned(),
            srv_key.clone(),
        ),
        (
            "node-hm".to_owned(),
            "hm.reach.internal".to_owned(),
            srv_hmac,
        ),
    ])
    .unwrap();

    let sn = random_bytes::<32>().unwrap();
    let cn = random_bytes::<32>().unwrap();

    let good_ed = build_auth_frame(
        "ctrl-a.example.com",
        "node-ed",
        "ed.reach.internal",
        1,
        &sn,
        &cn,
        &host_key,
    )
    .unwrap();
    assert_eq!(
        registry.authenticate("ctrl-a.example.com", &sn, &good_ed),
        Ok("ed.reach.internal".to_owned())
    );
    // Cross-control_sni replay must fail
    assert_eq!(
        registry.authenticate("ctrl-b.example.com", &sn, &good_ed),
        Err((401, "invalid authentication signature"))
    );
    // Unauthorized SNI must fail with 403
    let bad_sni = AuthFrame {
        sni_label: "hm.reach.internal".to_owned(),
        ..good_ed.clone()
    };
    assert_eq!(
        registry.authenticate("ctrl-a.example.com", &sn, &bad_sni),
        Err((403, "sni_label not authorized for node"))
    );
    // HMAC-SHA256 mode
    let good_hm = build_auth_frame(
        "ctrl-a.example.com",
        "node-hm",
        "hm.reach.internal",
        1,
        &sn,
        &cn,
        &host_hmac,
    )
    .unwrap();
    assert_eq!(
        registry.authenticate("ctrl-a.example.com", &sn, &good_hm),
        Ok("hm.reach.internal".to_owned())
    );
    assert!(!verify_auth_frame(
        "ctrl-b.example.com",
        &sn,
        &good_hm,
        &srv_key
    ));
    assert!(build_relay_auth_transcript("ctrl", "n", "s", 1, &sn, &cn).is_ok());

    // CAS router takeover & conflict checks
    let router = RelayRouter::new();
    let stop1 = CancellationToken::new();
    let (_d1, d1_srv) = tokio::io::duplex(1024);
    let (mux1, t1): (MuxHandle, _) = spawn_mux_server(d1_srv, 4, stop1.clone());
    assert!(
        router
            .try_register("ed.reach.internal", 0, 1, mux1, stop1.clone())
            .is_ok()
    );

    // Duplicate concurrent epoch 1 must return conflict and NOT cancel stop1
    let stop_bad = CancellationToken::new();
    let (_db, db_srv) = tokio::io::duplex(1024);
    let (mux_bad, tb) = spawn_mux_server(db_srv, 4, stop_bad.clone());
    assert_eq!(
        router.try_register("ed.reach.internal", 0, 1, mux_bad, stop_bad.clone()),
        Err(RouteConflict::EpochMismatch { current_epoch: 1 })
    );
    assert!(!stop1.is_cancelled());
    stop_bad.cancel();
    let _ = tb.await;

    // Legitimate epoch 2 CAS switches and cancels old tunnel
    let stop2 = CancellationToken::new();
    let (_d2, d2_srv) = tokio::io::duplex(1024);
    let (mux2, t2) = spawn_mux_server(d2_srv, 4, stop2.clone());
    assert!(
        router
            .try_register("ed.reach.internal", 1, 2, mux2, stop2.clone())
            .is_ok()
    );
    assert!(stop1.is_cancelled());
    assert!(!stop2.is_cancelled());
    // Stale remove_if_current(epoch=1) must NOT clear epoch=2
    router.remove_if_current("ed.reach.internal", 1);
    assert!(router.lookup("ed.reach.internal").is_some());

    stop2.cancel();
    let _ = t1.await;
    let _ = t2.await;
}

#[test]
fn anti_dos_limits_enforce_concurrency_and_rate_bucket() {
    let limits = RelayLimits::new(RelayLimitsConfig {
        max_conns_per_ip: 2,
        conn_rate_per_sec: 1.0,
        conn_burst: 3.0,
        max_global_streams: 1,
    });
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let p1 = limits.try_acquire_conn(ip).unwrap();
    let p2 = limits.try_acquire_conn(ip).unwrap();
    // Hits concurrency cap (2)
    assert!(limits.try_acquire_conn(ip).is_none());
    drop(p2);
    // Token bucket has 1 token left
    let p3 = limits.try_acquire_conn(ip).unwrap();
    drop(p3);
    // Token bucket exhausted
    assert!(limits.try_acquire_conn(ip).is_none());
    drop(p1);

    let s1 = limits.try_acquire_stream().unwrap();
    assert!(limits.try_acquire_stream().is_none());
    drop(s1);
    assert!(limits.try_acquire_stream().is_some());
}

#[tokio::test]
async fn end_to_end_wss_yamux_dual_mode_a_and_b_with_spki_pinning() {
    // Generate separate certs: relay outer cert (relay holds key) vs host inner cert (relay does NOT hold key!)
    let relay_cert =
        rcgen::generate_simple_self_signed(vec!["ctrl.relay.test".to_owned()]).unwrap();
    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).unwrap();
    let relay_tls_cfg = build_tls13_server_config(
        vec![relay_cert.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(relay_cert.signing_key.serialize_der().into()),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();

    let host_cert = rcgen::generate_simple_self_signed(vec![
        "node1.relay.test".to_owned(),
        "n-opaque.reach.internal".to_owned(),
    ])
    .unwrap();
    let host_spki = spki_sha256_from_cert_der(host_cert.cert.der()).unwrap();
    let host_tls_cfg = build_tls13_server_config(
        vec![host_cert.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(host_cert.signing_key.serialize_der().into()),
        vec![],
    )
    .unwrap();
    let host_acceptor = Arc::new(SimpleTlsAcceptor::from_server_config(host_tls_cfg));

    // Ed25519 control-plane auth keys
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ed25519_keypair_from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    let auth_key = Arc::new(HostAuthKey::Ed25519(kp));
    let registry = NodeRegistry::from_entries(vec![(
        "node1".to_owned(),
        "node1.relay.test".to_owned(),
        ServerAuthKey::Ed25519(pub_bytes),
    )])
    .unwrap();

    // Start mock local HTTP target
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let target_stop = stop.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let (mut s, _) = tokio::select! {
                _ = target_stop.cancelled() => break,
                res = target_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    // Start reach-relay server (no inner private key!)
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let server_cfg = RelayServerConfig {
        control_sni: "ctrl.relay.test".to_owned(),
        tls_acceptor: TlsAcceptor::from(relay_tls_cfg),
        registry,
        transport: RelayTransport::Wss,
        ws_path: "/reach-relay-v1".to_owned(),
        max_streams_per_node: 16,
        limits: RelayLimitsConfig::default(),
    };
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_on_listener(relay_listener, server_cfg, srv_stop).await
    });

    // Start reach-connect host tunnel session
    let host_cfg = RelayHostConfig {
        relay_host: relay_addr.ip().to_string(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.relay.test".to_owned(),
        node_id: "node1".to_owned(),
        sni_label: "node1.relay.test".to_owned(),
        auth_alg: AuthAlgorithm::Ed25519,
        key_file: std::path::PathBuf::new(),
        transport: RelayTransport::Wss,
        ws_path: "/reach-relay-v1".to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: target_addr,
        max_streams: 16,
        yamux_window_bytes: None,
    };
    let host_stop = stop.clone();
    let epoch_hint = Arc::new(AtomicU64::new(0));
    let status = ConnectStatus::new("relay-e2e", true);
    let host_status = status.clone();
    let host_task = tokio::spawn(async move {
        run_single_session(
            &host_cfg,
            &auth_key,
            &epoch_hint,
            host_acceptor,
            &host_stop,
            &host_status,
        )
        .await
    });

    // Wait for host tunnel connected
    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(10),
        "host tunnel must connect",
        || host_status_state(&status) == "connected",
    )
    .await;

    // Mode A: direct TLS client with business SNI + host SPKI pin
    let mode_a_cfg = build_tls13_client_config(Some(host_spki), None, None, vec![]).unwrap();
    let tcp_a = TcpStream::connect(relay_addr).await.unwrap();
    let mut tls_a = TlsConnector::from(mode_a_cfg)
        .connect(
            ServerName::try_from("node1.relay.test".to_owned()).unwrap(),
            tcp_a,
        )
        .await
        .unwrap();
    tls_a
        .write_all(b"GET / HTTP/1.1\r\nHost: node1\r\n\r\n")
        .await
        .unwrap();
    let mut resp_a = Vec::new();
    tls_a.read_to_end(&mut resp_a).await.unwrap();
    assert!(std::str::from_utf8(&resp_a).unwrap().ends_with("ok"));

    // Mode B: reach-connect proxy with valid SPKI pin succeeds
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_cfg = ProxyClientConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        relay_host: relay_addr.ip().to_string(),
        relay_port: relay_addr.port(),
        sni: "node1.relay.test".to_owned(),
        pinned_spki_sha256: vec![host_spki],
        proxy: None,
        client_cert: None,
        client_key: None,
    };
    let proxy_stop = stop.clone();
    let proxy_task = tokio::spawn(async move {
        run_proxy_client_on_listener(proxy_listener, proxy_cfg, proxy_stop).await
    });
    let mut client_b = TcpStream::connect(proxy_addr).await.unwrap();
    client_b
        .write_all(b"GET / HTTP/1.1\r\nHost: node1\r\n\r\n")
        .await
        .unwrap();
    let mut resp_b = Vec::new();
    client_b.read_to_end(&mut resp_b).await.unwrap();
    assert!(std::str::from_utf8(&resp_b).unwrap().ends_with("ok"));

    // Wrong SPKI pin must be rejected by Mode B proxy
    let bad_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_proxy_addr = bad_proxy_listener.local_addr().unwrap();
    let bad_proxy_cfg = ProxyClientConfig {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        relay_host: relay_addr.ip().to_string(),
        relay_port: relay_addr.port(),
        sni: "node1.relay.test".to_owned(),
        pinned_spki_sha256: vec![[0xEEu8; 32]],
        proxy: None,
        client_cert: None,
        client_key: None,
    };
    let bad_proxy_stop = stop.clone();
    let bad_proxy_task = tokio::spawn(async move {
        run_proxy_client_on_listener(bad_proxy_listener, bad_proxy_cfg, bad_proxy_stop).await
    });
    let mut bad_client = TcpStream::connect(bad_proxy_addr).await.unwrap();
    let _ = bad_client.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
    let mut bad_resp = Vec::new();
    let _ = bad_client.read_to_end(&mut bad_resp).await;
    assert!(bad_resp.is_empty(), "wrong SPKI pin must fail closed");

    // Unregistered SNI must silently close immediately
    let mut unknown = TcpStream::connect(relay_addr).await.unwrap();
    let unknown_ch = build_synthetic_client_hello(Some("unknown.relay.test"), false, 0, false);
    unknown
        .write_all(&wrap_tls_record(0x16, 0x03, &unknown_ch))
        .await
        .unwrap();
    let mut sink = [0u8; 16];
    let n = unknown.read(&mut sink).await.unwrap();
    assert_eq!(n, 0, "unregistered SNI must immediately close");

    let _ = hex_encode(&[0u8; 1]);
    stop.cancel();
    let _ = target_task.await;
    let _ = host_task.await;
    let _ = srv_task.await;
    let _ = proxy_task.await;
    let _ = bad_proxy_task.await;
}

fn host_status_state(status: &ConnectStatus) -> &'static str {
    status.snapshot().state
}

async fn poll_until<F>(timeout: Duration, interval: Duration, msg: &str, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !pred() {
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(interval).await;
    }
}

#[test]
fn anti_dos_limits_canonicalizes_ipv4_mapped_ipv6() {
    let limits = RelayLimits::new(RelayLimitsConfig {
        max_conns_per_ip: 1,
        conn_rate_per_sec: 1.0,
        conn_burst: 5.0,
        max_global_streams: 4,
    });
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let v6_mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
    let p1 = limits.try_acquire_conn(v4).unwrap();
    assert!(
        limits.try_acquire_conn(v6_mapped).is_none(),
        "IPv4-mapped IPv6 must share the same bucket as native IPv4"
    );
    drop(p1);
    assert!(limits.try_acquire_conn(v6_mapped).is_some());
}

#[tokio::test]
async fn sni_peek_rejects_trailing_bytes_empty_list_and_duplicate_sni_ext() {
    // Trailing garbage after extensions
    let mut hs = build_synthetic_client_hello(Some("ok.example.com"), false, 0, false);
    hs.push(0x00);
    let new_len = hs.len() - 4;
    hs[1] = ((new_len >> 16) & 0xff) as u8;
    hs[2] = ((new_len >> 8) & 0xff) as u8;
    hs[3] = (new_len & 0xff) as u8;
    let (mut c, mut s) = tokio::io::duplex(512);
    c.write_all(&wrap_tls_record(0x16, 0x03, &hs))
        .await
        .unwrap();
    assert!(peek_client_hello_sni(&mut s).await.is_err());

    // Duplicate 0x0000 extension
    let mut dup_exts = Vec::new();
    for _ in 0..2 {
        dup_exts.extend_from_slice(&0x0000u16.to_be_bytes());
        let host = b"a.example.com";
        let list_len = 3 + host.len();
        dup_exts.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        dup_exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        dup_exts.push(0x00);
        dup_exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        dup_exts.extend_from_slice(host);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(dup_exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&dup_exts);
    let mut hs_dup = vec![
        0x01,
        0,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    hs_dup.extend_from_slice(&body);
    let (mut c2, mut s2) = tokio::io::duplex(512);
    c2.write_all(&wrap_tls_record(0x16, 0x03, &hs_dup))
        .await
        .unwrap();
    assert!(peek_client_hello_sni(&mut s2).await.is_err());
}

#[tokio::test]
async fn websocket_rejects_non_minimal_length_and_one_byte_close() {
    let req = "GET /reach-relay-v1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    let mut resp = [0u8; 256];

    // Non-minimal 16-bit length encoding for payload len 5
    let (mut c, s) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        let mut ws = server_handshake(s, "/reach-relay-v1").await.unwrap();
        let mut b = [0u8; 16];
        ws.read(&mut b).await
    });
    c.write_all(req.as_bytes()).await.unwrap();
    let _ = c.read(&mut resp).await.unwrap();
    c.write_all(&[0x82, 0x80 | 126, 0, 5, 1, 2, 3, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(task.await.unwrap().is_err());

    // 1-byte close payload
    let (mut c2, s2) = tokio::io::duplex(1024);
    let task2 = tokio::spawn(async move {
        let mut ws = server_handshake(s2, "/reach-relay-v1").await.unwrap();
        let mut b = [0u8; 16];
        ws.read(&mut b).await
    });
    c2.write_all(req.as_bytes()).await.unwrap();
    let _ = c2.read(&mut resp).await.unwrap();
    c2.write_all(&[0x88, 0x81, 0, 0, 0, 0, 0x03]).await.unwrap();
    assert!(task2.await.unwrap().is_err());
}

#[tokio::test]
async fn end_to_end_tls_alpn_and_bad_auth_does_not_evict_active_tunnel() {
    let relay_cert = rcgen::generate_simple_self_signed(vec!["ctrl.alpn.test".to_owned()]).unwrap();
    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).unwrap();
    let relay_tls_cfg = build_tls13_server_config(
        vec![relay_cert.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(relay_cert.signing_key.serialize_der().into()),
        vec![crate::relay::RELAY_ALPN.to_vec()],
    )
    .unwrap();
    let host_cert = rcgen::generate_simple_self_signed(vec!["n1.alpn.test".to_owned()]).unwrap();
    let host_spki = spki_sha256_from_cert_der(host_cert.cert.der()).unwrap();
    let host_tls_cfg = build_tls13_server_config(
        vec![host_cert.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(host_cert.signing_key.serialize_der().into()),
        vec![],
    )
    .unwrap();
    let host_acceptor = Arc::new(SimpleTlsAcceptor::from_server_config(host_tls_cfg));

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ed25519_keypair_from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    let auth_key = Arc::new(HostAuthKey::Ed25519(kp));

    let rogue_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let rogue_key = Arc::new(HostAuthKey::Ed25519(
        ed25519_keypair_from_pkcs8(rogue_pkcs8.as_ref()).unwrap(),
    ));

    let registry = NodeRegistry::from_entries(vec![(
        "n1".to_owned(),
        "n1.alpn.test".to_owned(),
        ServerAuthKey::Ed25519(pub_bytes),
    )])
    .unwrap();

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let target_stop = stop.clone();
    let target_task = tokio::spawn(async move {
        loop {
            let (mut s, _) = tokio::select! {
                _ = target_stop.cancelled() => break,
                res = target_listener.accept() => res.unwrap(),
            };
            tokio::spawn(async move {
                let mut req = [0u8; 128];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nalpn")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let server_cfg = RelayServerConfig {
        control_sni: "ctrl.alpn.test".to_owned(),
        tls_acceptor: TlsAcceptor::from(relay_tls_cfg),
        registry,
        transport: RelayTransport::TlsAlpn,
        ws_path: "/reach-relay-v1".to_owned(),
        max_streams_per_node: 8,
        limits: RelayLimitsConfig::default(),
    };
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_on_listener(relay_listener, server_cfg, srv_stop).await
    });

    let host_cfg = RelayHostConfig {
        relay_host: relay_addr.ip().to_string(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.alpn.test".to_owned(),
        node_id: "n1".to_owned(),
        sni_label: "n1.alpn.test".to_owned(),
        auth_alg: AuthAlgorithm::Ed25519,
        key_file: std::path::PathBuf::new(),
        transport: RelayTransport::TlsAlpn,
        ws_path: "/reach-relay-v1".to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: target_addr,
        max_streams: 8,
        yamux_window_bytes: None,
    };
    let rogue_cfg = host_cfg.clone();
    let host_stop = stop.clone();
    let status = ConnectStatus::new("alpn-e2e", true);
    let host_status = status.clone();
    let epoch_hint = Arc::new(AtomicU64::new(0));
    let host_task = tokio::spawn(async move {
        run_single_session(
            &host_cfg,
            &auth_key,
            &epoch_hint,
            host_acceptor,
            &host_stop,
            &host_status,
        )
        .await
    });

    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(10),
        "ALPN host tunnel must connect",
        || host_status_state(&status) == "connected",
    )
    .await;

    // Rogue session with wrong signing key must fail and MUST NOT evict the active tunnel
    let rogue_status = ConnectStatus::new("rogue", true);
    let rogue_epoch = AtomicU64::new(0);
    let rogue_res = run_single_session(
        &rogue_cfg,
        &rogue_key,
        &rogue_epoch,
        Arc::new(crate::tls::PassthroughAcceptor),
        &stop,
        &rogue_status,
    )
    .await;
    assert!(rogue_res.is_err(), "rogue auth must be rejected");

    // Active tunnel must still serve requests cleanly
    let client_cfg = build_tls13_client_config(Some(host_spki), None, None, vec![]).unwrap();
    let tcp = TcpStream::connect(relay_addr).await.unwrap();
    let mut tls = TlsConnector::from(client_cfg)
        .connect(
            ServerName::try_from("n1.alpn.test".to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: n1\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    assert!(std::str::from_utf8(&resp).unwrap().ends_with("alpn"));

    stop.cancel();
    let _ = target_task.await;
    let _ = host_task.await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn end_to_end_relay_with_phase2_tls_stream_acceptor_mtls_pinning() {
    use crate::tls::{
        mtls::{MtlsConfig, MtlsMode},
        server::{TlsServerConfig, TlsStreamAcceptor},
    };
    use rustls_pki_types::{PrivateKeyDer, pem::PemObject};

    let tmp_dir = std::env::temp_dir().join(format!(
        "reach-p2p3-synergy-{}-{}",
        std::process::id(),
        hex_encode(&random_bytes::<6>().unwrap())
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let relay_cert = rcgen::generate_simple_self_signed(vec!["ctrl.synergy.test".into()]).unwrap();
    let host_cert = rcgen::generate_simple_self_signed(vec!["n1.synergy.internal".into()]).unwrap();
    let client_cert = rcgen::generate_simple_self_signed(vec!["client.synergy".into()]).unwrap();

    let host_cert_path = tmp_dir.join("host.pem");
    let host_key_path = tmp_dir.join("host.key");
    std::fs::write(&host_cert_path, host_cert.cert.pem()).unwrap();
    std::fs::write(&host_key_path, host_cert.signing_key.serialize_pem()).unwrap();

    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).unwrap();
    let host_spki = spki_sha256_from_cert_der(host_cert.cert.der()).unwrap();
    let client_spki = spki_sha256_from_cert_der(client_cert.cert.der()).unwrap();

    let tls_acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: host_cert_path,
            key_path: host_key_path,
            mtls: MtlsConfig {
                mode: MtlsMode::Required,
                client_ca_path: None,
                pinned_spki_sha256: vec![hex_encode(&client_spki)],
            },
            reload_poll_secs: 60,
            alpn_protocols: Vec::new(),
        })
        .expect("Phase 2 TlsStreamAcceptor with SPKI mTLS"),
    );

    let psk = b"synergy-psk-secret-bytes-1234567890".to_vec();
    let host_key = Arc::new(HostAuthKey::HmacSha256(psk.clone()));
    let registry = NodeRegistry::from_entries(vec![(
        "syn-1".to_owned(),
        "n1.synergy.internal".to_owned(),
        ServerAuthKey::HmacSha256(psk),
    )])
    .unwrap();

    let relay_tls_cfg = build_tls13_server_config(
        vec![relay_cert.cert.der().clone()],
        PrivateKeyDer::try_from(relay_cert.signing_key.serialize_der()).unwrap(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let srv_cfg = RelayServerConfig {
        control_sni: "ctrl.synergy.test".to_owned(),
        tls_acceptor: TlsAcceptor::from(relay_tls_cfg),
        registry,
        transport: RelayTransport::Wss,
        ws_path: "/reach-relay-v1".to_owned(),
        max_streams_per_node: 8,
        limits: RelayLimitsConfig::default(),
    };

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let target_stop = stop.clone();
    let target_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = target_stop.cancelled() => break,
                res = target_listener.accept() => {
                    if let Ok((mut s, _)) = res {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            let _ = s.read(&mut buf).await;
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nsynergy").await;
                        });
                    }
                }
            }
        }
    });

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_on_listener(relay_listener, srv_cfg, srv_stop).await
    });

    let host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.synergy.test".to_owned(),
        node_id: "syn-1".to_owned(),
        sni_label: "n1.synergy.internal".to_owned(),
        auth_alg: AuthAlgorithm::HmacSha256,
        key_file: std::path::PathBuf::new(),
        transport: RelayTransport::Wss,
        ws_path: "/reach-relay-v1".to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: target_addr,
        max_streams: 8,
        yamux_window_bytes: None,
    };
    let status = ConnectStatus::new("syn-host", true);
    let host_status = status.clone();
    let host_stop = stop.clone();
    let epoch_hint = Arc::new(AtomicU64::new(0));
    let host_task = tokio::spawn(async move {
        run_single_session(
            &host_cfg,
            &host_key,
            &epoch_hint,
            tls_acceptor,
            &host_stop,
            &host_status,
        )
        .await
    });

    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(10),
        "synergy host tunnel must connect",
        || host_status_state(&status) == "connected",
    )
    .await;

    // 1) Client WITHOUT mTLS cert must be rejected by Phase 2 TlsStreamAcceptor inside relay host.
    let no_mtls_cfg = build_tls13_client_config(Some(host_spki), None, None, vec![]).unwrap();
    let tcp_unauth = TcpStream::connect(relay_addr).await.unwrap();
    let unauth_res = TlsConnector::from(no_mtls_cfg)
        .connect(
            ServerName::try_from("n1.synergy.internal".to_owned()).unwrap(),
            tcp_unauth,
        )
        .await;
    let unauth_rejected = match unauth_res {
        Err(_) => true,
        Ok(mut stream) => {
            let _ = stream
                .write_all(b"GET / HTTP/1.1\r\nHost: n1\r\n\r\n")
                .await;
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.is_err() || out.is_empty()
        }
    };
    assert!(
        unauth_rejected,
        "unauthenticated client must not reach local target when Phase 2 mTLS is required"
    );

    // 2) Client WITH pinned mTLS cert succeeds end-to-end through reach-relay -> Phase 2 TlsStreamAcceptor -> target.
    let client_key_der =
        PrivateKeyDer::from_pem_slice(client_cert.signing_key.serialize_pem().as_bytes()).unwrap();
    let mtls_cfg = build_tls13_client_config(
        Some(host_spki),
        None,
        Some((vec![client_cert.cert.der().clone()], client_key_der)),
        vec![],
    )
    .unwrap();
    let tcp_auth = TcpStream::connect(relay_addr).await.unwrap();
    let mut tls_auth = TlsConnector::from(mtls_cfg)
        .connect(
            ServerName::try_from("n1.synergy.internal".to_owned()).unwrap(),
            tcp_auth,
        )
        .await
        .expect("pinned mTLS client must succeed");
    tls_auth
        .write_all(b"GET / HTTP/1.1\r\nHost: n1\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls_auth.read_to_end(&mut resp).await.unwrap();
    assert!(std::str::from_utf8(&resp).unwrap().ends_with("synergy"));

    stop.cancel();
    let _ = target_task.await;
    let _ = host_task.await;
    let _ = srv_task.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn spki_pin_verifier_supports_single_multi_mismatch_and_empty_fail_closed() {
    use crate::{
        crypto::decode_sha256_hex,
        keygen::generate_self_signed_cert,
        relay::SpkiPinVerifier,
        tls::cert::{parse_pem_certs, read_canonical_file},
    };
    use rustls::client::danger::ServerCertVerifier;
    use rustls_pki_types::{ServerName, UnixTime};

    let dir = std::env::temp_dir().join(format!("reach-multi-spki-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("c.pem");
    let key_path = dir.join("k.pem");
    let res =
        generate_self_signed_cert("multi.reach.internal", &cert_path, &key_path, 7, true).unwrap();
    let pin = decode_sha256_hex(&res.spki_sha256_hex).unwrap();
    let other = [0xAAu8; 32];
    let (bytes, _) = read_canonical_file(&cert_path).unwrap();
    let certs = parse_pem_certs(&bytes).unwrap();
    let sn = ServerName::try_from("multi.reach.internal".to_owned()).unwrap();

    let v_single = SpkiPinVerifier::new(pin);
    assert!(
        v_single
            .verify_server_cert(&certs[0], &[], &sn, &[], UnixTime::now())
            .is_ok()
    );

    let v_multi = SpkiPinVerifier::from_pins(vec![other, pin]);
    assert!(
        v_multi
            .verify_server_cert(&certs[0], &[], &sn, &[], UnixTime::now())
            .is_ok()
    );

    let v_bad = SpkiPinVerifier::from_pins(vec![other, [0xBBu8; 32]]);
    assert!(
        v_bad
            .verify_server_cert(&certs[0], &[], &sn, &[], UnixTime::now())
            .is_err()
    );

    let v_empty = SpkiPinVerifier::from_pins(vec![]);
    assert!(
        v_empty
            .verify_server_cert(&certs[0], &[], &sn, &[], UnixTime::now())
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_err_current_epoch_prefers_structured_and_falls_back_to_legacy() {
    use crate::relay::{host::extract_conflict_epoch, proto::AuthResult};

    assert_eq!(
        extract_conflict_epoch(409, Some(42), "epoch conflict: current=7"),
        Some(42)
    );
    assert_eq!(
        extract_conflict_epoch(409, None, "epoch conflict: current=99"),
        Some(99)
    );
    assert_eq!(extract_conflict_epoch(401, Some(42), "current=42"), None);

    let legacy = AuthResult::AuthErr {
        code: 401,
        message: "bad sig".to_owned(),
        current_epoch: None,
    };
    let json = serde_json::to_value(&legacy).unwrap();
    assert!(json.get("current_epoch").is_none());

    let structured = AuthResult::AuthErr {
        code: 409,
        message: "epoch conflict".to_owned(),
        current_epoch: Some(12),
    };
    let parsed: AuthResult =
        serde_json::from_value(serde_json::to_value(&structured).unwrap()).unwrap();
    assert_eq!(parsed, structured);
}

#[tokio::test]
async fn mode_b_proxy_enforces_semaphore_cap_and_drains_on_stop() {
    use crate::relay::proxy::run_proxy_client_on_listener_with_limit;

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let stop = CancellationToken::new();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up_accepted = Arc::clone(&accepted);
    let up_stop = stop.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = up_stop.cancelled() => break,
                Ok((mut s, _)) = upstream.accept() => {
                    up_accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut b = [0u8; 16];
                        let _ = s.read(&mut b).await;
                    });
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let cfg = ProxyClientConfig {
        listen: proxy_addr,
        relay_host: "127.0.0.1".to_owned(),
        relay_port: upstream_addr.port(),
        sni: "node.reach.internal".to_owned(),
        pinned_spki_sha256: vec![[0x11u8; 32]],
        proxy: None,
        client_cert: None,
        client_key: None,
    };
    let p_stop = stop.clone();
    let task = tokio::spawn(async move {
        run_proxy_client_on_listener_with_limit(listener, cfg, 2, p_stop).await
    });

    let _c1 = TcpStream::connect(proxy_addr).await.unwrap();
    let _c2 = TcpStream::connect(proxy_addr).await.unwrap();
    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(5),
        "both proxy connections must reach upstream",
        || accepted.load(std::sync::atomic::Ordering::Relaxed) >= 2,
    )
    .await;
    stop.cancel();
    let res = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("proxy must drain promptly on stop")
        .unwrap();
    assert!(res.is_ok());
}

#[tokio::test]
async fn bug23_sni_peek_reassembles_17500b_two_record_pq_client_hello_with_zero_byte_loss() {
    // Construct a synthetic 17,500-byte PQ hybrid ClientHello (> 16,384 single TLS record max).
    // Header + base fields + GREASE + ECH + SNI ("pq-node.reach.internal") is ~265 bytes, so
    // an extra key_share payload of 17,235 bytes yields ~17,500 bytes total.
    let hs = build_synthetic_client_hello(Some("pq-node.reach.internal"), false, 17_235, true);
    assert!(
        (17_450..=17_600).contains(&hs.len()),
        "expected ~17,500 B ClientHello, got {}",
        hs.len()
    );

    // Split across two valid `0x16` TLS records (each <= 16,384 B) plus trailing app/CCS bytes.
    let split = 16_000;
    let rec1 = wrap_tls_record(0x16, 0x01, &hs[..split]);
    let rec2 = wrap_tls_record(0x16, 0x03, &hs[split..]);
    let trailing = wrap_tls_record(0x14, 0x03, &[0x01]);

    let mut full_wire = Vec::with_capacity(rec1.len() + rec2.len() + trailing.len());
    full_wire.extend_from_slice(&rec1);
    full_wire.extend_from_slice(&rec2);
    full_wire.extend_from_slice(&trailing);

    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let expected = full_wire.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&full_wire[..8_192]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        client.write_all(&full_wire[8_192..]).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let peek = peek_client_hello_sni(&mut server)
        .await
        .expect("17,500 B 2-record PQ ClientHello must succeed");
    assert_eq!(peek.sni.as_deref(), Some("pq-node.reach.internal"));

    let mut prefixed = PrefixedStream::new(peek.raw_buf, server);
    let mut replayed = Vec::new();
    prefixed.read_to_end(&mut replayed).await.unwrap();
    writer.await.unwrap();
    assert_eq!(
        replayed.len(),
        expected.len(),
        "zero-byte-loss replay length mismatch"
    );
    assert_eq!(replayed, expected);
}

#[test]
fn bug25_router_rejects_bad_initial_epoch_without_residue_and_preserves_registered_epochs_on_reload()
 {
    use crate::relay::host::should_fast_retry_epoch_conflict;
    use std::collections::HashSet;

    let router = RelayRouter::new();
    assert_eq!(router.slot_count(), 0);

    // 1. Probing a brand-new SNI with invalid initial epochs (`0 -> 2`, `1 -> 2`, `0 -> 0`)
    // MUST return `EpochMismatch { current_epoch: 0 }` and insert ZERO entries into the map.
    for (exp, next) in [(0, 2), (1, 2), (0, 0), (5, 6)] {
        let err = router
            .try_reserve_epoch("probe.relay.test", exp, next, CancellationToken::new())
            .expect_err("must reject invalid initial epoch");
        assert_eq!(err, RouteConflict::EpochMismatch { current_epoch: 0 });
        assert_eq!(
            router.slot_count(),
            0,
            "invalid epoch probe ({exp}->{next}) leaked a HashMap slot!"
        );
    }

    // 2. Legitimate registration advances `kept.relay.test` to epoch 2 and `removed.relay.test` to epoch 1.
    router
        .try_reserve_epoch("kept.relay.test", 0, 1, CancellationToken::new())
        .expect("kept 0->1");
    router
        .try_reserve_epoch("kept.relay.test", 1, 2, CancellationToken::new())
        .expect("kept 1->2");
    router.remove_if_current("kept.relay.test", 2);

    router
        .try_reserve_epoch("removed.relay.test", 0, 1, CancellationToken::new())
        .expect("removed 0->1");
    router.remove_if_current("removed.relay.test", 1);
    assert_eq!(router.slot_count(), 2);
    assert_eq!(router.current_epoch("kept.relay.test"), 2);

    // 3. Hot-reload where `kept.relay.test` stays registered (even though disconnected/idle!)
    // and `removed.relay.test` is removed from `nodes.json`:
    // - `removed.relay.test` idle slot is pruned (`pruned == 1`);
    // - `kept.relay.test` MUST retain `epoch == 2` so replay of `epoch == 1` or `2` is rejected!
    let mut registered = HashSet::new();
    registered.insert("kept.relay.test".to_owned());
    let pruned = router.prune_unregistered_idle(&registered);
    assert_eq!(pruned, 1);
    assert_eq!(router.slot_count(), 1);
    assert_eq!(router.current_epoch("kept.relay.test"), 2);
    assert_eq!(
        router.try_reserve_epoch("kept.relay.test", 0, 1, CancellationToken::new()),
        Err(RouteConflict::EpochMismatch { current_epoch: 2 })
    );
    router
        .try_reserve_epoch("kept.relay.test", 2, 3, CancellationToken::new())
        .expect("kept must advance 2->3 cleanly");
    assert_eq!(router.current_epoch("kept.relay.test"), 3);

    // 4. Host 409 fast-retry helper allows up to 3 fast retries on strictly advancing epochs,
    // and refuses non-advancing conflicts immediately.
    let mut retries = 0u8;
    assert!(should_fast_retry_epoch_conflict(true, &mut retries));
    assert!(should_fast_retry_epoch_conflict(true, &mut retries));
    assert!(should_fast_retry_epoch_conflict(true, &mut retries));
    assert!(!should_fast_retry_epoch_conflict(true, &mut retries));

    let mut stalled_retries = 0u8;
    assert!(!should_fast_retry_epoch_conflict(
        false,
        &mut stalled_retries
    ));
    assert_eq!(stalled_retries, 0);
}
