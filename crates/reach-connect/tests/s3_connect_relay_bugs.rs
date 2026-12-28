//! Session S3 end-to-end integration & security regression tests for `reach-connect` & `reach-relay`:
//! - `BUG-23`: Multi-record (>16 KiB) PQ hybrid `ClientHello` SNI extraction & zero-byte-loss blind L4 replay
//! - `BUG-24`: WebSocket mid-fragment EOF (`UnexpectedEof`) and `OP_CLOSE` interleaving (`InvalidData`)
//! - `BUG-25`: Invalid initial epoch map-pollution defense, registered-node monotonic `epoch` preservation
//!   across `nodes.json` hot-reload, host multi-step fast retry, 8-IP slow pre-SNI starvation defense,
//!   and strict PKCS#8 v2 Ed25519 public-key consistency check with v1 fallback.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rcgen::generate_simple_self_signed;
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls_pki_types::{PrivateKeyDer, ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use reach_connect::{
    crypto::{
        ed25519_keypair_from_pkcs8, ed25519_sign, ed25519_validate_public_key, ed25519_verify,
        hex_encode, random_bytes,
    },
    relay::{
        RELAY_ALPN, RelayTransport, SimpleTlsAcceptor, build_tls13_client_config,
        build_tls13_server_config,
        host::{RelayHostConfig, run_relay_host, run_single_session},
        proto::{
            AuthAlgorithm, AuthResult, ChallengeFrame, HostAuthKey, ServerAuthKey,
            build_auth_frame, read_frame, write_frame,
        },
        server::{
            HotReloadRelayParams, RelayServerConfig,
            auth::NodeRegistry,
            limits::{DEFAULT_MAX_PRE_SNI_PER_IP, RelayLimits, RelayLimitsConfig},
            reload::ReloadableRegistry,
            router::{RelayRouter, RouteConflict},
            run_relay_server_on_listener, run_relay_server_with_reloader,
            sni::{PrefixedStream, peek_client_hello_sni},
        },
        ws::{DEFAULT_WS_PATH, client_handshake, server_handshake},
    },
    status::ConnectStatus,
    tls::{
        PassthroughAcceptor,
        mtls::{MtlsConfig, MtlsMode},
        server::{TlsServerConfig, TlsStreamAcceptor},
        spki_sha256_from_cert_der,
    },
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl std::ops::Deref for TempDirGuard {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_temp_dir(tag: &str) -> TempDirGuard {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_suffix = hex_encode(&random_bytes::<4>().expect("csprng"));
    let dir = std::env::temp_dir().join(format!(
        "reach-s3-connect-{tag}-{}-{seq}-{rand_suffix}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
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

fn wrap_tls_record(content_type: u8, minor_ver: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 16_384);
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.push(0x03);
    rec.push(minor_ver);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

/// Build a valid TLS 1.3 `ClientHello` handshake message (`0x01 || uint24_len || body`)
/// with a large synthetic PQ hybrid `key_share` extension before `server_name` (`0x0000`)
/// so the `server_name` extension crosses into the second TLS record (> 16,384 B).
fn build_large_pq_client_hello(sni: &str, key_share_len: usize) -> Vec<u8> {
    let mut exts = Vec::with_capacity(key_share_len + 128);
    // GREASE extension (0x1a1a)
    exts.extend_from_slice(&0x1a1au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    // Large PQ key_share extension (0x0033) placed BEFORE SNI so SNI lands in record #2
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(key_share_len as u16).to_be_bytes());
    for i in 0..key_share_len {
        exts.push((i % 251) as u8);
    }

    // Standard `server_name` extension (`0x0000`)
    let host_bytes = sni.as_bytes();
    let list_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name type
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x55u8; 32]); // random
    body.push(32); // legacy_session_id len
    body.extend_from_slice(&[0xAAu8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression_methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01); // HandshakeType::client_hello
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn encode_masked_client_ws_frame(fin_and_opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(fin_and_opcode);
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else {
        assert!(payload.len() <= u16::MAX as usize);
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

#[tokio::test]
async fn bug23_e2e_blind_l4_relay_forwards_17500b_two_record_pq_client_hello_zero_byte_loss() {
    let hs = build_large_pq_client_hello("pq-e2e.reach.internal", 17_380);
    assert!(
        (17_480..=17_600).contains(&hs.len()),
        "expected ~17,500 B PQ ClientHello, got {}",
        hs.len()
    );

    let split_at = 16_100;
    let rec1 = wrap_tls_record(0x16, 0x01, &hs[..split_at]);
    let rec2 = wrap_tls_record(0x16, 0x03, &hs[split_at..]);
    let app_tail = b"POST_HANDSHAKE_OPAQUE_STREAM_BYTES";

    let mut wire = Vec::with_capacity(rec1.len() + rec2.len() + app_tail.len());
    wire.extend_from_slice(&rec1);
    wire.extend_from_slice(&rec2);
    wire.extend_from_slice(app_tail);

    // 1. Direct unit check on `peek_client_hello_sni` + `PrefixedStream`
    {
        let (mut c, mut s) = tokio::io::duplex(64 * 1024);
        let wire_clone = wire.clone();
        tokio::spawn(async move {
            c.write_all(&wire_clone).await.expect("write wire");
            c.shutdown().await.expect("shutdown");
        });
        let peek = peek_client_hello_sni(&mut s)
            .await
            .expect("2-record 17.5KB PQ ClientHello SNI peek must succeed");
        assert_eq!(peek.sni.as_deref(), Some("pq-e2e.reach.internal"));
        let mut prefixed = PrefixedStream::new(peek.raw_buf, s);
        let mut replayed = Vec::new();
        prefixed.read_to_end(&mut replayed).await.expect("replay");
        assert_eq!(replayed, wire);
    }

    // 2. Full live blind-L4 relay forwarding check: client -> reach-relay -> yamux -> host -> target
    let relay_cert =
        generate_simple_self_signed(vec!["ctrl.pq.test".to_owned()]).expect("relay cert");
    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).expect("spki");
    let relay_tls_cfg = build_tls13_server_config(
        vec![relay_cert.cert.der().clone()],
        PrivateKeyDer::Pkcs8(relay_cert.signing_key.serialize_der().into()),
        vec![RELAY_ALPN.to_vec()],
    )
    .expect("relay tls");

    let psk = b"0123456789abcdef0123456789abcdef".to_vec();
    let registry = NodeRegistry::from_entries(vec![(
        "pq-node".to_owned(),
        "pq-e2e.reach.internal".to_owned(),
        ServerAuthKey::HmacSha256(psk.clone()),
    )])
    .expect("registry");

    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let expected_len = wire.len();
    let target_capture = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.expect("accept target");
        let mut received = vec![0u8; expected_len];
        sock.read_exact(&mut received)
            .await
            .expect("target must receive exact multi-record PQ ClientHello + tail");
        sock.write_all(b"PQ_BLIND_L4_ACK")
            .await
            .expect("target write ack");
        sock.shutdown().await.expect("target shutdown");
        received
    });

    let stop = CancellationToken::new();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let srv_cfg = RelayServerConfig {
        control_sni: "ctrl.pq.test".to_owned(),
        tls_acceptor: TlsAcceptor::from(relay_tls_cfg),
        registry,
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        max_streams_per_node: 8,
        limits: RelayLimitsConfig::default(),
    };
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_on_listener(relay_listener, srv_cfg, srv_stop).await
    });

    let host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.pq.test".to_owned(),
        node_id: "pq-node".to_owned(),
        sni_label: "pq-e2e.reach.internal".to_owned(),
        auth_alg: AuthAlgorithm::HmacSha256,
        key_file: PathBuf::new(),
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: target_addr,
        max_streams: 8,
        yamux_window_bytes: None,
    };
    let host_key = Arc::new(HostAuthKey::HmacSha256(psk));
    let status = ConnectStatus::new("pq-host", true);
    let host_status = status.clone();
    let host_stop = stop.clone();
    let epoch_hint = Arc::new(AtomicU64::new(0));
    let host_task = tokio::spawn(async move {
        // PassthroughAcceptor lets us inspect the exact raw L4 bytes delivered to the host target.
        run_single_session(
            &host_cfg,
            &host_key,
            &epoch_hint,
            Arc::new(PassthroughAcceptor),
            &host_stop,
            &host_status,
        )
        .await
    });

    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(10),
        "pq host tunnel must connect",
        || status.snapshot().state == "connected",
    )
    .await;

    let mut client = TcpStream::connect(relay_addr).await.expect("connect relay");
    client.write_all(&rec1).await.expect("write rec1");
    tokio::time::sleep(Duration::from_millis(10)).await;
    client.write_all(&rec2).await.expect("write rec2");
    client.write_all(app_tail).await.expect("write tail");

    let mut ack = Vec::new();
    client.read_to_end(&mut ack).await.expect("read ack");
    assert_eq!(ack, b"PQ_BLIND_L4_ACK");

    let captured = target_capture.await.expect("join capture");
    assert_eq!(captured, wire, "blind L4 relay lost or mutated PQ bytes");

    stop.cancel();
    let _ = host_task.await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn bug24_ws_stream_truncation_mid_fragment_and_close_interleaving_fail_closed() {
    let upgrade_req = concat!(
        "GET /reach-relay-v1 HTTP/1.1\r\n",
        "Host: relay.example.com\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n\r\n"
    );

    // Subcase A: `OP_BINARY` with `FIN=0` followed by transport EOF -> `UnexpectedEof` (never `Ok(0)`).
    {
        let (mut raw_client, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut ws = server_handshake(server_io, DEFAULT_WS_PATH)
                .await
                .expect("server handshake");
            let mut first = [0u8; 4];
            ws.read_exact(&mut first)
                .await
                .expect("read first fragment");
            assert_eq!(&first, b"frag");
            let mut next = [0u8; 16];
            ws.read(&mut next).await
        });

        raw_client
            .write_all(upgrade_req.as_bytes())
            .await
            .expect("write upgrade");
        let mut resp_buf = [0u8; 256];
        let _ = raw_client.read(&mut resp_buf).await.expect("read 101");

        // FIN=0, opcode=2 (binary), masked payload "frag", then abrupt EOF without final FIN=1 frame.
        let frag1 = encode_masked_client_ws_frame(0x02, [0x12, 0x34, 0x56, 0x78], b"frag");
        raw_client.write_all(&frag1).await.expect("write frag1");
        raw_client.shutdown().await.expect("eof");
        drop(raw_client);

        let err = server_task
            .await
            .expect("join")
            .expect_err("EOF mid-fragmented binary message must NOT return clean Ok(0)");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    // Subcase B: Partial frame header bytes left in `raw` followed by transport EOF -> `UnexpectedEof`.
    {
        let (mut raw_client, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut ws = server_handshake(server_io, DEFAULT_WS_PATH)
                .await
                .expect("server handshake");
            let mut buf = [0u8; 16];
            ws.read(&mut buf).await
        });

        raw_client
            .write_all(upgrade_req.as_bytes())
            .await
            .expect("write upgrade");
        let mut resp_buf = [0u8; 256];
        let _ = raw_client.read(&mut resp_buf).await.expect("read 101");

        // Only 1 byte of a WebSocket frame header before EOF.
        raw_client.write_all(&[0x82]).await.expect("partial header");
        raw_client.shutdown().await.expect("eof");
        drop(raw_client);

        let err = server_task
            .await
            .expect("join")
            .expect_err("EOF with partial frame header must return UnexpectedEof");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    // Subcase C: `OP_BINARY` (`FIN=0`) followed by `OP_CLOSE` (`FIN=1, opcode=0x8`) -> `InvalidData`
    // AND `OP_CLOSE` must NOT refresh `keepalive` liveness.
    {
        let (mut raw_client, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut ws = server_handshake(server_io, DEFAULT_WS_PATH)
                .await
                .expect("server handshake");
            let ka = ws.keepalive();
            let mut first = [0u8; 4];
            ws.read_exact(&mut first)
                .await
                .expect("read first fragment");
            assert_eq!(&first, b"part");

            // Age the keepalive timestamp slightly so any unwanted `mark_alive()` on OP_CLOSE is detectable.
            tokio::time::sleep(Duration::from_millis(45)).await;
            let idle_before_close = ka.idle_duration();
            assert!(idle_before_close >= Duration::from_millis(35));

            let mut next = [0u8; 16];
            let res = ws.read(&mut next).await;
            let idle_after_close = ka.idle_duration();
            // Flush/shutdown so RFC 6455 close reply queued on mid-fragment close is echoed.
            let _ = ws.shutdown().await;
            (res, idle_before_close, idle_after_close)
        });

        raw_client
            .write_all(upgrade_req.as_bytes())
            .await
            .expect("write upgrade");
        let mut resp_buf = [0u8; 256];
        let _ = raw_client.read(&mut resp_buf).await.expect("read 101");

        let frag1 = encode_masked_client_ws_frame(0x02, [1, 2, 3, 4], b"part");
        raw_client.write_all(&frag1).await.expect("write frag1");

        // Wait briefly so server ages keepalive before sending OP_CLOSE (status 1000 = 0x03, 0xe8).
        tokio::time::sleep(Duration::from_millis(60)).await;
        let close_frame = encode_masked_client_ws_frame(0x88, [5, 6, 7, 8], &[0x03, 0xe8]);
        raw_client
            .write_all(&close_frame)
            .await
            .expect("write close");

        let mut echoed = [0u8; 16];
        let echoed_n = raw_client
            .read(&mut echoed)
            .await
            .expect("read echoed close frame");
        assert!(
            echoed_n >= 4 && echoed[0] == 0x88 && echoed[1] == 0x02 && echoed[2..4] == [0x03, 0xe8],
            "server must echo unmasked OP_CLOSE(1000) frame even when failing closed mid-fragment: {:?}",
            &echoed[..echoed_n]
        );

        let (res, idle_before, idle_after) = server_task.await.expect("join");
        let err = res.expect_err("OP_CLOSE mid-fragment must fail with InvalidData");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            idle_after >= idle_before,
            "OP_CLOSE must NOT call keepalive.mark_alive() (before={idle_before:?}, after={idle_after:?})"
        );
    }

    // Sanity check: normal full-duplex `client_handshake` <-> `server_handshake` clean close returns `Ok(0)`.
    {
        let (c_io, s_io) = tokio::io::duplex(4096);
        let s_task = tokio::spawn(async move {
            let mut ws = server_handshake(s_io, DEFAULT_WS_PATH).await.expect("srv");
            let mut msg = [0u8; 5];
            ws.read_exact(&mut msg).await.expect("msg");
            assert_eq!(&msg, b"hello");
            let mut eof = [0u8; 8];
            ws.read(&mut eof).await.expect("clean close Ok(0)")
        });
        let mut c_ws = client_handshake(c_io, "relay.example.com", DEFAULT_WS_PATH)
            .await
            .expect("cli");
        c_ws.write_all(b"hello").await.expect("write");
        c_ws.shutdown().await.expect("close");
        assert_eq!(s_task.await.expect("join"), 0);
    }
}

#[tokio::test]
async fn bug25_hot_reload_preserves_registered_node_monotonic_epoch_and_prunes_removed_node() {
    let dir = unique_temp_dir("hot-reload-epoch");
    let relay_cert =
        generate_simple_self_signed(vec!["ctrl.reload.test".to_owned()]).expect("relay cert");
    let relay_cert_path = dir.join("relay.pem");
    let relay_key_path = dir.join("relay.key");
    std::fs::write(&relay_cert_path, relay_cert.cert.pem()).expect("write cert");
    std::fs::write(&relay_key_path, relay_cert.signing_key.serialize_pem()).expect("write key");
    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).expect("spki");

    let keep_psk = b"keep-node-secret-key-0123456789ab";
    let drop_psk = b"drop-node-secret-key-0123456789ab";
    let keep_key_path = dir.join("keep.psk");
    let drop_key_path = dir.join("drop.psk");
    std::fs::write(&keep_key_path, keep_psk).expect("write keep psk");
    std::fs::write(&drop_key_path, drop_psk).expect("write drop psk");

    let nodes_path = dir.join("nodes.json");
    std::fs::write(
        &nodes_path,
        serde_json::json!({
            "nodes": [
                {
                    "node_id": "node-keep",
                    "sni_label": "keep.reload.test",
                    "auth": "hmac-sha256",
                    "key_file": "keep.psk"
                },
                {
                    "node_id": "node-drop",
                    "sni_label": "drop.reload.test",
                    "auth": "hmac-sha256",
                    "key_file": "drop.psk"
                }
            ]
        })
        .to_string(),
    )
    .expect("write nodes.json");

    let reload_req_path = dir.join("relay.reload.req");
    let tls_acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: relay_cert_path,
            key_path: relay_key_path,
            mtls: MtlsConfig {
                mode: MtlsMode::Off,
                client_ca_path: None,
                pinned_spki_sha256: Vec::new(),
            },
            reload_poll_secs: 60,
            alpn_protocols: vec![RELAY_ALPN.to_vec()],
        })
        .expect("tls acceptor"),
    );
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_path).expect("load registry"));

    // Also attach a direct unit assertion on `RelayRouter` bound to `ReloadableRegistry`
    // AND test the live `run_relay_server_with_reloader` server end-to-end.
    let stop = CancellationToken::new();
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let srv_registry = Arc::clone(&registry);
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_with_reloader(
            relay_listener,
            HotReloadRelayParams {
                control_sni: "ctrl.reload.test".to_owned(),
                tls_acceptor,
                registry: srv_registry,
                transport: RelayTransport::TlsAlpn,
                ws_path: DEFAULT_WS_PATH.to_owned(),
                max_streams_per_node: 8,
                yamux_window_bytes: None,
                limits: RelayLimits::new(RelayLimitsConfig::default()),
                reload_poll_interval: Duration::from_millis(50),
                reload_req_file: Some(reload_req_path.clone()),
            },
            srv_stop,
        )
        .await
    });

    let keep_auth_key = Arc::new(HostAuthKey::HmacSha256(keep_psk.to_vec()));
    let drop_auth_key = Arc::new(HostAuthKey::HmacSha256(drop_psk.to_vec()));

    let base_host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.reload.test".to_owned(),
        node_id: "node-keep".to_owned(),
        sni_label: "keep.reload.test".to_owned(),
        auth_alg: AuthAlgorithm::HmacSha256,
        key_file: keep_key_path.clone(),
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: SocketAddr::from(([127, 0, 0, 1], 9)),
        max_streams: 8,
        yamux_window_bytes: None,
    };

    // Connect & disconnect `node-keep` twice so its server-side monotonic epoch reaches 2,
    // then leave it disconnected (idle) during `nodes.json` hot-reload!
    let keep_epoch_hint = AtomicU64::new(0);
    for expected_ep in 1..=2u64 {
        let sess_stop = CancellationToken::new();
        let sess_status = ConnectStatus::new("keep", true);
        let cfg = base_host_cfg.clone();
        let key = Arc::clone(&keep_auth_key);
        let st_clone = sess_status.clone();
        let stop_clone = sess_stop.clone();
        let hint = AtomicU64::new(keep_epoch_hint.load(Ordering::Acquire));
        let h = tokio::spawn(async move {
            let res = run_single_session(
                &cfg,
                &key,
                &hint,
                Arc::new(PassthroughAcceptor),
                &stop_clone,
                &st_clone,
            )
            .await;
            (res, hint.load(Ordering::Acquire))
        });
        poll_until(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "node-keep session must connect",
            || sess_status.snapshot().state == "connected",
        )
        .await;
        sess_stop.cancel();
        let (_, new_ep) = h.await.expect("join keep session");
        assert_eq!(new_ep, expected_ep);
        keep_epoch_hint.store(new_ep, Ordering::Release);
    }

    // Connect & disconnect `node-drop` once (`epoch = 1`), then leave it idle.
    {
        let mut drop_cfg = base_host_cfg.clone();
        drop_cfg.node_id = "node-drop".to_owned();
        drop_cfg.sni_label = "drop.reload.test".to_owned();
        drop_cfg.key_file = drop_key_path.clone();
        let sess_stop = CancellationToken::new();
        let sess_status = ConnectStatus::new("drop", true);
        let st_clone = sess_status.clone();
        let stop_clone = sess_stop.clone();
        let key = Arc::clone(&drop_auth_key);
        let h = tokio::spawn(async move {
            let hint = AtomicU64::new(0);
            run_single_session(
                &drop_cfg,
                &key,
                &hint,
                Arc::new(PassthroughAcceptor),
                &stop_clone,
                &st_clone,
            )
            .await
        });
        poll_until(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "node-drop session must connect",
            || sess_status.snapshot().state == "connected",
        )
        .await;
        sess_stop.cancel();
        let _ = h.await;
    }

    // Give server a brief moment to process disconnect cleanup before rewriting `nodes.json`.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Hot-reload `nodes.json`: remove `node-drop`, keep `node-keep` (currently disconnected at epoch=2!).
    std::fs::write(
        &nodes_path,
        serde_json::json!({
            "nodes": [
                {
                    "node_id": "node-keep",
                    "sni_label": "keep.reload.test",
                    "auth": "hmac-sha256",
                    "key_file": "keep.psk"
                }
            ]
        })
        .to_string(),
    )
    .expect("rewrite nodes.json");
    std::fs::write(dir.join("relay.reload.req"), b"1").expect("write reload req");

    poll_until(
        Duration::from_secs(5),
        Duration::from_millis(15),
        "ReloadableRegistry must drop removed node-drop",
        || !registry.snapshot().contains_sni("drop.reload.test"),
    )
    .await;

    // CRITICAL SECURITY CHECK: Replaying `next_epoch = 1` for `node-keep` MUST be rejected with `409`
    // (`current_epoch = Some(2)`), proving hot-reload NEVER wiped `node-keep`'s monotonic epoch!
    {
        let client_tls =
            build_tls13_client_config(Some(relay_spki), None, None, vec![RELAY_ALPN.to_vec()])
                .expect("client tls");
        let tcp = TcpStream::connect(relay_addr).await.expect("connect");
        let mut tls = TlsConnector::from(client_tls)
            .connect(
                ServerName::try_from("ctrl.reload.test".to_owned()).expect("sni"),
                tcp,
            )
            .await
            .expect("tls connect");
        let challenge: ChallengeFrame = read_frame(&mut tls).await.expect("read challenge");
        let sn: [u8; 32] = reach_connect::crypto::hex_decode_fixed(&challenge.server_nonce)
            .expect("decode server nonce");
        let cn = random_bytes::<32>().expect("client nonce");
        let replay_frame = build_auth_frame(
            "ctrl.reload.test",
            "node-keep",
            "keep.reload.test",
            1, // stale epoch replay attempt!
            &sn,
            &cn,
            &keep_auth_key,
        )
        .expect("build auth frame");
        write_frame(&mut tls, &replay_frame)
            .await
            .expect("write auth");
        let res: AuthResult = read_frame(&mut tls).await.expect("read auth result");
        assert_eq!(
            res,
            AuthResult::AuthErr {
                code: 409,
                message: "epoch conflict: current=2".to_owned(),
                current_epoch: Some(2),
            },
            "registered idle node epoch must remain 2 across nodes.json hot-reload!"
        );
    }

    // Furthermore, `run_relay_host` starting cold (`epoch_hint = 0`) must fast-retry immediately
    // on `409 (current=2)` without 1s exponential backoff and connect at `epoch = 3` in < 400ms!
    let host_started = Instant::now();
    let sup_stop = CancellationToken::new();
    let sup_status = ConnectStatus::new("keep-sup", true);
    let sup_cfg = base_host_cfg.clone();
    let sup_st_clone = sup_status.clone();
    let sup_stop_clone = sup_stop.clone();
    let sup_task = tokio::spawn(async move {
        run_relay_host(
            sup_cfg,
            Arc::new(PassthroughAcceptor),
            sup_stop_clone,
            sup_st_clone,
        )
        .await
    });
    poll_until(
        Duration::from_secs(3),
        Duration::from_millis(5),
        "run_relay_host must fast-retry epoch conflict and connect",
        || sup_status.snapshot().state == "connected",
    )
    .await;
    assert_eq!(
        sup_status.snapshot().attempts,
        2,
        "expected exactly 2 attempts (1st 409 conflict -> immediate 2nd connected)"
    );
    assert!(
        host_started.elapsed() < Duration::from_millis(980),
        "fast retry should avoid >=1000ms jittered backoff sleep, took {:?}",
        host_started.elapsed()
    );

    sup_stop.cancel();
    let _ = sup_task.await;
    stop.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn bug25_eight_slow_handshake_ips_cannot_starve_ninth_legitimate_ip_e2e() {
    // 1. Cross-platform deterministic RelayRouter + RelayLimits check:
    let router = RelayRouter::new();
    assert_eq!(
        router.try_reserve_epoch("unseen.relay.test", 0, 2, CancellationToken::new()),
        Err(RouteConflict::EpochMismatch { current_epoch: 0 })
    );
    assert_eq!(
        router.slot_count(),
        0,
        "failed initial epoch reservation must not insert an orphan slot"
    );

    let limits = RelayLimits::new(RelayLimitsConfig::default());
    let mut attacker_permits = Vec::new();
    for i in 1..=8u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        for _ in 0..32 {
            if let Some(p) = limits.try_acquire_pre_sni_for_ip(ip) {
                attacker_permits.push(p);
            }
        }
    }
    assert_eq!(attacker_permits.len(), 8 * DEFAULT_MAX_PRE_SNI_PER_IP);
    let ninth_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    assert!(
        limits.try_acquire_pre_sni_for_ip(ninth_ip).is_some(),
        "9th legitimate IP must acquire pre-SNI permit while 8 slow IPs saturate their per-IP caps"
    );
    drop(attacker_permits);

    // 2. End-to-end live TCP multi-IP slow-handshake starvation test when `127.0.0.2..=127.0.0.10`
    // loopback aliases are routable on the host OS (standard on Linux `127.0.0.0/8`).
    let can_bind_multi_loopback = TcpSocket::new_v4()
        .and_then(|sock| sock.bind(SocketAddr::from(([127, 0, 0, 2], 0))))
        .is_ok();
    if !can_bind_multi_loopback {
        return;
    }

    let dir = unique_temp_dir("pre-sni-dos");
    let relay_cert =
        generate_simple_self_signed(vec!["ctrl.dos.test".to_owned()]).expect("relay cert");
    let host_cert = generate_simple_self_signed(vec!["n1.dos.test".to_owned()]).expect("host cert");
    let relay_spki = spki_sha256_from_cert_der(relay_cert.cert.der()).expect("relay spki");
    let host_spki = spki_sha256_from_cert_der(host_cert.cert.der()).expect("host spki");

    let relay_cert_path = dir.join("relay.pem");
    let relay_key_path = dir.join("relay.key");
    std::fs::write(&relay_cert_path, relay_cert.cert.pem()).expect("cert");
    std::fs::write(&relay_key_path, relay_cert.signing_key.serialize_pem()).expect("key");

    let psk = b"dos-test-secret-psk-0123456789ab";
    std::fs::write(dir.join("n1.psk"), psk).expect("psk");
    let nodes_path = dir.join("nodes.json");
    std::fs::write(
        &nodes_path,
        serde_json::json!({
            "nodes": [{
                "node_id": "n1",
                "sni_label": "n1.dos.test",
                "auth": "hmac-sha256",
                "key_file": "n1.psk"
            }]
        })
        .to_string(),
    )
    .expect("nodes.json");

    let host_tls_cfg = build_tls13_server_config(
        vec![host_cert.cert.der().clone()],
        PrivateKeyDer::Pkcs8(host_cert.signing_key.serialize_der().into()),
        vec![],
    )
    .expect("host tls");
    let host_acceptor = Arc::new(SimpleTlsAcceptor::from_server_config(host_tls_cfg));

    let target_listener = TcpListener::bind("127.0.0.1:0").await.expect("target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let stop = CancellationToken::new();
    let target_stop = stop.clone();
    let target_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = target_stop.cancelled() => break,
                Ok((mut s, _)) = target_listener.accept() => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalive").await;
                        let _ = s.shutdown().await;
                    });
                }
            }
        }
    });

    // Bind on `127.0.0.0/8` wildcard (`0.0.0.0:0` or `127.0.0.1:0`? Note: `127.0.0.1` accepts
    // connections from any `127.0.0.x` source IP on Linux!).
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.expect("relay bind");
    let relay_addr = relay_listener.local_addr().expect("relay addr");
    let tls_acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig {
            cert_path: relay_cert_path,
            key_path: relay_key_path,
            mtls: MtlsConfig {
                mode: MtlsMode::Off,
                client_ca_path: None,
                pinned_spki_sha256: Vec::new(),
            },
            reload_poll_secs: 60,
            alpn_protocols: vec![RELAY_ALPN.to_vec()],
        })
        .expect("relay acceptor"),
    );
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_path).expect("registry"));
    let shared_limits = RelayLimits::new(RelayLimitsConfig::default());
    let srv_limits = shared_limits.clone();
    let srv_stop = stop.clone();
    let srv_task = tokio::spawn(async move {
        run_relay_server_with_reloader(
            relay_listener,
            HotReloadRelayParams {
                control_sni: "ctrl.dos.test".to_owned(),
                tls_acceptor,
                registry,
                transport: RelayTransport::TlsAlpn,
                ws_path: DEFAULT_WS_PATH.to_owned(),
                max_streams_per_node: 16,
                yamux_window_bytes: None,
                limits: srv_limits,
                reload_poll_interval: Duration::from_secs(60),
                reload_req_file: None,
            },
            srv_stop,
        )
        .await
    });

    let host_cfg = RelayHostConfig {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: relay_addr.port(),
        control_sni: "ctrl.dos.test".to_owned(),
        node_id: "n1".to_owned(),
        sni_label: "n1.dos.test".to_owned(),
        auth_alg: AuthAlgorithm::HmacSha256,
        key_file: dir.join("n1.psk"),
        transport: RelayTransport::TlsAlpn,
        ws_path: DEFAULT_WS_PATH.to_owned(),
        relay_spki_sha256: vec![relay_spki],
        relay_ca_cert: None,
        proxy: None,
        target: target_addr,
        max_streams: 16,
        yamux_window_bytes: None,
    };
    let host_key = Arc::new(HostAuthKey::HmacSha256(psk.to_vec()));
    let status = ConnectStatus::new("dos-host", true);
    let host_status = status.clone();
    let host_stop = stop.clone();
    let epoch_hint = AtomicU64::new(0);
    let host_task = tokio::spawn(async move {
        run_single_session(
            &host_cfg,
            &host_key,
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
        "dos host must connect",
        || status.snapshot().state == "connected",
    )
    .await;

    // 8 attacker source IPs (`127.0.0.2..=127.0.0.9`) each open 32 TCP connections (256 total!)
    // and send only 1 byte (`0x16`) to stall inside `peek_client_hello_sni`.
    let mut stalled_sockets = Vec::with_capacity(256);
    for octet in 2..=9u8 {
        for _ in 0..32 {
            let sock = TcpSocket::new_v4().expect("v4 socket");
            sock.bind(SocketAddr::from(([127, 0, 0, octet], 0)))
                .expect("bind attacker ip");
            if let Ok(mut stream) = sock.connect(relay_addr).await {
                let _ = stream.write_all(&[0x16]).await;
                stalled_sockets.push(stream);
            }
        }
    }

    // Deterministically wait until all 8 attacker IPs have saturated their per-IP pre-SNI caps on the server.
    poll_until(
        Duration::from_secs(3),
        Duration::from_millis(5),
        "all 8 attacker IPs must saturate their server-side per-IP pre-SNI sub-quota",
        || {
            (2..=9u8).all(|octet| {
                shared_limits
                    .try_acquire_pre_sni_for_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet)))
                    .is_none()
            })
        },
    )
    .await;

    // 9th legitimate IP (`127.0.0.10`) connects and completes full end-to-end TLS 1.3 HTTP forwarding
    // immediately (well under SNI_PEEK_TIMEOUT = 5s)!
    let legit_sock = TcpSocket::new_v4().expect("legit socket");
    legit_sock
        .bind(SocketAddr::from(([127, 0, 0, 10], 0)))
        .expect("bind legit ip");
    let legit_tcp = legit_sock
        .connect(relay_addr)
        .await
        .expect("connect legit ip");
    let client_tls_cfg =
        build_tls13_client_config(Some(host_spki), None, None, vec![]).expect("client tls");
    let mut legit_tls = tokio::time::timeout(
        Duration::from_secs(2),
        TlsConnector::from(client_tls_cfg).connect(
            ServerName::try_from("n1.dos.test".to_owned()).expect("sni"),
            legit_tcp,
        ),
    )
    .await
    .expect("9th IP must NOT block waiting for stalled attacker SNI timeouts!")
    .expect("9th IP TLS handshake must succeed");

    legit_tls
        .write_all(b"GET / HTTP/1.1\r\nHost: n1\r\n\r\n")
        .await
        .expect("write http");
    let mut resp = Vec::new();
    legit_tls.read_to_end(&mut resp).await.expect("read http");
    assert!(std::str::from_utf8(&resp).expect("utf8").ends_with("alive"));

    drop(stalled_sockets);
    stop.cancel();
    let _ = target_task.await;
    let _ = host_task.await;
    let _ = srv_task.await;
}

#[test]
fn bug25_ed25519_pkcs8_strict_v2_public_key_consistency_and_v1_fallback() {
    let rng = SystemRandom::new();
    let pkcs8_v2 = Ed25519KeyPair::generate_pkcs8(&rng).expect("gen pkcs8 v2");
    let kp_v2 = ed25519_keypair_from_pkcs8(pkcs8_v2.as_ref()).expect("valid v2 must load");
    let sig = ed25519_sign(&kp_v2, b"s3-connect-audit");
    assert!(ed25519_verify(
        kp_v2.public_key().as_ref(),
        b"s3-connect-audit",
        &sig
    ));

    // Tamper with the embedded public key in PKCS#8 v2: `from_pkcs8` MUST reject without falling back!
    let mut corrupted_v2 = pkcs8_v2.as_ref().to_vec();
    let last_idx = corrupted_v2.len() - 1;
    corrupted_v2[last_idx] ^= 0xff;
    assert!(
        ed25519_keypair_from_pkcs8(&corrupted_v2).is_err(),
        "PKCS#8 v2 with mismatched public key must be rejected"
    );

    // Valid RFC 8410 PKCS#8 v1 (48-byte ASN.1 DER without public key field) falls back cleanly.
    let mut pkcs8_v1 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8_v1.extend_from_slice(&[0x7Au8; 32]);
    let kp_v1 = ed25519_keypair_from_pkcs8(&pkcs8_v1).expect("valid PKCS#8 v1 must fall back");
    let sig_v1 = ed25519_sign(&kp_v1, b"v1-fallback");
    assert!(ed25519_verify(
        kp_v1.public_key().as_ref(),
        b"v1-fallback",
        &sig_v1
    ));

    // Small-order identity point `[1, 0, ..., 0]` must be rejected.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(ed25519_validate_public_key(&identity).is_err());
}
