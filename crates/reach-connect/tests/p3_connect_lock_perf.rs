//! PR-C (`feat/perf-p3-connect-relay-locks`) equivalence, concurrency stress,
//! poison-recovery, and micro-benchmark verification suite:
//! - `LOCK-03`: 16-shard cache-line-aligned `RelayLimits` concurrency stress + `active_totals == (0, 0)`
//! - `LOCK-04`: 16-shard `RelayRouter` concurrent lookup + per-shard `reconcile_registered_nodes`
//! - `LOCK-07`: `sync_util` poison recovery + lock-free disk I/O hot-reload (`ReloadableRegistry`, `CertStore`, `TlsStreamAcceptor`)
//! - `PERF-03`: `HttpConnectDialer` `peek` + exact consume (`0` tunnel payload over-read, trickle & 16 KiB boundary)
//! - `PERF-09`: `WsStream` direct-tail `poll_read`, `1 KiB` batched CSPRNG mask pool (unique masks across >2 refills), 64 KiB `forward`
//! - `PERF-13`: `consume_reload_request_file` lightweight `symlink_metadata` pre-check

use rcgen::generate_simple_self_signed;
use reach_connect::{
    crypto::{hex_encode, random_bytes},
    dialer::{Dialer, OutboundDialer, ProxyConfig},
    forward::copy_bidirectional_with_cancel,
    relay::{
        mux::spawn_mux_server,
        server::{
            limits::{RelayLimits, RelayLimitsConfig},
            reload::{ReloadableRegistry, consume_reload_request_file},
            router::{RelayRouter, RouteConflict},
        },
        ws::{DEFAULT_WS_PATH, client_handshake, server_handshake},
    },
    sync_util::{lock_or_recover, rwlock_read_or_recover, rwlock_write_or_recover},
    tls::server::{TlsServerConfig, TlsStreamAcceptor},
};
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc, Barrier, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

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
        "reach-p3-connect-{tag}-{}-{seq}-{rand_suffix}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    TempDirGuard(dir)
}

#[test]
fn lock03_sharded_limits_16_thread_stress_and_canonical_ip_equivalence() {
    // 1. Canonicalization across IPv4-mapped IPv6 and IPv6 /64 prefixes routes to identical shard & bucket.
    let eq_limits = RelayLimits::new(RelayLimitsConfig {
        max_conns_per_ip: 1,
        conn_rate_per_sec: 100.0,
        conn_burst: 10.0,
        max_global_streams: 16,
    })
    .with_max_pre_sni_per_ip(1);

    let v4: IpAddr = "198.51.100.42".parse().expect("v4");
    let v4_mapped: IpAddr = "::ffff:198.51.100.42".parse().expect("v4 mapped");
    let c1 = eq_limits.try_acquire_conn(v4).expect("v4 acquire");
    assert!(
        eq_limits.try_acquire_conn(v4_mapped).is_none(),
        "IPv4-mapped IPv6 must route to the same shard & bucket"
    );
    let s1 = eq_limits
        .try_acquire_pre_sni_for_ip(v4_mapped)
        .expect("pre_sni mapped");
    assert!(
        eq_limits.try_acquire_pre_sni_for_ip(v4).is_none(),
        "per-IP pre-SNI cap must apply across canonical IPv4-mapped IPv6"
    );
    drop(c1);
    drop(s1);
    assert_eq!(eq_limits.active_totals(), (0, 0));

    let v6_a: IpAddr = "2001:db8:cafe:1234::1".parse().expect("v6_a");
    let v6_b: IpAddr = "2001:db8:cafe:1234:9999:8888:7777:6666"
        .parse()
        .expect("v6_b");
    let c6 = eq_limits.try_acquire_conn(v6_a).expect("v6_a acquire");
    assert!(
        eq_limits.try_acquire_conn(v6_b).is_none(),
        "same /64 IPv6 prefix must share shard & bucket"
    );
    drop(c6);
    assert_eq!(eq_limits.active_totals(), (0, 0));

    // 2. 16-thread x 3,000 concurrency stress test (48,000 conn + 48,000 pre-SNI permits, mixed drop orders).
    let limits = RelayLimits::new(RelayLimitsConfig {
        max_conns_per_ip: 64,
        conn_rate_per_sec: 100_000.0,
        conn_burst: 100_000.0,
        max_global_streams: 8192,
    })
    .with_max_pre_sni_handshakes(4096)
    .with_max_pre_sni_per_ip(64);

    let barrier = Arc::new(Barrier::new(16));
    let t0 = Instant::now();
    let mut handles = Vec::new();
    for tid in 0..16u32 {
        let lim = limits.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..3_000u32 {
                let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 | (tid << 16) | (i & 0xFF)));
                let c = lim.try_acquire_conn(ip).expect("conn permit");
                let s = lim.try_acquire_pre_sni_for_ip(ip).expect("pre-sni permit");
                if (i & 1) == 0 {
                    drop(c);
                    drop(s);
                } else {
                    drop(s);
                    drop(c);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("join limits worker");
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[PR-C bench] limits_16t_48k: {elapsed_ms:.2} ms");
    assert_eq!(
        limits.active_totals(),
        (0, 0),
        "all 16 shards must return exact active_conns == 0 and active_pre_sni == 0"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock04_sharded_router_16_thread_concurrency_and_monotonic_epoch_reconcile() {
    let router = RelayRouter::new();
    let mut registered = HashSet::new();
    let mut keep_alive_peers = Vec::new();
    let mux_stop = CancellationToken::new();

    for idx in 0..64usize {
        let sni = format!("node-{idx:03}.relay.test");
        registered.insert(sni.clone());
        let (a, b) = tokio::io::duplex(4096);
        keep_alive_peers.push(a);
        let (mux, _jh) = spawn_mux_server(b, 4, mux_stop.clone());
        router
            .try_register(&sni, 0, 1, mux, CancellationToken::new())
            .expect("register active");
    }

    // 16 disconnected-but-registered nodes at epoch 3 (must keep epoch == 3 across reconciliations!).
    for idx in 0..16usize {
        let sni = format!("idle-reg-{idx:03}.relay.test");
        registered.insert(sni.clone());
        for ep in 1..=3u64 {
            router
                .try_reserve_epoch(&sni, ep - 1, ep, CancellationToken::new())
                .expect("advance epoch");
            router.remove_if_current(&sni, ep);
        }
        assert_eq!(router.current_epoch(&sni), 3);
    }

    // 16 unregistered idle nodes (must be pruned cleanly on first reconciliation).
    for idx in 0..16usize {
        let sni = format!("unreg-old-{idx:03}.relay.test");
        router
            .try_reserve_epoch(&sni, 0, 1, CancellationToken::new())
            .expect("reserve unreg");
        router.remove_if_current(&sni, 1);
    }
    assert_eq!(router.slot_count(), 96);

    let reg_arc = Arc::new(registered);
    let barrier = Arc::new(Barrier::new(16));
    let t0 = Instant::now();
    let mut handles = Vec::new();
    for tid in 0..16usize {
        let r = router.clone();
        let reg = Arc::clone(&reg_arc);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            for i in 0..4_000usize {
                let sni = format!("node-{:03}.relay.test", (tid * 7 + i) & 63);
                assert!(r.lookup(&sni).is_some());
                if tid % 4 == 0 && i % 64 == 0 {
                    let _ = r.reconcile_registered_nodes(&reg);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("join router worker");
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[PR-C bench] router_16t_64k: {elapsed_ms:.2} ms");

    assert_eq!(
        router.slot_count(),
        80,
        "16 unregistered idle slots pruned while 64 active + 16 registered-idle preserved"
    );
    for idx in 0..16usize {
        let sni = format!("idle-reg-{idx:03}.relay.test");
        assert_eq!(router.current_epoch(&sni), 3);
        assert_eq!(
            router.try_reserve_epoch(&sni, 0, 1, CancellationToken::new()),
            Err(RouteConflict::EpochMismatch { current_epoch: 3 })
        );
        router
            .try_reserve_epoch(&sni, 3, 4, CancellationToken::new())
            .expect("monotonic epoch 3 -> 4 must succeed");
    }

    mux_stop.cancel();
    drop(keep_alive_peers);
}

#[test]
fn lock07_poison_recovery_and_lock_free_disk_io_hot_reload() {
    // 1. Verify sync_util clears poison on Mutex and RwLock.
    let mu = Arc::new(Mutex::new(10usize));
    let mu_c = Arc::clone(&mu);
    let _ = std::thread::spawn(move || {
        let mut g = mu_c.lock().unwrap();
        *g = 42;
        panic!("poison mutex");
    })
    .join();
    assert!(mu.is_poisoned());
    assert_eq!(*lock_or_recover(&mu), 42);
    assert!(!mu.is_poisoned(), "lock_or_recover must clear poison");

    let rw = Arc::new(RwLock::new(7usize));
    let rw_c = Arc::clone(&rw);
    let _ = std::thread::spawn(move || {
        let mut g = rw_c.write().unwrap();
        *g = 99;
        panic!("poison rwlock");
    })
    .join();
    assert!(rw.is_poisoned());
    assert_eq!(*rwlock_read_or_recover(&rw), 99);
    assert!(
        !rw.is_poisoned(),
        "rwlock_read_or_recover must clear poison"
    );
    *rwlock_write_or_recover(&rw) = 100;
    assert_eq!(*rwlock_read_or_recover(&rw), 100);

    // 2. Concurrent hot-reload of TlsStreamAcceptor and ReloadableRegistry while readers hammer snapshots.
    let dir = unique_temp_dir("lock07");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let psk1_path = dir.join("n1.psk");
    let psk2_path = dir.join("n2.psk");
    let nodes_path = dir.join("nodes.json");

    let ck1 = generate_simple_self_signed(vec!["relay.test".into()]).expect("gen cert 1");
    std::fs::write(&cert_path, ck1.cert.pem()).expect("write cert 1");
    std::fs::write(&key_path, ck1.signing_key.serialize_pem()).expect("write key 1");
    std::fs::write(&psk1_path, b"0123456789abcdef0123456789abcdef").expect("write psk1");
    std::fs::write(&psk2_path, b"fedcba9876543210fedcba9876543210").expect("write psk2");
    std::fs::write(
        &nodes_path,
        serde_json::json!({
            "nodes": [{
                "node_id": "n1",
                "sni_label": "n1.relay.test",
                "auth": "hmac-sha256",
                "key_file": "n1.psk"
            }]
        })
        .to_string(),
    )
    .expect("write nodes 1");

    let acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&cert_path, &key_path)).expect("tls"));
    let registry = Arc::new(ReloadableRegistry::load_file(&nodes_path).expect("registry"));
    let router = RelayRouter::new();
    registry.bind_router(router);

    let start_barrier = Arc::new(Barrier::new(5));
    let done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let acc = Arc::clone(&acceptor);
        let reg = Arc::clone(&registry);
        let b = Arc::clone(&start_barrier);
        let d = Arc::clone(&done);
        readers.push(std::thread::spawn(move || {
            b.wait();
            let mut reads = 0usize;
            loop {
                let _a = acc.current_acceptor();
                let s = reg.snapshot();
                assert!(s.contains_sni("n1.relay.test"));
                reads += 1;
                if d.load(Ordering::Acquire) {
                    break;
                }
            }
            reads
        }));
    }
    start_barrier.wait();

    let ck2 = generate_simple_self_signed(vec!["relay.test".into()]).expect("gen cert 2");
    std::fs::write(&cert_path, ck2.cert.pem()).expect("write cert 2");
    std::fs::write(&key_path, ck2.signing_key.serialize_pem()).expect("write key 2");
    assert!(acceptor.reload_if_changed().expect("reload tls changed"));
    assert!(!acceptor.reload_if_changed().expect("reload tls unchanged"));

    std::fs::write(
        &nodes_path,
        serde_json::json!({
            "nodes": [
                {
                    "node_id": "n1",
                    "sni_label": "n1.relay.test",
                    "auth": "hmac-sha256",
                    "key_file": "n1.psk"
                },
                {
                    "node_id": "n2",
                    "sni_label": "n2.relay.test",
                    "auth": "hmac-sha256",
                    "key_file": "n2.psk"
                }
            ]
        })
        .to_string(),
    )
    .expect("write nodes 2");
    assert!(registry.reload_if_changed().expect("reload nodes changed"));
    assert!(registry.snapshot().contains_sni("n2.relay.test"));

    done.store(true, Ordering::Release);
    for r in readers {
        assert!(r.join().expect("reader join") > 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf03_http_connect_peek_zero_overread_trickle_and_header_cap() {
    // 1. 100x loopback benchmark with ~4 KiB corporate proxy headers + Basic auth + immediate SSH banner.
    let mut hdr_4k =
        String::from("HTTP/1.1 200 Connection Established\r\nProxy-Agent: ReachBenchProxy/1.0\r\n");
    for h_idx in 0..48usize {
        hdr_4k.push_str(&format!(
            "X-Proxy-Diagnostic-{h_idx:02}: edge-node-hkg-0123456789abcdef0123456789abcdef\r\n"
        ));
    }
    hdr_4k.push_str("\r\nSSH-2.0-OpenSSH_9.9_TUNNEL_PAYLOAD\r\n");
    let resp_bytes = Arc::new(hdr_4k.into_bytes());

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().expect("local addr");
    let srv_resp = Arc::clone(&resp_bytes);
    let proxy_srv = tokio::spawn(async move {
        for i in 0..100 {
            let (mut sock, _) = proxy_listener.accept().await.expect("accept");
            let _ = sock.set_nodelay(true);
            let mut req_buf = [0u8; 512];
            let n = sock.read(&mut req_buf).await.expect("read req");
            if i == 0 {
                let req_str = std::str::from_utf8(&req_buf[..n]).expect("utf8 req");
                // "benchuser:benchpass123" -> "YmVuY2h1c2VyOmJlbmNocGFzczEyMw=="
                assert!(
                    req_str.contains(
                        "Proxy-Authorization: Basic YmVuY2h1c2VyOmJlbmNocGFzczEyMw==\r\n"
                    ),
                    "unexpected Basic auth header: {req_str}"
                );
            }
            sock.write_all(&srv_resp).await.expect("write resp");
        }
    });
    let dialer = Dialer::from_proxy(Some(
        ProxyConfig::parse(&format!("http://benchuser:benchpass123@{proxy_addr}")).expect("proxy"),
    ));
    let t0 = Instant::now();
    for _ in 0..100 {
        let mut s = dialer.dial("target.example.test", 22).await.expect("dial");
        let mut banner = [0u8; 36];
        s.read_exact(&mut banner).await.expect("exact banner");
        assert_eq!(
            &banner, b"SSH-2.0-OpenSSH_9.9_TUNNEL_PAYLOAD\r\n",
            "zero bytes of tunnel payload may be over-read during CONNECT header parsing"
        );
    }
    proxy_srv.await.expect("proxy join");
    let peek_100_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Direct apples-to-apples comparison against legacy 1-byte `read_u8()` loop on the exact same 100x ~4 KiB headers:
    let legacy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind legacy");
    let legacy_addr = legacy_listener.local_addr().expect("legacy addr");
    let srv_resp2 = Arc::clone(&resp_bytes);
    let legacy_srv = tokio::spawn(async move {
        for _ in 0..100 {
            let (mut sock, _) = legacy_listener.accept().await.expect("accept");
            let _ = sock.set_nodelay(true);
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await.expect("read req");
            sock.write_all(&srv_resp2).await.expect("write resp");
        }
    });
    let t_leg = Instant::now();
    for _ in 0..100 {
        let mut s = tokio::net::TcpStream::connect(legacy_addr)
            .await
            .expect("conn");
        let _ = s.set_nodelay(true);
        s.write_all(
            b"CONNECT target.example.test:22 HTTP/1.1\r\nHost: target.example.test:22\r\n\r\n",
        )
        .await
        .expect("write");
        let mut hbuf = Vec::with_capacity(256);
        while !hbuf.ends_with(b"\r\n\r\n") {
            hbuf.push(s.read_u8().await.expect("u8"));
        }
        let mut banner = [0u8; 36];
        s.read_exact(&mut banner).await.expect("banner");
        assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.9_TUNNEL_PAYLOAD\r\n");
    }
    legacy_srv.await.expect("legacy join");
    let legacy_100_ms = t_leg.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[PR-C bench] http_connect_4k_100: legacy_read_u8={legacy_100_ms:.2} ms -> peek={peek_100_ms:.2} ms"
    );

    // 2. Boundary-split trickle (`\r\n\r` in packet 1, `\nFIRST_TUNNEL_BYTE` after 15 ms in packet 2).
    let trickle_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind trickle");
    let trickle_addr = trickle_listener.local_addr().expect("addr");
    let trickle_srv = tokio::spawn(async move {
        let (mut sock, _) = trickle_listener.accept().await.expect("accept");
        let _ = sock.set_nodelay(true);
        let mut req = [0u8; 256];
        let _ = sock.read(&mut req).await.expect("read");
        sock.write_all(b"HTTP/1.1 200 OK\r\nX-Split: 1\r\n\r")
            .await
            .expect("part 1");
        tokio::time::sleep(Duration::from_millis(15)).await;
        sock.write_all(b"\nEXACT_PAYLOAD_START")
            .await
            .expect("part 2");
    });
    let trickle_dialer = Dialer::from_proxy(Some(
        ProxyConfig::parse(&format!("http://{trickle_addr}")).expect("proxy"),
    ));
    let mut ts = trickle_dialer
        .dial("split.example.test", 443)
        .await
        .expect("trickle dial");
    let mut payload = [0u8; 19];
    ts.read_exact(&mut payload).await.expect("read payload");
    assert_eq!(&payload, b"EXACT_PAYLOAD_START");
    trickle_srv.await.expect("trickle join");

    // 3. Exact 16,384-byte header cap: 16,384 B ending with `\r\n\r\n` succeeds; 16,384 B without `\r\n\r\n` fails immediately (even if peer keeps socket open).
    let cap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind cap");
    let cap_addr = cap_listener.local_addr().expect("cap addr");
    let cap_srv = tokio::spawn(async move {
        // Case A: exact 16,384-byte valid header + 4-byte tunnel payload
        let (mut s1, _) = cap_listener.accept().await.expect("accept 1");
        let mut r1 = [0u8; 256];
        let _ = s1.read(&mut r1).await.expect("read 1");
        let prefix = b"HTTP/1.1 200 OK\r\nX-Pad: ";
        let pad_len = 16_384 - prefix.len() - 4;
        let mut exact_hdr = Vec::with_capacity(16_388);
        exact_hdr.extend_from_slice(prefix);
        exact_hdr.resize(prefix.len() + pad_len, b'a');
        exact_hdr.extend_from_slice(b"\r\n\r\nPING");
        s1.write_all(&exact_hdr).await.expect("write exact 16384");

        // Case B: 16,384 bytes WITHOUT \r\n\r\n, holding socket open afterwards
        let (mut s2, _) = cap_listener.accept().await.expect("accept 2");
        let mut r2 = [0u8; 256];
        let _ = s2.read(&mut r2).await.expect("read 2");
        let mut over_hdr = Vec::with_capacity(16_384);
        over_hdr.extend_from_slice(prefix);
        over_hdr.resize(16_384, b'b');
        s2.write_all(&over_hdr).await.expect("write 16384 no crlf");
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let cap_dialer = Dialer::from_proxy(Some(
        ProxyConfig::parse(&format!("http://{cap_addr}")).expect("cap proxy"),
    ));
    let mut ok_stream = cap_dialer
        .dial("cap.example.test", 443)
        .await
        .expect("exact 16384B header must succeed");
    let mut ping = [0u8; 4];
    ok_stream.read_exact(&mut ping).await.expect("read PING");
    assert_eq!(&ping, b"PING");

    let err_res = tokio::time::timeout(
        Duration::from_millis(400),
        cap_dialer.dial("cap.example.test", 443),
    )
    .await
    .expect("oversized 16384B header without terminator must fail immediately without hanging");
    assert!(err_res.is_err());
    cap_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf09_ws_direct_tail_read_batched_csprng_masks_and_64k_forward() {
    // 1. Verify across 600 client frames (> 2 full 256-frame CSPRNG pool refills) that every frame
    // carries the RFC 6455 mask bit and distinct non-repeating 4-byte CSPRNG masks.
    let (c_wire, mut s_wire) = tokio::io::duplex(256 * 1024);
    let hs_srv = tokio::spawn(async move {
        let mut req = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s_wire.read(&mut tmp).await.expect("hs read");
            req.extend_from_slice(&tmp[..n]);
        }
        let req_str = std::str::from_utf8(&req).expect("utf8");
        let key_line = req_str
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
            .expect("key header");
        let key = key_line.split_once(':').expect("colon").1.trim();
        let accept = reach_connect::crypto::websocket_accept_key(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s_wire.write_all(resp.as_bytes()).await.expect("hs write");
        s_wire
    });
    let mut c_ws = client_handshake(c_wire, "mask.test", DEFAULT_WS_PATH)
        .await
        .expect("client hs");
    let mut raw_peer = hs_srv.await.expect("srv hs");

    let mask_writer = tokio::spawn(async move {
        for i in 0..600u16 {
            c_ws.write_all(&i.to_be_bytes()).await.expect("write 2B");
            c_ws.flush().await.expect("flush 2B");
        }
    });
    let mut raw_frames = vec![0u8; 600 * 8];
    raw_peer
        .read_exact(&mut raw_frames)
        .await
        .expect("read 600 raw frames");
    mask_writer.await.expect("writer join");

    let mut unique_masks = HashSet::with_capacity(600);
    for idx in 0..600usize {
        let f = &raw_frames[idx * 8..(idx + 1) * 8];
        assert_eq!(f[0], 0x82, "FIN | OP_BINARY");
        assert_eq!(f[1], 0x82, "MASK bit set | len=2");
        let mask = [f[2], f[3], f[4], f[5]];
        unique_masks.insert(mask);
        let unmasked = [f[6] ^ mask[0], f[7] ^ mask[1]];
        assert_eq!(u16::from_be_bytes(unmasked), idx as u16);
    }
    assert!(
        unique_masks.len() >= 595,
        "CSPRNG mask pool must generate fresh masks across >256-frame refill boundaries (unique={})",
        unique_masks.len()
    );

    // 2. Benchmark: 5,000 small masked frames + 8 MiB bulk transfer through 64 KiB forwarder.
    let (c1, s1) = tokio::io::duplex(256 * 1024);
    let (cw, sw) = tokio::join!(
        client_handshake(c1, "relay.test", DEFAULT_WS_PATH),
        server_handshake(s1, DEFAULT_WS_PATH),
    );
    let mut client_ws = cw.expect("cws");
    let mut server_ws = sw.expect("sws");
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        let frame = [0x5Au8; 64];
        for _ in 0..5_000 {
            client_ws.write_all(&frame).await.expect("write 64");
            client_ws.flush().await.expect("flush 64");
        }
        let bulk = vec![0xA5u8; 8 * 1024 * 1024];
        client_ws.write_all(&bulk).await.expect("write bulk");
        client_ws.flush().await.expect("flush bulk");
        client_ws.shutdown().await.expect("shutdown");
    });
    let (mut sink_a, mut sink_b) = tokio::io::duplex(256 * 1024);
    let stop = CancellationToken::new();
    let stop_c = stop.clone();
    let fwd = tokio::spawn(async move {
        copy_bidirectional_with_cancel(&mut server_ws, &mut sink_a, &stop_c).await
    });
    let total_expected = 5_000 * 64 + 8 * 1024 * 1024;
    let expected_5a = [0x5Au8; 65_536];
    let expected_a5 = [0xA5u8; 65_536];
    let split_at = 5_000 * 64;
    let mut got = 0usize;
    let mut rbuf = vec![0u8; 65_536];
    while got < total_expected {
        let n = sink_b.read(&mut rbuf).await.expect("read sink");
        assert!(n > 0);
        let end = got + n;
        if end <= split_at {
            assert_eq!(&rbuf[..n], &expected_5a[..n]);
        } else if got >= split_at {
            assert_eq!(&rbuf[..n], &expected_a5[..n]);
        } else {
            let k = split_at - got;
            assert_eq!(&rbuf[..k], &expected_5a[..k]);
            assert_eq!(&rbuf[k..n], &expected_a5[..n - k]);
        }
        got = end;
    }
    drop(sink_b);
    writer.await.expect("writer join");
    let _ = fwd.await.expect("fwd join");
    eprintln!(
        "[PR-C bench] ws_5k_frames_plus_8mib_fwd: {:.2} ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

#[test]
fn perf13_consume_reload_request_file_fast_absent_and_removes_existing() {
    let dir = unique_temp_dir("perf13");
    let req_path = dir.join("relay.reload.req");

    let t0 = Instant::now();
    for _ in 0..10_000 {
        assert!(!consume_reload_request_file(&req_path));
    }
    eprintln!(
        "[PR-C bench] reload_req_absent_10k: {:.2} ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );

    std::fs::write(&req_path, b"reload").expect("write marker");
    assert!(consume_reload_request_file(&req_path));
    assert!(!req_path.exists());
    assert!(!consume_reload_request_file(&req_path));
}
