//! End-to-end and adversarial tests for Phase 2 (`tls-direct`).

use crate::{
    crypto::hex_encode,
    status::ConnectStatus,
    tls::{
        StreamAcceptor, box_stream,
        cert::{CertReloadOutcome, CertStore, retry_delay_for_failure},
        listener::{TlsListenerConfig, bind_dual_stack_listener, serve_tls_listener},
        mtls::{MtlsConfig, MtlsMode, build_client_verifier},
        ring_crypto_provider,
        server::{TlsServerConfig, TlsStreamAcceptor, build_rustls_server_config},
        spki_sha256_from_cert_der,
    },
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-tls-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct GeneratedCert {
    cert_pem: String,
    key_pem: String,
    cert_der: CertificateDer<'static>,
    spki_sha256: [u8; 32],
}

fn generate_ca(cn: &str) -> (CertificateParams, KeyPair, GeneratedCert) {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = KeyPair::generate().expect("ca key");
    let cert = params.self_signed(&key).expect("self-sign ca");
    let cert_der = cert.der().clone();
    let spki_sha256 = spki_sha256_from_cert_der(&cert_der).expect("ca spki");
    let generated = GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der,
        spki_sha256,
    };
    (params, key, generated)
}

fn generate_signed_leaf(
    sans: &[&str],
    eku: ExtendedKeyUsagePurpose,
    ca_params: &CertificateParams,
    ca_key: &KeyPair,
) -> GeneratedCert {
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .expect("leaf params");
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().expect("leaf key");
    let issuer = Issuer::from_params(ca_params, ca_key);
    let cert = params.signed_by(&key, &issuer).expect("sign leaf");
    let cert_der = cert.der().clone();
    let spki_sha256 = spki_sha256_from_cert_der(&cert_der).expect("leaf spki");
    GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        cert_der,
        spki_sha256,
    }
}

fn write_cert_pair(
    dir: &Path,
    cert_name: &str,
    key_name: &str,
    cert: &GeneratedCert,
) -> (PathBuf, PathBuf) {
    let cert_path = dir.join(cert_name);
    let key_path = dir.join(key_name);
    std::fs::write(&cert_path, &cert.cert_pem).expect("write cert pem");
    std::fs::write(&key_path, &cert.key_pem).expect("write key pem");
    (cert_path, key_path)
}

fn build_client_config(
    server_ca: &GeneratedCert,
    client_identity: Option<&GeneratedCert>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(server_ca.cert_der.clone())
        .expect("add server root");
    let builder = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_protocol_versions(versions)
        .expect("client versions")
        .with_root_certificates(roots);
    let cfg = match client_identity {
        Some(id) => {
            let key = PrivateKeyDer::from_pem_slice(id.key_pem.as_bytes()).expect("client key");
            builder
                .with_client_auth_cert(vec![id.cert_der.clone()], key)
                .expect("client auth cert")
        }
        None => builder.with_no_client_auth(),
    };
    Arc::new(cfg)
}

async fn spawn_echo_target() -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    let stop = CancellationToken::new();
    let stop_clone = stop.clone();
    let handle = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stop_clone.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, stop, handle)
}

async fn tls_roundtrip(
    addr: SocketAddr,
    client_cfg: Arc<ClientConfig>,
    payload: &[u8],
) -> std::io::Result<(Vec<u8>, Option<[u8; 32]>)> {
    let tcp = TcpStream::connect(addr).await?;
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("localhost").expect("valid sni");
    let mut tls = connector.connect(sni, tcp).await?;
    let server_spki = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|leaf| spki_sha256_from_cert_der(leaf).ok());
    tls.write_all(payload).await?;
    tls.flush().await?;
    let mut reply = vec![0u8; payload.len()];
    tls.read_exact(&mut reply).await?;
    let _ = tls.shutdown().await;
    Ok((reply, server_spki))
}

async fn poll_until<F, Fut>(timeout: Duration, interval: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(interval).await;
    }
}

#[tokio::test]
async fn tls_direct_end_to_end_tls13_ipv4_and_ipv6_and_zero_rtt_disabled() {
    let tmp = TempDirGuard::new("e2e");
    let (ca_params, ca_key, ca_cert) = generate_ca("Test Server CA");
    let server_leaf = generate_signed_leaf(
        &["localhost", "127.0.0.1", "::1"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );
    let (cert_path, key_path) =
        write_cert_pair(tmp.path(), "fullchain.pem", "privkey.pem", &server_leaf);

    let server_cfg = TlsServerConfig::new(&cert_path, &key_path);
    let store = CertStore::load(&cert_path, &key_path).expect("load store");
    let (rustls_cfg, _) =
        build_rustls_server_config(&server_cfg, store.current_key()).expect("build cfg");
    assert_eq!(
        rustls_cfg.max_early_data_size, 0,
        "0-RTT early data MUST be explicitly disabled"
    );

    let (target_addr, target_stop, target_handle) = spawn_echo_target().await;
    let acceptor = Arc::new(TlsStreamAcceptor::new(server_cfg).expect("acceptor"));

    // Test IPv4 loopback listener
    let v4_listener =
        bind_dual_stack_listener("127.0.0.1:0".parse().unwrap(), false).expect("bind v4");
    let v4_addr = v4_listener.local_addr().unwrap();
    let v4_stop = CancellationToken::new();
    let v4_status = ConnectStatus::new("tls-v4", true);
    let v4_cfg = TlsListenerConfig {
        name: "tls-v4".into(),
        listen: v4_addr,
        target: target_addr,
        ipv6_only: false,
        max_connections: 16,
        handshake_timeout: Duration::from_secs(5),
    };
    let v4_task = tokio::spawn(serve_tls_listener(
        v4_listener,
        Arc::clone(&acceptor),
        v4_cfg,
        v4_stop.clone(),
        v4_status.clone(),
    ));

    let tls13_client = build_client_config(&ca_cert, None, &[&rustls::version::TLS13]);
    let (reply, seen_spki) = tls_roundtrip(v4_addr, Arc::clone(&tls13_client), b"reach-tls-13-ok")
        .await
        .expect("tls 1.3 roundtrip");
    assert_eq!(reply, b"reach-tls-13-ok");
    assert_eq!(seen_spki, Some(server_leaf.spki_sha256));

    // TLS 1.2 client must be rejected when tls13_only == true
    let tls12_client = build_client_config(&ca_cert, None, &[&rustls::version::TLS12]);
    let tls12_res = tls_roundtrip(v4_addr, tls12_client, b"should-fail").await;
    assert!(tls12_res.is_err(), "TLS 1.2 must be rejected by default");

    v4_stop.cancel();
    v4_task.await.unwrap();
    assert_eq!(v4_status.snapshot().state, "stopped");

    // Test IPv6 loopback listener (skip gracefully if kernel disables IPv6 loopback)
    if let Ok(v6_listener) = bind_dual_stack_listener("[::1]:0".parse().unwrap(), true) {
        let v6_addr = v6_listener.local_addr().unwrap();
        let v6_stop = CancellationToken::new();
        let v6_status = ConnectStatus::new("tls-v6", true);
        let v6_cfg = TlsListenerConfig {
            name: "tls-v6".into(),
            listen: v6_addr,
            target: target_addr,
            ipv6_only: true,
            max_connections: 16,
            handshake_timeout: Duration::from_secs(5),
        };
        let v6_task = tokio::spawn(serve_tls_listener(
            v6_listener,
            Arc::clone(&acceptor),
            v6_cfg,
            v6_stop.clone(),
            v6_status,
        ));
        let (v6_reply, _) = tls_roundtrip(v6_addr, tls13_client, b"ipv6-loopback-ok")
            .await
            .expect("ipv6 tls roundtrip");
        assert_eq!(v6_reply, b"ipv6-loopback-ok");
        v6_stop.cancel();
        v6_task.await.unwrap();
    }

    target_stop.cancel();
    let _ = target_handle.await;
}

#[tokio::test]
async fn certificate_hot_reload_survives_half_write_and_switches_atomically() {
    assert_eq!(
        retry_delay_for_failure(1, Duration::from_secs(60)),
        Duration::from_secs(2)
    );
    assert_eq!(
        retry_delay_for_failure(2, Duration::from_secs(60)),
        Duration::from_secs(5)
    );
    assert_eq!(
        retry_delay_for_failure(3, Duration::from_secs(60)),
        Duration::from_secs(15)
    );
    assert_eq!(
        retry_delay_for_failure(9, Duration::from_secs(60)),
        Duration::from_secs(15)
    );
    assert_eq!(
        retry_delay_for_failure(3, Duration::from_secs(5)),
        Duration::from_secs(5)
    );

    let tmp = TempDirGuard::new("hot-reload");
    let (ca_params, ca_key, ca_cert) = generate_ca("Reload CA");
    let leaf_v1 = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );
    let leaf_v2 = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );
    assert_ne!(leaf_v1.spki_sha256, leaf_v2.spki_sha256);

    let (cert_path, key_path) =
        write_cert_pair(tmp.path(), "fullchain.pem", "privkey.pem", &leaf_v1);
    let acceptor = Arc::new(
        TlsStreamAcceptor::new(TlsServerConfig::new(&cert_path, &key_path)).expect("init"),
    );

    // Unchanged files return Ok(false)
    assert!(!acceptor.reload_if_changed().expect("unchanged"));

    let (target_addr, target_stop, target_handle) = spawn_echo_target().await;
    let listener = bind_dual_stack_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let status = ConnectStatus::new("tls-reload", true);
    let serve_task = tokio::spawn(serve_tls_listener(
        listener,
        Arc::clone(&acceptor),
        TlsListenerConfig {
            name: "tls-reload".into(),
            listen: listen_addr,
            target: target_addr,
            ipv6_only: false,
            max_connections: 16,
            handshake_timeout: Duration::from_secs(5),
        },
        stop.clone(),
        status,
    ));

    let client_cfg = build_client_config(&ca_cert, None, &[&rustls::version::TLS13]);
    let (_, spki1) = tls_roundtrip(listen_addr, Arc::clone(&client_cfg), b"v1")
        .await
        .expect("v1 handshake");
    assert_eq!(spki1, Some(leaf_v1.spki_sha256));

    // Simulate ACME half-write: new cert written with old key -> keys_match() must reject!
    let fp_before = acceptor.cert_store().current_fingerprint();
    std::fs::write(&cert_path, &leaf_v2.cert_pem).unwrap();
    assert!(
        acceptor.reload_if_changed().is_err(),
        "mismatched cert/key must fail reload"
    );
    assert_eq!(
        acceptor.cert_store().current_fingerprint(),
        fp_before,
        "failed reload must not overwrite old fingerprint"
    );

    // Simulate corrupted/truncated PEM
    std::fs::write(&cert_path, "-----BEGIN CERTIFICATE-----\nTRUNCATED").unwrap();
    assert!(acceptor.reload_if_changed().is_err());

    // Old cert v1 must still serve uninterrupted during the broken window
    let (reply_during_fault, spki_during_fault) =
        tls_roundtrip(listen_addr, Arc::clone(&client_cfg), b"still-v1")
            .await
            .expect("v1 still works");
    assert_eq!(reply_during_fault, b"still-v1");
    assert_eq!(spki_during_fault, Some(leaf_v1.spki_sha256));

    // Now write matching v2 cert + key and trigger background reloader
    let reloader_stop = CancellationToken::new();
    let reloader =
        acceptor.spawn_reloader_with_interval(Duration::from_millis(50), reloader_stop.clone());
    std::fs::write(&cert_path, &leaf_v2.cert_pem).unwrap();
    std::fs::write(&key_path, &leaf_v2.key_pem).unwrap();

    // Poll until new connections receive leaf_v2
    let switched = poll_until(Duration::from_secs(5), Duration::from_millis(10), || {
        let client_cfg = Arc::clone(&client_cfg);
        let expected_spki = leaf_v2.spki_sha256;
        async move {
            let (_, spki_now) = tls_roundtrip(listen_addr, client_cfg, b"v2")
                .await
                .expect("handshake during switch");
            spki_now == Some(expected_spki)
        }
    })
    .await;
    assert!(switched, "reloader must switch to v2 cert automatically");

    // Verify CertStore direct reload_if_changed returns Unchanged once converged
    assert!(matches!(
        acceptor.cert_store().reload_if_changed().unwrap(),
        CertReloadOutcome::Unchanged
    ));

    reloader_stop.cancel();
    let _ = reloader.await;
    stop.cancel();
    let _ = serve_task.await;
    target_stop.cancel();
    let _ = target_handle.await;
}

async fn run_duplex_handshake(
    acceptor: &TlsStreamAcceptor,
    client_cfg: Arc<ClientConfig>,
) -> std::io::Result<crate::tls::AcceptedPeerInfo> {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let connector = TlsConnector::from(client_cfg);
    let sni = ServerName::try_from("localhost").expect("sni");

    let client_fut = async move {
        let mut tls = connector.connect(sni, client_io).await?;
        tls.write_all(b"ping").await?;
        tls.flush().await?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"ping");
        Ok::<(), std::io::Error>(())
    };

    let server_fut = async move {
        let (mut tls, info) = acceptor.accept(box_stream(server_io)).await?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await?;
        tls.write_all(&buf).await?;
        tls.flush().await?;
        Ok::<_, std::io::Error>(info)
    };

    let (client_res, server_res) = tokio::join!(client_fut, server_fut);
    client_res?;
    server_res
}

#[tokio::test]
async fn mtls_matrix_off_optional_required_ca_and_spki_pinning() {
    let tmp = TempDirGuard::new("mtls");
    let (server_ca_params, server_ca_key, server_ca) = generate_ca("Server CA");
    let server_leaf = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &server_ca_params,
        &server_ca_key,
    );
    let (cert_path, key_path) =
        write_cert_pair(tmp.path(), "server.pem", "server.key", &server_leaf);

    let (client_ca_params, client_ca_key, client_ca) = generate_ca("Client CA");
    let (rogue_ca_params, rogue_ca_key, _rogue_ca) = generate_ca("Rogue CA");
    let client_good = generate_signed_leaf(
        &["client-good"],
        ExtendedKeyUsagePurpose::ClientAuth,
        &client_ca_params,
        &client_ca_key,
    );
    let client_other_ca_signed = generate_signed_leaf(
        &["client-other"],
        ExtendedKeyUsagePurpose::ClientAuth,
        &client_ca_params,
        &client_ca_key,
    );
    let client_rogue = generate_signed_leaf(
        &["client-rogue"],
        ExtendedKeyUsagePurpose::ClientAuth,
        &rogue_ca_params,
        &rogue_ca_key,
    );
    let client_ca_path = tmp.path().join("client-ca.pem");
    std::fs::write(&client_ca_path, &client_ca.cert_pem).unwrap();

    let no_cert_client = build_client_config(&server_ca, None, &[&rustls::version::TLS13]);
    let good_client =
        build_client_config(&server_ca, Some(&client_good), &[&rustls::version::TLS13]);
    let other_ca_client = build_client_config(
        &server_ca,
        Some(&client_other_ca_signed),
        &[&rustls::version::TLS13],
    );
    let rogue_client =
        build_client_config(&server_ca, Some(&client_rogue), &[&rustls::version::TLS13]);

    // 1. MtlsMode::Off
    let mut cfg_off = TlsServerConfig::new(&cert_path, &key_path);
    cfg_off.mtls.mode = MtlsMode::Off;
    let acc_off = TlsStreamAcceptor::new(cfg_off).unwrap();
    let info_off = run_duplex_handshake(&acc_off, Arc::clone(&no_cert_client))
        .await
        .expect("off accepts no-cert");
    assert_eq!(info_off.client_spki_sha256, None);
    assert_eq!(info_off.sni.as_deref(), Some("localhost"));

    // 2. MtlsMode::Optional with CA
    let mut cfg_opt = TlsServerConfig::new(&cert_path, &key_path);
    cfg_opt.mtls = MtlsConfig {
        mode: MtlsMode::Optional,
        client_ca_path: Some(client_ca_path.clone()),
        pinned_spki_sha256: vec![],
    };
    let acc_opt = TlsStreamAcceptor::new(cfg_opt).unwrap();
    let info_opt_none = run_duplex_handshake(&acc_opt, Arc::clone(&no_cert_client))
        .await
        .expect("optional accepts no-cert");
    assert_eq!(info_opt_none.client_spki_sha256, None);
    let info_opt_good = run_duplex_handshake(&acc_opt, Arc::clone(&good_client))
        .await
        .expect("optional accepts valid client cert");
    assert_eq!(
        info_opt_good.client_spki_sha256,
        Some(client_good.spki_sha256)
    );
    assert!(
        run_duplex_handshake(&acc_opt, Arc::clone(&rogue_client))
            .await
            .is_err(),
        "optional must still reject untrusted client cert"
    );

    // 3. MtlsMode::Required with SPKI pin ONLY (verify root_hint_subjects is empty)
    let pin_only_mtls = MtlsConfig {
        mode: MtlsMode::Required,
        client_ca_path: None,
        pinned_spki_sha256: vec![hex_encode(&client_good.spki_sha256)],
    };
    let (pin_verifier, _) = build_client_verifier(&pin_only_mtls, &ring_crypto_provider()).unwrap();
    assert!(
        pin_verifier.root_hint_subjects().is_empty(),
        "SPKI-pin-only verifier must return empty root_hint_subjects for privacy"
    );

    let mut cfg_pin = TlsServerConfig::new(&cert_path, &key_path);
    cfg_pin.mtls = pin_only_mtls;
    let acc_pin = TlsStreamAcceptor::new(cfg_pin).unwrap();
    let info_pin_ok = run_duplex_handshake(&acc_pin, Arc::clone(&good_client))
        .await
        .expect("pinned client succeeds");
    assert_eq!(
        info_pin_ok.client_spki_sha256,
        Some(client_good.spki_sha256)
    );
    assert!(
        run_duplex_handshake(&acc_pin, Arc::clone(&no_cert_client))
            .await
            .is_err(),
        "required pin-only rejects no-cert"
    );
    assert!(
        run_duplex_handshake(&acc_pin, Arc::clone(&rogue_client))
            .await
            .is_err(),
        "required pin-only rejects unpinned cert"
    );

    // 4. MtlsMode::Required with BOTH CA and SPKI pin
    let mut cfg_both = TlsServerConfig::new(&cert_path, &key_path);
    cfg_both.mtls = MtlsConfig {
        mode: MtlsMode::Required,
        client_ca_path: Some(client_ca_path),
        pinned_spki_sha256: vec![hex_encode(&client_good.spki_sha256)],
    };
    let acc_both = TlsStreamAcceptor::new(cfg_both).unwrap();
    let info_both = run_duplex_handshake(&acc_both, Arc::clone(&good_client))
        .await
        .expect("CA-signed + pinned client succeeds");
    assert_eq!(info_both.client_spki_sha256, Some(client_good.spki_sha256));
    assert!(
        run_duplex_handshake(&acc_both, other_ca_client)
            .await
            .is_err(),
        "CA-signed but unpinned client must be rejected"
    );
    assert!(
        run_duplex_handshake(&acc_both, rogue_client).await.is_err(),
        "rogue CA client must be rejected"
    );
}

#[tokio::test]
async fn slowloris_handshake_timeout_and_max_connections_semaphore() {
    let tmp = TempDirGuard::new("dos");
    let (ca_params, ca_key, ca_cert) = generate_ca("DoS Test CA");
    let server_leaf = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );
    let (cert_path, key_path) = write_cert_pair(tmp.path(), "s.pem", "s.key", &server_leaf);
    let acceptor =
        Arc::new(TlsStreamAcceptor::new(TlsServerConfig::new(&cert_path, &key_path)).unwrap());

    let (target_addr, target_stop, target_handle) = spawn_echo_target().await;
    let listener = bind_dual_stack_listener("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let status = ConnectStatus::new("tls-dos", true);

    let serve_task = tokio::spawn(serve_tls_listener(
        listener,
        Arc::clone(&acceptor),
        TlsListenerConfig {
            name: "tls-dos".into(),
            listen: listen_addr,
            target: target_addr,
            ipv6_only: false,
            max_connections: 1,
            handshake_timeout: Duration::from_millis(250),
        },
        stop.clone(),
        status,
    ));

    // 1. Slowloris client: connects and never sends ClientHello -> server must close within timeout
    let mut slow_client = TcpStream::connect(listen_addr).await.expect("slow connect");
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), slow_client.read(&mut buf))
        .await
        .expect("server must disconnect slowloris client promptly");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or reset on slowloris timeout, got {read_res:?}"
    );
    drop(slow_client);

    // 2. max_connections == 1 saturation test: hold 1 live TLS connection, second must be dropped
    let client_cfg = build_client_config(&ca_cert, None, &[&rustls::version::TLS13]);
    let tcp1 = TcpStream::connect(listen_addr).await.unwrap();
    let connector = TlsConnector::from(Arc::clone(&client_cfg));
    let mut tls1 = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp1)
        .await
        .expect("first connection succeeds");
    tls1.write_all(b"hold").await.unwrap();
    let mut held_reply = [0u8; 4];
    tls1.read_exact(&mut held_reply).await.unwrap();
    assert_eq!(&held_reply, b"hold");

    // Second connection exceeds max_connections=1 and must be dropped immediately
    let mut tcp2 = TcpStream::connect(listen_addr).await.unwrap();
    let mut extra_buf = [0u8; 16];
    let second_res = tokio::time::timeout(Duration::from_secs(2), tcp2.read(&mut extra_buf))
        .await
        .expect("excess connection must be dropped promptly");
    assert!(
        matches!(second_res, Ok(0) | Err(_)),
        "expected excess connection to be closed, got {second_res:?}"
    );

    // First connection remains healthy
    tls1.write_all(b"okay").await.unwrap();
    tls1.read_exact(&mut held_reply).await.unwrap();
    assert_eq!(&held_reply, b"okay");
    drop(tls1);

    stop.cancel();
    let _ = serve_task.await;
    target_stop.cancel();
    let _ = target_handle.await;
}

#[tokio::test]
async fn tls12_opt_in_and_client_ca_hot_reload_and_mtls_off_guard() {
    let tmp = TempDirGuard::new("tls12-ca-reload");
    let (server_ca_params, server_ca_key, server_ca) = generate_ca("Server CA 2");
    let server_leaf = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &server_ca_params,
        &server_ca_key,
    );
    let (cert_path, key_path) =
        write_cert_pair(tmp.path(), "server.pem", "server.key", &server_leaf);

    // 1. MtlsMode::Off with client_ca or pins must be rejected
    let bad_off = MtlsConfig {
        mode: MtlsMode::Off,
        client_ca_path: Some(tmp.path().join("ca.pem")),
        pinned_spki_sha256: vec![],
    };
    assert!(bad_off.validate_and_parse_pins().is_err());

    // 2. TLS 1.2 clients are always rejected (TLS 1.3 only is hardcoded in v4)
    let cfg_tls13 = TlsServerConfig::new(&cert_path, &key_path);
    let acc_tls13 = TlsStreamAcceptor::new(cfg_tls13).unwrap();
    let tls12_client = build_client_config(&server_ca, None, &[&rustls::version::TLS12]);
    assert!(
        run_duplex_handshake(&acc_tls13, tls12_client)
            .await
            .is_err(),
        "TLS 1.2 must always be rejected"
    );

    // 3. Client CA hot reload switches trust anchor atomically
    let (ca1_params, ca1_key, ca1) = generate_ca("Client CA v1");
    let (ca2_params, ca2_key, ca2) = generate_ca("Client CA v2");
    let client_from_ca1 = generate_signed_leaf(
        &["c1"],
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca1_params,
        &ca1_key,
    );
    let client_from_ca2 = generate_signed_leaf(
        &["c2"],
        ExtendedKeyUsagePurpose::ClientAuth,
        &ca2_params,
        &ca2_key,
    );
    let ca_path = tmp.path().join("client-ca.pem");
    std::fs::write(&ca_path, &ca1.cert_pem).unwrap();

    let mut cfg_ca = TlsServerConfig::new(&cert_path, &key_path);
    cfg_ca.mtls = MtlsConfig {
        mode: MtlsMode::Required,
        client_ca_path: Some(ca_path.clone()),
        pinned_spki_sha256: vec![],
    };
    let acc_ca = TlsStreamAcceptor::new(cfg_ca).unwrap();
    let c1_cfg = build_client_config(
        &server_ca,
        Some(&client_from_ca1),
        &[&rustls::version::TLS13],
    );
    let c2_cfg = build_client_config(
        &server_ca,
        Some(&client_from_ca2),
        &[&rustls::version::TLS13],
    );

    run_duplex_handshake(&acc_ca, Arc::clone(&c1_cfg))
        .await
        .expect("CA1 client accepted before rotation");
    assert!(
        run_duplex_handshake(&acc_ca, Arc::clone(&c2_cfg))
            .await
            .is_err()
    );

    // Corrupt CA file -> reload must fail and keep CA1 active
    std::fs::write(&ca_path, "-----BEGIN CERTIFICATE-----\nCORRUPT").unwrap();
    assert!(acc_ca.reload_if_changed().is_err());
    run_duplex_handshake(&acc_ca, Arc::clone(&c1_cfg))
        .await
        .expect("CA1 client still accepted during corrupt CA window");

    // Write valid CA2 -> reload succeeds, CA2 accepted and CA1 rejected
    std::fs::write(&ca_path, &ca2.cert_pem).unwrap();
    assert!(acc_ca.reload_if_changed().expect("CA2 reload succeeds"));
    run_duplex_handshake(&acc_ca, c2_cfg)
        .await
        .expect("CA2 client accepted after rotation");
    assert!(
        run_duplex_handshake(&acc_ca, c1_cfg).await.is_err(),
        "CA1 client must be rejected after CA rotation"
    );
}

#[cfg(unix)]
#[test]
fn certbot_symlink_retarget_triggers_hot_reload() {
    use std::os::unix::fs::symlink;

    let tmp = TempDirGuard::new("symlink-reload");
    let archive = tmp.path().join("archive");
    let live = tmp.path().join("live");
    std::fs::create_dir_all(&archive).unwrap();
    std::fs::create_dir_all(&live).unwrap();

    let (ca_params, ca_key, _ca) = generate_ca("Symlink CA");
    let v1 = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );
    let v2 = generate_signed_leaf(
        &["localhost"],
        ExtendedKeyUsagePurpose::ServerAuth,
        &ca_params,
        &ca_key,
    );

    let (v1_cert, v1_key) = write_cert_pair(&archive, "fullchain1.pem", "privkey1.pem", &v1);
    let (v2_cert, v2_key) = write_cert_pair(&archive, "fullchain2.pem", "privkey2.pem", &v2);

    let live_cert = live.join("fullchain.pem");
    let live_key = live.join("privkey.pem");
    symlink(&v1_cert, &live_cert).unwrap();
    symlink(&v1_key, &live_key).unwrap();

    let store = CertStore::load(&live_cert, &live_key).expect("load via symlink");
    assert!(matches!(
        store.reload_if_changed().unwrap(),
        CertReloadOutcome::Unchanged
    ));

    // Atomically swap symlinks to archive/*2.pem (same as certbot renew)
    let tmp_cert_link = live.join("fullchain.pem.new");
    let tmp_key_link = live.join("privkey.pem.new");
    symlink(&v2_cert, &tmp_cert_link).unwrap();
    symlink(&v2_key, &tmp_key_link).unwrap();
    std::fs::rename(&tmp_cert_link, &live_cert).unwrap();
    std::fs::rename(&tmp_key_link, &live_key).unwrap();

    assert!(matches!(
        store.reload_if_changed().unwrap(),
        CertReloadOutcome::Reloaded(_)
    ));
    assert_eq!(
        store.current_fingerprint().canonical_cert_path,
        std::fs::canonicalize(&v2_cert).unwrap()
    );
}
