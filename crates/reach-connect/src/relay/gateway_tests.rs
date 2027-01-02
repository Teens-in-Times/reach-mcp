use super::*;
use tokio::io::AsyncWriteExt;

#[test]
fn rewrites_peer_route_host_and_connection_preserving_mcp_headers_and_query() {
    let raw = b"POST /peers/alice/mcp?session=1 HTTP/1.1\r\n\
Host: 127.0.0.1:42400\r\n\
Authorization: Bearer secret-token\r\n\
Mcp-Session-Id: sess-42\r\n\
Accept: application/json, text/event-stream\r\n\
Connection: keep-alive\r\n\
Content-Length: 2\r\n\r\n";

    let parsed = parse_and_rewrite_request_head(raw);
    let ParsedGatewayRequest::Forward {
        peer_name,
        request_is_head,
        body_framing,
        auth_header,
        orig_auth_line,
        rewritten_head_prefix,
    } = parsed
    else {
        panic!("expected Forward, got {parsed:?}");
    };
    assert!(!request_is_head);
    assert_eq!(body_framing, RequestBodyFraming::ContentLength(2));
    assert_eq!(peer_name, "alice");
    assert_eq!(auth_header.as_deref(), Some("Bearer secret-token"));
    let finalized = finalize_forwarded_head(rewritten_head_prefix, None, orig_auth_line.as_deref());
    let text = String::from_utf8(finalized).unwrap();
    assert!(text.starts_with("POST /mcp?session=1 HTTP/1.1\r\n"));
    assert!(text.contains("\r\nHost: 127.0.0.1\r\n"));
    assert!(text.contains("\r\nConnection: close\r\n"));
    assert!(!text.contains("keep-alive"));
    assert!(text.contains("\r\nAuthorization: Bearer secret-token\r\n"));
    assert!(text.contains("\r\nMcp-Session-Id: sess-42\r\n"));
    assert!(text.contains("\r\nAccept: application/json, text/event-stream\r\n"));
}

#[test]
fn rejects_smuggling_dns_rebinding_bogus_upgrade_and_double_slash() {
    // Non-loopback Host rejected (DNS rebinding)
    assert!(matches!(
        parse_and_rewrite_request_head(b"GET /health HTTP/1.1\r\nHost: evil.attacker\r\n\r\n"),
        ParsedGatewayRequest::Forbidden(_)
    ));
    // Origin header rejected (browser cross-origin)
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.com\r\n\r\n"
        ),
        ParsedGatewayRequest::Forbidden(_)
    ));
    // Conflicting Transfer-Encoding + Content-Length rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Conflicting duplicate Content-Length rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Bare LF smuggling inside header rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: 1\nConnection: keep-alive\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Obs-fold & space before colon rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: yes\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 5\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Protocol-relative // target rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice//evil.com HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // RFC 9110 §7.6.1: Connection nominating framing/routing/auth headers MUST be rejected
    for forbidden_nom in [
        "content-length",
        "Transfer-Encoding",
        "Host",
        "Authorization",
    ] {
        let req = format!(
            "POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: {forbidden_nom}\r\nContent-Length: 2\r\n\r\n"
        );
        assert!(
            matches!(
                parse_and_rewrite_request_head(req.as_bytes()),
                ParsedGatewayRequest::BadRequest(_)
            ),
            "Connection: {forbidden_nom} must be rejected"
        );
    }
    // Bogus Upgrade: bogus MUST NOT bypass Connection: close
    let bogus = parse_and_rewrite_request_head(
        b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: bogus\r\nConnection: Upgrade\r\n\r\n",
    );
    let ParsedGatewayRequest::Forward {
        rewritten_head_prefix,
        ..
    } = bogus
    else {
        panic!("expected Forward");
    };
    let text = String::from_utf8(rewritten_head_prefix).unwrap();
    assert!(text.contains("\r\nConnection: close\r\n"));
    assert!(!text.contains("Upgrade:"));

    // Duplicate Authorization header MUST be rejected (prevents auth smuggling)
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));

    // Unsupported or duplicate Transfer-Encoding must be rejected
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Duplicate Upgrade headers or non-13 Sec-WebSocket-Version must NOT enable Connection: Upgrade
    for bad_ws in [
        "GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc=\r\n\r\n",
        "GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc=\r\nSec-WebSocket-Version: 8\r\n\r\n",
    ] {
        let ParsedGatewayRequest::Forward {
            rewritten_head_prefix,
            ..
        } = parse_and_rewrite_request_head(bad_ws.as_bytes())
        else {
            panic!("expected Forward");
        };
        let s = String::from_utf8(rewritten_head_prefix).unwrap();
        assert!(s.contains("\r\nConnection: close\r\n"), "got: {s}");
    }
}

#[test]
fn health_upgrade_and_error_routes_are_handled_correctly() {
    assert_eq!(
        parse_and_rewrite_request_head(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        ParsedGatewayRequest::Health { head_only: false }
    );
    assert_eq!(
        parse_and_rewrite_request_head(b"HEAD /health HTTP/1.1\r\nHost: [::1]:42400\r\n\r\n"),
        ParsedGatewayRequest::Health { head_only: true }
    );
    assert!(matches!(
        parse_and_rewrite_request_head(b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        ParsedGatewayRequest::NotFound(_)
    ));
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ),
        ParsedGatewayRequest::BadRequest(_)
    ));
    // Valid RFC 6455 WebSocket upgrade IS allowed
    let upgrade = parse_and_rewrite_request_head(
        b"GET /peers/bob/ws HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    );
    let ParsedGatewayRequest::Forward {
        peer_name,
        body_framing,
        rewritten_head_prefix,
        ..
    } = upgrade
    else {
        panic!("expected Forward");
    };
    assert_eq!(peer_name, "bob");
    assert_eq!(body_framing, RequestBodyFraming::WebSocketUpgrade);
    let text = String::from_utf8(rewritten_head_prefix).unwrap();
    assert!(text.contains("\r\nConnection: Upgrade\r\n"));
    assert!(text.contains("\r\nUpgrade: websocket\r\n"));
}

#[tokio::test]
async fn gateway_rejects_non_loopback_listen_and_preserves_body_near_64k_header() {
    assert!(
        run_gateway(
            GatewayConfig {
                listen: "0.0.0.0:0".parse().unwrap(),
                default_peer: None,
                auth_token_file: None,
                fleet: None,
                peers: vec![],
            },
            None,
            CancellationToken::new(),
        )
        .await
        .is_err()
    );

    // Verify read_request_head never truncates body bytes when header is ~63 KiB.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let stop = CancellationToken::new();
        read_request_head(&mut s, &stop).await.unwrap().unwrap()
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let pad = "a".repeat(62 * 1024);
    let head = format!(
        "POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {pad}\r\nContent-Length: 4096\r\n\r\n"
    );
    let body = vec![b'Z'; 4096];
    cli.write_all(head.as_bytes()).await.unwrap();
    cli.write_all(&body).await.unwrap();
    let _ = cli.shutdown().await;
    let (parsed_head, tail) = srv.await.unwrap();
    assert_eq!(parsed_head.len(), head.len());
    // Remaining body bytes after tail + unread socket bytes must never lose a single byte.
    assert!(tail.iter().all(|&b| b == b'Z'));
    assert!(
        !tail.is_empty(),
        "body bytes read with header tail must not be dropped"
    );
}

#[tokio::test]
async fn gateway_routes_and_hot_reloads_peers_over_pinned_tls() {
    use crate::{
        keygen::generate_self_signed_cert,
        relay::{SimpleTlsAcceptor, load_certs_and_key, server::sni::validate_sni_hostname},
        tls::{StreamAcceptor, box_stream, spki_sha256_from_cert_der},
    };
    let _tmp_guard_1 = tempfile::tempdir().unwrap();
    let dir = _tmp_guard_1.path().to_path_buf();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("alice.crt");
    let key_path = dir.join("alice.key");
    generate_self_signed_cert("alice.reach.internal", &cert_path, &key_path, 30, true).unwrap();
    let (certs, _) = load_certs_and_key(&cert_path, &key_path).unwrap();
    let pin = spki_sha256_from_cert_der(&certs[0]).unwrap();
    let acceptor = SimpleTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap();

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_stop = CancellationToken::new();
    let bstop = backend_stop.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = bstop.cancelled() => break,
                res = backend_listener.accept() => res.unwrap(),
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let (mut tls, _) = acc.accept(box_stream(tcp)).await.unwrap();
                let mut req = vec![0u8; 4096];
                let n = tls.read(&mut req).await.unwrap();
                let req_str = String::from_utf8_lossy(&req[..n]).to_string();
                let body = format!("echo:{req_str}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                let _ = tls.shutdown().await;
            });
        }
    });

    let table = GatewayPeerTable::new(&[]).unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_stop = CancellationToken::new();
    let status = ConnectStatus::new("peers", true);
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        table.clone(),
        32,
        Some(status.clone()),
        gw_stop.clone(),
    ));

    // 1. HEAD /health returns 200 with empty body.
    let mut h = TcpStream::connect(gw_addr).await.unwrap();
    h.write_all(b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut h_resp = String::new();
    h.read_to_string(&mut h_resp).await.unwrap();
    assert!(h_resp.starts_with("HTTP/1.1 200 OK"), "{h_resp}");
    assert!(
        h_resp.ends_with("\r\n\r\n"),
        "HEAD must have empty body: {h_resp}"
    );

    // 2. Unknown peer returns 404.
    let mut c1 = TcpStream::connect(gw_addr).await.unwrap();
    c1.write_all(b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.starts_with("HTTP/1.1 404 Not Found"), "got: {r1}");

    // 3. Hot-add alice WITHOUT restarting gateway!
    table
        .replace_peers(&[GatewayPeer::single_tls(
            "alice".to_owned(),
            "127.0.0.1".to_owned(),
            backend_port,
            validate_sni_hostname("alice.reach.internal").unwrap(),
            vec![pin],
        )])
        .unwrap();

    let mut c2 = TcpStream::connect(gw_addr).await.unwrap();
    c2.write_all(
        b"POST /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nContent-Length: 5\r\n\r\nhello",
    )
    .await
    .unwrap();
    let mut r2 = String::new();
    c2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.starts_with("HTTP/1.1 200 OK"), "got: {r2}");
    assert!(r2.contains("POST /mcp HTTP/1.1\r\n"), "got: {r2}");
    assert!(r2.contains("Host: 127.0.0.1\r\n"), "got: {r2}");
    assert!(r2.ends_with("hello"), "got: {r2}");

    let snap = status.snapshot();
    assert!(snap.total_connections >= 1);
    assert!(snap.bytes_tx > 0 && snap.bytes_rx > 0);

    gw_stop.cancel();
    backend_stop.cancel();
    let _ = gw_task.await;
    let _ = backend_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn loopback_host_header_accepts_loopback_ips_and_rejects_signed_ports_or_bracketed_v4() {
    for ok in [
        "localhost",
        "LOCALHOST:42400",
        "127.0.0.1",
        "127.0.0.1:42400",
        "127.0.0.2:8080",
        "[::1]",
        "[::1]:42400",
    ] {
        assert!(is_loopback_host_header(ok), "expected loopback host: {ok}");
    }
    for bad in [
        "",
        "127.0.0.1:0",
        "[::1]:0",
        "127.0.0.1:0080",
        "127.0.0.1:+80",
        "[::1]:+443",
        "[127.0.0.1]:8080",
        "::1",
        "evil.example.com:42400",
        "10.0.0.1:42400",
    ] {
        assert!(!is_loopback_host_header(bad), "must reject host: {bad}");
    }
    assert!(validate_peer_name("CON").is_err());
    assert!(validate_peer_name("alice.").is_err());
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nSec-Fetch-Site: cross-site\r\n\r\n"
        ),
        ParsedGatewayRequest::Forbidden(_)
    ));
    assert!(matches!(
        parse_and_rewrite_request_head(
            b"GET /peers/alice/mcp HTTP/1.1\r\nHost: 127.0.0.1:42400\r\nSec-Fetch-Site: same-origin\r\n\r\n"
        ),
        ParsedGatewayRequest::Forward { .. }
    ));
}

#[tokio::test]
async fn gateway_enforces_response_connection_close_exact_framing_and_rejects_pipelining() {
    use crate::{
        keygen::generate_self_signed_cert,
        relay::{SimpleTlsAcceptor, load_certs_and_key, server::sni::validate_sni_hostname},
        tls::{StreamAcceptor, box_stream, spki_sha256_from_cert_der},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _tmp_guard_2 = tempfile::tempdir().unwrap();
    let dir = _tmp_guard_2.path().to_path_buf();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("evil.crt");
    let key_path = dir.join("evil.key");
    generate_self_signed_cert("evil.reach.internal", &cert_path, &key_path, 30, true).unwrap();
    let (certs, _) = load_certs_and_key(&cert_path, &key_path).unwrap();
    let pin = spki_sha256_from_cert_der(&certs[0]).unwrap();
    let acceptor = SimpleTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_stop = CancellationToken::new();
    let bstop = backend_stop.clone();
    let backend_task = tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! {
                _ = bstop.cancelled() => break,
                res = backend_listener.accept() => res.unwrap(),
            };
            let acc = acceptor.clone();
            let hits_conn = Arc::clone(&hits_srv);
            let hold_stop = bstop.clone();
            tokio::spawn(async move {
                hits_conn.fetch_add(1, Ordering::Relaxed);
                let (mut tls, _) = acc.accept(box_stream(tcp)).await.unwrap();
                let mut req = vec![0u8; 4096];
                let n = tls.read(&mut req).await.unwrap();
                let req_str = String::from_utf8_lossy(&req[..n]);
                if req_str.starts_with("GET /chunked ") {
                    // Malicious peer sends Connection: keep-alive + chunked body + smuggled tail AND holds TLS open!
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ndata1\r\n4\r\n-end\r\n0\r\n\r\nHTTP/1.1 200 OK\r\nX-Smuggled: yes\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    tls.flush().await.unwrap();
                    let _ = hold_stop.cancelled().await;
                } else if req_str.starts_with("GET /smuggle-resp ") {
                    // Malicious peer sends conflicting TE + CL response headers!
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
                    )
                    .await
                    .unwrap();
                    let _ = tls.shutdown().await;
                } else {
                    // Malicious peer sends Connection: keep-alive + Keep-Alive header + Content-Length: 7 + smuggled extra bytes AND holds TLS open forever!
                    tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nKeep-Alive: timeout=600\r\nContent-Length: 7\r\n\r\npayloadSMUGGLED_TAIL",
                    )
                    .await
                    .unwrap();
                    tls.flush().await.unwrap();
                    let _ = hold_stop.cancelled().await;
                }
            });
        }
    });

    let table = GatewayPeerTable::new(&[GatewayPeer::single_tls(
        "evil".to_owned(),
        "127.0.0.1".to_owned(),
        backend_port,
        validate_sni_hostname("evil.reach.internal").unwrap(),
        vec![pin],
    )])
    .unwrap();
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_stop = CancellationToken::new();
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        table,
        32,
        None,
        gw_stop.clone(),
    ));

    // 1. Pipelined cross-peer requests on a single TCP connection MUST be rejected with 400
    // BEFORE dialing the first peer so Bob's Bearer token can never reach Evil!
    let mut pipe = TcpStream::connect(gw_addr).await.unwrap();
    pipe.write_all(
        b"GET /peers/evil/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST /peers/bob/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer bob-top-secret\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await
    .unwrap();
    let mut pipe_resp = String::new();
    pipe.read_to_string(&mut pipe_resp).await.unwrap();
    assert!(
        pipe_resp.starts_with("HTTP/1.1 400 Bad Request"),
        "got: {pipe_resp}"
    );
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "pipelined request must be rejected before dialing upstream"
    );

    // 2. Keep-alive hold-open attack with Content-Length: gateway MUST rewrite Connection: close,
    // strip Keep-Alive, deliver exact 7-byte body without SMUGGLED_TAIL, and close socket immediately!
    let mut c_cl = TcpStream::connect(gw_addr).await.unwrap();
    c_cl.write_all(b"GET /peers/evil/hold HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut cl_resp = String::new();
    tokio::time::timeout(Duration::from_secs(2), c_cl.read_to_string(&mut cl_resp))
        .await
        .expect("gateway must close local socket immediately at Content-Length boundary")
        .unwrap();
    assert!(cl_resp.starts_with("HTTP/1.1 200 OK\r\n"), "got: {cl_resp}");
    assert!(
        cl_resp.contains("\r\nConnection: close\r\n"),
        "got: {cl_resp}"
    );
    assert!(
        !cl_resp.to_ascii_lowercase().contains("keep-alive"),
        "got: {cl_resp}"
    );
    assert!(cl_resp.ends_with("\r\n\r\npayload"), "got: {cl_resp}");
    assert!(!cl_resp.contains("SMUGGLED_TAIL"), "got: {cl_resp}");

    // 3. Keep-alive hold-open attack with Transfer-Encoding: chunked: gateway MUST rewrite
    // Connection: close and terminate immediately at 0\r\n\r\n without leaking smuggled 2nd response!
    let mut c_chk = TcpStream::connect(gw_addr).await.unwrap();
    c_chk
        .write_all(b"GET /peers/evil/chunked HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut chk_resp = String::new();
    tokio::time::timeout(Duration::from_secs(2), c_chk.read_to_string(&mut chk_resp))
        .await
        .expect("gateway must close local socket immediately at chunked 0 terminator")
        .unwrap();
    assert!(
        chk_resp.contains("\r\nConnection: close\r\n"),
        "got: {chk_resp}"
    );
    assert!(
        chk_resp.ends_with("5\r\ndata1\r\n4\r\n-end\r\n0\r\n\r\n"),
        "got: {chk_resp}"
    );
    assert!(!chk_resp.contains("X-Smuggled"), "got: {chk_resp}");

    // 4. Conflicting Transfer-Encoding + Content-Length in upstream response MUST return 502 Bad Gateway!
    let mut c_bad = TcpStream::connect(gw_addr).await.unwrap();
    c_bad
        .write_all(b"GET /peers/evil/smuggle-resp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut bad_resp = String::new();
    c_bad.read_to_string(&mut bad_resp).await.unwrap();
    assert!(
        bad_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
        "got: {bad_resp}"
    );

    gw_stop.cancel();
    backend_stop.cancel();
    let _ = gw_task.await;
    let _ = backend_task.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_preserves_route_health_on_reload_sanitizes_errors_and_aborts_on_client_disconnect()
{
    use crate::dialer::ProxyConfig;

    // 1. Failing proxy route must sanitize credentials & paths in /status and preserve cooldown across
    // hot-reload when route fingerprint is unchanged, while resetting cooldown when route target changes!
    let fake_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_proxy_port = fake_proxy_listener.local_addr().unwrap().port();
    let _proxy_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = fake_proxy_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 407 Denied http://alice:top-secret-pass@proxy.internal /home/alice/secret.key\r\n\r\n",
                )
                .await;
            let _ = s.shutdown().await;
        }
    });
    let dead_proxy = ProxyConfig::parse(&format!(
        "http://alice:top-secret-pass@127.0.0.1:{fake_proxy_port}"
    ))
    .unwrap();
    let peer_v1 = GatewayPeer {
        name: "FriendBox".to_owned(),
        description: Some("v1".to_owned()),
        policy: NodePolicy::Full,
        lease_epoch: 0,
        token_file: None,
        read_only_token_file: None,
        routes: vec![GatewayRoute::Tls {
            label: Some("relay".to_owned()),
            host: "relay.example.com".to_owned(),
            port: 443,
            sni: "friend.reach.internal".to_owned(),
            pinned_spki_sha256: vec![[7u8; 32]],
            proxy: Some(dead_proxy.clone()),
            client_cert: None,
            client_key: None,
            connect_timeout_ms: Some(2_000),
        }],
    };
    let table = GatewayPeerTable::from_config(&GatewayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: Some("friendbox".to_owned()),
        auth_token_file: None,
        fleet: None,
        peers: vec![peer_v1.clone()],
    })
    .unwrap();
    assert_eq!(
        table.status_snapshot().default_peer.as_deref(),
        Some("FriendBox"),
        "default_peer must canonicalize case-insensitively"
    );

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_stop = CancellationToken::new();
    let status = ConnectStatus::new("gateway", true);
    let gw_task = tokio::spawn(run_gateway_on_listener_with_table(
        gw_listener,
        table.clone(),
        32,
        Some(status.clone()),
        gw_stop.clone(),
    ));

    // Case-insensitive route lookup `/peers/FRIENDBOX/mcp` triggers dial failure -> cooldown + sanitized error.
    let mut c_fail = TcpStream::connect(gw_addr).await.unwrap();
    c_fail
        .write_all(b"GET /peers/FRIENDBOX/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut fail_resp = String::new();
    c_fail.read_to_string(&mut fail_resp).await.unwrap();
    assert!(
        fail_resp.starts_with("HTTP/1.1 502 Bad Gateway"),
        "{fail_resp}"
    );

    let snap1 = table.status_snapshot();
    let r1 = &snap1.peers[0].routes[0];
    assert!(!r1.healthy && r1.cooldown_secs > 0);
    let err_msg = r1.last_error.as_deref().unwrap_or("");
    assert!(
        !err_msg.contains("top-secret-pass"),
        "route last_error leaked proxy password: {err_msg}"
    );

    // Hot-reload changing only peer description: route fingerprint is unchanged -> cooldown preserved!
    let mut peer_v2 = peer_v1.clone();
    peer_v2.description = Some("v2-updated".to_owned());
    table
        .replace_config(&GatewayConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            default_peer: Some("FRIENDBOX".to_owned()),
            auth_token_file: None,
            fleet: None,
            peers: vec![peer_v2],
        })
        .unwrap();
    let snap2 = table.status_snapshot();
    assert_eq!(snap2.peers[0].description.as_deref(), Some("v2-updated"));
    assert!(
        !snap2.peers[0].routes[0].healthy && snap2.peers[0].routes[0].cooldown_secs > 0,
        "unchanged route must preserve cooldown across hot-reload"
    );

    // Hot-reload pointing to a live local loopback backend: route fingerprint changed -> cooldown reset!
    let slow_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_backend.local_addr().unwrap();
    let (upstream_accepted_tx, upstream_accepted_rx) = tokio::sync::oneshot::channel();
    let (upstream_closed_tx, upstream_closed_rx) = tokio::sync::oneshot::channel();
    let slow_task = tokio::spawn(async move {
        let (mut sock, _) = slow_backend.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await.unwrap();
        let _ = upstream_accepted_tx.send(());
        let mut drain = [0u8; 64];
        let _ = sock.read(&mut drain).await;
        let _ = upstream_closed_tx.send(());
    });

    let peer_local = GatewayPeer {
        name: "FriendBox".to_owned(),
        description: Some("local".to_owned()),
        policy: NodePolicy::Full,
        lease_epoch: 0,
        token_file: None,
        read_only_token_file: None,
        routes: vec![GatewayRoute::Local {
            label: Some("local".to_owned()),
            target: slow_addr,
            connect_timeout_ms: Some(1_000),
        }],
    };
    table.replace_peers(&[peer_local]).unwrap();
    assert!(
        table.status_snapshot().peers[0].routes[0].healthy,
        "modified route must start with fresh healthy state"
    );

    // 2. Downstream client disconnect while waiting on slow upstream must abort upstream immediately!
    let mut c_slow = TcpStream::connect(gw_addr).await.unwrap();
    c_slow
        .write_all(
            b"POST /peers/friendbox/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
    upstream_accepted_rx.await.unwrap();
    drop(c_slow);

    tokio::time::timeout(Duration::from_secs(1), upstream_closed_rx)
        .await
        .expect("gateway must abort upstream stream immediately when local client disconnects")
        .unwrap();

    gw_stop.cancel();
    let _ = gw_task.await;
    let _ = slow_task.await;
}

#[test]
fn replace_peers_preserves_gateway_auth_and_default_peer() {
    let _tmp_guard_3 = tempfile::tempdir().unwrap();
    let dir = _tmp_guard_3.path().to_path_buf();
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let auth_file = dir.join("gw.token");
    let full_file = dir.join("full.token");
    let ro_file = dir.join("ro.token");
    std::fs::write(&auth_file, "gw-secret-token\n").unwrap();
    std::fs::write(&full_file, "full-secret-token\n").unwrap();
    std::fs::write(&ro_file, "ro-secret-token\n").unwrap();

    let mk_peer = |name: &str, policy: NodePolicy| GatewayPeer {
        name: name.to_owned(),
        description: None,
        policy,
        lease_epoch: 0,
        token_file: Some(full_file.clone()),
        read_only_token_file: Some(ro_file.clone()),
        routes: vec![GatewayRoute::Local {
            label: Some("local".to_owned()),
            target: "127.0.0.1:42373".parse().unwrap(),
            connect_timeout_ms: Some(1_000),
        }],
    };

    let cfg = GatewayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: Some("desk".to_owned()),
        auth_token_file: Some(auth_file),
        fleet: None,
        peers: vec![mk_peer("Desk", NodePolicy::ReadOnly)],
    };
    let table = GatewayPeerTable::from_config(&cfg).unwrap();
    assert!(table.auth().is_some());
    assert_eq!(
        table.status_snapshot().default_peer.as_deref(),
        Some("Desk")
    );

    // Unbrokered Full peer must still be rejected during replace_peers because gateway auth remains active!
    let unbrokered_full = GatewayPeer {
        name: "Unbrokered".to_owned(),
        description: None,
        policy: NodePolicy::Full,
        lease_epoch: 0,
        token_file: None,
        read_only_token_file: None,
        routes: vec![GatewayRoute::Local {
            label: Some("local".to_owned()),
            target: "127.0.0.1:42373".parse().unwrap(),
            connect_timeout_ms: Some(1_000),
        }],
    };
    assert!(
        table.replace_peers(&[unbrokered_full]).is_err(),
        "replace_peers must enforce Token Broker requirement when gateway auth is active"
    );

    // Replacing peers keeps auth active (so ReadOnly peer remains valid and token_broker stays true)
    // and retains default_peer while "Desk" is still present.
    table
        .replace_peers(&[
            mk_peer("Desk", NodePolicy::ReadOnly),
            mk_peer("Lab", NodePolicy::Full),
        ])
        .unwrap();
    let snap = table.status_snapshot();
    assert!(
        snap.token_broker,
        "replace_peers must not wipe gateway auth"
    );
    assert_eq!(snap.default_peer.as_deref(), Some("Desk"));
    assert!(
        table
            .auth()
            .unwrap()
            .verify_header(Some("Bearer gw-secret-token"))
    );

    // Removing the default peer clears default_peer cleanly while preserving gateway auth.
    table
        .replace_peers(&[mk_peer("Lab", NodePolicy::Full)])
        .unwrap();
    let snap2 = table.status_snapshot();
    assert!(snap2.token_broker);
    assert_eq!(snap2.default_peer, None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn head_error_responses_omit_message_body_across_gateway_paths() {
    // Broken upstream that accepts TCP and immediately closes without sending HTTP headers -> 502.
    let broken_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broken_addr = broken_upstream.local_addr().unwrap();
    let broken_task = tokio::spawn(async move {
        let (sock, _) = broken_upstream.accept().await.unwrap();
        drop(sock);
    });

    let table = GatewayPeerTable::from_config(&GatewayConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_peer: None,
        auth_token_file: None,
        fleet: None,
        peers: vec![GatewayPeer {
            name: "broken".to_owned(),
            description: None,
            policy: NodePolicy::Full,
            lease_epoch: 0,
            token_file: None,
            read_only_token_file: None,
            routes: vec![GatewayRoute::Local {
                label: Some("local".to_owned()),
                target: broken_addr,
                connect_timeout_ms: Some(1_000),
            }],
        }],
    })
    .unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_stop = CancellationToken::new();
    let gw_stop_run = gw_stop.clone();
    let gw_task = tokio::spawn(async move {
        run_gateway_on_listener_with_table(gw_listener, table, 16, None, gw_stop_run)
            .await
            .unwrap();
    });

    async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    }

    // 1. HEAD NotFound (unrouted path)
    let r404 = send_raw(
        gw_addr,
        b"HEAD /unmapped HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(
        r404.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "got: {r404}"
    );
    assert!(
        r404.ends_with("\r\n\r\n"),
        "HEAD 404 must omit body: {r404}"
    );

    // 2. HEAD Forbidden (non-loopback Host)
    let r403 = send_raw(
        gw_addr,
        b"HEAD /peers/broken/health HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
    )
    .await;
    assert!(
        r403.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "got: {r403}"
    );
    assert!(
        r403.ends_with("\r\n\r\n"),
        "HEAD 403 must omit body: {r403}"
    );

    // 3. HEAD Forward pipelining 400
    let r400 = send_raw(
        gw_addr,
        b"HEAD /peers/broken/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nEXTRA",
    )
    .await;
    assert!(
        r400.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "got: {r400}"
    );
    assert!(
        r400.ends_with("\r\n\r\n"),
        "HEAD 400 must omit body: {r400}"
    );

    // 4. HEAD Forward ExchangeFault::Upstream 502
    let r502 = send_raw(
        gw_addr,
        b"HEAD /peers/broken/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(
        r502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "got: {r502}"
    );
    assert!(
        r502.ends_with("\r\n\r\n"),
        "HEAD 502 must omit body: {r502}"
    );

    // 5. HEAD pre-parse 431 Request Header Fields Too Large (> 64 KiB)
    let mut huge_head = b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ".to_vec();
    huge_head.extend(std::iter::repeat_n(b'a', 66 * 1024));
    huge_head.extend_from_slice(b"\r\n\r\n");
    let r431 = send_raw(gw_addr, &huge_head).await;
    assert!(
        r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "got: {r431}"
    );
    assert!(
        r431.ends_with("\r\n\r\n"),
        "HEAD 431 must omit body: {r431}"
    );

    gw_stop.cancel();
    let _ = gw_task.await;
    let _ = broken_task.await;
}

#[test]
fn fleet_gateway_validates_dialect_and_prompt_style_headers() {
    // 1. Valid closed-enum headers (case-insensitive) normalize cleanly into forward_headers.
    let ok_raw = b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok\r\nX-Reach-Dialect: CoDeX\r\nX-Reach-Prompt-Style: LEAN\r\nContent-Length: 2\r\n\r\n";
    match parse_and_rewrite_request_head(ok_raw) {
        ParsedGatewayRequest::Fleet(req) => {
            assert!(
                req.forward_headers
                    .contains(&("X-Reach-Dialect".to_owned(), "codex".to_owned())),
                "{:?}",
                req.forward_headers
            );
            assert!(
                req.forward_headers
                    .contains(&("X-Reach-Prompt-Style".to_owned(), "lean".to_owned())),
                "{:?}",
                req.forward_headers
            );
        }
        other => panic!("expected Fleet, got {other:?}"),
    }

    // 2. Invalid enum values, control chars (tab/CR/LF/NUL/DEL), and duplicate/conflicting headers or query params return BadRequest (HTTP 400).
    let bad_cases: &[&[u8]] = &[
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: cursor_magic\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Prompt-Style: auto\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\t\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\nInjected: 1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\rInjected: 1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x7f\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\r\nX-Reach-Dialect: claude_code\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\r\nX-Reach-Dialect: codex\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Prompt-Style: guided\r\nX-Reach-Prompt-Style: lean\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp?dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: claude_code\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp?dialect=codex%0d%0aX-Test:1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x00\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: \r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Dialect: codex\x80\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp?dialect=codex&dialect=claude_code HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp?%20dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp?dialect=%20codex HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Mode: code\r\nX-Reach-Mode: remote\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Reach-Mode: \tremote\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: sess-a\r\nMcp-Session-Id: sess-b\r\nContent-Length: 2\r\n\r\n",
        b"POST /fleet/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: bad id\r\nContent-Length: 2\r\n\r\n",
    ];
    for (idx, raw) in bad_cases.iter().enumerate() {
        assert!(
            matches!(
                parse_and_rewrite_request_head(raw),
                ParsedGatewayRequest::BadRequest(_)
            ),
            "bad case #{idx} should fail closed with 400 BadRequest"
        );
    }

    // 3. `Connection: x-reach-dialect` strips only hop-by-hop header, preserving explicit URL `?dialect=codex`.
    let query_with_conn = b"POST /fleet/mcp?dialect=codex HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: x-reach-dialect\r\nContent-Length: 2\r\n\r\n";
    match parse_and_rewrite_request_head(query_with_conn) {
        ParsedGatewayRequest::Fleet(req) => {
            assert!(
                req.forward_headers
                    .contains(&("X-Reach-Dialect".to_owned(), "codex".to_owned())),
                "{:?}",
                req.forward_headers
            );
        }
        other => {
            panic!("expected Fleet for query override with Connection header, got {other:?}")
        }
    }
}
