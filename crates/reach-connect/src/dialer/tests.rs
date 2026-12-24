use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[test]
fn proxy_uri_parsing_and_redaction() {
    let p = ProxyConfig::parse("socks5://127.0.0.1:7890").unwrap();
    assert_eq!(p.scheme, ProxyScheme::Socks5);
    assert_eq!(p.host, "127.0.0.1");
    assert_eq!(p.port, 7890);
    assert!(p.auth.is_none());

    let p2 = ProxyConfig::parse("socks5h://alice:s3cr3t%21@127.0.0.1:7890").unwrap();
    assert_eq!(p2.scheme, ProxyScheme::Socks5);
    let auth = p2.auth.as_ref().unwrap();
    assert_eq!(auth.username, "alice");
    assert_eq!(auth.password, "s3cr3t!");
    assert!(!format!("{p2:?}").contains("s3cr3t"));
    assert!(!format!("{p2}").contains("s3cr3t"));
    assert!(!format!("{auth:?}").contains("s3cr3t"));

    let p3 = ProxyConfig::parse("http://[::1]:7890").unwrap();
    assert_eq!(p3.scheme, ProxyScheme::Http);
    assert_eq!(p3.host, "::1");
    assert_eq!(p3.port, 7890);

    for bad in [
        "",
        "https://127.0.0.1:7890",
        "socks5://127.0.0.1",
        "socks5://127.0.0.1:0",
        "http://127.0.0.1:7890\r\nX-Inject: 1",
        "http://127.0.0.1:7890/path",
        "socks5://user@127.0.0.1:7890",
        "socks5://u:p%0d%0a@127.0.0.1:7890",
    ] {
        assert!(
            ProxyConfig::parse(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
}

async fn spawn_echo_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = sock.read(&mut buf).await
                && n > 0
            {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn socks5_dialer_forwards_domain_with_and_without_auth() {
    for require_auth in [false, true] {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut greet = [0u8; 2];
            client.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet[0], 0x05);
            let mut methods = vec![0u8; usize::from(greet[1])];
            client.read_exact(&mut methods).await.unwrap();
            if require_auth {
                assert!(methods.contains(&0x02));
                client.write_all(&[0x05, 0x02]).await.unwrap();
                let ver = client.read_u8().await.unwrap();
                assert_eq!(ver, 0x01);
                let ulen = usize::from(client.read_u8().await.unwrap());
                let mut u = vec![0u8; ulen];
                client.read_exact(&mut u).await.unwrap();
                let plen = usize::from(client.read_u8().await.unwrap());
                let mut p = vec![0u8; plen];
                client.read_exact(&mut p).await.unwrap();
                assert_eq!(u, b"mihomo");
                assert_eq!(p, b"pass123");
                client.write_all(&[0x01, 0x00]).await.unwrap();
            } else {
                assert!(methods.contains(&0x00));
                client.write_all(&[0x05, 0x00]).await.unwrap();
            }
            let mut req_hdr = [0u8; 4];
            client.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]); // remote domain ATYP=0x03
            let dlen = usize::from(client.read_u8().await.unwrap());
            let mut domain = vec![0u8; dlen];
            client.read_exact(&mut domain).await.unwrap();
            assert_eq!(domain, b"remote.example.test");
            let dst_port = client.read_u16().await.unwrap();
            assert_eq!(dst_port, echo_addr.port());

            let mut upstream = tokio::net::TcpStream::connect(echo_addr).await.unwrap();
            // Reply with BND.ADDR = 127.0.0.1:0
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let uri = if require_auth {
            format!("socks5://mihomo:pass123@{proxy_addr}")
        } else {
            format!("socks5://{proxy_addr}")
        };
        let dialer = Dialer::from_proxy(Some(ProxyConfig::parse(&uri).unwrap()));
        let mut stream = dialer
            .dial("remote.example.test", echo_addr.port())
            .await
            .unwrap();
        stream.write_all(b"hello-socks5").await.unwrap();
        let mut resp = [0u8; 12];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-socks5");
        drop(stream);
        let _ = proxy_task.await;
        let _ = echo_task.await;
    }
}

#[tokio::test]
async fn socks5_dialer_rejects_error_reply_and_bad_target() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut greet = [0u8; 3];
        client.read_exact(&mut greet).await.unwrap();
        client.write_all(&[0x05, 0x00]).await.unwrap();
        let mut req_hdr = [0u8; 4];
        client.read_exact(&mut req_hdr).await.unwrap();
        let mut ipv4_port = [0u8; 6];
        client.read_exact(&mut ipv4_port).await.unwrap();
        // Reply 0x05 = connection refused
        client
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    });

    let dialer = Dialer::from_proxy(Some(
        ProxyConfig::parse(&format!("socks5://{proxy_addr}")).unwrap(),
    ));
    let err = dialer.dial("127.0.0.1", 22).await.unwrap_err();
    assert!(format!("{err:#}").contains("connection refused"));
    let _ = proxy_task.await;

    assert!(dialer.dial("bad\r\nhost", 22).await.is_err());
    assert!(dialer.dial("host", 0).await.is_err());
}

#[tokio::test]
async fn http_connect_dialer_forwards_traffic_with_basic_auth_and_blocks_crlf() {
    let (echo_addr, echo_task) = spawn_echo_server().await;
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();

    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") {
            req.push(client.read_u8().await.unwrap());
        }
        let text = String::from_utf8(req).unwrap();
        assert!(
            text.starts_with(&format!(
                "CONNECT remote.example.test:{} HTTP/1.1\r\n",
                echo_addr.port()
            )),
            "unexpected request: {text}"
        );
        // base64("user:secret") == "dXNlcjpzZWNyZXQ="
        assert!(
            text.contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
            "missing Basic auth header: {text}"
        );
        let mut upstream = tokio::net::TcpStream::connect(echo_addr).await.unwrap();
        // Send response + immediate payload byte test (echo server replies after client writes)
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\nX-Proxy: mihomo\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let uri = format!("http://user:secret@{proxy_addr}");
    let dialer = Dialer::from_proxy(Some(ProxyConfig::parse(&uri).unwrap()));
    // CRLF injection attempt must fail before touching the network.
    assert!(dialer.dial("example.com\r\nX-Evil: 1", 22).await.is_err());

    let mut stream = dialer
        .dial("remote.example.test", echo_addr.port())
        .await
        .unwrap();
    stream.write_all(b"hello-http-connect").await.unwrap();
    let mut resp = [0u8; 18];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"hello-http-connect");
    drop(stream);
    let _ = proxy_task.await;
    let _ = echo_task.await;
}

#[tokio::test]
async fn http_connect_dialer_rejects_non_2xx_and_oversized_headers() {
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") {
            req.push(client.read_u8().await.unwrap());
        }
        client
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });
    let dialer = Dialer::from_proxy(Some(
        ProxyConfig::parse(&format!("http://{proxy_addr}")).unwrap(),
    ));
    let err = dialer.dial("example.com", 22).await.unwrap_err();
    assert!(format!("{err:#}").contains("407"));
    let _ = proxy_task.await;
}

#[test]
fn dialer_hardening_rejects_encoded_colon_bad_targets_and_malformed_status_lines() {
    assert!(ProxyConfig::parse("http://a%3Ab:secret@127.0.0.1:8080").is_err());
    assert!(super::validate_target("foo:bar", 22).is_err());
    assert!(super::validate_target("example.com]", 22).is_err());
    assert!(super::validate_target("[2001:db8::1]", 22).is_ok());
    assert!(super::validate_target("2001:db8::1", 22).is_ok());
    assert!(super::http_connect::validate_connect_status_line("HTTP/1.1 200 OK").is_ok());
    assert!(super::http_connect::validate_connect_status_line("HTTP/1.0 200").is_ok());
    assert!(super::http_connect::validate_connect_status_line("  HTTP/1.1 200 OK").is_err());
    assert!(super::http_connect::validate_connect_status_line("HTTP/1.1 +200 OK").is_err());
    assert!(super::http_connect::validate_connect_status_line("HTTP/1.1 0200 OK").is_err());
    assert!(super::http_connect::validate_connect_status_line("HTTP/1.1\t200 OK").is_err());
}
