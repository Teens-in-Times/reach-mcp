//! Unit tests for `reach-connect`'s shared internal test infrastructure (`tests/support/`).
//!
//! Verifies `CachedPkiPool::global()` singleton semantics + zero-regen TLS 1.3 / mTLS / SPKI-pin
//! handshakes and `ScriptedDuplexStream` sub-record fragmentation + mid-frame EOF/error injection
//! for two-record PQ ClientHello SNI peek and WebSocket streams.

pub(crate) mod support;

use crate::relay::{
    server::sni::{PrefixedStream, peek_client_hello_sni},
    ws::{DEFAULT_WS_PATH, client_handshake, server_handshake},
};
use rustls_pki_types::ServerName;
use std::io;
use support::{CachedPkiPool, ScriptedDuplexStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn synthetic_pq_two_record_client_hello(sni: &str) -> Vec<u8> {
    let mut sni_list = Vec::new();
    sni_list.push(0x00);
    sni_list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni.as_bytes());

    let mut exts = Vec::new();
    // Simulated PQ X25519MLKEM768 key_share (0x0033) BEFORE SNI so SNI lands in record #2!
    let pq_len = 1216usize;
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(pq_len as u16).to_be_bytes());
    exts.resize(exts.len() + pq_len, 0x5A);
    // SNI extension (0x0000) placed after 1,216 B PQ share
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_list.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_list);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let l = body.len();
    hs.extend_from_slice(&[
        ((l >> 16) & 0xff) as u8,
        ((l >> 8) & 0xff) as u8,
        (l & 0xff) as u8,
    ]);
    hs.extend_from_slice(&body);

    let split = 700usize;
    let mut wire = Vec::new();
    for part in [&hs[..split], &hs[split..]] {
        wire.extend_from_slice(&[0x16, 0x03, 0x03]);
        wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
        wire.extend_from_slice(part);
    }
    wire
}

#[tokio::test]
async fn cached_pki_pool_is_singleton_and_completes_tls13_mtls_and_spki_pin_over_scripted_duplex() {
    let p1 = CachedPkiPool::global();
    let p2 = CachedPkiPool::global();
    assert!(
        std::ptr::eq(p1, p2),
        "CachedPkiPool::global() must reuse OnceLock instance"
    );
    assert_ne!(p1.server.spki_sha256, p1.server_rotated.spki_sha256);
    assert_eq!(p1.server.spki_sha256_hex.len(), 64);

    // 1. SPKI-pinned TLS 1.3 handshake fragmented across small chunks + Pending yields.
    let (client_io, server_io) = ScriptedDuplexStream::pair(65_536);
    let client_io = client_io
        .with_write_chunks(&[1, 5, 29, 127], Some(251))
        .with_read_chunks(&[3, 19, 83], Some(199))
        .with_pending_interleaving(true);
    let acceptor = TlsAcceptor::from(p1.tls13_server_config());
    let connector = TlsConnector::from(p1.tls13_spki_pinned_client_config());
    let sni = ServerName::try_from("relay.reach.test").expect("valid sni");

    let (c_res, s_res) = tokio::join!(
        connector.connect(sni, client_io),
        acceptor.accept(server_io)
    );
    let mut c_tls = c_res.expect("SPKI-pinned client TLS 1.3 handshake");
    let mut s_tls = s_res.expect("server TLS 1.3 accept");
    c_tls.write_all(b"ping-pq").await.expect("tls write");
    c_tls.flush().await.expect("tls flush");
    let mut buf = [0u8; 7];
    s_tls.read_exact(&mut buf).await.expect("tls read");
    assert_eq!(&buf, b"ping-pq");

    // 2. Required mTLS handshake succeeds for trusted client, fails for untrusted_client.
    let (mc_io, ms_io) = ScriptedDuplexStream::pair(65_536);
    let mtls_acceptor = TlsAcceptor::from(p1.tls13_mtls_server_config());
    let mtls_connector = TlsConnector::from(p1.tls13_mtls_client_config());
    let sni2 = ServerName::try_from("localhost").expect("localhost sni");
    let (mc_ok, ms_ok) = tokio::join!(
        mtls_connector.connect(sni2.clone(), mc_io),
        mtls_acceptor.accept(ms_io)
    );
    assert!(
        mc_ok.is_ok() && ms_ok.is_ok(),
        "trusted mTLS client must succeed"
    );

    let (bad_c_io, bad_s_io) = ScriptedDuplexStream::pair(65_536);
    let bad_connector = TlsConnector::from(p1.tls13_untrusted_mtls_client_config());
    let (bad_c_res, bad_s_res) = tokio::join!(
        async {
            match bad_connector.connect(sni2, bad_c_io).await {
                Ok(mut stream) => {
                    let mut one = [0u8; 1];
                    stream.read(&mut one).await.map(|_| ())
                }
                Err(e) => Err(e),
            }
        },
        mtls_acceptor.accept(bad_s_io)
    );
    assert!(
        bad_s_res.is_err() || bad_c_res.is_err(),
        "untrusted mTLS client signed by alt_ca must be rejected"
    );
}

#[tokio::test]
async fn scripted_duplex_fragments_two_record_pq_client_hello_and_injects_mid_stream_faults() {
    let wire = synthetic_pq_two_record_client_hello("Node-PQ.Reach.INTERNAL");
    assert!(wire.len() > 1250);

    // 1. Sub-header 1-byte / 3-byte / 17-byte splits across both TLS records + Pending yields.
    let (mut writer, reader) = ScriptedDuplexStream::pair(16_384);
    let mut reader = reader
        .with_read_chunks(&[1, 3, 2, 17, 64, 5, 311], Some(113))
        .with_pending_interleaving(true);
    let expected = wire.clone();
    let send_task = tokio::spawn(async move {
        writer
            .write_all(&wire)
            .await
            .expect("write full client hello");
        writer.shutdown().await.expect("shutdown writer");
    });

    let peek = peek_client_hello_sni(&mut reader)
        .await
        .expect("peek fragmented two-record PQ ClientHello");
    assert_eq!(peek.sni.as_deref(), Some("node-pq.reach.internal"));
    let mut replayed = PrefixedStream::new(peek.raw_buf, reader);
    let mut all = Vec::new();
    replayed
        .read_to_end(&mut all)
        .await
        .expect("drain replayed stream");
    send_task.await.expect("join writer");
    assert_eq!(all, expected);

    // 2. Forced premature EOF mid-second-record fails cleanly without hanging.
    let (mut w_eof, r_eof) = ScriptedDuplexStream::pair(16_384);
    let mut r_eof = r_eof
        .with_read_chunks(&[7, 19], Some(61))
        .force_read_eof_after(710);
    w_eof
        .write_all(&expected)
        .await
        .expect("write before forced eof");
    let eof_err = peek_client_hello_sni(&mut r_eof).await;
    assert!(
        eof_err.is_err(),
        "truncated 2nd record must fail SNI peek cleanly"
    );
    assert_eq!(r_eof.bytes_read(), 710);

    // 3. WebSocket frame fragmented + mid-payload ConnectionReset fault injection.
    let (c_raw, s_raw) = ScriptedDuplexStream::pair(65_536);
    let (c_ws_res, s_ws_res) = tokio::join!(
        client_handshake(c_raw, "relay.reach.test", DEFAULT_WS_PATH),
        server_handshake(
            s_raw
                .with_read_chunks(&[2, 11, 23], Some(64))
                .force_read_error_after(320, io::ErrorKind::ConnectionReset),
            DEFAULT_WS_PATH
        ),
    );
    let mut c_ws = c_ws_res.expect("ws client handshake");
    let mut s_ws = s_ws_res.expect("ws server handshake");
    let big_payload = vec![0xABu8; 1024];
    let _ = c_ws.write_all(&big_payload).await;
    let _ = c_ws.flush().await;

    let mut sink = vec![0u8; 1024];
    let mut saw_reset = false;
    for _ in 0..16 {
        match s_ws.read(&mut sink).await {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                saw_reset = true;
                break;
            }
        }
    }
    assert!(
        saw_reset,
        "expected injected mid-frame ConnectionReset on WS stream"
    );

    // 4. Write-side chunking + forced mid-write BrokenPipe fault injection.
    let (w_fault, mut r_sink) = ScriptedDuplexStream::pair(4096);
    let mut w_fault = w_fault
        .with_write_chunks(&[5, 7], Some(8))
        .force_write_error_after(16, io::ErrorKind::BrokenPipe);
    let write_err = w_fault
        .write_all(&[0x5Au8; 64])
        .await
        .expect_err("expected forced BrokenPipe after 16 bytes");
    assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(w_fault.bytes_written(), 16);
    let mut drained = vec![0u8; 16];
    r_sink
        .read_exact(&mut drained)
        .await
        .expect("read exact 16 bytes written before fault");
    assert_eq!(drained, vec![0x5Au8; 16]);
}
