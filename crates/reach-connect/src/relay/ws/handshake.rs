//! RFC 6455 HTTP/1.1 Upgrade handshake for client and server WebSocket streams.

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::frame::Role;
use super::{MAX_WS_HEADER_BYTES, WsStream};
use crate::crypto::{ct_eq, random_bytes, websocket_accept_key};

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos])?.to_owned();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        ensure!(
            buf.len() < MAX_WS_HEADER_BYTES,
            "WebSocket HTTP header exceeds {MAX_WS_HEADER_BYTES} bytes"
        );
        let n = stream.read(&mut tmp).await?;
        ensure!(n > 0, "EOF during WebSocket HTTP upgrade handshake");
        let allowed = (MAX_WS_HEADER_BYTES - buf.len()).min(n);
        buf.extend_from_slice(&tmp[..allowed]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos])?.to_owned();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        ensure!(
            allowed == n,
            "WebSocket HTTP header exceeds {MAX_WS_HEADER_BYTES} bytes"
        );
    }
}

fn header_value_unique<'a>(head: &'a str, name: &str) -> Result<Option<&'a str>> {
    let mut found = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            ensure!(found.is_none(), "duplicate WebSocket header '{name}'");
            found = Some(v.trim());
        }
    }
    Ok(found)
}

fn connection_has_upgrade(head: &str) -> bool {
    head.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("Connection")
        {
            return v
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        }
        false
    })
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    path: &str,
) -> Result<WsStream<S>> {
    ensure!(
        !host.is_empty() && !host.chars().any(|c| c.is_control() || c.is_whitespace()),
        "WebSocket Host header must be non-empty without whitespace or control characters"
    );
    ensure!(
        path.starts_with('/') && !path.chars().any(|c| c.is_control() || c.is_whitespace()),
        "WebSocket path must start with '/' without whitespace or control characters"
    );
    let key_bytes = random_bytes::<16>()?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let expected_accept = websocket_accept_key(&ws_key);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_head(&mut stream).await?;
    let status = head.lines().next().unwrap_or("");
    ensure!(
        status == "HTTP/1.1 101" || status.starts_with("HTTP/1.1 101 "),
        "unexpected WebSocket upgrade status line"
    );
    ensure!(
        header_value_unique(&head, "Upgrade")?.is_some_and(|v| v.eq_ignore_ascii_case("websocket")),
        "missing Upgrade: websocket header"
    );
    ensure!(
        connection_has_upgrade(&head),
        "missing Connection: Upgrade header"
    );
    let got_accept = header_value_unique(&head, "Sec-WebSocket-Accept")?.unwrap_or("");
    ensure!(
        ct_eq(got_accept.as_bytes(), expected_accept.as_bytes()),
        "invalid Sec-WebSocket-Accept header"
    );
    Ok(WsStream::new(stream, Role::Client, leftover))
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    expected_path: &str,
) -> Result<WsStream<S>> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let req_line = head.lines().next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    if parts.next() != Some("GET")
        || parts.next() != Some(expected_path)
        || parts.next() != Some("HTTP/1.1")
        || parts.next().is_some()
    {
        bail!("invalid WebSocket upgrade request line");
    }
    ensure!(
        header_value_unique(&head, "Upgrade")?.is_some_and(|v| v.eq_ignore_ascii_case("websocket")),
        "missing Upgrade: websocket header"
    );
    ensure!(
        connection_has_upgrade(&head),
        "missing Connection: Upgrade header"
    );
    ensure!(
        header_value_unique(&head, "Sec-WebSocket-Version")? == Some("13"),
        "unsupported Sec-WebSocket-Version"
    );
    let ws_key = header_value_unique(&head, "Sec-WebSocket-Key")?
        .ok_or_else(|| anyhow::anyhow!("missing Sec-WebSocket-Key header"))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(ws_key)
        .map_err(|_| anyhow::anyhow!("invalid base64 in Sec-WebSocket-Key"))?;
    ensure!(
        decoded.len() == 16,
        "Sec-WebSocket-Key must decode to 16 bytes"
    );
    let accept = websocket_accept_key(ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(WsStream::new(stream, Role::Server, leftover))
}
