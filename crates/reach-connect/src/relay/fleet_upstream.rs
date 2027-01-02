//! Bounded HTTP/1.1, RFC 9112 chunked body, and SSE JSON-RPC transport helpers for `/fleet/mcp`.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

use super::{
    gateway::PreparedPeer,
    gateway_auth::BrokerToken,
    gateway_http::{
        LOCAL_WRITE_TIMEOUT, RequestBodyFraming, UPSTREAM_WRITE_TIMEOUT, find_header_end,
    },
    gateway_routes::{RouteDialOutcome, dial_peer_routes},
};
use crate::{forward::MeteredStream, status::ConnectStatus};

pub(super) const MAX_FLEET_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const REQUEST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct UpstreamHttpResponse {
    pub(super) status_code: u16,
    pub(super) content_type: String,
    pub(super) session_id: Option<String>,
    pub(super) body: Vec<u8>,
}

pub(super) async fn write_http_json_with_extra_header(
    local: &mut TcpStream,
    status: &str,
    extra_header: Option<(&str, &str)>,
    body: &str,
) -> Result<()> {
    let extra = match extra_header {
        Some((k, v)) => format!("{k}: {v}\r\n"),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.write_all(resp.as_bytes())).await;
    let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.shutdown()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_upstream_mcp_json(
    peer: &PreparedPeer,
    broker_token: &BrokerToken,
    session_id: Option<&str>,
    user_agent: Option<&str>,
    forward_headers: &[(String, String)],
    payload: &Value,
    status: Option<&ConnectStatus>,
    stop: &CancellationToken,
) -> Result<UpstreamHttpResponse> {
    let body_bytes = serde_json::to_vec(payload)?;
    let mut head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n{}",
        body_bytes.len(),
        broker_token.header_line()
    );
    if let Some(sid) = session_id {
        ensure!(
            sid.bytes().all(|b| (0x21..0x7f).contains(&b)),
            "invalid control or whitespace byte in upstream Mcp-Session-Id"
        );
        head.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    if let Some(ua) = user_agent {
        ensure!(
            ua.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "invalid control byte in upstream User-Agent"
        );
        head.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    for (k, v) in forward_headers {
        ensure!(
            !k.is_empty()
                && k.bytes().all(|b| b > 0x20 && b < 0x7f && b != b':')
                && v.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "invalid control byte in forwarded header"
        );
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    let _stream_guard = status.map(ConnectStatus::enter_stream);
    let upstream = match dial_peer_routes(&peer.name, &peer.routes, stop).await {
        RouteDialOutcome::Connected(dialed) => dialed.stream,
        RouteDialOutcome::Cancelled => bail!("gateway shutting down"),
        RouteDialOutcome::Failed { err, .. } => return Err(err),
    };

    if let Some(st) = status {
        let metrics = st.metrics();
        let mut metered = MeteredStream::new(
            upstream,
            Arc::clone(&metrics.bytes_rx),
            Arc::clone(&metrics.bytes_tx),
        );
        execute_upstream_http_io(&mut metered, head.as_bytes(), &body_bytes, stop).await
    } else {
        let mut stream = upstream;
        execute_upstream_http_io(&mut stream, head.as_bytes(), &body_bytes, stop).await
    }
}

async fn execute_upstream_http_io<S>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
    stop: &CancellationToken,
) -> Result<UpstreamHttpResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.write_all(head))
        .await
        .context("timed out writing upstream MCP request head")??;
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.write_all(body))
        .await
        .context("timed out writing upstream MCP request body")??;
    tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, stream.flush())
        .await
        .context("timed out flushing upstream MCP request")??;

    // Read full response head + body (up to MAX_UPSTREAM_RESPONSE_BYTES; no short first-byte
    // timeout because MCP tool calls may run for minutes).
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let head_end;
    loop {
        if let Some(end) = find_header_end(&raw) {
            head_end = end;
            break;
        }
        ensure!(
            raw.len() < 64 * 1024,
            "upstream HTTP response head too large"
        );
        let n = tokio::select! {
            _ = stop.cancelled() => bail!("gateway shutting down"),
            r = stream.read(&mut chunk) => r.context("failed reading upstream MCP response head")?,
        };
        ensure!(
            n > 0,
            "upstream closed connection before sending HTTP headers"
        );
        raw.extend_from_slice(&chunk[..n]);
    }

    let head_str = std::str::from_utf8(&raw[..head_end - 4])
        .context("upstream HTTP response head is not UTF-8")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    ensure!(
        status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 "),
        "unsupported or malformed upstream HTTP status line"
    );
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed upstream HTTP status line"))?;

    let mut content_type = String::new();
    let mut session_id = None;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let v = val.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = v.to_ascii_lowercase();
            } else if name.eq_ignore_ascii_case("mcp-session-id")
                && !v.is_empty()
                && v.len() <= 256
                && v.bytes().all(|b| b > 0x20 && b < 0x7f)
            {
                session_id = Some(v.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                let cl = v
                    .parse::<usize>()
                    .context("malformed upstream Content-Length header")?;
                if let Some(prev) = content_length {
                    ensure!(
                        prev == cl,
                        "conflicting duplicate upstream Content-Length headers"
                    );
                }
                content_length = Some(cl);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
                ensure!(
                    v.eq_ignore_ascii_case("chunked"),
                    "unsupported upstream Transfer-Encoding '{v}'"
                );
                is_chunked = true;
            }
        }
    }
    ensure!(
        !(has_transfer_encoding && content_length.is_some()),
        "upstream response contains conflicting Transfer-Encoding and Content-Length headers"
    );

    let mut tail = raw.split_off(head_end);
    let body_out = if is_chunked {
        read_chunked_body(stream, tail, MAX_UPSTREAM_RESPONSE_BYTES, stop).await?
    } else if let Some(cl) = content_length {
        ensure!(
            cl <= MAX_UPSTREAM_RESPONSE_BYTES,
            "upstream MCP response exceeds 16 MiB cap"
        );
        while tail.len() < cl {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway shutting down"),
                r = stream.read(&mut chunk) => r.context("failed reading upstream MCP body")?,
            };
            ensure!(
                n > 0,
                "upstream closed connection before sending full Content-Length body"
            );
            tail.extend_from_slice(&chunk[..n]);
        }
        tail.truncate(cl);
        tail
    } else if matches!(status_code, 202 | 204 | 304) {
        Vec::new()
    } else {
        ensure!(
            tail.len() <= MAX_UPSTREAM_RESPONSE_BYTES,
            "upstream MCP response exceeds 16 MiB cap"
        );
        loop {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway shutting down"),
                r = stream.read(&mut chunk) => r.context("failed reading upstream MCP body")?,
            };
            if n == 0 {
                break;
            }
            ensure!(
                tail.len().saturating_add(n) <= MAX_UPSTREAM_RESPONSE_BYTES,
                "upstream MCP response exceeds 16 MiB cap"
            );
            tail.extend_from_slice(&chunk[..n]);
        }
        tail
    };

    Ok(UpstreamHttpResponse {
        status_code,
        content_type,
        session_id,
        body: body_out,
    })
}

pub(super) fn extract_rpc_object(
    resp: &UpstreamHttpResponse,
    expected_id: Option<&Value>,
) -> Result<Value> {
    if resp.content_type.contains("text/event-stream") {
        let text =
            std::str::from_utf8(&resp.body).context("upstream SSE response is not valid UTF-8")?;
        let mut last_rpc: Option<Value> = None;
        let mut cur_data = String::new();
        for raw_line in text.lines().chain(std::iter::once("")) {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                let payload = cur_data.trim();
                if !payload.is_empty()
                    && let Ok(val) = serde_json::from_str::<Value>(payload)
                    && (val.get("result").is_some() || val.get("error").is_some())
                {
                    match expected_id {
                        Some(eid) => {
                            if val.get("id") == Some(eid) {
                                return Ok(val);
                            }
                        }
                        None => {
                            last_rpc = Some(val);
                        }
                    }
                }
                cur_data.clear();
            } else if let Some(rest) = line.strip_prefix("data:") {
                if !cur_data.is_empty() {
                    cur_data.push('\n');
                }
                cur_data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        if expected_id.is_some() {
            bail!("upstream SSE stream contained no JSON-RPC response matching request id");
        }
        last_rpc.ok_or_else(|| anyhow!("upstream SSE stream contained no JSON-RPC response event"))
    } else {
        serde_json::from_slice(&resp.body).context("upstream MCP response is not valid JSON")
    }
}

pub(super) async fn read_bounded_request_body(
    local: &mut TcpStream,
    framing: RequestBodyFraming,
    mut buf: Vec<u8>,
    stop: &CancellationToken,
) -> std::result::Result<Option<Vec<u8>>, String> {
    match framing {
        RequestBodyFraming::None => {
            if !buf.is_empty() {
                return Err("HTTP pipelining or unexpected request body rejected".to_owned());
            }
            Ok(Some(Vec::new()))
        }
        RequestBodyFraming::WebSocketUpgrade => {
            Err("WebSocket Upgrade is not supported on /fleet/mcp".to_owned())
        }
        RequestBodyFraming::ContentLength(cl) => {
            let Ok(target_len) = usize::try_from(cl) else {
                return Err("Content-Length overflow".to_owned());
            };
            if target_len > MAX_FLEET_REQUEST_BODY_BYTES {
                return Err(format!(
                    "request body ({target_len} B) exceeds {MAX_FLEET_REQUEST_BODY_BYTES} B limit"
                ));
            }
            if buf.len() > target_len {
                return Err("HTTP pipelining past Content-Length rejected".to_owned());
            }
            let deadline = tokio::time::Instant::now() + REQUEST_BODY_READ_TIMEOUT;
            let mut tmp = [0u8; 8192];
            while buf.len() < target_len {
                let want = (target_len - buf.len()).min(tmp.len());
                let n = tokio::select! {
                    _ = stop.cancelled() => return Ok(None),
                    res = tokio::time::timeout_at(deadline, local.read(&mut tmp[..want])) => match res {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => return Err(format!("request body read error: {e}")),
                        Err(_) => return Err("timed out reading request body".to_owned()),
                    }
                };
                if n == 0 {
                    return Err("truncated HTTP request body".to_owned());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Some(buf))
        }
        RequestBodyFraming::Chunked => {
            match tokio::time::timeout(
                REQUEST_BODY_READ_TIMEOUT,
                read_chunked_body(local, buf, MAX_FLEET_REQUEST_BODY_BYTES, stop),
            )
            .await
            {
                Ok(Ok(out)) => Ok(Some(out)),
                Ok(Err(e)) => Err(format!("chunked request body error: {e}")),
                Err(_) => Err("timed out reading chunked request body".to_owned()),
            }
        }
    }
}

pub(super) async fn read_chunked_body<S>(
    stream: &mut S,
    mut buf: Vec<u8>,
    max_bytes: usize,
    stop: &CancellationToken,
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        // Read until chunk-size line CRLF.
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            ensure!(buf.len() < 4096, "chunk size line too long");
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("cancelled"),
                r = stream.read(&mut tmp) => r?,
            };
            ensure!(n > 0, "unexpected EOF in chunk size line");
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..crlf])
            .context("non-UTF-8 chunk size line")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        ensure!(
            !size_line.is_empty() && size_line.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid hex chunk size"
        );
        let chunk_size = usize::from_str_radix(size_line, 16).context("invalid hex chunk size")?;
        buf.drain(..crlf + 2);

        if chunk_size == 0 {
            // Drain optional trailers ending in a terminating empty CRLF line.
            loop {
                if buf.starts_with(b"\r\n") {
                    break;
                }
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                ensure!(buf.len() < 16 * 1024, "chunked trailer too large");
                let n = tokio::select! {
                    _ = stop.cancelled() => bail!("cancelled"),
                    r = stream.read(&mut tmp) => r?,
                };
                ensure!(n > 0, "unexpected EOF in chunked trailer");
                buf.extend_from_slice(&tmp[..n]);
            }
            return Ok(out);
        }

        ensure!(
            out.len().saturating_add(chunk_size) <= max_bytes,
            "chunked body exceeds {max_bytes} B limit"
        );
        let need = chunk_size + 2;
        while buf.len() < need {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("cancelled"),
                r = stream.read(&mut tmp) => r?,
            };
            ensure!(n > 0, "unexpected EOF inside chunk payload");
            buf.extend_from_slice(&tmp[..n]);
        }
        ensure!(
            &buf[chunk_size..chunk_size + 2] == b"\r\n",
            "missing CRLF after chunk payload"
        );
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..need);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_rpc_object_parses_sse_event_stream() {
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n";
        let resp = UpstreamHttpResponse {
            status_code: 200,
            content_type: "text/event-stream".to_owned(),
            session_id: Some("sess-1".to_owned()),
            body: sse.to_vec(),
        };
        let v = extract_rpc_object(&resp, Some(&json!(7))).unwrap();
        assert_eq!(v["result"]["content"][0]["text"], "ok");
    }

    #[tokio::test]
    async fn read_chunked_body_rejects_truncated_trailer_eof_and_accepts_complete_trailers() {
        let stop = CancellationToken::new();
        let mut truncated: &[u8] = b"2\r\nok\r\n0\r\n";
        let err = read_chunked_body(&mut truncated, Vec::new(), 1024, &stop)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("unexpected EOF in chunked trailer"),
            "{err:#}"
        );

        let mut complete: &[u8] = b"2\r\nok\r\n0\r\nX-Test: 1\r\n\r\n";
        let out = read_chunked_body(&mut complete, Vec::new(), 1024, &stop)
            .await
            .unwrap();
        assert_eq!(out, b"ok");
    }
}
