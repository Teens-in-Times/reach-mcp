//! HTTP/1.1 framing, upstream response header validation/rewriting, and single-request
//! stream forwarding engine for `relay::gateway`.
//!
//! Security guarantees:
//! - Validates upstream HTTP/1.1 status lines and headers, rejecting bare LF/CR, obs-fold,
//!   conflicting `Transfer-Encoding` + `Content-Length`, duplicate mismatched `Content-Length`,
//!   and forbidden `Connection` header nominations.
//! - Forces `Connection: close` on every non-WebSocket HTTP response and shuts down the local
//!   socket immediately at the exact end of the framed response body (`Content-Length`,
//!   `Transfer-Encoding: chunked`, `HEAD`/`204`/`304`, or EOF) even if an untrusted remote peer
//!   attempts to keep its inner TLS stream open.
//! - Does not apply a short first-byte timeout while waiting for an upstream HTTP response head
//!   so long-running MCP tool executions (up to 300s) succeed, while enforcing `HEAD_READ_TIMEOUT`
//!   once the first byte of a response head arrives.

use anyhow::{Context, Result, bail, ensure};
use std::{collections::HashSet, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

use crate::forward::copy_bidirectional_with_cancel;

pub(super) const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const LOCAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const UPSTREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

const MAX_RESPONSE_HEAD_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_INTERIM_RESPONSES: usize = 4;
const STREAM_COPY_CHUNK_BYTES: usize = 16 * 1024;
const CHUNK_COALESCE_FLUSH_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    WebSocketUpgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedResponseHead {
    Interim(Vec<u8>),
    SwitchingProtocols(Vec<u8>),
    Final {
        rewritten_head: Vec<u8>,
        framing: ResponseBodyFraming,
        is_sse: bool,
    },
}

pub(super) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

pub(crate) fn is_http_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(super) async fn write_http_json_response(
    stream: &mut TcpStream,
    status_line: &str,
    body_json: &str,
    head_only: bool,
) -> Result<()> {
    write_http_json_response_with_headers(stream, status_line, "", body_json, head_only).await
}

pub(super) async fn write_http_unauthorized_json_response(
    stream: &mut TcpStream,
    body_json: &str,
    head_only: bool,
) -> Result<()> {
    write_http_json_response_with_headers(
        stream,
        "401 Unauthorized",
        "WWW-Authenticate: Bearer realm=\"reach-gateway\"\r\nCache-Control: no-store\r\n",
        body_json,
        head_only,
    )
    .await
}

async fn write_http_json_response_with_headers(
    stream: &mut TcpStream,
    status_line: &str,
    extra_headers: &str,
    body_json: &str,
    head_only: bool,
) -> Result<()> {
    let resp = if head_only {
        format!(
            "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_json.len()
        )
    } else {
        format!(
            "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        )
    };
    tokio::time::timeout(LOCAL_WRITE_TIMEOUT, stream.write_all(resp.as_bytes()))
        .await
        .context("timed out writing local gateway HTTP response")??;
    let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, stream.shutdown()).await;
    Ok(())
}

fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn split_crlf_lines(mut buf: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
        out.push(&buf[..pos]);
        buf = &buf[pos + 2..];
    }
    out.push(buf);
    out
}

fn parse_and_rewrite_response_head(
    head_bytes: &[u8],
    request_is_head: bool,
    allow_ws_upgrade: bool,
) -> Result<ParsedResponseHead> {
    let Some(stripped) = head_bytes.strip_suffix(b"\r\n\r\n") else {
        bail!("malformed upstream HTTP response terminator");
    };
    let lines = split_crlf_lines(stripped);
    let Some((&status_line, header_lines)) = lines.split_first() else {
        bail!("missing upstream HTTP status line");
    };
    if status_line.iter().any(|&b| b < 0x20 || b == 0x7f) {
        bail!("invalid control byte in upstream HTTP status line");
    }
    let is_http11 = status_line.starts_with(b"HTTP/1.1 ");
    let is_http10 = status_line.starts_with(b"HTTP/1.0 ");
    ensure!(
        (is_http11 || is_http10) && status_line.len() >= 12,
        "unsupported upstream HTTP version or malformed status line"
    );
    let code_bytes = &status_line[9..12];
    ensure!(
        code_bytes.iter().all(|b| b.is_ascii_digit())
            && (status_line.len() == 12 || status_line.get(12) == Some(&b' ')),
        "invalid upstream HTTP status code syntax"
    );
    let status_code = u16::from(code_bytes[0] - b'0') * 100
        + u16::from(code_bytes[1] - b'0') * 10
        + u16::from(code_bytes[2] - b'0');
    ensure!(
        (100..=599).contains(&status_code),
        "out-of-range upstream HTTP status code {status_code}"
    );

    let mut has_transfer_encoding = false;
    let mut content_length: Option<u64> = None;
    let mut is_sse = false;
    let mut upgrade_seen = false;
    let mut upgrade_websocket = false;
    let mut connection_has_upgrade = false;
    let mut connection_nominated: HashSet<String> = HashSet::new();
    let mut raw_headers: Vec<(String, &[u8])> = Vec::new();

    for &line in header_lines {
        ensure!(
            !line.is_empty(),
            "unexpected empty line in upstream headers"
        );
        ensure!(
            !matches!(line.first(), Some(b' ' | b'\t')),
            "obs-fold header continuation in upstream response rejected"
        );
        if line.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            bail!("invalid control character in upstream header");
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            bail!("malformed upstream HTTP header line");
        };
        let name_bytes = &line[..colon];
        ensure!(
            !name_bytes.is_empty() && name_bytes.iter().copied().all(is_http_token_char),
            "invalid upstream HTTP header name"
        );
        let lower = String::from_utf8_lossy(name_bytes).to_ascii_lowercase();
        let val_trimmed = trim_ascii_ows(&line[colon + 1..]);

        match lower.as_str() {
            "content-type" => {
                let media_type = match val_trimmed.iter().position(|&b| b == b';') {
                    Some(semi) => trim_ascii_ows(&val_trimmed[..semi]),
                    None => val_trimmed,
                };
                if media_type.eq_ignore_ascii_case(b"text/event-stream") {
                    is_sse = true;
                }
                raw_headers.push((lower, line));
            }
            "transfer-encoding" => {
                ensure!(
                    !is_http10 && status_code >= 200 && !matches!(status_code, 204 | 304),
                    "Transfer-Encoding forbidden for upstream HTTP version or status"
                );
                let val_str = std::str::from_utf8(val_trimmed)
                    .context("non-ASCII upstream Transfer-Encoding")?;
                ensure!(
                    !has_transfer_encoding && val_str.eq_ignore_ascii_case("chunked"),
                    "unsupported or duplicate upstream Transfer-Encoding"
                );
                has_transfer_encoding = true;
            }
            "content-length" => {
                let val_str = std::str::from_utf8(val_trimmed)
                    .context("non-ASCII upstream Content-Length")?;
                for part in val_str.split(',') {
                    let p = part.trim();
                    ensure!(
                        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()),
                        "invalid upstream Content-Length header"
                    );
                    let parsed_len = p
                        .parse::<u64>()
                        .context("upstream Content-Length overflow")?;
                    if let Some(prev) = content_length {
                        ensure!(
                            prev == parsed_len,
                            "conflicting duplicate upstream Content-Length headers"
                        );
                    }
                    content_length = Some(parsed_len);
                }
            }
            "connection" | "proxy-connection" => {
                let val_str =
                    std::str::from_utf8(val_trimmed).context("non-ASCII upstream Connection")?;
                for tok in val_str.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    ensure!(
                        !matches!(
                            t.as_str(),
                            "content-length"
                                | "transfer-encoding"
                                | "content-encoding"
                                | "content-type"
                                | "trailer"
                        ),
                        "forbidden upstream Connection header nomination '{t}'"
                    );
                    if t == "upgrade" {
                        connection_has_upgrade = true;
                    }
                    if !t.is_empty() {
                        connection_nominated.insert(t);
                    }
                }
            }
            "upgrade" => {
                if !upgrade_seen {
                    upgrade_seen = true;
                    upgrade_websocket = val_trimmed.eq_ignore_ascii_case(b"websocket");
                } else {
                    upgrade_websocket = false;
                }
                raw_headers.push((lower, line));
            }
            _ => {
                raw_headers.push((lower, line));
            }
        }
    }

    ensure!(
        !(has_transfer_encoding && content_length.is_some()),
        "upstream sent conflicting Transfer-Encoding and Content-Length"
    );

    if status_code == 101 {
        ensure!(
            allow_ws_upgrade
                && upgrade_websocket
                && connection_has_upgrade
                && !has_transfer_encoding
                && content_length.is_none(),
            "unexpected or invalid upstream 101 Switching Protocols"
        );
        let mut out = Vec::with_capacity(head_bytes.len() + 32);
        out.extend_from_slice(status_line);
        out.extend_from_slice(b"\r\nConnection: Upgrade\r\n");
        for (lower, line) in raw_headers {
            if matches!(lower.as_str(), "keep-alive" | "te" | "trailer") {
                continue;
            }
            if lower != "upgrade" && connection_nominated.contains(&lower) {
                continue;
            }
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        return Ok(ParsedResponseHead::SwitchingProtocols(out));
    }

    if (100..200).contains(&status_code) {
        ensure!(
            !has_transfer_encoding && content_length.is_none(),
            "invalid framing header on upstream 1xx response"
        );
        let mut out = Vec::with_capacity(head_bytes.len() + 16);
        out.extend_from_slice(status_line);
        out.extend_from_slice(b"\r\n");
        for (lower, line) in raw_headers {
            if matches!(lower.as_str(), "upgrade" | "keep-alive" | "te" | "trailer")
                || connection_nominated.contains(&lower)
            {
                continue;
            }
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        return Ok(ParsedResponseHead::Interim(out));
    }

    let mut out = Vec::with_capacity(head_bytes.len() + 48);
    out.extend_from_slice(status_line);
    out.extend_from_slice(b"\r\nConnection: close\r\n");
    if has_transfer_encoding {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    } else if let Some(cl) = content_length {
        out.extend_from_slice(format!("Content-Length: {cl}\r\n").as_bytes());
    }
    for (lower, line) in raw_headers {
        if matches!(lower.as_str(), "upgrade" | "keep-alive" | "te" | "trailer")
            || connection_nominated.contains(&lower)
        {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");

    let framing = if request_is_head || matches!(status_code, 204 | 304) {
        ResponseBodyFraming::None
    } else if has_transfer_encoding {
        ResponseBodyFraming::Chunked
    } else if let Some(cl) = content_length {
        ResponseBodyFraming::ContentLength(cl)
    } else {
        ResponseBodyFraming::UntilEof
    };

    Ok(ParsedResponseHead::Final {
        rewritten_head: out,
        framing,
        is_sse,
    })
}

async fn write_timed<W: AsyncWrite + Unpin>(
    dst: &mut W,
    data: &[u8],
    timeout_dur: Duration,
    stop: &CancellationToken,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let res = tokio::select! {
        _ = stop.cancelled() => bail!("gateway stopped"),
        res = tokio::time::timeout(timeout_dur, dst.write_all(data)) => res,
    };
    res.context("gateway stream write timed out")??;
    Ok(())
}

async fn flush_timed<W: AsyncWrite + Unpin>(
    dst: &mut W,
    timeout_dur: Duration,
    stop: &CancellationToken,
) -> Result<()> {
    let res = tokio::select! {
        _ = stop.cancelled() => bail!("gateway stopped"),
        res = tokio::time::timeout(timeout_dur, dst.flush()) => res,
    };
    res.context("gateway stream flush timed out")??;
    Ok(())
}

struct BufferedStreamReader<R> {
    buf: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> BufferedStreamReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            buf: prefix,
            pos: 0,
            inner,
        }
    }

    fn has_buffered(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn take_remaining(&mut self) -> Vec<u8> {
        let out = self.buf[self.pos..].to_vec();
        self.buf.clear();
        self.pos = 0;
        out
    }

    fn compact_if_empty(&mut self) {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    async fn fill_more(
        &mut self,
        deadline: Option<tokio::time::Instant>,
        max_read: usize,
        stop: &CancellationToken,
    ) -> Result<usize> {
        let mut tmp = [0u8; 4096];
        let cap = max_read.min(tmp.len()).max(1);
        let n = if let Some(dl) = deadline {
            tokio::select! {
                _ = stop.cancelled() => bail!("gateway stopped"),
                res = tokio::time::timeout_at(dl, self.inner.read(&mut tmp[..cap])) => {
                    res.context("timed out reading HTTP header bytes")??
                }
            }
        } else {
            tokio::select! {
                _ = stop.cancelled() => bail!("gateway stopped"),
                res = self.inner.read(&mut tmp[..cap]) => res?,
            }
        };
        if n > 0 {
            if self.pos > 0 && self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_response_head(&mut self, stop: &CancellationToken) -> Result<Vec<u8>> {
        let mut header_deadline: Option<tokio::time::Instant> = None;
        loop {
            let unread = &self.buf[self.pos..];
            if let Some(end) = find_header_end(unread) {
                ensure!(
                    end <= MAX_RESPONSE_HEAD_BYTES,
                    "upstream HTTP response header exceeds 64 KiB"
                );
                let head = unread[..end].to_vec();
                self.pos += end;
                self.compact_if_empty();
                return Ok(head);
            }
            ensure!(
                unread.len() < MAX_RESPONSE_HEAD_BYTES,
                "upstream HTTP response header exceeds 64 KiB"
            );
            if !unread.is_empty() && header_deadline.is_none() {
                header_deadline = Some(tokio::time::Instant::now() + HEAD_READ_TIMEOUT);
            }
            let max_chunk = (MAX_RESPONSE_HEAD_BYTES + 4).saturating_sub(unread.len());
            let n = self.fill_more(header_deadline, max_chunk, stop).await?;
            ensure!(
                n > 0,
                "unexpected EOF while reading upstream HTTP response headers"
            );
        }
    }

    async fn read_crlf_line(
        &mut self,
        max_len: usize,
        stop: &CancellationToken,
    ) -> Result<Vec<u8>> {
        loop {
            let unread = &self.buf[self.pos..];
            for (idx, &b) in unread.iter().enumerate() {
                if b == b'\n' {
                    ensure!(
                        idx > 0 && unread[idx - 1] == b'\r',
                        "bare LF in HTTP chunked framing rejected"
                    );
                    let end = idx + 1;
                    ensure!(end <= max_len, "HTTP chunked framing line exceeds limit");
                    let line = unread[..end].to_vec();
                    self.pos += end;
                    self.compact_if_empty();
                    return Ok(line);
                }
                if idx > 0 && unread[idx - 1] == b'\r' {
                    bail!("bare CR in HTTP chunked framing rejected");
                }
            }
            ensure!(
                unread.len() < max_len,
                "HTTP chunked framing line exceeds limit"
            );
            let n = self
                .fill_more(None, max_len.saturating_sub(unread.len()) + 2, stop)
                .await?;
            ensure!(n > 0, "unexpected EOF inside HTTP chunked body");
        }
    }

    async fn expect_crlf(&mut self, stop: &CancellationToken) -> Result<()> {
        while self.buf.len().saturating_sub(self.pos) < 2 {
            let n = self.fill_more(None, 4096, stop).await?;
            ensure!(n > 0, "unexpected EOF expecting chunk trailing CRLF");
        }
        let pair = [self.buf[self.pos], self.buf[self.pos + 1]];
        ensure!(pair == *b"\r\n", "missing CRLF after HTTP chunk payload");
        self.pos += 2;
        self.compact_if_empty();
        Ok(())
    }

    async fn copy_exact_to<W: AsyncWrite + Unpin>(
        &mut self,
        dst: &mut W,
        mut rem: u64,
        write_timeout: Duration,
        stop: &CancellationToken,
    ) -> Result<()> {
        if rem == 0 {
            return Ok(());
        }
        if self.has_buffered() {
            let avail = self.buf.len() - self.pos;
            let take_n = (rem.min(avail as u64)) as usize;
            write_timed(
                dst,
                &self.buf[self.pos..self.pos + take_n],
                write_timeout,
                stop,
            )
            .await?;
            self.pos += take_n;
            self.compact_if_empty();
            rem -= take_n as u64;
        }
        let mut scratch = [0u8; STREAM_COPY_CHUNK_BYTES];
        while rem > 0 {
            let cap = (rem.min(scratch.len() as u64)) as usize;
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway stopped"),
                res = self.inner.read(&mut scratch[..cap]) => res?,
            };
            ensure!(
                n > 0,
                "unexpected EOF before framed HTTP body completed ({rem} bytes remaining)"
            );
            write_timed(dst, &scratch[..n], write_timeout, stop).await?;
            rem -= n as u64;
        }
        Ok(())
    }

    async fn copy_until_eof<W: AsyncWrite + Unpin>(
        &mut self,
        dst: &mut W,
        write_timeout: Duration,
        stop: &CancellationToken,
    ) -> Result<()> {
        if self.has_buffered() {
            let tail = self.take_remaining();
            write_timed(dst, &tail, write_timeout, stop).await?;
            flush_timed(dst, write_timeout, stop).await?;
        }
        let mut scratch = [0u8; STREAM_COPY_CHUNK_BYTES];
        loop {
            let n = tokio::select! {
                _ = stop.cancelled() => bail!("gateway stopped"),
                res = self.inner.read(&mut scratch) => res?,
            };
            if n == 0 {
                break;
            }
            write_timed(dst, &scratch[..n], write_timeout, stop).await?;
            flush_timed(dst, write_timeout, stop).await?;
        }
        Ok(())
    }
}

async fn forward_chunked_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    src: &mut BufferedStreamReader<R>,
    dst: &mut W,
    write_timeout: Duration,
    reject_trailing_buffered: bool,
    immediate_flush: bool,
    stop: &CancellationToken,
) -> Result<()> {
    let mut unflushed_bytes = 0usize;
    loop {
        let size_line = src.read_crlf_line(MAX_CHUNK_LINE_BYTES, stop).await?;
        let line_no_crlf = &size_line[..size_line.len().saturating_sub(2)];
        let size_part = match line_no_crlf.iter().position(|&b| b == b';') {
            Some(semi) => trim_ascii_ows(&line_no_crlf[..semi]),
            None => line_no_crlf,
        };
        ensure!(
            !size_part.is_empty()
                && size_part.len() <= 16
                && size_part.iter().all(|b| b.is_ascii_hexdigit()),
            "invalid HTTP chunk-size line"
        );
        let size_str = std::str::from_utf8(size_part).context("non-ASCII chunk size")?;
        let chunk_size = u64::from_str_radix(size_str, 16).context("HTTP chunk-size overflow")?;

        write_timed(dst, &size_line, write_timeout, stop).await?;
        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let trl = src.read_crlf_line(MAX_CHUNK_LINE_BYTES, stop).await?;
                trailer_bytes = trailer_bytes.saturating_add(trl.len());
                ensure!(
                    trailer_bytes <= MAX_TRAILER_BYTES,
                    "HTTP chunked trailers exceed 16 KiB"
                );
                if trl == b"\r\n" {
                    write_timed(dst, &trl, write_timeout, stop).await?;
                    break;
                }
                validate_chunked_trailer_line(&trl)?;
                write_timed(dst, &trl, write_timeout, stop).await?;
            }
            flush_timed(dst, write_timeout, stop).await?;
            if reject_trailing_buffered && src.has_buffered() {
                bail!("HTTP pipelining after chunked request body rejected");
            }
            return Ok(());
        }

        src.copy_exact_to(dst, chunk_size, write_timeout, stop)
            .await?;
        src.expect_crlf(stop).await?;
        write_timed(dst, b"\r\n", write_timeout, stop).await?;
        unflushed_bytes = unflushed_bytes
            .saturating_add(size_line.len())
            .saturating_add(usize::try_from(chunk_size).unwrap_or(usize::MAX))
            .saturating_add(2);
        if immediate_flush || !src.has_buffered() || unflushed_bytes >= CHUNK_COALESCE_FLUSH_BYTES {
            flush_timed(dst, write_timeout, stop).await?;
            unflushed_bytes = 0;
        }
    }
}

async fn forward_framed_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    tls_rd: R,
    local_wr: &mut W,
    request_is_head: bool,
    wrote_to_local: &mut bool,
    stop: &CancellationToken,
) -> Result<()> {
    let mut reader = BufferedStreamReader::new(Vec::new(), tls_rd);
    let mut interims = 0usize;
    let (rewritten_head, framing, is_sse) = loop {
        let raw_head = reader.read_response_head(stop).await?;
        match parse_and_rewrite_response_head(&raw_head, request_is_head, false)? {
            ParsedResponseHead::Interim(head) => {
                interims += 1;
                ensure!(
                    interims <= MAX_INTERIM_RESPONSES,
                    "too many upstream 1xx interim responses"
                );
                *wrote_to_local = true;
                write_timed(local_wr, &head, LOCAL_WRITE_TIMEOUT, stop).await?;
                flush_timed(local_wr, LOCAL_WRITE_TIMEOUT, stop).await?;
            }
            ParsedResponseHead::SwitchingProtocols(_) => {
                bail!("unexpected 101 Switching Protocols on non-upgrade request");
            }
            ParsedResponseHead::Final {
                rewritten_head,
                framing,
                is_sse,
            } => break (rewritten_head, framing, is_sse),
        }
    };

    *wrote_to_local = true;
    write_timed(local_wr, &rewritten_head, LOCAL_WRITE_TIMEOUT, stop).await?;
    match framing {
        ResponseBodyFraming::None => {
            flush_timed(local_wr, LOCAL_WRITE_TIMEOUT, stop).await?;
        }
        ResponseBodyFraming::ContentLength(cl) => {
            reader
                .copy_exact_to(local_wr, cl, LOCAL_WRITE_TIMEOUT, stop)
                .await?;
            flush_timed(local_wr, LOCAL_WRITE_TIMEOUT, stop).await?;
        }
        ResponseBodyFraming::Chunked => {
            if is_sse || !reader.has_buffered() {
                flush_timed(local_wr, LOCAL_WRITE_TIMEOUT, stop).await?;
            }
            forward_chunked_body(
                &mut reader,
                local_wr,
                LOCAL_WRITE_TIMEOUT,
                false,
                is_sse,
                stop,
            )
            .await?;
        }
        ResponseBodyFraming::UntilEof => {
            flush_timed(local_wr, LOCAL_WRITE_TIMEOUT, stop).await?;
            reader
                .copy_until_eof(local_wr, LOCAL_WRITE_TIMEOUT, stop)
                .await?;
        }
    }
    let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local_wr.shutdown()).await;
    Ok(())
}

enum ExchangeFault {
    ClientBadRequest(anyhow::Error),
    ClientDisconnected,
    Upstream(anyhow::Error),
}

/// Drive a single strictly-framed HTTP/1.1 request/response (or WebSocket upgrade) exchange.
///
/// Transport contract:
/// - Enforces one request per downstream TCP connection (`Connection: close`) and rejects any
///   pipelined trailing bytes beyond the framed request body.
/// - Does not support downstream TCP half-close (`SHUT_WR` before reading the response): once the
///   request body completes, an EOF (`Ok(0)`) or error on `local_rd` is treated as immediate client
///   disconnect so aborted MCP tool calls and closed SSE streams cancel slow upstreams promptly.
#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_gateway_upstream_exchange<U: AsyncRead + AsyncWrite + Unpin>(
    mut local: TcpStream,
    mut upstream: U,
    peer_name: &str,
    request_is_head: bool,
    body_framing: RequestBodyFraming,
    rewritten_head: Vec<u8>,
    body_tail: Vec<u8>,
    stop: &CancellationToken,
) -> Result<()> {
    let send_prefix_with_head = matches!(body_framing, RequestBodyFraming::ContentLength(_));
    let write_res = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        res = tokio::time::timeout(UPSTREAM_WRITE_TIMEOUT, async {
            upstream.write_all(&rewritten_head).await?;
            if send_prefix_with_head && !body_tail.is_empty() {
                upstream.write_all(&body_tail).await?;
            }
            upstream.flush().await
        }) => res,
    };
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let _ = write_http_json_response(
                &mut local,
                "502 Bad Gateway",
                r#"{"error":"failed writing request head to upstream peer"}"#,
                request_is_head,
            )
            .await;
            return Err(err).with_context(|| {
                format!("gateway peer '{peer_name}' upstream request write failed")
            });
        }
        Err(_) => {
            let _ = write_http_json_response(
                &mut local,
                "504 Gateway Timeout",
                r#"{"error":"timed out writing request head to upstream peer"}"#,
                request_is_head,
            )
            .await;
            bail!("gateway peer '{peer_name}' upstream request write timed out");
        }
    }

    if body_framing == RequestBodyFraming::WebSocketUpgrade {
        let mut reader = BufferedStreamReader::new(Vec::new(), upstream);
        let mut interims = 0usize;
        let parsed = loop {
            let raw_head = match reader.read_response_head(stop).await {
                Ok(h) => h,
                Err(err) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "502 Bad Gateway",
                        r#"{"error":"invalid or truncated WebSocket response from upstream peer"}"#,
                        false,
                    )
                    .await;
                    return Err(err);
                }
            };
            match parse_and_rewrite_response_head(&raw_head, false, true) {
                Ok(ParsedResponseHead::Interim(head)) => {
                    interims += 1;
                    if interims > MAX_INTERIM_RESPONSES {
                        let _ = write_http_json_response(
                            &mut local,
                            "502 Bad Gateway",
                            r#"{"error":"too many upstream 1xx responses"}"#,
                            false,
                        )
                        .await;
                        bail!("too many upstream 1xx responses");
                    }
                    write_timed(&mut local, &head, LOCAL_WRITE_TIMEOUT, stop).await?;
                    flush_timed(&mut local, LOCAL_WRITE_TIMEOUT, stop).await?;
                }
                Ok(other) => break other,
                Err(err) => {
                    let _ = write_http_json_response(
                        &mut local,
                        "502 Bad Gateway",
                        r#"{"error":"invalid WebSocket upgrade response from upstream peer"}"#,
                        false,
                    )
                    .await;
                    return Err(err);
                }
            }
        };
        match parsed {
            ParsedResponseHead::SwitchingProtocols(head) => {
                write_timed(&mut local, &head, LOCAL_WRITE_TIMEOUT, stop).await?;
                let ws_tail = reader.take_remaining();
                if !ws_tail.is_empty() {
                    write_timed(&mut local, &ws_tail, LOCAL_WRITE_TIMEOUT, stop).await?;
                }
                flush_timed(&mut local, LOCAL_WRITE_TIMEOUT, stop).await?;
                let mut raw_upstream = reader.inner;
                let _ = copy_bidirectional_with_cancel(&mut local, &mut raw_upstream, stop).await?;
                return Ok(());
            }
            ParsedResponseHead::Final {
                rewritten_head: resp_head,
                framing,
                is_sse,
            } => {
                write_timed(&mut local, &resp_head, LOCAL_WRITE_TIMEOUT, stop).await?;
                match framing {
                    ResponseBodyFraming::None => {}
                    ResponseBodyFraming::ContentLength(cl) => {
                        reader
                            .copy_exact_to(&mut local, cl, LOCAL_WRITE_TIMEOUT, stop)
                            .await?;
                    }
                    ResponseBodyFraming::Chunked => {
                        if is_sse || !reader.has_buffered() {
                            flush_timed(&mut local, LOCAL_WRITE_TIMEOUT, stop).await?;
                        }
                        forward_chunked_body(
                            &mut reader,
                            &mut local,
                            LOCAL_WRITE_TIMEOUT,
                            false,
                            is_sse,
                            stop,
                        )
                        .await?;
                    }
                    ResponseBodyFraming::UntilEof => {
                        reader
                            .copy_until_eof(&mut local, LOCAL_WRITE_TIMEOUT, stop)
                            .await?;
                    }
                }
                flush_timed(&mut local, LOCAL_WRITE_TIMEOUT, stop).await?;
                let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local.shutdown()).await;
                return Ok(());
            }
            ParsedResponseHead::Interim(_) => return Ok(()),
        }
    }

    let (local_rd, mut local_wr) = tokio::io::split(local);
    let (tls_rd, mut tls_wr) = tokio::io::split(upstream);

    let req_body_fut = async move {
        match body_framing {
            RequestBodyFraming::None | RequestBodyFraming::WebSocketUpgrade => Ok(local_rd),
            RequestBodyFraming::ContentLength(cl) => {
                ensure!(
                    (body_tail.len() as u64) <= cl,
                    "HTTP pipelining or unexpected trailing bytes rejected"
                );
                let rem = cl - body_tail.len() as u64;
                if rem > 0 {
                    let mut reader = BufferedStreamReader::new(Vec::new(), local_rd);
                    reader
                        .copy_exact_to(&mut tls_wr, rem, UPSTREAM_WRITE_TIMEOUT, stop)
                        .await?;
                    flush_timed(&mut tls_wr, UPSTREAM_WRITE_TIMEOUT, stop).await?;
                    ensure!(
                        !reader.has_buffered(),
                        "HTTP pipelining or unexpected trailing bytes rejected"
                    );
                    Ok(reader.inner)
                } else {
                    Ok(local_rd)
                }
            }
            RequestBodyFraming::Chunked => {
                let mut reader = BufferedStreamReader::new(body_tail, local_rd);
                forward_chunked_body(
                    &mut reader,
                    &mut tls_wr,
                    UPSTREAM_WRITE_TIMEOUT,
                    true,
                    false,
                    stop,
                )
                .await?;
                Ok(reader.inner)
            }
        }
    };

    let mut wrote_to_local = false;
    let exchange_res: std::result::Result<(), ExchangeFault> = {
        let resp_fut = forward_framed_response(
            tls_rd,
            &mut local_wr,
            request_is_head,
            &mut wrote_to_local,
            stop,
        );
        tokio::pin!(req_body_fut);
        tokio::pin!(resp_fut);

        let phase1 = tokio::select! {
            req_res = &mut req_body_fut => {
                req_res.map(Some).map_err(ExchangeFault::ClientBadRequest)
            }
            resp_res = &mut resp_fut => {
                resp_res.map(|()| None).map_err(ExchangeFault::Upstream)
            }
        };

        match phase1 {
            Ok(Some(mut local_rd)) => {
                // Standard HTTP/MCP clients keep both socket halves open until the response ends,
                // while socket close with an empty recv buffer emits FIN (`Ok(0)`). Treating `Ok(0)`
                // as immediate client abort tears down slow upstream executions without delay.
                let mut probe = [0u8; 16];
                tokio::select! {
                    resp_res = &mut resp_fut => resp_res.map_err(ExchangeFault::Upstream),
                    probe_res = local_rd.read(&mut probe) => match probe_res {
                        Ok(0) | Err(_) => Err(ExchangeFault::ClientDisconnected),
                        Ok(_) => Err(ExchangeFault::ClientBadRequest(anyhow::anyhow!(
                            "HTTP pipelining or unexpected trailing bytes rejected"
                        ))),
                    },
                }
            }
            Ok(None) => Ok(()),
            Err(fault) => Err(fault),
        }
    };

    match exchange_res {
        Ok(()) | Err(ExchangeFault::ClientDisconnected) => Ok(()),
        Err(ExchangeFault::ClientBadRequest(err)) => {
            if !wrote_to_local && !stop.is_cancelled() {
                let err_json = r#"{"error":"invalid, truncated, or pipelined HTTP request body"}"#;
                let body_part = if request_is_head { "" } else { err_json };
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_part}",
                    err_json.len()
                );
                let _ =
                    write_timed(&mut local_wr, resp.as_bytes(), LOCAL_WRITE_TIMEOUT, stop).await;
                let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local_wr.shutdown()).await;
            }
            Err(err)
        }
        Err(ExchangeFault::Upstream(err)) => {
            if !wrote_to_local && !stop.is_cancelled() {
                let err_json =
                    r#"{"error":"invalid or truncated HTTP response from upstream peer"}"#;
                let body_part = if request_is_head { "" } else { err_json };
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_part}",
                    err_json.len()
                );
                let _ =
                    write_timed(&mut local_wr, resp.as_bytes(), LOCAL_WRITE_TIMEOUT, stop).await;
                let _ = tokio::time::timeout(LOCAL_WRITE_TIMEOUT, local_wr.shutdown()).await;
            }
            Err(err)
        }
    }
}

fn validate_chunked_trailer_line(trl_with_crlf: &[u8]) -> Result<()> {
    ensure!(
        trl_with_crlf.ends_with(b"\r\n") && trl_with_crlf.len() > 2,
        "malformed HTTP chunked trailer line terminator"
    );
    let line = &trl_with_crlf[..trl_with_crlf.len() - 2];
    ensure!(
        !matches!(line.first(), Some(b' ' | b'\t')),
        "obs-fold continuation in HTTP chunked trailer rejected"
    );
    if line.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        bail!("invalid control character in HTTP chunked trailer");
    }
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        bail!("malformed HTTP chunked trailer field (missing ':')");
    };
    let name_bytes = &line[..colon];
    ensure!(
        !name_bytes.is_empty() && name_bytes.iter().copied().all(is_http_token_char),
        "invalid HTTP chunked trailer field name"
    );
    let lower = String::from_utf8_lossy(name_bytes).to_ascii_lowercase();
    ensure!(
        !matches!(
            lower.as_str(),
            "transfer-encoding"
                | "content-length"
                | "host"
                | "authorization"
                | "proxy-authorization"
                | "connection"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
                | "cookie"
                | "set-cookie"
                | "content-encoding"
                | "content-type"
                | "content-range"
        ),
        "forbidden framing, routing, or auth header '{}' in HTTP chunked trailer",
        lower
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FlushCountingWriter {
        buf: Vec<u8>,
        flushes: usize,
    }

    impl FlushCountingWriter {
        fn new() -> Self {
            Self {
                buf: Vec::new(),
                flushes: 0,
            }
        }
    }

    impl AsyncWrite for FlushCountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.buf.extend_from_slice(data);
            std::task::Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flushes += 1;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn chunked_forwarding_flushes_sse_per_chunk_and_coalesces_non_sse_batches() {
        let sse_head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n";
        let json_head =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            parse_and_rewrite_response_head(sse_head, false, false).unwrap(),
            ParsedResponseHead::Final { is_sse: true, .. }
        ));
        assert!(matches!(
            parse_and_rewrite_response_head(json_head, false, false).unwrap(),
            ParsedResponseHead::Final { is_sse: false, .. }
        ));

        let batched_chunks = b"4\r\ndata\r\n4\r\nmore\r\n4\r\nlast\r\n0\r\n\r\n";
        let stop = CancellationToken::new();

        // SSE (`immediate_flush = true`): flushes every single chunk + final 0 terminator (4 flushes).
        let empty_sse: &[u8] = &[];
        let mut sse_src = BufferedStreamReader::new(batched_chunks.to_vec(), empty_sse);
        let mut sse_dst = FlushCountingWriter::new();
        forward_chunked_body(
            &mut sse_src,
            &mut sse_dst,
            LOCAL_WRITE_TIMEOUT,
            false,
            true,
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(sse_dst.buf, batched_chunks);
        assert_eq!(sse_dst.flushes, 4);

        // Non-SSE (`immediate_flush = false`): coalesces buffered small chunks into 1 flush at 0\r\n\r\n!
        let empty_bin: &[u8] = &[];
        let mut bin_src = BufferedStreamReader::new(batched_chunks.to_vec(), empty_bin);
        let mut bin_dst = FlushCountingWriter::new();
        forward_chunked_body(
            &mut bin_src,
            &mut bin_dst,
            LOCAL_WRITE_TIMEOUT,
            false,
            false,
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(bin_dst.buf, batched_chunks);
        assert_eq!(bin_dst.flushes, 1);
    }

    #[tokio::test]
    async fn rejects_304_chunked_and_forbidden_or_malformed_chunked_trailers() {
        let bad_304 = b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(
            parse_and_rewrite_response_head(bad_304, false, false).is_err(),
            "304 Not Modified with Transfer-Encoding: chunked must be rejected"
        );

        let stop = CancellationToken::new();
        let empty: &[u8] = &[];

        // Benign trailer (e.g. Server-Timing / gRPC status) forwards intact.
        let ok_trl = b"3\r\nabc\r\n0\r\nServer-Timing: app;dur=1.4\r\ngrpc-status: 0\r\n\r\n";
        let mut ok_src = BufferedStreamReader::new(ok_trl.to_vec(), empty);
        let mut ok_dst = FlushCountingWriter::new();
        forward_chunked_body(
            &mut ok_src,
            &mut ok_dst,
            LOCAL_WRITE_TIMEOUT,
            true,
            false,
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(ok_dst.buf, ok_trl);

        // Forbidden framing/routing/auth trailers and malformed/CTL lines are rejected before writing the bad trailer.
        for bad in [
            &b"0\r\nContent-Length: 99\r\n\r\n"[..],
            &b"0\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"0\r\nHost: evil.example.com\r\n\r\n"[..],
            &b"0\r\nAuthorization: Bearer stolen\r\n\r\n"[..],
            &b"0\r\n obs-fold: 1\r\n\r\n"[..],
            &b"0\r\nmissing-colon\r\n\r\n"[..],
            &b"0\r\nX-Bad: nul\0byte\r\n\r\n"[..],
        ] {
            let mut src = BufferedStreamReader::new(bad.to_vec(), empty);
            let mut dst = FlushCountingWriter::new();
            assert!(
                forward_chunked_body(&mut src, &mut dst, LOCAL_WRITE_TIMEOUT, true, false, &stop)
                    .await
                    .is_err(),
                "must reject trailer payload: {:?}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(
                dst.buf, b"0\r\n",
                "rejected trailer line must never be written downstream"
            );
        }
    }
}
