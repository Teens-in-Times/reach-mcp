//! Pure-Tokio HTTP CONNECT tunnel dialer with strict CRLF-injection defense and bounded header drain.

use super::{DIAL_TIMEOUT, OutboundDialer, ProxyConfig, format_host_port, validate_target};
use anyhow::{Context, Result, bail, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub struct HttpConnectDialer {
    proxy: ProxyConfig,
}

impl HttpConnectDialer {
    pub fn new(proxy: ProxyConfig) -> Self {
        Self { proxy }
    }

    async fn handshake(&self, stream: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        let authority = format_host_port(host, port);
        ensure!(
            !authority.contains(['\r', '\n', '\0', ' ', '\t']),
            "HTTP CONNECT authority contains forbidden whitespace or control characters"
        );
        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some(auth) = &self.proxy.auth {
            ensure!(
                !auth.username.contains(['\r', '\n', '\0', ':'])
                    && !auth.password.contains(['\r', '\n', '\0']),
                "HTTP proxy credentials contain forbidden characters"
            );
            let encoded = encode_base64(format!("{}:{}", auth.username, auth.password).as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;

        // Read strictly one byte at a time until `\r\n\r\n` so we never over-read past the
        // HTTP response headers into the tunnelled protocol payload (e.g. SSH banner).
        let mut header_buf = Vec::with_capacity(256);
        while !header_buf.ends_with(b"\r\n\r\n") {
            ensure!(
                header_buf.len() < MAX_RESPONSE_HEADER_BYTES,
                "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
            );
            let byte = stream
                .read_u8()
                .await
                .context("HTTP CONNECT proxy closed before completing response headers")?;
            header_buf.push(byte);
        }
        let header_text = std::str::from_utf8(&header_buf)
            .context("HTTP CONNECT proxy returned non-UTF-8 headers")?;
        let status_line = header_text
            .split("\r\n")
            .next()
            .context("HTTP CONNECT proxy returned empty response")?;
        validate_connect_status_line(status_line)?;
        Ok(())
    }
}

fn sanitize_proxy_fragment(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

pub(super) fn validate_connect_status_line(status_line: &str) -> Result<()> {
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .with_context(|| {
            format!(
                "HTTP CONNECT proxy returned invalid status line: '{}'",
                sanitize_proxy_fragment(status_line)
            )
        })?;
    let code_str = rest.split_once(' ').map_or(rest, |(c, _)| c);
    ensure!(
        code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()),
        "HTTP CONNECT proxy returned invalid status code '{}'",
        sanitize_proxy_fragment(code_str)
    );
    let code: u16 = code_str.parse().with_context(|| {
        format!(
            "HTTP CONNECT proxy returned invalid status code '{}'",
            sanitize_proxy_fragment(code_str)
        )
    })?;
    if !(200..=299).contains(&code) {
        bail!("HTTP CONNECT proxy rejected tunnel with status {code}");
    }
    Ok(())
}

/// Pure-Rust RFC 4648 standard Base64 encoder (avoids adding an extra crate dependency).
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

impl OutboundDialer for HttpConnectDialer {
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        validate_target(host, port)?;
        let proxy_addr = self.proxy.connect_addr();
        let fut = async {
            let mut stream = TcpStream::connect(&proxy_addr)
                .await
                .with_context(|| format!("could not connect to HTTP proxy {}", self.proxy))?;
            let _ = stream.set_nodelay(true);
            self.handshake(&mut stream, host, port).await?;
            Ok(stream)
        };
        tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .context("HTTP CONNECT proxy dial timed out")?
    }
}
