//! Pure-Tokio HTTP CONNECT tunnel dialer with strict CRLF-injection defense and bounded header drain.

use super::{DIAL_TIMEOUT, OutboundDialer, ProxyConfig, format_host_port, validate_target};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const PEEK_CHUNK_BYTES: usize = 4096;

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
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", auth.username, auth.password).as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;

        let mut remaining_budget = MAX_RESPONSE_HEADER_BYTES;
        loop {
            ensure!(
                remaining_budget >= 4,
                "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
            );
            let header_buf = read_connect_response_bounded(stream, remaining_budget).await?;
            remaining_budget = remaining_budget.saturating_sub(header_buf.len());
            let line_end = header_buf
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(header_buf.len());
            // Validate only the HTTP status line as UTF-8/ASCII so RFC 9110 obs-text (0x80..=0xFF)
            // in corporate proxy header fields (e.g. Via / Server) does not break tunneling.
            let status_line = std::str::from_utf8(&header_buf[..line_end])
                .context("HTTP CONNECT proxy returned non-UTF-8 status line")?;
            let code = parse_connect_status_code(status_line)?;
            if (100..=199).contains(&code) {
                continue;
            }
            if !(200..=299).contains(&code) {
                bail!("HTTP CONNECT proxy rejected tunnel with status {code}");
            }
            return Ok(());
        }
    }
}

/// Return the byte offset immediately after the first `\r\n\r\n` terminator in `buf`.
#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let rel = buf[i..buf.len() - 3].iter().position(|&b| b == b'\r')?;
        let pos = i + rel;
        if &buf[pos..pos + 4] == b"\r\n\r\n" {
            return Some(pos + 4);
        }
        i = pos + 1;
    }
    None
}

/// Drain the HTTP CONNECT response headers up to and including `\r\n\r\n` using `TcpStream::peek`
/// and exact consumption (`PERF-03`), avoiding 1-byte `read_u8` syscall overhead while
/// guaranteeing zero tunnel payload over-read past `\r\n\r\n`.
async fn read_connect_response_bounded(
    stream: &mut TcpStream,
    max_header_bytes: usize,
) -> Result<Vec<u8>> {
    let mut header_buf = Vec::with_capacity(512);
    let mut peek_buf = [0u8; PEEK_CHUNK_BYTES];

    loop {
        ensure!(
            header_buf.len() < max_header_bytes,
            "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
        );
        let remaining_budget = max_header_bytes - header_buf.len();
        let max_peek = remaining_budget.min(peek_buf.len());
        let n = stream
            .peek(&mut peek_buf[..max_peek])
            .await
            .context("HTTP CONNECT proxy closed before completing response headers")?;
        if n == 0 {
            bail!("HTTP CONNECT proxy closed before completing response headers");
        }

        let tail_start = header_buf.len().saturating_sub(3);
        let prefix = &header_buf[tail_start..];
        let prefix_len = prefix.len();
        let boundary_end = if prefix_len > 0 {
            let head_take = n.min(3);
            let mut boundary = [0u8; 6];
            boundary[..prefix_len].copy_from_slice(prefix);
            boundary[prefix_len..prefix_len + head_take].copy_from_slice(&peek_buf[..head_take]);
            find_header_end(&boundary[..prefix_len + head_take]).map(|end| end - prefix_len)
        } else {
            None
        };

        if let Some(consume) = boundary_end.or_else(|| find_header_end(&peek_buf[..n])) {
            ensure!(
                header_buf.len() + consume <= max_header_bytes,
                "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
            );
            let old_len = header_buf.len();
            header_buf.resize(old_len + consume, 0);
            stream
                .read_exact(&mut header_buf[old_len..])
                .await
                .context("HTTP CONNECT proxy closed before completing response headers")?;
            return Ok(header_buf);
        }

        if header_buf.len() + n >= max_header_bytes {
            bail!("HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes");
        }

        let consume = if n > 3 { n - 3 } else { 1 };
        ensure!(
            header_buf.len() + consume < max_header_bytes,
            "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
        );
        let old_len = header_buf.len();
        header_buf.resize(old_len + consume, 0);
        stream
            .read_exact(&mut header_buf[old_len..])
            .await
            .context("HTTP CONNECT proxy closed before completing response headers")?;
        ensure!(
            header_buf.len() < max_header_bytes,
            "HTTP CONNECT proxy response headers exceeded {MAX_RESPONSE_HEADER_BYTES} bytes"
        );
    }
}

fn sanitize_proxy_fragment(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

fn parse_connect_status_code(status_line: &str) -> Result<u16> {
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
    code_str.parse().with_context(|| {
        format!(
            "HTTP CONNECT proxy returned invalid status code '{}'",
            sanitize_proxy_fragment(code_str)
        )
    })
}

#[cfg(test)]
pub(super) fn validate_connect_status_line(status_line: &str) -> Result<()> {
    let code = parse_connect_status_code(status_line)?;
    if !(200..=299).contains(&code) {
        bail!("HTTP CONNECT proxy rejected tunnel with status {code}");
    }
    Ok(())
}

impl OutboundDialer for HttpConnectDialer {
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        validate_target(host, port)?;
        let fut = async {
            let mut stream = crate::net_util::happy_eyeballs_connect(
                &self.proxy.host,
                self.proxy.port,
                DIAL_TIMEOUT,
            )
            .await
            .with_context(|| format!("could not connect to HTTP proxy {}", self.proxy))?;
            self.handshake(&mut stream, host, port).await?;
            Ok(stream)
        };
        tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .context("HTTP CONNECT proxy dial timed out")?
    }
}
