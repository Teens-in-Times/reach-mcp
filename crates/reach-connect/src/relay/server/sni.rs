//! Pure-safe RFC 8446 / RFC 6066 TLS ClientHello SNI peek parser with PQ fragmentation support.

#![forbid(unsafe_code)]

use anyhow::{Result, bail, ensure};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

pub const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_TLS_RECORD_LEN: usize = 16_384;
/// Multi-record ClientHello reassembly cap (`32,832 B`): permits a post-quantum hybrid
/// `ClientHello` spanning up to 2 full `0x16` TLS records (`2 * 16,384 + 64` record header slack)
/// while keeping individual TLS records strictly bounded at `MAX_TLS_RECORD_LEN` (16,384 B).
pub const MAX_PREFIX_BUF: usize = 2 * MAX_TLS_RECORD_LEN + 64;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Result of peeking the initial TLS ClientHello record(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloPeek {
    pub sni: Option<String>,
    pub raw_buf: Vec<u8>,
}

/// Async stream wrapper that replays already-read prefix bytes before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                // Free the ClientHello prefix buffer immediately once fully replayed.
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Peek one or more TLS Handshake records until the complete `ClientHello` message is buffered,
/// preserving every byte verbatim in `raw_buf` so downstream TLS terminators lose nothing.
pub async fn peek_client_hello_sni<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<ClientHelloPeek> {
    tokio::time::timeout(CLIENT_HELLO_TIMEOUT, peek_client_hello_inner(stream))
        .await
        .map_err(|_| anyhow::anyhow!("TLS ClientHello peek timed out"))?
}

async fn peek_client_hello_inner<S: AsyncRead + Unpin>(stream: &mut S) -> Result<ClientHelloPeek> {
    let mut raw_buf = Vec::new();
    let mut hs_buf = Vec::new();
    let mut expected_hs_len: Option<usize> = None;

    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        let content_type = hdr[0];
        let ver_major = hdr[1];
        let ver_minor = hdr[2];
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));

        ensure!(
            content_type == TLS_CONTENT_HANDSHAKE,
            "expected TLS handshake record (0x16), got 0x{content_type:02x}"
        );
        ensure!(
            ver_major == 0x03 && (0x01..=0x03).contains(&ver_minor),
            "unsupported TLS record version {ver_major}.{ver_minor}"
        );
        ensure!(
            rec_len > 0 && rec_len <= MAX_TLS_RECORD_LEN,
            "invalid TLS record length {rec_len}"
        );
        let next_raw_len = raw_buf
            .len()
            .checked_add(5)
            .and_then(|n| n.checked_add(rec_len))
            .ok_or_else(|| anyhow::anyhow!("TLS ClientHello prefix length overflow"))?;
        ensure!(
            next_raw_len <= MAX_PREFIX_BUF,
            "TLS ClientHello prefix exceeds {MAX_PREFIX_BUF} bytes"
        );

        raw_buf.extend_from_slice(&hdr);
        let start = raw_buf.len();
        raw_buf.resize(start + rec_len, 0);
        stream.read_exact(&mut raw_buf[start..]).await?;

        // Fast path: single-record ClientHello (99%+ of connections) avoids allocating/copying `hs_buf`.
        if hs_buf.is_empty() && start == 5 {
            let rec = &raw_buf[5..];
            if rec[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                bail!("expected TLS ClientHello (0x01), got 0x{:02x}", rec[0]);
            }
            if rec.len() >= 4 {
                let hs_len =
                    (usize::from(rec[1]) << 16) | (usize::from(rec[2]) << 8) | usize::from(rec[3]);
                ensure!(
                    hs_len > 0
                        && hs_len
                            .checked_add(4)
                            .is_some_and(|total| total <= 2 * MAX_TLS_RECORD_LEN),
                    "invalid ClientHello length {hs_len}"
                );
                if rec.len() >= 4 + hs_len {
                    let sni = parse_client_hello_sni(&rec[4..4 + hs_len])?;
                    return Ok(ClientHelloPeek { sni, raw_buf });
                }
                expected_hs_len = Some(hs_len);
            }
            // Fragmented across multiple TLS records (e.g., PQ hybrid): promote into `hs_buf`.
            hs_buf.extend_from_slice(rec);
            continue;
        }

        hs_buf.extend_from_slice(&raw_buf[start..]);

        if hs_buf[0] != TLS_HANDSHAKE_CLIENT_HELLO {
            bail!("expected TLS ClientHello (0x01), got 0x{:02x}", hs_buf[0]);
        }

        if expected_hs_len.is_none() && hs_buf.len() >= 4 {
            let hs_len = (usize::from(hs_buf[1]) << 16)
                | (usize::from(hs_buf[2]) << 8)
                | usize::from(hs_buf[3]);
            ensure!(
                hs_len > 0
                    && hs_len
                        .checked_add(4)
                        .is_some_and(|total| total <= 2 * MAX_TLS_RECORD_LEN),
                "invalid ClientHello length {hs_len}"
            );
            expected_hs_len = Some(hs_len);
        }

        if let Some(hs_len) = expected_hs_len
            && hs_buf.len() >= 4 + hs_len
        {
            let sni = parse_client_hello_sni(&hs_buf[4..4 + hs_len])?;
            return Ok(ClientHelloPeek { sni, raw_buf });
        }
    }
}

/// Validate and normalize a DNS hostname for SNI routing.
pub fn validate_sni_hostname(raw: &str) -> Result<String> {
    ensure!(
        (1..=253).contains(&raw.len()),
        "SNI hostname length must be 1..=253"
    );
    ensure!(raw.is_ascii(), "SNI hostname must be ASCII");
    let lower = raw.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        bail!("SNI hostname must not be an IP literal");
    }
    let bytes = lower.as_bytes();
    ensure!(
        bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-'),
        "SNI hostname contains forbidden characters"
    );
    for label in lower.split('.') {
        ensure!(
            (1..=63).contains(&label.len()),
            "SNI hostname label length must be 1..=63"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "SNI hostname label must not start or end with '-'"
        );
    }
    Ok(lower)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *buf
        .get(*pos)
        .ok_or_else(|| anyhow::anyhow!("truncated ClientHello"))?;
    *pos += 1;
    Ok(b)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16> {
    let slice = buf
        .get(*pos..*pos + 2)
        .ok_or_else(|| anyhow::anyhow!("truncated ClientHello"))?;
    *pos += 2;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn skip(buf: &[u8], pos: &mut usize, len: usize) -> Result<()> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("ClientHello offset overflow"))?;
    ensure!(end <= buf.len(), "truncated ClientHello");
    *pos = end;
    Ok(())
}

fn parse_client_hello_sni(body: &[u8]) -> Result<Option<String>> {
    let mut pos = 0usize;
    // legacy_version (2) + random (32)
    skip(body, &mut pos, 34)?;
    // legacy_session_id
    let sid_len = usize::from(read_u8(body, &mut pos)?);
    skip(body, &mut pos, sid_len)?;
    // cipher_suites
    let cs_len = usize::from(read_u16(body, &mut pos)?);
    ensure!(
        cs_len >= 2 && cs_len.is_multiple_of(2),
        "invalid cipher_suites length"
    );
    skip(body, &mut pos, cs_len)?;
    // legacy_compression_methods
    let comp_len = usize::from(read_u8(body, &mut pos)?);
    ensure!(comp_len >= 1, "invalid compression_methods length");
    skip(body, &mut pos, comp_len)?;

    if pos == body.len() {
        return Ok(None);
    }

    let ext_total = usize::from(read_u16(body, &mut pos)?);
    let ext_end = pos
        .checked_add(ext_total)
        .ok_or_else(|| anyhow::anyhow!("extensions length overflow"))?;
    ensure!(
        ext_end == body.len(),
        "trailing bytes or truncated ClientHello extensions"
    );

    let mut sni: Option<String> = None;
    let mut seen_sni_ext = false;
    while pos < ext_end {
        let ext_type = read_u16(body, &mut pos)?;
        let ext_len = usize::from(read_u16(body, &mut pos)?);
        let data_end = pos
            .checked_add(ext_len)
            .ok_or_else(|| anyhow::anyhow!("extension length overflow"))?;
        ensure!(data_end <= ext_end, "truncated ClientHello extension");

        if ext_type == TLS_EXT_SERVER_NAME {
            ensure!(!seen_sni_ext, "duplicate server_name extension");
            seen_sni_ext = true;
            let mut ep = pos;
            let list_len = usize::from(read_u16(body, &mut ep)?);
            ensure!(list_len >= 1, "empty SNI server_name_list");
            ensure!(
                ep.checked_add(list_len) == Some(data_end),
                "invalid SNI extension list length"
            );
            while ep < data_end {
                let name_type = read_u8(body, &mut ep)?;
                let name_len = usize::from(read_u16(body, &mut ep)?);
                let name_end = ep
                    .checked_add(name_len)
                    .ok_or_else(|| anyhow::anyhow!("SNI name length overflow"))?;
                ensure!(name_end <= data_end, "truncated SNI host_name");
                if name_type == TLS_NAME_TYPE_HOST_NAME {
                    ensure!(sni.is_none(), "duplicate SNI host_name entry");
                    let raw = std::str::from_utf8(&body[ep..name_end])
                        .map_err(|_| anyhow::anyhow!("SNI host_name is not valid UTF-8"))?;
                    sni = Some(validate_sni_hostname(raw)?);
                }
                ep = name_end;
            }
        }
        pos = data_end;
    }

    Ok(sni)
}
