//! Minimal RFC 6455 WebSocket byte-stream adapter (client + server) for `yamux`.

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::crypto::{ct_eq, random_bytes, websocket_accept_key};

pub const MAX_WS_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_WS_FRAME_PAYLOAD: usize = 1024 * 1024;
const MAX_WS_WR_BUF: usize = MAX_WS_FRAME_PAYLOAD + 64 * 1024;
const SHRINK_WR_BUF_TO: usize = 64 * 1024;
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(75);
pub const DEFAULT_WS_PATH: &str = "/reach-relay-v1";

const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Monotonic millisecond clock immune to NTP wall-clock jumps.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let origin = START.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

#[derive(Default)]
pub struct WsKeepaliveState {
    last_pong_ms: AtomicU64,
    ping_due: AtomicBool,
    read_waker: Mutex<Option<Waker>>,
}

impl WsKeepaliveState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            last_pong_ms: AtomicU64::new(now_ms()),
            ping_due: AtomicBool::new(false),
            read_waker: Mutex::new(None),
        })
    }

    pub fn request_ping(&self) {
        self.ping_due.store(true, Ordering::Release);
        if let Some(w) = self
            .read_waker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            w.wake();
        }
    }

    pub fn mark_alive(&self) {
        self.last_pong_ms.store(now_ms(), Ordering::Release);
    }

    pub fn idle_duration(&self) -> Duration {
        let last = self.last_pong_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms().saturating_sub(last))
    }

    fn take_ping_due(&self) -> bool {
        self.ping_due.swap(false, Ordering::AcqRel)
    }

    fn register_waker(&self, waker: &Waker) {
        let mut slot = self.read_waker.lock().unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_none_or(|w| !w.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }
}

struct ReadFrameState {
    raw: Vec<u8>,
    data_queue: VecDeque<u8>,
    in_fragmented_binary: bool,
    eof: bool,
}

pub struct WsStream<S> {
    inner: S,
    role: Role,
    rd: ReadFrameState,
    wr_buf: Vec<u8>,
    wr_pos: usize,
    close_sent: bool,
    keepalive: Arc<WsKeepaliveState>,
}

impl<S> WsStream<S> {
    fn new(inner: S, role: Role, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            role,
            rd: ReadFrameState {
                raw: leftover,
                data_queue: VecDeque::new(),
                in_fragmented_binary: false,
                eof: false,
            },
            wr_buf: Vec::new(),
            wr_pos: 0,
            close_sent: false,
            keepalive: WsKeepaliveState::new(),
        }
    }

    pub fn keepalive(&self) -> Arc<WsKeepaliveState> {
        Arc::clone(&self.keepalive)
    }

    fn queue_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        encode_frame(self.role, opcode, payload, &mut self.wr_buf)
    }

    fn try_parse_next_frame(&mut self) -> io::Result<bool> {
        let raw = &self.rd.raw;
        if raw.len() < 2 {
            return Ok(false);
        }
        let b0 = raw[0];
        let b1 = raw[1];
        if (b0 & 0x70) != 0 {
            return Err(invalid_data("WebSocket RSV bits must be 0"));
        }
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        if masked != (self.role == Role::Server) {
            return Err(invalid_data("WebSocket masking rule violated"));
        }

        let mut hdr_len = 2usize;
        let payload_len = match b1 & 0x7F {
            n @ 0..=125 => usize::from(n),
            126 => {
                if raw.len() < 4 {
                    return Ok(false);
                }
                hdr_len = 4;
                let n = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
                if n < 126 {
                    return Err(invalid_data("non-minimal WebSocket 16-bit length"));
                }
                n
            }
            127 => {
                if raw.len() < 10 {
                    return Ok(false);
                }
                hdr_len = 10;
                let n = u64::from_be_bytes([
                    raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
                ]);
                if n <= u16::MAX as u64 || n > MAX_WS_FRAME_PAYLOAD as u64 {
                    return Err(invalid_data("invalid or oversized WebSocket 64-bit length"));
                }
                usize::try_from(n).map_err(|_| invalid_data("WebSocket length overflow"))?
            }
            _ => return Err(invalid_data("invalid WebSocket payload length")),
        };
        let mask_start = hdr_len;
        if masked {
            hdr_len += 4;
        }
        let total_len = hdr_len
            .checked_add(payload_len)
            .ok_or_else(|| invalid_data("WebSocket frame length overflow"))?;
        if raw.len() < total_len {
            return Ok(false);
        }

        let mut payload = raw[hdr_len..total_len].to_vec();
        if masked {
            let mask = [
                raw[mask_start],
                raw[mask_start + 1],
                raw[mask_start + 2],
                raw[mask_start + 3],
            ];
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
        }
        self.rd.raw.drain(..total_len);
        self.handle_frame(fin, opcode, &payload)?;
        Ok(true)
    }

    fn handle_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if opcode >= 0x8 && (!fin || payload.len() > 125) {
            return Err(invalid_data("invalid WebSocket control frame"));
        }
        match opcode {
            OP_BINARY => {
                if self.rd.in_fragmented_binary {
                    return Err(invalid_data("unexpected new binary frame during fragment"));
                }
                self.rd.in_fragmented_binary = !fin;
                self.rd.data_queue.extend(payload);
            }
            OP_CONT => {
                if !self.rd.in_fragmented_binary {
                    return Err(invalid_data("unexpected continuation frame"));
                }
                self.rd.in_fragmented_binary = !fin;
                self.rd.data_queue.extend(payload);
            }
            OP_PING => {
                self.keepalive.mark_alive();
                if self.wr_buf.len() < MAX_WS_WR_BUF {
                    self.queue_frame(OP_PONG, payload)?;
                }
            }
            OP_PONG => {
                self.keepalive.mark_alive();
            }
            OP_CLOSE => {
                if payload.len() == 1 {
                    return Err(invalid_data("invalid 1-byte WebSocket close payload"));
                }
                self.rd.eof = true;
                if !self.close_sent {
                    self.close_sent = true;
                    let reply = 1000u16.to_be_bytes();
                    let _ = self.queue_frame(OP_CLOSE, &reply);
                }
            }
            _ => return Err(invalid_data("unsupported WebSocket opcode")),
        }
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_wr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wr_pos < self.wr_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.wr_buf[self.wr_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket peer closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.wr_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wr_buf.clear();
        self.wr_pos = 0;
        if self.wr_buf.capacity() > MAX_WS_FRAME_PAYLOAD {
            self.wr_buf.shrink_to(SHRINK_WR_BUF_TO);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn encode_frame(role: Role, opcode: u8, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    out.push(0x80 | opcode);
    let mask_bit = if role == Role::Client { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if role == Role::Client {
        let mask = random_bytes::<4>().map_err(io::Error::other)?;
        out.extend_from_slice(&mask);
        out.reserve(payload.len());
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    Ok(())
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.keepalive.register_waker(cx.waker());
        if this.keepalive.take_ping_due() && !this.close_sent && this.wr_buf.len() < MAX_WS_WR_BUF {
            this.queue_frame(OP_PING, &[])?;
        }
        if !this.wr_buf.is_empty()
            && this.poll_flush_wr(cx)?.is_pending()
            && this.rd.data_queue.is_empty()
        {
            return Poll::Pending;
        }
        loop {
            if !this.rd.data_queue.is_empty() {
                let n = this.rd.data_queue.len().min(buf.remaining());
                for b in this.rd.data_queue.drain(..n) {
                    buf.put_slice(&[b]);
                }
                return Poll::Ready(Ok(()));
            }
            if this.rd.eof {
                let _ = this.poll_flush_wr(cx);
                return Poll::Ready(Ok(()));
            }
            if this.wr_buf.len() >= MAX_WS_WR_BUF {
                return match this.poll_flush_wr(cx)? {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(()) => continue,
                };
            }
            if this.try_parse_next_frame()? {
                if !this.wr_buf.is_empty() && this.poll_flush_wr(cx)?.is_pending() {
                    if !this.rd.data_queue.is_empty() {
                        continue;
                    }
                    return Poll::Pending;
                }
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.rd.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.keepalive.mark_alive();
                    this.rd.raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.wr_buf.is_empty() {
            match this.poll_flush_wr(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.close_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket stream already closed",
            )));
        }
        let chunk = data.len().min(MAX_WS_FRAME_PAYLOAD);
        this.queue_frame(OP_BINARY, &data[..chunk])?;
        let _ = this.poll_flush_wr(cx)?;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_wr(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_sent {
            this.close_sent = true;
            this.queue_frame(OP_CLOSE, &1000u16.to_be_bytes())?;
        }
        match this.poll_flush_wr(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) =>
            {
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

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
