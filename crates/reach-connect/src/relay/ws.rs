//! Minimal RFC 6455 WebSocket byte-stream adapter (client + server) for `yamux`:
//! frame codec, batched CSPRNG mask pool, HTTP/1.1 Upgrade handshakes, and `WsStream` / `WsKeepaliveState`.

#[cfg(test)]
#[path = "ws_tests.rs"]
mod tests;

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use std::{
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

use crate::{
    crypto::{ct_eq, fill_random, random_bytes, websocket_accept_key},
    sync_util::lock_or_recover,
};

pub const MAX_WS_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_WS_FRAME_PAYLOAD: usize = 1024 * 1024;
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(75);
pub const DEFAULT_WS_PATH: &str = "/reach-relay-v1";

const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

#[cfg_attr(not(test), allow(dead_code))]
const COMPACT_THRESHOLD: usize = 64 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
const SHRINK_IDLE_TO: usize = 64 * 1024;
const READ_CHUNK_LEN: usize = 16 * 1024;
const MAX_WS_RD_RAW: usize = MAX_WS_FRAME_PAYLOAD + 64 * 1024;
const CLIENT_MASK_POOL_BYTES: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

/// Per-connection `1 KiB` batched CSPRNG mask pool for client WebSocket frames (`PERF-09`).
/// Calls the OS CSPRNG once per 256 frames, slicing a fresh 4-byte mask per frame and zeroing
/// consumed bytes immediately so no 4-byte mask is ever reused or retained in memory.
struct ClientMaskPool {
    buf: [u8; CLIENT_MASK_POOL_BYTES],
    offset: usize,
}

impl ClientMaskPool {
    fn new() -> Self {
        Self {
            buf: [0u8; CLIENT_MASK_POOL_BYTES],
            offset: CLIENT_MASK_POOL_BYTES,
        }
    }

    #[inline]
    fn next_mask(&mut self) -> io::Result<[u8; 4]> {
        if self.offset + 4 > self.buf.len() {
            fill_random(&mut self.buf).map_err(io::Error::other)?;
            self.offset = 0;
        }
        let mask = [
            self.buf[self.offset],
            self.buf[self.offset + 1],
            self.buf[self.offset + 2],
            self.buf[self.offset + 3],
        ];
        self.buf[self.offset..self.offset + 4].fill(0);
        self.offset += 4;
        Ok(mask)
    }
}

/// Cursor-indexed linear buffer avoiding per-frame `Vec::drain` `memmove`s and intermediate
/// stack-buffer copies on `poll_read` (`0 <= pos <= end <= buf.len()`).
struct CursorBuf {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl CursorBuf {
    fn from_vec(buf: Vec<u8>) -> Self {
        let end = buf.len();
        Self { buf, pos: 0, end }
    }

    fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            end: 0,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.end]
    }

    #[inline]
    fn extend_from_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(next_end) = self.end.checked_add(data.len())
            && next_end <= self.buf.len()
        {
            self.buf[self.end..next_end].copy_from_slice(data);
            self.end = next_end;
        } else {
            self.buf.truncate(self.end);
            self.buf.extend_from_slice(data);
            self.end = self.buf.len();
        }
    }

    #[inline]
    fn with_vec_mut<R>(&mut self, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
        if self.pos > 0 {
            let unread = self.end.saturating_sub(self.pos);
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = unread;
        }
        self.buf.truncate(self.end);
        let out = f(&mut self.buf);
        self.end = self.buf.len();
        out
    }

    /// Expose a contiguous initialized writable tail slice for direct transport `poll_read`,
    /// bounded strictly by `max_unread` unread bytes (`100%` safe Rust, zero stack staging buffer).
    #[inline]
    fn prepare_read_tail(&mut self, min_chunk: usize, max_unread: usize) -> io::Result<&mut [u8]> {
        let unread = self.end - self.pos;
        if unread >= max_unread {
            return Err(invalid_data("WebSocket raw read buffer exceeded cap"));
        }
        let max_add = max_unread - unread;
        let want = min_chunk.min(max_add);
        if self.buf.len().saturating_sub(self.end) < want && self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = unread;
        }
        if self.buf.len().saturating_sub(self.end) < want {
            let target_len = (self.end + want)
                .max(READ_CHUNK_LEN)
                .min(self.pos + max_unread);
            if self.buf.len() < target_len {
                self.buf.resize(target_len, 0);
            }
        }
        let avail = (self.buf.len() - self.end).min(max_add);
        Ok(&mut self.buf[self.end..self.end + avail])
    }

    #[inline]
    fn commit_read(&mut self, n: usize) {
        self.end += n;
    }

    /// Advance the read cursor in `O(1)`, compacting only when the consumed prefix
    /// is at least 64 KiB and at least half of the live region.
    #[inline]
    fn advance(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.end {
            self.pos = 0;
            self.end = 0;
            if self.buf.capacity() > SHRINK_IDLE_TO * 2 {
                self.buf.truncate(SHRINK_IDLE_TO);
                self.buf.shrink_to(SHRINK_IDLE_TO);
            }
        } else if self.pos >= COMPACT_THRESHOLD && self.pos >= self.end / 2 {
            let rem = self.end - self.pos;
            self.buf.copy_within(self.pos..self.end, 0);
            self.pos = 0;
            self.end = rem;
        }
    }

    /// Copy as many contiguous bytes as fit into `dst` in a single `memcpy`.
    #[inline]
    fn drain_into(&mut self, dst: &mut ReadBuf<'_>) -> usize {
        let avail = &self.buf[self.pos..self.end];
        let n = avail.len().min(dst.remaining());
        if n > 0 {
            dst.put_slice(&avail[..n]);
            self.advance(n);
        }
        n
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.buf.capacity()
    }
}

struct ParsedHeader {
    fin: bool,
    opcode: u8,
    hdr_len: usize,
    total_len: usize,
    mask: Option<[u8; 4]>,
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Inspect the leading bytes of `raw` for a complete RFC 6455 frame header + payload.
/// Returns `Ok(None)` when more bytes must be read from the underlying transport.
fn parse_frame_header(raw: &[u8], role: Role) -> io::Result<Option<ParsedHeader>> {
    if raw.len() < 2 {
        return Ok(None);
    }
    let b0 = raw[0];
    let b1 = raw[1];
    if (b0 & 0x70) != 0 {
        return Err(invalid_data("WebSocket RSV bits must be 0"));
    }
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    if masked != (role == Role::Server) {
        return Err(invalid_data("WebSocket masking rule violated"));
    }

    let mut hdr_len = 2usize;
    let payload_len = match b1 & 0x7F {
        n @ 0..=125 => usize::from(n),
        126 => {
            if raw.len() < 4 {
                return Ok(None);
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
                return Ok(None);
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

    if opcode >= 0x8 && (!fin || payload_len > 125) {
        return Err(invalid_data("invalid WebSocket control frame"));
    }

    let mask_start = hdr_len;
    if masked {
        hdr_len += 4;
    }
    let total_len = hdr_len
        .checked_add(payload_len)
        .ok_or_else(|| invalid_data("WebSocket frame length overflow"))?;
    if raw.len() < total_len {
        return Ok(None);
    }

    let mask = if masked {
        Some([
            raw[mask_start],
            raw[mask_start + 1],
            raw[mask_start + 2],
            raw[mask_start + 3],
        ])
    } else {
        None
    };

    Ok(Some(ParsedHeader {
        fin,
        opcode,
        hdr_len,
        total_len,
        mask,
    }))
}

/// Mask or unmask `data` in place using 32-byte blocks (4 × `u64` unrolled for
/// AVX2/NEON auto-vectorization), followed by 8-byte chunks and 0..7 tail bytes.
pub(crate) fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    xor_mask_in_place_offset(data, mask, 0);
}

/// Mask or unmask `data` in place starting at byte `offset` within the 4-byte mask cycle.
pub(crate) fn xor_mask_in_place_offset(data: &mut [u8], mut mask: [u8; 4], offset: usize) {
    let rot = offset & 3;
    if rot != 0 {
        mask.rotate_left(rot);
    }
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);

    let (chunks32, rem32) = data.as_chunks_mut::<32>();
    for block in chunks32 {
        let (lanes, _) = block.as_chunks_mut::<8>();
        let v0 = u64::from_ne_bytes(lanes[0]) ^ mask64;
        let v1 = u64::from_ne_bytes(lanes[1]) ^ mask64;
        let v2 = u64::from_ne_bytes(lanes[2]) ^ mask64;
        let v3 = u64::from_ne_bytes(lanes[3]) ^ mask64;
        lanes[0] = v0.to_ne_bytes();
        lanes[1] = v1.to_ne_bytes();
        lanes[2] = v2.to_ne_bytes();
        lanes[3] = v3.to_ne_bytes();
    }

    let (chunks8, tail) = rem32.as_chunks_mut::<8>();
    for chunk in chunks8 {
        *chunk = (u64::from_ne_bytes(*chunk) ^ mask64).to_ne_bytes();
    }
    for (i, b) in tail.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

#[cfg(test)]
#[cfg(test)]
fn encode_frame(role: Role, opcode: u8, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    encode_frame_with_fin(role, true, opcode, payload, out)
}

#[cfg(test)]
#[cfg(test)]
fn encode_frame_with_fin(
    role: Role,
    fin: bool,
    opcode: u8,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    encode_frame_with_pool(role, fin, opcode, payload, None, out)
}

fn encode_frame_with_pool(
    role: Role,
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask_pool: Option<&mut ClientMaskPool>,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let ext_len = if payload.len() <= 125 {
        0
    } else if payload.len() <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mask_len = if role == Role::Client { 4 } else { 0 };
    out.reserve((2usize + ext_len + mask_len).saturating_add(payload.len()));

    let fin_bit = if fin { 0x80 } else { 0x00 };
    out.push(fin_bit | opcode);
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
        let mask = match mask_pool {
            Some(pool) => pool.next_mask()?,
            None => random_bytes::<4>().map_err(io::Error::other)?,
        };
        out.extend_from_slice(&mask);
        let start = out.len();
        out.extend_from_slice(payload);
        xor_mask_in_place(&mut out[start..], mask);
    } else {
        out.extend_from_slice(payload);
    }
    Ok(())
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

const MAX_WS_WRITE_CHUNK: usize = 64 * 1024;
const RTT_UNSET: u64 = u64::MAX;
const MAX_SANE_RTT_MS: u64 = 300_000;

/// Monotonic millisecond clock immune to NTP wall-clock jumps.
pub(crate) fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let origin = START.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Default)]
pub struct WsKeepaliveState {
    last_pong_ms: AtomicU64,
    last_rtt_ms: AtomicU64,
    ping_due: AtomicBool,
    read_waker: Mutex<Option<Waker>>,
}

impl WsKeepaliveState {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            last_pong_ms: AtomicU64::new(now_ms()),
            last_rtt_ms: AtomicU64::new(RTT_UNSET),
            ping_due: AtomicBool::new(false),
            read_waker: Mutex::new(None),
        })
    }

    pub fn request_ping(&self) {
        self.ping_due.store(true, Ordering::Release);
        if let Some(w) = lock_or_recover(&self.read_waker).take() {
            w.wake();
        }
    }

    pub fn mark_alive(&self) {
        self.last_pong_ms.store(now_ms(), Ordering::Release);
    }

    pub fn last_alive_ms(&self) -> u64 {
        self.last_pong_ms.load(Ordering::Acquire)
    }

    pub fn record_rtt_ms(&self, rtt_ms: u64) {
        if rtt_ms <= MAX_SANE_RTT_MS {
            self.last_rtt_ms.store(rtt_ms, Ordering::Release);
        }
    }

    pub fn last_rtt_ms(&self) -> Option<u64> {
        let v = self.last_rtt_ms.load(Ordering::Acquire);
        (v != RTT_UNSET).then_some(v)
    }

    pub fn idle_duration(&self) -> Duration {
        let last = self.last_pong_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms().saturating_sub(last))
    }

    pub(crate) fn take_ping_due(&self) -> bool {
        self.ping_due.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn register_waker(&self, waker: &Waker) {
        let mut slot = lock_or_recover(&self.read_waker);
        if slot.as_ref().is_none_or(|w| !w.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }
}

struct ReadFrameState {
    raw: CursorBuf,
    app: CursorBuf,
    in_fragmented_binary: bool,
    eof: bool,
}

pub struct WsStream<S> {
    inner: S,
    role: Role,
    rd: ReadFrameState,
    wr: CursorBuf,
    mask_pool: ClientMaskPool,
    pending_pong: Option<Vec<u8>>,
    pending_ping: bool,
    pending_close: Option<[u8; 2]>,
    close_sent: bool,
    keepalive: Arc<WsKeepaliveState>,
}

impl<S> WsStream<S> {
    fn new(inner: S, role: Role, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            role,
            rd: ReadFrameState {
                raw: CursorBuf::from_vec(leftover),
                app: CursorBuf::new(),
                in_fragmented_binary: false,
                eof: false,
            },
            wr: CursorBuf::new(),
            mask_pool: ClientMaskPool::new(),
            pending_pong: None,
            pending_ping: false,
            pending_close: None,
            close_sent: false,
            keepalive: WsKeepaliveState::new(),
        }
    }

    pub fn keepalive(&self) -> Arc<WsKeepaliveState> {
        Arc::clone(&self.keepalive)
    }

    fn queue_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let role = self.role;
        let pool = &mut self.mask_pool;
        self.wr.with_vec_mut(|out| {
            encode_frame_with_pool(role, true, opcode, payload, Some(pool), out)
        })
    }

    fn has_pending_control(&self) -> bool {
        self.pending_pong.is_some() || self.pending_ping || self.pending_close.is_some()
    }

    /// Encode queued control frames into `self.wr` ONLY when `self.wr` is empty so
    /// control frame bytes are never interleaved mid-`OP_BINARY` frame.
    fn encode_pending_control_if_idle(&mut self) -> io::Result<()> {
        if !self.wr.is_empty() {
            return Ok(());
        }
        if let Some(pong) = self.pending_pong.take() {
            self.queue_frame(OP_PONG, &pong)?;
        }
        if self.pending_ping {
            self.pending_ping = false;
            let ts = now_ms().to_be_bytes();
            self.queue_frame(OP_PING, &ts)?;
        }
        if let Some(code) = self.pending_close.take() {
            self.queue_frame(OP_CLOSE, &code)?;
        }
        Ok(())
    }

    fn try_parse_next_frame(&mut self, direct_dst: Option<&mut ReadBuf<'_>>) -> io::Result<bool> {
        let Some(hdr) = parse_frame_header(self.rd.raw.as_slice(), self.role)? else {
            return Ok(false);
        };
        let payload_len = hdr.total_len - hdr.hdr_len;
        if hdr.opcode >= 0x8 && (!hdr.fin || payload_len > 125) {
            return Err(invalid_data("invalid WebSocket control frame"));
        }
        if !matches!(
            hdr.opcode,
            OP_BINARY | OP_CONT | OP_PING | OP_PONG | OP_CLOSE
        ) {
            return Err(invalid_data("unsupported WebSocket opcode"));
        }
        if hdr.opcode == OP_BINARY && self.rd.in_fragmented_binary {
            return Err(invalid_data("unexpected new binary frame during fragment"));
        }
        if hdr.opcode == OP_CONT && !self.rd.in_fragmented_binary {
            return Err(invalid_data("unexpected continuation frame"));
        }
        if hdr.opcode == OP_CLOSE && payload_len == 1 {
            return Err(invalid_data("invalid 1-byte WebSocket close payload"));
        }
        if hdr.opcode == OP_CLOSE && self.rd.in_fragmented_binary {
            return Err(invalid_data(
                "unexpected WebSocket close frame during fragmented binary message",
            ));
        }

        if let Some(mask) = hdr.mask {
            xor_mask_in_place(
                &mut self.rd.raw.as_mut_slice()[hdr.hdr_len..hdr.total_len],
                mask,
            );
        }

        let payload = &self.rd.raw.as_slice()[hdr.hdr_len..hdr.total_len];

        let mut refresh_keepalive = true;
        match hdr.opcode {
            OP_BINARY => {
                if self.rd.in_fragmented_binary {
                    return Err(invalid_data("unexpected new binary frame during fragment"));
                }
                self.rd.in_fragmented_binary = !hdr.fin;
                if self.rd.app.is_empty()
                    && let Some(dst) = direct_dst
                {
                    let n = payload.len().min(dst.remaining());
                    dst.put_slice(&payload[..n]);
                    if n < payload.len() {
                        self.rd.app.extend_from_slice(&payload[n..]);
                    }
                } else {
                    self.rd.app.extend_from_slice(payload);
                }
            }
            OP_CONT => {
                if !self.rd.in_fragmented_binary {
                    return Err(invalid_data("unexpected continuation frame"));
                }
                self.rd.in_fragmented_binary = !hdr.fin;
                if self.rd.app.is_empty()
                    && let Some(dst) = direct_dst
                {
                    let n = payload.len().min(dst.remaining());
                    dst.put_slice(&payload[..n]);
                    if n < payload.len() {
                        self.rd.app.extend_from_slice(&payload[n..]);
                    }
                } else {
                    self.rd.app.extend_from_slice(payload);
                }
            }
            OP_PING => {
                // Bounded single slot (<= 125 bytes guaranteed above); keep latest payload.
                if !self.close_sent {
                    self.pending_pong = Some(payload.to_vec());
                }
            }
            OP_PONG => {
                if payload.len() == 8 {
                    let sent_ms = u64::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                        payload[6], payload[7],
                    ]);
                    if let Some(rtt) = now_ms().checked_sub(sent_ms) {
                        self.keepalive.record_rtt_ms(rtt);
                    }
                }
            }
            OP_CLOSE => {
                if payload.len() == 1 {
                    return Err(invalid_data("invalid 1-byte WebSocket close payload"));
                }
                if self.rd.in_fragmented_binary {
                    return Err(invalid_data(
                        "unexpected WebSocket close frame during fragmented binary message",
                    ));
                }
                refresh_keepalive = false;
                self.rd.eof = true;
                if !self.close_sent {
                    self.close_sent = true;
                    self.pending_close = Some(1000u16.to_be_bytes());
                }
            }
            _ => return Err(invalid_data("unsupported WebSocket opcode")),
        }

        if refresh_keepalive {
            self.keepalive.mark_alive();
        }
        self.rd.raw.advance(hdr.total_len);
        Ok(true)
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    /// Drain buffered write bytes (and queued control frames when idle) to `self.inner`
    /// without forcing a transport-level `poll_flush`.
    fn poll_drain_wr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while !self.wr.is_empty() {
                match Pin::new(&mut self.inner).poll_write(cx, self.wr.as_slice()) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "WebSocket peer closed during write",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.wr.advance(n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.has_pending_control() {
                self.encode_pending_control_if_idle()?;
                continue;
            }
            return Poll::Ready(Ok(()));
        }
    }

    fn poll_flush_wr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_wr(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.keepalive.register_waker(cx.waker());
        if this.keepalive.take_ping_due() && !this.close_sent {
            this.pending_ping = true;
        }
        if !this.wr.is_empty() || this.has_pending_control() {
            let _ = this.poll_flush_wr(cx)?;
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !this.rd.app.is_empty() {
                this.rd.app.drain_into(buf);
                return Poll::Ready(Ok(()));
            }
            if this.rd.eof {
                if !this.wr.is_empty() || this.has_pending_control() {
                    return match this.poll_flush_wr(cx) {
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    };
                }
                return Poll::Ready(Ok(()));
            }
            let filled_before = buf.filled().len();
            let mut parsed_any = false;
            // Batch-drain multiple small complete frames already buffered in `rd.raw`
            // into `buf` in a single `poll_read` call, without ever returning `Err`
            // after having already advanced `buf`.
            while buf.remaining() > 0 && this.rd.app.is_empty() && !this.rd.eof {
                match this.try_parse_next_frame(Some(buf)) {
                    Ok(true) => parsed_any = true,
                    Ok(false) => break,
                    Err(e) => {
                        if buf.filled().len() > filled_before {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(e));
                    }
                }
            }
            if parsed_any {
                if buf.filled().len() > filled_before {
                    if (!this.wr.is_empty() || this.has_pending_control()) && !this.rd.eof {
                        let _ = this.poll_flush_wr(cx);
                    }
                    return Poll::Ready(Ok(()));
                }
                if (!this.wr.is_empty() || this.has_pending_control()) && !this.rd.eof {
                    let _ = this.poll_flush_wr(cx)?;
                }
                continue;
            }
            let tail = this
                .rd
                .raw
                .prepare_read_tail(READ_CHUNK_LEN, MAX_WS_RD_RAW)?;
            let mut rbuf = ReadBuf::new(tail);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.rd.in_fragmented_binary || !this.rd.raw.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "WebSocket transport EOF mid-frame or mid-fragment",
                            )));
                        }
                        this.rd.eof = true;
                        if !this.wr.is_empty() || this.has_pending_control() {
                            let _ = this.poll_flush_wr(cx);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.rd.raw.commit_read(n);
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
        if this.close_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket stream already closed",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.keepalive.take_ping_due() {
            this.pending_ping = true;
        }
        // Coalesce small writes strictly below `MAX_WS_WRITE_CHUNK` (< `MAX_WS_WR_BUF`)
        // so full-duplex `poll_read` backpressure can never deadlock against `poll_write`,
        // and drain to idle first whenever a control frame (Ping/Pong) is waiting.
        let need_drain = this.wr.as_slice().len() >= MAX_WS_WRITE_CHUNK
            || (!this.wr.is_empty() && this.has_pending_control());
        if need_drain {
            match this.poll_drain_wr(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if this.wr.as_slice().len() >= MAX_WS_WRITE_CHUNK
                        || (!this.wr.is_empty() && this.has_pending_control())
                    {
                        return Poll::Pending;
                    }
                }
            }
        }
        if this.wr.is_empty() && this.has_pending_control() {
            this.encode_pending_control_if_idle()?;
        }
        let cur_wr = this.wr.as_slice().len();
        let avail = if cur_wr == 0 {
            MAX_WS_WRITE_CHUNK
        } else {
            MAX_WS_WRITE_CHUNK.saturating_sub(cur_wr)
        };
        if avail == 0 {
            return Poll::Pending;
        }
        let chunk = data.len().min(avail);
        this.queue_frame(OP_BINARY, &data[..chunk])?;
        // Push buffered bytes to the transport opportunistically without forcing `poll_flush`.
        let _ = this.poll_drain_wr(cx)?;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.keepalive.take_ping_due() && !self.close_sent {
            self.pending_ping = true;
        }
        self.poll_flush_wr(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_sent {
            this.close_sent = true;
            this.pending_close = Some(1000u16.to_be_bytes());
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
