//! RFC 6455 WebSocket stream adapter (`AsyncRead` / `AsyncWrite`) and keepalive state.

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
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::sync_util::lock_or_recover;

use super::frame::{
    ClientMaskPool, CursorBuf, MAX_WS_RD_RAW, OP_BINARY, OP_CLOSE, OP_CONT, OP_PING, OP_PONG,
    READ_CHUNK_LEN, Role, encode_frame_with_pool, invalid_data, parse_frame_header,
    xor_mask_in_place,
};

const MAX_WS_WRITE_CHUNK: usize = 64 * 1024;
const MAX_WS_WR_BUF: usize = MAX_WS_WRITE_CHUNK + 64 * 1024;

/// Monotonic millisecond clock immune to NTP wall-clock jumps.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let origin = START.get_or_init(Instant::now);
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        if let Some(w) = lock_or_recover(&self.read_waker).take() {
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
        let mut slot = lock_or_recover(&self.read_waker);
        if slot.as_ref().is_none_or(|w| !w.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }
}

pub(super) struct ReadFrameState {
    pub(super) raw: CursorBuf,
    pub(super) app: CursorBuf,
    in_fragmented_binary: bool,
    eof: bool,
}

pub struct WsStream<S> {
    pub(super) inner: S,
    role: Role,
    pub(super) rd: ReadFrameState,
    pub(super) wr: CursorBuf,
    mask_pool: ClientMaskPool,
    pending_pong: Option<Vec<u8>>,
    pending_ping: bool,
    pending_close: Option<[u8; 2]>,
    close_sent: bool,
    keepalive: Arc<WsKeepaliveState>,
}

impl<S> WsStream<S> {
    pub(super) fn new(inner: S, role: Role, leftover: Vec<u8>) -> Self {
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
            self.queue_frame(OP_PING, &[])?;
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
        if let Some(mask) = hdr.mask {
            xor_mask_in_place(
                &mut self.rd.raw.as_mut_slice()[hdr.hdr_len..hdr.total_len],
                mask,
            );
        }

        let payload = &self.rd.raw.as_slice()[hdr.hdr_len..hdr.total_len];
        if hdr.opcode >= 0x8 && (!hdr.fin || payload.len() > 125) {
            return Err(invalid_data("invalid WebSocket control frame"));
        }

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
            OP_PONG => {}
            OP_CLOSE => {
                if payload.len() == 1 {
                    return Err(invalid_data("invalid 1-byte WebSocket close payload"));
                }
                refresh_keepalive = false;
                self.rd.eof = true;
                if !self.close_sent {
                    self.close_sent = true;
                    self.pending_close = Some(1000u16.to_be_bytes());
                }
                if self.rd.in_fragmented_binary {
                    self.rd.raw.advance(hdr.total_len);
                    return Err(invalid_data(
                        "unexpected WebSocket close frame during fragmented binary message",
                    ));
                }
            }
            _ => return Err(invalid_data("unsupported WebSocket opcode")),
        }

        // Only refresh keepalive on non-close frames so `OP_CLOSE` never masks a closing stream as alive.
        if refresh_keepalive {
            self.keepalive.mark_alive();
        }
        self.rd.raw.advance(hdr.total_len);
        Ok(true)
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn poll_flush_wr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
            break;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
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
            if this.wr.as_slice().len() >= MAX_WS_WR_BUF {
                return match this.poll_flush_wr(cx)? {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(()) => continue,
                };
            }
            let filled_before = buf.filled().len();
            if this.try_parse_next_frame(Some(buf))? {
                if (!this.wr.is_empty() || this.has_pending_control()) && !this.rd.eof {
                    let _ = this.poll_flush_wr(cx)?;
                }
                if buf.filled().len() > filled_before {
                    return Poll::Ready(Ok(()));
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
        if !this.wr.is_empty() || this.has_pending_control() {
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
        let chunk = data.len().min(MAX_WS_WRITE_CHUNK);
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
