//! Capability-negotiated (`ka-v1`) binary keepalive framing for `tls-alpn` and unified
//! keepalive + sleep/wake jump monitor shared across `wss` and `tls-alpn`.
//!
//! Frame layout (5-byte header):
//! - `tag: u8` (`0x01 = Data`, `0x02 = Ping`, `0x03 = Pong`)
//! - `len: u32 BE` (`<= 1 MiB` for `Data`, `<= 64` for `Ping`/`Pong`)
//!
//! Ping frames carry an 8-byte monotonic millisecond timestamp echoed verbatim in Pong frames,
//! providing real-time RTT telemetry and rapid dead-peer detection through SOCKS5/HTTP proxies
//! and across OS sleep/wake cycles.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::{
    relay::ws::{WS_PING_INTERVAL, WS_PONG_TIMEOUT, WsKeepaliveState, now_ms},
    status::ConnectStatus,
};

/// Capability token advertised in `ChallengeFrame.caps` / `AuthFrame.caps` to activate `KeepaliveStream`.
pub const CAP_KEEPALIVE_V1: &str = "ka-v1";

const TAG_DATA: u8 = 0x01;
const TAG_PING: u8 = 0x02;
const TAG_PONG: u8 = 0x03;
const HDR_LEN: usize = 5;
const MAX_DATA_FRAME_LEN: usize = 1024 * 1024;
const MAX_CTRL_FRAME_LEN: usize = 64;
const MAX_WRITE_CHUNK: usize = 64 * 1024;
const MAX_RD_RAW: usize = MAX_DATA_FRAME_LEN + 64 * 1024;
const READ_CHUNK_LEN: usize = 16 * 1024;

const WAKE_TICK_INTERVAL: Duration = Duration::from_secs(5);
const SLEEP_JUMP_THRESHOLD: Duration = Duration::from_secs(15);
const WAKE_FAST_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn prepare_read_tail<'a>(
    rd_raw: &'a mut Vec<u8>,
    rd_pos: &mut usize,
    rd_end: &mut usize,
) -> io::Result<&'a mut [u8]> {
    let unread = *rd_end - *rd_pos;
    if unread >= MAX_RD_RAW {
        return Err(invalid_data("ka-v1 raw read buffer exceeded cap"));
    }
    let max_add = MAX_RD_RAW - unread;
    let want = READ_CHUNK_LEN.min(max_add);
    if rd_raw.len().saturating_sub(*rd_end) < want && *rd_pos > 0 {
        rd_raw.copy_within(*rd_pos..*rd_end, 0);
        *rd_pos = 0;
        *rd_end = unread;
    }
    if rd_raw.len().saturating_sub(*rd_end) < want {
        let target = (*rd_end + want)
            .max(READ_CHUNK_LEN)
            .min(*rd_pos + MAX_RD_RAW);
        if rd_raw.len() < target {
            rd_raw.resize(target, 0);
        }
    }
    let avail = (rd_raw.len() - *rd_end).min(max_add);
    Ok(&mut rd_raw[*rd_end..*rd_end + avail])
}

/// Framed keepalive wrapper for `tls-alpn` carrying data alongside Ping/Pong RTT probes.
pub struct KeepaliveStream<S> {
    inner: S,
    rd_raw: Vec<u8>,
    rd_pos: usize,
    rd_end: usize,
    rd_app: Vec<u8>,
    rd_app_pos: usize,
    rd_eof: bool,
    wr: Vec<u8>,
    wr_pos: usize,
    pending_pong: Option<Vec<u8>>,
    pending_ping: bool,
    keepalive: Arc<WsKeepaliveState>,
}

impl<S> KeepaliveStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            rd_raw: Vec::new(),
            rd_pos: 0,
            rd_end: 0,
            rd_app: Vec::new(),
            rd_app_pos: 0,
            rd_eof: false,
            wr: Vec::new(),
            wr_pos: 0,
            pending_pong: None,
            pending_ping: false,
            keepalive: WsKeepaliveState::new(),
        }
    }

    pub fn keepalive(&self) -> Arc<WsKeepaliveState> {
        Arc::clone(&self.keepalive)
    }

    fn wr_slice(&self) -> &[u8] {
        &self.wr[self.wr_pos..]
    }

    fn wr_is_empty(&self) -> bool {
        self.wr_pos >= self.wr.len()
    }

    fn wr_advance(&mut self, n: usize) {
        self.wr_pos += n;
        if self.wr_pos >= self.wr.len() {
            self.wr.clear();
            self.wr_pos = 0;
            if self.wr.capacity() > 128 * 1024 {
                self.wr.shrink_to(64 * 1024);
            }
        } else if self.wr_pos >= 64 * 1024 && self.wr_pos >= self.wr.len() / 2 {
            let rem = self.wr.len() - self.wr_pos;
            self.wr.copy_within(self.wr_pos.., 0);
            self.wr.truncate(rem);
            self.wr_pos = 0;
        }
    }

    fn encode_frame(&mut self, tag: u8, payload: &[u8]) {
        if self.wr_pos > 0 && self.wr_pos == self.wr.len() {
            self.wr.clear();
            self.wr_pos = 0;
        }
        self.wr.reserve(HDR_LEN + payload.len());
        self.wr.push(tag);
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        self.wr.extend_from_slice(&len.to_be_bytes());
        self.wr.extend_from_slice(payload);
    }

    fn has_pending_control(&self) -> bool {
        self.pending_pong.is_some() || self.pending_ping
    }

    fn encode_pending_control_if_idle(&mut self) {
        if !self.wr_is_empty() {
            return;
        }
        if let Some(pong) = self.pending_pong.take() {
            self.encode_frame(TAG_PONG, &pong);
        }
        if self.pending_ping {
            self.pending_ping = false;
            let ts = now_ms().to_be_bytes();
            self.encode_frame(TAG_PING, &ts);
        }
    }

    fn rd_raw_advance(&mut self, n: usize) {
        self.rd_pos += n;
        if self.rd_pos >= self.rd_end {
            self.rd_pos = 0;
            self.rd_end = 0;
            if self.rd_raw.capacity() > 128 * 1024 {
                self.rd_raw.truncate(64 * 1024);
                self.rd_raw.shrink_to(64 * 1024);
            }
        } else if self.rd_pos >= 64 * 1024 && self.rd_pos >= self.rd_end / 2 {
            let rem = self.rd_end - self.rd_pos;
            self.rd_raw.copy_within(self.rd_pos..self.rd_end, 0);
            self.rd_pos = 0;
            self.rd_end = rem;
        }
    }

    fn try_parse_next_frame(&mut self, direct_dst: Option<&mut ReadBuf<'_>>) -> io::Result<bool> {
        let avail = &self.rd_raw[self.rd_pos..self.rd_end];
        if avail.len() < HDR_LEN {
            return Ok(false);
        }
        let tag = avail[0];
        let payload_len =
            usize::try_from(u32::from_be_bytes([avail[1], avail[2], avail[3], avail[4]]))
                .map_err(|_| invalid_data("ka-v1 frame length overflow"))?;
        match tag {
            TAG_DATA => {
                if payload_len > MAX_DATA_FRAME_LEN {
                    return Err(invalid_data("ka-v1 data frame exceeds cap"));
                }
            }
            TAG_PING | TAG_PONG => {
                if payload_len > MAX_CTRL_FRAME_LEN {
                    return Err(invalid_data("ka-v1 control frame exceeds cap"));
                }
            }
            _ => return Err(invalid_data("unknown ka-v1 frame tag")),
        }
        let total = HDR_LEN
            .checked_add(payload_len)
            .ok_or_else(|| invalid_data("ka-v1 total length overflow"))?;
        if avail.len() < total {
            return Ok(false);
        }
        let payload = &avail[HDR_LEN..total];
        match tag {
            TAG_DATA => {
                if self.rd_app_pos >= self.rd_app.len()
                    && let Some(dst) = direct_dst
                {
                    let n = payload.len().min(dst.remaining());
                    dst.put_slice(&payload[..n]);
                    if n < payload.len() {
                        self.rd_app.clear();
                        self.rd_app_pos = 0;
                        self.rd_app.extend_from_slice(&payload[n..]);
                    }
                } else {
                    self.rd_app.extend_from_slice(payload);
                }
            }
            TAG_PING => {
                self.pending_pong = Some(payload.to_vec());
            }
            TAG_PONG if payload.len() == 8 => {
                let sent_ms = u64::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    payload[6], payload[7],
                ]);
                if let Some(rtt) = now_ms().checked_sub(sent_ms) {
                    self.keepalive.record_rtt_ms(rtt);
                }
            }
            TAG_PONG => {}
            _ => {}
        }
        self.keepalive.mark_alive();
        self.rd_raw_advance(total);
        Ok(true)
    }
}

impl<S: AsyncWrite + Unpin> KeepaliveStream<S> {
    fn poll_drain_wr(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while !self.wr_is_empty() {
                let slice = &self.wr[self.wr_pos..];
                match Pin::new(&mut self.inner).poll_write(cx, slice) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ka-v1 peer closed during write",
                        )));
                    }
                    Poll::Ready(Ok(n)) => self.wr_advance(n),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.has_pending_control() {
                self.encode_pending_control_if_idle();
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for KeepaliveStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.keepalive.register_waker(cx.waker());
        if this.keepalive.take_ping_due() {
            this.pending_ping = true;
        }
        if !this.wr_is_empty() || this.has_pending_control() {
            let _ = this.poll_flush_wr(cx)?;
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.rd_app_pos < this.rd_app.len() {
                let avail = &this.rd_app[this.rd_app_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.rd_app_pos += n;
                if this.rd_app_pos >= this.rd_app.len() {
                    this.rd_app.clear();
                    this.rd_app_pos = 0;
                    if this.rd_app.capacity() > 128 * 1024 {
                        this.rd_app.shrink_to(64 * 1024);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if this.rd_eof {
                return Poll::Ready(Ok(()));
            }
            let filled_before = buf.filled().len();
            let mut parsed_any = false;
            while buf.remaining() > 0 && this.rd_app_pos >= this.rd_app.len() {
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
                    if !this.wr_is_empty() || this.has_pending_control() {
                        let _ = this.poll_flush_wr(cx);
                    }
                    return Poll::Ready(Ok(()));
                }
                if !this.wr_is_empty() || this.has_pending_control() {
                    let _ = this.poll_flush_wr(cx)?;
                }
                continue;
            }
            let tail = prepare_read_tail(&mut this.rd_raw, &mut this.rd_pos, &mut this.rd_end)?;
            let mut rbuf = ReadBuf::new(tail);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.rd_pos < this.rd_end {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "ka-v1 transport EOF mid-frame",
                            )));
                        }
                        this.rd_eof = true;
                        if !this.wr_is_empty() || this.has_pending_control() {
                            let _ = this.poll_flush_wr(cx);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.rd_end += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for KeepaliveStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        if this.keepalive.take_ping_due() {
            this.pending_ping = true;
        }
        let need_drain = this.wr_slice().len() >= MAX_WRITE_CHUNK
            || (!this.wr_is_empty() && this.has_pending_control());
        if need_drain {
            match this.poll_drain_wr(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if this.wr_slice().len() >= MAX_WRITE_CHUNK
                        || (!this.wr_is_empty() && this.has_pending_control())
                    {
                        return Poll::Pending;
                    }
                }
            }
        }
        if this.wr_is_empty() && this.has_pending_control() {
            this.encode_pending_control_if_idle();
        }
        let cur_wr = this.wr_slice().len();
        let avail = if cur_wr == 0 {
            MAX_WRITE_CHUNK
        } else {
            MAX_WRITE_CHUNK.saturating_sub(cur_wr)
        };
        if avail == 0 {
            return Poll::Pending;
        }
        let chunk = data.len().min(avail);
        this.encode_frame(TAG_DATA, &data[..chunk]);
        let _ = this.poll_drain_wr(cx)?;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.keepalive.take_ping_due() {
            self.pending_ping = true;
        }
        self.poll_flush_wr(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_wr(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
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

/// Spawn a keepalive monitor driving periodic Ping probes, RTT telemetry updates,
/// and cross-platform OS sleep/wake jump detection (immediately probing on resume so
/// stale post-sleep tunnels reconnect within 10s instead of waiting 75s).
pub fn spawn_keepalive_monitor(
    keepalive: Arc<WsKeepaliveState>,
    status: Option<ConnectStatus>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(WAKE_TICK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        let mut last_ping_at = Instant::now();
        let mut last_tick_mono = Instant::now();
        let mut last_tick_wall = SystemTime::now();
        // Stores `(deadline, wake_baseline_alive_ms)` so both Linux/macOS (paused monotonic clock)
        // and Windows (advancing monotonic clock) require genuinely new post-wake traffic to clear
        // the fast probe, and never kill the tunnel early before `WAKE_FAST_PROBE_TIMEOUT`.
        let mut fast_probe: Option<(Instant, u64)> = None;

        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = ticker.tick() => {
                    let now_mono = Instant::now();
                    let now_wall = SystemTime::now();
                    let mono_dt = now_mono.saturating_duration_since(last_tick_mono);
                    let wall_dt = now_wall
                        .duration_since(last_tick_wall)
                        .unwrap_or(Duration::ZERO);
                    last_tick_mono = now_mono;
                    last_tick_wall = now_wall;

                    if let (Some(st), Some(rtt)) = (&status, keepalive.last_rtt_ms()) {
                        st.record_rtt_ms(rtt);
                    }

                    // Detect OS sleep/suspend resume via monotonic/wall-clock jump.
                    // Only arm `fast_probe` when none is already active so repeated VM scheduling
                    // stalls or clock jumps cannot extend `deadline` forever past `WS_PONG_TIMEOUT`.
                    let woke_from_sleep = mono_dt > WAKE_TICK_INTERVAL + SLEEP_JUMP_THRESHOLD
                        || wall_dt > mono_dt.saturating_add(SLEEP_JUMP_THRESHOLD);
                    if woke_from_sleep && fast_probe.is_none() {
                        crate::log_util::log_info(
                            "keepalive",
                            "detected system sleep/wake clock jump; probing tunnel health immediately",
                        );
                        let baseline = keepalive.last_alive_ms();
                        keepalive.request_ping();
                        last_ping_at = now_mono;
                        fast_probe = Some((now_mono + WAKE_FAST_PROBE_TIMEOUT, baseline));
                        continue;
                    }

                    if let Some((deadline, baseline_ms)) = fast_probe {
                        if keepalive.last_alive_ms() > baseline_ms {
                            fast_probe = None;
                        } else if now_mono >= deadline {
                            crate::log_util::log_warn(
                                "keepalive",
                                "tunnel unresponsive after system wake; triggering reconnect",
                            );
                            stop.cancel();
                            break;
                        } else {
                            // Still within post-wake fast-probe window: re-probe and defer WS_PONG_TIMEOUT.
                            keepalive.request_ping();
                            continue;
                        }
                    }

                    if keepalive.idle_duration() > WS_PONG_TIMEOUT {
                        crate::log_util::log_warn(
                            "keepalive",
                            "tunnel keepalive pong timeout exceeded; triggering reconnect",
                        );
                        stop.cancel();
                        break;
                    }

                    if now_mono.saturating_duration_since(last_ping_at) >= WS_PING_INTERVAL {
                        keepalive.request_ping();
                        last_ping_at = now_mono;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn keepalive_stream_roundtrips_data_and_measures_rtt_via_ping_pong() {
        let (a_io, b_io) = tokio::io::duplex(64 * 1024);
        let mut a = KeepaliveStream::new(a_io);
        let mut b = KeepaliveStream::new(b_io);
        let a_ka = a.keepalive();

        let peer = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            let n = b.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello ka-v1");
            b.write_all(b"world ka-v1").await.unwrap();
            b.flush().await.unwrap();
            // Drain ping and send pong back
            let mut drain = [0u8; 16];
            let _ = b.read(&mut drain).await;
        });

        a.write_all(b"hello ka-v1").await.unwrap();
        a.flush().await.unwrap();
        let mut reply = [0u8; 32];
        let n = a.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"world ka-v1");

        a_ka.request_ping();
        // Drive read loop so Ping is flushed and Pong is read back
        let mut tmp = [0u8; 8];
        let _ = tokio::time::timeout(Duration::from_millis(200), a.read(&mut tmp)).await;
        assert!(
            a_ka.last_rtt_ms().is_some(),
            "expected RTT measurement after ping/pong"
        );
        drop(a);
        let _ = peer.await;
    }
}
