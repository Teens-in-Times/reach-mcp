use super::frame::{
    OP_BINARY, OP_CLOSE, OP_CONT, OP_PING, OP_PONG, Role, SHRINK_IDLE_TO, encode_frame,
    encode_frame_with_fin, xor_mask_in_place, xor_mask_in_place_offset,
};
use super::*;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: no-op vtable with null pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max_inclusive: usize) -> usize {
        if max_inclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % (max_inclusive + 1)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            let v = self.next_u64().to_le_bytes();
            let take = (out.len() - i).min(8);
            out[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
    }
}

#[test]
fn xor_mask_in_place_matches_scalar_across_alignments_and_lengths() {
    let mask = [0xA5, 0x3C, 0x9F, 0x12];
    // Test all lengths 0..=256 plus representative large sizes and 0..64 alignments.
    let mut backing = vec![0u8; 4099 + 64];
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_BABE);
    rng.fill_bytes(&mut backing);

    for align in 0..64usize {
        for &len in &[
            0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 255, 1023, 4099,
        ] {
            let orig = backing[align..align + len].to_vec();
            let mut expected = orig.clone();
            for (i, b) in expected.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            let mut buf = backing[..align + len].to_vec();
            xor_mask_in_place(&mut buf[align..align + len], mask);
            assert_eq!(
                &buf[align..align + len],
                &expected[..],
                "mismatch align={align} len={len}"
            );
            xor_mask_in_place(&mut buf[align..align + len], mask);
            assert_eq!(
                &buf[align..align + len],
                &orig[..],
                "round-trip mismatch align={align} len={len}"
            );
        }
    }

    // Verify all lengths 0..=4099 at offset 0 and non-zero mask offsets 1..=3.
    let mut sample = vec![0u8; 4099];
    rng.fill_bytes(&mut sample);
    for len in (0..=4099).step_by(17).chain([0, 1, 31, 32, 33, 4099]) {
        for offset in 0..4usize {
            let mut got = sample[..len].to_vec();
            let mut expected = got.clone();
            for (i, b) in expected.iter_mut().enumerate() {
                *b ^= mask[(i + offset) & 3];
            }
            xor_mask_in_place_offset(&mut got, mask, offset);
            assert_eq!(got, expected, "offset={offset} len={len}");
        }
    }
}

#[tokio::test]
async fn ws_stream_handles_half_packet_and_unaligned_bulk_drain() {
    let (c_io, s_io) = tokio::io::duplex(256 * 1024);
    let (c_res, s_res) = tokio::join!(
        client_handshake(c_io, "host.test", DEFAULT_WS_PATH),
        server_handshake(s_io, DEFAULT_WS_PATH),
    );
    let mut client = c_res.unwrap();
    let mut server = s_res.unwrap();

    for len in [1usize, 3, 7, 8, 15, 65_535, 128 * 1024] {
        let payload: Vec<u8> = (0..len).map(|i| ((i * 29 + 5) & 0xff) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client.flush().await.unwrap();
            client
        });
        let mut received = Vec::with_capacity(len);
        let mut chunk = vec![0u8; 4099];
        while received.len() < len {
            let n = server.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(received, expected, "mismatch for len={len}");
        client = writer.await.unwrap();
    }
}

/// Adversarial transport wrapper that caps every `poll_read` and `poll_write`
/// to a deterministic pseudo-random chunk size in `1..=65_537`.
struct ChunkedIo<S> {
    inner: S,
    rd_rng: XorShift64,
    wr_rng: XorShift64,
}

impl<S> ChunkedIo<S> {
    fn new(inner: S, seed: u64) -> Self {
        Self {
            inner,
            rd_rng: XorShift64::new(seed),
            wr_rng: XorShift64::new(seed ^ 0x9E37_79B9_7F4A_7C15),
        }
    }

    fn next_chunk(rng: &mut XorShift64) -> usize {
        // Mix tiny (1..=32), medium (33..=4096), and large (4097..=65_537) chunks.
        match rng.next_u64() % 3 {
            0 => 1 + rng.next_usize(31),
            1 => 33 + rng.next_usize(4063),
            _ => 4097 + rng.next_usize(65_537 - 4097),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ChunkedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = Self::next_chunk(&mut self.rd_rng).min(buf.remaining());
        let mut sub = buf.take(cap);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                let filled = sub.filled().len();
                buf.advance(filled);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ChunkedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let cap = Self::next_chunk(&mut self.wr_rng).min(data.len());
        Pin::new(&mut self.inner).poll_write(cx, &data[..cap])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn drive_full_duplex_endpoint<S: AsyncRead + AsyncWrite + Unpin>(
    mut ws: WsStream<S>,
    tx_payload: Vec<u8>,
    expected_len: usize,
    wr_seed: u64,
    rd_seed: u64,
) -> (WsStream<S>, Vec<u8>) {
    let mut wr_rng = XorShift64::new(wr_seed);
    let mut rd_rng = XorShift64::new(rd_seed);
    let mut wr_off = 0usize;
    let mut wr_chunk_end = 0usize;
    let mut flushed = false;
    let mut rd_out = Vec::with_capacity(expected_len);
    let mut rd_tmp = vec![0u8; 65_537];

    poll_fn(|cx| {
        loop {
            let mut made_progress = false;

            if wr_off < tx_payload.len() {
                if wr_chunk_end <= wr_off {
                    let chunk = (1 + wr_rng.next_usize(65_536)).min(tx_payload.len() - wr_off);
                    wr_chunk_end = wr_off + chunk;
                }
                match Pin::new(&mut ws).poll_write(cx, &tx_payload[wr_off..wr_chunk_end]) {
                    Poll::Ready(Ok(n)) => {
                        assert!(n > 0, "unexpected zero write");
                        wr_off += n;
                        made_progress = true;
                    }
                    Poll::Ready(Err(e)) => panic!("duplex poll_write failed: {e}"),
                    Poll::Pending => {}
                }
            } else if !flushed {
                match Pin::new(&mut ws).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        flushed = true;
                        made_progress = true;
                    }
                    Poll::Ready(Err(e)) => panic!("duplex poll_flush failed: {e}"),
                    Poll::Pending => {}
                }
            }

            if rd_out.len() < expected_len {
                let cap = (1 + rd_rng.next_usize(65_536)).min(expected_len - rd_out.len());
                let mut rbuf = ReadBuf::new(&mut rd_tmp[..cap]);
                match Pin::new(&mut ws).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        assert!(!filled.is_empty(), "unexpected EOF during duplex read");
                        rd_out.extend_from_slice(filled);
                        made_progress = true;
                    }
                    Poll::Ready(Err(e)) => panic!("duplex poll_read failed: {e}"),
                    Poll::Pending => {}
                }
            }

            if flushed && rd_out.len() == expected_len {
                return Poll::Ready(());
            }
            if !made_progress {
                return Poll::Pending;
            }
        }
    })
    .await;

    (ws, rd_out)
}

#[tokio::test]
async fn ws_stream_duplex_xorshift64_2mib_stress_and_bounded_buffers() {
    const TOTAL: usize = 2 * 1024 * 1024;
    let mut c2s_payload = vec![0u8; TOTAL];
    let mut s2c_payload = vec![0u8; TOTAL];
    XorShift64::new(0x1111_2222_3333_4444).fill_bytes(&mut c2s_payload);
    XorShift64::new(0x5555_6666_7777_8888).fill_bytes(&mut s2c_payload);

    let (c_raw, s_raw) = tokio::io::duplex(128 * 1024);
    let c_io = ChunkedIo::new(c_raw, 0xAAAA_BBBB_CCCC_DDDD);
    let s_io = ChunkedIo::new(s_raw, 0x1234_5678_9ABC_DEF0);

    let (c_res, s_res) = tokio::join!(
        client_handshake(c_io, "stress.test", DEFAULT_WS_PATH),
        server_handshake(s_io, DEFAULT_WS_PATH),
    );
    let client = c_res.unwrap();
    let server = s_res.unwrap();

    let c2s_expected = c2s_payload.clone();
    let s2c_expected = s2c_payload.clone();

    let c_task = tokio::spawn(drive_full_duplex_endpoint(
        client,
        c2s_payload,
        TOTAL,
        0xCAFE_1234,
        0x0102_0304,
    ));
    let s_task = tokio::spawn(drive_full_duplex_endpoint(
        server,
        s2c_payload,
        TOTAL,
        0xBEEF_5678,
        0x0506_0708,
    ));

    let ((client, c_got), (server, s_got)) = tokio::try_join!(c_task, s_task).unwrap();
    assert_eq!(c_got, s2c_expected, "server->client 2 MiB mismatch");
    assert_eq!(s_got, c2s_expected, "client->server 2 MiB mismatch");

    assert!(
        client.rd.raw.capacity() <= SHRINK_IDLE_TO * 2,
        "client raw buf capacity unbounded: {}",
        client.rd.raw.capacity()
    );
    assert!(
        client.rd.app.capacity() <= SHRINK_IDLE_TO * 2,
        "client app buf capacity unbounded: {}",
        client.rd.app.capacity()
    );
    assert!(
        server.rd.raw.capacity() <= SHRINK_IDLE_TO * 2,
        "server raw buf capacity unbounded: {}",
        server.rd.raw.capacity()
    );
    assert!(
        server.rd.app.capacity() <= SHRINK_IDLE_TO * 2,
        "server app buf capacity unbounded: {}",
        server.rd.app.capacity()
    );
}

#[tokio::test]
async fn ws_stream_handles_interleaved_fragmented_binary_and_control_frames() {
    let mut rng = XorShift64::new(0xF00D_1234_5678_9ABC);
    let mut expected = vec![0u8; 256 * 1024];
    rng.fill_bytes(&mut expected);

    // Build a wire stream with fragmented OP_BINARY -> OP_CONT -> OP_CONT interleaved with OP_PING/OP_PONG.
    let mut wire = Vec::new();
    let mut off = 0;
    let mut step = 0usize;
    while off < expected.len() {
        let msg_len = (1 + rng.next_usize(16 * 1024)).min(expected.len() - off);
        let msg = &expected[off..off + msg_len];
        off += msg_len;
        let parts = 1 + (step % 4);
        let mut p_off = 0;
        for p in 0..parts {
            let take = if p + 1 == parts {
                msg.len() - p_off
            } else {
                (msg.len() - p_off) / (parts - p)
            };
            let opcode = if p == 0 { OP_BINARY } else { OP_CONT };
            let fin = p + 1 == parts;
            encode_frame_with_fin(
                Role::Client,
                fin,
                opcode,
                &msg[p_off..p_off + take],
                &mut wire,
            )
            .unwrap();
            p_off += take;
            if step.is_multiple_of(3) {
                encode_frame(Role::Client, OP_PING, b"ping", &mut wire).unwrap();
            } else if step % 3 == 1 {
                encode_frame(Role::Client, OP_PONG, b"pong", &mut wire).unwrap();
            }
        }
        step += 1;
    }
    encode_frame(Role::Client, OP_CLOSE, &1000u16.to_be_bytes(), &mut wire).unwrap();

    let (mut c_raw, s_raw) = tokio::io::duplex(64 * 1024);
    let mut server = WsStream::new(ChunkedIo::new(s_raw, 0x7777), Role::Server, Vec::new());

    let feeder = tokio::spawn(async move {
        let mut r = XorShift64::new(0x8888);
        let mut pos = 0;
        while pos < wire.len() {
            let n = (1 + r.next_usize(4096)).min(wire.len() - pos);
            c_raw.write_all(&wire[pos..pos + n]).await.unwrap();
            pos += n;
        }
        c_raw.flush().await.unwrap();
        // Drain server's PONG + CLOSE replies so server's poll_flush_wr never blocks.
        let mut sink = [0u8; 4096];
        while c_raw.read(&mut sink).await.unwrap_or(0) > 0 {}
    });

    let mut received = Vec::with_capacity(expected.len());
    server.read_to_end(&mut received).await.unwrap();
    drop(server);
    feeder.await.unwrap();
    assert_eq!(received, expected);
}

struct PendingOnceWriter {
    pending_writes_left: usize,
    written: Vec<u8>,
    read_data: Vec<u8>,
    read_pos: usize,
}

impl AsyncRead for PendingOnceWriter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos >= self.read_data.len() {
            return Poll::Ready(Ok(()));
        }
        let n = (self.read_data.len() - self.read_pos).min(buf.remaining());
        buf.put_slice(&self.read_data[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PendingOnceWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending_writes_left > 0 {
            self.pending_writes_left -= 1;
            return Poll::Pending;
        }
        self.written.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn op_close_does_not_discard_pending_flush() {
    let mut close_frame = Vec::new();
    encode_frame(
        Role::Client,
        OP_CLOSE,
        &1000u16.to_be_bytes(),
        &mut close_frame,
    )
    .unwrap();
    let inner = PendingOnceWriter {
        pending_writes_left: 1,
        written: Vec::new(),
        read_data: close_frame,
        read_pos: 0,
    };
    let mut ws = WsStream::new(inner, Role::Server, Vec::new());
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut out = [0u8; 16];
    let mut rbuf = ReadBuf::new(&mut out);

    // First poll parses OP_CLOSE, queues reply, hits Pending flush -> must return Pending.
    assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rbuf).is_pending());
    assert!(!ws.wr.is_empty());

    // Second poll flushes the queued OP_CLOSE reply and then signals EOF (Ready(Ok(()))).
    assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rbuf).is_ready());
    assert!(ws.wr.is_empty());
    assert_eq!(ws.inner.written, vec![0x88, 0x02, 0x03, 0xE8]);
}

#[test]
fn saturated_wr_queues_bounded_pong_without_interleaving() {
    use super::frame::parse_frame_header;

    let mut incoming = Vec::new();
    for i in 0..50u8 {
        let payload = [i; 8];
        encode_frame(Role::Client, OP_PING, &payload, &mut incoming).unwrap();
    }
    let app_payload = b"hello-after-pings";
    encode_frame(Role::Client, OP_BINARY, app_payload, &mut incoming).unwrap();

    let inner = PendingOnceWriter {
        // Hold back writes until we release backpressure.
        pending_writes_left: 100,
        written: Vec::new(),
        read_data: incoming,
        read_pos: 0,
    };
    let mut ws = WsStream::new(inner, Role::Server, Vec::new());
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    // Partially saturate self.wr with an OP_BINARY frame that cannot flush yet.
    let big = vec![0x42u8; 60 * 1024];
    assert!(Pin::new(&mut ws).poll_write(&mut cx, &big).is_ready());
    assert!(!ws.wr.is_empty(), "wr buffer must remain non-empty");

    // Read high-frequency OP_PING frames + binary payload while wr is blocked.
    let mut out = [0u8; 128];
    let mut rbuf = ReadBuf::new(&mut out);
    assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rbuf).is_ready());
    assert_eq!(rbuf.filled(), app_payload);
    // Only the latest PING payload (49) must be kept in the bounded slot.
    assert!(ws.wr.as_slice().len() < 128 * 1024);

    // Release backpressure and flush completely.
    ws.inner.pending_writes_left = 0;
    assert!(Pin::new(&mut ws).poll_flush(&mut cx).is_ready());
    assert!(ws.wr.is_empty());

    // Parse every emitted frame sequentially to confirm strict RFC 6455 boundaries.
    let mut cursor = 0usize;
    let mut frames = Vec::new();
    while cursor < ws.inner.written.len() {
        let hdr = parse_frame_header(&ws.inner.written[cursor..], Role::Client)
            .expect("valid RFC 6455 frame header")
            .expect("complete frame");
        let payload = ws.inner.written[cursor + hdr.hdr_len..cursor + hdr.total_len].to_vec();
        frames.push((hdr.opcode, hdr.fin, payload));
        cursor += hdr.total_len;
    }
    assert_eq!(
        frames.len(),
        2,
        "expected 1 OP_BINARY + 1 coalesced OP_PONG"
    );
    assert_eq!(frames[0].0, OP_BINARY);
    assert!(frames[0].1);
    assert_eq!(frames[0].2, big);
    assert_eq!(frames[1].0, OP_PONG);
    assert!(frames[1].1);
    assert_eq!(frames[1].2, vec![49u8; 8]);
}

#[tokio::test]
async fn ws_stream_rejects_truncated_fragment_eof_and_close_during_fragment_and_close_skips_keepalive()
 {
    // 1. `OP_BINARY (FIN=0)` followed by immediate underlying write-side EOF -> `UnexpectedEof`.
    let (mut raw_peer, ws_side) = tokio::io::duplex(4096);
    let mut server_ws = WsStream::new(ws_side, Role::Server, Vec::new());
    let mut frag_start = Vec::new();
    encode_frame_with_fin(Role::Client, false, OP_BINARY, b"half-msg", &mut frag_start).unwrap();
    raw_peer.write_all(&frag_start).await.unwrap();
    drop(raw_peer);

    let mut out = Vec::new();
    let err_eof = server_ws
        .read_to_end(&mut out)
        .await
        .expect_err("truncated fragmented binary must return UnexpectedEof");
    assert_eq!(err_eof.kind(), io::ErrorKind::UnexpectedEof);

    // 2. Partial unparsed frame header bytes left in `raw` on underlying EOF -> `UnexpectedEof`.
    let (mut raw_peer2, ws_side2) = tokio::io::duplex(4096);
    let mut server_ws2 = WsStream::new(ws_side2, Role::Server, Vec::new());
    raw_peer2.write_all(&[0x82, 0x85, 0x11]).await.unwrap();
    drop(raw_peer2);
    let mut buf = [0u8; 32];
    let err_partial = server_ws2
        .read(&mut buf)
        .await
        .expect_err("partial frame header before EOF must return UnexpectedEof");
    assert_eq!(err_partial.kind(), io::ErrorKind::UnexpectedEof);

    // 3. `OP_BINARY (FIN=0)` followed by `OP_CLOSE` -> `InvalidData` (RFC 6455 violation).
    let (mut raw_peer3, ws_side3) = tokio::io::duplex(4096);
    let mut server_ws3 = WsStream::new(ws_side3, Role::Server, Vec::new());
    let mut wire = Vec::new();
    encode_frame_with_fin(Role::Client, false, OP_BINARY, b"part1", &mut wire).unwrap();
    encode_frame(Role::Client, OP_CLOSE, &1000u16.to_be_bytes(), &mut wire).unwrap();
    raw_peer3.write_all(&wire).await.unwrap();

    let mut out3 = Vec::new();
    let err_close = server_ws3
        .read_to_end(&mut out3)
        .await
        .expect_err("OP_CLOSE mid-fragment must return InvalidData");
    assert_eq!(err_close.kind(), io::ErrorKind::InvalidData);

    // 4. Clean `OP_CLOSE` (when not fragmented) must NOT call `keepalive.mark_alive()`.
    let (mut raw_peer4, ws_side4) = tokio::io::duplex(4096);
    let mut server_ws4 = WsStream::new(ws_side4, Role::Server, Vec::new());
    tokio::time::sleep(Duration::from_millis(25)).await;
    let idle_before = server_ws4.keepalive().idle_duration();
    assert!(idle_before >= Duration::from_millis(15));
    let mut close_wire = Vec::new();
    encode_frame(
        Role::Client,
        OP_CLOSE,
        &1000u16.to_be_bytes(),
        &mut close_wire,
    )
    .unwrap();
    raw_peer4.write_all(&close_wire).await.unwrap();
    let mut eof_buf = [0u8; 16];
    let n = server_ws4.read(&mut eof_buf).await.unwrap();
    assert_eq!(n, 0);
    let idle_after = server_ws4.keepalive().idle_duration();
    assert!(
        idle_after >= idle_before,
        "OP_CLOSE must not reset keepalive idle timer: before={idle_before:?}, after={idle_after:?}"
    );
}
