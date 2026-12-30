//! Generic L4 bidirectional byte forwarding with graceful cancellation and live byte metering.

use anyhow::Result;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Hard upper bound on concurrent `yamux` streams per relay tunnel (tightened for 2 MiB BDP windows).
pub const MAX_YAMUX_STREAMS: usize = 128;

/// Minimum receive window per stream required by `yamux 0.14` (`256 KiB`).
pub const MIN_YAMUX_WINDOW_PER_STREAM: usize = 256 * 1024;

/// Default BDP receive window per stream (`2 MiB`) for cross-border high-RTT links.
pub const DEFAULT_YAMUX_WINDOW_PER_STREAM: usize = 2 * 1024 * 1024;

/// Hard upper bound on per-stream receive window (`4 MiB`) to bound per-tunnel memory.
pub const MAX_YAMUX_WINDOW_PER_STREAM: usize = 4 * 1024 * 1024;

/// Clamp `max_streams` to `[1, MAX_YAMUX_STREAMS]`.
pub fn clamp_yamux_streams(max_streams: usize) -> usize {
    max_streams.clamp(1, MAX_YAMUX_STREAMS)
}

/// Clamp per-stream receive window to `[256 KiB, 4 MiB]`.
pub fn clamp_yamux_window_per_stream(window_bytes: usize) -> usize {
    window_bytes.clamp(MIN_YAMUX_WINDOW_PER_STREAM, MAX_YAMUX_WINDOW_PER_STREAM)
}

/// Build a hardened `yamux::Config` with configurable per-stream receive window
/// (clamped to `256 KiB..=4 MiB`) and max streams (clamped to `1..=128`), obeying
/// `yamux 0.14`'s window invariant (`max_connection_receive_window >= 256 KiB * max_num_streams`)
/// and 16 KiB send splitting so large responses do not head-of-line block concurrent MCP streams.
pub fn hardened_yamux_config_with_window(
    max_streams: usize,
    window_per_stream: usize,
) -> yamux::Config {
    let clamped_streams = clamp_yamux_streams(max_streams);
    let clamped_window = clamp_yamux_window_per_stream(window_per_stream);
    let mut cfg = yamux::Config::default();
    cfg.set_max_connection_receive_window(None);
    cfg.set_max_num_streams(clamped_streams);
    cfg.set_max_connection_receive_window(Some(clamped_streams.saturating_mul(clamped_window)));
    cfg.set_split_send_size(16 * 1024);
    cfg
}

/// Build a hardened `yamux::Config` using the default `2 MiB` per-stream BDP window.
pub fn hardened_yamux_config(max_streams: usize) -> yamux::Config {
    hardened_yamux_config_with_window(max_streams, DEFAULT_YAMUX_WINDOW_PER_STREAM)
}

const FORWARD_COPY_BUF_BYTES: usize = 64 * 1024;

/// Zero-overhead stream wrapper that atomically meters live read (`rx`) and write (`tx`) bytes.
pub struct MeteredStream<S> {
    inner: S,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
}

impl<S> MeteredStream<S> {
    pub fn new(inner: S, rx_bytes: Arc<AtomicU64>, tx_bytes: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            rx_bytes,
            tx_bytes,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.rx_bytes.fetch_add(delta as u64, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Copy bytes bidirectionally between `a` and `b` until EOF, I/O error, or cancellation.
/// Returns `(a_to_b_bytes, b_to_a_bytes)`.
struct CountingWriter<'a, W> {
    inner: &'a mut W,
    written: &'a AtomicU64,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWriter<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct CountingBidir<'a, S> {
    inner: &'a mut S,
    written: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingBidir<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingBidir<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

pub async fn copy_bidirectional_with_cancel<A, B>(
    a: &mut A,
    b: &mut B,
    stop: &CancellationToken,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let a_to_b_bytes = AtomicU64::new(0);
    let b_to_a_bytes = AtomicU64::new(0);
    let cancelled = {
        let mut ca = CountingBidir {
            inner: a,
            written: &b_to_a_bytes,
        };
        let mut cb = CountingBidir {
            inner: b,
            written: &a_to_b_bytes,
        };
        tokio::select! {
            res = tokio::io::copy_bidirectional_with_sizes(
                &mut ca,
                &mut cb,
                FORWARD_COPY_BUF_BYTES,
                FORWARD_COPY_BUF_BYTES,
            ) => return Ok(res?),
            _ = stop.cancelled() => true,
        }
    };
    if cancelled {
        const CANCEL_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(750);
        let _ = tokio::join!(
            tokio::time::timeout(CANCEL_SHUTDOWN_TIMEOUT, a.shutdown()),
            tokio::time::timeout(CANCEL_SHUTDOWN_TIMEOUT, b.shutdown()),
        );
    }
    Ok((
        a_to_b_bytes.load(Ordering::Relaxed),
        b_to_a_bytes.load(Ordering::Relaxed),
    ))
}

/// Bridge an arbitrary async reader/writer pair (such as stdin/stdout) to a remote stream.
///
/// Because OS stdout pipes cannot be half-closed via `AsyncWrite::shutdown`, once `remote -> output`
/// finishes (remote EOF or I/O error) we flush `output` and return promptly so a `ProxyCommand`
/// helper can exit and close stdout without deadlocking on an open `stdin`. When `input -> remote`
/// reaches EOF first, we send TCP FIN and wait briefly for `remote -> output` to drain remaining
/// peer bytes.
pub async fn copy_split_stdio<R, W, S>(
    mut input: R,
    mut output: W,
    mut remote: S,
    stop: &CancellationToken,
) -> Result<(u64, u64)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    const HALF_CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    let in_written = AtomicU64::new(0);
    let out_written = AtomicU64::new(0);
    let cancelled = {
        let (mut remote_rd, mut remote_wr) = tokio::io::split(&mut remote);
        let mut counted_remote_wr = CountingWriter {
            inner: &mut remote_wr,
            written: &in_written,
        };
        let mut counted_output = CountingWriter {
            inner: &mut output,
            written: &out_written,
        };
        let in_to_remote = async {
            let _ = tokio::io::copy(&mut input, &mut counted_remote_wr).await?;
            let _ = counted_remote_wr.shutdown().await;
            Ok::<(), std::io::Error>(())
        };
        let remote_to_out = async {
            let _ = tokio::io::copy(&mut remote_rd, &mut counted_output).await?;
            let _ = counted_output.flush().await;
            let _ = counted_output.shutdown().await;
            Ok::<(), std::io::Error>(())
        };
        tokio::pin!(in_to_remote);
        tokio::pin!(remote_to_out);
        tokio::select! {
            res = &mut remote_to_out => {
                res?;
                false
            }
            res = &mut in_to_remote => {
                res?;
                tokio::select! {
                    drain = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut remote_to_out) => {
                        if let Ok(r) = drain {
                            r?;
                        }
                    }
                    _ = stop.cancelled() => {}
                }
                false
            }
            _ = stop.cancelled() => true,
        }
    };
    if cancelled {
        let _ = output.flush().await;
    }
    Ok((
        in_written.load(Ordering::Relaxed),
        out_written.load(Ordering::Relaxed),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwards_bidirectional_bytes_cleanly_and_meters_live() {
        let (mut a_local, a_peer) = tokio::io::duplex(1024);
        let (mut b_local, mut b_peer) = tokio::io::duplex(1024);
        let rx = Arc::new(AtomicU64::new(0));
        let tx = Arc::new(AtomicU64::new(0));
        let mut metered_a = MeteredStream::new(a_peer, Arc::clone(&rx), Arc::clone(&tx));
        let stop = CancellationToken::new();
        let stop_clone = stop.clone();
        let fwd = tokio::spawn(async move {
            copy_bidirectional_with_cancel(&mut metered_a, &mut b_peer, &stop_clone).await
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        a_local.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b_local.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        b_local.write_all(b"pong!").await.unwrap();
        let mut buf5 = [0u8; 5];
        a_local.read_exact(&mut buf5).await.unwrap();
        assert_eq!(&buf5, b"pong!");

        drop(a_local);
        drop(b_local);
        let (ab, ba) = fwd.await.unwrap().unwrap();
        assert_eq!((ab, ba), (4, 5));
        assert_eq!(rx.load(Ordering::Relaxed), 4);
        assert_eq!(tx.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn cancels_idle_forwarding_promptly() {
        let (_a_local, mut a_peer) = tokio::io::duplex(64);
        let (_b_local, mut b_peer) = tokio::io::duplex(64);
        let stop = CancellationToken::new();
        let stop_clone = stop.clone();
        let fwd = tokio::spawn(async move {
            copy_bidirectional_with_cancel(&mut a_peer, &mut b_peer, &stop_clone).await
        });
        stop.cancel();
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), fwd)
            .await
            .expect("cancel must finish promptly")
            .unwrap()
            .unwrap();
        assert_eq!(res, (0, 0));
    }

    #[tokio::test]
    async fn copy_split_stdio_exits_promptly_when_remote_closes_with_open_stdin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_stdin_writer, stdin_reader) = tokio::io::duplex(64);
        let (mut stdout_reader, stdout_writer) = tokio::io::duplex(64);
        let (mut remote_peer, remote_stream) = tokio::io::duplex(64);
        let stop = CancellationToken::new();

        let task = tokio::spawn(async move {
            copy_split_stdio(stdin_reader, stdout_writer, remote_stream, &stop).await
        });

        remote_peer.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        drop(remote_peer);

        let mut received = Vec::new();
        stdout_reader.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"SSH-2.0-test\r\n");

        let (_, out_bytes) = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("copy_split_stdio must exit promptly on remote EOF even when stdin is open")
            .unwrap()
            .unwrap();
        assert_eq!(out_bytes, 14);
    }

    #[test]
    fn hardened_yamux_config_clamps_bounds() {
        assert_eq!(clamp_yamux_streams(0), 1);
        assert_eq!(clamp_yamux_streams(64), 64);
        assert_eq!(clamp_yamux_streams(9999), MAX_YAMUX_STREAMS);
        assert_eq!(MAX_YAMUX_STREAMS, 128);

        assert_eq!(
            clamp_yamux_window_per_stream(0),
            MIN_YAMUX_WINDOW_PER_STREAM
        );
        assert_eq!(
            clamp_yamux_window_per_stream(DEFAULT_YAMUX_WINDOW_PER_STREAM),
            2 * 1024 * 1024
        );
        assert_eq!(
            clamp_yamux_window_per_stream(64 * 1024 * 1024),
            MAX_YAMUX_WINDOW_PER_STREAM
        );

        let _low = hardened_yamux_config_with_window(0, 0);
        let _default = hardened_yamux_config(64);
        let _high = hardened_yamux_config_with_window(9999, 64 * 1024 * 1024);
    }

    #[tokio::test]
    async fn loopback_yamux_4mib_lossless_stream() {
        use crate::relay::mux::{drive_mux_client, spawn_mux_server};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PAYLOAD_LEN: usize = 4 * 1024 * 1024 + 137;
        let payload: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let stop = CancellationToken::new();
        let (mux_handle, srv_task) = spawn_mux_server(server_io, 16, stop.clone());
        let client_stop = stop.clone();
        let cli_task = tokio::spawn(async move {
            drive_mux_client(client_io, 16, client_stop, |mut stream| {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let n = match stream.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(_) => break,
                        };
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            })
            .await
        });

        let stream = mux_handle.open_stream().await.expect("open yamux stream");
        let (mut rd, mut wr) = tokio::io::split(stream);
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload).await.expect("write >4 MiB payload");
            wr.shutdown().await.expect("shutdown writer");
        });
        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        rd.read_to_end(&mut received)
            .await
            .expect("read echoed >4 MiB payload");
        writer.await.expect("writer join");
        assert_eq!(received.len(), expected.len());
        assert_eq!(
            received, expected,
            "4+ MiB yamux stream must be bit-exact lossless"
        );

        stop.cancel();
        let _ = srv_task.await;
        let _ = cli_task.await;
    }

    #[tokio::test]
    async fn copy_split_stdio_retains_inbound_byte_count_when_remote_closes_first() {
        let (mut remote_peer, remote_local) = tokio::io::duplex(4096);
        let (mut stdin_tx, stdin_rx) = tokio::io::duplex(4096);
        let (stdout_wr, mut stdout_rd) = tokio::io::duplex(4096);
        let stop = CancellationToken::new();
        let stop_clone = stop.clone();

        let copy_task = tokio::spawn(async move {
            copy_split_stdio(stdin_rx, stdout_wr, remote_local, &stop_clone).await
        });

        // Write 11 bytes into stdin (kept open!) while remote reads 11 bytes, writes 5 bytes, and closes.
        stdin_tx.write_all(b"hello-world").await.unwrap();
        let mut got = [0u8; 11];
        tokio::io::AsyncReadExt::read_exact(&mut remote_peer, &mut got)
            .await
            .unwrap();
        assert_eq!(&got, b"hello-world");
        remote_peer.write_all(b"reply").await.unwrap();
        drop(remote_peer);

        let mut out_buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stdout_rd, &mut out_buf)
            .await
            .unwrap();
        assert_eq!(out_buf, b"reply");

        let (in_bytes, out_bytes) = copy_task.await.unwrap().unwrap();
        assert_eq!(in_bytes, 11);
        assert_eq!(out_bytes, 5);
        drop(stdin_tx);
    }
}
