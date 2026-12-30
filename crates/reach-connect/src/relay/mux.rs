//! `yamux 0.14.1` multiplexing session wrappers built on `tokio_util::compat`.
//!
//! Security & stability guarantees:
//! - Per-session `Semaphore` strictly bounds active outbound streams to `clamp_yamux_streams(max_streams)`,
//!   while giving underlying `yamux` `YAMUX_CLOSE_SLACK_STREAMS` headroom and draining
//!   `poll_next_inbound` before `poll_new_outbound` so rapid stream bursts or unauthenticated
//!   floods can NEVER trigger `yamux::ConnectionError::TooManyStreams` and kill the control tunnel.
//! - Proactively drops cancelled/timed-out `OpenRequest`s (`tx.is_closed()`) before calling
//!   `poll_new_outbound` so timed-out callers never open ghost streams.

use anyhow::{Result, anyhow};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};
use tokio_util::{
    compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    sync::CancellationToken,
};

use crate::forward::{
    DEFAULT_YAMUX_WINDOW_PER_STREAM, MAX_YAMUX_STREAMS, MIN_YAMUX_WINDOW_PER_STREAM,
    clamp_yamux_streams, clamp_yamux_window_per_stream,
};

const MUX_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum extra `yamux` stream-table teardown slack above the active `Semaphore` cap so rapid
/// open+RST churn across high-RTT WAN links (where permits return on Relay before remote close
/// frames and spawned Host tasks finish `on_drop_stream`) cannot trip `TooManyStreams`.
const MIN_YAMUX_CLOSE_SLACK_STREAMS: usize = 256;
/// Hard ceiling on aggregate per-tunnel `yamux` connection receive window (`128 MiB`), floored at
/// `yamux_streams * 256 KiB` so high `window_per_stream` settings cannot balloon to 600+ MiB/tunnel.
const MAX_YAMUX_CONN_WINDOW: usize = 128 * 1024 * 1024;

fn mux_yamux_config(max_streams: usize, window_per_stream: usize) -> (usize, yamux::Config) {
    let clamped_streams = clamp_yamux_streams(max_streams);
    let close_slack = clamped_streams
        .saturating_mul(3)
        .max(MIN_YAMUX_CLOSE_SLACK_STREAMS);
    let yamux_streams = clamped_streams.saturating_add(close_slack);
    let clamped_window = clamp_yamux_window_per_stream(window_per_stream);
    // `yamux 0.14` requires `max_connection_receive_window >= max_num_streams * 256 KiB`;
    // cap aggregate per-tunnel credit at `MAX_YAMUX_CONN_WINDOW` while preserving `yamux`'s floor.
    let yamux_floor = yamux_streams.saturating_mul(MIN_YAMUX_WINDOW_PER_STREAM);
    let desired_window = clamped_streams
        .saturating_mul(clamped_window)
        .saturating_add(close_slack.saturating_mul(MIN_YAMUX_WINDOW_PER_STREAM));
    let conn_window = desired_window.min(MAX_YAMUX_CONN_WINDOW).max(yamux_floor);
    let mut cfg = yamux::Config::default();
    cfg.set_max_connection_receive_window(None);
    cfg.set_max_num_streams(yamux_streams);
    cfg.set_max_connection_receive_window(Some(conn_window));
    cfg.set_split_send_size(16 * 1024);
    (clamped_streams, cfg)
}

/// Bidirectional multiplexed stream adapted to `tokio::io::{AsyncRead, AsyncWrite}`.
///
/// Optionally holds the per-session concurrency permit until drop so `MuxHandle`'s active-stream
/// semaphore always tracks live outbound streams accurately.
pub struct MuxStream {
    inner: Compat<yamux::Stream>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl MuxStream {
    fn new(stream: yamux::Stream, permit: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            inner: stream.compat(),
            _permit: permit,
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct OpenRequest {
    tx: oneshot::Sender<io::Result<yamux::Stream>>,
}

/// Cloneable handle used by the relay router to open outbound `yamux` streams on a node tunnel.
#[derive(Clone)]
pub struct MuxHandle {
    open_tx: mpsc::Sender<OpenRequest>,
    stream_sem: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    opened_total: Arc<AtomicU64>,
}

impl MuxHandle {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.open_tx.is_closed()
    }

    pub fn opened_total(&self) -> u64 {
        self.opened_total.load(Ordering::Relaxed)
    }

    /// Open a new outbound stream, waiting for a per-node concurrency slot if at capacity.
    pub async fn open_stream(&self) -> Result<MuxStream> {
        let permit = Arc::clone(&self.stream_sem)
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("mux session closed"))?;
        self.open_with_permit(permit).await
    }

    /// Fast-fail outbound stream open used on the unauthenticated blind L4 forward path:
    /// returns `Ok(None)` immediately when this node's `max_streams` concurrency cap is saturated
    /// without queuing or risking `yamux::ConnectionError::TooManyStreams`.
    pub async fn try_open_stream(&self) -> Result<Option<MuxStream>> {
        if self.is_closed() {
            return Err(anyhow!("mux session closed"));
        }
        let Ok(permit) = Arc::clone(&self.stream_sem).try_acquire_owned() else {
            return Ok(None);
        };
        let stream = self.open_with_permit(permit).await?;
        Ok(Some(stream))
    }

    async fn open_with_permit(&self, permit: OwnedSemaphorePermit) -> Result<MuxStream> {
        let (tx, rx) = oneshot::channel();
        // Hold `permit` on the caller stack across `rx.await` rather than moving it into `open_tx`
        // so timed-out/cancelled callers release their concurrency slot immediately on drop.
        self.open_tx
            .send(OpenRequest { tx })
            .await
            .map_err(|_| anyhow!("mux session closed"))?;
        let raw_stream = rx
            .await
            .map_err(|_| anyhow!("mux session closed before opening stream"))??;
        Ok(MuxStream::new(raw_stream, Some(permit)))
    }
}

/// Spawn a server-side `yamux` connection driver that opens outbound streams on demand.
pub fn spawn_mux_server<S>(
    stream: S,
    max_streams: usize,
    stop: CancellationToken,
) -> (MuxHandle, tokio::task::JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    spawn_mux_server_with_window(stream, max_streams, None, stop)
}

/// Spawn a server-side `yamux` connection driver with an optional per-stream receive window.
pub fn spawn_mux_server_with_window<S>(
    stream: S,
    max_streams: usize,
    yamux_window_bytes: Option<usize>,
    stop: CancellationToken,
) -> (MuxHandle, tokio::task::JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (clamped_streams, cfg) = mux_yamux_config(
        max_streams,
        yamux_window_bytes.unwrap_or(DEFAULT_YAMUX_WINDOW_PER_STREAM),
    );
    let mut conn = yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Server);
    let (open_tx, mut open_rx) = mpsc::channel::<OpenRequest>(MAX_YAMUX_STREAMS);
    let stream_sem = Arc::new(Semaphore::new(clamped_streams));
    let sem_task = Arc::clone(&stream_sem);
    let closed = Arc::new(AtomicBool::new(false));
    let closed_task = Arc::clone(&closed);
    let opened_total = Arc::new(AtomicU64::new(0));
    let opened_task = Arc::clone(&opened_total);

    let handle = tokio::spawn(async move {
        const MAX_UNEXPECTED_INBOUND_STREAMS: usize = 16;
        let mut pending: Option<OpenRequest> = None;
        let mut unexpected_inbound = 0usize;
        loop {
            // Drop any cancelled/timed-out pending caller before polling yamux outbound open.
            if pending.as_ref().is_some_and(|r| r.tx.is_closed()) {
                pending = None;
            }
            if pending.is_none() {
                while let Ok(req) = open_rx.try_recv() {
                    if !req.tx.is_closed() {
                        pending = Some(req);
                        break;
                    }
                }
            }

            let outcome = tokio::select! {
                _ = stop.cancelled() => break,
                req = open_rx.recv(), if pending.is_none() => {
                    match req {
                        Some(r) => {
                            if !r.tx.is_closed() {
                                pending = Some(r);
                            }
                            continue;
                        }
                        None => break,
                    }
                }
                res = poll_fn(|cx| {
                    let mut progressed = false;
                    // Poll inbound FIRST so yamux processes pending `on_drop_stream` removals
                    // before attempting to allocate a new outbound stream slot.
                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(unexpected))) => {
                            drop(unexpected);
                            unexpected_inbound = unexpected_inbound.saturating_add(1);
                            if unexpected_inbound > MAX_UNEXPECTED_INBOUND_STREAMS {
                                crate::log_util::log_warn(
                                    "relay-mux",
                                    "closing relay mux session after excessive unexpected inbound streams from host",
                                );
                                return Poll::Ready(Some(Err(
                                    yamux::ConnectionError::TooManyStreams,
                                )));
                            }
                            return Poll::Ready(Some(Ok(())));
                        }
                        Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                        Poll::Ready(None) => return Poll::Ready(None),
                        Poll::Pending => {}
                    }
                    if let Some(req) = pending.take() {
                        if req.tx.is_closed() {
                            progressed = true;
                        } else {
                            match conn.poll_new_outbound(cx) {
                                Poll::Ready(Ok(s)) => {
                                    if req.tx.send(Ok(s)).is_ok() {
                                        opened_task.fetch_add(1, Ordering::Relaxed);
                                    }
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => {
                                    let _ = req.tx.send(Err(io::Error::other(e.to_string())));
                                    return Poll::Ready(None);
                                }
                                Poll::Pending => {
                                    pending = Some(req);
                                }
                            }
                        }
                    }
                    if progressed {
                        Poll::Ready(Some(Ok(())))
                    } else {
                        Poll::Pending
                    }
                }) => res,
            };

            match outcome {
                Some(Ok(())) => {}
                Some(Err(_)) | None => break,
            }
        }
        closed_task.store(true, Ordering::Release);
        sem_task.close();
        drop(open_rx);
        if let Some(req) = pending.take() {
            let _ = req.tx.send(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }
        let _ = tokio::time::timeout(MUX_CLOSE_TIMEOUT, poll_fn(|cx| conn.poll_close(cx))).await;
    });

    (
        MuxHandle {
            open_tx,
            stream_sem,
            closed,
            opened_total,
        },
        handle,
    )
}

/// Drive a client-side `yamux` connection, invoking `on_stream` for each accepted inbound stream.
pub async fn drive_mux_client<S, F>(
    stream: S,
    max_streams: usize,
    stop: CancellationToken,
    on_stream: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    F: FnMut(MuxStream) + Send,
{
    drive_mux_client_with_window(stream, max_streams, None, stop, on_stream).await
}

/// Drive a client-side `yamux` connection with an optional per-stream receive window.
pub async fn drive_mux_client_with_window<S, F>(
    stream: S,
    max_streams: usize,
    yamux_window_bytes: Option<usize>,
    stop: CancellationToken,
    mut on_stream: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    F: FnMut(MuxStream) + Send,
{
    let (_clamped, cfg) = mux_yamux_config(
        max_streams,
        yamux_window_bytes.unwrap_or(DEFAULT_YAMUX_WINDOW_PER_STREAM),
    );
    let mut conn = yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Client);
    let mut exit_err: Option<anyhow::Error> = None;

    loop {
        let next = tokio::select! {
            _ = stop.cancelled() => None,
            res = poll_fn(|cx| conn.poll_next_inbound(cx)) => Some(res),
        };
        match next {
            None => break,
            Some(None) => break,
            Some(Some(Ok(inbound))) => on_stream(MuxStream::new(inbound, None)),
            Some(Some(Err(e))) => {
                exit_err = Some(anyhow!("yamux client connection error: {e}"));
                break;
            }
        }
    }

    let _ = tokio::time::timeout(MUX_CLOSE_TIMEOUT, poll_fn(|cx| conn.poll_close(cx))).await;
    match exit_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn burst_64_open_streams_and_inbound_frames_complete() {
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let stop = CancellationToken::new();
        let (mux_handle, srv_task) = spawn_mux_server(server_io, 64, stop.clone());

        let (done_tx, mut done_rx) = mpsc::channel::<u32>(64);
        let client_stop = stop.clone();
        let cli_task = tokio::spawn(async move {
            drive_mux_client(client_io, 64, client_stop, |mut stream| {
                let done_tx = done_tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let v = u32::from_be_bytes(buf);
                        let _ = stream.write_all(&v.to_be_bytes()).await;
                        let _ = stream.flush().await;
                        let _ = done_tx.send(v).await;
                    }
                    let _ = stream.shutdown().await;
                });
            })
            .await
        });

        let mut openers = Vec::with_capacity(64);
        for i in 0..64u32 {
            let h = mux_handle.clone();
            openers.push(tokio::spawn(async move {
                let mut s = h.open_stream().await.expect("open_stream");
                s.write_all(&i.to_be_bytes()).await.expect("write");
                s.flush().await.expect("flush");
                let mut reply = [0u8; 4];
                s.read_exact(&mut reply).await.expect("read_exact");
                assert_eq!(u32::from_be_bytes(reply), i);
                let _ = s.shutdown().await;
            }));
        }

        let res = tokio::time::timeout(Duration::from_secs(5), async {
            for t in openers {
                t.await.expect("opener join");
            }
            let mut seen = 0usize;
            while seen < 64 {
                done_rx.recv().await.expect("client echo completion");
                seen += 1;
            }
        })
        .await;
        assert!(
            res.is_ok(),
            "64-stream burst must complete without starvation"
        );
        assert_eq!(mux_handle.opened_total(), 64);

        stop.cancel();
        let _ = srv_task.await;
        let _ = cli_task.await;
    }

    #[tokio::test]
    async fn dropped_open_requests_are_skipped_without_opening_ghost_streams() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let stop = CancellationToken::new();
        let (mux_handle, srv_task) = spawn_mux_server(server_io, 8, stop.clone());
        let accepted = Arc::new(AtomicU64::new(0));
        let accepted_cli = Arc::clone(&accepted);
        let client_stop = stop.clone();
        let cli_task = tokio::spawn(async move {
            drive_mux_client(client_io, 8, client_stop, |mut s| {
                accepted_cli.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                    }
                    let _ = s.shutdown().await;
                });
            })
            .await
        });

        let (_cfg_streams, max_cfg) = mux_yamux_config(128, 4 * 1024 * 1024);
        let _ = max_cfg;

        // Enqueue 5 already-cancelled open requests (dropped receivers); permits are never
        // trapped inside queued OpenRequests!
        for _ in 0..5 {
            let (tx, rx) = oneshot::channel();
            drop(rx);
            mux_handle
                .open_tx
                .send(OpenRequest { tx })
                .await
                .expect("send cancelled req");
        }
        assert_eq!(mux_handle.stream_sem.available_permits(), 8);

        // Open one live stream; none of the cancelled requests should have opened ghost streams.
        let mut s1 = mux_handle.open_stream().await.expect("open_stream");
        s1.write_all(b"ping").await.expect("write");
        let mut r1 = [0u8; 4];
        s1.read_exact(&mut r1).await.expect("read_exact");
        assert_eq!(&r1, b"ping");
        assert_eq!(mux_handle.opened_total(), 1);
        assert_eq!(accepted.load(Ordering::Relaxed), 1);

        stop.cancel();
        let _ = srv_task.await;
        let _ = cli_task.await;
    }

    #[tokio::test]
    async fn excess_streams_above_max_streams_fail_fast_without_killing_session() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let stop = CancellationToken::new();
        let (mux_handle, srv_task) = spawn_mux_server(server_io, 2, stop.clone());
        let client_stop = stop.clone();
        let cli_task = tokio::spawn(async move {
            drive_mux_client(client_io, 2, client_stop, |mut s| {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                        let _ = s.flush().await;
                    }
                    // Keep stream open until server drops it.
                    let mut sink = [0u8; 8];
                    let _ = s.read(&mut sink).await;
                });
            })
            .await
        });

        let mut s1 = mux_handle.try_open_stream().await.unwrap().unwrap();
        let s2 = mux_handle.try_open_stream().await.unwrap().unwrap();

        // 20 excess open attempts MUST return Ok(None) immediately and NEVER poison yamux!
        for _ in 0..20 {
            assert!(
                mux_handle.try_open_stream().await.unwrap().is_none(),
                "must fail fast at max_streams=2"
            );
        }
        assert!(!mux_handle.is_closed(), "control session must remain alive");

        // Existing streams still work cleanly.
        s1.write_all(b"aaaa").await.unwrap();
        let mut r1 = [0u8; 4];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"aaaa");

        // Dropping s1 frees a slot so a 3rd stream succeeds cleanly.
        drop(s1);
        let mut s3 = mux_handle.try_open_stream().await.unwrap().unwrap();
        s3.write_all(b"bbbb").await.unwrap();
        let mut r3 = [0u8; 4];
        s3.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3, b"bbbb");

        drop(s2);
        drop(s3);
        stop.cancel();
        let _ = srv_task.await;
        let _ = cli_task.await;
    }

    #[tokio::test]
    async fn rapid_open_drop_churn_exceeding_legacy_16_slack_keeps_host_session_alive() {
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let stop = CancellationToken::new();
        let (mux_handle, srv_task) = spawn_mux_server(server_io, 4, stop.clone());
        let client_stop = stop.clone();
        let cli_task = tokio::spawn(async move {
            drive_mux_client(client_io, 4, client_stop, |mut s| {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let mut buf = [0u8; 4];
                    let _ = s.read(&mut buf).await;
                });
            })
            .await
        });

        // Rapidly open and immediately drop 40 streams (10x max_streams, well above legacy 16 slack)
        // while Host spawned tasks are still holding their local yamux::Stream handles!
        for _ in 0..40 {
            let mut s = mux_handle.try_open_stream().await.unwrap().unwrap();
            let _ = s.write_all(b"rst!").await;
            drop(s);
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !mux_handle.is_closed(),
            "session must survive rapid open+drop churn across delayed host teardown"
        );

        stop.cancel();
        let _ = srv_task.await;
        let cli_res = cli_task.await.unwrap();
        assert!(cli_res.is_ok(), "client mux errored on churn: {cli_res:?}");
    }
}
