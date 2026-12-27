//! `yamux 0.14.1` multiplexing session wrappers built on `tokio_util::compat`.

use anyhow::{Result, anyhow};
use std::{
    future::poll_fn,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
};
use tokio_util::{
    compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    sync::CancellationToken,
};

use crate::forward::{DEFAULT_YAMUX_WINDOW_PER_STREAM, hardened_yamux_config_with_window};

const MUX_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bidirectional multiplexed stream adapted to `tokio::io::{AsyncRead, AsyncWrite}`.
pub type MuxStream = Compat<yamux::Stream>;

type OpenRequest = oneshot::Sender<io::Result<MuxStream>>;

/// Cloneable handle used by the relay router to open outbound `yamux` streams on a node tunnel.
#[derive(Clone)]
pub struct MuxHandle {
    open_tx: mpsc::Sender<OpenRequest>,
    closed: Arc<AtomicBool>,
}

impl MuxHandle {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.open_tx.is_closed()
    }

    pub async fn open_stream(&self) -> Result<MuxStream> {
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(tx)
            .await
            .map_err(|_| anyhow!("mux session closed"))?;
        let stream = rx
            .await
            .map_err(|_| anyhow!("mux session closed before opening stream"))??;
        Ok(stream)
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
    let cfg = hardened_yamux_config_with_window(
        max_streams,
        yamux_window_bytes.unwrap_or(DEFAULT_YAMUX_WINDOW_PER_STREAM),
    );
    let mut conn = yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Server);
    let (open_tx, mut open_rx) = mpsc::channel::<OpenRequest>(64);
    let closed = Arc::new(AtomicBool::new(false));
    let closed_task = Arc::clone(&closed);

    let handle = tokio::spawn(async move {
        let mut pending: Option<OpenRequest> = None;
        loop {
            let outcome = tokio::select! {
                _ = stop.cancelled() => break,
                req = open_rx.recv(), if pending.is_none() => {
                    match req {
                        Some(tx) => {
                            pending = Some(tx);
                            continue;
                        }
                        None => break,
                    }
                }
                res = poll_fn(|cx| {
                    // Always drain inbound control frames and complete pending outbound opens.
                    let mut progressed = false;
                    if let Some(tx) = pending.take() {
                        match conn.poll_new_outbound(cx) {
                            Poll::Ready(Ok(s)) => {
                                let _ = tx.send(Ok(s.compat()));
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => {
                                let _ = tx.send(Err(io::Error::other(e.to_string())));
                                return Poll::Ready(None);
                            }
                            Poll::Pending => {
                                pending = Some(tx);
                            }
                        }
                    }
                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(_unexpected))) => Poll::Ready(Some(Ok(()))),
                        Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                        Poll::Ready(None) => Poll::Ready(None),
                        Poll::Pending => {
                            if progressed {
                                Poll::Ready(Some(Ok(())))
                            } else {
                                Poll::Pending
                            }
                        }
                    }
                }) => res,
            };

            match outcome {
                Some(Ok(())) => {}
                Some(Err(_)) | None => break,
            }
        }
        closed_task.store(true, Ordering::Release);
        drop(open_rx);
        if let Some(tx) = pending.take() {
            let _ = tx.send(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }
        let _ = tokio::time::timeout(MUX_CLOSE_TIMEOUT, poll_fn(|cx| conn.poll_close(cx))).await;
    });

    (MuxHandle { open_tx, closed }, handle)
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
    let cfg = hardened_yamux_config_with_window(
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
            Some(Some(Ok(inbound))) => on_stream(inbound.compat()),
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

        stop.cancel();
        let _ = srv_task.await;
        let _ = cli_task.await;
    }
}
