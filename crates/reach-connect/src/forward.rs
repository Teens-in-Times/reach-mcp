//! Generic L4 bidirectional byte forwarding with graceful cancellation.

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Hard upper bound on concurrent `yamux` streams per relay tunnel.
pub const MAX_YAMUX_STREAMS: usize = 512;

/// Minimum receive window per stream required by `yamux 0.14` (`256 KiB`).
const YAMUX_WINDOW_PER_STREAM: usize = 256 * 1024;

/// Build a hardened `yamux::Config` obeying `yamux 0.14`'s window invariant
/// (`max_connection_receive_window >= 256 KiB * max_num_streams`) and 16 KiB send splitting
/// so large responses do not head-of-line block concurrent MCP streams.
pub fn hardened_yamux_config(max_streams: usize) -> yamux::Config {
    let clamped = max_streams.clamp(1, MAX_YAMUX_STREAMS);
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(clamped);
    cfg.set_max_connection_receive_window(Some(clamped.saturating_mul(YAMUX_WINDOW_PER_STREAM)));
    cfg.set_split_send_size(16 * 1024);
    cfg
}

/// Copy bytes bidirectionally between `a` and `b` until EOF, I/O error, or cancellation.
/// Returns `(a_to_b_bytes, b_to_a_bytes)`.
pub async fn copy_bidirectional_with_cancel<A, B>(
    a: &mut A,
    b: &mut B,
    stop: &CancellationToken,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        res = tokio::io::copy_bidirectional(a, b) => Ok(res?),
        _ = stop.cancelled() => {
            let _ = a.shutdown().await;
            let _ = b.shutdown().await;
            Ok((0, 0))
        }
    }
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
    let outcome = {
        let (mut remote_rd, mut remote_wr) = tokio::io::split(&mut remote);
        let in_to_remote = async {
            let n = tokio::io::copy(&mut input, &mut remote_wr).await?;
            let _ = remote_wr.shutdown().await;
            Ok::<u64, std::io::Error>(n)
        };
        let remote_to_out = async {
            let n = tokio::io::copy(&mut remote_rd, &mut output).await?;
            let _ = output.flush().await;
            let _ = output.shutdown().await;
            Ok::<u64, std::io::Error>(n)
        };
        tokio::pin!(in_to_remote);
        tokio::pin!(remote_to_out);
        tokio::select! {
            res = &mut remote_to_out => {
                let out_bytes = res?;
                Some((0, out_bytes))
            }
            res = &mut in_to_remote => {
                let in_bytes = res?;
                let out_bytes = tokio::select! {
                    drain = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut remote_to_out) => {
                        match drain {
                            Ok(r) => r?,
                            Err(_) => 0,
                        }
                    }
                    _ = stop.cancelled() => 0,
                };
                Some((in_bytes, out_bytes))
            }
            _ = stop.cancelled() => None,
        }
    };
    match outcome {
        Some(counts) => Ok(counts),
        None => {
            let _ = output.flush().await;
            Ok((0, 0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forwards_bidirectional_bytes_cleanly() {
        let (mut a_local, mut a_peer) = tokio::io::duplex(1024);
        let (mut b_local, mut b_peer) = tokio::io::duplex(1024);
        let stop = CancellationToken::new();
        let stop_clone = stop.clone();
        let fwd = tokio::spawn(async move {
            copy_bidirectional_with_cancel(&mut a_peer, &mut b_peer, &stop_clone).await
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        a_local.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        b_local.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        b_local.write_all(b"pong").await.unwrap();
        a_local.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        drop(a_local);
        drop(b_local);
        let (ab, ba) = fwd.await.unwrap().unwrap();
        assert_eq!((ab, ba), (4, 4));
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

        // Must not deadlock waiting for `_stdin_writer` to close.
        let (_, out_bytes) = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("copy_split_stdio must exit promptly on remote EOF even when stdin is open")
            .unwrap()
            .unwrap();
        assert_eq!(out_bytes, 14);
    }

    #[test]
    fn hardened_yamux_config_clamps_bounds() {
        let _low = hardened_yamux_config(0);
        let _default = hardened_yamux_config(64);
        let _high = hardened_yamux_config(9999);
    }
}
