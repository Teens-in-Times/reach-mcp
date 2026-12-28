//! `ScriptedDuplexStream`: wraps `tokio::io::DuplexStream` with deterministic byte-granularity
//! packet fragmentation, optional `Poll::Pending` interleaving, and exact-byte-offset forced
//! EOF / `io::Error` fault injection.
//!
//! Designed for adversarial framing tests (two-record PQ TLS `ClientHello` SNI peek, WebSocket
//! frame splitting, and mid-frame connection drop).

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

/// Fault injected once a stream reaches its configured byte threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FaultAction {
    /// Return clean `Ok(0)` premature EOF on all subsequent operations.
    ForceEof,
    /// Return `Err(io::Error::new(kind, ...))` on all subsequent operations.
    Error(io::ErrorKind),
}

#[derive(Default)]
struct DirectionScript {
    chunks: VecDeque<usize>,
    fallback_max_chunk: Option<usize>,
    yield_pending_between_chunks: bool,
    yield_next_poll: bool,
    total_bytes: usize,
    fault_after_bytes: Option<(usize, FaultAction)>,
    fault_latched: Option<FaultAction>,
}

impl DirectionScript {
    fn next_budget(&mut self, requested: usize) -> Result<Option<usize>, io::Error> {
        if let Some(fault) = self.fault_latched {
            return Self::apply_fault(fault);
        }
        if let Some((limit, fault)) = self.fault_after_bytes
            && self.total_bytes >= limit
        {
            self.fault_latched = Some(fault);
            return Self::apply_fault(fault);
        }
        if requested == 0 {
            return Ok(Some(0));
        }
        if self.yield_pending_between_chunks && self.yield_next_poll {
            self.yield_next_poll = false;
            return Ok(None);
        }
        let mut cap = self
            .chunks
            .front()
            .copied()
            .or(self.fallback_max_chunk)
            .unwrap_or(requested)
            .max(1)
            .min(requested);
        if let Some((limit, _)) = self.fault_after_bytes {
            let remaining = limit.saturating_sub(self.total_bytes);
            cap = cap.min(remaining);
        }
        Ok(Some(cap))
    }

    fn record_progress(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.total_bytes += n;
        if let Some(front) = self.chunks.front_mut() {
            if n >= *front {
                self.chunks.pop_front();
            } else {
                *front -= n;
            }
        }
        if self.yield_pending_between_chunks {
            self.yield_next_poll = true;
        }
    }

    fn apply_fault(fault: FaultAction) -> Result<Option<usize>, io::Error> {
        match fault {
            FaultAction::ForceEof => Ok(Some(0)),
            FaultAction::Error(kind) => {
                Err(io::Error::new(kind, "ScriptedDuplexStream injected fault"))
            }
        }
    }
}

/// Deterministic fragmenting and fault-injecting wrapper around `tokio::io::DuplexStream`.
pub(crate) struct ScriptedDuplexStream {
    inner: DuplexStream,
    read_script: DirectionScript,
    write_script: DirectionScript,
}

impl ScriptedDuplexStream {
    pub(crate) fn new(inner: DuplexStream) -> Self {
        Self {
            inner,
            read_script: DirectionScript::default(),
            write_script: DirectionScript::default(),
        }
    }

    /// Create a connected pair of `ScriptedDuplexStream` endpoints with `max_buf_size`.
    pub(crate) fn pair(max_buf_size: usize) -> (Self, Self) {
        let (a, b) = tokio::io::duplex(max_buf_size);
        (Self::new(a), Self::new(b))
    }

    /// Script exact sequential read chunk caps (e.g. `&[1, 4, 37, 512]`), optionally falling back
    /// to `repeat_after` bytes once the queue drains (`None` = unthrottled after queue drains).
    pub(crate) fn with_read_chunks(
        mut self,
        chunks: &[usize],
        repeat_after: Option<usize>,
    ) -> Self {
        self.read_script.chunks = chunks.iter().copied().filter(|&c| c > 0).collect();
        self.read_script.fallback_max_chunk = repeat_after.filter(|&c| c > 0);
        self
    }

    /// Script exact sequential write chunk caps, optionally falling back to `repeat_after`.
    pub(crate) fn with_write_chunks(
        mut self,
        chunks: &[usize],
        repeat_after: Option<usize>,
    ) -> Self {
        self.write_script.chunks = chunks.iter().copied().filter(|&c| c > 0).collect();
        self.write_script.fallback_max_chunk = repeat_after.filter(|&c| c > 0);
        self
    }

    /// Interleave one synthetic `Poll::Pending` wake cycle after every completed read/write chunk
    /// to verify async state machines survive suspension across arbitrary byte boundaries.
    pub(crate) fn with_pending_interleaving(mut self, enabled: bool) -> Self {
        self.read_script.yield_pending_between_chunks = enabled;
        self.write_script.yield_pending_between_chunks = enabled;
        self
    }

    /// Force clean premature read EOF (`Ok(0)`) after delivering exactly `after_bytes` bytes.
    pub(crate) fn force_read_eof_after(mut self, after_bytes: usize) -> Self {
        self.read_script.fault_after_bytes = Some((after_bytes, FaultAction::ForceEof));
        self
    }

    /// Inject a specific read `io::ErrorKind` (e.g. `ConnectionReset`) after `after_bytes` bytes.
    pub(crate) fn force_read_error_after(
        mut self,
        after_bytes: usize,
        kind: io::ErrorKind,
    ) -> Self {
        self.read_script.fault_after_bytes = Some((after_bytes, FaultAction::Error(kind)));
        self
    }

    /// Inject a specific write `io::ErrorKind` (e.g. `BrokenPipe`) after `after_bytes` written bytes.
    pub(crate) fn force_write_error_after(
        mut self,
        after_bytes: usize,
        kind: io::ErrorKind,
    ) -> Self {
        self.write_script.fault_after_bytes = Some((after_bytes, FaultAction::Error(kind)));
        self
    }

    pub(crate) fn bytes_read(&self) -> usize {
        self.read_script.total_bytes
    }

    pub(crate) fn bytes_written(&self) -> usize {
        self.write_script.total_bytes
    }
}

impl AsyncRead for ScriptedDuplexStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let requested = buf.remaining();
        let budget = match self.read_script.next_budget(requested) {
            Ok(Some(0)) if requested > 0 => return Poll::Ready(Ok(())),
            Ok(Some(b)) => b,
            Ok(None) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        if budget == 0 {
            return Poll::Ready(Ok(()));
        }

        let unfilled = buf.initialize_unfilled_to(budget);
        let mut sub = ReadBuf::new(unfilled);
        match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                let n = sub.filled().len();
                buf.advance(n);
                self.read_script.record_progress(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ScriptedDuplexStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let budget = match self.write_script.next_budget(buf.len()) {
            Ok(Some(0)) if !buf.is_empty() => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ScriptedDuplexStream forced write EOF",
                )));
            }
            Ok(Some(b)) => b,
            Ok(None) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        if budget == 0 {
            return Poll::Ready(Ok(0));
        }

        match Pin::new(&mut self.inner).poll_write(cx, &buf[..budget]) {
            Poll::Ready(Ok(n)) => {
                self.write_script.record_progress(n);
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
