use crate::jobs::{StreamStats, Task, trim_incomplete_utf8_tail};
use std::{collections::VecDeque, path::PathBuf, sync::Arc};
use tokio_util::sync::CancellationToken;

const PREVIEW_HEAD: usize = 12_000;
const PREVIEW_TAIL: usize = 4_096;
const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

pub(super) struct Capture {
    pub(super) preview: Vec<u8>,
    pub(super) tail: VecDeque<u8>,
    pub(super) total: u64,
    pub(super) stored: u64,
}
impl Capture {
    pub(super) fn new() -> Self {
        Self {
            preview: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
            stored: 0,
        }
    }
    fn push_tail(&mut self, chunk: &[u8]) {
        if chunk.len() >= PREVIEW_TAIL {
            self.tail.clear();
            self.tail.extend(&chunk[chunk.len() - PREVIEW_TAIL..]);
        } else {
            let overflow = (self.tail.len() + chunk.len()).saturating_sub(PREVIEW_TAIL);
            self.tail.drain(..overflow);
            self.tail.extend(chunk);
        }
    }
    fn record_chunk(&mut self, chunk: &[u8]) -> usize {
        let n = chunk.len();
        self.total += n as u64;
        let preview = (PREVIEW_HEAD.saturating_sub(self.preview.len())).min(n);
        self.preview.extend_from_slice(&chunk[..preview]);
        if self.total > PREVIEW_HEAD as u64 {
            self.push_tail(&chunk[preview..]);
        }
        MAX_LOG_BYTES.saturating_sub(self.stored).min(n as u64) as usize
    }
    fn publish_stats(&self, task: &Task, stream: usize) {
        crate::util::lock_or_recover(&task.streams)[stream] = Some(StreamStats {
            total: self.total,
            stored: self.stored,
        });
        task.changed.notify_waiters();
    }
}

#[cfg(windows)]
fn capture_blocking(
    mut input: std::fs::File,
    path: PathBuf,
    task: Arc<Task>,
    stream: usize,
) -> (Capture, Option<anyhow::Error>) {
    use std::io::{Read, Write};
    let mut file: Option<std::fs::File> = None;
    let mut result = Capture::new();
    let mut io_err: Option<anyhow::Error> = None;
    let mut buffer = [0u8; 16384];
    loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
            Err(e) => {
                io_err = Some(e.into());
                break;
            }
        };
        let store = result.record_chunk(&buffer[..n]);
        if store > 0 {
            let f = match file.as_mut() {
                Some(f) => f,
                None => match std::fs::File::create(&path) {
                    Ok(created) => file.insert(created),
                    Err(e) => {
                        io_err = Some(e.into());
                        break;
                    }
                },
            };
            if let Err(e) = f.write_all(&buffer[..store]) {
                io_err = Some(e.into());
                break;
            }
            result.stored += store as u64;
        }
        result.publish_stats(&task, stream);
    }
    if let Some(mut f) = file
        && let Err(e) = f.flush()
        && io_err.is_none()
    {
        io_err = Some(e.into());
    }
    (result, io_err)
}

#[cfg(not(windows))]
pub(super) async fn capture_async(
    mut input: impl tokio::io::AsyncRead + Unpin,
    path: PathBuf,
    task: Arc<Task>,
    stream: usize,
    cancel: CancellationToken,
) -> (Capture, Option<anyhow::Error>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut file: Option<tokio::fs::File> = None;
    let mut result = Capture::new();
    let mut io_err: Option<anyhow::Error> = None;
    let mut buffer = [0u8; 16384];
    loop {
        let read_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            r = input.read(&mut buffer) => r,
        };
        let n = match read_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                io_err = Some(e.into());
                break;
            }
        };
        let store = result.record_chunk(&buffer[..n]);
        if store > 0 {
            let f = match file.as_mut() {
                Some(f) => f,
                None => match tokio::fs::File::create(&path).await {
                    Ok(created) => file.insert(created),
                    Err(e) => {
                        io_err = Some(e.into());
                        break;
                    }
                },
            };
            if let Err(e) = f.write_all(&buffer[..store]).await {
                io_err = Some(e.into());
                break;
            }
            if let Err(e) = f.flush().await {
                io_err = Some(e.into());
                break;
            }
            result.stored += store as u64;
        }
        result.publish_stats(&task, stream);
    }
    if let Some(mut f) = file
        && let Err(e) = f.flush().await
        && io_err.is_none()
    {
        io_err = Some(e.into());
    }
    (result, io_err)
}

#[cfg(windows)]
pub(super) fn spawn_capture(
    input: std::fs::File,
    path: PathBuf,
    task: &Arc<Task>,
    stream: usize,
    failure: &CancellationToken,
) -> tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)> {
    let task = task.clone();
    let failure = failure.clone();
    tokio::task::spawn_blocking(move || {
        let result = capture_blocking(input, path, task, stream);
        if result.1.is_some() {
            failure.cancel();
        }
        result
    })
}

#[cfg(not(windows))]
pub(super) fn spawn_capture(
    input: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    path: PathBuf,
    task: &Arc<Task>,
    stream: usize,
    failure: &CancellationToken,
    cancel: &CancellationToken,
) -> tokio::task::JoinHandle<(Capture, Option<anyhow::Error>)> {
    let task = task.clone();
    let failure = failure.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
        let result = capture_async(input, path, task, stream, cancel).await;
        if result.1.is_some() {
            failure.cancel();
        }
        result
    })
}

pub(super) fn preview(bytes: &[u8], total: u64) -> (String, u64, bool) {
    let bytes = if total > bytes.len() as u64 {
        let trimmed = trim_incomplete_utf8_tail(bytes);
        if trimmed.is_empty() { bytes } else { trimmed }
    } else {
        bytes
    };
    let (raw_text, encoding_errors) = crate::jobs::decode_text_bytes(bytes);
    (
        crate::jobs::clean_terminal_noise(&raw_text),
        bytes.len() as u64,
        encoding_errors,
    )
}

pub(super) fn tail_text(queue: &VecDeque<u8>) -> Option<String> {
    if queue.is_empty() {
        return None;
    }
    let raw: Vec<u8> = queue.iter().copied().collect();
    // Skip up to 3 leading UTF-8 continuation bytes if the ring cut mid-character.
    let mut start = 0usize;
    while start < raw.len().min(3) && (raw[start] & 0xC0) == 0x80 {
        start += 1;
    }
    let slice = &raw[start..];
    (!slice.is_empty())
        .then(|| crate::jobs::clean_terminal_noise(&crate::jobs::decode_text_bytes(slice).0))
}
