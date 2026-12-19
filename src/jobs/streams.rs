//! Task stdin pipe management, streaming SHA-256 hashing, log file helpers, and output polling.
use super::{
    output::{OutputEncoding, OutputPages, PollReport, page},
    record::Phase,
    registry::{Jobs, Task},
};
use crate::{
    error::{Code, Failure, Result},
    operation::Kind,
    util::lock_or_recover,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(super) struct Sha256Writer(pub(super) Sha256);
impl Write for Sha256Writer {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn hash_json(val: &impl Serialize) -> Result<String> {
    let mut w = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut w, val).map_err(|e| Failure::invalid(e.to_string()))?;
    Ok(format!("{:x}", w.0.finalize()))
}

#[cfg(windows)]
pub struct Stdin {
    file: tokio::fs::File,
    raw_handle: usize,
}
#[cfg(windows)]
impl Stdin {
    pub(crate) fn from_std(pipe: std::fs::File) -> Self {
        use std::os::windows::io::AsRawHandle;
        let raw_handle = pipe.as_raw_handle() as usize;
        Self {
            file: tokio::fs::File::from_std(pipe),
            raw_handle,
        }
    }
    pub(crate) fn cancel_io(&self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CancelIoEx(
                hfile: windows_sys::Win32::Foundation::HANDLE,
                lpoverlapped: *const std::ffi::c_void,
            ) -> i32;
        }
        unsafe {
            let _ = CancelIoEx(
                self.raw_handle as windows_sys::Win32::Foundation::HANDLE,
                std::ptr::null(),
            );
        }
    }
}
#[cfg(windows)]
impl Drop for Stdin {
    fn drop(&mut self) {
        self.cancel_io();
    }
}
#[cfg(not(windows))]
pub type Stdin = tokio::process::ChildStdin;

pub(crate) async fn write_stdin_with_deadline(
    stdin: &mut Stdin,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    #[cfg(windows)]
    let write_res = tokio::time::timeout_at(deadline, async {
        stdin.file.write_all(bytes).await?;
        stdin.file.flush().await
    })
    .await;
    #[cfg(not(windows))]
    let write_res = tokio::time::timeout_at(deadline, async {
        stdin.write_all(bytes).await?;
        stdin.flush().await
    })
    .await;
    match write_res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            #[cfg(windows)]
            stdin.cancel_io();
            Err(Failure::new(
                Code::Io,
                "Pipe input timed out and may be partly delivered",
                "Inspect output before sending more input; do not blindly resend.",
            ))
        }
    }
}

pub(super) fn remove_file_if_exists(path: &Path) -> Result<()> {
    if let Err(e) = fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(e.into());
    }
    Ok(())
}

pub(super) fn log_files_bytes(root: &Path, id: Uuid) -> u64 {
    let out = root.join(format!("{id}.stdout.log"));
    let err = root.join(format!("{id}.stderr.log"));
    fs::metadata(&out).map_or(0, |m| m.len()) + fs::metadata(&err).map_or(0, |m| m.len())
}

impl Jobs {
    pub fn logs(&self, id: Uuid) -> (PathBuf, PathBuf) {
        (
            self.root.join(format!("{id}.stdout.log")),
            self.root.join(format!("{id}.stderr.log")),
        )
    }

    pub async fn input(&self, t: &Task, text: &str, eof: bool) -> Result<()> {
        self.input_with_timeout(t, text, eof, Duration::from_secs(5))
            .await
    }

    pub(crate) async fn input_with_timeout(
        &self,
        t: &Task,
        text: &str,
        eof: bool,
        timeout: Duration,
    ) -> Result<()> {
        if text.len() > 64 * 1024 {
            return Err(Failure::invalid("Pipe input exceeds 64 KiB"));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let mut input = tokio::time::timeout_at(deadline, t.stdin.lock())
            .await
            .map_err(|_| {
                Failure::new(
                    Code::Io,
                    "Pipe input timed out waiting for stdin lock",
                    "Inspect output before sending more input; a previous write may still be draining.",
                )
            })?;
        let stdin = input.as_mut().ok_or_else(|| {
            Failure::new(
                Code::InvalidState,
                "Pipe stdin is not available",
                "Use keep_stdin when submitting Shell and wait for process startup; read task state before retrying input.",
            )
        })?;
        if !text.is_empty() {
            write_stdin_with_deadline(stdin, text.as_bytes(), deadline).await?;
        }
        if eof {
            input.take();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn poll(
        &self,
        t: &Task,
        wait: u64,
        out: Option<u64>,
        err: Option<u64>,
        limit: usize,
        tail: bool,
        encoding: OutputEncoding,
    ) -> Result<PollReport> {
        self.poll_cancellable(t, wait, out, err, limit, tail, encoding, None)
            .await
    }

    async fn wait_for_poll_ready(
        t: &Task,
        watch_out: Option<u64>,
        watch_err: Option<u64>,
        wait: u64,
        ct: Option<&CancellationToken>,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
        loop {
            let notified = t.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let done = lock_or_recover(&t.record).phase.is_terminal();
            let ready = {
                let s = lock_or_recover(&t.streams);
                watch_out.is_some_and(|w| s[0].is_some_and(|st| st.stored > w))
                    || watch_err.is_some_and(|w| s[1].is_some_and(|st| st.stored > w))
            };
            if done
                || ready
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                break;
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => break,
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn poll_cancellable(
        &self,
        t: &Task,
        wait: u64,
        out: Option<u64>,
        err: Option<u64>,
        limit: usize,
        tail: bool,
        encoding: OutputEncoding,
        ct: Option<&CancellationToken>,
    ) -> Result<PollReport> {
        let (id, tool) = {
            let r = lock_or_recover(&t.record);
            (r.task_id, r.tool)
        };
        if tool != Kind::Shell {
            return Err(Failure::invalid(
                "stdout/stderr polling options only apply to Shell tasks; omit them when calling Tasks({ task_id }) for file mutation outcomes",
            ));
        }
        let paths = self.logs(id);
        let (watch_out, watch_err) = match (out, err) {
            (Some(o), Some(e)) => (Some(o), Some(e)),
            (Some(o), None) => (Some(o), None),
            (None, Some(e)) => (None, Some(e)),
            (None, None) if tail => {
                let s = lock_or_recover(&t.streams);
                (
                    Some(s[0].map_or(0, |st| st.stored)),
                    Some(s[1].map_or(0, |st| st.stored)),
                )
            }
            (None, None) => (Some(0), Some(0)),
        };
        Self::wait_for_poll_ready(t, watch_out, watch_err, wait, ct).await;
        if ct.is_some_and(CancellationToken::is_cancelled) {
            return Err(Failure::new(
                Code::Interrupted,
                "Request cancelled by client",
                "Retry Poll if task output is still needed.",
            ));
        }
        let mut report = self.snapshot(t);
        if matches!(report.phase, Phase::Expired { .. }) {
            return Err(Failure::new(
                Code::OutputExpired,
                "Task result and logs expired",
                "The retry identity is retained and cannot execute again. Submit distinct new work only when intentional.",
            ));
        }
        // Poll returns each output page once, without repeating the stored preview as well.
        if let Some(c) = report.phase.command_mut() {
            c.stdout.clear();
            c.stderr.clear();
            c.stdout_tail = None;
            c.stderr_tail = None;
        }
        let running = !report.phase.is_terminal();
        let streams = *lock_or_recover(&t.streams);
        // Page reads touch the log files; keep blocking I/O off the async runtime.
        let pages = tokio::task::spawn_blocking(move || {
            Ok::<_, Failure>(OutputPages {
                stdout: page(&paths.0, out, limit, tail, streams[0], encoding, running)?,
                stderr: page(&paths.1, err, limit, tail, streams[1], encoding, running)?,
            })
        })
        .await
        .map_err(|e| {
            Failure::new(
                Code::Internal,
                e.to_string(),
                "Inspect task state before repeating mutating work.",
            )
        })??;
        Ok(PollReport {
            task: report,
            output: pages,
        })
    }
}
