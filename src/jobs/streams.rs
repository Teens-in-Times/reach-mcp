//! Task stdin pipe management, streaming SHA-256 hashing, and log file helpers.
use super::registry::Jobs;
use crate::error::{Code, Failure, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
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
}
