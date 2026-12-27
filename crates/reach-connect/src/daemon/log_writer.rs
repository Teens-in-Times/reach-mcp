//! In-process size-based rotating append-only log writer (`connect.log` + `connect.log.1`).
//! Rejects symlinks and rotates at runtime when the active log reaches `max_bytes`.

use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

pub const DEFAULT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

#[cfg(unix)]
use crate::fs_util::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

pub(crate) fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        for attempt in 0..4u8 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err) if attempt < 3 => {
                    let kind = err.kind();
                    if kind == io::ErrorKind::PermissionDenied
                        || kind == io::ErrorKind::AlreadyExists
                        || matches!(err.raw_os_error(), Some(32 | 33))
                    {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
        fs::rename(src, dst)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn backup_log_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".1");
    PathBuf::from(backup)
}

/// Rotate `path` -> `path.1` when `>= max_bytes`, then open in append mode (`0600` on Unix).
/// Never truncates existing crash logs on startup and refuses symlinks.
pub fn open_rotating_log_append(path: &Path, max_bytes: u64) -> Result<File> {
    #[cfg(unix)]
    let mut pre_meta = None;
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to follow symlink for log '{}'",
            path.display()
        );
        let mut rotated = false;
        if meta.is_file() && meta.len() >= max_bytes {
            let backup_path = backup_log_path(path);
            let _ = fs::remove_file(&backup_path);
            if rename_with_retry(path, &backup_path).is_ok() {
                rotated = true;
            }
        }
        #[cfg(unix)]
        {
            if !rotated {
                pre_meta = Some(meta);
            }
        }
        #[cfg(not(unix))]
        let _ = rotated;
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create log directory '{}'", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed to open rotating log '{}'", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let fmeta = file
            .metadata()
            .with_context(|| format!("failed to stat rotating log '{}'", path.display()))?;
        ensure!(
            fmeta.is_file(),
            "rotating log '{}' is not a regular file",
            path.display()
        );
        if let Some(prev) = pre_meta.as_ref() {
            ensure!(
                fmeta.dev() == prev.dev() && fmeta.ino() == prev.ino(),
                "rotating log '{}' changed during open (possible symlink swap)",
                path.display()
            );
        }
    }
    Ok(file)
}

/// In-process rotating log writer that tracks written bytes and rotates `path` -> `path.1`
/// at runtime when the next write would exceed `max_bytes`.
pub struct RotatingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    file: File,
    len: u64,
}

impl RotatingLogWriter {
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64) -> Result<Self> {
        let path = path.into();
        let file = open_rotating_log_append(&path, max_bytes)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            file,
            len,
        })
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let needs_nl = !line.ends_with('\n');
        let needed = (line.len() as u64).saturating_add(u64::from(needs_nl));
        if self.should_rotate(needed) {
            self.rotate()?;
        }
        self.file.write_all(line.as_bytes())?;
        if needs_nl {
            self.file.write_all(b"\n")?;
        }
        self.len = self.len.saturating_add(needed);
        Ok(())
    }

    fn should_rotate(&self, incoming: u64) -> bool {
        self.max_bytes > 0 && self.len > 0 && self.len.saturating_add(incoming) > self.max_bytes
    }

    fn rotate(&mut self) -> io::Result<()> {
        let _ = self.file.flush();
        let backup_path = backup_log_path(&self.path);
        match fs::remove_file(&backup_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        match rename_with_retry(&self.path, &backup_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let next =
            open_rotating_log_append(&self.path, self.max_bytes).map_err(io::Error::other)?;
        self.file = next;
        self.len = 0;
        Ok(())
    }
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.should_rotate(buf.len() as u64) {
            self.rotate()?;
        }
        let written = self.file.write(buf)?;
        self.len = self.len.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Best-effort helper to append an internal daemon event line using `RotatingLogWriter`.
pub fn append_daemon_log_line(log_path: &Path, line: &str) {
    if let Ok(mut writer) = RotatingLogWriter::open(log_path, DEFAULT_LOG_MAX_BYTES) {
        let _ = writer.write_line(line);
        let _ = writer.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static LOG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = LOG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-log-writer-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rotating_log_appends_without_truncating_and_rotates() {
        let dir = temp_dir("append-rot");
        let log = dir.join("connect.log");
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "line-one").unwrap();
        }
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "line-two").unwrap();
        }
        let body = fs::read_to_string(&log).unwrap();
        assert!(body.contains("line-one") && body.contains("line-two"));

        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "{}", "x".repeat(80)).unwrap();
        }
        {
            let mut f = open_rotating_log_append(&log, 64).unwrap();
            writeln!(f, "after-rotate").unwrap();
        }
        assert!(backup_log_path(&log).is_file());
        let rotated = fs::read_to_string(&log).unwrap();
        assert!(rotated.contains("after-rotate") && !rotated.contains("line-one"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_log_writer_rotates_in_process_at_runtime() {
        let dir = temp_dir("in-proc-rot");
        let log = dir.join("connect.log");
        let mut writer = RotatingLogWriter::open(&log, 40).unwrap();
        writer.write_line("first-entry-1234567890").unwrap();
        writer.write_line("second-entry-abcdefghij").unwrap();
        writer.write_line("third-entry").unwrap();
        writer.flush().unwrap();

        let backup = fs::read_to_string(backup_log_path(&log)).unwrap();
        let active = fs::read_to_string(&log).unwrap();
        assert!(
            backup.contains("first-entry-1234567890"),
            "backup should hold rotated content: {backup}"
        );
        assert!(
            active.contains("third-entry") && !active.contains("first-entry"),
            "active log should contain only post-rotation content: {active}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_rotating_log_rejects_symlink() {
        let dir = temp_dir("symlink");
        let target = dir.join("real.log");
        fs::write(&target, "secret").unwrap();
        let link = dir.join("connect.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(open_rotating_log_append(&link, 1024).is_err());
        assert!(RotatingLogWriter::open(&link, 1024).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
