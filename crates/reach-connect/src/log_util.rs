//! Structured sanitized logging and runtime size-based rotating log writer (`connect.log`).
//!
//! When initialized via [`init_rotating_log`], all `log_info` / `log_warn` / `log_error` calls
//! write timestamped, credential/path-sanitized lines to a `Mutex<RotatingLogWriter>` that
//! rotates `connect.log -> connect.log.1` live at runtime without restarting the daemon.
//! Before initialization (foreground CLI usage), lines are written cleanly to `stderr`.

use crate::{
    fs_util::{open_regular_file_checked, rename_with_retry},
    sanitize::sanitize_tunnel_error,
    sync_util::lock_or_recover,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use time::OffsetDateTime;

/// Default maximum active log file size before runtime rotation (`5 MiB`).
pub const DEFAULT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

fn backup_log_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".1");
    PathBuf::from(backup)
}

/// Rotate `path` -> `path.1` when `>= max_bytes`, then open in append mode (`0600` on Unix).
/// Never truncates existing crash logs on startup and refuses symlinks.
pub fn open_rotating_log_append(path: &Path, max_bytes: u64) -> Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            !meta.file_type().is_symlink(),
            "refusing to follow symlink for log '{}'",
            path.display()
        );
        if meta.is_file() && meta.len() >= max_bytes {
            let backup_path = backup_log_path(path);
            #[cfg(windows)]
            {
                let _ = fs::remove_file(&backup_path);
            }
            let _ = rename_with_retry(path, &backup_path);
        }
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
    }
    let (file, _) = open_regular_file_checked(path, &mut opts, true, true, "rotating log")?;
    Ok(file)
}

/// In-process rotating log writer that tracks written bytes and rotates `path` -> `path.1`
/// at runtime when the next write would exceed `max_bytes`.
const ROTATE_RETRY_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);

pub struct RotatingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    file: Option<File>,
    len: u64,
    next_rotate_retry: Option<std::time::Instant>,
}

impl RotatingLogWriter {
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64) -> Result<Self> {
        let path = path.into();
        let file = open_rotating_log_append(&path, max_bytes)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            max_bytes,
            file: Some(file),
            len,
            next_rotate_retry: None,
        })
    }

    fn open_append_raw(&self) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let (file, _) =
            open_regular_file_checked(&self.path, &mut opts, true, true, "rotating log")
                .map_err(io::Error::other)?;
        Ok(file)
    }

    fn ensure_file(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let f = self.open_append_raw()?;
            self.len = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(f);
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("rotating log file unavailable"))
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let needs_nl = !line.ends_with('\n');
        let needed = (line.len() as u64).saturating_add(u64::from(needs_nl));
        if self.should_rotate(needed) {
            self.try_rotate_resilient();
        }
        let f = self.ensure_file()?;
        f.write_all(line.as_bytes())?;
        if needs_nl {
            f.write_all(b"\n")?;
        }
        self.len = self.len.saturating_add(needed);
        Ok(())
    }

    fn should_rotate(&self, incoming: u64) -> bool {
        if self.max_bytes == 0
            || self.len == 0
            || self.len.saturating_add(incoming) <= self.max_bytes
        {
            return false;
        }
        self.next_rotate_retry
            .is_none_or(|until| std::time::Instant::now() >= until)
    }

    /// Close `self.file` BEFORE renaming (preventing Windows `ERROR_SHARING_VIOLATION`) and
    /// fall back gracefully to reopening the current file if an external viewer locks `.log.1`,
    /// ensuring logging can NEVER permanently die.
    fn try_rotate_resilient(&mut self) {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
            drop(f);
        }
        let backup_path = backup_log_path(&self.path);
        #[cfg(windows)]
        let removed_ok = match fs::remove_file(&backup_path) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        #[cfg(not(windows))]
        let removed_ok = true;
        let renamed_ok = removed_ok
            && match rename_with_retry(&self.path, &backup_path) {
                Ok(()) => true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                Err(_) => false,
            };
        if let Ok(next) = self.open_append_raw() {
            self.len = if renamed_ok {
                0
            } else {
                next.metadata().map(|m| m.len()).unwrap_or(self.len)
            };
            self.file = Some(next);
        }
        self.next_rotate_retry = if renamed_ok {
            None
        } else {
            Some(std::time::Instant::now() + ROTATE_RETRY_COOLDOWN)
        };
    }
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.should_rotate(buf.len() as u64) {
            self.try_rotate_resilient();
        }
        let f = self.ensure_file()?;
        let written = f.write(buf)?;
        self.len = self.len.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            f.flush()?;
        }
        Ok(())
    }
}

static GLOBAL_LOG: OnceLock<Mutex<RotatingLogWriter>> = OnceLock::new();

/// Install the process-wide runtime rotating log writer (used by daemon / background mode).
/// Safe to call once at startup; subsequent calls are no-ops.
pub fn init_rotating_log(path: &Path, max_bytes: u64) -> Result<()> {
    if GLOBAL_LOG.get().is_some() {
        return Ok(());
    }
    let writer = RotatingLogWriter::open(path, max_bytes)?;
    let _ = GLOBAL_LOG.set(Mutex::new(writer));
    Ok(())
}

/// Format current UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ` without heavy formatting deps.
pub fn utc_timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let Ok(ts) = i64::try_from(secs) else {
        return "1970-01-01T00:00:00Z".to_owned();
    };
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(ts) else {
        return "1970-01-01T00:00:00Z".to_owned();
    };
    let month = u8::from(dt.month());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        month,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn emit(level: &str, component: &str, msg: &str) {
    let safe = sanitize_tunnel_error(msg);
    let line = format!("{} [{level}] [{component}] {safe}", utc_timestamp_now());
    if let Some(sink) = GLOBAL_LOG.get() {
        let mut guard = lock_or_recover(sink);
        let _ = guard.write_line(&line);
        let _ = guard.flush();
    } else {
        eprintln!("{line}");
    }
}

pub fn log_info(component: &str, msg: &str) {
    emit("INFO", component, msg);
}

pub fn log_warn(component: &str, msg: &str) {
    emit("WARN", component, msg);
}

pub fn log_error(component: &str, msg: &str) {
    emit("ERROR", component, msg);
}

/// Best-effort helper to append an internal daemon event line using [`RotatingLogWriter`].
pub fn append_daemon_log_line(log_path: &Path, line: &str) {
    if let Ok(mut writer) = RotatingLogWriter::open(log_path, DEFAULT_LOG_MAX_BYTES) {
        let _ = writer.write_line(line);
        let _ = writer.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_has_iso8601_shape() {
        let ts = utc_timestamp_now();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
    }

    #[test]
    fn rotating_writer_rolls_over_at_max_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("connect.log");
        let mut w = RotatingLogWriter::open(&log, 48).unwrap();
        w.write_line("line-1-aaaaaaaaaaaaaaaaaaaa").unwrap();
        w.write_line("line-2-bbbbbbbbbbbbbbbbbbbb").unwrap();
        w.write_line("line-3-cccccccc").unwrap();
        w.flush().unwrap();
        let backup = fs::read_to_string(dir.path().join("connect.log.1")).unwrap();
        let active = fs::read_to_string(&log).unwrap();
        assert!(backup.contains("line-1-aaaaaaaaaaaaaaaaaaaa"), "{backup}");
        assert!(
            active.contains("line-3-cccccccc") && !active.contains("line-1-aaaaaaaaaaaaaaaaaaaa"),
            "{active}"
        );
    }

    #[test]
    fn rotating_log_writer_rotates_in_process_at_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("connect.log");
        let mut writer = RotatingLogWriter::open(&log, 40).unwrap();
        writer.write_line("first-entry-1234567890").unwrap();
        writer.write_line("second-entry-abcdefghij").unwrap();
        writer.write_line("third-entry").unwrap();
        writer.flush().unwrap();

        let backup = fs::read_to_string(dir.path().join("connect.log.1")).unwrap();
        let active = fs::read_to_string(&log).unwrap();
        assert!(
            backup.contains("first-entry-1234567890"),
            "backup should hold rotated content: {backup}"
        );
        assert!(
            active.contains("third-entry") && !active.contains("first-entry"),
            "active log should contain only post-rotation content: {active}"
        );
    }

    #[test]
    fn rotating_log_appends_without_truncating_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("connect.log");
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
        assert!(dir.path().join("connect.log.1").is_file());
        let rotated = fs::read_to_string(&log).unwrap();
        assert!(rotated.contains("after-rotate") && !rotated.contains("line-one"));
        append_daemon_log_line(&log, "daemon-banner");
        assert!(fs::read_to_string(&log).unwrap().contains("daemon-banner"));
    }

    #[cfg(unix)]
    #[test]
    fn open_rotating_log_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.log");
        fs::write(&target, "secret").unwrap();
        let link = dir.path().join("connect.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(open_rotating_log_append(&link, 1024).is_err());
        assert!(RotatingLogWriter::open(&link, 1024).is_err());
    }
}
