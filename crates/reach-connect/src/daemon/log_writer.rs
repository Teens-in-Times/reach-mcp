//! Re-exports of the size-based rotating append-only log writer (`connect.log` + `connect.log.1`)
//! backed by `crate::log_util` plus daemon event banner helper.

pub use crate::log_util::{DEFAULT_LOG_MAX_BYTES, RotatingLogWriter, open_rotating_log_append};

use std::io::Write as _;
use std::path::Path;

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
    use std::fs;
    use std::path::PathBuf;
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
        assert!(dir.join("connect.log.1").is_file());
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

        let backup = fs::read_to_string(dir.join("connect.log.1")).unwrap();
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
