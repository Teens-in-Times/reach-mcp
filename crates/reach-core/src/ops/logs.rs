//! Size-based rotating append-only logs and bounded tail reader.
use crate::auth::{acquire_file_lock_with_timeout, open_append_private_file};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};

/// Default rotation threshold: 5 MiB per generation (`.log` + `.log.1`).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const LOG_ROTATION_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const TAIL_ROTATION_RETRIES: usize = 2;

/// Return `<path>.1` (e.g. `core.log` -> `core.log.1`, `audit.jsonl` -> `audit.jsonl.1`).
pub fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".1");
    PathBuf::from(os)
}

#[cfg(unix)]
pub fn is_eloop(err: &std::io::Error) -> bool {
    crate::util::is_eloop(err)
}

#[cfg(unix)]
pub fn unix_nofollow_nonblock_flags() -> i32 {
    crate::util::O_NOFOLLOW | crate::util::O_NONBLOCK
}

fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        for attempt in 0..8u64 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                    ) && attempt < 7 =>
                {
                    std::thread::sleep(Duration::from_millis(50 * (attempt + 1)));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fs::rename(src, dst)
}

/// Rotate `path` -> `path.1` when `path.len() >= max_bytes`, then open `path` with `append(true)`.
///
/// Never truncates an existing log on startup so crash logs survive daemon restarts.
pub fn open_rotating_log_append(path: &Path, max_bytes: u64) -> Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create log directory {}", parent.display()))?;
    }
    if max_bytes > 0
        && let Ok(meta) = fs::symlink_metadata(path)
    {
        ensure!(
            !meta.file_type().is_symlink(),
            "Refusing to open symlinked log file {}",
            path.display()
        );
        if meta.is_file() && meta.len() >= max_bytes {
            let _lock = acquire_file_lock_with_timeout(
                path,
                LOG_ROTATION_LOCK_TIMEOUT,
                "Log rotation lock is busy",
            )?;
            if let Ok(cur_meta) = fs::symlink_metadata(path) {
                ensure!(
                    !cur_meta.file_type().is_symlink(),
                    "Refusing to open symlinked log file {}",
                    path.display()
                );
                if cur_meta.is_file() && cur_meta.len() >= max_bytes {
                    let rotated = rotated_log_path(path);
                    let mut backup_os = OsString::from(rotated.as_os_str());
                    backup_os.push(".bak");
                    let backup = PathBuf::from(backup_os);
                    let had_backup = if fs::symlink_metadata(&rotated).is_ok() {
                        let _ = fs::remove_file(&backup);
                        rename_with_retry(&rotated, &backup).is_ok()
                    } else {
                        false
                    };
                    if let Err(e) = rename_with_retry(path, &rotated) {
                        if had_backup {
                            let _ = rename_with_retry(&backup, &rotated);
                        }
                        return Err(e).with_context(|| {
                            format!(
                                "Failed to rotate {} to {}",
                                path.display(),
                                rotated.display()
                            )
                        });
                    }
                    if had_backup {
                        let _ = fs::remove_file(&backup);
                    }
                }
            }
        }
    }
    open_append_private_file(path)
        .with_context(|| format!("Failed to open log file {}", path.display()))
}

#[derive(Debug)]
enum OpenLogOutcome {
    File(File),
    NotFound,
    #[cfg(unix)]
    Changed,
}

fn open_regular_log_no_symlink(path: &Path, lstat: &fs::Metadata) -> Result<OpenLogOutcome> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_ALL);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(OpenLogOutcome::NotFound),
        #[cfg(unix)]
        Err(e) if is_eloop(&e) => {
            anyhow::bail!("Refusing to read symlinked log file {}", path.display());
        }
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to open log file {}", path.display()));
        }
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        ensure!(
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0,
            "Failed to inspect log file handle {}",
            path.display()
        );
        ensure!(
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "Refusing to read reparse point log file {}",
            path.display()
        );
        ensure!(
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0,
            "Refusing to read non-regular log file {}",
            path.display()
        );
    }
    let fmeta = file.metadata()?;
    ensure!(
        !fmeta.file_type().is_symlink() && fmeta.is_file(),
        "Refusing to read non-regular log file {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lstat.dev() || fmeta.ino() != lstat.ino() {
            return Ok(OpenLogOutcome::Changed);
        }
    }
    #[cfg(not(unix))]
    let _ = lstat;
    Ok(OpenLogOutcome::File(file))
}

/// Read up to the last `max_lines` lines from the trailing `max_bytes` of `path`,
/// optionally filtering by a case-insensitive substring.
pub fn tail_log_file(
    path: &Path,
    max_lines: usize,
    max_bytes: usize,
    filter: Option<&str>,
) -> Result<Vec<String>> {
    if max_lines == 0 || max_bytes == 0 {
        return Ok(Vec::new());
    }
    let mut file = None;
    for attempt in 0..=TAIL_ROTATION_RETRIES {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "Refusing to read non-regular log file {}",
            path.display()
        );
        match open_regular_log_no_symlink(path, &meta)? {
            OpenLogOutcome::File(f) => {
                file = Some(f);
                break;
            }
            OpenLogOutcome::NotFound if attempt < TAIL_ROTATION_RETRIES => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            #[cfg(unix)]
            OpenLogOutcome::Changed if attempt < TAIL_ROTATION_RETRIES => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            OpenLogOutcome::NotFound => return Ok(Vec::new()),
            #[cfg(unix)]
            OpenLogOutcome::Changed => return Ok(Vec::new()),
        }
    }
    let Some(mut file) = file else {
        return Ok(Vec::new());
    };
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    let start = len.saturating_sub(max_bytes as u64);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.take(max_bytes as u64).read_to_end(&mut buf)?;

    // When we sought into the middle of the file, drop the leading partial line.
    // For single-line files larger than max_bytes (no '\n'), align past UTF-8 continuation bytes.
    let slice = if start > 0 {
        match buf.iter().position(|&b| b == b'\n') {
            Some(idx) => &buf[idx + 1..],
            None => {
                let mut offset = 0;
                while offset < buf.len() && (buf[offset] & 0b1100_0000) == 0b1000_0000 {
                    offset += 1;
                }
                &buf[offset..]
            }
        }
    } else {
        &buf[..]
    };

    let text = String::from_utf8_lossy(slice);
    let needle = filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_owned())
        .filter(|l| {
            needle
                .as_ref()
                .is_none_or(|n| l.to_ascii_lowercase().contains(n))
        })
        .collect();
    if lines.len() > max_lines {
        let drop_count = lines.len() - max_lines;
        lines.drain(..drop_count);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn open_rotating_log_appends_without_truncating_and_rotates_at_threshold() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("state").join("core.log");

        // First open & write.
        {
            let mut f = open_rotating_log_append(&log_path, 32).expect("open 1");
            writeln!(f, "line-one").expect("write 1");
        }
        // Second open below threshold must append (NOT truncate).
        {
            let mut f = open_rotating_log_append(&log_path, 32).expect("open 2");
            writeln!(f, "line-two-makes-it-longer-than-32-bytes").expect("write 2");
        }
        let content = fs::read_to_string(&log_path).expect("read");
        assert!(content.contains("line-one"));
        assert!(content.contains("line-two-makes-it-longer-than-32-bytes"));
        assert!(!rotated_log_path(&log_path).exists());

        // Third open >= threshold must rotate to core.log.1 and start fresh core.log.
        {
            let mut f = open_rotating_log_append(&log_path, 32).expect("open 3");
            writeln!(f, "line-three").expect("write 3");
        }
        let rotated = fs::read_to_string(rotated_log_path(&log_path)).expect("read .1");
        assert!(rotated.contains("line-one"));
        assert!(rotated.contains("line-two"));
        let active = fs::read_to_string(&log_path).expect("read active");
        assert_eq!(active.trim(), "line-three");
    }

    #[test]
    fn tail_log_file_respects_max_lines_max_bytes_and_filter() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("core.log");
        assert!(
            tail_log_file(&log_path, 10, 4096, None)
                .expect("missing")
                .is_empty()
        );

        let mut body = String::new();
        for i in 1..=20 {
            if i % 2 == 0 {
                body.push_str(&format!("INFO line {i}\n"));
            } else {
                body.push_str(&format!("ERROR line {i}\n"));
            }
        }
        fs::write(&log_path, &body).expect("write");

        let last3 = tail_log_file(&log_path, 3, 4096, None).expect("tail 3");
        assert_eq!(last3, vec!["INFO line 18", "ERROR line 19", "INFO line 20"]);

        let errs = tail_log_file(&log_path, 2, 4096, Some("error")).expect("filter");
        assert_eq!(errs, vec!["ERROR line 17", "ERROR line 19"]);

        // Bounded byte tail drops partial first line cleanly.
        let bounded = tail_log_file(&log_path, 10, 30, None).expect("bounded");
        assert!(!bounded.is_empty());
        assert_eq!(bounded.last().map(String::as_str), Some("INFO line 20"));
    }

    #[test]
    fn tail_log_file_aligns_utf8_boundary_for_huge_single_line() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = tmp.path().join("single.log");
        // Each '中' is 3 UTF-8 bytes; seeking to max_bytes=10 lands mid-character.
        let single_line = "中".repeat(50);
        fs::write(&log_path, &single_line).expect("write single line");
        let lines = tail_log_file(&log_path, 5, 10, None).expect("tail");
        assert_eq!(lines.len(), 1);
        assert!(
            !lines[0].contains('\u{FFFD}'),
            "must not emit UTF-8 replacement char on mid-char seek: {:?}",
            lines[0]
        );
    }
}
