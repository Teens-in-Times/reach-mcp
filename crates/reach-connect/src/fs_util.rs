//! Safe regular-file open helpers and cross-Unix `O_NOFOLLOW` / `O_NONBLOCK` flags.

use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    path::Path,
};

#[cfg(unix)]
pub(crate) const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x0000_8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x0002_0000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

#[cfg(unix)]
pub(crate) const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0x0800
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

#[cfg(windows)]
pub(crate) const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
pub(crate) const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
pub(crate) fn verify_windows_disk_handle(file: &File, path: &Path, label: &str) -> Result<()> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
    let file_type = unsafe { GetFileType(file.as_raw_handle() as _) };
    ensure!(
        file_type == FILE_TYPE_DISK,
        "{label} '{}' is not a regular disk file",
        path.display()
    );
    Ok(())
}

/// Open `path` with caller-supplied `opts`, enforcing regular-file checks without blocking on
/// Unix FIFOs or Windows pipes.
///
/// When `reject_symlinks` is `true`, refuses symlinks / Windows reparse points and verifies
/// post-open identity (`dev`/`ino` on Unix, reparse attribute on Windows).
/// When `allow_create` is `true` and `symlink_metadata` returns `NotFound`, proceeds to create
/// the file and still verifies the opened handle afterwards.
pub fn open_regular_file_checked(
    path: &Path,
    opts: &mut OpenOptions,
    reject_symlinks: bool,
    allow_create: bool,
    label: &str,
) -> Result<(File, fs::Metadata)> {
    let pre_meta = if reject_symlinks {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "{label} '{}' must be a regular file",
                    path.display()
                );
                Some(meta)
            }
            Err(err) if allow_create && err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to stat {label} '{}'", path.display()));
            }
        }
    } else {
        #[cfg(unix)]
        if UNIX_O_NONBLOCK == 0 && !allow_create {
            let meta = fs::metadata(path)
                .with_context(|| format!("failed to stat {label} '{}'", path.display()))?;
            ensure!(
                meta.is_file(),
                "{label} '{}' is not a regular file",
                path.display()
            );
        }
        None
    };

    #[cfg(windows)]
    if reject_symlinks {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = UNIX_O_NONBLOCK | if reject_symlinks { UNIX_O_NOFOLLOW } else { 0 };
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }

    let file = opts
        .open(path)
        .with_context(|| format!("failed to open {label} '{}'", path.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("failed to stat opened {label} '{}'", path.display()))?;

    #[cfg(windows)]
    {
        if reject_symlinks {
            use std::os::windows::fs::MetadataExt as _;
            ensure!(
                (fmeta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "{label} '{}' changed into a reparse point during open",
                path.display()
            );
        }
        verify_windows_disk_handle(&file, path, label)?;
    }

    ensure!(
        fmeta.is_file(),
        "{label} '{}' is not a regular file",
        path.display()
    );

    #[cfg(unix)]
    if let Some(prev) = pre_meta.as_ref() {
        use std::os::unix::fs::MetadataExt as _;
        ensure!(
            fmeta.dev() == prev.dev() && fmeta.ino() == prev.ino(),
            "{label} '{}' changed during open (possible symlink swap)",
            path.display()
        );
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    Ok((file, fmeta))
}

/// Open `path` for reading as a regular file without blocking on Unix FIFOs or Windows pipes.
pub fn open_regular_file_read(
    path: &Path,
    reject_symlinks: bool,
    label: &str,
) -> Result<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    open_regular_file_checked(path, &mut opts, reject_symlinks, false, label)
}

/// Read up to `max_bytes` from a verified regular file.
pub fn read_regular_file_bounded(
    path: &Path,
    reject_symlinks: bool,
    max_bytes: u64,
    label: &str,
) -> Result<(Vec<u8>, fs::Metadata)> {
    use std::io::Read as _;
    let (file, meta) = open_regular_file_read(path, reject_symlinks, label)?;
    ensure!(
        meta.len() <= max_bytes,
        "{label} '{}' exceeds {max_bytes}-byte safety limit",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {label} '{}'", path.display()))?;
    ensure!(
        (bytes.len() as u64) <= max_bytes,
        "{label} '{}' grew beyond {max_bytes}-byte safety limit during read",
        path.display()
    );
    Ok((bytes, meta))
}

/// Rename `src` to `dst`, retrying transient sharing/permission conflicts on Windows only.
pub fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut attempt = 0u8;
        loop {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err) if attempt < 3 => {
                    let kind = err.kind();
                    if kind == std::io::ErrorKind::PermissionDenied
                        || kind == std::io::ErrorKind::AlreadyExists
                        || matches!(err.raw_os_error(), Some(5 | 32 | 33))
                    {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

static ATOMIC_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// If `path` exists as a reload trigger file (e.g. `connect.reload.req` or `relay.reload.req`),
/// remove it and return `true`. Uses a lightweight `symlink_metadata` existence pre-check so
/// absent-file polls skip delete-intent open syscalls.
pub fn consume_reload_request_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok() && fs::remove_file(path).is_ok()
}

/// Atomically write `data` to `path` via a unique same-directory temp file + `sync_all` + rename.
/// On Unix, sets `0o600` when `private` is `true`, else `0o644`.
pub fn write_file_atomic(path: &Path, data: &[u8], private: bool) -> Result<()> {
    use std::{io::Write as _, sync::atomic::Ordering};
    #[cfg(not(unix))]
    let _ = private;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| "file".into());
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    let mut created = None;
    let mut last_err = None;
    for _ in 0..8u8 {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher as _, Hasher as _};
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = RandomState::new().build_hasher().finish();
        let candidate = parent.join(format!(
            ".{file_name}.{}.{seq}.{nonce:016x}.tmp",
            std::process::id()
        ));
        match opts.open(&candidate) {
            Ok(f) => {
                created = Some((candidate, f));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create temp file '{}'", candidate.display())
                });
            }
        }
    }
    let Some((tmp_path, mut file)) = created else {
        return Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow::anyhow!("temp file collision")))
        .with_context(|| {
            format!(
                "failed to create unique temp file in '{}'",
                parent.display()
            )
        });
    };

    let write_res = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp_path, path)
            .with_context(|| format!("failed to atomically replace '{}'", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "reach-connect-fs-util-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn open_regular_file_checked_creates_in_fresh_dir() {
        let dir = temp_dir("fresh-create");
        let path = dir.join("fresh.lock");
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        let (file, meta) =
            open_regular_file_checked(&path, &mut opts, true, true, "lock file").unwrap();
        assert!(meta.is_file());
        drop(file);
        assert!(path.is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_file_checked_rejects_symlink_and_fifo() {
        use std::process::Command;
        let dir = temp_dir("unix-reject");
        let target = dir.join("target.txt");
        fs::write(&target, b"ok").unwrap();
        let sym = dir.join("sym.txt");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        assert!(open_regular_file_checked(&sym, &mut opts, true, true, "sym").is_err());

        let fifo = dir.join("pipe.fifo");
        if Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            let mut opts2 = OpenOptions::new();
            opts2.read(true);
            assert!(open_regular_file_checked(&fifo, &mut opts2, true, false, "fifo").is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_with_retry_returns_not_found_immediately_on_unix() {
        let dir = temp_dir("rename-nf");
        let missing = dir.join("does-not-exist");
        let dst = dir.join("dst");
        #[cfg(not(windows))]
        let start = std::time::Instant::now();
        let err = rename_with_retry(&missing, &dst).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        #[cfg(not(windows))]
        assert!(
            start.elapsed() < std::time::Duration::from_millis(20),
            "non-Windows rename_with_retry must not sleep"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_file_atomic_handles_concurrent_writers_cleanly() {
        let dir = temp_dir("concurrent-atomic");
        let target = std::sync::Arc::new(dir.join("shared.json"));
        let mut handles = Vec::new();
        for t in 0..8usize {
            let p = std::sync::Arc::clone(&target);
            handles.push(std::thread::spawn(move || {
                for i in 0..25usize {
                    let payload = format!(r#"{{"thread":{t},"iter":{i}}}"#);
                    write_file_atomic(&p, payload.as_bytes(), true).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let final_raw = fs::read_to_string(&*target).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&final_raw).unwrap();
        assert!(parsed.get("thread").is_some() && parsed.get("iter").is_some());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}
