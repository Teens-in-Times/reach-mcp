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

/// Open `path` for reading as a regular file without blocking on Unix FIFOs or Windows pipes.
///
/// When `reject_symlinks` is `true`, refuses symlinks / Windows reparse points and verifies
/// post-open identity (`dev`/`ino` on Unix, reparse attribute on Windows).
/// When `reject_symlinks` is `false`, symlinks are permitted (e.g. certbot `live/` links or
/// symlinked configs/keys) while still using `O_NONBLOCK` on Unix before `fstat` so a FIFO
/// target never blocks indefinitely inside `open(2)`.
pub(crate) fn open_regular_file_read(
    path: &Path,
    reject_symlinks: bool,
    label: &str,
) -> Result<(File, fs::Metadata)> {
    let pre_meta = if reject_symlinks {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat {label} '{}'", path.display()))?;
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "{label} '{}' must be a regular file",
            path.display()
        );
        Some(meta)
    } else {
        #[cfg(unix)]
        if UNIX_O_NONBLOCK == 0 {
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

    let mut opts = OpenOptions::new();
    opts.read(true);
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
