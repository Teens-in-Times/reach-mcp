//! Unix owner-only file, directory, append, temp, and lock helpers.
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

const UNIX_OPEN_FLAGS: (i32, i32, i32) = {
    // (O_NONBLOCK, O_NOFOLLOW, ELOOP)
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        (0x800, 0x8000, 40)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        (0x800, 0x20000, 40)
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
        (0x4, 0x100, 62)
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
        (0, 0, -1)
    }
};

const UNIX_O_NONBLOCK: i32 = UNIX_OPEN_FLAGS.0;
const UNIX_O_NOFOLLOW: i32 = UNIX_OPEN_FLAGS.1;

const UNIX_O_DIRECTORY: i32 = {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x10000
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        0x100000
    }
    #[cfg(target_os = "freebsd")]
    {
        0x20000
    }
    #[cfg(target_os = "openbsd")]
    {
        0x20000
    }
    #[cfg(target_os = "netbsd")]
    {
        0x200000
    }
    #[cfg(target_os = "dragonfly")]
    {
        0x08000000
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

fn is_unix_eloop(err: &io::Error) -> bool {
    err.raw_os_error() == Some(UNIX_OPEN_FLAGS.2)
}

fn map_unix_open_err(err: io::Error) -> io::Error {
    if is_unix_eloop(&err) {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to follow symbolic link",
        )
    } else {
        err
    }
}

fn verify_unix_regular_file(file: &fs::File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Target path is not a regular file",
        ));
    }
    Ok(())
}

pub(super) fn ensure_private_dir_unix(path: &Path) -> io::Result<()> {
    if !path.as_os_str().is_empty() {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private directory path must be a non-symlink directory",
        ));
    }
    use std::os::unix::fs::MetadataExt as _;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    let flags = UNIX_O_DIRECTORY | UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
    if flags != 0 {
        opts.custom_flags(flags);
    }
    let dir_file = opts.open(path).map_err(map_unix_open_err)?;
    let fmeta = dir_file.metadata()?;
    if !fmeta.is_dir() || fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private directory changed during open (possible symlink swap)",
        ));
    }
    dir_file.set_permissions(fs::Permissions::from_mode(0o700))
}

pub(super) fn create_owner_only_file_unix(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub(super) fn open_append_private_file_unix(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true).mode(0o600);
    let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
    if flags != 0 {
        opts.custom_flags(flags);
    }
    let file = opts.open(path).map_err(map_unix_open_err)?;
    verify_unix_regular_file(&file)?;
    Ok(file)
}

pub(super) fn create_owner_only_temp_file_unix(
    parent: &Path,
) -> io::Result<tempfile::NamedTempFile> {
    tempfile::Builder::new().make_in(parent, |path| {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    })
}

pub(super) fn open_lock_file_unix(lock_path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600);
    let flags = UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK;
    if flags != 0 {
        opts.custom_flags(flags);
    }
    let f = opts.open(lock_path).map_err(map_unix_open_err)?;
    verify_unix_regular_file(&f)?;
    Ok(f)
}
