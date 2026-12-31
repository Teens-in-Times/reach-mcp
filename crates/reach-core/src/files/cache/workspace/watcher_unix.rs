// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Non-Windows `(size, mtime_ns, dev/ino)` + `disk_matches` metadata revalidation fallback.
#![cfg(not(windows))]

use super::{
    WorkspaceInner,
    clock_lru::{FileMetaStamp, FileUniqueId},
};
use std::{
    fs::{self, File, Metadata},
    path::{Path, PathBuf},
    sync::Arc,
};

/// `(dev, ino)` uniquely identifying a directory on POSIX filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirectoryId(pub u64, pub u128);

#[cfg(unix)]
fn extract_meta_stamp_and_links(meta: &Metadata) -> Option<(FileMetaStamp, u32)> {
    use std::os::unix::fs::MetadataExt;
    if !meta.file_type().is_file() {
        return None;
    }
    let secs = u128::try_from(meta.mtime().max(0)).unwrap_or(0);
    let nsecs = u128::try_from(meta.mtime_nsec().max(0)).unwrap_or(0);
    let mtime_ns = secs.saturating_mul(1_000_000_000).saturating_add(nsecs);
    let file_id = FileUniqueId::new(meta.dev(), u128::from(meta.ino()));
    let links = u32::try_from(meta.nlink()).unwrap_or(u32::MAX);
    Some((
        FileMetaStamp {
            size: meta.len(),
            mtime_ns,
            file_id,
        },
        links,
    ))
}

#[cfg(not(unix))]
fn extract_meta_stamp_and_links(meta: &Metadata) -> Option<(FileMetaStamp, u32)> {
    if !meta.file_type().is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some((
        FileMetaStamp {
            size: meta.len(),
            mtime_ns,
            file_id: FileUniqueId::NONE,
        },
        1,
    ))
}

/// Probe the live `DirectoryId` of `path` without following symlinks (`symlink_metadata`).
pub fn query_directory_id(path: &Path) -> Option<DirectoryId> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(DirectoryId(meta.dev(), u128::from(meta.ino())))
    }
    #[cfg(not(unix))]
    {
        Some(DirectoryId(0, 0))
    }
}

/// Return hard-link count for an open `File` (`2` on error so ambiguous files are not cached).
pub(crate) fn file_link_count(file: &File) -> u32 {
    let Ok(meta) = file.metadata() else {
        return 2;
    };
    extract_meta_stamp_and_links(&meta).map_or(2, |(_, links)| links)
}

/// Extract `(FileMetaStamp, nlink)` from an already-open `File` handle.
pub(crate) fn stamp_and_links_from_file(file: &File) -> Option<(FileMetaStamp, u32)> {
    let meta = file.metadata().ok()?;
    extract_meta_stamp_and_links(&meta)
}

/// Extract `(FileMetaStamp, nlink)` from `path` via `symlink_metadata` (never following leaf symlinks).
pub(crate) fn stamp_and_links_from_path(path: &Path) -> Option<(FileMetaStamp, u32)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    extract_meta_stamp_and_links(&meta)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnixDirStamp {
    dev: u64,
    ino: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl UnixDirStamp {
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_ns,
                ctime_ns,
            })
        }
        #[cfg(not(unix))]
        {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as i128);
            Some(Self {
                dev: 0,
                ino: 0,
                mtime_ns,
                ctime_ns: mtime_ns,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnixFileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl UnixFileStamp {
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
            let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                mtime_ns,
                ctime_ns,
            })
        }
        #[cfg(not(unix))]
        {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as i128);
            Some(Self {
                dev: 0,
                ino: 0,
                len: meta.len(),
                mtime_ns,
                ctime_ns: mtime_ns,
            })
        }
    }
}

/// Directory & internal ignore-file metadata snapshot verifying tree structural freshness on Unix.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnixTreeSnapshot {
    pub(crate) dirs: Vec<(PathBuf, UnixDirStamp)>,
    pub(crate) ignore_files: Vec<(PathBuf, UnixFileStamp)>,
}

impl UnixTreeSnapshot {
    pub(crate) fn is_fresh(&self) -> bool {
        for (dir, expected) in &self.dirs {
            if UnixDirStamp::from_path(dir).as_ref() != Some(expected) {
                return false;
            }
        }
        for (ig, expected) in &self.ignore_files {
            if UnixFileStamp::from_path(ig).as_ref() != Some(expected) {
                return false;
            }
        }
        true
    }
}

/// Isomorphic non-Windows `DirWatcher` stub keeping cross-platform signatures uniform.
pub struct DirWatcher {
    dir_id: DirectoryId,
}

impl DirWatcher {
    #[inline]
    pub fn id(&self) -> u64 {
        0
    }

    #[inline]
    pub fn directory_id(&self) -> DirectoryId {
        self.dir_id
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        false
    }

    #[inline]
    pub fn reset_epoch(&self) -> u64 {
        0
    }

    #[inline]
    pub fn tree_epoch(&self) -> u64 {
        0
    }

    #[inline]
    pub fn snapshot_epochs(&self) -> (u64, u64) {
        (0, 0)
    }

    #[inline]
    pub fn is_unchanged(&self, _pre_reset: u64, _pre_mut: u64) -> bool {
        false
    }

    #[inline]
    pub fn matches_root(&self, root: &Path) -> bool {
        query_directory_id(root) == Some(self.dir_id)
    }

    #[inline]
    pub fn current(&self) -> bool {
        false
    }

    #[inline]
    pub(crate) fn current_after_root_verified(&self) -> bool {
        false
    }

    #[inline]
    pub fn stop_and_join(&self, _timeout_ms: u32) {}
}

#[derive(Default)]
pub(crate) struct WatcherRegistry {
    _priv: (),
}

impl WatcherRegistry {
    #[inline]
    pub(crate) fn is_case_sensitive(&self, _path: &Path) -> bool {
        !cfg!(target_os = "macos")
    }

    #[inline]
    pub(crate) fn is_case_sensitive_dir(&self, _dir_path: &Path) -> bool {
        !cfg!(target_os = "macos")
    }

    #[inline]
    pub(crate) fn is_case_sensitive_file(&self, _file_path: &Path) -> bool {
        !cfg!(target_os = "macos")
    }

    #[inline]
    pub(crate) fn clear_case_cache(&self) {}

    #[inline]
    pub(crate) fn bump_covering_epochs(&self, _path_key: &str, _structural: bool) {}

    #[inline]
    pub(crate) fn find_covering(&self, _path_key: &str) -> Option<Arc<DirWatcher>> {
        None
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn find_by_id(&self, _id: u64) -> Option<Arc<DirWatcher>> {
        None
    }

    #[inline]
    pub(crate) fn ensure_watched(
        &self,
        _canon_root: &Path,
        _case_sensitive: bool,
        _cache: &Arc<WorkspaceInner>,
    ) -> Option<Arc<DirWatcher>> {
        None
    }

    #[inline]
    pub(crate) fn watched_count(&self) -> usize {
        0
    }

    #[inline]
    pub(crate) fn shutdown_all(&self) {}
}
