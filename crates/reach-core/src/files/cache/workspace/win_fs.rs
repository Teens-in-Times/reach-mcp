// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Win32 file/directory identity (`DirectoryId`), `FILETIME` -> Unix epoch conversion,
//! hard-link probes, and NTFS per-directory case-sensitivity checks.
#![cfg(windows)]

use super::{
    clock_lru::{FileMetaStamp, FileUniqueId},
    is_ignore_control_name,
};
use crate::util::{rwlock_read_or_recover, rwlock_write_or_recover};
use std::{
    fs::File,
    io, mem,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::RwLock,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileCaseSensitiveInfo, FileIdInfo,
        GetFileAttributesW, GetFileInformationByHandle, GetFileInformationByHandleEx,
        INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    },
};

const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x1;
pub(super) const MAX_CS_ANCESTORS: usize = 4_096;
/// 100-nanosecond intervals between Windows `FILETIME` epoch (1601-01-01) and Unix epoch (1970-01-01).
pub(super) const FILETIME_UNIX_DIFF_100NS: u128 = 116_444_736_000_000_000;

/// `(VolumeSerialNumber, 128-bit FileId)` uniquely identifying a directory on NTFS/ReFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirectoryId(pub u64, pub u128);

pub(super) fn to_wide_z(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0u16]).collect()
}

/// Convert a Win32 `FILETIME` `(dwHighDateTime, dwLowDateTime)` to Unix-epoch nanoseconds
/// matching `now_unix_ns()` in `clock_lru.rs`.
#[inline]
pub(super) fn filetime_to_unix_ns(high: u32, low: u32) -> u128 {
    let ticks_100ns = (u128::from(high) << 32) | u128::from(low);
    ticks_100ns
        .saturating_sub(FILETIME_UNIX_DIFF_100NS)
        .saturating_mul(100)
}

pub(super) fn open_dir_no_follow(
    path: &Path,
    access: u32,
    overlapped: bool,
) -> io::Result<OwnedHandle> {
    let wide = to_wide_z(path);
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    if overlapped {
        flags |= FILE_FLAG_OVERLAPPED;
    }
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as _) })
}

pub(super) fn directory_id_from_handle(h: HANDLE) -> Option<DirectoryId> {
    let mut bhfi: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut bhfi) } == 0 {
        return None;
    }
    if (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return None;
    }
    let mut id_info: FILE_ID_INFO = unsafe { mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&mut id_info as *mut FILE_ID_INFO).cast(),
            mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Some(DirectoryId(
            id_info.VolumeSerialNumber,
            u128::from_le_bytes(id_info.FileId.Identifier),
        ));
    }
    if bhfi.dwVolumeSerialNumber == 0 || (bhfi.nFileIndexHigh == 0 && bhfi.nFileIndexLow == 0) {
        return None;
    }
    let fid = (u128::from(bhfi.nFileIndexHigh) << 32) | u128::from(bhfi.nFileIndexLow);
    Some(DirectoryId(u64::from(bhfi.dwVolumeSerialNumber), fid))
}

/// Probe the live `DirectoryId` of `path` without traversing junctions/symlinks.
pub fn query_directory_id(path: &Path) -> Option<DirectoryId> {
    let h = open_dir_no_follow(path, FILE_READ_ATTRIBUTES, false).ok()?;
    directory_id_from_handle(h.as_raw_handle() as HANDLE)
}

/// Return `nNumberOfLinks` on an already-open `File` (0 extra `CreateFileW`); returns `2` on error
/// or reparse point so hard-linked/ambiguous files are conservatively excluded from content cache.
pub(crate) fn file_link_count(file: &File) -> u32 {
    let h = file.as_raw_handle() as HANDLE;
    let mut bhfi: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut bhfi) } == 0 {
        return 2;
    }
    if (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return 2;
    }
    bhfi.nNumberOfLinks
}

/// Extract `(FileMetaStamp, nNumberOfLinks)` from an already-open `File` handle.
pub(crate) fn stamp_and_links_from_file(file: &File) -> Option<(FileMetaStamp, u32)> {
    let h = file.as_raw_handle() as HANDLE;
    let mut bhfi: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut bhfi) } == 0 {
        return None;
    }
    if (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 {
        return None;
    }
    let size = (u64::from(bhfi.nFileSizeHigh) << 32) | u64::from(bhfi.nFileSizeLow);
    let mtime_ns = filetime_to_unix_ns(
        bhfi.ftLastWriteTime.dwHighDateTime,
        bhfi.ftLastWriteTime.dwLowDateTime,
    );
    let mut id_info: FILE_ID_INFO = unsafe { mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&mut id_info as *mut FILE_ID_INFO).cast(),
            mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let file_id = if ok != 0 {
        FileUniqueId::new(
            id_info.VolumeSerialNumber,
            u128::from_le_bytes(id_info.FileId.Identifier),
        )
    } else {
        let idx = (u128::from(bhfi.nFileIndexHigh) << 32) | u128::from(bhfi.nFileIndexLow);
        if bhfi.dwVolumeSerialNumber == 0 || idx == 0 {
            FileUniqueId::NONE
        } else {
            FileUniqueId::new(u64::from(bhfi.dwVolumeSerialNumber), idx)
        }
    };
    Some((
        FileMetaStamp {
            size,
            mtime_ns,
            file_id,
        },
        bhfi.nNumberOfLinks,
    ))
}

/// Probe `(FileMetaStamp, nNumberOfLinks)` for an unwatched path without following leaf reparse points.
pub(crate) fn stamp_and_links_from_path(path: &Path) -> Option<(FileMetaStamp, u32)> {
    let f = crate::changes::open_regular_read(path, true).ok()?;
    stamp_and_links_from_file(&f)
}

fn probe_dir_case_sensitive_once(dir: &Path) -> bool {
    let Ok(h) = open_dir_no_follow(dir, FILE_READ_ATTRIBUTES, false) else {
        return false;
    };
    let mut cs: FILE_CASE_SENSITIVE_INFO = unsafe { mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h.as_raw_handle() as HANDLE,
            FileCaseSensitiveInfo,
            (&mut cs as *mut FILE_CASE_SENSITIVE_INFO).cast(),
            mem::size_of::<FILE_CASE_SENSITIVE_INFO>() as u32,
        )
    };
    ok != 0 && (cs.Flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0
}

/// Returns `true` if `dir` or any of its ancestors has NTFS per-directory case sensitivity enabled.
///
/// Lock-lean protocol (`LOCK-09`):
/// 1. Single shared read lock walks `dir.ancestors()` bottom-up, returning immediately on direct
///    hit or collecting uncached prefixes down to the deepest cached ancestor.
/// 2. Win32 `FileCaseSensitiveInfo` probes run strictly outside any `RwLock`, propagating `true`
///    transitively downward from the first case-sensitive ancestor.
/// 3. Single write lock batch-inserts resolved prefixes with FIFO oldest-entry eviction bounded at
///    `MAX_CS_ANCESTORS` (`4,096`) instead of thundering-herd full-table `clear()`.
pub(crate) fn has_case_sensitive_ancestor(
    dir: &Path,
    cs_ancestors: &RwLock<hashlink::LinkedHashMap<PathBuf, bool>>,
) -> bool {
    if dir.as_os_str().is_empty() {
        return false;
    }
    let mut uncached: Vec<&Path> = Vec::new();
    let mut base_result = false;
    {
        let map = rwlock_read_or_recover(cs_ancestors);
        if let Some(&cached) = map.get(dir) {
            return cached;
        }
        for anc in dir.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            if let Some(&cached) = map.get(anc) {
                base_result = cached;
                break;
            }
            uncached.push(anc);
        }
    }

    // `uncached` is ordered deepest-first (`[dir, parent, ..., top_uncached]`).
    // If `base_result` is already `true` from a cached ancestor, every child below it is `true`
    // with zero Win32 syscalls! Otherwise probe top-down so a `true` hit short-circuits children.
    let mut resolved: Vec<(&Path, bool)> = Vec::with_capacity(uncached.len());
    let mut running = base_result;
    for &anc in uncached.iter().rev() {
        if !running && probe_dir_case_sensitive_once(anc) {
            running = true;
        }
        resolved.push((anc, running));
    }

    if !resolved.is_empty() {
        let mut map = rwlock_write_or_recover(cs_ancestors);
        for (anc, val) in resolved {
            if !map.contains_key(anc) {
                while map.len() >= MAX_CS_ANCESTORS {
                    if map.pop_front().is_none() {
                        break;
                    }
                }
                map.insert(anc.to_path_buf(), val);
            }
        }
    }
    running
}

pub(super) fn is_benign_ntfs_dir_mtime_flush(abs_path: &Path) -> bool {
    if abs_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_ignore_control_name)
    {
        return false;
    }
    let wide = to_wide_z(abs_path);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return false;
    }
    (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
}
