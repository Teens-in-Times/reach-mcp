// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Win32 `FILE_NOTIFY_INFORMATION` record decoding, NTFS benign directory mtime filtering,
//! hard-link alias eviction, and overflow epoch invalidation.
#![cfg(windows)]

use super::{
    WorkspaceInner,
    clock_lru::FileUniqueId,
    normalize_path_key,
    watcher_win::{WatcherShared, stamp_and_links_from_path},
    win_fs::is_benign_ntfs_dir_mtime_flush,
};
use std::{
    mem,
    path::Path,
    ptr,
    sync::{Weak, atomic::Ordering},
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_INFORMATION,
};

pub(super) fn handle_overflow(shared: &WatcherShared, cache: &Weak<WorkspaceInner>) {
    shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
    shared.reset_epoch.fetch_add(1, Ordering::SeqCst);
    shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
    if let Some(inner) = cache.upgrade() {
        inner.purge_prefix_key(&shared.root_key);
        if !shared.case_sensitive {
            let exact_root = normalize_path_key(&shared.root, true);
            if exact_root != shared.root_key {
                inner.purge_prefix_key(&exact_root);
            }
        }
        inner.trees.invalidate_by_watcher(shared.id);
        inner.watchers.clear_case_cache();
    }
    shared.settled_seq.fetch_add(1, Ordering::SeqCst);
}

fn push_keys_for_path(out: &mut Vec<String>, abs_path: &Path, root_cs: bool) {
    let cs_modes: &[bool] = if root_cs { &[true] } else { &[false, true] };
    for &cs in cs_modes {
        let raw_k = normalize_path_key(abs_path, cs);
        let canon_k = super::canonical_key_with_case(abs_path, cs);
        if canon_k != raw_k && !out.contains(&canon_k) {
            out.push(canon_k);
        }
        if !out.contains(&raw_k) {
            out.push(raw_k);
        }
    }
}

/// Safely decode `FILE_NOTIFY_INFORMATION` records from a `u32`-aligned buffer (`bytes_len` bytes).
pub(super) fn parse_and_apply_notifications(
    buf_bytes: &[u8],
    shared: &WatcherShared,
    cache: &Weak<WorkspaceInner>,
) {
    let hdr_size = mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    if !buf_bytes.is_empty() && buf_bytes.len() < hdr_size {
        handle_overflow(shared, cache);
        return;
    }
    let mut offset = 0usize;
    let mut modified_keys: Vec<String> = Vec::new();
    let mut prefix_keys: Vec<String> = Vec::new();
    let mut hardlink_file_ids: Vec<FileUniqueId> = Vec::new();
    let mut structural_change = false;

    while offset.saturating_add(hdr_size) <= buf_bytes.len() && (offset & 3) == 0 {
        let mut next_off = 0u32;
        let mut action = 0u32;
        let mut name_byte_len = 0u32;
        // Read header fields via `copy_nonoverlapping` to avoid any alignment UB.
        unsafe {
            let base = buf_bytes.as_ptr().add(offset);
            ptr::copy_nonoverlapping(base, (&mut next_off as *mut u32).cast(), 4);
            ptr::copy_nonoverlapping(base.add(4), (&mut action as *mut u32).cast(), 4);
            ptr::copy_nonoverlapping(base.add(8), (&mut name_byte_len as *mut u32).cast(), 4);
        }
        let name_bytes = name_byte_len as usize;
        let Some(name_end) = offset
            .checked_add(hdr_size)
            .and_then(|s| s.checked_add(name_bytes))
        else {
            handle_overflow(shared, cache);
            return;
        };
        if name_end > buf_bytes.len() || (name_bytes & 1) != 0 {
            handle_overflow(shared, cache);
            return;
        }
        let u16_len = name_bytes / 2;
        let mut utf16 = Vec::with_capacity(u16_len);
        let name_ptr = unsafe { buf_bytes.as_ptr().add(offset + hdr_size) };
        for i in 0..u16_len {
            let mut ch = 0u16;
            unsafe {
                ptr::copy_nonoverlapping(name_ptr.add(i * 2), (&mut ch as *mut u16).cast(), 2);
            }
            utf16.push(ch);
        }
        // Reject unpaired UTF-16 surrogates into full overflow invalidation rather than lossy
        // U+FFFD replacement so valid keys are never missed.
        let Ok(rel_str) = String::from_utf16(&utf16) else {
            handle_overflow(shared, cache);
            return;
        };
        let abs_path = shared.root.join(&rel_str);

        match action {
            FILE_ACTION_MODIFIED => {
                if !is_benign_ntfs_dir_mtime_flush(&abs_path) {
                    push_keys_for_path(&mut modified_keys, &abs_path, shared.case_sensitive);
                    if let Some((stamp, links)) = stamp_and_links_from_path(&abs_path)
                        && links > 1
                        && !stamp.file_id.is_none()
                        && !hardlink_file_ids.contains(&stamp.file_id)
                    {
                        hardlink_file_ids.push(stamp.file_id);
                    }
                    if super::is_ignore_control_path(&abs_path) {
                        structural_change = true;
                    }
                }
            }
            FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => {
                structural_change = true;
                push_keys_for_path(&mut prefix_keys, &abs_path, shared.case_sensitive);
                // NTFS does not emit notifications for existing hard-link aliases when a new link
                // is added or written through the new name; evict all cached aliases sharing `file_id`.
                if let Some((stamp, links)) = stamp_and_links_from_path(&abs_path)
                    && links > 1
                    && !stamp.file_id.is_none()
                    && !hardlink_file_ids.contains(&stamp.file_id)
                {
                    hardlink_file_ids.push(stamp.file_id);
                }
            }
            FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME => {
                structural_change = true;
                push_keys_for_path(&mut prefix_keys, &abs_path, shared.case_sensitive);
            }
            _ => {
                structural_change = true;
                push_keys_for_path(&mut prefix_keys, &abs_path, shared.case_sensitive);
            }
        }

        if next_off == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_off as usize) else {
            handle_overflow(shared, cache);
            return;
        };
        if next <= offset || (next & 3) != 0 || next.saturating_add(hdr_size) > buf_bytes.len() {
            handle_overflow(shared, cache);
            return;
        }
        offset = next;
    }

    if modified_keys.is_empty() && prefix_keys.is_empty() && !structural_change {
        return;
    }

    // Strict atomic ordering: bump `mutation_seq` (and `tree_epoch`) BEFORE evicting shard keys
    // so concurrent readers checking `is_unchanged(pre_reset, pre_mut)` cannot backfill old bytes.
    shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
    if structural_change {
        shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
    }

    if let Some(inner) = cache.upgrade() {
        for key in &modified_keys {
            inner.purge_exact_key(key);
            if !structural_change {
                inner.trees.mark_file_meta_dirty(key);
            }
        }
        for pfx in &prefix_keys {
            inner.purge_prefix_key(pfx);
        }
        for &fid in &hardlink_file_ids {
            inner.purge_file_id(fid);
        }
        if structural_change {
            inner.watchers.clear_case_cache();
            inner.trees.invalidate_overlapping(&shared.root_key);
            if !shared.case_sensitive {
                let exact_root = normalize_path_key(&shared.root, true);
                if exact_root != shared.root_key {
                    inner.trees.invalidate_overlapping(&exact_root);
                }
            }
        }
    }
    shared.settled_seq.fetch_add(1, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::cache::workspace::{
        MAX_CACHE_CONTENT_BYTES,
        clock_lru::{FileMetaStamp, UpsertSpec, shard_index},
        watcher_win::{DirectoryId, PingState, WinEvent},
        win_fs::{FILETIME_UNIX_DIFF_100NS, filetime_to_unix_ns},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64},
    };

    fn make_test_shared(root: &Path) -> (Arc<WorkspaceInner>, Arc<WatcherShared>) {
        let inner = Arc::new(WorkspaceInner::new(true, MAX_CACHE_CONTENT_BYTES));
        let root_key = normalize_path_key(root, false);
        let shared = Arc::new(WatcherShared {
            id: 42,
            root: root.to_path_buf(),
            root_key,
            case_sensitive: false,
            dir_id: DirectoryId(1, 99),
            published: AtomicBool::new(true),
            active: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            rearming: AtomicBool::new(false),
            reset_epoch: AtomicU64::new(1),
            mutation_seq: AtomicU64::new(1),
            tree_epoch: AtomicU64::new(1),
            settled_seq: AtomicU64::new(1),
            io_event: WinEvent::new_manual().expect("io_event"),
            stop_event: WinEvent::new_manual().expect("stop_event"),
            ping: PingState::new().expect("ping"),
            watcher_tid: AtomicU32::new(0),
        });
        (inner, shared)
    }

    fn seed_cached_key(inner: &WorkspaceInner, key: &str, watcher_id: u64, epoch: u64) {
        let shard = &inner.shards[shard_index(key)];
        let seq = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            seq,
            UpsertSpec {
                key,
                stamp: FileMetaStamp {
                    size: 4,
                    mtime_ns: 1_000,
                    file_id: FileUniqueId::new(1, 7),
                },
                watcher_id,
                content_epoch: epoch,
                is_binary: false,
                bytes: Some(Arc::new(b"seed".to_vec())),
            },
        );
    }

    fn encode_notify_record(out: &mut Vec<u8>, next_off: u32, action: u32, utf16_name: &[u16]) {
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&action.to_le_bytes());
        let byte_len = (utf16_name.len() * 2) as u32;
        out.extend_from_slice(&byte_len.to_le_bytes());
        for &u in utf16_name {
            out.extend_from_slice(&u.to_le_bytes());
        }
        while (out.len() & 3) != 0 {
            out.push(0);
        }
    }

    #[test]
    fn filetime_to_unix_ns_subtracts_1601_epoch_accurately() {
        let unix_zero_ticks = FILETIME_UNIX_DIFF_100NS;
        assert_eq!(
            filetime_to_unix_ns((unix_zero_ticks >> 32) as u32, unix_zero_ticks as u32),
            0
        );
        assert_eq!(filetime_to_unix_ns(0, 100), 0);

        let target_secs: u128 = 1_700_000_000;
        let ft_ticks = FILETIME_UNIX_DIFF_100NS + target_secs * 10_000_000;
        assert_eq!(
            filetime_to_unix_ns((ft_ticks >> 32) as u32, ft_ticks as u32),
            target_secs * 1_000_000_000
        );
    }

    #[test]
    fn parse_notifications_evicts_modified_and_renamed_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (inner, shared) = make_test_shared(dir.path());
        let k_mod = normalize_path_key(&dir.path().join("src\\a.rs"), false);
        let k_ren = normalize_path_key(&dir.path().join("sub\\old.rs"), false);
        let k_keep = normalize_path_key(&dir.path().join("keep.rs"), false);
        seed_cached_key(&inner, &k_mod, 42, 1);
        seed_cached_key(&inner, &k_ren, 42, 1);
        seed_cached_key(&inner, &k_keep, 42, 1);

        let mut buf = Vec::new();
        let name1: Vec<u16> = "src\\a.rs".encode_utf16().collect();
        let rec1_padded_len = (12 + name1.len() * 2 + 3) & !3;
        encode_notify_record(
            &mut buf,
            rec1_padded_len as u32,
            FILE_ACTION_MODIFIED,
            &name1,
        );
        let name2: Vec<u16> = "sub\\old.rs".encode_utf16().collect();
        encode_notify_record(&mut buf, 0, FILE_ACTION_RENAMED_OLD_NAME, &name2);

        parse_and_apply_notifications(&buf, &shared, &Arc::downgrade(&inner));

        assert!(!inner.shards[shard_index(&k_mod)].contains_key(&k_mod));
        assert!(!inner.shards[shard_index(&k_ren)].contains_key(&k_ren));
        assert!(inner.shards[shard_index(&k_keep)].contains_key(&k_keep));
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(shared.tree_epoch.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn unpaired_utf16_surrogate_or_unaligned_next_offset_triggers_full_overflow_invalidation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (inner, shared) = make_test_shared(dir.path());
        let k_keep = normalize_path_key(&dir.path().join("safe.rs"), false);
        seed_cached_key(&inner, &k_keep, 42, 1);

        let mut bad_utf16 = Vec::new();
        encode_notify_record(&mut bad_utf16, 0, FILE_ACTION_MODIFIED, &[0xD800, 0x0061]);
        parse_and_apply_notifications(&bad_utf16, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 2);
        assert!(!inner.shards[shard_index(&k_keep)].contains_key(&k_keep));

        seed_cached_key(&inner, &k_keep, 42, 2);
        let mut bad_align = Vec::new();
        let n1: Vec<u16> = "a.rs".encode_utf16().collect();
        encode_notify_record(&mut bad_align, 14, FILE_ACTION_MODIFIED, &n1);
        bad_align.resize(48, 0);
        parse_and_apply_notifications(&bad_align, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 3);
        assert!(!inner.shards[shard_index(&k_keep)].contains_key(&k_keep));
    }
}
