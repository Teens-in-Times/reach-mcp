// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Path-key normalization, ignore-rule signature hashing, Unix directory-tree snapshotting,
//! and two-stage uncached disk reading helpers for `WorkspaceCache`.

use super::{SearchReadResult, watcher};
use std::{
    cell::RefCell,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

thread_local! {
    static LRU_KEY_SCRATCH: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Returns `true` when `REACH_NO_WORKSPACE_CACHE` is set to `1`, `true`, or `yes` (case-insensitive).
pub fn env_disables_workspace_cache() -> bool {
    let Some(raw) = std::env::var_os("REACH_NO_WORKSPACE_CACHE") else {
        return false;
    };
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

#[inline]
pub(crate) fn is_ignore_control_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".gitignore") || name.eq_ignore_ascii_case(".ignore")
}

/// Returns `true` if mutating `path` can alter ignore filtering rules (`.gitignore`, `.ignore`,
/// or `.git/info/exclude`).
pub fn is_ignore_control_path(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_ignore_control_name)
    {
        return true;
    }
    let mut comps = path.components().rev();
    let last = comps.next().and_then(|c| c.as_os_str().to_str());
    let mid = comps.next().and_then(|c| c.as_os_str().to_str());
    let git = comps.next().and_then(|c| c.as_os_str().to_str());
    last.is_some_and(|s| s.eq_ignore_ascii_case("exclude"))
        && mid.is_some_and(|s| s.eq_ignore_ascii_case("info"))
        && git.is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

fn write_normalized_path_key(out: &mut String, path: &Path, case_sensitive: bool) {
    out.clear();
    if cfg!(windows) {
        let lossy = path.to_string_lossy();
        let mut s: &str = lossy.as_ref();
        let mut is_unc = false;
        if let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/")) {
            if rest.as_bytes().get(..4).is_some_and(|p| {
                p.eq_ignore_ascii_case(b"UNC\\") || p.eq_ignore_ascii_case(b"UNC/")
            }) {
                is_unc = true;
                s = &rest[4..];
            } else {
                s = rest;
            }
        } else if let Some(rest) = s.strip_prefix(r"\\").or_else(|| s.strip_prefix("//")) {
            is_unc = true;
            s = rest;
        }
        let mut segs: Vec<&str> = Vec::new();
        for part in s.split(['\\', '/']) {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if segs.last().is_some_and(|prev| *prev != "..") {
                    let keep_drive = segs.len() == 1 && segs[0].ends_with(':');
                    if !keep_drive {
                        segs.pop();
                    }
                } else {
                    segs.push("..");
                }
            } else {
                segs.push(part);
            }
        }
        if is_unc {
            out.push_str(r"\\");
        }
        for (idx, seg) in segs.iter().enumerate() {
            if idx > 0 {
                out.push('\\');
            }
            if case_sensitive {
                out.push_str(seg);
            } else {
                for ch in seg.chars() {
                    for lc in ch.to_lowercase() {
                        out.push(lc);
                    }
                }
            }
        }
        if out.len() == 2 && out.as_bytes()[1] == b':' {
            out.push('\\');
        }
    } else {
        let mut clean = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    let can_pop = clean
                        .components()
                        .next_back()
                        .is_some_and(|c| matches!(c, Component::Normal(_)));
                    if can_pop {
                        clean.pop();
                    } else if !clean.has_root() {
                        clean.push("..");
                    }
                }
                other => clean.push(other.as_os_str()),
            }
        }
        let raw = clean.to_string_lossy();
        if case_sensitive {
            out.push_str(&raw);
        } else {
            for ch in raw.chars() {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
        if out.len() > 1 && out.ends_with('/') {
            out.pop();
        }
    }
}

/// Produce a deterministic normalized lookup key for `path`.
pub fn normalize_path_key(path: &Path, case_sensitive: bool) -> String {
    let mut s = String::with_capacity(path.as_os_str().len() + 2);
    write_normalized_path_key(&mut s, path, case_sensitive);
    s
}

/// Borrow the thread-local scratch buffer to build a normalized `lru_key` without heap allocation.
#[inline]
pub(crate) fn with_lru_key<R>(path: &Path, case_sensitive: bool, f: impl FnOnce(&str) -> R) -> R {
    LRU_KEY_SCRATCH.with(|cell| {
        if let Ok(mut buf) = cell.try_borrow_mut() {
            write_normalized_path_key(&mut buf, path, case_sensitive);
            f(&buf)
        } else {
            let owned = normalize_path_key(path, case_sensitive);
            f(&owned)
        }
    })
}

/// Canonicalize `path` (or its deepest existing ancestor when `path` was just deleted/renamed)
/// and normalize into a cache key matching cached entries.
pub fn canonical_key_with_case(path: &Path, case_sensitive: bool) -> String {
    if let Ok(canon) = fs::canonicalize(path) {
        return normalize_path_key(&canon, case_sensitive);
    }
    let mut cur = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while let Some(name) = cur.file_name() {
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        tail.push(name);
        if let Ok(mut canon_parent) = fs::canonicalize(parent) {
            for seg in tail.iter().rev() {
                canon_parent.push(seg);
            }
            return normalize_path_key(&canon_parent, case_sensitive);
        }
        cur = parent;
    }
    normalize_path_key(path, case_sensitive)
}

/// Path-boundary-aware prefix check: `key == prefix` or `key` is strictly inside directory `prefix`.
#[inline]
pub fn key_matches_or_inside(key: &str, prefix: &str) -> bool {
    if key == prefix {
        return true;
    }
    if prefix.is_empty() {
        return false;
    }
    if prefix.ends_with('/') || prefix.ends_with('\\') {
        return key.starts_with(prefix);
    }
    key.starts_with(prefix) && matches!(key.as_bytes().get(prefix.len()), Some(b'/' | b'\\'))
}

/// Bidirectional overlap check between a cached tree root and an invalidated file or directory path.
#[inline]
pub fn key_overlaps_invalidation(tree_root_key: &str, target_key: &str) -> bool {
    key_matches_or_inside(target_key, tree_root_key)
        || key_matches_or_inside(tree_root_key, target_key)
}

pub(super) fn read_into_vec(file: &mut fs::File, buf: &mut Vec<u8>, target: usize) -> Option<bool> {
    let mut total = buf.len();
    if target <= total {
        return Some(false);
    }
    buf.resize(target, 0);
    let mut hit_eof = false;
    while total < target {
        match file.read(&mut buf[total..target]) {
            Ok(0) => {
                hit_eof = true;
                break;
            }
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    buf.truncate(total);
    Some(hit_eof)
}

pub(super) fn compute_outside_ignore_signature(canon_root: &Path) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = FNV_OFFSET;
    let mix_u64 = |h: &mut u64, v: u64| {
        for b in v.to_le_bytes() {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(FNV_PRIME);
        }
    };
    let mut mix_file = |candidate: &Path| {
        for &b in candidate.as_os_str().as_encoded_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        #[cfg(windows)]
        let maybe_stamp = if fs::symlink_metadata(candidate).is_ok() {
            watcher::stamp_and_links_from_path(candidate)
        } else {
            None
        };
        #[cfg(not(windows))]
        let maybe_stamp = watcher::stamp_and_links_from_path(candidate);
        if let Some((stamp, _)) = maybe_stamp {
            mix_u64(&mut h, 1);
            mix_u64(&mut h, stamp.size);
            mix_u64(&mut h, stamp.mtime_ns as u64);
            mix_u64(&mut h, (stamp.mtime_ns >> 64) as u64);
            mix_u64(&mut h, stamp.file_id.volume);
            mix_u64(&mut h, stamp.file_id.id as u64);
            mix_u64(&mut h, (stamp.file_id.id >> 64) as u64);
        } else {
            mix_u64(&mut h, 0);
        }
    };

    if canon_root.join(".git").exists() {
        mix_file(&canon_root.join(".git/info/exclude"));
        return h;
    }
    for anc in canon_root.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        mix_file(&anc.join(".gitignore"));
        mix_file(&anc.join(".ignore"));
        let git_dir = anc.join(".git");
        if git_dir.exists() {
            mix_file(&git_dir.join("info/exclude"));
            break;
        }
    }
    h
}

/// Recursively snapshot `canon_root` and all non-symlink, non-`.git` subdirectories plus
/// `.gitignore`, `.ignore`, and `.git/info/exclude` stamps on Unix platforms.
#[cfg(not(windows))]
pub(super) fn build_unix_tree_snapshot(
    canon_root: &Path,
    track_ignore_files: bool,
) -> Option<super::watcher_unix::UnixTreeSnapshot> {
    use super::watcher_unix::{UnixDirStamp, UnixFileStamp, UnixTreeSnapshot};

    let mut snap = UnixTreeSnapshot::default();
    let mut stack = vec![canon_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let ds = UnixDirStamp::from_path(&dir)?;
        snap.dirs.push((dir.clone(), ds));
        if track_ignore_files {
            for rel_ig in [".gitignore", ".ignore"] {
                let ig = dir.join(rel_ig);
                if let Some(fs_stamp) = UnixFileStamp::from_path(&ig) {
                    snap.ignore_files.push((ig, fs_stamp));
                }
            }
            let git_info = dir.join(".git/info");
            if let Some(info_ds) = UnixDirStamp::from_path(&git_info) {
                snap.dirs.push((git_info.clone(), info_ds));
                let excl = git_info.join("exclude");
                if let Some(fs_stamp) = UnixFileStamp::from_path(&excl) {
                    snap.ignore_files.push((excl, fs_stamp));
                }
            }
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            let Ok(ft) = item.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            if item.file_name().to_str().is_some_and(|n| n == ".git") {
                continue;
            }
            stack.push(item.path());
        }
    }
    Some(snap)
}

pub(super) fn read_uncached_two_stage(
    path: &Path,
    hint_len: Option<u64>,
    max_file_bytes: u64,
    binary_probe_bytes: usize,
) -> SearchReadResult {
    let Ok(mut f) = crate::changes::open_regular_read(path, true) else {
        return SearchReadResult::SkipUnreadable;
    };
    let probe_target = hint_len
        .map_or(binary_probe_bytes, |l| {
            usize::try_from(l)
                .unwrap_or(usize::MAX)
                .saturating_add(1)
                .min(binary_probe_bytes)
        })
        .max(1);
    let mut buf = Vec::with_capacity(probe_target);
    let Some(hit_eof) = read_into_vec(&mut f, &mut buf, probe_target) else {
        return SearchReadResult::SkipUnreadable;
    };
    let probe_check = if hit_eof {
        &buf[..]
    } else {
        crate::util::trim_incomplete_utf8_tail(&buf)
    };
    let probe_is_utf8 =
        memchr::memchr(0, &buf).is_none() && std::str::from_utf8(probe_check).is_ok();
    if !probe_is_utf8 && !crate::util::encoding::is_non_utf8_search_candidate(&buf) {
        return if memchr::memchr(0, &buf).is_some()
            || crate::util::encoding::has_forbidden_binary_control(&buf)
        {
            SearchReadResult::SkipBinary
        } else {
            SearchReadResult::SkipUnreadable
        };
    }
    if hit_eof {
        return if (buf.len() as u64) <= max_file_bytes {
            SearchReadResult::Uncached(buf)
        } else {
            SearchReadResult::SkipUnreadable
        };
    }
    let probe_len = buf.len();
    let max_target = usize::try_from(max_file_bytes)
        .unwrap_or(usize::MAX - 1)
        .saturating_add(1);
    let full_target = hint_len
        .map(|l| usize::try_from(l).unwrap_or(usize::MAX).saturating_add(1))
        .unwrap_or(64 * 1024)
        .min(max_target);
    if read_into_vec(&mut f, &mut buf, full_target).is_none() {
        return SearchReadResult::SkipUnreadable;
    }
    if buf.len() == full_target
        && f.take((max_file_bytes + 1).saturating_sub(buf.len() as u64))
            .read_to_end(&mut buf)
            .is_err()
    {
        return SearchReadResult::SkipUnreadable;
    }
    if (buf.len() as u64) > max_file_bytes {
        return SearchReadResult::SkipUnreadable;
    }
    if probe_is_utf8 {
        if memchr::memchr(0, &buf[probe_len..]).is_some() {
            return SearchReadResult::SkipBinary;
        }
        if std::str::from_utf8(&buf).is_err()
            && !crate::util::encoding::is_non_utf8_search_candidate(&buf)
        {
            return if crate::util::encoding::has_forbidden_binary_control(&buf) {
                SearchReadResult::SkipBinary
            } else {
                SearchReadResult::SkipUnreadable
            };
        }
    }
    SearchReadResult::Uncached(buf)
}
