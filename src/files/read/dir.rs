use super::super::{Directory, DirectoryEntry, ReadEntry, is_pruned_dir};
use crate::{error::Result, policy::Policy};
use std::{fs, path::Path};

fn read_sorted_dir_entries(
    dir: &Path,
) -> std::io::Result<(Vec<(std::ffi::OsString, fs::DirEntry)>, bool)> {
    let mut entries: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(dir)?
        .take(4001)
        .map(|res| res.map(|e| (e.file_name(), e)))
        .collect::<std::io::Result<_>>()?;
    let capped = entries.len() > 4000;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok((entries, capped))
}

fn entry_file_bytes(entry: &fs::DirEntry, is_dir: bool) -> Option<u64> {
    (!is_dir)
        .then(|| entry.metadata().ok().map(|m| m.len()))
        .flatten()
}

struct DirWalk<'a> {
    base: &'a Path,
    policy: &'a Policy,
    no_denied: bool,
    cap: usize,
    out: Vec<(String, bool, Option<u64>)>,
    hit_cap: bool,
}

fn list_dir_recursive(
    walk: &mut DirWalk<'_>,
    dir: &Path,
    depth_left: usize,
) -> std::io::Result<()> {
    if walk.out.len() >= walk.cap {
        walk.hit_cap = true;
        return Ok(());
    }
    let (children, raw_capped) = read_sorted_dir_entries(dir)?;
    if raw_capped {
        walk.hit_cap = true;
    }
    for (fname, e) in children {
        if walk.out.len() >= walk.cap {
            walk.hit_cap = true;
            break;
        }
        let Ok(ft) = e.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let child_path = e.path();
        if !walk.no_denied && walk.policy.check(&child_path).is_err() {
            continue;
        }
        let is_dir = ft.is_dir();
        if is_dir && is_pruned_dir(fname.to_str().unwrap_or("")) {
            continue;
        }
        let rel = child_path
            .strip_prefix(walk.base)
            .unwrap_or(&child_path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = entry_file_bytes(&e, is_dir);
        walk.out.push((rel, is_dir, bytes));
        if is_dir && depth_left > 1 {
            if walk.out.len() >= walk.cap {
                walk.hit_cap = true;
                break;
            }
            let _ = list_dir_recursive(walk, &child_path, depth_left - 1);
        }
    }
    Ok(())
}

pub(super) fn read_directory(
    path: &Path,
    canon_path: &Path,
    depth: usize,
    offset: usize,
    limit: usize,
    policy: &Policy,
    budget: &mut usize,
) -> Result<ReadEntry> {
    let no_denied = !policy.has_denied_descendant(canon_path);
    let skip = offset.saturating_sub(1);
    let mut entries = Vec::new();
    let truncated = if depth <= 1 {
        let (all, raw_capped) = read_sorted_dir_entries(canon_path)?;
        let mut visible_index = 0usize;
        let mut has_more = false;
        for (fname, e) in &all {
            let ft = e.file_type()?;
            if (!no_denied || ft.is_symlink()) && policy.check(&e.path()).is_err() {
                continue;
            }
            if visible_index < skip {
                visible_index += 1;
                continue;
            }
            if entries.len() >= limit {
                has_more = true;
                break;
            }
            let name = fname.to_string_lossy().into_owned();
            if name.len() + 64 > *budget {
                has_more = true;
                break;
            }
            *budget -= name.len() + 64;
            let is_dir = ft.is_dir();
            let bytes = entry_file_bytes(e, is_dir);
            entries.push(DirectoryEntry {
                name,
                directory: is_dir,
                bytes,
            });
            visible_index += 1;
        }
        has_more || raw_capped
    } else {
        let mut walk = DirWalk {
            base: canon_path,
            policy,
            no_denied,
            cap: 4001,
            out: Vec::new(),
            hit_cap: false,
        };
        list_dir_recursive(&mut walk, canon_path, depth)?;
        for (name, is_dir, bytes) in walk.out.iter().skip(skip).take(limit) {
            if name.len() + 64 > *budget {
                break;
            }
            *budget -= name.len() + 64;
            entries.push(DirectoryEntry {
                name: name.clone(),
                directory: *is_dir,
                bytes: *bytes,
            });
        }
        walk.hit_cap || skip + entries.len() < walk.out.len()
    };
    Ok(ReadEntry::Directory(Directory {
        path: crate::util::clean_path(path),
        entries,
        truncated,
    }))
}
