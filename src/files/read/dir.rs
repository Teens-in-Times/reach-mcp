use super::super::{
    DirOutline, DirOutlineFile, Directory, DirectoryEntry, OutlineSymbol, ReadEntry, WireCwd,
    is_pruned_dir, wire_path_canonical_pre,
};
use crate::{changes, error::Result, policy::Policy};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const DIR_OUTLINE_MAX_FILES: usize = 80;
const DIR_OUTLINE_MAX_FILE_BYTES: usize = 256 * 1024;
const DIR_OUTLINE_WALL_BUDGET: Duration = Duration::from_millis(500);
const DIR_OUTLINE_MAX_OUTPUT_BYTES: usize = 16 * 1024;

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
        let child_path = e.path();
        if ft.is_symlink()
            || fs::symlink_metadata(&child_path)
                .map(|m| crate::policy::is_symlink_or_reparse(&m))
                .unwrap_or(true)
        {
            continue;
        }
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
            let is_reparse = ft.is_symlink()
                || fs::symlink_metadata(e.path())
                    .map(|m| crate::policy::is_symlink_or_reparse(&m))
                    .unwrap_or(true);
            if (!no_denied || is_reparse) && policy.check(&e.path()).is_err() {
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

/// Directory aggregate AST outline (`read({ path: "src", outline: true, depth?: 3 })`).
/// Walks respecting `.gitignore` with hard caps (80 source files, 256 KiB/file, 500 ms wall,
/// 16 KiB output), gracefully degrading: full signatures -> depth=0 signatures -> remaining_files.
pub(super) fn read_directory_outline(
    path: &Path,
    canon_path: &Path,
    depth: usize,
    policy: &Policy,
    wire_cwd: &WireCwd,
) -> Result<ReadEntry> {
    let started = Instant::now();
    let no_denied = !policy.has_denied_descendant(canon_path);

    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    let walk_policy = (!no_denied).then(|| policy.clone());
    let mut walk = ignore::WalkBuilder::new(canon_path);
    walk.follow_links(false)
        .require_git(false)
        .max_depth(Some(depth))
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_some_and(|ft| ft.is_dir()) {
                if is_pruned_dir(e.file_name().to_str().unwrap_or("")) {
                    return false;
                }
                if fs::symlink_metadata(e.path())
                    .map(|m| crate::policy::is_symlink_or_reparse(&m))
                    .unwrap_or(true)
                {
                    return false;
                }
                if let Some(ref wp) = walk_policy
                    && wp.check_canonical_no_follow_leaf(e.path()).is_err()
                {
                    return false;
                }
            }
            true
        });

    const DIR_OUTLINE_MAX_CANDIDATES: usize = 2000;
    let mut truncated = false;
    for entry in walk.build().flatten() {
        if started.elapsed() >= DIR_OUTLINE_WALL_BUDGET
            || candidate_paths.len() >= DIR_OUTLINE_MAX_CANDIDATES
        {
            truncated = true;
            break;
        }
        if entry.depth() == 0 {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        let p = entry.into_path();
        if !crate::outline::is_supported_path(&p) {
            continue;
        }
        if !no_denied && policy.check_canonical_no_follow_leaf(&p).is_err() {
            continue;
        }
        candidate_paths.push(p);
    }

    let mut extracted: Vec<(PathBuf, String, Vec<OutlineSymbol>)> = Vec::new();
    let mut remaining_files: Vec<PathBuf> = Vec::new();

    for file_path in candidate_paths {
        let rel_path = wire_path_canonical_pre(wire_cwd, &file_path);
        if extracted.len() >= DIR_OUTLINE_MAX_FILES || started.elapsed() >= DIR_OUTLINE_WALL_BUDGET
        {
            truncated = true;
            remaining_files.push(rel_path);
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&file_path) else {
            continue;
        };
        if crate::policy::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            continue;
        }
        if meta.len() > DIR_OUTLINE_MAX_FILE_BYTES as u64 {
            truncated = true;
            remaining_files.push(rel_path);
            continue;
        }
        let Ok(Some(buf)) = changes::bytes_no_follow_leaf(&file_path) else {
            continue;
        };
        if buf.len() > DIR_OUTLINE_MAX_FILE_BYTES {
            truncated = true;
            remaining_files.push(rel_path);
            continue;
        }
        let Ok(text) = changes::text(&buf) else {
            continue;
        };
        if let Ok(parsed) = crate::outline::extract(&file_path, text) {
            extracted.push((rel_path, parsed.language.to_owned(), parsed.symbols));
        }
    }

    let clean_root = crate::util::clean_path(path);
    let fit_remaining = |files: &[DirOutlineFile],
                         all_remaining: Vec<PathBuf>,
                         truncated: &mut bool|
     -> Vec<PathBuf> {
        let base_len = serde_json::to_vec(&DirOutline {
            path: clean_root.clone(),
            files: files.to_vec(),
            remaining_files: Vec::new(),
            truncated: true,
        })
        .map(|v| v.len())
        .unwrap_or(DIR_OUTLINE_MAX_OUTPUT_BYTES);
        // Account for `,"remaining_files":[]` wrapper added when `kept` becomes non-empty.
        let mut budget = DIR_OUTLINE_MAX_OUTPUT_BYTES.saturating_sub(base_len + 21);
        let mut kept = Vec::new();
        for rem in all_remaining {
            let cost = serde_json::to_vec(&rem).map(|v| v.len() + 1).unwrap_or(64);
            if cost > budget {
                *truncated = true;
                break;
            }
            budget -= cost;
            kept.push(rem);
        }
        kept
    };

    // Pass 1: try full signatures within strict 16 KiB serialized JSON budget.
    let full_files: Vec<DirOutlineFile> = extracted
        .iter()
        .map(|(p, language, symbols)| DirOutlineFile {
            path: p.clone(),
            language: language.clone(),
            symbols: symbols.clone(),
            summary_only: false,
        })
        .collect();
    let full_json_len = serde_json::to_vec(&DirOutline {
        path: clean_root.clone(),
        files: full_files.clone(),
        remaining_files: Vec::new(),
        truncated,
    })
    .map(|v| v.len())
    .unwrap_or(usize::MAX);
    if full_json_len <= DIR_OUTLINE_MAX_OUTPUT_BYTES {
        let kept_rem = fit_remaining(&full_files, remaining_files, &mut truncated);
        return Ok(ReadEntry::DirOutline(DirOutline {
            path: clean_root,
            files: full_files,
            remaining_files: kept_rem,
            truncated,
        }));
    }

    // Pass 2 & 3: degrade to top-level (depth == 0) signatures; spill overflow to remaining_files.
    truncated = true;
    let mut files = Vec::with_capacity(extracted.len());
    let mut used = serde_json::to_vec(&DirOutline {
        path: clean_root.clone(),
        files: Vec::new(),
        remaining_files: Vec::new(),
        truncated: true,
    })
    .map(|v| v.len())
    .unwrap_or(128);
    for (p, language, symbols) in extracted {
        let top_level: Vec<OutlineSymbol> = symbols.into_iter().filter(|s| s.depth == 0).collect();
        let entry = DirOutlineFile {
            path: p.clone(),
            language,
            symbols: top_level,
            summary_only: true,
        };
        let cost = serde_json::to_vec(&entry)
            .map(|v| v.len() + 1)
            .unwrap_or(usize::MAX);
        if used.saturating_add(cost) > DIR_OUTLINE_MAX_OUTPUT_BYTES {
            remaining_files.push(p);
            continue;
        }
        used = used.saturating_add(cost);
        files.push(entry);
    }

    let kept_rem = fit_remaining(&files, remaining_files, &mut truncated);
    Ok(ReadEntry::DirOutline(DirOutline {
        path: clean_root,
        files,
        remaining_files: kept_rem,
        truncated,
    }))
}
