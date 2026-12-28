// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::super::{
    DirOutline, DirOutlineFile, Directory, DirectoryEntry, OutlineSymbol, ReadEntry, WireCwd,
    is_pruned_dir, wire_path_canonical_pre,
};
use super::views::{code_language_for_ext, fallback_extract_code_outline, outline_symbol_matches};
use crate::{changes, error::Result, policy::Policy};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const DIR_OUTLINE_MAX_FILES: usize = 80;
const DIR_OUTLINE_MAX_MATCH_SCAN_FILES: usize = 320;
const DIR_OUTLINE_MAX_FILE_BYTES: usize = 512 * 1024;
const DIR_OUTLINE_WALL_BUDGET: Duration = Duration::from_millis(500);
const DIR_OUTLINE_MAX_OUTPUT_BYTES: usize = 16 * 1024;

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_len<T: serde::Serialize>(value: &T) -> Option<usize> {
    let mut w = CountingWriter(0);
    serde_json::to_writer(&mut w, value).ok()?;
    Some(w.0)
}

fn is_empty_slice(s: &&[PathBuf]) -> bool {
    s.is_empty()
}

#[derive(serde::Serialize)]
struct DirOutlineFileView<'a> {
    path: &'a Path,
    language: &'a str,
    symbols: &'a [OutlineSymbol],
    #[serde(skip_serializing_if = "crate::util::is_false")]
    summary_only: bool,
}

#[derive(serde::Serialize)]
struct DirOutlineView<'a, F: serde::Serialize> {
    path: &'a Path,
    files: &'a [F],
    #[serde(skip_serializing_if = "is_empty_slice")]
    remaining_files: &'a [PathBuf],
    #[serde(skip_serializing_if = "crate::util::is_false")]
    truncated: bool,
}

enum OutlineRead {
    Bytes(Vec<u8>),
    TooLarge,
    Skip,
}

fn is_code_source_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| code_language_for_ext(&ext).is_some())
}

fn is_markdown_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("markdown"))
}

/// Opens a regular file without following a leaf symlink or reparse point, checks size and file
/// type via the open handle's `metadata()`, skips binary NUL files, and reads at most
/// `DIR_OUTLINE_MAX_FILE_BYTES`.
fn read_outline_file_no_follow(path: &Path) -> OutlineRead {
    use std::io::Read;
    let Ok(file) = changes::open_regular_read(path, true) else {
        return OutlineRead::Skip;
    };
    let Ok(meta) = file.metadata() else {
        return OutlineRead::Skip;
    };
    if crate::policy::is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return OutlineRead::Skip;
    }
    if meta.len() > DIR_OUTLINE_MAX_FILE_BYTES as u64 {
        return OutlineRead::TooLarge;
    }
    let cap = (meta.len() as usize).min(DIR_OUTLINE_MAX_FILE_BYTES + 1);
    let mut buf = Vec::with_capacity(cap);
    if file
        .take(DIR_OUTLINE_MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return OutlineRead::Skip;
    }
    if buf.len() > DIR_OUTLINE_MAX_FILE_BYTES {
        return OutlineRead::TooLarge;
    }
    if memchr::memchr(0, &buf).is_some()
        && !crate::util::encoding::is_non_utf8_search_candidate(&buf[..buf.len().min(8 * 1024)])
    {
        return OutlineRead::Skip;
    }
    OutlineRead::Bytes(buf)
}

fn read_sorted_dir_entries(
    dir: &Path,
) -> std::io::Result<(Vec<(std::ffi::OsString, fs::DirEntry)>, bool)> {
    let mut entries: Vec<(std::ffi::OsString, fs::DirEntry)> = fs::read_dir(dir)?
        .take(4001)
        .map(|res| res.map(|e| (e.file_name(), e)))
        .collect::<std::io::Result<_>>()?;
    let capped = entries.len() > 4000;
    if capped {
        entries.truncate(4000);
    }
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

/// Directory aggregate AST outline (`read({ path: "src", outline: true, match?: "fn run_", depth?: 3 })`).
/// Walks respecting `.gitignore`, suppresses Markdown heading noise whenever code files exist in
/// the directory (preserving Markdown outlines for pure documentation directories), and degrades
/// cleanly within strict caps (80 emitted files, 512 KiB/file, 500 ms wall, 16 KiB JSON output).
fn collect_outline_candidates(
    canon_path: &Path,
    depth: usize,
    policy: &Policy,
    no_denied: bool,
    started: Instant,
) -> (Vec<PathBuf>, bool) {
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    let walk_policy = (!no_denied).then(|| policy.clone());
    let mut walk = ignore::WalkBuilder::new(canon_path);
    walk.follow_links(false)
        .git_global(false)
        .max_depth(Some(depth))
        .sort_by_file_name(|a, b| a.cmp(b));
    if super::super::search::is_in_git_repo(canon_path) {
        walk.require_git(true);
    } else {
        walk.require_git(false).parents(false);
    }
    walk.filter_entry(move |e| {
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
    const DIR_OUTLINE_DOC_PROBE_SLACK: usize = 4096;
    let mut code_truncated = false;
    let mut doc_truncated = false;
    let mut saw_code_file = false;
    let mut extra_doc_probes = 0usize;
    for entry in walk.build().flatten() {
        if started.elapsed() >= DIR_OUTLINE_WALL_BUDGET {
            code_truncated = true;
            doc_truncated = true;
            break;
        }
        if candidate_paths.len() >= DIR_OUTLINE_MAX_CANDIDATES {
            if saw_code_file {
                code_truncated = true;
                break;
            }
            if extra_doc_probes >= DIR_OUTLINE_DOC_PROBE_SLACK {
                doc_truncated = true;
                break;
            }
            extra_doc_probes += 1;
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
        let is_code = is_code_source_path(&p);
        if saw_code_file && is_markdown_path(&p) {
            continue;
        }
        let is_supported = is_code || crate::outline::is_supported_path(&p);
        if !is_supported {
            continue;
        }
        if candidate_paths.len() >= DIR_OUTLINE_MAX_CANDIDATES && !is_code {
            doc_truncated = true;
            continue;
        }
        if fs::symlink_metadata(&p)
            .map(|m| crate::policy::is_symlink_or_reparse(&m))
            .unwrap_or(true)
        {
            continue;
        }
        if !no_denied && policy.check_canonical_no_follow_leaf(&p).is_err() {
            continue;
        }
        if is_code && !saw_code_file {
            saw_code_file = true;
            candidate_paths.retain(|existing| !is_markdown_path(existing));
        }
        if candidate_paths.len() < DIR_OUTLINE_MAX_CANDIDATES {
            candidate_paths.push(p);
        } else if saw_code_file {
            code_truncated = true;
        } else {
            doc_truncated = true;
        }
    }

    if saw_code_file {
        candidate_paths.retain(|p| !is_markdown_path(p));
    }
    let truncated = if saw_code_file {
        code_truncated
    } else {
        doc_truncated
    };
    (candidate_paths, truncated)
}

type ExtractedOutline = (PathBuf, String, Vec<OutlineSymbol>);

fn extract_outline_entries(
    candidate_paths: Vec<PathBuf>,
    matcher: Option<&regex::Regex>,
    wire_cwd: &WireCwd,
    started: Instant,
    truncated: &mut bool,
) -> (Vec<ExtractedOutline>, Vec<PathBuf>) {
    let mut extracted: Vec<ExtractedOutline> = Vec::new();
    let mut remaining_files: Vec<PathBuf> = Vec::new();
    let max_scan = if matcher.is_some() {
        DIR_OUTLINE_MAX_MATCH_SCAN_FILES
    } else {
        DIR_OUTLINE_MAX_FILES
    };
    let mut scanned = 0usize;

    for file_path in candidate_paths {
        let rel_path = wire_path_canonical_pre(wire_cwd, &file_path);
        if extracted.len() >= DIR_OUTLINE_MAX_FILES
            || scanned >= max_scan
            || started.elapsed() >= DIR_OUTLINE_WALL_BUDGET
        {
            *truncated = true;
            remaining_files.push(rel_path);
            continue;
        }
        let buf = match read_outline_file_no_follow(&file_path) {
            OutlineRead::Bytes(b) => b,
            OutlineRead::TooLarge => {
                *truncated = true;
                remaining_files.push(rel_path);
                continue;
            }
            OutlineRead::Skip => continue,
        };
        let Ok(decoded) = crate::util::encoding::decode_text_bytes(&buf) else {
            continue;
        };
        let text = decoded.text.as_ref();
        scanned += 1;
        let parsed_opt = crate::outline::extract(&file_path, text)
            .ok()
            .or_else(|| fallback_extract_code_outline(&file_path, text));
        if let Some(parsed) = parsed_opt {
            let symbols: Vec<OutlineSymbol> = match matcher {
                Some(re) => parsed
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(idx, sym)| {
                        outline_symbol_matches(
                            re,
                            sym,
                            parsed.qualified.get(*idx).map(String::as_str),
                        )
                    })
                    .map(|(_, sym)| sym.clone())
                    .collect(),
                None => parsed.symbols,
            };
            if matcher.is_some() && symbols.is_empty() {
                continue;
            }
            extracted.push((rel_path, parsed.language.to_owned(), symbols));
        }
    }
    (extracted, remaining_files)
}

fn fit_remaining_paths(
    clean_root: &Path,
    files: &[DirOutlineFile],
    all_remaining: Vec<PathBuf>,
    truncated: &mut bool,
) -> Vec<PathBuf> {
    let base_len = json_len(&DirOutlineView {
        path: clean_root,
        files,
        remaining_files: &[],
        truncated: true,
    })
    .unwrap_or(DIR_OUTLINE_MAX_OUTPUT_BYTES);
    // Account for `,"remaining_files":[]` wrapper added when `kept` becomes non-empty.
    let mut budget = DIR_OUTLINE_MAX_OUTPUT_BYTES.saturating_sub(base_len + 21);
    let mut kept = Vec::new();
    for rem in all_remaining {
        let cost = json_len(&rem).map(|len| len + 1).unwrap_or(64);
        if cost > budget {
            *truncated = true;
            break;
        }
        budget -= cost;
        kept.push(rem);
    }
    kept
}

fn render_dir_outline(
    clean_root: PathBuf,
    extracted: Vec<ExtractedOutline>,
    mut remaining_files: Vec<PathBuf>,
    mut truncated: bool,
    keep_nested_matches: bool,
) -> DirOutline {
    // Pass 1: try full signatures within strict 16 KiB serialized JSON budget.
    let full_views: Vec<DirOutlineFileView<'_>> = extracted
        .iter()
        .map(|(p, language, symbols)| DirOutlineFileView {
            path: p.as_path(),
            language: language.as_str(),
            symbols: symbols.as_slice(),
            summary_only: false,
        })
        .collect();
    let full_json_len = json_len(&DirOutlineView {
        path: &clean_root,
        files: &full_views,
        remaining_files: &[],
        truncated,
    })
    .unwrap_or(usize::MAX);
    if full_json_len <= DIR_OUTLINE_MAX_OUTPUT_BYTES {
        let full_files: Vec<DirOutlineFile> = extracted
            .into_iter()
            .map(|(p, language, symbols)| DirOutlineFile {
                path: p,
                language,
                symbols,
                summary_only: false,
            })
            .collect();
        let kept_rem =
            fit_remaining_paths(&clean_root, &full_files, remaining_files, &mut truncated);
        return DirOutline {
            path: clean_root,
            files: full_files,
            remaining_files: kept_rem,
            truncated,
        };
    }

    // Pass 2 & 3: degrade to top-level (depth == 0) signatures unless `match` was requested;
    // spill overflow files to `remaining_files`.
    truncated = true;
    let mut files = Vec::with_capacity(extracted.len());
    let mut used = json_len(&DirOutlineView::<DirOutlineFile> {
        path: &clean_root,
        files: &[],
        remaining_files: &[],
        truncated: true,
    })
    .unwrap_or(128);
    for (p, language, symbols) in extracted {
        let kept_syms: Vec<OutlineSymbol> = if keep_nested_matches {
            symbols
        } else {
            symbols.into_iter().filter(|s| s.depth == 0).collect()
        };
        let entry = DirOutlineFile {
            path: p,
            language,
            symbols: kept_syms,
            summary_only: !keep_nested_matches,
        };
        let cost = json_len(&entry).map(|len| len + 1).unwrap_or(usize::MAX);
        if used.saturating_add(cost) > DIR_OUTLINE_MAX_OUTPUT_BYTES {
            remaining_files.push(entry.path);
            continue;
        }
        used = used.saturating_add(cost);
        files.push(entry);
    }

    let kept_rem = fit_remaining_paths(&clean_root, &files, remaining_files, &mut truncated);
    DirOutline {
        path: clean_root,
        files,
        remaining_files: kept_rem,
        truncated,
    }
}

pub(super) fn read_directory_outline(
    path: &Path,
    canon_path: &Path,
    depth: usize,
    matcher: Option<&regex::Regex>,
    policy: &Policy,
    wire_cwd: &WireCwd,
) -> Result<ReadEntry> {
    let started = Instant::now();
    let no_denied = !policy.has_denied_descendant(canon_path);
    let (candidate_paths, mut truncated) =
        collect_outline_candidates(canon_path, depth, policy, no_denied, started);
    let (extracted, remaining_files) =
        extract_outline_entries(candidate_paths, matcher, wire_cwd, started, &mut truncated);
    let clean_root = crate::util::clean_path(path);
    Ok(ReadEntry::DirOutline(render_dir_outline(
        clean_root,
        extracted,
        remaining_files,
        truncated,
        matcher.is_some(),
    )))
}
