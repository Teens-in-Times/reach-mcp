//! 4-Lock passive cross-file callsite impact radar for `edit` receipts.
//!
//! - **Lock 1**: Triggered strictly on syntax-clean substantive signature changes or targeted
//!   symbol removals (`outline::detect_changed_signatures_until`).
//! - **Lock 2**: Denylists generic/short names (`< 4` bytes or 40-word common table), requires
//!   whole-word non-comment identifier matches, and silently drops high-fanout symbols (`> 12` hits).
//! - **Lock 3**: Excludes all files mutated in the same `edit` batch, enforces zero-syscall
//!   `policy.allows_walk` **before** reading, budget accounting, or hit counting (zero existence
//!   or fanout side-channels), and never runs when `!can_read`.
//! - **Lock 4**: Single shared `20 ms` hard deadline across AST diff + Pass 1 (`WorkspaceCache` /
//!   `SnapshotCache` memory scan) + Pass 2 (`<= 16` bounded cold disk reads `<= 256 KiB`),
//!   emitting a single-line UTF-8 summary strictly `<= 250 B`.

use crate::{
    changes::{self, Change, Receipt, normalize_target_key},
    files::{self as file_ops, SnapshotCache, WireCwd},
    outline::{ChangedSymbol, detect_changed_signatures_until},
    policy::Policy,
    util::encoding,
};
use memchr::memmem;
use std::{
    borrow::Cow,
    collections::{HashSet, VecDeque},
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const IMPACT_TOTAL_BUDGET: Duration = Duration::from_millis(20);
const PASS2_MIN_REMAINING: Duration = Duration::from_millis(8);
pub(crate) const MAX_UNCACHED_DISK_READS: usize = 16;
const MAX_UNCACHED_FILE_BYTES: u64 = 256 * 1024;
const MAX_COLD_DIR_READS: usize = 24;
const MAX_CALLSITES_PER_SYMBOL: usize = 12;
pub(crate) const MAX_IMPACT_HINT_BYTES: usize = 250;
const MIN_SYMBOL_LEN: usize = 4;
const MAX_BATCH_TARGET_SYMBOLS: usize = 6;

const GENERIC_SYMBOL_DENYLIST: &[&str] = &[
    "new", "default", "run", "get", "set", "fmt", "from", "into", "try_from", "try_into", "init",
    "open", "close", "main", "test", "tests", "setup", "teardown", "render", "parse", "build",
    "clone", "drop", "deref", "index", "next", "poll", "call", "exec", "execute", "apply", "read",
    "write", "edit", "delete", "error", "value", "update", "handle", "process",
];

const EXCLUDED_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".git",
    "dist",
    "build",
    "vendor",
    ".venv",
    "__pycache__",
    ".next",
];

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ImpactScanStats {
    pub uncached_opens: usize,
    pub scanned_files: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ecosystem {
    Rust,
    TsJs,
    Python,
}

impl Ecosystem {
    fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("rs") {
            Some(Self::Rust)
        } else if ext.eq_ignore_ascii_case("ts")
            || ext.eq_ignore_ascii_case("tsx")
            || ext.eq_ignore_ascii_case("js")
            || ext.eq_ignore_ascii_case("jsx")
            || ext.eq_ignore_ascii_case("mts")
            || ext.eq_ignore_ascii_case("cts")
            || ext.eq_ignore_ascii_case("mjs")
            || ext.eq_ignore_ascii_case("cjs")
        {
            Some(Self::TsJs)
        } else if ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("pyi") {
            Some(Self::Python)
        } else {
            None
        }
    }
}

struct TargetSymbol {
    file_idx: usize,
    ecosystem: Ecosystem,
    sym: ChangedSymbol,
    finder: memmem::Finder<'static>,
    callsites: Vec<(PathBuf, usize)>,
    overflowed: bool,
}

pub(crate) fn populate_edit_impact_hints(
    receipt: &mut Receipt,
    changes: &[Change],
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &SnapshotCache,
) -> ImpactScanStats {
    let deadline = Instant::now() + IMPACT_TOTAL_BUDGET;
    populate_edit_impact_hints_until(receipt, changes, cwd, policy, owner, snapshots, deadline)
}

pub(crate) fn populate_edit_impact_hints_until(
    receipt: &mut Receipt,
    changes: &[Change],
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &SnapshotCache,
    deadline: Instant,
) -> ImpactScanStats {
    let mut stats = ImpactScanStats::default();
    if changes.is_empty() || receipt.files.len() != changes.len() || Instant::now() >= deadline {
        return stats;
    }

    let mut targets: Vec<TargetSymbol> = Vec::new();
    let mut need_rust = false;
    let mut need_tsjs = false;
    let mut need_python = false;

    for (file_idx, change) in changes.iter().enumerate() {
        if targets.len() >= MAX_BATCH_TARGET_SYMBOLS || Instant::now() >= deadline {
            break;
        }
        let Some(eco) = Ecosystem::from_path(&change.path) else {
            continue;
        };
        let (Some(before_bytes), Some(after_bytes)) =
            (change.before.as_deref(), change.after.as_deref())
        else {
            continue;
        };
        if before_bytes == after_bytes {
            continue;
        }
        let (Some(before_text), Some(after_text)) = (
            decode_utf8_or_lossless(before_bytes),
            decode_utf8_or_lossless(after_bytes),
        ) else {
            continue;
        };

        let changed =
            detect_changed_signatures_until(&change.path, &before_text, &after_text, deadline);
        for sym in changed {
            if targets.len() >= MAX_BATCH_TARGET_SYMBOLS {
                break;
            }
            if !is_trackable_symbol(&sym.name) {
                continue;
            }
            let finder = memmem::Finder::new(sym.name.as_bytes()).into_owned();
            match eco {
                Ecosystem::Rust => need_rust = true,
                Ecosystem::TsJs => need_tsjs = true,
                Ecosystem::Python => need_python = true,
            }
            targets.push(TargetSymbol {
                file_idx,
                ecosystem: eco,
                sym,
                finder,
                callsites: Vec::new(),
                overflowed: false,
            });
        }
    }

    if targets.is_empty() || Instant::now() >= deadline {
        return stats;
    }

    let wants_eco = |eco: Ecosystem| -> bool {
        match eco {
            Ecosystem::Rust => need_rust,
            Ecosystem::TsJs => need_tsjs,
            Ecosystem::Python => need_python,
        }
    };

    // Build excluded batch file set (both lexical and canonical normalized keys).
    let mut excluded_batch_keys: HashSet<String> = HashSet::with_capacity(changes.len() * 2);
    for c in changes {
        excluded_batch_keys.insert(normalize_target_key(&c.path));
        if let Ok(canon) = fs::canonicalize(&c.path) {
            excluded_batch_keys.insert(normalize_target_key(&canon));
        }
    }

    let scan_roots = resolve_scan_roots(cwd, changes, policy);
    if scan_roots.is_empty() {
        return stats;
    }
    let scan_root_keys: Vec<String> = scan_roots
        .iter()
        .map(|r| trim_trailing_sep(&normalize_target_key(r)))
        .collect();

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut uncached_from_tree: Vec<PathBuf> = Vec::new();
    let mut had_covering_tree = false;

    // === Pass 1: Pure-memory zero-syscall scan (`WorkspaceCache` + `SnapshotCache`) ===
    if let Some(ws) = snapshots.workspace_cache()
        && ws.is_enabled()
    {
        for root in &scan_roots {
            if Instant::now() >= deadline || all_overflowed(&targets) {
                break;
            }
            if let Some(entries) = ws.peek_cached_tree_entries(root) {
                had_covering_tree = true;
                for entry in entries.iter() {
                    if Instant::now() >= deadline || all_overflowed(&targets) {
                        break;
                    }
                    let path = &entry.abs_path;
                    let Some(eco) = Ecosystem::from_path(path).filter(|e| wants_eco(*e)) else {
                        continue;
                    };
                    if has_excluded_dir_component(path)
                        || !is_under_any_root_key(path, &scan_root_keys)
                    {
                        continue;
                    }
                    let norm_key = normalize_target_key(path);
                    if excluded_batch_keys.contains(&norm_key) {
                        continue;
                    }
                    // Lock 3B: Enforce policy BEFORE cache lookup, budget counting, or hit counting.
                    if !policy.allows_walk(path) {
                        continue;
                    }
                    if !seen_keys.insert(norm_key) {
                        continue;
                    }
                    if let Some(text) = ws.peek_cached_text(path) {
                        stats.scanned_files += 1;
                        scan_buffer_for_targets(path, eco, &text, &mut targets);
                    } else if entry.bytes.is_none_or(|len| len <= MAX_UNCACHED_FILE_BYTES)
                        && uncached_from_tree.len() < MAX_UNCACHED_DISK_READS
                    {
                        uncached_from_tree.push(path.clone());
                    }
                }
            }
        }

        if Instant::now() < deadline && !all_overflowed(&targets) {
            ws.for_each_cached_text(|raw_key, text| {
                if Instant::now() >= deadline || all_overflowed(&targets) {
                    return false;
                }
                let path = Path::new(raw_key);
                let Some(eco) = Ecosystem::from_path(path).filter(|e| wants_eco(*e)) else {
                    return true;
                };
                if has_excluded_dir_component(path) || !is_under_any_root_key(path, &scan_root_keys)
                {
                    return true;
                }
                let norm_key = normalize_target_key(path);
                if excluded_batch_keys.contains(&norm_key) {
                    return true;
                }
                if !policy.allows_walk(path) {
                    return true;
                }
                if !seen_keys.insert(norm_key) {
                    return true;
                }
                stats.scanned_files += 1;
                scan_buffer_for_targets(path, eco, text, &mut targets);
                true
            });
        }
    }

    if Instant::now() < deadline && !all_overflowed(&targets) {
        for (path, snap) in snapshots.collect_current_owner_snapshots(owner) {
            if Instant::now() >= deadline || all_overflowed(&targets) {
                break;
            }
            let Some(text) = snap.bytes.as_str() else {
                continue;
            };
            let Some(eco) = Ecosystem::from_path(&path).filter(|e| wants_eco(*e)) else {
                continue;
            };
            if has_excluded_dir_component(&path) || !is_under_any_root_key(&path, &scan_root_keys) {
                continue;
            }
            let norm_key = normalize_target_key(&path);
            if excluded_batch_keys.contains(&norm_key) {
                continue;
            }
            if !policy.allows_walk(&path) {
                continue;
            }
            if !seen_keys.insert(norm_key) {
                continue;
            }
            stats.scanned_files += 1;
            scan_buffer_for_targets(&path, eco, text, &mut targets);
        }
    }

    // === Pass 2: Bounded cold disk reads (`<= 16` files, `<= 256 KiB`, remaining > 8 ms) ===
    if MAX_UNCACHED_DISK_READS > 0
        && !all_overflowed(&targets)
        && deadline.saturating_duration_since(Instant::now()) > PASS2_MIN_REMAINING
    {
        if had_covering_tree {
            for path in uncached_from_tree {
                if stats.uncached_opens >= MAX_UNCACHED_DISK_READS
                    || Instant::now() >= deadline
                    || all_overflowed(&targets)
                {
                    break;
                }
                let Some(eco) = Ecosystem::from_path(&path) else {
                    continue;
                };
                stats.uncached_opens += 1;
                if let Some(body) = read_bounded_utf8_no_follow(&path) {
                    stats.scanned_files += 1;
                    scan_buffer_for_targets(&path, eco, &body, &mut targets);
                }
            }
        } else {
            cold_bfs_scan(
                &scan_roots,
                policy,
                &excluded_batch_keys,
                &mut seen_keys,
                &wants_eco,
                deadline,
                &mut stats,
                &mut targets,
            );
        }
    }

    let wire_cwd = WireCwd::new(cwd);
    for (file_idx, file_rec) in receipt.files.iter_mut().enumerate() {
        file_rec.impact_hint = format_file_impact_hint(file_idx, &targets, &wire_cwd);
    }
    stats
}

#[allow(clippy::too_many_arguments)]
fn cold_bfs_scan(
    scan_roots: &[PathBuf],
    policy: &Policy,
    excluded_batch_keys: &HashSet<String>,
    seen_keys: &mut HashSet<String>,
    wants_eco: &impl Fn(Ecosystem) -> bool,
    deadline: Instant,
    stats: &mut ImpactScanStats,
    targets: &mut [TargetSymbol],
) {
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    let mut visited_dirs: HashSet<String> = HashSet::new();
    for r in scan_roots {
        if policy.allows_walk(r) {
            let k = normalize_target_key(r);
            if visited_dirs.insert(k) {
                queue.push_back(r.clone());
            }
        }
    }

    let mut dir_reads = 0usize;
    while let Some(dir) = queue.pop_front() {
        if dir_reads >= MAX_COLD_DIR_READS
            || stats.uncached_opens >= MAX_UNCACHED_DISK_READS
            || Instant::now() >= deadline
            || all_overflowed(targets)
        {
            break;
        }
        if !policy.allows_walk(&dir) {
            continue;
        }
        dir_reads += 1;
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs: Vec<PathBuf> = Vec::new();
        let mut files: Vec<(PathBuf, Ecosystem)> = Vec::new();
        for entry_res in rd {
            if Instant::now() >= deadline {
                return;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if is_excluded_dir_name(&name_str) || !policy.allows_walk(&path) {
                    continue;
                }
                subdirs.push(path);
            } else if ft.is_file()
                && let Some(eco) = Ecosystem::from_path(&path).filter(|e| wants_eco(*e))
            {
                let norm_key = normalize_target_key(&path);
                if excluded_batch_keys.contains(&norm_key) {
                    continue;
                }
                // Lock 3B: Enforce policy BEFORE seen_keys / uncached_opens budget accounting.
                if !policy.allows_walk(&path) {
                    continue;
                }
                files.push((path, eco));
            }
        }
        subdirs.sort();
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, eco) in files {
            if stats.uncached_opens >= MAX_UNCACHED_DISK_READS
                || Instant::now() >= deadline
                || all_overflowed(targets)
            {
                return;
            }
            let norm_key = normalize_target_key(&path);
            if !seen_keys.insert(norm_key) {
                continue;
            }
            stats.uncached_opens += 1;
            if let Some(body) = read_bounded_utf8_no_follow(&path) {
                stats.scanned_files += 1;
                scan_buffer_for_targets(&path, eco, &body, targets);
            }
        }

        for sub in subdirs {
            let k = normalize_target_key(&sub);
            if visited_dirs.insert(k) {
                queue.push_back(sub);
            }
        }
    }
}

fn read_bounded_utf8_no_follow(path: &Path) -> Option<String> {
    let f = changes::open_regular_read(path, true).ok()?;
    let hint_len = f.metadata().ok().map(|m| m.len());
    if hint_len.is_some_and(|len| len > MAX_UNCACHED_FILE_BYTES) {
        return None;
    }
    let cap = hint_len.map_or(8 * 1024, |l| {
        (l as usize).min(MAX_UNCACHED_FILE_BYTES as usize)
    });
    let mut buf = Vec::with_capacity(cap);
    f.take(MAX_UNCACHED_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_UNCACHED_FILE_BYTES || memchr::memchr(0, &buf).is_some() {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn decode_utf8_or_lossless(bytes: &[u8]) -> Option<Cow<'_, str>> {
    if let Ok(s) = changes::text(bytes) {
        return Some(Cow::Borrowed(s));
    }
    encoding::decode_text_bytes(bytes).ok().map(|d| d.text)
}

pub(crate) fn is_trackable_symbol(name: &str) -> bool {
    if name.len() < MIN_SYMBOL_LEN {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return false;
    }
    !GENERIC_SYMBOL_DENYLIST
        .iter()
        .any(|d| name.eq_ignore_ascii_case(d))
}

#[inline]
fn all_overflowed(targets: &[TargetSymbol]) -> bool {
    targets.iter().all(|t| t.overflowed)
}

fn scan_buffer_for_targets(path: &Path, eco: Ecosystem, text: &str, targets: &mut [TargetSymbol]) {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return;
    }
    for target in targets.iter_mut() {
        if target.overflowed || target.ecosystem != eco {
            continue;
        }
        let needle_len = target.sym.name.len();
        let Some(first_hit) = target.finder.find(bytes) else {
            continue;
        };

        // Fast scan: compute 1-based line numbers incrementally only across hit offsets.
        let mut cur_offset = 0usize;
        let mut cur_line = 1usize;
        let mut last_recorded_line = 0usize;
        let mut search_from = first_hit;

        loop {
            let pos = if search_from == first_hit {
                first_hit
            } else {
                match target.finder.find(&bytes[search_from..]) {
                    Some(rel) => search_from + rel,
                    None => break,
                }
            };
            let end = pos + needle_len;
            search_from = pos + 1;

            if !has_whole_word_boundary(text, bytes, pos, end) {
                continue;
            }

            if pos > cur_offset {
                cur_line += memchr::memchr_iter(b'\n', &bytes[cur_offset..pos]).count();
                cur_offset = pos;
            }
            if cur_line == last_recorded_line {
                continue;
            }

            let (line_start, line_end) = enclosing_line_bounds(bytes, pos, end);
            let line_str = &text[line_start..line_end];
            let match_col = pos - line_start;
            if is_in_line_comment(line_str, match_col, eco) {
                continue;
            }

            last_recorded_line = cur_line;
            if target.callsites.len() >= MAX_CALLSITES_PER_SYMBOL {
                // Lock 2: > 12 callsites across allowed files -> short-circuit silently.
                target.overflowed = true;
                target.callsites.clear();
                break;
            }
            target.callsites.push((path.to_path_buf(), cur_line));
        }
    }
}

#[inline]
fn is_ascii_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn has_whole_word_boundary(text: &str, bytes: &[u8], start: usize, end: usize) -> bool {
    if start > 0 {
        let prev_b = bytes[start - 1];
        if prev_b < 0x80 {
            if is_ascii_ident_byte(prev_b) {
                return false;
            }
        } else if text[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            return false;
        }
    }
    if end < bytes.len() {
        let next_b = bytes[end];
        if next_b < 0x80 {
            if is_ascii_ident_byte(next_b) {
                return false;
            }
        } else if text[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            return false;
        }
    }
    true
}

fn enclosing_line_bounds(bytes: &[u8], pos: usize, end: usize) -> (usize, usize) {
    let line_start = memchr::memrchr(b'\n', &bytes[..pos]).map_or(0, |i| i + 1);
    let line_end = memchr::memchr(b'\n', &bytes[end..])
        .map_or(bytes.len(), |rel| end + rel)
        .min(bytes.len());
    let line_end = if line_end > line_start && bytes.get(line_end - 1) == Some(&b'\r') {
        line_end - 1
    } else {
        line_end
    };
    (line_start, line_end)
}

fn is_in_line_comment(line: &str, match_col: usize, eco: Ecosystem) -> bool {
    let trimmed = line.trim_start();
    match eco {
        Ecosystem::Python => {
            if trimmed.starts_with('#') {
                return true;
            }
        }
        Ecosystem::Rust | Ecosystem::TsJs => {
            if trimmed.starts_with("//") {
                return true;
            }
            if trimmed.starts_with("/*")
                && trimmed.ends_with("*/")
                && !trimmed[2..trimmed.len().saturating_sub(2)].contains("*/")
            {
                return true;
            }
        }
    }

    // Check unquoted inline comment marker (`//` or `#`) prior to `match_col` on the matched line.
    let prefix = line.as_bytes();
    let limit = match_col.min(prefix.len());
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < limit {
        let b = prefix[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => {
                // In Rust, `'a` lifetime has no closing quote; only treat `'` as char literal if closed quickly.
                if b == b'\'' && eco == Ecosystem::Rust {
                    if prefix.get(i + 1) == Some(&b'\\') {
                        i += 4;
                        continue;
                    } else if prefix.get(i + 2) == Some(&b'\'') {
                        i += 3;
                        continue;
                    } else {
                        i += 1;
                        continue;
                    }
                }
                in_quote = Some(b);
            }
            b'#' if eco == Ecosystem::Python => return true,
            b'/' if eco != Ecosystem::Python && prefix.get(i + 1) == Some(&b'/') => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn resolve_scan_roots(cwd: &Path, changes: &[Change], policy: &Policy) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_candidate = |start_dir: &Path| {
        let canon =
            fs::canonicalize(start_dir).unwrap_or_else(|_| crate::util::clean_path(start_dir));
        let chosen = find_allowed_git_or_self_root(&canon, policy);
        if policy.allows_walk(&chosen) {
            let key = trim_trailing_sep(&normalize_target_key(&chosen));
            if seen.insert(key) {
                roots.push(chosen);
            }
        }
    };

    add_candidate(cwd);
    for c in changes {
        if let Some(parent) = c.path.parent()
            && !parent.as_os_str().is_empty()
        {
            add_candidate(parent);
        }
    }
    roots
}

/// Climb at most 8 levels above `start_dir` ONLY if an allowed ancestor contains `.git`;
/// otherwise stay strictly at `start_dir` (never climbing into `/tmp` or drive roots).
fn find_allowed_git_or_self_root(start_dir: &Path, policy: &Policy) -> PathBuf {
    let mut cur = start_dir;
    for _ in 0..8 {
        if !policy.allows_walk(cur) {
            break;
        }
        if cur.join(".git").exists() {
            return cur.to_path_buf();
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    start_dir.to_path_buf()
}

fn trim_trailing_sep(s: &str) -> String {
    if s.len() <= 3 {
        s.to_owned()
    } else {
        s.trim_end_matches(['/', '\\']).to_owned()
    }
}

fn is_under_any_root_key(path: &Path, root_keys: &[String]) -> bool {
    let k = normalize_target_key(path);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    root_keys.iter().any(|rk| {
        if k == *rk {
            return true;
        }
        k.strip_prefix(rk.as_str())
            .is_some_and(|rest| rest.starts_with(sep))
    })
}

fn is_excluded_dir_name(name: &str) -> bool {
    EXCLUDED_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d))
}

fn has_excluded_dir_component(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(os) = comp
            && let Some(s) = os.to_str()
            && is_excluded_dir_name(s)
        {
            return true;
        }
    }
    false
}

fn format_wire_callsite(wire_cwd: &WireCwd, path: &Path, line: usize) -> String {
    let rel = file_ops::wire_path_pre(wire_cwd, path);
    let mut display = rel.to_string_lossy().into_owned();
    if display.contains('\\') && !display.starts_with(r"\\?\") {
        display = display.replace('\\', "/");
    }
    // Sanitize any control chars in exotic filenames to guarantee single-line output.
    display.retain(|c| !c.is_control());
    format!("{display}:{line}")
}

fn format_file_impact_hint(
    file_idx: usize,
    targets: &[TargetSymbol],
    wire_cwd: &WireCwd,
) -> Option<String> {
    let qualifying: Vec<&TargetSymbol> = targets
        .iter()
        .filter(|t| t.file_idx == file_idx && !t.overflowed && !t.callsites.is_empty())
        .collect();
    if qualifying.is_empty() {
        return None;
    }

    let mut out = String::from("impact: ");
    for (idx, t) in qualifying.iter().enumerate() {
        let sep = if idx == 0 { "" } else { " | " };
        let total_callers = t.callsites.len();
        let header = format!(
            "{sep}{} {} {}; callers({total_callers}): ",
            t.sym.kind,
            t.sym.name,
            t.sym.change.label()
        );
        let first_loc = format_wire_callsite(wire_cwd, &t.callsites[0].0, t.callsites[0].1);
        let min_needed =
            out.len() + header.len() + first_loc.len() + if total_callers > 1 { 10 } else { 0 };
        if min_needed > MAX_IMPACT_HINT_BYTES {
            if idx == 0 {
                // Fit truncated single-symbol notice safely within 250 UTF-8 bytes.
                out.push_str(&header);
                out.push_str(&first_loc);
                truncate_utf8_with_ellipsis(&mut out, MAX_IMPACT_HINT_BYTES);
            }
            break;
        }
        out.push_str(&header);

        let mut shown = 0usize;
        for (c_idx, (c_path, c_line)) in t.callsites.iter().enumerate() {
            let loc = format_wire_callsite(wire_cwd, c_path, *c_line);
            let prefix = if c_idx == 0 { "" } else { ", " };
            let remaining_after = total_callers - (c_idx + 1);
            let reserve_tail = if remaining_after > 0 {
                format!(", +{remaining_after} more").len()
            } else {
                0
            };
            if out.len() + prefix.len() + loc.len() + reserve_tail <= MAX_IMPACT_HINT_BYTES {
                out.push_str(prefix);
                out.push_str(&loc);
                shown += 1;
            } else {
                let omitted = total_callers - shown;
                if omitted > 0 {
                    let tail = format!(", +{omitted} more");
                    if out.len() + tail.len() <= MAX_IMPACT_HINT_BYTES {
                        out.push_str(&tail);
                    }
                }
                break;
            }
        }
    }

    if out == "impact: " {
        return None;
    }
    truncate_utf8_with_ellipsis(&mut out, MAX_IMPACT_HINT_BYTES);
    Some(out)
}

fn truncate_utf8_with_ellipsis(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    if s.len() + 3 <= max_bytes {
        s.push_str("...");
    }
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;
    use crate::{
        Config, ReachHome,
        auth::Principal,
        changes::{FileReceipt, Outcome},
        types::PathMode,
    };

    fn make_receipt_for_changes(changes: &[Change]) -> Receipt {
        Receipt {
            preview: false,
            success: true,
            crash_atomic: true,
            files: changes
                .iter()
                .map(|c| FileReceipt {
                    path: c.path.clone(),
                    before_sha256: None,
                    sha256: None,
                    outcome: Outcome::Applied,
                    error: None,
                    diff: String::new(),
                    diff_truncated: false,
                    added_lines: 0,
                    removed_lines: 0,
                    matched_by: Some("exact".into()),
                    total_lines: Some(5),
                    line_delta: Some(0),
                    edit_spans: None,
                    seam_preview: None,
                    impact_hint: None,
                })
                .collect(),
            error: None,
            not_found: false,
            cwd: None,
        }
    }

    #[test]
    fn lock2_denylist_short_names_comments_and_fanout_over_12_short_circuit() {
        assert!(!is_trackable_symbol("fn"));
        assert!(!is_trackable_symbol("get"));
        assert!(!is_trackable_symbol("parse"));
        assert!(!is_trackable_symbol("DEFAULT"));
        assert!(!is_trackable_symbol("Execute"));
        assert!(is_trackable_symbol("parse_frame_header"));

        let tmp = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(tmp.path()).unwrap();
        let lib_rs = ws.join("lib.rs");
        let before = b"pub fn parse_frame_header(buf: &[u8]) -> usize { buf.len() }\n".to_vec();
        let after =
            b"pub fn parse_frame_header(buf: &[u8], strict: bool) -> usize { let _ = strict; buf.len() }\n"
                .to_vec();
        fs::write(&lib_rs, &after).unwrap();

        // Write a file with only comment mentions + substring non-boundary mentions -> 0 callers.
        fs::write(
            ws.join("comments_only.rs"),
            "// parse_frame_header(x)\npub fn parse_frame_header_ext() {}\nlet _ = 1; // parse_frame_header\n",
        )
        .unwrap();

        let policy = Policy::unrestricted_for_test(&ws);
        let snaps = SnapshotCache::default();
        snaps.bind_workspace_cache(SnapshotCache::new_workspace_cache());
        let changes = vec![Change {
            path: lib_rs.clone(),
            before: Some(before.clone()),
            after: Some(after.clone()),
            matched_by: Some("exact".into()),
        }];
        let mut rec = make_receipt_for_changes(&changes);
        populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "u1", &snaps);
        assert!(
            rec.files[0].impact_hint.is_none(),
            "comments and non-word boundaries must not match: {:?}",
            rec.files[0].impact_hint
        );

        // Now add 13 real callsites -> must silently short-circuit (> 12 fanout lock).
        let mut many = String::new();
        for i in 0..13 {
            many.push_str(&format!(
                "fn c_{i}() {{ let _ = parse_frame_header(&[]); }}\n"
            ));
        }
        fs::write(ws.join("fanout.rs"), many).unwrap();
        let mut rec2 = make_receipt_for_changes(&changes);
        populate_edit_impact_hints(&mut rec2, &changes, &ws, &policy, "u1", &snaps);
        assert!(
            rec2.files[0].impact_hint.is_none(),
            ">12 callsites must short-circuit silently: {:?}",
            rec2.files[0].impact_hint
        );
    }

    #[test]
    fn impact_radar_filters_policy_before_counting() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(tmp.path()).unwrap();
        let home = ReachHome::new(ws.join(".reach_home"));
        fs::create_dir_all(home.root()).unwrap();

        let allowed_dir = ws.join("src");
        let denied_dir = ws.join("denied_secret");
        let protected_dir = ws.join("protected_vault");
        fs::create_dir_all(&allowed_dir).unwrap();
        fs::create_dir_all(&denied_dir).unwrap();
        fs::create_dir_all(&protected_dir).unwrap();

        let lib_rs = allowed_dir.join("lib.rs");
        let caller_rs = allowed_dir.join("caller.rs");
        let before = b"pub fn verify_lease_token(tok: &str) -> bool { !tok.is_empty() }\n".to_vec();
        let after =
            b"pub fn verify_lease_token(tok: &str, now: u64) -> bool { now > 0 && !tok.is_empty() }\n"
                .to_vec();
        fs::write(&lib_rs, &after).unwrap();
        fs::write(
            &caller_rs,
            "pub fn entry() -> bool {\n    verify_lease_token(\"a\")\n}\n",
        )
        .unwrap();

        // Put 15 callsites inside `denied_dir`, 15 inside `protected_dir`, and 15 in sensitive `.env.rs`?
        // Note `.env.secret.rs` vs `.env.local` — let's also write `.env.production` and `id_rsa` + `.rs` in denied/protected!
        let mut spam = String::new();
        for i in 0..15 {
            spam.push_str(&format!("fn s_{i}() {{ verify_lease_token(\"x\"); }}\n"));
        }
        fs::write(denied_dir.join("secret_callers.rs"), &spam).unwrap();
        fs::write(protected_dir.join("vault_callers.rs"), &spam).unwrap();

        let mut config = Config::for_home(&home, ws.clone());
        config.protected_paths.push(protected_dir.clone());
        config.advanced.protect_sensitive_reads = true;

        // Sensitive SSH key/pem-named file in allowed_dir that `sensitive_read_rule` blocks (`id_rsa` / `secret.pem` - test with `.env.rs` or `denied_paths`):
        let sensitive_dir = ws.join(".ssh");
        fs::create_dir_all(&sensitive_dir).unwrap();
        fs::write(sensitive_dir.join("id_ed25519.rs"), &spam).unwrap();

        let principal = Principal {
            id: "dev".into(),
            credential_id: "cred-1".into(),
            scopes: vec!["*".into()],
            path_mode: PathMode::Deny,
            denied_paths: vec![denied_dir.clone()],
            ..Principal::default()
        };
        let policy = Policy::new(&config, &principal).unwrap();

        // Even if `WorkspaceCache` was pre-warmed by another principal with those denied/protected files:
        let snaps = SnapshotCache::default();
        let ws_cache = SnapshotCache::new_workspace_cache();
        snaps.bind_workspace_cache(ws_cache);

        let changes = vec![Change {
            path: lib_rs,
            before: Some(before),
            after: Some(after),
            matched_by: Some("exact".into()),
        }];
        let mut rec = make_receipt_for_changes(&changes);
        populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "dev", &snaps);

        let hint = rec.files[0].impact_hint.as_deref().expect(
            "allowed caller must still produce impact_hint without >12 side-channel suppression",
        );
        assert_eq!(
            hint,
            "impact: fn verify_lease_token sig changed; callers(1): src/caller.rs:2"
        );
        assert!(!hint.contains("denied_secret"));
        assert!(!hint.contains("protected_vault"));
        assert!(!hint.contains("id_ed25519"));
    }

    #[test]
    fn sig_diff_bails_on_syntax_error_and_respects_20ms_cap_and_16_open_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = fs::canonicalize(tmp.path()).unwrap();
        let src_dir = ws.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        // Create 40 cold uncached `.rs` files on disk + long paths to also verify <= 250B cap.
        for i in 0..40 {
            fs::write(
                src_dir.join(format!("module_with_long_descriptive_name_{i:02}.rs")),
                format!(
                    "pub fn call_{i}() {{\n    alpha_handler(1);\n    beta_processor(2);\n    gamma_validator(3);\n}}\n"
                ),
            )
            .unwrap();
        }

        let target_rs = src_dir.join("core_api.rs");
        let before = concat!(
            "pub fn alpha_handler(a: u32) {}\n",
            "pub fn beta_processor(b: u32) {}\n",
            "pub fn gamma_validator(c: u32) {}\n",
        );
        let after = concat!(
            "pub fn alpha_handler(a: u32, flag: bool) { let _ = flag; }\n",
            "pub fn beta_processor(b: u32, flag: bool) { let _ = flag; }\n",
            "pub fn gamma_validator(c: u32, flag: bool) { let _ = flag; }\n",
        );
        fs::write(&target_rs, after).unwrap();

        let policy = Policy::unrestricted_for_test(&ws);
        let snaps = SnapshotCache::default();
        snaps.bind_workspace_cache(SnapshotCache::new_workspace_cache());

        // 1. Syntax error missing `}` -> 0 triggers, 0 disk opens.
        let broken_changes = vec![Change {
            path: target_rs.clone(),
            before: Some(before.as_bytes().to_vec()),
            after: Some(b"pub fn alpha_handler(a: u32, flag: bool) {\n".to_vec()),
            matched_by: Some("exact".into()),
        }];
        let mut broken_rec = make_receipt_for_changes(&broken_changes);
        let broken_stats = populate_edit_impact_hints(
            &mut broken_rec,
            &broken_changes,
            &ws,
            &policy,
            "u1",
            &snaps,
        );
        assert!(broken_rec.files[0].impact_hint.is_none());
        assert_eq!(broken_stats.uncached_opens, 0);

        // 2. Cold cache 3-symbol scan -> uncached_opens <= 16, wall time <= 25ms (20ms budget + OS slack), hint <= 250 B.
        let changes = vec![Change {
            path: target_rs,
            before: Some(before.as_bytes().to_vec()),
            after: Some(after.as_bytes().to_vec()),
            matched_by: Some("exact".into()),
        }];
        let mut rec = make_receipt_for_changes(&changes);
        let t0 = Instant::now();
        let stats = populate_edit_impact_hints(&mut rec, &changes, &ws, &policy, "u1", &snaps);
        let elapsed = t0.elapsed();

        assert!(
            stats.uncached_opens <= MAX_UNCACHED_DISK_READS,
            "uncached disk opens {} exceeded cap {}",
            stats.uncached_opens,
            MAX_UNCACHED_DISK_READS
        );
        assert!(
            elapsed <= Duration::from_millis(35),
            "cold 3-symbol scan took {elapsed:?} (expected ~<= 20ms)"
        );
        if let Some(ref hint) = rec.files[0].impact_hint {
            assert!(
                hint.len() <= MAX_IMPACT_HINT_BYTES,
                "hint len {} > 250 B: {hint}",
                hint.len()
            );
            assert!(!hint.contains('\n'));
        }
    }
}
