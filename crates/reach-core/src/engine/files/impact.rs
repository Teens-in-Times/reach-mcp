//! 4-Lock passive cross-file callsite impact radar for `edit` receipts.
//!
//! - **Lock 1**: Triggered strictly on syntax-clean substantive signature changes or targeted
//!   symbol removals (`outline::detect_changed_signatures_until`).
//! - **Lock 2**: Denylists generic/short names (`< 4` bytes or 40-word common table), requires
//!   whole-word non-comment/non-string identifier matches, and silently drops high-fanout symbols
//!   (`> 12` hits).
//! - **Lock 3**: Excludes all files mutated in the same `edit` batch, enforces zero-syscall
//!   `policy.allows_walk` **before** reading, budget accounting, or hit counting (zero existence
//!   or fanout side-channels), and never runs when `!can_read`.
//! - **Lock 4**: Single shared `20 ms` hard deadline across AST diff + Pass 1 (`SnapshotCache` /
//!   `WorkspaceCache` memory scan) + Pass 2 (`<= 16` bounded cold disk reads `<= 256 KiB`),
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
const MAX_BATCH_TARGET_SYMBOLS: usize = 3;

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

    // Build excluded batch file set (relative, cwd-joined lexical, and canonical normalized keys).
    let mut excluded_batch_keys: HashSet<String> = HashSet::with_capacity(changes.len() * 3);
    for c in changes {
        excluded_batch_keys.insert(normalize_target_key(&c.path));
        let resolved = if c.path.is_absolute() {
            c.path.clone()
        } else {
            cwd.join(&c.path)
        };
        excluded_batch_keys.insert(normalize_target_key(&resolved));
        if let Ok(canon) = fs::canonicalize(&resolved) {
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
    let mut uncovered_roots: Vec<PathBuf> = scan_roots.clone();

    // === Pass 1A: Pure-memory `SnapshotCache` first (so `TreeRecord` never wastes Pass 2 disk
    //              slots on files already resident in the caller's session snapshots) ===
    if Instant::now() < deadline && !all_overflowed(&targets) {
        for (idx, (path, snap)) in snapshots
            .collect_current_owner_snapshots_until(owner, deadline)
            .into_iter()
            .enumerate()
        {
            if all_overflowed(&targets) || ((idx & 31) == 0 && Instant::now() >= deadline) {
                break;
            }
            let Some(text) = snap.bytes.as_str() else {
                continue;
            };
            let Some(eco) = Ecosystem::from_path(&path).filter(|e| wants_eco(*e)) else {
                continue;
            };
            if !is_scannable_under_roots(&path, &scan_roots, &scan_root_keys) {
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

    // === Pass 1B: Pure-memory zero-syscall `WorkspaceCache` (`TreeRecord` + conditional shard sweep) ===
    if let Some(ws) = snapshots.workspace_cache()
        && ws.is_enabled()
        && Instant::now() < deadline
        && !all_overflowed(&targets)
    {
        uncovered_roots.clear();
        for root in &scan_roots {
            if Instant::now() >= deadline || all_overflowed(&targets) {
                uncovered_roots.push(root.clone());
                continue;
            }
            if let Some(entries) = ws.peek_cached_tree_entries(root) {
                for (idx, entry) in entries.iter().enumerate() {
                    if all_overflowed(&targets) || ((idx & 31) == 0 && Instant::now() >= deadline) {
                        break;
                    }
                    let path = &entry.abs_path;
                    let Some(eco) = Ecosystem::from_path(path).filter(|e| wants_eco(*e)) else {
                        continue;
                    };
                    if !is_scannable_under_roots(path, &scan_roots, &scan_root_keys) {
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
            } else {
                uncovered_roots.push(root.clone());
            }
        }

        // Only sweep `ContentShard`s when at least one `scan_root` lacked a covering `TreeRecord`;
        // pre-filter by ecosystem, root subpath, and policy BEFORE cloning `Arc`s under shard lock.
        if !uncovered_roots.is_empty() && Instant::now() < deadline && !all_overflowed(&targets) {
            ws.for_each_cached_text_until(
                deadline,
                |candidate| {
                    Ecosystem::from_path(candidate).is_some_and(wants_eco)
                        && is_scannable_under_roots(candidate, &scan_roots, &scan_root_keys)
                        && policy.allows_walk(candidate)
                },
                |orig_path, raw_key, text| {
                    if all_overflowed(&targets) {
                        return false;
                    }
                    let path = orig_path.unwrap_or_else(|| Path::new(raw_key));
                    let Some(eco) = Ecosystem::from_path(path).filter(|e| wants_eco(*e)) else {
                        return true;
                    };
                    let norm_key = normalize_target_key(path);
                    if excluded_batch_keys.contains(&norm_key) {
                        return true;
                    }
                    if !seen_keys.insert(norm_key) {
                        return true;
                    }
                    stats.scanned_files += 1;
                    scan_buffer_for_targets(path, eco, text, &mut targets);
                    true
                },
            );
        }
    }

    // === Pass 2: Bounded cold disk reads (`<= 16` files, `<= 256 KiB`, remaining > 8 ms) ===
    if MAX_UNCACHED_DISK_READS > 0
        && !all_overflowed(&targets)
        && deadline.saturating_duration_since(Instant::now()) > PASS2_MIN_REMAINING
    {
        for path in uncached_from_tree {
            if stats.uncached_opens >= MAX_UNCACHED_DISK_READS
                || Instant::now() >= deadline
                || all_overflowed(&targets)
            {
                break;
            }
            // Pre-check leaf symlink/reparse point before canonicalization or slot accounting.
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
                continue;
            }
            let Some(eco) = Ecosystem::from_path(&path) else {
                continue;
            };
            // Re-verify canonical target against policy to block intermediate junction/symlink escapes.
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            let norm_key = normalize_target_key(&path);
            let canon_key = normalize_target_key(&canon);
            if excluded_batch_keys.contains(&canon_key) || !policy.allows_walk(&canon) {
                continue;
            }
            if canon_key != norm_key && !seen_keys.insert(canon_key) {
                continue;
            }
            stats.uncached_opens += 1;
            if let Some(body) = read_bounded_utf8_no_follow(&canon) {
                stats.scanned_files += 1;
                scan_buffer_for_targets(&path, eco, &body, &mut targets);
            }
        }
        if !uncovered_roots.is_empty()
            && stats.uncached_opens < MAX_UNCACHED_DISK_READS
            && Instant::now() < deadline
            && !all_overflowed(&targets)
        {
            cold_bfs_scan(
                &uncovered_roots,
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
        file_rec.impact_hint =
            format_file_impact_hint(file_idx, &targets, cwd, &wire_cwd, &scan_roots);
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
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if is_symlink_or_reparse_meta(&meta) {
                continue;
            }
            let ft = meta.file_type();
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
            if !seen_keys.insert(norm_key.clone()) {
                continue;
            }
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            let canon_key = normalize_target_key(&canon);
            if excluded_batch_keys.contains(&canon_key) || !policy.allows_walk(&canon) {
                continue;
            }
            if canon_key != norm_key && !seen_keys.insert(canon_key) {
                continue;
            }
            stats.uncached_opens += 1;
            if let Some(body) = read_bounded_utf8_no_follow(&canon) {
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
        (l as usize).min(MAX_UNCACHED_FILE_BYTES as usize) + 1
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexMode {
    Code,
    LineComment,
    BlockComment { depth: u32 },
    SingleLineString { quote: u8 },
    RustString,
    RustRawString { hashes: usize },
    PyTripleString { quote: u8 },
    JsTemplate,
    JsRegex { in_class: bool },
}

/// Monotonic single-pass O(N) lexical scanner across `text` that tracks `1`-based line numbers and
/// skips identifier occurrences inside line comments (`//`, `#`), single/multi-line block comments
/// (`/* ... */`, nested in Rust), string/char/regex literals, Rust raw strings (`r#"..."#`), and
/// Python triple-quoted docstrings (`"""..."""`, `'''...'''`), while keeping JS `${...}`
/// template interpolations active as code.
struct LexScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    eco: Ecosystem,
    idx: usize,
    line: usize,
    mode: LexMode,
    js_tpl_braces: [u32; 8],
    js_tpl_depth: usize,
    ts_can_start_regex: bool,
}

impl<'a> LexScanner<'a> {
    fn new(text: &'a str, eco: Ecosystem) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            eco,
            idx: 0,
            line: 1,
            mode: LexMode::Code,
            js_tpl_braces: [0; 8],
            js_tpl_depth: 0,
            ts_can_start_regex: true,
        }
    }

    #[inline]
    fn is_in_code(&self) -> bool {
        self.mode == LexMode::Code
    }

    fn advance_to(&mut self, target_pos: usize) {
        let bytes = self.bytes;
        let limit = target_pos.min(bytes.len());
        while self.idx < limit {
            let b = bytes[self.idx];
            if b == b'\n' {
                self.line += 1;
                self.idx += 1;
                if matches!(
                    self.mode,
                    LexMode::LineComment
                        | LexMode::SingleLineString { .. }
                        | LexMode::JsRegex { .. }
                ) {
                    self.mode = LexMode::Code;
                }
                continue;
            }

            match self.mode {
                LexMode::LineComment => {
                    if let Some(rel_nl) = memchr::memchr(b'\n', &bytes[self.idx..limit]) {
                        self.idx += rel_nl;
                    } else {
                        self.idx = limit;
                    }
                }
                LexMode::BlockComment { mut depth } => {
                    if self.eco == Ecosystem::Rust
                        && b == b'/'
                        && bytes.get(self.idx + 1) == Some(&b'*')
                    {
                        depth = depth.saturating_add(1);
                        self.mode = LexMode::BlockComment { depth };
                        self.idx += 2;
                    } else if b == b'*' && bytes.get(self.idx + 1) == Some(&b'/') {
                        if depth <= 1 {
                            self.mode = LexMode::Code;
                        } else {
                            self.mode = LexMode::BlockComment { depth: depth - 1 };
                        }
                        self.idx += 2;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::SingleLineString { quote } => {
                    if b == b'\\' {
                        if bytes.get(self.idx + 1) == Some(&b'\n') {
                            self.line += 1;
                            self.idx += 2;
                        } else if bytes.get(self.idx + 1) == Some(&b'\r')
                            && bytes.get(self.idx + 2) == Some(&b'\n')
                        {
                            self.line += 1;
                            self.idx += 3;
                        } else if self.idx + 1 < bytes.len() {
                            self.idx += 2;
                        } else {
                            self.idx += 1;
                        }
                    } else if b == quote {
                        self.mode = LexMode::Code;
                        self.ts_can_start_regex = false;
                        self.idx += 1;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::JsRegex { in_class } => {
                    if b == b'\\' {
                        if self.idx + 1 < bytes.len() && bytes[self.idx + 1] != b'\n' {
                            self.idx += 2;
                        } else {
                            self.idx += 1;
                        }
                    } else if b == b'[' && !in_class {
                        self.mode = LexMode::JsRegex { in_class: true };
                        self.idx += 1;
                    } else if b == b']' && in_class {
                        self.mode = LexMode::JsRegex { in_class: false };
                        self.idx += 1;
                    } else if b == b'/' && !in_class {
                        self.mode = LexMode::Code;
                        self.ts_can_start_regex = false;
                        self.idx += 1;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::RustString => {
                    if b == b'\\' {
                        if self.idx + 1 < bytes.len() {
                            if bytes[self.idx + 1] == b'\n' {
                                self.line += 1;
                            }
                            self.idx += 2;
                        } else {
                            self.idx += 1;
                        }
                    } else if b == b'"' {
                        self.mode = LexMode::Code;
                        self.idx += 1;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::RustRawString { hashes } => {
                    if b == b'"' && has_n_hashes_at(bytes, self.idx + 1, hashes) {
                        self.idx += 1 + hashes;
                        self.mode = LexMode::Code;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::PyTripleString { quote } => {
                    if b == b'\\' {
                        if self.idx + 1 < bytes.len() {
                            if bytes[self.idx + 1] == b'\n' {
                                self.line += 1;
                            }
                            self.idx += 2;
                        } else {
                            self.idx += 1;
                        }
                    } else if b == quote
                        && bytes.get(self.idx + 1) == Some(&quote)
                        && bytes.get(self.idx + 2) == Some(&quote)
                    {
                        self.idx += 3;
                        self.mode = LexMode::Code;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::JsTemplate => {
                    if b == b'\\' {
                        if self.idx + 1 < bytes.len() {
                            if bytes[self.idx + 1] == b'\n' {
                                self.line += 1;
                            }
                            self.idx += 2;
                        } else {
                            self.idx += 1;
                        }
                    } else if b == b'`' {
                        self.mode = LexMode::Code;
                        self.ts_can_start_regex = false;
                        self.idx += 1;
                    } else if b == b'$' && bytes.get(self.idx + 1) == Some(&b'{') {
                        if self.js_tpl_depth < self.js_tpl_braces.len() {
                            self.js_tpl_braces[self.js_tpl_depth] = 1;
                            self.js_tpl_depth += 1;
                        }
                        self.mode = LexMode::Code;
                        self.ts_can_start_regex = true;
                        self.idx += 2;
                    } else {
                        self.idx += 1;
                    }
                }
                LexMode::Code => {
                    self.step_code_byte(b);
                }
            }
        }
    }

    fn step_code_byte(&mut self, b: u8) {
        let bytes = self.bytes;
        let i = self.idx;
        match self.eco {
            Ecosystem::Rust => match b {
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    self.mode = LexMode::LineComment;
                    self.idx += 2;
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    self.mode = LexMode::BlockComment { depth: 1 };
                    self.idx += 2;
                }
                b'r' | b'b' | b'c'
                    if (i == 0 || !is_ascii_ident_byte(bytes[i - 1]))
                        && let Some((after_open_quote, hashes)) =
                            try_parse_rust_raw_string_open(bytes, i) =>
                {
                    self.mode = LexMode::RustRawString { hashes };
                    self.idx = after_open_quote;
                }
                b'"' => {
                    self.mode = LexMode::RustString;
                    self.idx += 1;
                }
                b'\'' => {
                    if let Some(after_char) = try_skip_rust_char_literal(self.text, bytes, i) {
                        self.idx = after_char;
                    } else {
                        self.idx += 1;
                    }
                }
                _ => self.idx += 1,
            },
            Ecosystem::TsJs => match b {
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    self.mode = LexMode::LineComment;
                    self.idx += 2;
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    self.mode = LexMode::BlockComment { depth: 1 };
                    self.idx += 2;
                }
                b'/' if self.ts_can_start_regex
                    && !(i > 0
                        && bytes[i - 1] == b'<'
                        && bytes
                            .get(i + 1)
                            .is_some_and(|&n| is_ascii_ident_byte(n) || n == b'>')) =>
                {
                    self.mode = LexMode::JsRegex { in_class: false };
                    self.idx += 1;
                }
                b'"' | b'\'' => {
                    self.mode = LexMode::SingleLineString { quote: b };
                    self.idx += 1;
                }
                b'`' => {
                    self.mode = LexMode::JsTemplate;
                    self.idx += 1;
                }
                b'{' => {
                    if self.js_tpl_depth > 0 {
                        let top = self.js_tpl_depth - 1;
                        self.js_tpl_braces[top] = self.js_tpl_braces[top].saturating_add(1);
                    }
                    self.ts_can_start_regex = true;
                    self.idx += 1;
                }
                b'}' => {
                    if self.js_tpl_depth > 0 {
                        let top = self.js_tpl_depth - 1;
                        if self.js_tpl_braces[top] <= 1 {
                            self.js_tpl_depth -= 1;
                            self.mode = LexMode::JsTemplate;
                        } else {
                            self.js_tpl_braces[top] -= 1;
                        }
                    }
                    self.ts_can_start_regex = false;
                    self.idx += 1;
                }
                b' ' | b'\t' | b'\r' => {
                    self.idx += 1;
                }
                b')' | b']' => {
                    self.ts_can_start_regex = false;
                    self.idx += 1;
                }
                c if is_ascii_ident_byte(c) => {
                    let kw_start = i;
                    let mut end = i + 1;
                    while end < bytes.len() && is_ascii_ident_byte(bytes[end]) {
                        end += 1;
                    }
                    let word = &bytes[kw_start..end];
                    self.ts_can_start_regex = matches!(
                        word,
                        b"return"
                            | b"throw"
                            | b"case"
                            | b"typeof"
                            | b"void"
                            | b"delete"
                            | b"yield"
                            | b"await"
                            | b"in"
                            | b"of"
                            | b"instanceof"
                            | b"new"
                    );
                    self.idx = end;
                }
                _ => {
                    self.ts_can_start_regex = true;
                    self.idx += 1;
                }
            },
            Ecosystem::Python => match b {
                b'#' => {
                    self.mode = LexMode::LineComment;
                    self.idx += 1;
                }
                b'"' | b'\'' => {
                    if bytes.get(i + 1) == Some(&b) && bytes.get(i + 2) == Some(&b) {
                        self.mode = LexMode::PyTripleString { quote: b };
                        self.idx += 3;
                    } else {
                        self.mode = LexMode::SingleLineString { quote: b };
                        self.idx += 1;
                    }
                }
                _ => self.idx += 1,
            },
        }
    }
}

fn has_n_hashes_at(bytes: &[u8], start: usize, count: usize) -> bool {
    bytes
        .get(start..start.saturating_add(count))
        .is_some_and(|slice| slice.iter().all(|&b| b == b'#'))
}

fn try_parse_rust_raw_string_open(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let r_pos = match bytes[start] {
        b'r' => start,
        b'b' | b'c' if bytes.get(start + 1) == Some(&b'r') => start + 1,
        _ => return None,
    };
    let mut cur = r_pos + 1;
    let mut hashes = 0usize;
    while cur < bytes.len() && bytes[cur] == b'#' && hashes <= 32 {
        hashes += 1;
        cur += 1;
    }
    if bytes.get(cur) == Some(&b'"') {
        Some((cur + 1, hashes))
    } else {
        None
    }
}

fn try_skip_rust_char_literal(text: &str, bytes: &[u8], quote_idx: usize) -> Option<usize> {
    let next = *bytes.get(quote_idx + 1)?;
    if next == b'\n' || next == b'\r' {
        return None;
    }
    if next == b'\\' {
        let escaped = *bytes.get(quote_idx + 2)?;
        if escaped == b'\n' || escaped == b'\r' {
            return None;
        }
        let max_end = (quote_idx + 14).min(bytes.len());
        let mut k = quote_idx + 3;
        while k < max_end {
            if bytes[k] == b'\n' || bytes[k] == b'\r' {
                return None;
            }
            if bytes[k] == b'\'' {
                return Some(k + 1);
            }
            k += 1;
        }
        return None;
    }
    if next == b'\'' {
        return Some(quote_idx + 2);
    }
    let ch = text.get(quote_idx + 1..)?.chars().next()?;
    if ch.is_ascii_alphanumeric() || ch == '_' {
        // Check whether immediately closed (`'x'`) vs lifetime (`'a`, `'static`).
        let close = quote_idx + 1 + ch.len_utf8();
        if bytes.get(close) == Some(&b'\'') {
            return Some(close + 1);
        }
        return None;
    }
    let close = quote_idx + 1 + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
}

/// Single-pass multi-target scan across `text`: initializes SIMD `memmem` cursors for the `<= 3`
/// active symbols in `eco` and advances a single shared `LexScanner` monotonically across hits.
fn scan_buffer_for_targets(path: &Path, eco: Ecosystem, text: &str, targets: &mut [TargetSymbol]) {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return;
    }

    struct TargetCursor {
        t_idx: usize,
        next_pos: Option<usize>,
        last_recorded_line: usize,
    }

    let mut cursors: Vec<TargetCursor> = Vec::with_capacity(MAX_BATCH_TARGET_SYMBOLS);
    for (t_idx, target) in targets.iter().enumerate() {
        if target.overflowed || target.ecosystem != eco {
            continue;
        }
        if let Some(first_hit) = target.finder.find(bytes) {
            cursors.push(TargetCursor {
                t_idx,
                next_pos: Some(first_hit),
                last_recorded_line: 0,
            });
        }
    }
    if cursors.is_empty() {
        return;
    }

    let mut scanner = LexScanner::new(text, eco);
    loop {
        let mut best_c_idx: Option<usize> = None;
        let mut best_pos = usize::MAX;
        for (c_idx, cur) in cursors.iter().enumerate() {
            if let Some(pos) = cur.next_pos
                && pos < best_pos
            {
                best_pos = pos;
                best_c_idx = Some(c_idx);
            }
        }
        let Some(c_idx) = best_c_idx else {
            break;
        };

        let t_idx = cursors[c_idx].t_idx;
        let needle_len = targets[t_idx].sym.name.len();
        let pos = best_pos;
        let end = pos + needle_len;
        let search_from = pos + 1;
        cursors[c_idx].next_pos = if search_from <= bytes.len() {
            targets[t_idx]
                .finder
                .find(&bytes[search_from..])
                .map(|rel| search_from + rel)
        } else {
            None
        };

        if !has_whole_word_boundary(text, bytes, pos, end) {
            continue;
        }

        scanner.advance_to(pos);
        if !scanner.is_in_code() {
            continue;
        }

        let cur_line = scanner.line;
        if cur_line == cursors[c_idx].last_recorded_line {
            continue;
        }
        cursors[c_idx].last_recorded_line = cur_line;

        let target = &mut targets[t_idx];
        if target.callsites.len() >= MAX_CALLSITES_PER_SYMBOL {
            // Lock 2: > 12 callsites across allowed files -> short-circuit silently.
            target.overflowed = true;
            target.callsites.clear();
            cursors[c_idx].next_pos = None;
            continue;
        }
        target.callsites.push((path.to_path_buf(), cur_line));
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

fn resolve_scan_roots(cwd: &Path, changes: &[Change], policy: &Policy) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_candidate = |start_dir: &Path| {
        if !policy.allows_walk(start_dir) {
            return;
        }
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
        let resolved = if c.path.is_absolute() {
            Cow::Borrowed(c.path.as_path())
        } else {
            Cow::Owned(cwd.join(&c.path))
        };
        if let Some(parent) = resolved.parent()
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

#[inline]
fn is_symlink_or_reparse_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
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
            .is_some_and(|rest| rk.ends_with(sep) || rest.starts_with(sep))
    })
}

fn is_scannable_under_roots(
    path: &Path,
    scan_roots: &[PathBuf],
    scan_root_keys: &[String],
) -> bool {
    if !is_under_any_root_key(path, scan_root_keys) {
        return false;
    }
    // Check `EXCLUDED_DIRS` strictly on the relative subpath below the matched `scan_root`,
    // never on ancestor directories above the project root (e.g. `/home/dev/build/my-app`).
    for root in scan_roots {
        if let Some(rel) = strip_prefix_unicode_ci(path, root) {
            return !has_excluded_dir_component(&rel);
        }
    }
    false
}

fn is_excluded_dir_name(name: &str) -> bool {
    EXCLUDED_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d))
}

fn has_excluded_dir_component(rel_path: &Path) -> bool {
    for comp in rel_path.components() {
        if let Component::Normal(os) = comp
            && let Some(s) = os.to_str()
            && is_excluded_dir_name(s)
        {
            return true;
        }
    }
    false
}

fn strip_verbatim_disk_prefix(p: &Path) -> Cow<'_, Path> {
    if let Some(s) = p.to_str()
        && let Some(rest) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix("//?/"))
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return Cow::Owned(PathBuf::from(rest));
    }
    Cow::Borrowed(p)
}

fn strip_prefix_unicode_ci(path: &Path, base: &Path) -> Option<PathBuf> {
    let p_clean = strip_verbatim_disk_prefix(path);
    let b_clean = strip_verbatim_disk_prefix(base);
    let mut p_comps = p_clean.components();
    for b_comp in b_clean.components() {
        let p_comp = p_comps.next()?;
        let eq = if cfg!(any(windows, target_os = "macos")) {
            p_comp.as_os_str().to_string_lossy().to_lowercase()
                == b_comp.as_os_str().to_string_lossy().to_lowercase()
        } else {
            p_comp == b_comp
        };
        if !eq {
            return None;
        }
    }
    let rem = p_comps.as_path();
    if rem.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(rem.to_path_buf())
    }
}

fn format_wire_callsite(
    cwd: &Path,
    wire_cwd: &WireCwd,
    scan_roots: &[PathBuf],
    path: &Path,
    line: usize,
) -> String {
    let mut rel = file_ops::wire_path_pre(wire_cwd, path);
    if rel.is_absolute()
        && let Some(stripped) = strip_prefix_unicode_ci(path, cwd).or_else(|| {
            scan_roots
                .iter()
                .find_map(|r| strip_prefix_unicode_ci(path, r))
        })
    {
        rel = stripped;
    }
    // Never leak host absolute prefixes if an exotic path still failed relative stripping.
    if rel.is_absolute()
        && let Some(fname) = rel.file_name()
    {
        rel = PathBuf::from(fname);
    }
    let mut display = rel.to_string_lossy().into_owned();
    if display.contains('\\') {
        display = display.replace('\\', "/");
    }
    // Sanitize any control chars in exotic filenames to guarantee single-line output.
    display.retain(|c| !c.is_control());
    format!("{display}:{line}")
}

fn format_file_impact_hint(
    file_idx: usize,
    targets: &[TargetSymbol],
    cwd: &Path,
    wire_cwd: &WireCwd,
    scan_roots: &[PathBuf],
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
        let first_loc = format_wire_callsite(
            cwd,
            wire_cwd,
            scan_roots,
            &t.callsites[0].0,
            t.callsites[0].1,
        );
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
            let loc = format_wire_callsite(cwd, wire_cwd, scan_roots, c_path, *c_line);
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
#[path = "impact_tests.rs"]
mod tests;
