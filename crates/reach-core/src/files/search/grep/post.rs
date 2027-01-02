// Adapted in part from QwinkleTee/fastsh (MIT License)
use crate::changes;
use crate::files::search::{MAX_FILE_HASHES, SearchMatch};
use crate::util::truncate_chars_cow;
use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const PASSIVE_CONTEXT_MAX_MATCHES: usize = 25;
const PASSIVE_CONTEXT_LINES: usize = 2;
const MAX_PASSIVE_CONTEXT_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PASSIVE_SNIPPET_BYTES: usize = 4_096;

#[inline]
fn decimal_width(n: usize) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

pub(super) fn match_byte_cost(m: &SearchMatch) -> usize {
    let ctx_bytes = m.snippet.as_ref().map_or(0, String::len);
    let sym_bytes = m.enclosing_symbol.as_ref().map_or(0, String::len);
    m.path.as_os_str().len() + m.text.as_ref().map_or(0, String::len) + ctx_bytes + sym_bytes + 48
}

/// Read from `file` into `buf` starting at `buf.len()` until `target` bytes are in `buf`
/// or EOF is reached. Returns `Some(hit_eof)` on success, `None` on I/O error.
pub(super) fn read_into_buf(
    file: &mut File,
    buf: &mut Vec<u8>,
    target: usize,
    _hint_len: Option<u64>,
) -> Option<bool> {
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
            Ok(n) => {
                total += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    buf.truncate(total);
    Some(hit_eof)
}

fn join_relative(base: &Path, rel: &Path) -> PathBuf {
    // Push component-by-component so POSIX `/` in `rel` becomes native `\` on Windows,
    // which is required when `base` carries a verbatim `\\?\` prefix.
    let mut out = base.to_path_buf();
    for c in rel.components() {
        out.push(c);
    }
    out
}

/// Single-pass post-grep file loader that reuses `WorkspaceCache` (`Arc<str>` + lazy `OnceLock`
/// SHA-256 + canonical `orig_path`) and `SnapshotCache` (`OutlineLru`) before falling back to
/// disk (`bytes_no_follow_leaf`) at most once per unique matched file (`T-2`).
type DecodedLines = (String, Vec<(usize, usize)>);
type CachedHitEntry = (
    std::sync::Arc<str>,
    std::sync::Arc<str>,
    Option<std::sync::Arc<Path>>,
);

/// Format `±PASSIVE_CONTEXT_LINES` around 1-based `line_no` directly from `raw_text` using local
/// `memchr` newline scans without cloning the file or allocating a full-file line-offset vector.
fn format_snippet_from_str(
    raw_text: &str,
    line_no: usize,
    shown_override: Option<&str>,
) -> Option<String> {
    if line_no == 0 || raw_text.len() > MAX_PASSIVE_CONTEXT_FILE_BYTES {
        return None;
    }
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let b = text.as_bytes();
    let target_idx = line_no - 1;
    let start_idx = target_idx.saturating_sub(PASSIVE_CONTEXT_LINES);
    let max_idx = target_idx + PASSIVE_CONTEXT_LINES;

    let mut spans: [(usize, usize); PASSIVE_CONTEXT_LINES * 2 + 1] =
        [(0, 0); PASSIVE_CONTEXT_LINES * 2 + 1];
    let mut span_len = 0usize;
    let mut cur_idx = 0usize;
    let mut line_start = 0usize;

    for nl in memchr::memchr_iter(b'\n', b) {
        if cur_idx >= start_idx && cur_idx <= max_idx {
            let end = if nl > line_start && b[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            spans[span_len] = (line_start, end);
            span_len += 1;
        }
        line_start = nl + 1;
        cur_idx += 1;
        if cur_idx > max_idx {
            break;
        }
    }
    if cur_idx <= max_idx && line_start < b.len() {
        if cur_idx >= start_idx {
            let end = if b[b.len() - 1] == b'\r' {
                b.len() - 1
            } else {
                b.len()
            };
            spans[span_len] = (line_start, end);
            span_len += 1;
        }
        cur_idx += 1;
    }

    if target_idx >= cur_idx || span_len == 0 {
        return None;
    }
    let end_idx = start_idx + span_len - 1;
    let width = decimal_width(end_idx + 1);
    let mut snippet = String::with_capacity(256);
    for (idx, &(s, e)) in spans[..span_len].iter().enumerate() {
        let abs_idx = start_idx + idx;
        let ln = abs_idx + 1;
        if idx > 0 {
            snippet.push('\n');
        }
        if abs_idx == target_idx {
            let raw_line = &text[s..e];
            let shown = shown_override
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|| truncate_chars_cow(raw_line, 1500).0);
            let _ =
                std::fmt::Write::write_fmt(&mut snippet, format_args!(">{ln:>width$}: {shown}"));
        } else {
            let (l, _) = truncate_chars_cow(&text[s..e], 500);
            let _ = std::fmt::Write::write_fmt(&mut snippet, format_args!(" {ln:>width$}: {l}"));
        }
    }
    Some(snippet)
}

struct MatchedFileLoader<'a> {
    cwd: &'a Path,
    root: &'a Path,
    root_is_file: bool,
    workspace_cache: Option<&'a crate::files::cache::WorkspaceCache>,
    search_trust: &'a crate::files::cache::workspace::SearchTrust,
    #[cfg_attr(not(feature = "ast"), allow(dead_code))]
    snapshot_cache: Option<&'a crate::files::cache::SnapshotCache>,
    ws_hits: HashMap<PathBuf, Option<CachedHitEntry>>,
    cache: HashMap<PathBuf, Option<Vec<u8>>>,
    decoded_lines: HashMap<PathBuf, Option<DecodedLines>>,
    #[cfg(feature = "ast")]
    outlines: HashMap<PathBuf, Option<std::sync::Arc<crate::outline::ParsedOutline>>>,
    /// Test-only counter tracking cold disk reads executed by `load_bytes`.
    pub(super) disk_reads: usize,
}

impl<'a> MatchedFileLoader<'a> {
    fn new(
        cwd: &'a Path,
        root: &'a Path,
        workspace_cache: Option<&'a crate::files::cache::WorkspaceCache>,
        search_trust: &'a crate::files::cache::workspace::SearchTrust,
        snapshot_cache: Option<&'a crate::files::cache::SnapshotCache>,
    ) -> Self {
        Self {
            cwd,
            root,
            root_is_file: root.is_file(),
            workspace_cache,
            search_trust,
            snapshot_cache,
            ws_hits: HashMap::new(),
            cache: HashMap::new(),
            decoded_lines: HashMap::new(),
            #[cfg(feature = "ast")]
            outlines: HashMap::new(),
            disk_reads: 0,
        }
    }

    fn disk_path(&self, rel: &Path) -> PathBuf {
        if self.root_is_file {
            self.root.to_path_buf()
        } else if rel.is_absolute() {
            rel.to_path_buf()
        } else {
            join_relative(self.cwd, rel)
        }
    }

    fn hash_key(rel: &Path) -> String {
        let raw_key = rel.to_string_lossy();
        if raw_key.starts_with(r"\\?\") {
            raw_key.into_owned()
        } else {
            raw_key.replace('\\', "/")
        }
    }

    fn lookup_ws_cached(&mut self, disk_path: &Path) -> Option<CachedHitEntry> {
        let ws = self.workspace_cache?;
        if let Some(cached) = self.ws_hits.get(disk_path) {
            return cached.clone();
        }
        let hit = ws.peek_cached_text_and_sha256(disk_path, self.search_trust);
        self.ws_hits.insert(disk_path.to_path_buf(), hit.clone());
        hit
    }

    fn load_bytes(&mut self, disk_path: &Path) -> Option<&[u8]> {
        if !self.cache.contains_key(disk_path) {
            self.disk_reads += 1;
            let loaded = changes::bytes_no_follow_leaf(disk_path).ok().flatten();
            self.cache.insert(disk_path.to_path_buf(), loaded);
        }
        self.cache.get(disk_path).and_then(Option::as_deref)
    }

    fn format_passive_snippet(
        &mut self,
        disk_path: &Path,
        line_no: usize,
        shown_override: Option<&str>,
    ) -> Option<String> {
        if let Some((text, _, _)) = self.lookup_ws_cached(disk_path) {
            return format_snippet_from_str(&text, line_no, shown_override);
        }
        if !self.decoded_lines.contains_key(disk_path) {
            let entry = self.load_bytes(disk_path).and_then(|bytes| {
                if bytes.len() > MAX_PASSIVE_CONTEXT_FILE_BYTES {
                    return None;
                }
                let text = if memchr::memchr(0, bytes).is_none()
                    && let Ok(s) = std::str::from_utf8(bytes)
                {
                    s.strip_prefix('\u{feff}').unwrap_or(s).to_owned()
                } else {
                    crate::util::encoding::decode_text_bytes_for_search(bytes)
                        .ok()?
                        .text
                        .into_owned()
                };
                let mut spans = Vec::new();
                let mut start = 0usize;
                let b = text.as_bytes();
                for nl in memchr::memchr_iter(b'\n', b) {
                    let end = if nl > start && b[nl - 1] == b'\r' {
                        nl - 1
                    } else {
                        nl
                    };
                    spans.push((start, end));
                    start = nl + 1;
                }
                if start < b.len() {
                    let end = if b[b.len() - 1] == b'\r' {
                        b.len() - 1
                    } else {
                        b.len()
                    };
                    spans.push((start, end));
                }
                Some((text, spans))
            });
            self.decoded_lines.insert(disk_path.to_path_buf(), entry);
        }
        let (text, spans) = self.decoded_lines.get(disk_path).and_then(Option::as_ref)?;
        if line_no == 0 || line_no > spans.len() {
            return None;
        }
        let target_idx = line_no - 1;
        let start_idx = target_idx.saturating_sub(PASSIVE_CONTEXT_LINES);
        let end_idx = (target_idx + PASSIVE_CONTEXT_LINES).min(spans.len() - 1);
        let width = decimal_width(end_idx + 1);
        let mut snippet = String::with_capacity(256);
        for (idx, &(s, e)) in spans[start_idx..=end_idx].iter().enumerate() {
            let abs_idx = start_idx + idx;
            let ln = abs_idx + 1;
            if idx > 0 {
                snippet.push('\n');
            }
            if abs_idx == target_idx {
                let raw_line = &text[s..e];
                let shown = shown_override
                    .map(std::borrow::Cow::Borrowed)
                    .unwrap_or_else(|| truncate_chars_cow(raw_line, 1500).0);
                let _ = std::fmt::Write::write_fmt(
                    &mut snippet,
                    format_args!(">{ln:>width$}: {shown}"),
                );
            } else {
                let (l, _) = truncate_chars_cow(&text[s..e], 500);
                let _ =
                    std::fmt::Write::write_fmt(&mut snippet, format_args!(" {ln:>width$}: {l}"));
            }
        }
        Some(snippet)
    }

    #[cfg(feature = "ast")]
    fn enclosing_symbol(&mut self, disk_path: &Path, line: usize) -> Option<String> {
        use crate::files::search::MAX_SYMBOL_FILE_BYTES;
        if !self.outlines.contains_key(disk_path) {
            let parsed = if crate::outline::is_supported_path(disk_path) {
                if let Some((text, sha, orig_canon)) = self.lookup_ws_cached(disk_path) {
                    if text.len() > MAX_SYMBOL_FILE_BYTES {
                        None
                    } else {
                        let lang_key = disk_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|s| s.to_ascii_lowercase())
                            .unwrap_or_default();
                        let canon_cow = match orig_canon {
                            Some(ref c) => Some(std::borrow::Cow::Borrowed(c.as_ref())),
                            None => std::fs::canonicalize(disk_path)
                                .ok()
                                .map(std::borrow::Cow::Owned),
                        };
                        if let (Some(sc), Some(canon)) = (self.snapshot_cache, canon_cow.as_deref())
                            && let Some(hit) = sc.get_outline(canon, &sha, &lang_key)
                        {
                            Some(hit)
                        } else {
                            crate::outline::extract(disk_path, &text).ok().map(|ext| {
                                let arc = std::sync::Arc::new(ext);
                                if let (Some(sc), Some(canon)) =
                                    (self.snapshot_cache, canon_cow.as_deref())
                                {
                                    sc.insert_outline(
                                        canon,
                                        &sha,
                                        &lang_key,
                                        std::sync::Arc::clone(&arc),
                                    );
                                }
                                arc
                            })
                        }
                    }
                } else {
                    let snap_cache = self.snapshot_cache;
                    self.load_bytes(disk_path).and_then(|bytes| {
                        if bytes.len() > MAX_SYMBOL_FILE_BYTES {
                            return None;
                        }
                        let extracted = if memchr::memchr(0, bytes).is_none()
                            && let Ok(text) = std::str::from_utf8(bytes)
                        {
                            crate::outline::extract(disk_path, text).ok()
                        } else {
                            let decoded =
                                crate::util::encoding::decode_text_bytes_for_search(bytes).ok()?;
                            crate::outline::extract(disk_path, &decoded.text).ok()
                        }?;
                        let arc = std::sync::Arc::new(extracted);
                        if let Some(sc) = snap_cache
                            && let Ok(canon) = std::fs::canonicalize(disk_path)
                        {
                            let lang_key = disk_path
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|s| s.to_ascii_lowercase())
                                .unwrap_or_default();
                            let sha = crate::util::hash(bytes);
                            sc.insert_outline(&canon, &sha, &lang_key, std::sync::Arc::clone(&arc));
                        }
                        Some(arc)
                    })
                }
            } else {
                None
            };
            self.outlines.insert(disk_path.to_path_buf(), parsed);
        }
        let parsed = self.outlines.get(disk_path).and_then(Option::as_ref)?;
        crate::outline::enclosing_symbol_with_span(parsed, line)
    }

    fn compute_file_hashes(
        &mut self,
        kept: &[SearchMatch],
    ) -> (BTreeMap<String, String>, Vec<(PathBuf, String)>) {
        // Lazy SHA-256: compute short hashes ONLY for the final kept unique files (<= 32)
        // rather than hashing hundreds of discarded matches across parallel worker threads.
        let mut file_hashes = BTreeMap::new();
        let mut observed_hashes = Vec::new();
        for m in kept {
            if file_hashes.len() >= MAX_FILE_HASHES {
                break;
            }
            let key = Self::hash_key(&m.path);
            if file_hashes.contains_key(&key) {
                continue;
            }
            let disk_path = self.disk_path(&m.path);
            if let Some((_, full_arc, orig_canon)) = self.lookup_ws_cached(&disk_path) {
                let full_str: &str = full_arc.as_ref();
                file_hashes.insert(key, changes::wire_hash(full_str).to_owned());
                let canon_opt = match orig_canon {
                    Some(c) => Some(c.to_path_buf()),
                    None => std::fs::canonicalize(&disk_path).ok(),
                };
                if let Some(canon) = canon_opt {
                    observed_hashes.push((canon, full_str.to_owned()));
                }
            } else if let Some(bytes) = self.load_bytes(&disk_path) {
                let full = crate::util::hash(bytes);
                file_hashes.insert(key, changes::wire_hash(&full).to_owned());
                if let Ok(canon) = std::fs::canonicalize(&disk_path) {
                    observed_hashes.push((canon, full));
                }
            }
        }
        (file_hashes, observed_hashes)
    }
}

fn attach_passive_enclosing_symbols(
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] loader: &mut MatchedFileLoader<'_>,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] kept: &mut [SearchMatch],
) {
    #[cfg(feature = "ast")]
    {
        for m in kept.iter_mut() {
            let is_lossy_only = m.enclosing_symbol.as_deref() == Some("lossy decode");
            if m.enclosing_symbol.is_some() && !is_lossy_only {
                continue;
            }
            let Some(line) = m.line else {
                continue;
            };
            let disk_path = loader.disk_path(&m.path);
            if let Some(sym) = loader.enclosing_symbol(&disk_path, line) {
                m.enclosing_symbol = Some(if is_lossy_only {
                    format!("{sym} [lossy decode]")
                } else {
                    sym
                });
            }
        }
        kept.sort_by_key(|m| {
            !m.enclosing_symbol
                .as_deref()
                .is_some_and(|s| s.starts_with("def "))
        });
    }
}

fn attach_passive_context_snippets(
    loader: &mut MatchedFileLoader<'_>,
    kept: &mut [SearchMatch],
    final_budget: usize,
) {
    let used_bytes: usize = kept.iter().map(match_byte_cost).sum();
    let mut remaining = final_budget.saturating_sub(used_bytes);
    for m in kept.iter_mut() {
        if m.snippet.is_some() || remaining < 16 {
            continue;
        }
        let Some(line_no) = m.line else {
            continue;
        };
        let disk_path = loader.disk_path(&m.path);
        if let Some(snippet) = loader.format_passive_snippet(&disk_path, line_no, m.text.as_deref())
            && snippet.len() <= MAX_PASSIVE_SNIPPET_BYTES
            && snippet.len() <= remaining
        {
            remaining = remaining.saturating_sub(snippet.len());
            m.snippet = Some(snippet);
        }
    }
}

/// Sort collected matches deterministically, apply the global cap and byte budget once,
/// and run single-pass post-processing (optional passive AST symbols, passive 2-line context
/// snippets for focused results, and lazy SHA-256 hashes).
pub(super) type FinalizedMatches = (
    Vec<SearchMatch>,
    bool,
    BTreeMap<String, String>,
    Vec<(PathBuf, String)>,
);

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_matches(
    cwd: &Path,
    root: &Path,
    mut matches: Vec<SearchMatch>,
    max: usize,
    final_budget: usize,
    overflow: bool,
    allow_passive_symbols: bool,
    allow_passive_context: bool,
    workspace_cache: Option<&crate::files::cache::WorkspaceCache>,
    search_trust: &crate::files::cache::workspace::SearchTrust,
    snapshot_cache: Option<&crate::files::cache::SnapshotCache>,
) -> FinalizedMatches {
    // Parallel collection replaces sequential walk order with a deterministic one:
    // sort, then apply the global cap and byte budget exactly once.
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut truncated = overflow;
    let mut budget = final_budget;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = match_byte_cost(&m);
        if kept.len() >= max || (size > budget && !kept.is_empty()) {
            truncated = true;
            break;
        }
        budget = budget.saturating_sub(size);
        kept.push(m);
    }
    let mut loader =
        MatchedFileLoader::new(cwd, root, workspace_cache, search_trust, snapshot_cache);
    if allow_passive_symbols && kept.len() <= 40 {
        attach_passive_enclosing_symbols(&mut loader, &mut kept);
    }
    if allow_passive_context && kept.len() <= PASSIVE_CONTEXT_MAX_MATCHES {
        attach_passive_context_snippets(&mut loader, &mut kept, final_budget);
    }
    let (file_hashes, observed_hashes) = loader.compute_file_hashes(&kept);
    let _ = loader.disk_reads;
    (kept, truncated, file_hashes, observed_hashes)
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;

    #[test]
    fn python_top_level_def_hoists_only_def_line_not_body() {
        let src = "def caller():\n    target()\n";
        let parsed = crate::outline::extract(Path::new("a.py"), src).expect("parse py");
        let def_sym = crate::outline::enclosing_symbol_with_span(&parsed, 1).expect("def line");
        let body_sym = crate::outline::enclosing_symbol_with_span(&parsed, 2).expect("body line");
        assert_eq!(def_sym, "def fn caller (L1-2)");
        assert_eq!(body_sym, "fn caller (L1-2)");

        let mut kept = [
            SearchMatch {
                path: PathBuf::from("a.py"),
                line: Some(2),
                text: Some("    target()".to_owned()),
                line_truncated: None,
                snippet: None,
                enclosing_symbol: Some(body_sym),
                bytes: None,
                mtime_unix: None,
            },
            SearchMatch {
                path: PathBuf::from("b.rs"),
                line: Some(1),
                text: Some("fn other() {}".to_owned()),
                line_truncated: None,
                snippet: None,
                enclosing_symbol: Some("def fn other (L1-1)".to_owned()),
                bytes: None,
                mtime_unix: None,
            },
            SearchMatch {
                path: PathBuf::from("a.py"),
                line: Some(1),
                text: Some("def caller():".to_owned()),
                line_truncated: None,
                snippet: None,
                enclosing_symbol: Some(def_sym),
                bytes: None,
                mtime_unix: None,
            },
        ];
        kept.sort_by_key(|m| {
            !m.enclosing_symbol
                .as_deref()
                .is_some_and(|s| s.starts_with("def "))
        });
        assert_eq!(kept[0].path, PathBuf::from("b.rs"));
        assert_eq!(kept[1].path, PathBuf::from("a.py"));
        assert_eq!(kept[1].line, Some(1));
        assert_eq!(kept[2].path, PathBuf::from("a.py"));
        assert_eq!(kept[2].line, Some(2));
    }

    #[test]
    fn t2_warm_grep_postprocess_zero_disk_reads_and_populates_outline_lru() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canon root");
        let file_a = root.join("alpha.rs");
        let src = "pub fn first_fn() -> u32 {\n    let needle_tok = 42;\n    needle_tok\n}\n";
        std::fs::write(&file_a, src).expect("write alpha.rs");

        let ws = crate::files::cache::WorkspaceCache::default();
        let snap = crate::files::cache::SnapshotCache::default();
        let trust = ws.prepare_search_root(&root);
        // Warm `alpha.rs` into `WorkspaceCache`.
        let loaded = ws.read_for_search(&file_a, None, 4 * 1024 * 1024, 8 * 1024, &trust);
        assert!(matches!(
            loaded,
            crate::files::cache::workspace::SearchReadResult::Text(_)
        ));

        let mut loader = MatchedFileLoader::new(&root, &root, Some(&ws), &trust, Some(&snap));
        let mut kept = vec![SearchMatch {
            path: PathBuf::from("alpha.rs"),
            line: Some(2),
            text: Some("    let needle_tok = 42;".to_owned()),
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
            bytes: None,
            mtime_unix: None,
        }];
        attach_passive_enclosing_symbols(&mut loader, &mut kept);
        attach_passive_context_snippets(&mut loader, &mut kept, 16_384);
        let (file_hashes, observed_hashes) = loader.compute_file_hashes(&kept);

        assert_eq!(
            loader.disk_reads, 0,
            "warm WorkspaceCache hit must perform ZERO disk reads during grep post-processing"
        );
        assert_eq!(
            kept[0].enclosing_symbol.as_deref(),
            Some("fn first_fn (L1-4)")
        );
        assert!(
            kept[0]
                .snippet
                .as_deref()
                .is_some_and(|s| s.contains(">2:     let needle_tok = 42;")),
            "expected formatted passive snippet: {:?}",
            kept[0].snippet
        );
        assert!(file_hashes.contains_key("alpha.rs"));
        assert_eq!(observed_hashes.len(), 1);
        let (_, ref full_sha) = observed_hashes[0];
        assert!(
            snap.get_outline(&file_a, full_sha, "rs").is_some(),
            "grep post-processing must backfill SnapshotCache OutlineLru for subsequent read/grep"
        );
    }

    #[test]
    fn t2_workspace_cache_peek_never_serves_stale_utf8_or_sha_after_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canon root");
        let file_b = root.join("beta.rs");
        let old_src = "pub fn old_fn() -> u32 {\n    let old_tok = 11;\n    old_tok\n}\n";
        std::fs::write(&file_b, old_src).expect("write old beta.rs");

        let ws = crate::files::cache::WorkspaceCache::default();
        let trust = ws.prepare_search_root(&root);
        let unwatched = crate::files::cache::workspace::SearchTrust {
            case_sensitive: trust.case_sensitive,
            verified_watcher: None,
        };
        let warm = ws.read_for_search(&file_b, None, 4 * 1024 * 1024, 8 * 1024, &trust);
        assert!(matches!(
            warm,
            crate::files::cache::workspace::SearchReadResult::Text(_)
        ));
        assert!(ws.peek_cached_text_and_sha256(&file_b, &trust).is_some());

        // Case 1a (watched): Overwrite with UTF-16LE BOM + bytes and start a new search root
        // (flushing the watcher Ping barrier on Windows). `read_for_search` must return `Uncached`
        // and `peek_cached_text_and_sha256` must never return stale UTF-8 text/SHA.
        let utf16_bytes: Vec<u8> = [0xFFu8, 0xFE, b'x', 0x00, b'y', 0x00, b'\n', 0x00].to_vec();
        std::fs::write(&file_b, &utf16_bytes).expect("write utf16 beta.rs");
        let trust_after_utf16 = ws.prepare_search_root(&root);
        let res_utf16 =
            ws.read_for_search(&file_b, None, 4 * 1024 * 1024, 8 * 1024, &trust_after_utf16);
        assert!(matches!(
            res_utf16,
            crate::files::cache::workspace::SearchReadResult::Uncached(_)
        ));
        assert!(
            ws.peek_cached_text_and_sha256(&file_b, &trust_after_utf16)
                .is_none(),
            "non-UTF-8 overwrite must invalidate stale cached UTF-8 text and SHA-256"
        );
        // Drop the watched `WorkspaceCache` so its background `DirWatcher` thread stops and cannot
        // asynchronously purge subsequent writes during the unwatched test cases below.
        drop(trust);
        drop(trust_after_utf16);
        drop(ws);

        // Case 1b (unwatched direct miss): Use a fresh watcher-free `WorkspaceCache`, warm with
        // UTF-8, overwrite with UTF-16LE, and verify `read_for_search` explicitly purges the stale
        // UTF-8 entry even without a DirWatcher.
        let ws_unwatched = crate::files::cache::WorkspaceCache::default();
        std::fs::write(&file_b, old_src).expect("rewrite old beta.rs for unwatched utf16 test");
        let _ = ws_unwatched.read_for_search(&file_b, None, 4 * 1024 * 1024, 8 * 1024, &unwatched);
        assert!(
            ws_unwatched
                .peek_cached_text_and_sha256(&file_b, &unwatched)
                .is_some()
        );
        std::fs::write(&file_b, &utf16_bytes).expect("overwrite utf16 unwatched");
        let res_utf16_unwatched =
            ws_unwatched.read_for_search(&file_b, None, 4 * 1024 * 1024, 8 * 1024, &unwatched);
        assert!(matches!(
            res_utf16_unwatched,
            crate::files::cache::workspace::SearchReadResult::Uncached(_)
        ));
        assert!(
            ws_unwatched
                .peek_cached_text_and_sha256(&file_b, &unwatched)
                .is_none(),
            "unwatched non-UTF-8 read_for_search must purge stale UTF-8 entry"
        );

        // Case 2: Re-warm with valid UTF-8, then overwrite in place with SAME-LENGTH valid UTF-8.
        // Under unwatched trust (as on Linux/Unix), `peek_cached_text_and_sha256` must revalidate
        // against disk and NEVER serve stale text or stale SHA-256.
        std::fs::write(&file_b, old_src).expect("rewrite old beta.rs");
        let warm2 =
            ws_unwatched.read_for_search(&file_b, None, 4 * 1024 * 1024, 8 * 1024, &unwatched);
        assert!(matches!(
            warm2,
            crate::files::cache::workspace::SearchReadResult::Text(_)
        ));
        let (_, old_sha, _) = ws_unwatched
            .peek_cached_text_and_sha256(&file_b, &unwatched)
            .expect("freshly warmed unwatched entry must revalidate cleanly");

        let new_src = "pub fn new_fn() -> u32 {\n    let new_tok = 99;\n    new_tok\n}\n";
        assert_eq!(old_src.len(), new_src.len());
        std::fs::write(&file_b, new_src).expect("overwrite same-length new beta.rs");

        assert!(
            ws_unwatched
                .peek_cached_text_and_sha256(&file_b, &unwatched)
                .is_none(),
            "same-length external overwrite must invalidate stale entry on unwatched peek"
        );

        // MatchedFileLoader must fall back to disk and observe the NEW content & NEW SHA-256.
        let mut loader =
            MatchedFileLoader::new(&root, &root, Some(&ws_unwatched), &unwatched, None);
        let mut kept = vec![SearchMatch {
            path: PathBuf::from("beta.rs"),
            line: Some(2),
            text: Some("    let new_tok = 99;".to_owned()),
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
            bytes: None,
            mtime_unix: None,
        }];
        attach_passive_context_snippets(&mut loader, &mut kept, 64 * 1024);
        let (_, observed_hashes) = loader.compute_file_hashes(&kept);
        assert_eq!(loader.disk_reads, 1);
        assert!(
            kept[0]
                .snippet
                .as_deref()
                .is_some_and(|s| s.contains(">2:     let new_tok = 99;")),
            "expected fresh snippet after external overwrite, got: {:?}",
            kept[0].snippet
        );
        assert_eq!(observed_hashes.len(), 1);
        assert_ne!(
            observed_hashes[0].1.as_str(),
            old_sha.as_ref(),
            "OCC observed SHA-256 must match new disk bytes, never stale cached SHA-256"
        );
    }

    #[test]
    fn format_snippet_from_str_checks_raw_byte_cap_before_bom_strip() {
        // UTF-8 BOM (3 bytes) + (MAX_PASSIVE_CONTEXT_FILE_BYTES - 1) ASCII bytes = cap + 2 bytes.
        let mut oversized_with_bom = String::with_capacity(MAX_PASSIVE_CONTEXT_FILE_BYTES + 4);
        oversized_with_bom.push('\u{feff}');
        oversized_with_bom.push_str(&"a".repeat(MAX_PASSIVE_CONTEXT_FILE_BYTES - 1));
        assert!(oversized_with_bom.len() > MAX_PASSIVE_CONTEXT_FILE_BYTES);
        assert!(
            format_snippet_from_str(&oversized_with_bom, 1, None).is_none(),
            "raw byte length including UTF-8 BOM must enforce MAX_PASSIVE_CONTEXT_FILE_BYTES"
        );
    }
}
