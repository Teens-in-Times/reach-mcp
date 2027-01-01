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

/// Single-pass post-grep file loader that reads each unique matched file at most once from disk
/// (`bytes_no_follow_leaf`) and shares the loaded bytes between SHA-256 hashing (`SnapshotCache`
/// OCC recording) and AST outline extraction (`#[cfg(feature = "ast")]`).
type DecodedLines = (String, Vec<(usize, usize)>);

struct MatchedFileLoader<'a> {
    cwd: &'a Path,
    root: &'a Path,
    root_is_file: bool,
    cache: HashMap<PathBuf, Option<Vec<u8>>>,
    decoded_lines: HashMap<PathBuf, Option<DecodedLines>>,
    #[cfg(feature = "ast")]
    outlines: HashMap<PathBuf, Option<crate::outline::ParsedOutline>>,
}

impl<'a> MatchedFileLoader<'a> {
    fn new(cwd: &'a Path, root: &'a Path) -> Self {
        Self {
            cwd,
            root,
            root_is_file: root.is_file(),
            cache: HashMap::new(),
            decoded_lines: HashMap::new(),
            #[cfg(feature = "ast")]
            outlines: HashMap::new(),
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

    fn load_bytes(&mut self, disk_path: &Path) -> Option<&[u8]> {
        let entry = self
            .cache
            .entry(disk_path.to_path_buf())
            .or_insert_with(|| changes::bytes_no_follow_leaf(disk_path).ok().flatten());
        entry.as_deref()
    }

    fn format_passive_snippet(
        &mut self,
        disk_path: &Path,
        line_no: usize,
        shown_override: Option<&str>,
    ) -> Option<String> {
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
                self.load_bytes(disk_path).and_then(|bytes| {
                    if bytes.len() > MAX_SYMBOL_FILE_BYTES {
                        return None;
                    }
                    if memchr::memchr(0, bytes).is_none()
                        && let Ok(text) = std::str::from_utf8(bytes)
                    {
                        crate::outline::extract(disk_path, text).ok()
                    } else {
                        let decoded =
                            crate::util::encoding::decode_text_bytes_for_search(bytes).ok()?;
                        crate::outline::extract(disk_path, &decoded.text).ok()
                    }
                })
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
            if let Some(bytes) = self.load_bytes(&disk_path) {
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
    let mut loader = MatchedFileLoader::new(cwd, root);
    if allow_passive_symbols && kept.len() <= 40 {
        attach_passive_enclosing_symbols(&mut loader, &mut kept);
    }
    if allow_passive_context && kept.len() <= PASSIVE_CONTEXT_MAX_MATCHES {
        attach_passive_context_snippets(&mut loader, &mut kept, final_budget);
    }
    let (file_hashes, observed_hashes) = loader.compute_file_hashes(&kept);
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
}
