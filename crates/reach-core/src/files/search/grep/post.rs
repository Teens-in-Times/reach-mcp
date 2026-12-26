use super::super::{MAX_FILE_HASHES, SearchMatch};
use crate::changes;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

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

pub(super) fn compute_file_hashes(
    cwd: &Path,
    root: &Path,
    kept: &[SearchMatch],
) -> (BTreeMap<String, String>, Vec<(PathBuf, String)>) {
    // Lazy SHA-256: compute short hashes ONLY for the final kept unique files (<= 32)
    // rather than hashing hundreds of discarded matches across parallel worker threads.
    let root_is_file = root.is_file();
    let mut file_hashes = BTreeMap::new();
    let mut observed_hashes = Vec::new();
    for m in kept {
        if file_hashes.len() >= MAX_FILE_HASHES {
            break;
        }
        let raw_key = m.path.to_string_lossy();
        let key = if raw_key.starts_with(r"\\?\") {
            raw_key.into_owned()
        } else {
            raw_key.replace('\\', "/")
        };
        if file_hashes.contains_key(&key) {
            continue;
        }
        let disk_path = if root_is_file {
            root.to_path_buf()
        } else if m.path.is_absolute() {
            m.path.clone()
        } else {
            join_relative(cwd, &m.path)
        };
        if let Ok(Some(bytes)) = changes::bytes_no_follow_leaf(&disk_path) {
            let full = crate::util::hash(&bytes);
            file_hashes.insert(key, changes::wire_hash(&full).to_owned());
            if let Ok(canon) = std::fs::canonicalize(&disk_path) {
                observed_hashes.push((canon, full));
            }
        }
    }
    (file_hashes, observed_hashes)
}

pub(super) fn attach_passive_enclosing_symbols(
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] cwd: &Path,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] root: &Path,
    #[cfg_attr(not(feature = "ast"), allow(unused_variables))] kept: &mut [SearchMatch],
) {
    #[cfg(feature = "ast")]
    {
        use super::super::MAX_SYMBOL_FILE_BYTES;
        use std::collections::HashMap;
        let root_is_file = root.is_file();
        let mut outlines: HashMap<PathBuf, Option<crate::outline::ParsedOutline>> = HashMap::new();
        for m in kept.iter_mut() {
            if m.enclosing_symbol.is_some() {
                continue;
            }
            let Some(line) = m.line else {
                continue;
            };
            let disk_path = if root_is_file {
                root.to_path_buf()
            } else if m.path.is_absolute() {
                m.path.clone()
            } else {
                join_relative(cwd, &m.path)
            };
            let parsed_opt = outlines.entry(disk_path.clone()).or_insert_with(|| {
                if !crate::outline::is_supported_path(&disk_path) {
                    return None;
                }
                let bytes = changes::bytes_no_follow_leaf(&disk_path).ok()??;
                if bytes.len() > MAX_SYMBOL_FILE_BYTES {
                    return None;
                }
                let text = std::str::from_utf8(&bytes).ok()?;
                crate::outline::extract(&disk_path, text).ok()
            });
            if let Some(parsed) = parsed_opt.as_ref() {
                m.enclosing_symbol = crate::outline::enclosing_symbol_with_span(parsed, line);
            }
        }
        kept.sort_by_key(|m| {
            !m.enclosing_symbol
                .as_deref()
                .is_some_and(|s| s.starts_with("def "))
        });
    }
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
