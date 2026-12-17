//! Piggyback context helpers that eliminate redundant follow-up Read round-trips:
//! 1. Auto-attach bounded source snippets + short SHA-256 on non-zero `Shell` exits.
//! 2. Build bounded, timed unified diffs on `Edit`/`Write` optimistic-concurrency conflicts when
//!    the caller's expected snapshot is present in the principal+path-scoped `SnapshotCache`.
use crate::{changes, files, policy::Policy};
use regex::Regex;
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::{
    collections::{HashMap, HashSet},
    fmt::{self, Write},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

const MAX_SNIPPETS: usize = 3;
const MAX_CANDIDATES: usize = 64;
const CONTEXT_RADIUS: usize = 3;
const MAX_TOTAL_BYTES: usize = 1_500;
const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_CHARS: usize = 200;
const MAX_CONFLICT_DIFF_BYTES: usize = 1_500;
const CONFLICT_DIFF_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorSnippet {
    pub path: PathBuf,
    pub sha256: String,
    pub line: usize,
    pub start_line: usize,
    pub snippet: String,
}

static PATTERNS: LazyLock<[Regex; 7]> = LazyLock::new(|| {
    [
        // Python tracebacks: File "path/to/file.py", line 42
        Regex::new(r#"File "([^"\r\n]+)", line (\d+)"#).expect("python error regex"),
        // MSVC / MSBuild: path/to/file.cpp(42) or file.cpp(42,10)
        Regex::new(r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc error regex"),
        // Rust / Go / TS / JS / gcc / clang / ESLint: `--> path:42:10` or `path:42`
        Regex::new(r#"(?m)(?:^|[\s(>\["']|-->\s*)((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon error regex"),
        // MSVC / MSBuild absolute paths with single-space segments
        Regex::new(r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc abs spaced error regex"),
        // MSVC / MSBuild relative paths with single-space segments (anchored)
        Regex::new(r#"(?m)(?:^[ \t]*|[:(\["'][ \t]*)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc rel spaced error regex"),
        // Colon absolute paths with single-space segments
        Regex::new(r#"(?m)(?:^|[\s(>\["']|-->[ \t]*)((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon abs spaced error regex"),
        // Colon relative paths with single-space segments (anchored)
        Regex::new(r#"(?m)(?:^[ \t]*|-->[ \t]*|[:(\["'][ \t]*)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon rel spaced error regex"),
    ]
});

/// Strip `base` from `target` case-insensitively on Windows (given an already-canonicalized `cwd`).
fn relative_display_path(target: &Path, canon_cwd: &Path) -> PathBuf {
    let clean_target = crate::policy::clean_path(target);
    if let Ok(rel) = target.strip_prefix(canon_cwd) {
        return rel.to_path_buf();
    }
    #[cfg(windows)]
    {
        let clean_cwd = crate::policy::clean_path(canon_cwd);
        let t_str = clean_target.to_string_lossy();
        let c_str = clean_cwd.to_string_lossy();
        let c_trim = c_str.trim_end_matches(['\\', '/']);
        if t_str.len() > c_trim.len()
            && t_str
                .get(..c_trim.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(c_trim))
            && matches!(t_str.as_bytes()[c_trim.len()], b'\\' | b'/')
        {
            return PathBuf::from(&t_str[c_trim.len() + 1..]);
        }
    }
    clean_target
}

/// Extract up to 3 bounded, policy-checked source snippets referenced by a failed command's
/// stderr/stdout. Strictly enforces `policy.check` (granted roots & protected paths) and caps
/// per-file reads to 2 MiB.
pub fn extract_error_context(
    cwd: &Path,
    policy: &Policy,
    stdout: &str,
    stderr: &str,
    stdout_tail: Option<&str>,
    stderr_tail: Option<&str>,
) -> Vec<ErrorSnippet> {
    let mut locations: Vec<(String, usize)> = Vec::new();
    let mut seen_raw: HashSet<(String, usize)> = HashSet::new();

    // Prefer stderr (tail first if truncated, since final errors appear there), then stdout.
    let sources = [
        stderr_tail.unwrap_or(""),
        stderr,
        stdout_tail.unwrap_or(""),
        stdout,
    ];
    for text in sources {
        if text.is_empty() || locations.len() >= MAX_CANDIDATES {
            continue;
        }
        let mut found: Vec<(usize, String, usize)> = Vec::new();
        for re in PATTERNS.iter() {
            for cap in re.captures_iter(text) {
                let Some(m) = cap.get(0) else { continue };
                let raw_path = cap[1].trim();
                let Ok(line) = cap[2].parse::<usize>() else {
                    continue;
                };
                if line == 0 || raw_path.is_empty() || raw_path.len() > 260 {
                    continue;
                }
                found.push((m.start(), raw_path.to_owned(), line));
            }
        }
        found.sort_by_key(|(pos, _, _)| *pos);
        for (_, raw_path, line) in found {
            let key = (raw_path, line);
            if seen_raw.insert(key.clone()) {
                locations.push(key);
            }
            if locations.len() >= MAX_CANDIDATES {
                break;
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_canon: HashSet<(PathBuf, usize)> = HashSet::new();
    let mut file_cache: HashMap<PathBuf, Option<(String, String)>> = HashMap::new();
    let mut used_bytes = 0usize;
    let canon_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

    for (raw_path, line) in locations {
        if out.len() >= MAX_SNIPPETS || used_bytes >= MAX_TOTAL_BYTES {
            break;
        }
        let candidate = files::resolve(cwd, &raw_path);
        let Ok(canon) = policy.check_canonical(&candidate) else {
            continue;
        };
        if !seen_canon.insert((canon.clone(), line)) {
            continue;
        }
        let cached = file_cache.entry(canon.clone()).or_insert_with(|| {
            let meta = std::fs::metadata(&canon).ok()?;
            if !meta.is_file() || meta.len() > MAX_SNIPPET_FILE_BYTES {
                return None;
            }
            let bytes = changes::bytes(&canon).ok()??;
            let text = changes::text(&bytes).ok()?;
            let body = text.strip_prefix('\u{feff}').unwrap_or(text).to_owned();
            let full_hash = files::hash(&bytes);
            let short = changes::short_hash(&full_hash).to_owned();
            Some((body, short))
        });
        let Some((body, short)) = cached.as_ref() else {
            continue;
        };
        let lines: Vec<&str> = body.lines().collect();
        if lines.is_empty() || line > lines.len() {
            continue;
        }
        let start = line.saturating_sub(CONTEXT_RADIUS + 1);
        let end = (line + CONTEXT_RADIUS).min(lines.len());
        let mut snippet = String::new();
        for (idx, content) in lines[start..end].iter().enumerate() {
            let lineno = start + idx + 1;
            let marker = if lineno == line { '>' } else { ' ' };
            let (shown, trunc) = crate::util::truncate_chars(content, MAX_LINE_CHARS);
            let suffix = if trunc { "..." } else { "" };
            let _ = writeln!(snippet, "{marker} {lineno:>4} | {shown}{suffix}");
        }
        let mut snippet = snippet.trim_end_matches('\n').to_string();
        const ENTRY_OVERHEAD: usize = 64;
        if out.is_empty() && snippet.len() + ENTRY_OVERHEAD > MAX_TOTAL_BYTES {
            let cap = MAX_TOTAL_BYTES.saturating_sub(ENTRY_OVERHEAD);
            snippet = truncate_bytes_with_ellipsis(&snippet, cap);
        }
        let entry_cost = snippet.len() + ENTRY_OVERHEAD;
        if used_bytes + entry_cost > MAX_TOTAL_BYTES {
            continue;
        }
        used_bytes += entry_cost;
        out.push(ErrorSnippet {
            path: relative_display_path(&canon, &canon_cwd),
            sha256: short.clone(),
            line,
            start_line: start + 1,
            snippet,
        });
    }
    out
}

fn truncate_bytes_with_ellipsis(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    const ELLIPSIS: &str = "...";
    let mut end = max_bytes.saturating_sub(ELLIPSIS.len()).min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + ELLIPSIS.len());
    out.push_str(&s[..end]);
    out.push_str(ELLIPSIS);
    out
}

struct BoundedWriter {
    buf: String,
    limit: usize,
    truncated: bool,
}
impl Write for BoundedWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.truncated {
            return Err(fmt::Error);
        }
        let remain = self.limit.saturating_sub(self.buf.len());
        if s.len() <= remain {
            self.buf.push_str(s);
            Ok(())
        } else {
            let mut end = remain.min(s.len());
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            if end > 0 {
                self.buf.push_str(&s[..end]);
            }
            self.truncated = true;
            Err(fmt::Error)
        }
    }
}

/// Render a bounded, timed unified diff between a principal+path-scoped cached snapshot matching
/// `expected_prefix` (12..=64 hex) and `current_bytes`.
pub fn conflict_diff(
    cache: &files::SnapshotCache,
    owner: &str,
    path: &Path,
    expected_prefix: &str,
    current_bytes: &[u8],
) -> Option<String> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    conflict_diff_canonical(cache, owner, &canon, expected_prefix, current_bytes)
}

pub fn conflict_diff_canonical(
    cache: &files::SnapshotCache,
    owner: &str,
    canon_path: &Path,
    expected_prefix: &str,
    current_bytes: &[u8],
) -> Option<String> {
    if !files::SnapshotCache::is_valid_prefix(expected_prefix)
        || current_bytes.len() > files::SnapshotCache::MAX_SINGLE_FILE
    {
        return None;
    }
    let (_, old_bytes) = cache.get_prefix_canonical(owner, canon_path, expected_prefix)?;
    let old_text = changes::text(&old_bytes).ok()?;
    let new_text = changes::text(current_bytes).ok()?;
    let mut cfg = TextDiff::configure();
    cfg.timeout(CONFLICT_DIFF_TIMEOUT);
    let diff = cfg.diff_lines(old_text, new_text);
    const TRUNC_SUFFIX: &str = "\n... [diff truncated]";
    let mut writer = BoundedWriter {
        buf: String::new(),
        limit: MAX_CONFLICT_DIFF_BYTES.saturating_sub(TRUNC_SUFFIX.len()),
        truncated: false,
    };
    let _ = write!(writer, "{}", diff.unified_diff().context_radius(2));
    if writer.buf.is_empty() {
        return None;
    }
    if writer.truncated {
        writer.buf.push_str(TRUNC_SUFFIX);
    }
    Some(writer.buf.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, auth::Principal, policy::BasePolicy};

    #[test]
    fn extracts_rust_python_msvc_error_snippets_and_blocks_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/main.rs"),
            "fn a() {}\nfn b() {\n    let x = 1;\n    let y = oops;\n    let z = 3;\n}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("app.py"), "x = 1\ny = boom()\nz = 3\n").unwrap();
        let secret = outside.path().join("secret.rs");
        std::fs::write(&secret, "const SECRET: &str = \"nope\";\n").unwrap();

        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: dir.path().join("auth.json"),
            default_cwd: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: crate::ShellKind::Auto,
            exec_limits: crate::config::ExecLimits::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        let base = BasePolicy::new(&cfg).unwrap();
        let policy = Policy::with_base(&base, &cfg, &Principal::full("t")).unwrap();

        let stderr = format!(
            "error[E0425]: cannot find value\n --> \"src/main.rs:4:13\"\nFile \"app.py\", line 2\n{}:1:1\n",
            secret.display()
        );
        let snippets = extract_error_context(dir.path(), &policy, "", &stderr, None, None);
        assert_eq!(snippets.len(), 2, "{snippets:?}");
        assert!(snippets[0].snippet.contains(">    4 |     let y = oops;"));
        assert_eq!(snippets[0].sha256.len(), 12);
        assert!(snippets[1].snippet.contains(">    2 | y = boom()"));
    }

    #[test]
    fn conflict_diff_is_scoped_by_owner_path_and_valid_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("a.txt");
        let file_b = dir.path().join("b.txt");
        let old = b"line1\nline2\nline3\n";
        std::fs::write(&file_a, old).unwrap();
        std::fs::write(&file_b, b"other\n").unwrap();

        let cache = files::SnapshotCache::default();
        let old_hash = files::hash(old);
        cache.insert("alice", &file_a, &old_hash, old.to_vec());
        let new = b"line1\nline2_changed\nline3\n";

        // Matching owner + path + valid 12-char prefix works.
        let diff = conflict_diff(&cache, "alice", &file_a, &old_hash[..12], new).expect("diff");
        assert!(
            diff.contains("-line2") && diff.contains("+line2_changed"),
            "{diff}"
        );

        // Empty, short, non-hex, wrong owner, or wrong path MUST return None.
        assert!(conflict_diff(&cache, "alice", &file_a, "", new).is_none());
        assert!(conflict_diff(&cache, "alice", &file_a, &old_hash[..6], new).is_none());
        assert!(conflict_diff(&cache, "alice", &file_a, "zzzzzzzzzzzz", new).is_none());
        assert!(conflict_diff(&cache, "bob", &file_a, &old_hash[..12], new).is_none());
        assert!(conflict_diff(&cache, "alice", &file_b, &old_hash[..12], new).is_none());
    }

    #[test]
    fn first_error_snippet_and_conflict_diff_respect_strict_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let cjk_line = "中".repeat(200); // 600 UTF-8 bytes per line
        let body = (0..10)
            .map(|_| cjk_line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(dir.path().join("wide.rs"), &body).unwrap();

        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: dir.path().join("auth.json"),
            default_cwd: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: crate::ShellKind::Auto,
            exec_limits: crate::config::ExecLimits::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        let base = BasePolicy::new(&cfg).unwrap();
        let policy = Policy::with_base(&base, &cfg, &Principal::full("t")).unwrap();
        let snippets =
            extract_error_context(dir.path(), &policy, "", " --> wide.rs:5:1\n", None, None);
        assert_eq!(snippets.len(), 1);
        assert!(
            snippets[0].snippet.len() + 64 <= MAX_TOTAL_BYTES,
            "first snippet exceeded strict cap: {} + 64 > {MAX_TOTAL_BYTES}",
            snippets[0].snippet.len()
        );
        assert!(snippets[0].snippet.ends_with("..."));

        let cache = files::SnapshotCache::default();
        let file = dir.path().join("big.txt");
        let old: String = (0..200).map(|i| format!("old_line_{i:04}\n")).collect();
        let new: String = (0..200).map(|i| format!("new_line_{i:04}\n")).collect();
        std::fs::write(&file, &new).unwrap();
        let old_hash = files::hash(old.as_bytes());
        cache.insert("alice", &file, &old_hash, old.into_bytes());
        let diff = conflict_diff(&cache, "alice", &file, &old_hash[..12], new.as_bytes()).unwrap();
        assert!(
            diff.len() <= MAX_CONFLICT_DIFF_BYTES,
            "conflict_diff exceeded cap: {} > {MAX_CONFLICT_DIFF_BYTES}",
            diff.len()
        );
        assert!(diff.ends_with("[diff truncated]"));
    }

    #[test]
    fn extracts_error_snippets_for_paths_with_spaces_without_swallowing_log_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let spaced_dir = dir.path().join("my dir");
        std::fs::create_dir_all(&spaced_dir).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            spaced_dir.join("main.rs"),
            "fn a() {}\nfn b() {\n    let bad = 1;\n}\n",
        )
        .unwrap();
        std::fs::write(
            spaced_dir.join("my file.cpp"),
            "int ok = 0;\nint broken = undeclared;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/plain.rs"),
            "fn f() {\n    panic!();\n}\n",
        )
        .unwrap();

        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: dir.path().join("auth.json"),
            default_cwd: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: crate::ShellKind::Auto,
            exec_limits: crate::config::ExecLimits::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        let base = BasePolicy::new(&cfg).unwrap();
        let policy = Policy::with_base(&base, &cfg, &Principal::full("t")).unwrap();

        let stderr = "error[E0425]: fail\n --> my dir/main.rs:3:5\nmy dir/my file.cpp(2,14): error C2065\nbuild failed at src/plain.rs:2:5\n";
        let snippets = extract_error_context(dir.path(), &policy, "", stderr, None, None);
        assert_eq!(snippets.len(), 3, "{snippets:?}");
        assert!(snippets[0].snippet.contains(">    3 |     let bad = 1;"));
        assert!(
            snippets[1]
                .snippet
                .contains(">    2 | int broken = undeclared;")
        );
        assert!(snippets[2].snippet.contains(">    2 |     panic!();"));

        // Absolute path with spaces after multi-word log prefix also matches cleanly.
        let abs_stderr = format!(
            "build failed at {}:3:5\n",
            spaced_dir.join("main.rs").display()
        );
        let abs_snippets = extract_error_context(dir.path(), &policy, "", &abs_stderr, None, None);
        assert_eq!(abs_snippets.len(), 1, "{abs_snippets:?}");
        assert!(
            abs_snippets[0]
                .snippet
                .contains(">    3 |     let bad = 1;")
        );
    }
}
