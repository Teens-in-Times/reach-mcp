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

static PATTERNS: LazyLock<[Regex; 8]> = LazyLock::new(|| {
    [
        // Python tracebacks: File "path/to/file.py", line 42
        Regex::new(r#"File "([^"\r\n]+)", line (\d+)"#).expect("python error regex"),
        // Node.js / ESM file:// URLs: `at file:///abs/path/file.mjs:12:5` or `at fn (file:///C:/path/file.mjs:12:5)`
        Regex::new(r#"(?m)(?:^|[\s(>\["'])(file://(?:localhost)?/(?:[A-Za-z]:)?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("file url error regex"),
        // MSVC / MSBuild / TypeScript (`tsc`): path/to/file.ts(42,10) or file.cpp(42)
        Regex::new(r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc error regex"),
        // Rust / Go / TS (`tsc --pretty`) / JS / pytest / gcc / clang / ESLint: `--> path:42:10` or `path:42`
        Regex::new(r#"(?m)(?:^|[\s(>\["']|-->\s*)((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon error regex"),
        // MSVC / MSBuild / TS absolute paths with single-space segments
        Regex::new(r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc abs spaced error regex"),
        // MSVC / MSBuild / TS relative paths with single-space segments (anchored)
        Regex::new(r#"(?m)(?:^[ \t]*|[:(\["'][ \t]*)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#)
            .expect("msvc rel spaced error regex"),
        // Colon absolute paths with single-space segments
        Regex::new(r#"(?m)(?:^|[\s(>\["']|-->[ \t]*)((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon abs spaced error regex"),
        // Colon relative paths with single-space segments (anchored, including Node.js `at <path>:line:col`)
        Regex::new(r#"(?m)(?:^[ \t]*|-->[ \t]*|[:(\["'][ \t]*|\bat[ \t]+)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#)
            .expect("colon rel spaced error regex"),
    ]
});

const POSIX_TOOLS: &[&str] = &[
    "rg", "fd", "jq", "grep", "sed", "awk", "find", "cat", "head", "tail", "wc", "cut", "sort",
    "uniq", "xargs", "tr", "tee", "diff", "patch", "which",
];

static ENV_ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[A-Za-z_][A-Za-z0-9_]*="#).expect("env assign regex"));

static PS_TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)the term '([^'\r\n]+)' is not recognized"#).expect("ps term regex")
});

static CMD_NOT_RECOGNIZED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)['"]([^'"\r\n]+)['"] is not recognized as an internal or external command"#)
        .expect("cmd not recognized regex")
});

static POSIX_CMD_NOT_FOUND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)(?:^|:\s*)([A-Za-z0-9_./\\-]+):\s*command not found\b"#)
        .expect("posix command not found regex")
});

static POSIX_BARE_NOT_FOUND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^(?:(?:[A-Za-z]:)?[A-Za-z0-9_./\\-]*[/\\])?(?:sh|dash|ash|zsh|bash)(?:\.exe)?:(?:[^\r\n:]*:)*\s*([A-Za-z0-9_./\\-]+):\s*not found\b"#)
        .expect("posix bare not found regex")
});

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_path(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn normalize_raw_path(raw: &str) -> String {
    if let Some(rest) = raw
        .strip_prefix("file://localhost/")
        .or_else(|| raw.strip_prefix("file:///"))
    {
        let decoded = percent_decode_path(rest);
        let bytes = decoded.as_bytes();
        // Windows drive URL: `file:///C:/path/file.mjs` -> `C:/path/file.mjs`
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            decoded
        } else {
            format!("/{decoded}")
        }
    } else {
        raw.to_owned()
    }
}

fn find_posix_tool(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    POSIX_TOOLS
        .iter()
        .copied()
        .find(|&tool| tool.eq_ignore_ascii_case(base))
}

fn first_command_token(command: &str) -> Option<&str> {
    let trimmed = command.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.split('\'').next()
    } else {
        trimmed
            .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&'))
            .next()
    }
}

/// Deterministically diagnose high-confidence cross-shell syntax misuse or missing POSIX tools.
/// Returns `None` on zero/missing exit codes or whenever confidence is not high.
pub fn diagnose_shell_error(
    shell: Option<crate::ShellKind>,
    command: Option<&str>,
    exit_code: Option<i32>,
    stderr: &str,
) -> Option<String> {
    let code = exit_code?;
    if code == 0 || stderr.trim().is_empty() {
        return None;
    }
    let stderr_lower = stderr.to_ascii_lowercase();

    // 1. PowerShell 5.1 does not support `&&` / `||` statement separators.
    if stderr_lower.contains("the token '&&' is not a valid statement separator")
        || stderr_lower.contains("the token '||' is not a valid statement separator")
        || stderr_lower.contains("is not a valid statement separator in this version")
    {
        let token = if stderr_lower.contains("'||'") && !stderr_lower.contains("'&&'") {
            "||"
        } else {
            "&&"
        };
        return Some(format!(
            "PowerShell 5.1 does not support '{token}'; use ';' or set shell: \"pwsh\" / \"bash\"."
        ));
    }

    // 2. PowerShell reserves `<` and `<<` input redirection operators.
    if stderr_lower.contains("the '<' operator is reserved for future use")
        || stderr_lower.contains("the '<<' operator is reserved for future use")
    {
        return Some(
            "PowerShell reserves '<'/'<<' redirection; pass stdin: \"...\" or set shell: \"bash\"."
                .to_owned(),
        );
    }

    // 3. PowerShell does not support POSIX leading `VAR=val cmd` environment assignment.
    let ps_not_found = stderr_lower.contains("is not recognized as the name of a cmdlet")
        || stderr.contains("CommandNotFoundException");
    let is_ps_shell = matches!(
        shell,
        Some(crate::ShellKind::Powershell | crate::ShellKind::Pwsh)
    );
    if !matches!(shell, Some(crate::ShellKind::Bash | crate::ShellKind::Cmd))
        && (ps_not_found || (is_ps_shell && stderr_lower.contains("is not recognized")))
    {
        let term_is_env_assign = PS_TERM_RE
            .captures_iter(stderr)
            .filter_map(|c| c.get(1))
            .any(|m| ENV_ASSIGN_RE.is_match(m.as_str().trim()));
        let cmd_starts_env_assign = command.is_some_and(|c| ENV_ASSIGN_RE.is_match(c.trim_start()));
        if term_is_env_assign || cmd_starts_env_assign {
            return Some(
                "PowerShell does not support POSIX 'VAR=val cmd' syntax; pass env: { ... } or set shell: \"bash\"."
                    .to_owned(),
            );
        }
    }

    // 3b. PowerShell aliases `rm` to `Remove-Item`, where POSIX `-f`/`-rf` fails parameter binding.
    if !matches!(shell, Some(crate::ShellKind::Bash | crate::ShellKind::Cmd))
        && (stderr_lower.contains("a parameter cannot be found that matches parameter name")
            || (stderr_lower.contains("parameter name") && stderr_lower.contains("is ambiguous")))
        && (stderr_lower.contains("remove-item")
            || command.is_some_and(|c| {
                c.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("rm"))
            }))
    {
        return Some(
            "PowerShell aliases 'rm' to Remove-Item (not POSIX rm); use tools.delete, argv, or shell: \"bash\"."
                .to_owned(),
        );
    }

    // 4. Missing common POSIX CLI tools (`CommandNotFound`).
    let has_not_found_marker = stderr_lower.contains("is not recognized")
        || stderr.contains("CommandNotFoundException")
        || stderr_lower.contains("not found");
    if has_not_found_marker {
        let find_in_regex = |re: &Regex| {
            re.captures_iter(stderr)
                .filter_map(|c| c.get(1))
                .find_map(|m| find_posix_tool(m.as_str()))
        };
        let is_single_command = |cmd: &str| {
            !cmd.contains('|') && !cmd.contains("&&") && !cmd.contains("||") && !cmd.contains(';')
        };
        let found_cmd = find_in_regex(&PS_TERM_RE)
            .or_else(|| find_in_regex(&CMD_NOT_RECOGNIZED_RE))
            .or_else(|| find_in_regex(&POSIX_CMD_NOT_FOUND_RE))
            .or_else(|| find_in_regex(&POSIX_BARE_NOT_FOUND_RE))
            .or_else(|| {
                if stderr_lower.contains("is not recognized")
                    || stderr.contains("CommandNotFoundException")
                    || stderr_lower.contains("command not found")
                {
                    command
                        .filter(|c| is_single_command(c))
                        .and_then(first_command_token)
                        .and_then(find_posix_tool)
                } else {
                    None
                }
            });

        if let Some(cmd) = found_cmd {
            return Some(if matches!(shell, Some(crate::ShellKind::Bash)) {
                format!(
                    "'{cmd}' was not found; consider built-in tools.grep/tools.glob or JS processing."
                )
            } else {
                format!(
                    "'{cmd}' was not found; consider built-in tools.grep/tools.glob, JS processing, or shell: \"bash\"."
                )
            });
        }
    }

    None
}

fn collect_candidate_locations(
    stdout: &str,
    stderr: &str,
    stdout_tail: Option<&str>,
    stderr_tail: Option<&str>,
) -> Vec<(String, usize)> {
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
                let raw_path = normalize_raw_path(cap[1].trim());
                let Ok(line) = cap[2].parse::<usize>() else {
                    continue;
                };
                if line == 0 || raw_path.is_empty() || raw_path.len() > 260 {
                    continue;
                }
                found.push((m.start(), raw_path, line));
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
    locations
}

fn load_snippet_source(canon: &Path) -> Option<(String, String)> {
    let meta = std::fs::metadata(canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_SNIPPET_FILE_BYTES {
        return None;
    }
    let bytes = changes::bytes(canon).ok()??;
    let text = changes::text(&bytes).ok()?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text).to_owned();
    let full_hash = files::hash(&bytes);
    let short = changes::wire_hash(&full_hash).to_owned();
    Some((body, short))
}

fn format_snippet_window(body: &str, line: usize) -> Option<(usize, String)> {
    let lines: Vec<&str> = body.lines().collect();
    if lines.is_empty() || line > lines.len() {
        return None;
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
    Some((start + 1, snippet.trim_end_matches('\n').to_string()))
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
    let locations = collect_candidate_locations(stdout, stderr, stdout_tail, stderr_tail);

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
        let cached = file_cache
            .entry(canon.clone())
            .or_insert_with(|| load_snippet_source(&canon));
        let Some((body, short)) = cached.as_ref() else {
            continue;
        };
        let Some((start_line, mut snippet)) = format_snippet_window(body, line) else {
            continue;
        };
        let path_wire = files::wire_path(&canon_cwd, &canon);
        let path_json_len = json_escaped_len(&path_wire.to_string_lossy());
        let meta_overhead = path_json_len + short.len() + 64;
        if out.is_empty() && json_escaped_len(&snippet) + meta_overhead > MAX_TOTAL_BYTES {
            let cap = MAX_TOTAL_BYTES.saturating_sub(meta_overhead);
            snippet = truncate_json_bytes_with_ellipsis(&snippet, cap);
        }
        let entry_cost = json_escaped_len(&snippet) + meta_overhead;
        if used_bytes + entry_cost > MAX_TOTAL_BYTES {
            continue;
        }
        used_bytes += entry_cost;
        out.push(ErrorSnippet {
            path: path_wire,
            sha256: short.clone(),
            line,
            start_line,
            snippet,
        });
    }
    out
}

fn json_escaped_len(s: &str) -> usize {
    let mut len = 2usize; // surrounding quotes
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
    }
    len
}

fn truncate_json_bytes_with_ellipsis(s: &str, max_json_bytes: usize) -> String {
    if json_escaped_len(s) <= max_json_bytes {
        return s.to_owned();
    }
    if max_json_bytes <= 5 {
        return String::new();
    }
    let budget = max_json_bytes.saturating_sub(5); // quotes (2) + "..." (3)
    let mut used = 0usize;
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let ch_len = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        if used + ch_len > budget {
            break;
        }
        used += ch_len;
        end = idx + ch.len_utf8();
    }
    format!("{}...", &s[..end])
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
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
            let end = floor_char_boundary(s, remain);
            if end > 0 {
                self.buf.push_str(&s[..end]);
            }
            self.truncated = true;
            Err(fmt::Error)
        }
    }
}

/// Render a bounded, timed unified diff between a principal+path-scoped cached snapshot matching
/// `expected_prefix` (8..=64 hex) and `current_bytes`.
#[cfg(test)]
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

    fn test_policy(dir: &Path) -> Policy {
        let cfg = Config {
            listen: "127.0.0.1:42373".parse().unwrap(),
            auth_file: dir.join("auth.json"),
            default_cwd: dir.to_path_buf(),
            state_dir: dir.join("state"),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: crate::ShellKind::Auto,
            exec_limits: crate::config::ExecLimits::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
        };
        let base = BasePolicy::new(&cfg).unwrap();
        let mut p = Principal::full("t");
        p.path_mode = crate::auth::PathMode::Allow;
        p.roots = vec![dir.to_path_buf()];
        Policy::with_base(&base, &cfg, &p).unwrap()
    }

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

        let policy = test_policy(dir.path());

        let stderr = format!(
            "error[E0425]: cannot find value\n --> \"src/main.rs:4:13\"\nFile \"app.py\", line 2\n{}:1:1\n",
            secret.display()
        );
        let snippets = extract_error_context(dir.path(), &policy, "", &stderr, None, None);
        assert_eq!(snippets.len(), 2, "{snippets:?}");
        assert!(snippets[0].snippet.contains(">    4 |     let y = oops;"));
        assert_eq!(snippets[0].sha256.len(), 16);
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

        let policy = test_policy(dir.path());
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
    fn error_context_budget_accounts_for_long_paths_and_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seg = "a".repeat(80);
        let deep = dir.path().join(&seg).join(&seg);
        std::fs::create_dir_all(&deep).expect("mkdir");
        let mut stderr = String::new();
        for i in 0..3 {
            let name = format!("long_file_{i}.rs");
            let file_path = deep.join(&name);
            let body = "let x = 1;\n".repeat(12);
            std::fs::write(&file_path, body).expect("write");
            let _ = writeln!(stderr, " --> {seg}/{seg}/{name}:5:1");
        }
        let policy = test_policy(dir.path());
        let snippets = extract_error_context(dir.path(), &policy, "", &stderr, None, None);
        let accounted: usize = snippets
            .iter()
            .map(|s| s.path.as_os_str().len() + s.sha256.len() + s.snippet.len() + 64)
            .sum();
        assert!(
            accounted <= MAX_TOTAL_BYTES,
            "accounted error_context budget {accounted} > {MAX_TOTAL_BYTES}"
        );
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

        let policy = test_policy(dir.path());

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

    #[test]
    fn extracts_ts_node_file_url_go_panic_and_pytest_snippets() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::create_dir_all(dir.path().join("my dir")).unwrap();

        std::fs::write(
            dir.path().join("src/index.ts"),
            "const a = 1;\nconst b: number = 'oops';\nexport { a, b };\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/app.mjs"),
            "export function run() {\n  throw new Error('boom');\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("my dir/esm.mjs"),
            "const ok = 1;\nthrow new Error('spaced');\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pkg/server.go"),
            "package pkg\nfunc Serve() {\n\tpanic(\"boom\")\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("tests/test_foo.py"),
            "def test_x():\n    assert 1 == 2\n",
        )
        .unwrap();
        let secret_mjs = outside.path().join("secret.mjs");
        std::fs::write(&secret_mjs, "const SECRET = 1;\n").unwrap();

        let policy = test_policy(dir.path());

        // TypeScript (tsc paren + pretty colon)
        let ts_err = "src/index.ts(2,7): error TS2322: Type 'string' is not assignable to type 'number'.\nsrc/index.ts:2:7 - error TS2322: duplicate\n";
        let ts_snips = extract_error_context(dir.path(), &policy, "", ts_err, None, None);
        assert_eq!(ts_snips.len(), 1, "{ts_snips:?}");
        assert!(
            ts_snips[0]
                .snippet
                .contains(">    2 | const b: number = 'oops';")
        );

        // Node.js stack trace with file:/// URL, percent-encoded space, and outside-root block
        let canon_app = std::fs::canonicalize(dir.path().join("src/app.mjs")).unwrap();
        let canon_spaced = std::fs::canonicalize(dir.path().join("my dir/esm.mjs")).unwrap();
        let canon_secret = std::fs::canonicalize(&secret_mjs).unwrap();
        let to_file_url = |p: &Path| {
            let clean = crate::policy::clean_path(p);
            let s = clean
                .to_string_lossy()
                .replace('\\', "/")
                .replace(' ', "%20");
            if s.starts_with('/') {
                format!("file://{s}")
            } else {
                format!("file:///{s}")
            }
        };
        let node_err = format!(
            "Error: boom\n    at run ({}:2:9)\n    at {}:2:1\n    at {}:1:1\n",
            to_file_url(&canon_app),
            to_file_url(&canon_spaced),
            to_file_url(&canon_secret),
        );
        let node_snips = extract_error_context(dir.path(), &policy, "", &node_err, None, None);
        assert_eq!(node_snips.len(), 2, "{node_snips:?}");
        assert!(
            node_snips[0]
                .snippet
                .contains(">    2 |   throw new Error('boom');")
        );
        assert!(
            node_snips[1]
                .snippet
                .contains(">    2 | throw new Error('spaced');")
        );

        // Go panic (`path/file.go:line +0x1a`) & compiler (`path/file.go:line:col:`)
        let go_err =
            "panic: boom\n\ngoroutine 1 [running]:\npkg.Serve()\n\tpkg/server.go:3 +0x1a\n";
        let go_snips = extract_error_context(dir.path(), &policy, "", go_err, None, None);
        assert_eq!(go_snips.len(), 1, "{go_snips:?}");
        assert!(go_snips[0].snippet.contains(">    3 | \tpanic(\"boom\")"));

        // pytest
        let pytest_err = "FAILED tests/test_foo.py::test_x\ntests/test_foo.py:2: AssertionError\n";
        let py_snips = extract_error_context(dir.path(), &policy, "", pytest_err, None, None);
        assert_eq!(py_snips.len(), 1, "{py_snips:?}");
        assert!(py_snips[0].snippet.contains(">    2 |     assert 1 == 2"));
    }

    #[test]
    fn diagnose_shell_error_matches_high_confidence_patterns_without_false_positives() {
        // 1. PowerShell 5.1 `&&`
        let h1 = diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("echo a && echo b"),
            Some(1),
            "The token '&&' is not a valid statement separator in this version.",
        );
        assert_eq!(
            h1.as_deref(),
            Some(
                "PowerShell 5.1 does not support '&&'; use ';' or set shell: \"pwsh\" / \"bash\"."
            )
        );

        // 2. PowerShell POSIX `VAR=val cmd`
        let h2 = diagnose_shell_error(
            Some(crate::ShellKind::Pwsh),
            Some("FOO=1 cargo test"),
            Some(1),
            "FOO=1 : The term 'FOO=1' is not recognized as the name of a cmdlet, function, script file, or operable program.",
        );
        assert_eq!(
            h2.as_deref(),
            Some(
                "PowerShell does not support POSIX 'VAR=val cmd' syntax; pass env: { ... } or set shell: \"bash\"."
            )
        );

        // 3. PowerShell `<` / `<<`
        let h3 = diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("cat < in.txt"),
            Some(1),
            "The '<' operator is reserved for future use.",
        );
        assert_eq!(
            h3.as_deref(),
            Some(
                "PowerShell reserves '<'/'<<' redirection; pass stdin: \"...\" or set shell: \"bash\"."
            )
        );

        // 4. Missing POSIX tool (PowerShell, cmd, bash)
        let h4_ps = diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("rg foo src/"),
            Some(1),
            "rg : The term 'rg' is not recognized as the name of a cmdlet.",
        );
        assert_eq!(
            h4_ps.as_deref(),
            Some(
                "'rg' was not found; consider built-in tools.grep/tools.glob, JS processing, or shell: \"bash\"."
            )
        );

        let h4_bash = diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("jq '.a' data.json"),
            Some(127),
            "bash: line 1: jq: command not found",
        );
        assert_eq!(
            h4_bash.as_deref(),
            Some("'jq' was not found; consider built-in tools.grep/tools.glob or JS processing.")
        );

        // Negative cases: exit 0, None exit, non-POSIX tool, file not found
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Powershell),
                Some("echo a && echo b"),
                Some(0),
                "The token '&&' is not a valid statement separator in this version.",
            )
            .is_none()
        );
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Powershell),
                Some("echo a && echo b"),
                None,
                "The token '&&' is not a valid statement separator in this version.",
            )
            .is_none()
        );
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Bash),
                Some("cat missing.txt"),
                Some(1),
                "cat: missing.txt: not found",
            )
            .is_none()
        );
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Bash),
                Some("custom_tool --version"),
                Some(127),
                "bash: custom_tool: command not found",
            )
            .is_none()
        );
    }

    #[test]
    fn diagnose_shell_error_regression_multiline_pipes_and_false_positives() {
        // PowerShell 5.1 `||` separator reports `||` rather than `&&`.
        let h_or = diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("echo a || echo b"),
            Some(1),
            "The token '||' is not a valid statement separator in this version.",
        );
        assert_eq!(
            h_or.as_deref(),
            Some(
                "PowerShell 5.1 does not support '||'; use ';' or set shell: \"pwsh\" / \"bash\"."
            )
        );

        // Plain log/test lines like `diff: not found` or `sort: not found` must NOT false-positive.
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Bash),
                Some("cargo test"),
                Some(1),
                "test failed\ndiff: not found\nsort: not found",
            )
            .is_none()
        );

        // Shell-prefixed bare `not found` (e.g. dash/sh) still matches.
        let h_sh = diagnose_shell_error(
            Some(crate::ShellKind::Auto),
            Some("rg foo src/"),
            Some(127),
            "sh: 1: rg: not found",
        );
        assert_eq!(
            h_sh.as_deref(),
            Some(
                "'rg' was not found; consider built-in tools.grep/tools.glob, JS processing, or shell: \"bash\"."
            )
        );

        // Multi-line stderr: unrelated first line must not mask line 2 `bash: jq: command not found`.
        let h_multi = diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("foo && jq '.a' data.json"),
            Some(127),
            "foo: not found\nbash: jq: command not found",
        );
        assert_eq!(
            h_multi.as_deref(),
            Some("'jq' was not found; consider built-in tools.grep/tools.glob or JS processing.")
        );

        // Pipeline `cat a.txt | missing_cmd` must NOT fall back to `cat`.
        assert!(
            diagnose_shell_error(
                Some(crate::ShellKind::Bash),
                Some("cat a.txt | missing_cmd"),
                Some(127),
                "bash: missing_cmd: command not found",
            )
            .is_none()
        );

        // PowerShell `rm -f` parameter ambiguity hints Remove-Item alias.
        let h_rm = diagnose_shell_error(
            Some(crate::ShellKind::Pwsh),
            Some("rm -f temp.log"),
            Some(1),
            "Remove-Item: Parameter cannot be processed because the parameter name 'f' is ambiguous.",
        );
        assert!(
            h_rm.as_deref()
                .is_some_and(|s| s.contains("Remove-Item") && s.contains("tools.delete")),
            "got: {h_rm:?}"
        );

        // Mid-command POSIX assignment `code=$?` on line 2 of pwsh stderr is diagnosed.
        let h_mid_assign = diagnose_shell_error(
            Some(crate::ShellKind::Pwsh),
            Some("node a.js; code=$?; echo $code"),
            Some(1),
            "some warning\ncode=True: The term 'code=True' is not recognized as the name of a cmdlet.",
        );
        assert!(
            h_mid_assign
                .as_deref()
                .is_some_and(|s| s.contains("VAR=val")),
            "got: {h_mid_assign:?}"
        );
    }
}
