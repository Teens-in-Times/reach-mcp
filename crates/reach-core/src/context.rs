//! Piggyback context helpers that eliminate redundant follow-up Read round-trips:
//! 1. Auto-attach bounded source snippets + short SHA-256 on non-zero `Shell` exits.
//! 2. Build bounded, timed unified diffs on `Edit`/`Write` optimistic-concurrency conflicts when
//!    the caller's expected snapshot is present in the principal+path-scoped `SnapshotCache`.
#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;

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
const MAX_EXTRA_LOCATIONS: usize = 7;
const MAX_MORE_LOCATIONS_BYTES: usize = 200;
const MAX_CANDIDATES: usize = 64;
const CONTEXT_RADIUS: usize = 3;
const MAX_TOTAL_BYTES: usize = 1_500;
const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_CHARS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorSnippet {
    pub path: PathBuf,
    pub sha256: String,
    pub line: usize,
    pub start_line: usize,
    pub snippet: String,
}

const PATTERN_SOURCES: &[&str] = &[
    // Python tracebacks: File "path/to/file.py", line 42
    r#"File "([^"\r\n]+)", line (\d+)"#,
    // Node.js / ESM file:// URLs: `at file:///abs/path/file.mjs:12:5` or `at fn (file:///C:/path/file.mjs:12:5)`
    r#"(?m)(?:^|[\s(>\["'])(file://(?:localhost)?/(?:[A-Za-z]:)?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#,
    // MSVC / MSBuild / TypeScript (`tsc`): path/to/file.ts(42,10) or file.cpp(42)
    r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#,
    // Rust / Go / TS (`tsc --pretty`) / JS / pytest / gcc / clang / ESLint: `--> path:42:10` or `path:42`
    r#"(?m)(?:^|[\s(>\["']|-->\s*)((?:[A-Za-z]:[\\/])?[^\s"':()<>|?*\[\]]+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#,
    // MSVC / MSBuild / TS absolute paths with single-space segments
    r#"(?m)(?:^|[\s(>\["'])((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#,
    // MSVC / MSBuild / TS relative paths with single-space segments (anchored)
    r#"(?m)(?:^[ \t]*|[:(\["'][ \t]*)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+)\((\d+)(?:,\d+)?\)"#,
    // Colon absolute paths with single-space segments
    r#"(?m)(?:^|[\s(>\["']|-->[ \t]*)((?:[A-Za-z]:[\\/]|/)[^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#,
    // Colon relative paths with single-space segments (anchored, including Node.js `at <path>:line:col`)
    r#"(?m)(?:^[ \t]*|-->[ \t]*|[:(\["'][ \t]*|\bat[ \t]+)([^\s"':()<>|?*\[\]]+(?: [^\s"':()<>|?*\[\]]+)+\.[A-Za-z0-9_]+):(\d+)(?::\d+)?"#,
];

static PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    PATTERN_SOURCES
        .iter()
        .filter_map(|pat| Regex::new(pat).ok())
        .collect()
});

const POSIX_TOOLS: &[&str] = &[
    "rg", "fd", "jq", "grep", "sed", "awk", "find", "cat", "head", "tail", "wc", "cut", "sort",
    "uniq", "xargs", "tr", "tee", "diff", "patch", "which",
];

static ENV_ASSIGN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^[A-Za-z_][A-Za-z0-9_]*="#).ok());

static PS_TERM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)the term '([^'\r\n]+)' is not recognized"#).ok());

static CMD_NOT_RECOGNIZED_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)['"]([^'"\r\n]+)['"] is not recognized as an internal or external command"#)
        .ok()
});

static POSIX_CMD_NOT_FOUND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?im)(?:^|:\s*)([A-Za-z0-9_./\\-]+):\s*command not found\b"#).ok()
});

static POSIX_BARE_NOT_FOUND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?im)^(?:(?:[A-Za-z]:)?[A-Za-z0-9_./\\-]*[/\\])?(?:sh|dash|ash|zsh|bash)(?:\.exe)?:(?:[^\r\n:]*:)*\s*([A-Za-z0-9_./\\-]+):\s*not found\b"#)
        .ok()
});

fn percent_decode_path(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .map_or_else(|_| s.to_owned(), std::borrow::Cow::into_owned)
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
        let is_env_assign = |s: &str| ENV_ASSIGN_RE.as_ref().is_some_and(|re| re.is_match(s));
        let term_is_env_assign = PS_TERM_RE.as_ref().is_some_and(|ps_re| {
            ps_re
                .captures_iter(stderr)
                .filter_map(|c| c.get(1))
                .any(|m| is_env_assign(m.as_str().trim()))
        });
        let cmd_starts_env_assign = command.is_some_and(|c| is_env_assign(c.trim_start()));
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
        let find_in_regex = |re_opt: &Option<Regex>| {
            re_opt
                .as_ref()?
                .captures_iter(stderr)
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

    // 5. PowerShell quoting / ParserError on inline script commands (`python -c`, `node -e`, nested quotes).
    let ps_parse_err = stderr.contains("ParserError")
        || stderr_lower.contains("missing closing")
        || stderr_lower.contains("terminator expected at end of string")
        || stderr_lower.contains("unexpected token");
    if !matches!(shell, Some(crate::ShellKind::Bash | crate::ShellKind::Cmd)) && ps_parse_err {
        let cmd_l = command.unwrap_or("").to_ascii_lowercase();
        let has_inline_interpreter = cmd_l.contains("python -c")
            || cmd_l.contains("python3 -c")
            || cmd_l.contains("py -c")
            || cmd_l.contains("node -e")
            || cmd_l.contains("node --eval")
            || cmd_l.contains("\\\"")
            || cmd_l.contains("'\"")
            || cmd_l.contains("\"'");
        if is_ps_shell || has_inline_interpreter {
            return Some(
                "PowerShell quoting/ParserError detected; pass argv: [\"python\", \"-c\", \"...\"] (or [\"node\", \"-e\", \"...\"]) to bypass shell quoting."
                    .to_owned(),
            );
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

fn load_snippet_source(canon: &Path) -> Option<(String, String, String)> {
    let meta = std::fs::metadata(canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_SNIPPET_FILE_BYTES {
        return None;
    }
    let bytes = changes::bytes(canon).ok()??;
    let text = changes::text(&bytes).ok()?;
    let body = text.strip_prefix('\u{feff}').unwrap_or(text).to_owned();
    let full_hash = files::hash(&bytes);
    let short = changes::wire_hash(&full_hash).to_owned();
    Some((body, short, full_hash))
}

fn format_snippet_window(body: &str, line: usize) -> Option<(usize, String)> {
    let start = line.saturating_sub(CONTEXT_RADIUS + 1);
    let end = line.saturating_add(CONTEXT_RADIUS);
    let mut snippet = String::new();
    let mut total_seen = 0usize;
    let mut found_target = false;
    for (idx, content) in body.lines().enumerate() {
        total_seen = idx + 1;
        if idx >= end && found_target {
            break;
        }
        if total_seen == line {
            found_target = true;
        }
        if idx >= start && idx < end {
            let lineno = total_seen;
            let marker = if lineno == line { '>' } else { ' ' };
            let (shown, trunc) = crate::util::truncate_chars(content, MAX_LINE_CHARS);
            let suffix = if trunc { "..." } else { "" };
            let _ = writeln!(snippet, "{marker} {lineno:>4} | {shown}{suffix}");
        }
    }
    if total_seen == 0 || !found_target {
        return None;
    }
    Some((start + 1, snippet.trim_end_matches('\n').to_string()))
}

/// Extract up to 3 bounded, policy-checked source snippets referenced by a failed command's
/// stderr/stdout. Strictly enforces `policy.check` (granted roots & protected paths) and caps
/// per-file reads to 2 MiB.
#[cfg(test)]
pub fn extract_error_context(
    cwd: &Path,
    policy: &Policy,
    stdout: &str,
    stderr: &str,
    stdout_tail: Option<&str>,
    stderr_tail: Option<&str>,
) -> Vec<ErrorSnippet> {
    extract_error_context_with_hashes(cwd, policy, stdout, stderr, stdout_tail, stderr_tail).0
}

/// Same as `extract_error_context`, also returning `(canonical_path, full_sha256)` for each
/// emitted snippet so callers can auto-seed `SnapshotCache` OCC without a follow-up `Read`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn extract_error_context_with_hashes(
    cwd: &Path,
    policy: &Policy,
    stdout: &str,
    stderr: &str,
    stdout_tail: Option<&str>,
    stderr_tail: Option<&str>,
) -> (Vec<ErrorSnippet>, Vec<(PathBuf, String)>) {
    let (out, observed, _) =
        extract_error_context_full(cwd, policy, stdout, stderr, stdout_tail, stderr_tail);
    (out, observed)
}

/// Same as `extract_error_context_with_hashes`, also returning up to 7 additional unique
/// policy-checked `path:line` locations (positions 4..=10) beyond the top 3 full snippets.
pub fn extract_error_context_full(
    cwd: &Path,
    policy: &Policy,
    stdout: &str,
    stderr: &str,
    stdout_tail: Option<&str>,
    stderr_tail: Option<&str>,
) -> (Vec<ErrorSnippet>, Vec<(PathBuf, String)>, Vec<String>) {
    let locations = collect_candidate_locations(stdout, stderr, stdout_tail, stderr_tail);

    let mut out = Vec::new();
    let mut observed: Vec<(PathBuf, String)> = Vec::new();
    let mut extra_locs: Vec<String> = Vec::new();
    let mut seen_observed: HashSet<PathBuf> = HashSet::new();
    let mut seen_canon: HashSet<(PathBuf, usize)> = HashSet::new();
    let mut file_cache: HashMap<PathBuf, Option<(String, String, String)>> = HashMap::new();
    let mut used_bytes = 0usize;
    let canon_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

    for (raw_path, line) in locations {
        let collecting_extra = out.len() >= MAX_SNIPPETS || used_bytes >= MAX_TOTAL_BYTES;
        if collecting_extra && extra_locs.len() >= MAX_EXTRA_LOCATIONS {
            break;
        }
        let candidate = files::resolve(cwd, &raw_path);
        let Ok(canon) = policy.check_canonical(&candidate) else {
            continue;
        };
        if !seen_canon.insert((canon.clone(), line)) {
            continue;
        }
        if collecting_extra {
            if std::fs::symlink_metadata(&canon).is_ok_and(|m| m.file_type().is_file()) {
                let path_wire = files::wire_path(&canon_cwd, &canon);
                extra_locs.push(format!("{}:{line}", path_wire.to_string_lossy()));
            }
            continue;
        }
        let cached = file_cache
            .entry(canon.clone())
            .or_insert_with(|| load_snippet_source(&canon));
        let Some((body, short, full_hash)) = cached.as_ref() else {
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
            if extra_locs.len() < MAX_EXTRA_LOCATIONS {
                extra_locs.push(format!("{}:{line}", path_wire.to_string_lossy()));
            }
            continue;
        }
        used_bytes += entry_cost;
        if seen_observed.insert(canon.clone()) {
            observed.push((canon, full_hash.clone()));
        }
        out.push(ErrorSnippet {
            path: path_wire,
            sha256: short.clone(),
            line,
            start_line,
            snippet,
        });
    }
    (out, observed, extra_locs)
}

/// Format additional `path:line` locations into a single compact line strictly `<= 200` bytes
/// (respecting UTF-8 char boundaries). Returns `None` when `extra` is empty.
pub fn format_more_locations(extra: &[String]) -> Option<String> {
    if extra.is_empty() {
        return None;
    }
    const PREFIX: &str = "More locations: ";
    let mut out = String::from(PREFIX);
    let mut added = 0usize;
    for loc in extra.iter().take(MAX_EXTRA_LOCATIONS) {
        let sep = if added == 0 { "" } else { ", " };
        let needed = sep.len() + loc.len();
        if out.len() + needed <= MAX_MORE_LOCATIONS_BYTES {
            out.push_str(sep);
            out.push_str(loc);
            added += 1;
        } else if added == 0 {
            let remain = MAX_MORE_LOCATIONS_BYTES.saturating_sub(out.len());
            let mut end = remain.min(loc.len());
            while end > 0 && !loc.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&loc[..end]);
            added += 1;
            break;
        } else {
            break;
        }
    }
    (added > 0).then_some(out)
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

const MAX_CONFLICT_DIFF_BYTES: usize = 1_500;
const CONFLICT_DIFF_TIMEOUT: Duration = Duration::from_millis(100);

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
    let old_text = old_bytes.as_str()?;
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
