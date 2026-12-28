// Adapted in part from QwinkleTee/fastsh (src/node_shim.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
//! Safe direct-execution parser for standard npm/Node `.cmd` shims.
//!
//! Avoids spawning `cmd.exe` for the 4 standard `cmd-shim` layouts while rejecting
//! complex scripts, control/metacharacters, absolute paths, and `..` traversal.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Maximum `.cmd` shim file size inspected (16 KiB).
pub(crate) const MAX_SHIM_BYTES: usize = 16 * 1024;

const REJECTED_MARKERS: &[&str] = &[
    "NPM_PREFIX_JS",
    "NPM-PREFIX.JS",
    "FOR /",
    "POWERSHELL",
    "PWSH",
    "SETX ",
];

/// Priority rule for locating `node.exe`, matching the original shim template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodePreference {
    /// Prefer `<shim_dir>\node.exe` if present, otherwise search `PATH`.
    LocalThenPath,
    /// Search `PATH` only (never prefer a sibling `node.exe`).
    PathOnly,
}

/// Platform-independent parse result for a recognized Node `.cmd` shim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedNodeShim {
    pub(crate) node_preference: NodePreference,
    /// Relative path to the `.js`/`.cjs`/`.mjs` entrypoint using `/` separators.
    pub(crate) relative_target: String,
    /// Optional static prefix arguments (unused by standard templates, reserved for direct exec).
    pub(crate) extra_args: Vec<String>,
}

/// Resolved direct-invocation target for a matched `.cmd` shim.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeShimMatch {
    pub(crate) node_exe: PathBuf,
    pub(crate) prefix_args: Vec<String>,
}

/// Returns `true` if a `.cmd` shim contains directives that must fall back to `cmd.exe`.
pub(crate) fn is_rejected_shim_content(content: &str) -> bool {
    let upper = content.to_ascii_uppercase();
    REJECTED_MARKERS.iter().any(|m| upper.contains(m))
}

/// Validates that `raw_rel` is a safe relative `.js`/`.cjs`/`.mjs` path with no `%`,
/// control characters, absolute prefixes, shell metacharacters, or `..` traversal.
pub(crate) fn is_safe_relative_js_target(raw_rel: &str) -> bool {
    if raw_rel.is_empty() || raw_rel.trim() != raw_rel {
        return false;
    }
    if raw_rel.starts_with('/') || raw_rel.starts_with('\\') {
        return false;
    }
    let bytes = raw_rel.as_bytes();
    // Reject Windows drive-letter prefixes (e.g. `C:\...` or `C:foo.js`).
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for b in bytes {
        if *b < 0x20 || *b == 0x7f {
            return false;
        }
        if matches!(
            *b,
            b'%' | b'&'
                | b'|'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'^'
                | b'!'
                | b';'
                | b'"'
                | b'\''
                | b'`'
                | b'$'
                | b'*'
                | b'?'
                | b':'
        ) {
            return false;
        }
    }
    let mut has_segment = false;
    for seg in raw_rel.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return false;
        }
        has_segment = true;
    }
    if !has_segment {
        return false;
    }
    let lower = raw_rel.to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".cjs") || lower.ends_with(".mjs")
}

/// Strips a `%dp0%\`, `%dp0%/`, `%~dp0\`, or `%~dp0/` prefix (case-insensitive).
fn strip_dp0_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    for prefix in ["%~dp0\\", "%~dp0/", "%dp0%\\", "%dp0%/"] {
        if bytes.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Some(&s[prefix.len()..]);
        }
    }
    None
}

fn normalize_rel(rel: &str) -> String {
    rel.replace('\\', "/")
}

/// Extracts a quoted `"%dp0%\<rel>"` or `"%~dp0\<rel>"` target from a line that ends with `%*`.
fn extract_dp0_target_from_quoted(s: &str) -> Option<String> {
    let mut rest = s;
    while let Some(open) = rest.find('"') {
        let after_open = &rest[open + 1..];
        let close = after_open.find('"')?;
        let inside = &after_open[..close];
        if let Some(rel) = strip_dp0_prefix(inside)
            && is_safe_relative_js_target(rel)
        {
            return Some(normalize_rel(rel));
        }
        rest = &after_open[close + 1..];
    }
    None
}

fn is_comment_or_empty(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.starts_with("REM ") || upper == "REM" || trimmed.starts_with("::")
}

/// Template 1: modern `cmd-shim` (`GOTO start` + `:find_dp0` + `IF EXIST "%dp0%\node.exe"`
/// + `SET "_prog=..."` + `endLocal & goto #_undefined_# ... "%_prog%" "%dp0%\<rel>" %*`).
fn parse_modern_goto_start(lines: &[&str], joined_upper: &str) -> Option<ParsedNodeShim> {
    if !joined_upper.contains("GOTO START")
        || !joined_upper.contains("IF EXIST \"%DP0%\\NODE.EXE\"")
        || !joined_upper.contains("SET \"_PROG=%DP0%\\NODE.EXE\"")
        || !joined_upper.contains("SET \"_PROG=NODE\"")
    {
        return None;
    }
    let exec_line = lines.iter().rev().copied().find(|l| {
        let u = l.to_ascii_uppercase();
        u.contains("\"%_PROG%\"") && u.ends_with("%*")
    })?;
    let target = extract_dp0_target_from_quoted(exec_line)?;
    Some(ParsedNodeShim {
        node_preference: NodePreference::LocalThenPath,
        relative_target: target,
        extra_args: Vec::new(),
    })
}

/// Template 2: classic `@IF EXIST "%~dp0\node.exe" ( ... ) ELSE ( ... )`.
fn parse_classic_if_exist(lines: &[&str], joined_upper: &str) -> Option<ParsedNodeShim> {
    if !joined_upper.contains("IF EXIST \"%~DP0\\NODE.EXE\"")
        && !joined_upper.contains("IF EXIST \"%~DP0/NODE.EXE\"")
    {
        return None;
    }
    let mut targets = Vec::new();
    for line in lines {
        let u = line.to_ascii_uppercase();
        if u.ends_with("%*")
            && (u.contains("%~DP0\\NODE.EXE")
                || u.contains("%~DP0/NODE.EXE")
                || u.starts_with("NODE "))
            && let Some(t) = extract_dp0_target_from_quoted(line)
        {
            targets.push(t);
        }
    }
    if targets.is_empty() {
        return None;
    }
    let first = targets[0].clone();
    if targets.iter().all(|t| t == &first) {
        return Some(ParsedNodeShim {
            node_preference: NodePreference::LocalThenPath,
            relative_target: first,
            extra_args: Vec::new(),
        });
    }
    None
}

/// Template 3: `NPM_SHIM_JS` variable assignment + `node`/`%_prog%` invocation.
fn parse_npm_shim_js(lines: &[&str], joined_upper: &str) -> Option<ParsedNodeShim> {
    if !joined_upper.contains("NPM_SHIM_JS") {
        return None;
    }
    let mut assigned: Option<String> = None;
    let mut invoked = false;
    let mut checks_local_node = false;
    for line in lines {
        let u = line.to_ascii_uppercase();
        if u.contains("IF EXIST") && u.contains("NODE.EXE") {
            checks_local_node = true;
        }
        if let Some(pos) = u.find("NPM_SHIM_JS=") {
            let rhs = line[pos + "NPM_SHIM_JS=".len()..]
                .trim()
                .trim_end_matches('"');
            let rhs = rhs.trim_start_matches('"');
            if let Some(rel) = strip_dp0_prefix(rhs)
                && is_safe_relative_js_target(rel)
            {
                assigned = Some(normalize_rel(rel));
            }
        } else if u.contains("\"%NPM_SHIM_JS%\"") && u.ends_with("%*") {
            invoked = true;
        }
    }
    let relative_target = assigned?;
    if !invoked {
        return None;
    }
    let node_preference = if checks_local_node {
        NodePreference::LocalThenPath
    } else {
        NodePreference::PathOnly
    };
    Some(ParsedNodeShim {
        node_preference,
        relative_target,
        extra_args: Vec::new(),
    })
}

/// Template 4: minimal wrapper (`@echo off` followed by a single `node` or `"%~dp0\node.exe"` call).
fn parse_minimal_wrapper(lines: &[&str]) -> Option<ParsedNodeShim> {
    let mut active = Vec::new();
    for line in lines {
        let u = line.to_ascii_uppercase();
        if u == "@ECHO OFF" || u == "ECHO OFF" || u == "@SETLOCAL" || u == "SETLOCAL" {
            continue;
        }
        active.push(*line);
    }
    if active.len() != 1 {
        return None;
    }
    let line = active[0];
    let u = line.to_ascii_uppercase();
    if !u.ends_with("%*") {
        return None;
    }
    let (pref, rest) = if let Some(after) = u.strip_prefix("NODE ") {
        let offset = line.len() - after.len();
        (NodePreference::PathOnly, line[offset..].trim_start())
    } else if let Some(after) = u.strip_prefix("NODE.EXE ") {
        let offset = line.len() - after.len();
        (NodePreference::PathOnly, line[offset..].trim_start())
    } else if u.starts_with("\"%~DP0\\NODE.EXE\"")
        || u.starts_with("\"%~DP0/NODE.EXE\"")
        || u.starts_with("\"%DP0%\\NODE.EXE\"")
        || u.starts_with("\"%DP0%/NODE.EXE\"")
    {
        let first_end = line[1..].find('"')? + 2;
        (
            NodePreference::LocalThenPath,
            line[first_end..].trim_start(),
        )
    } else {
        return None;
    };
    let rest_no_args = rest.strip_suffix("%*")?.trim();
    let inner = rest_no_args.strip_prefix('"')?.strip_suffix('"')?;
    let rel = strip_dp0_prefix(inner)?;
    if !is_safe_relative_js_target(rel) {
        return None;
    }
    Some(ParsedNodeShim {
        node_preference: pref,
        relative_target: normalize_rel(rel),
        extra_args: Vec::new(),
    })
}

/// Parses a `.cmd` shim body against the 4 supported standard npm/Node templates.
pub(crate) fn parse_node_cmd_shim(content: &str) -> Option<ParsedNodeShim> {
    if content.is_empty() || content.len() > MAX_SHIM_BYTES {
        return None;
    }
    if is_rejected_shim_content(content) {
        return None;
    }
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|l| !is_comment_or_empty(l))
        .collect();
    if lines.is_empty() {
        return None;
    }
    let joined_upper = lines.join("\n").to_ascii_uppercase();
    parse_modern_goto_start(&lines, &joined_upper)
        .or_else(|| parse_classic_if_exist(&lines, &joined_upper))
        .or_else(|| parse_npm_shim_js(&lines, &joined_upper))
        .or_else(|| parse_minimal_wrapper(&lines))
}

#[cfg(any(windows, test))]
fn find_node_on_path(custom_path: Option<&OsStr>) -> Option<PathBuf> {
    let search = custom_path
        .map(OsStr::to_os_string)
        .or_else(|| std::env::var_os("PATH"))?;
    let names: &[&str] = if cfg!(windows) {
        &["node.exe"]
    } else {
        &["node.exe", "node"]
    };
    for dir in std::env::split_paths(&search) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Attempts to match a `.cmd` shim path and resolve `(node_exe, prefix_args)` for direct spawn.
/// Returns `None` on any unsupported template, unsafe path, missing target, or missing `node.exe`,
/// letting callers fall back safely to `cmd.exe /d /s /c`.
#[cfg(any(windows, test))]
pub(crate) fn try_match_node_cmd_shim(
    program: &Path,
    custom_path: Option<&OsStr>,
) -> Option<NodeShimMatch> {
    let is_cmd = program
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd"));
    if !is_cmd {
        return None;
    }
    let meta = std::fs::metadata(program).ok()?;
    if meta.len() == 0 || meta.len() > MAX_SHIM_BYTES as u64 {
        return None;
    }
    let bytes = std::fs::read(program).ok()?;
    if bytes.is_empty() || bytes.len() > MAX_SHIM_BYTES {
        return None;
    }
    let content = std::str::from_utf8(&bytes).ok()?;
    let parsed = parse_node_cmd_shim(content)?;
    let shim_dir = program.parent()?;
    let mut target = shim_dir.to_path_buf();
    for seg in parsed.relative_target.split('/') {
        if !seg.is_empty() {
            target.push(seg);
        }
    }
    if !target.is_file() {
        return None;
    }
    let node_exe = match parsed.node_preference {
        NodePreference::LocalThenPath => {
            let local = shim_dir.join("node.exe");
            if local.is_file() {
                local
            } else {
                find_node_on_path(custom_path)?
            }
        }
        NodePreference::PathOnly => find_node_on_path(custom_path)?,
    };
    let mut prefix_args = parsed.extra_args;
    prefix_args.push(target.to_string_lossy().into_owned());
    Some(NodeShimMatch {
        node_exe,
        prefix_args,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modern_goto_start_template() {
        let shim = "\
@ECHO off\r\n\
GOTO start\r\n\
:find_dp0\r\n\
SET dp0=%~dp0\r\n\
EXIT /b\r\n\
:start\r\n\
SETLOCAL\r\n\
CALL :find_dp0\r\n\
IF EXIST \"%dp0%\\node.exe\" (\r\n\
  SET \"_prog=%dp0%\\node.exe\"\r\n\
) ELSE (\r\n\
  SET \"_prog=node\"\r\n\
  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
)\r\n\
endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\pkg\\bin\\cli.js\" %*\r\n";
        let parsed = parse_node_cmd_shim(shim).unwrap();
        assert_eq!(parsed.node_preference, NodePreference::LocalThenPath);
        assert_eq!(parsed.relative_target, "node_modules/pkg/bin/cli.js");
    }

    #[test]
    fn parses_classic_if_exist_template() {
        let shim = "\
@IF EXIST \"%~dp0\\node.exe\" (\r\n\
  \"%~dp0\\node.exe\"  \"%~dp0\\node_modules\\foo\\index.js\" %*\r\n\
) ELSE (\r\n\
  @SETLOCAL\r\n\
  @SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
  node  \"%~dp0\\node_modules\\foo\\index.js\" %*\r\n\
)\r\n";
        let parsed = parse_node_cmd_shim(shim).unwrap();
        assert_eq!(parsed.node_preference, NodePreference::LocalThenPath);
        assert_eq!(parsed.relative_target, "node_modules/foo/index.js");
    }

    #[test]
    fn parses_npm_shim_js_template() {
        let shim = "\
@ECHO off\r\n\
SET \"NPM_SHIM_JS=%~dp0\\node_modules\\bar\\cli.mjs\"\r\n\
node \"%NPM_SHIM_JS%\" %*\r\n";
        let parsed = parse_node_cmd_shim(shim).unwrap();
        assert_eq!(parsed.node_preference, NodePreference::PathOnly);
        assert_eq!(parsed.relative_target, "node_modules/bar/cli.mjs");
    }

    #[test]
    fn parses_minimal_wrapper_templates() {
        let local = "@echo off\r\n\"%~dp0\\node.exe\" \"%~dp0\\bin\\run.cjs\" %*\r\n";
        let p_local = parse_node_cmd_shim(local).unwrap();
        assert_eq!(p_local.node_preference, NodePreference::LocalThenPath);
        assert_eq!(p_local.relative_target, "bin/run.cjs");

        let path_only = "@echo off\r\nnode \"%~dp0\\bin\\run.js\" %*\r\n";
        let p_path = parse_node_cmd_shim(path_only).unwrap();
        assert_eq!(p_path.node_preference, NodePreference::PathOnly);
        assert_eq!(p_path.relative_target, "bin/run.js");
    }

    #[test]
    fn rejects_blacklisted_directives_and_traversal() {
        for bad in [
            "SET \"NPM_PREFIX_JS=%~dp0\\foo.js\"\r\nnode \"%NPM_PREFIX_JS%\" %*",
            "node \"%~dp0\\npm-prefix.js\" %*",
            "@echo off\r\nFOR /F \"tokens=*\" %%i IN ('dir') DO echo %%i\r\nnode \"%~dp0\\a.js\" %*",
            "@echo off\r\npowershell -Command \"Write-Host hi\"\r\nnode \"%~dp0\\a.js\" %*",
            "@echo off\r\npwsh -c \"1\"\r\nnode \"%~dp0\\a.js\" %*",
            "@echo off\r\nSETX FOO bar\r\nnode \"%~dp0\\a.js\" %*",
        ] {
            assert!(
                parse_node_cmd_shim(bad).is_none(),
                "should reject complex shim: {bad}"
            );
        }

        for bad_rel in [
            "",
            "../evil.js",
            "node_modules/../../evil.js",
            r"node_modules\..\evil.js",
            "C:\\Windows\\foo.js",
            "/abs/foo.js",
            "\\abs\\foo.js",
            "foo%PATH%.js",
            "foo&calc.js",
            "foo|bar.js",
            "foo\nbar.js",
            "foo.txt",
        ] {
            assert!(
                !is_safe_relative_js_target(bad_rel),
                "should reject unsafe relative target: {bad_rel:?}"
            );
        }
        assert!(parse_node_cmd_shim("@echo off\r\nnode \"%~dp0\\..\\escape.js\" %*\r\n").is_none());
        assert!(parse_node_cmd_shim(&"a".repeat(MAX_SHIM_BYTES + 1)).is_none());
    }

    #[test]
    fn try_match_resolves_local_node_and_checks_target_exists() {
        let dir = tempfile::tempdir().unwrap();
        let js_dir = dir.path().join("node_modules").join("demo");
        std::fs::create_dir_all(&js_dir).unwrap();
        let js_file = js_dir.join("cli.js");
        std::fs::write(&js_file, b"console.log('ok');\n").unwrap();
        let local_node = dir.path().join("node.exe");
        std::fs::write(&local_node, b"").unwrap();
        let cmd = dir.path().join("demo.cmd");
        std::fs::write(
            &cmd,
            "@echo off\r\n\"%~dp0\\node.exe\" \"%~dp0\\node_modules\\demo\\cli.js\" %*\r\n",
        )
        .unwrap();

        let matched = try_match_node_cmd_shim(&cmd, None).unwrap();
        assert_eq!(matched.node_exe, local_node);
        assert_eq!(
            matched.prefix_args,
            vec![js_file.to_string_lossy().into_owned()]
        );

        std::fs::remove_file(&js_file).unwrap();
        assert!(try_match_node_cmd_shim(&cmd, None).is_none());
    }
}
