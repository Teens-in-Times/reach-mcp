// Adapted in part from QwinkleTee/fastsh (src/runner_win.rs), Copyright (c) 2026 fastsh contributors, licensed under MIT.
//! Strict line-by-line direct-execution parser for standard npm/Node `.cmd` shims.
//!
//! Avoids spawning `cmd.exe` for the 4 standard `cmd-shim` layouts while rejecting any
//! customized directives, unknown extra lines, unexpected Node flags, absolute paths,
//! shell metacharacters, or `..` traversal (falling back safely to `cmd.exe`).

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
    /// Only `<shim_dir>\node.exe` (no PATH fallback, matching direct `"%~dp0\node.exe"`).
    LocalOnly,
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
    /// Static trailing subcommand arguments passed after the JS script (e.g. `["npm"]`).
    pub(crate) trailing_args: Vec<String>,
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

fn is_comment_or_empty(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.starts_with("REM ") || upper == "REM" || trimmed.starts_with("::")
}

fn expect_line(upper: &[String], idx: &mut usize, choices: &[&str]) -> bool {
    if *idx < upper.len() && choices.contains(&upper[*idx].as_str()) {
        *idx += 1;
        true
    } else {
        false
    }
}

fn strip_cmd_shim_title_prefix(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    let rest = lower.strip_prefix("endlocal & goto #_undefined_# 2>nul || title %comspec%")?;
    let prefix_len = line.len() - rest.len();
    let after = line[prefix_len..].trim_start();
    Some(after.strip_prefix('&')?.trim_start())
}

/// Strictly parses `<prog> "<dp0>\<safe_rel_js>" %*` with zero extra flags or trailing args.
fn parse_shim_node_invoke(line: &str, allowed_progs: &[&str]) -> Option<String> {
    let trimmed = line.trim();
    let mut after_prog: Option<&str> = None;
    for &prog in allowed_progs {
        if trimmed.len() > prog.len()
            && trimmed[..prog.len()].eq_ignore_ascii_case(prog)
            && trimmed.as_bytes()[prog.len()].is_ascii_whitespace()
        {
            after_prog = Some(trimmed[prog.len()..].trim_start());
            break;
        }
    }
    let rest = after_prog?;
    let before_star = rest.strip_suffix("%*")?;
    if !before_star
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }
    let target_tok = before_star.trim_end();
    let inside = target_tok.strip_prefix('"')?.strip_suffix('"')?;
    if inside.contains('"') {
        return None;
    }
    let rel = strip_dp0_prefix(inside)?;
    is_safe_relative_js_target(rel).then(|| normalize_rel(rel))
}

/// Template 1: strict modern `cmd-shim` (`GOTO start` + `:find_dp0` + `IF EXIST "%dp0%\node.exe"`
/// + `SET "_prog=..."` + final `"%_prog%" "%dp0%\<rel>" %*`).
fn parse_modern_goto_start(lines: &[&str], upper: &[String]) -> Option<ParsedNodeShim> {
    let mut i = 0usize;
    if !expect_line(upper, &mut i, &["GOTO START"])
        || !expect_line(upper, &mut i, &[":FIND_DP0"])
        || !expect_line(upper, &mut i, &["SET DP0=%~DP0"])
        || !expect_line(upper, &mut i, &["EXIT /B"])
        || !expect_line(upper, &mut i, &[":START"])
        || !expect_line(upper, &mut i, &["SETLOCAL", "@SETLOCAL"])
        || !expect_line(upper, &mut i, &["CALL :FIND_DP0"])
        || !expect_line(
            upper,
            &mut i,
            &[
                "IF EXIST \"%DP0%\\NODE.EXE\" (",
                "IF EXIST \"%~DP0\\NODE.EXE\" (",
            ],
        )
        || !expect_line(
            upper,
            &mut i,
            &[
                "SET \"_PROG=%DP0%\\NODE.EXE\"",
                "SET \"_PROG=%~DP0\\NODE.EXE\"",
            ],
        )
        || !expect_line(upper, &mut i, &[") ELSE ("])
        || !expect_line(upper, &mut i, &["SET \"_PROG=NODE\"", "SET _PROG=NODE"])
    {
        return None;
    }
    let _ = expect_line(
        upper,
        &mut i,
        &[
            "SET PATHEXT=%PATHEXT:;.JS;=;%",
            "@SET PATHEXT=%PATHEXT:;.JS;=;%",
        ],
    );
    if !expect_line(upper, &mut i, &[")"]) || i + 1 != lines.len() {
        return None;
    }
    let inv = strip_cmd_shim_title_prefix(lines[i]).unwrap_or(lines[i]);
    let target = parse_shim_node_invoke(inv, &["\"%_prog%\""])?;
    Some(ParsedNodeShim {
        node_preference: NodePreference::LocalThenPath,
        relative_target: target,
        trailing_args: Vec::new(),
    })
}

/// Template 2: strict classic `@IF EXIST "%~dp0\node.exe" ( ... ) ELSE ( ... )`.
fn parse_classic_if_exist(lines: &[&str], upper: &[String]) -> Option<ParsedNodeShim> {
    let mut i = 0usize;
    if !expect_line(
        upper,
        &mut i,
        &[
            "@IF EXIST \"%~DP0\\NODE.EXE\" (",
            "IF EXIST \"%~DP0\\NODE.EXE\" (",
            "@IF EXIST \"%~DP0/NODE.EXE\" (",
            "IF EXIST \"%~DP0/NODE.EXE\" (",
        ],
    ) || i >= lines.len()
    {
        return None;
    }
    let rel1 = parse_shim_node_invoke(lines[i], &["\"%~dp0\\node.exe\"", "\"%~dp0/node.exe\""])?;
    i += 1;
    if !expect_line(upper, &mut i, &[") ELSE ("]) {
        return None;
    }
    let _ = expect_line(upper, &mut i, &["@SETLOCAL", "SETLOCAL"]);
    let _ = expect_line(
        upper,
        &mut i,
        &[
            "@SET PATHEXT=%PATHEXT:;.JS;=;%",
            "SET PATHEXT=%PATHEXT:;.JS;=;%",
        ],
    );
    if i >= lines.len() {
        return None;
    }
    let rel2 = parse_shim_node_invoke(lines[i], &["node", "node.exe"])?;
    if !rel1.eq_ignore_ascii_case(&rel2) {
        return None;
    }
    i += 1;
    if !expect_line(upper, &mut i, &[")"]) || i != lines.len() {
        return None;
    }
    Some(ParsedNodeShim {
        node_preference: NodePreference::LocalThenPath,
        relative_target: rel1,
        trailing_args: Vec::new(),
    })
}

fn parse_npm_shim_assign(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let rest = if trimmed.len() > 4 && trimmed[..4].eq_ignore_ascii_case("SET ") {
        trimmed[4..].trim_start()
    } else if trimmed.len() > 5 && trimmed[..5].eq_ignore_ascii_case("@SET ") {
        trimmed[5..].trim_start()
    } else {
        return None;
    };
    let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
    if inner.len() <= "NPM_SHIM_JS=".len()
        || !inner[.."NPM_SHIM_JS=".len()].eq_ignore_ascii_case("NPM_SHIM_JS=")
    {
        return None;
    }
    let rhs = &inner["NPM_SHIM_JS=".len()..];
    let rel = strip_dp0_prefix(rhs)?;
    is_safe_relative_js_target(rel).then(|| normalize_rel(rel))
}

fn parse_npm_shim_invoke(line: &str, allowed_progs: &[&str]) -> Option<Vec<String>> {
    let trimmed = line.trim();
    let mut after_prog: Option<&str> = None;
    for &prog in allowed_progs {
        if trimmed.len() > prog.len()
            && trimmed[..prog.len()].eq_ignore_ascii_case(prog)
            && trimmed.as_bytes()[prog.len()].is_ascii_whitespace()
        {
            after_prog = Some(trimmed[prog.len()..].trim_start());
            break;
        }
    }
    let rest = after_prog?;
    let before_star = rest.strip_suffix("%*")?;
    if !before_star
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_whitespace)
    {
        return None;
    }
    let body = before_star.trim_end();
    let shim_var = "\"%NPM_SHIM_JS%\"";
    if body.len() < shim_var.len() || !body[..shim_var.len()].eq_ignore_ascii_case(shim_var) {
        return None;
    }
    let tail = &body[shim_var.len()..];
    if tail.is_empty() {
        return Some(Vec::new());
    }
    if !tail.as_bytes()[0].is_ascii_whitespace() {
        return None;
    }
    let sub = tail.trim();
    if sub == "npm" || sub == "npx" {
        Some(vec![sub.to_owned()])
    } else {
        None
    }
}

/// Template 3: strict `NPM_SHIM_JS` assignment + `node`/`%NODE_EXE%` invocation
/// (preserving optional trailing `npm`/`npx` subcommand argument).
fn parse_npm_shim_js(lines: &[&str], upper: &[String]) -> Option<ParsedNodeShim> {
    let mut i = 0usize;
    let _ = expect_line(upper, &mut i, &["SETLOCAL", "@SETLOCAL"]);
    let has_node_exe = expect_line(
        upper,
        &mut i,
        &[
            "SET \"NODE_EXE=%~DP0\\NODE.EXE\"",
            "SET \"NODE_EXE=%DP0%\\NODE.EXE\"",
        ],
    );
    if has_node_exe
        && (!expect_line(upper, &mut i, &["IF NOT EXIST \"%NODE_EXE%\" ("])
            || !expect_line(upper, &mut i, &["SET \"NODE_EXE=NODE\""])
            || !expect_line(upper, &mut i, &[")"]))
    {
        return None;
    }
    if i >= lines.len() {
        return None;
    }
    let relative_target = parse_npm_shim_assign(lines[i])?;
    i += 1;
    if i >= lines.len() {
        return None;
    }
    let (node_preference, trailing_args) = if has_node_exe {
        (
            NodePreference::LocalThenPath,
            parse_npm_shim_invoke(lines[i], &["\"%NODE_EXE%\""])?,
        )
    } else {
        (
            NodePreference::PathOnly,
            parse_npm_shim_invoke(lines[i], &["node", "node.exe"])?,
        )
    };
    i += 1;
    let _ = expect_line(upper, &mut i, &["ENDLOCAL", "@ENDLOCAL"]);
    if i != lines.len() {
        return None;
    }
    Some(ParsedNodeShim {
        node_preference,
        relative_target,
        trailing_args,
    })
}

/// Template 4: strict minimal wrapper (`@echo off`, optional `IF EXIST` node selection,
/// single direct invocation, optional `ENDLOCAL`).
fn parse_minimal_wrapper(lines: &[&str], upper: &[String]) -> Option<ParsedNodeShim> {
    let mut i = 0usize;
    let _ = expect_line(upper, &mut i, &["SETLOCAL", "@SETLOCAL"]);
    let mut defined_prog: Option<&'static str> = None;
    if expect_line(upper, &mut i, &["IF EXIST \"%~DP0\\NODE.EXE\" ("]) {
        if expect_line(upper, &mut i, &["SET \"_PROG=%~DP0\\NODE.EXE\""]) {
            if !expect_line(upper, &mut i, &[") ELSE ("])
                || !expect_line(upper, &mut i, &["SET \"_PROG=NODE\"", "SET _PROG=NODE"])
            {
                return None;
            }
            let _ = expect_line(
                upper,
                &mut i,
                &[
                    "SET PATHEXT=%PATHEXT:;.JS;=;%",
                    "@SET PATHEXT=%PATHEXT:;.JS;=;%",
                ],
            );
            if !expect_line(upper, &mut i, &[")"]) {
                return None;
            }
            defined_prog = Some("\"%_prog%\"");
        } else if expect_line(upper, &mut i, &["SET \"NODE_EXE=%~DP0\\NODE.EXE\""]) {
            if !expect_line(upper, &mut i, &[") ELSE ("])
                || !expect_line(upper, &mut i, &["SET \"NODE_EXE=NODE\""])
                || !expect_line(upper, &mut i, &[")"])
            {
                return None;
            }
            defined_prog = Some("\"%NODE_EXE%\"");
        } else {
            return None;
        }
    } else if expect_line(upper, &mut i, &["SET \"NODE_EXE=%~DP0\\NODE.EXE\""]) {
        if !expect_line(upper, &mut i, &["IF NOT EXIST \"%NODE_EXE%\" ("])
            || !expect_line(upper, &mut i, &["SET \"NODE_EXE=NODE\""])
            || !expect_line(upper, &mut i, &[")"])
        {
            return None;
        }
        defined_prog = Some("\"%NODE_EXE%\"");
    }
    if i >= lines.len() {
        return None;
    }
    let (relative_target, node_preference) = match defined_prog {
        Some(prog) => (
            parse_shim_node_invoke(lines[i], &[prog])?,
            NodePreference::LocalThenPath,
        ),
        None => {
            if let Some(rel) =
                parse_shim_node_invoke(lines[i], &["\"%~dp0\\node.exe\"", "\"%~dp0/node.exe\""])
            {
                (rel, NodePreference::LocalOnly)
            } else {
                (
                    parse_shim_node_invoke(lines[i], &["node", "node.exe"])?,
                    NodePreference::PathOnly,
                )
            }
        }
    };
    i += 1;
    let _ = expect_line(upper, &mut i, &["ENDLOCAL", "@ENDLOCAL"]);
    if i != lines.len() {
        return None;
    }
    Some(ParsedNodeShim {
        node_preference,
        relative_target,
        trailing_args: Vec::new(),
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
    let mut lines: Vec<&str> = content
        .lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .filter(|l| !is_comment_or_empty(l))
        .collect();
    if lines.is_empty() {
        return None;
    }
    if lines[0].eq_ignore_ascii_case("@ECHO OFF") || lines[0].eq_ignore_ascii_case("ECHO OFF") {
        lines.remove(0);
    }
    if lines.is_empty() {
        return None;
    }
    let upper: Vec<String> = lines.iter().map(|l| l.to_ascii_uppercase()).collect();
    parse_modern_goto_start(&lines, &upper)
        .or_else(|| parse_classic_if_exist(&lines, &upper))
        .or_else(|| parse_npm_shim_js(&lines, &upper))
        .or_else(|| parse_minimal_wrapper(&lines, &upper))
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
        NodePreference::LocalOnly => {
            let local = shim_dir.join("node.exe");
            if local.is_file() { local } else { return None }
        }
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
    let mut prefix_args = Vec::with_capacity(1 + parsed.trailing_args.len());
    prefix_args.push(target.to_string_lossy().into_owned());
    prefix_args.extend(parsed.trailing_args);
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
        assert!(parsed.trailing_args.is_empty());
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
    fn parses_npm_shim_js_templates_preserving_subcommand_arg() {
        let simple = "\
@ECHO off\r\n\
SET \"NPM_SHIM_JS=%~dp0\\node_modules\\bar\\cli.mjs\"\r\n\
node \"%NPM_SHIM_JS%\" %*\r\n";
        let p1 = parse_node_cmd_shim(simple).unwrap();
        assert_eq!(p1.node_preference, NodePreference::PathOnly);
        assert_eq!(p1.relative_target, "node_modules/bar/cli.mjs");
        assert!(p1.trailing_args.is_empty());

        let with_sub = "\
@ECHO off\r\n\
SETLOCAL\r\n\
SET \"NODE_EXE=%~dp0\\node.exe\"\r\n\
IF NOT EXIST \"%NODE_EXE%\" (\r\n\
  SET \"NODE_EXE=node\"\r\n\
)\r\n\
SET \"NPM_SHIM_JS=%~dp0\\node_modules\\npm\\bin\\npm-cli.js\"\r\n\
\"%NODE_EXE%\" \"%NPM_SHIM_JS%\" npm %*\r\n\
ENDLOCAL\r\n";
        let p2 = parse_node_cmd_shim(with_sub).unwrap();
        assert_eq!(p2.node_preference, NodePreference::LocalThenPath);
        assert_eq!(p2.relative_target, "node_modules/npm/bin/npm-cli.js");
        assert_eq!(p2.trailing_args, vec!["npm"]);
    }

    #[test]
    fn parses_minimal_wrapper_templates() {
        let local = "@echo off\r\n\"%~dp0\\node.exe\" \"%~dp0\\bin\\run.cjs\" %*\r\n";
        let p_local = parse_node_cmd_shim(local).unwrap();
        assert_eq!(p_local.node_preference, NodePreference::LocalOnly);
        assert_eq!(p_local.relative_target, "bin/run.cjs");

        let path_only = "@echo off\r\nnode \"%~dp0\\bin\\run.js\" %*\r\n";
        let p_path = parse_node_cmd_shim(path_only).unwrap();
        assert_eq!(p_path.node_preference, NodePreference::PathOnly);
        assert_eq!(p_path.relative_target, "bin/run.js");
    }

    #[test]
    fn rejects_customized_env_extra_lines_and_unexpected_flags() {
        let custom_env = "\
@ECHO off\r\n\
GOTO start\r\n\
:find_dp0\r\n\
SET dp0=%~dp0\r\n\
EXIT /b\r\n\
:start\r\n\
SETLOCAL\r\n\
SET \"NODE_OPTIONS=--max-old-space-size=4096\"\r\n\
CALL :find_dp0\r\n\
IF EXIST \"%dp0%\\node.exe\" (\r\n\
  SET \"_prog=%dp0%\\node.exe\"\r\n\
) ELSE (\r\n\
  SET \"_prog=node\"\r\n\
)\r\n\
\"%_prog%\" \"%dp0%\\cli.js\" %*\r\n";
        assert!(
            parse_node_cmd_shim(custom_env).is_none(),
            "custom SET NODE_OPTIONS line must fall back to cmd.exe"
        );

        let with_node_flag = "\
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
)\r\n\
\"%_prog%\" --no-warnings \"%dp0%\\cli.js\" %*\r\n";
        assert!(
            parse_node_cmd_shim(with_node_flag).is_none(),
            "extra node flags must not be silently stripped"
        );

        let extra_npm_sub = "\
@ECHO off\r\n\
SET \"NPM_SHIM_JS=%~dp0\\cli.js\"\r\n\
node \"%NPM_SHIM_JS%\" custom-subcmd %*\r\n";
        assert!(
            parse_node_cmd_shim(extra_npm_sub).is_none(),
            "unknown trailing arg must fall back to cmd.exe"
        );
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
    fn try_match_resolves_local_node_trailing_args_and_checks_target_exists() {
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

        // NPM_SHIM_JS with trailing subcommand appends subcommand AFTER script path.
        let npm_cmd = dir.path().join("npm_like.cmd");
        std::fs::write(
            &npm_cmd,
            "@ECHO off\r\nSETLOCAL\r\nSET \"NODE_EXE=%~dp0\\node.exe\"\r\nIF NOT EXIST \"%NODE_EXE%\" (\r\n  SET \"NODE_EXE=node\"\r\n)\r\nSET \"NPM_SHIM_JS=%~dp0\\node_modules\\demo\\cli.js\"\r\n\"%NODE_EXE%\" \"%NPM_SHIM_JS%\" npm %*\r\nENDLOCAL\r\n",
        )
        .unwrap();
        let npm_matched = try_match_node_cmd_shim(&npm_cmd, None).unwrap();
        assert_eq!(npm_matched.node_exe, local_node);
        assert_eq!(
            npm_matched.prefix_args,
            vec![js_file.to_string_lossy().into_owned(), "npm".to_owned()]
        );

        std::fs::remove_file(&js_file).unwrap();
        assert!(try_match_node_cmd_shim(&cmd, None).is_none());
    }
}
