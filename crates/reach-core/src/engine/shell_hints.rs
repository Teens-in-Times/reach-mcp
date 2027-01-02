//! Lightweight, zero-overhead shell hint heuristics (`S2` dialect self-healing and `S3`
//! rate-limited replaceable-command tips + non-error `exit 1` semantics).
//
// Adapted in part from QwinkleTee/fastsh (https://github.com/QwinkleTee/fastsh),
// Copyright (c) 2026 fastsh contributors, licensed under MIT.

use crate::config::ShellKind;
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

pub(super) const HINT_COOLDOWN: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ReplaceableKind {
    Grep,
    Read,
    Glob,
    JsonParse,
}

#[derive(Default)]
pub(super) struct ShellHintLimiter {
    last_emitted: Mutex<HashMap<ReplaceableKind, Instant>>,
}

impl ShellHintLimiter {
    pub(super) fn try_emit_at(&self, kind: ReplaceableKind, now: Instant) -> bool {
        let mut map = crate::util::lock_or_recover(&self.last_emitted);
        if let Some(&prev) = map.get(&kind)
            && now.duration_since(prev) < HINT_COOLDOWN
        {
            return false;
        }
        map.insert(kind, now);
        true
    }
}

fn global_limiter() -> &'static ShellHintLimiter {
    static LIMITER: OnceLock<ShellHintLimiter> = OnceLock::new();
    LIMITER.get_or_init(ShellHintLimiter::default)
}

/// Returns `true` when a single simple `rg`/`grep`/`diff` command exited with `1` and empty
/// stderr (meaning "no match" / "files differ", not a shell failure).
pub(super) fn is_non_error_exit_one(
    command: Option<&str>,
    exit_code: Option<i32>,
    stderr: &str,
) -> bool {
    if exit_code != Some(1) || !stderr.trim().is_empty() {
        return false;
    }
    let Some(trimmed) = command.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if trimmed.contains(['\n', '\r']) || scan_unquoted(trimmed, false).0 {
        return false;
    }
    trimmed
        .split_whitespace()
        .find(|t| !is_env_assignment(t))
        .map(normalize_cmd_name)
        .is_some_and(|c| matches!(c.as_str(), "rg" | "grep" | "egrep" | "fgrep" | "diff"))
}

/// `S2`: Detect PowerShell ↔ Bash dialect misuse on failed shell commands (`exit_code != 0`).
pub(super) fn diagnose_dialect_misuse(
    shell: Option<ShellKind>,
    command: Option<&str>,
    exit_code: Option<i32>,
    stderr: &str,
) -> Option<String> {
    if exit_code? == 0 {
        return None;
    }
    let stderr_lower = stderr.to_ascii_lowercase();
    let cmd = command.unwrap_or("").trim();
    let cmd_lower = cmd.to_ascii_lowercase();

    let bash_missing = stderr_lower.contains("command not found")
        || stderr_lower.contains(": not found")
        || matches!(shell, Some(ShellKind::Bash));
    if !matches!(
        shell,
        Some(ShellKind::Powershell | ShellKind::Pwsh | ShellKind::Cmd)
    ) && bash_missing
        && let Some(msg) = detect_ps_cmdlet_in_bash(cmd, &stderr_lower)
    {
        return Some(msg);
    }

    if matches!(shell, Some(ShellKind::Powershell) | None)
        && (stderr_lower.contains("'&&'") || stderr_lower.contains("'||'"))
        && (stderr_lower.contains("statement separator")
            || stderr_lower.contains("unexpected token")
            || stderr.contains("ParserError"))
    {
        return Some(
            "PowerShell 5.1 does not support '&&' / '||'; use '; if ($?) { ... }' or set shell: \"pwsh\"."
                .to_owned(),
        );
    }

    let is_ps_like = matches!(shell, Some(ShellKind::Powershell | ShellKind::Pwsh))
        || stderr.contains("ParserError")
        || stderr_lower.contains("is not recognized as the name of a cmdlet")
        || stderr.contains("CommandNotFoundException");
    if is_ps_like && !matches!(shell, Some(ShellKind::Bash | ShellKind::Cmd)) {
        return detect_posix_habit_in_ps(cmd, &cmd_lower, &stderr_lower);
    }
    None
}

/// 1-turn targeted recovery hint when Python hits legacy Windows ANSI/OEM console encoding
/// (e.g., `python -I` / `-E` stripping `PYTHONUTF8=1` or writing to files with default locale).
pub(super) fn diagnose_python_encoding_error(stderr: &str, stdout: &str) -> Option<String> {
    let matches_stream = |s: &str| {
        if !s.contains("UnicodeEncodeError") {
            return false;
        }
        let lower = s.to_ascii_lowercase();
        lower.contains("'gbk' codec")
            || lower.contains("'cp936'")
            || lower.contains("'cp932'")
            || lower.contains("'cp949'")
            || lower.contains("'cp950'")
            || lower.contains("'cp1252'")
            || lower.contains("'charmap' codec")
    };
    (matches_stream(stderr) || matches_stream(stdout)).then(|| {
        "Python hit legacy Windows console encoding (note: 'python -I' / '-E' ignores PYTHONUTF8=1; pass '-X utf8' or open files with encoding='utf-8')."
            .to_owned()
    })
}

/// `S3`: On successful shell runs, emit a rate-limited tip (at most once per 10 min per kind)
/// when the command is strictly and trivially replaceable by a built-in Reach tool or JS.
pub(super) fn maybe_replaceable_hint(command: Option<&str>) -> Option<String> {
    let (kind, msg) = classify_replaceable_command(command?)?;
    global_limiter()
        .try_emit_at(kind, Instant::now())
        .then(|| msg.to_owned())
}

pub(super) fn classify_replaceable_command(
    command: &str,
) -> Option<(ReplaceableKind, &'static str)> {
    let trimmed = command.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) || scan_unquoted(trimmed, true).0 {
        return None;
    }
    let tokens = split_simple_tokens(trimmed)?;
    let first = normalize_cmd_name(tokens.first()?);
    let args = &tokens[1..];
    match first.as_str() {
        "findstr" | "select-string" if !args.is_empty() => Some((
            ReplaceableKind::Grep,
            "Tip: simple searches can use tools.grep(...) directly without spawning a shell.",
        )),
        "cat" if is_simple_single_file_read(args, false) => Some((
            ReplaceableKind::Read,
            "Tip: single-file reads can use tools.read(\"...\") directly (seeds OCC cache and avoids shell overhead).",
        )),
        "get-content" if is_simple_single_file_read(args, true) => Some((
            ReplaceableKind::Read,
            "Tip: single-file reads can use tools.read(\"...\") directly (seeds OCC cache and avoids shell overhead).",
        )),
        "get-childitem" => Some((
            ReplaceableKind::Glob,
            "Tip: file listing can use tools.glob(...) directly without spawning a shell.",
        )),
        "dir" if has_dir_recursive_bare_flags(args) => Some((
            ReplaceableKind::Glob,
            "Tip: recursive file listing can use tools.glob(...) directly without spawning a shell.",
        )),
        "python" | "python3" | "py" if is_simple_python_json_format(args) => Some((
            ReplaceableKind::JsonParse,
            "Tip: JSON parsing/formatting can run directly in JS Code Mode via JSON.parse(...) / JSON.stringify(...).",
        )),
        _ => None,
    }
}

fn detect_ps_cmdlet_in_bash(cmd: &str, stderr_lower: &str) -> Option<String> {
    const CMDLETS: &[(&str, &str, &str)] = &[
        ("get-childitem", "Get-ChildItem", "tools.glob, 'ls'/'find',"),
        ("get-content", "Get-Content", "tools.read, 'cat',"),
        ("select-string", "Select-String", "tools.grep, 'rg'/'grep',"),
        ("invoke-webrequest", "Invoke-WebRequest", "'curl'/'wget'"),
        ("invoke-restmethod", "Invoke-RestMethod", "'curl'"),
        ("remove-item", "Remove-Item", "tools.delete, 'rm',"),
        ("set-content", "Set-Content", "tools.write"),
        ("test-path", "Test-Path", "'test -e'"),
    ];
    let tokens: Vec<String> = cmd
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&'))
        .filter(|s| !s.is_empty())
        .map(normalize_cmd_name)
        .collect();
    CMDLETS
        .iter()
        .find(|(n, _, _)| tokens.iter().any(|t| t == n) && stderr_lower.contains(n))
        .map(|(_, d, alt)| format!("PowerShell cmdlet '{d}' is not available in Bash/sh; use {alt} or set shell: \"pwsh\"."))
}

fn detect_posix_habit_in_ps(cmd: &str, cmd_lower: &str, stderr_lower: &str) -> Option<String> {
    if let Some(rest) = cmd.trim_start().strip_prefix("export ")
        && let Some((k, _)) = rest.trim_start().split_once('=')
        && !k.is_empty()
        && k.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
    {
        return Some(format!(
            "PowerShell does not support 'export {k}=...'; use '$env:{k} = \"...\"' or pass env: {{ {k}: \"...\" }}."
        ));
    }
    if (cmd_lower.contains("| head ") || cmd_lower.contains("|head "))
        && (stderr_lower.contains("not recognized")
            || stderr_lower.contains("commandnotfoundexception")
            || stderr_lower.contains("head"))
    {
        return Some(
            "PowerShell does not have 'head'; use '| Select-Object -First N' or tools.read with a line range."
                .to_owned(),
        );
    }
    if has_ps_rm_stage(cmd) && is_ps_remove_item_param_error(stderr_lower) {
        return Some(
            "PowerShell aliases 'rm' to Remove-Item (not POSIX rm); use tools.delete or 'Remove-Item -Recurse -Force'."
                .to_owned(),
        );
    }
    None
}

fn has_ps_rm_stage(cmd: &str) -> bool {
    unquoted_stages(cmd).into_iter().any(|s| {
        let mut t = s.split_whitespace();
        t.find(|x| !is_env_assignment(x))
            .is_some_and(|first| normalize_cmd_name(first) == "rm")
            && t.any(|x| matches!(x.to_ascii_lowercase().as_str(), "-rf" | "-fr" | "-f"))
    })
}

fn is_ps_remove_item_param_error(stderr_lower: &str) -> bool {
    stderr_lower.contains("remove-item")
        || stderr_lower.contains("parameter cannot be found")
        || stderr_lower.contains("cannot find a positional parameter")
        || stderr_lower.contains("a positional parameter cannot be found")
}

fn is_simple_single_file_read(args: &[String], is_powershell: bool) -> bool {
    let mut positional = 0usize;
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if is_powershell {
            if matches!(
                lower.as_str(),
                "-wait" | "-tail" | "-head" | "-totalcount" | "-stream" | "-raw" | "-asbytestream"
            ) {
                return false;
            }
            if lower.starts_with('-') {
                continue;
            }
        } else if arg.starts_with('-') {
            return false;
        }
        positional += 1;
    }
    positional == 1
}

fn has_dir_recursive_bare_flags(args: &[String]) -> bool {
    let has_s = args.iter().any(|a| a.eq_ignore_ascii_case("/s"));
    let has_b = args.iter().any(|a| a.eq_ignore_ascii_case("/b"));
    has_s && has_b
}

fn is_simple_python_json_format(args: &[String]) -> bool {
    let Some(code) = args
        .iter()
        .position(|a| a == "-c")
        .and_then(|i| args.get(i + 1))
    else {
        return false;
    };
    let lower = code.to_ascii_lowercase();
    let has_load = lower.contains("json.load(") || lower.contains("json.loads(");
    let has_out =
        lower.contains("json.dumps(") || lower.contains("print(") || lower.contains("pprint");
    let has_fx = [
        "subprocess",
        "os.system",
        "shutil",
        "write(",
        "urllib",
        "requests",
    ]
    .iter()
    .any(|m| lower.contains(m));
    has_load && has_out && !has_fx
}

/// Scans `s` outside quotes, returning `(found_operator, last_stage_sep_end)`.
/// When `strict_shell_syntax` is `true`, also flags redirections, script blocks, backticks, and `$(`.
fn scan_unquoted(s: &str, strict_shell_syntax: bool) -> (bool, usize) {
    let stages = unquoted_stages(s);
    let mut found = stages.len() > 1;
    let last_sep = s
        .len()
        .saturating_sub(stages.last().map_or(0, |st| st.len()));
    if strict_shell_syntax && !found {
        found = s
            .bytes()
            .any(|b| matches!(b, b'&' | b'>' | b'<' | b'{' | b'}' | b'`'))
            || s.contains("$(");
    }
    (found, last_sep)
}

fn unquoted_stages(s: &str) -> Vec<&str> {
    let (bytes, mut out) = (s.as_bytes(), Vec::new());
    let (mut in_s, mut in_d, mut start, mut i) = (false, false, 0usize, 0usize);
    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            in_s = b != b'\'';
        } else if in_d {
            if b == b'\\' {
                i += 2;
                continue;
            }
            in_d = b != b'"';
        } else if b == b'\'' {
            in_s = true;
        } else if b == b'"' {
            in_d = true;
        } else if matches!(b, b';' | b'\n' | b'|') || (b == b'&' && bytes.get(i + 1) == Some(&b'&'))
        {
            out.push(&s[start..i]);
            if (b == b'|' && bytes.get(i + 1) == Some(&b'|')) || b == b'&' {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

fn split_simple_tokens(s: &str) -> Option<Vec<String>> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut in_single, mut in_double) = (false, false);
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == '"' {
                in_double = false;
            } else {
                cur.push(c);
            }
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if c == '\'' {
            in_single = true;
        } else if c == '"' {
            in_double = true;
        } else {
            cur.push(c);
        }
    }
    if in_single || in_double {
        return None;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Some(out)
}

fn is_env_assignment(tok: &str) -> bool {
    tok.split_once('=').is_some_and(|(k, _)| {
        !k.is_empty()
            && k.bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
    })
}

fn normalize_cmd_name(tok: &str) -> String {
    let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\''));
    let lower = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_error_exit_one_matches_only_simple_search_diff_with_empty_stderr() {
        assert!(is_non_error_exit_one(Some("rg pattern src/"), Some(1), ""));
        assert!(is_non_error_exit_one(
            Some("grep -n foo bar.txt"),
            Some(1),
            "  \n"
        ));
        assert!(is_non_error_exit_one(Some("diff a.txt b.txt"), Some(1), ""));
        assert!(is_non_error_exit_one(Some("/usr/bin/rg foo"), Some(1), ""));
        assert!(!is_non_error_exit_one(Some("rg foo src/"), Some(2), ""));
        assert!(!is_non_error_exit_one(Some("rg foo src/"), Some(0), ""));
        assert!(!is_non_error_exit_one(
            Some("rg foo src/"),
            Some(1),
            "rg: no such file"
        ));
        assert!(!is_non_error_exit_one(
            Some("rg foo && echo ok"),
            Some(1),
            ""
        ));
        assert!(!is_non_error_exit_one(
            Some("rg foo || echo no"),
            Some(1),
            ""
        ));
        assert!(!is_non_error_exit_one(
            Some("rg foo; echo end"),
            Some(1),
            ""
        ));
        assert!(!is_non_error_exit_one(
            Some("rg foo\necho end"),
            Some(1),
            ""
        ));
        assert!(!is_non_error_exit_one(Some("cargo test"), Some(1), ""));
    }

    #[test]
    fn dialect_misuse_detects_ps_cmdlet_in_bash() {
        let h = diagnose_dialect_misuse(
            Some(ShellKind::Bash),
            Some("Get-ChildItem -Recurse"),
            Some(127),
            "bash: Get-ChildItem: command not found",
        );
        assert!(h.as_deref().is_some_and(|s| s.contains("tools.glob")));
        let h2 = diagnose_dialect_misuse(
            Some(ShellKind::Bash),
            Some("Get-Content foo.txt"),
            Some(127),
            "sh: get-content: not found",
        );
        assert!(h2.as_deref().is_some_and(|s| s.contains("tools.read")));
        let h3 = diagnose_dialect_misuse(
            Some(ShellKind::Bash),
            Some("Select-String foo *.rs"),
            Some(127),
            "bash: Select-String: command not found",
        );
        assert!(h3.as_deref().is_some_and(|s| s.contains("tools.grep")));
    }

    #[test]
    fn dialect_misuse_detects_ps51_chain_and_posix_habits() {
        let h_chain = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("echo a && echo b"),
            Some(1),
            "ParserError: Unexpected token '&&' in expression or statement.",
        );
        assert!(
            h_chain
                .as_deref()
                .is_some_and(|s| s.contains("if ($?)") && s.contains("pwsh"))
        );
        let h_export = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("export FOO=bar"),
            Some(1),
            "export : The term 'export' is not recognized as the name of a cmdlet",
        );
        assert!(h_export.as_deref().is_some_and(|s| s.contains("$env:FOO")));
        let h_head = diagnose_dialect_misuse(
            Some(ShellKind::Pwsh),
            Some("cargo test 2>&1 | head -n 20"),
            Some(1),
            "head : The term 'head' is not recognized as the name of a cmdlet",
        );
        assert!(
            h_head
                .as_deref()
                .is_some_and(|s| s.contains("Select-Object -First"))
        );
        let h_rm = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("rm -rf ./dist"),
            Some(1),
            "Remove-Item : A parameter cannot be found that matches parameter name 'rf'.",
        );
        assert!(h_rm.as_deref().is_some_and(|s| s.contains("tools.delete")));
        let h_git_rm = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("git rm -rf foo"),
            Some(128),
            "fatal: pathspec 'foo' did not match any files",
        );
        assert!(h_git_rm.is_none());
        let h_git_rm_even_with_text = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("git rm -rf foo"),
            Some(1),
            "Remove-Item : A parameter cannot be found",
        );
        assert!(h_git_rm_even_with_text.is_none());
        let h_rm_no_ps_err = diagnose_dialect_misuse(
            Some(ShellKind::Powershell),
            Some("rm -rf ./dist"),
            Some(1),
            "Access is denied.",
        );
        assert!(h_rm_no_ps_err.is_none());
    }

    #[test]
    fn replaceable_command_classifier_is_conservative() {
        assert_eq!(
            classify_replaceable_command("findstr /n foo src\\main.rs").map(|x| x.0),
            Some(ReplaceableKind::Grep)
        );
        assert_eq!(
            classify_replaceable_command("Select-String foo *.rs").map(|x| x.0),
            Some(ReplaceableKind::Grep)
        );
        assert_eq!(
            classify_replaceable_command("cat README.md").map(|x| x.0),
            Some(ReplaceableKind::Read)
        );
        assert_eq!(
            classify_replaceable_command("Get-Content README.md").map(|x| x.0),
            Some(ReplaceableKind::Read)
        );
        assert_eq!(
            classify_replaceable_command("Get-ChildItem src").map(|x| x.0),
            Some(ReplaceableKind::Glob)
        );
        assert_eq!(
            classify_replaceable_command("dir /s /b *.rs").map(|x| x.0),
            Some(ReplaceableKind::Glob)
        );
        assert_eq!(
            classify_replaceable_command(
                "python -c \"import json, sys; print(json.dumps(json.load(sys.stdin), indent=2))\""
            )
            .map(|x| x.0),
            Some(ReplaceableKind::JsonParse)
        );
        assert!(classify_replaceable_command("cat a.txt b.txt").is_none());
        assert!(classify_replaceable_command("cat a.txt | grep foo").is_none());
        assert!(classify_replaceable_command("cat a.txt > out.txt").is_none());
        assert!(
            classify_replaceable_command("Get-ChildItem | Where-Object { $_.Length -gt 0 }")
                .is_none()
        );
        assert!(classify_replaceable_command("Get-Content -Wait app.log").is_none());
        assert!(classify_replaceable_command("dir").is_none());
        assert!(classify_replaceable_command("python -c \"import os; os.system('ls')\"").is_none());
    }

    #[test]
    fn rate_limiter_enforces_ten_minute_cooldown_per_kind() {
        let limiter = ShellHintLimiter::default();
        let t0 = Instant::now();
        assert!(limiter.try_emit_at(ReplaceableKind::Read, t0));
        assert!(!limiter.try_emit_at(ReplaceableKind::Read, t0 + Duration::from_secs(599)));
        assert!(limiter.try_emit_at(ReplaceableKind::Grep, t0 + Duration::from_secs(1)));
        assert!(limiter.try_emit_at(ReplaceableKind::Read, t0 + Duration::from_secs(600)));
    }

    #[test]
    fn python_encoding_error_hint_matches_legacy_windows_codecs() {
        for sample in [
            r"UnicodeEncodeError: 'gbk' codec can't encode character '\u2192' in position 0",
            r"UnicodeEncodeError: 'cp932' codec can't encode character '\u2014'",
            r"UnicodeEncodeError: 'cp949' codec can't encode character '\U0001f600'",
            r"UnicodeEncodeError: 'cp1252' codec can't encode character '\u4e2d'",
            r"UnicodeEncodeError: 'charmap' codec can't encode characters in position 0-1",
        ] {
            let hint = diagnose_python_encoding_error(sample, "");
            assert_eq!(
                hint.as_deref(),
                Some(
                    "Python hit legacy Windows console encoding (note: 'python -I' / '-E' ignores PYTHONUTF8=1; pass '-X utf8' or open files with encoding='utf-8')."
                )
            );
        }
        assert!(diagnose_python_encoding_error("UnicodeDecodeError: 'utf-8' codec", "").is_none());
    }
}
