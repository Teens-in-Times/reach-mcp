//! Deterministic, opt-in shell output compactor (`sh(..., { compact: "auto" })`).
//!
//! Strictly lossless in combination with `_out_N` spill: callers store the raw uncompacted
//! output first, then pass `text` here. Never mutates or drops fatal compiler/linker errors.
//
// Adapted in part from QwinkleTee/fastsh (https://github.com/QwinkleTee/fastsh),
// Copyright (c) 2026 fastsh contributors, licensed under MIT.

#[derive(Debug, Clone)]
pub struct CompactOutcome {
    pub text: String,
    pub bytes_saved: usize,
    pub compacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputProfile {
    Cargo,
    Tsc,
    Go,
    NodeTest,
    Pytest,
    Git,
    Generic,
}

#[derive(Debug, Clone, Copy)]
pub enum ShellCommandHint<'a> {
    Shell(&'a str),
    Argv(&'a [String]),
}

/// Deterministically compacts verbose shell stdout when `compact == "auto"`.
#[cfg(test)]
pub fn compact_shell_output(
    command_hint: &str,
    text: &str,
    exit_code: Option<i32>,
) -> CompactOutcome {
    compact_shell_stream(command_hint, text, exit_code, false)
}

pub(crate) const COMPACT_DEFAULT_AUTO_MIN_BYTES: usize = 2_048;
pub(crate) const COMPACT_EXPLICIT_AUTO_MIN_BYTES: usize = 512;

/// Deterministically compacts verbose shell output for either stdout (`is_stderr = false`)
/// or stderr (`is_stderr = true`). Skips stdout folding when the final command stage is an
/// exact-read tool (`cat`, `diff`, `git diff`, `git show`, `git grep`, `git blame`, `rg`, `grep`,
/// `ls`, `head`, `tail`, `nl`, `type`, `findstr`, `get-content`, `select-string`, `dir`, etc.).
#[cfg(test)]
pub fn compact_shell_stream(
    command_hint: &str,
    text: &str,
    exit_code: Option<i32>,
    is_stderr: bool,
) -> CompactOutcome {
    compact_shell_stream_with_min_bytes(
        command_hint,
        text,
        exit_code,
        is_stderr,
        COMPACT_EXPLICIT_AUTO_MIN_BYTES,
    )
}

/// Like [`compact_shell_stream`], with a caller-specified minimum byte threshold
/// (`2 KiB` for implicit default `"auto"`, `512 B` for explicit `compact: "auto"`).
#[cfg(test)]
pub fn compact_shell_stream_with_min_bytes(
    command_hint: &str,
    text: &str,
    exit_code: Option<i32>,
    is_stderr: bool,
    min_bytes: usize,
) -> CompactOutcome {
    compact_shell_stream_for_hint(
        ShellCommandHint::Shell(command_hint),
        text,
        exit_code,
        is_stderr,
        min_bytes,
    )
}

/// Like [`compact_shell_stream_with_min_bytes`], accepting structured [`ShellCommandHint`] so
/// `argv` commands are never reparsed through shell whitespace/pipe splitting.
pub fn compact_shell_stream_for_hint(
    hint: ShellCommandHint<'_>,
    text: &str,
    exit_code: Option<i32>,
    is_stderr: bool,
    min_bytes: usize,
) -> CompactOutcome {
    let orig_len = text.len();
    if orig_len < min_bytes {
        return CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        };
    }
    if !is_stderr && is_exact_read_hint(hint) {
        return CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        };
    }

    let preserve_warnings = is_linter_hint(hint);
    let profile = detect_profile_hint(hint, text);
    let (candidate, did_diag_fold) = match profile {
        OutputProfile::Cargo => compact_cargo(text, exit_code),
        OutputProfile::Tsc => {
            if exit_code.is_some_and(|c| c != 0) {
                super::diag_fold::fold_tsc_output(text)
            } else {
                (compact_generic(text, preserve_warnings), false)
            }
        }
        OutputProfile::Go => compact_go(text, exit_code, preserve_warnings),
        OutputProfile::NodeTest => (compact_node_test(text, exit_code), false),
        OutputProfile::Pytest => (compact_pytest(text, exit_code), false),
        OutputProfile::Git => (compact_git(text, preserve_warnings), false),
        OutputProfile::Generic => (compact_generic(text, preserve_warnings), false),
    };

    if did_diag_fold || candidate.len() + 64 < orig_len {
        let saved = orig_len.saturating_sub(candidate.len());
        CompactOutcome {
            text: candidate,
            bytes_saved: saved,
            compacted: true,
        }
    } else {
        CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        }
    }
}

fn is_exact_read_cmd_tokens<'a>(first_raw: &str, mut rest: impl Iterator<Item = &'a str>) -> bool {
    let first = normalize_cmd_name(first_raw);
    match first.as_str() {
        "cat" | "diff" | "rg" | "grep" | "egrep" | "fgrep" | "ls" | "head" | "tail" | "nl"
        | "type" | "findstr" | "get-content" | "gc" | "select-string" | "sls" | "get-childitem"
        | "gci" | "dir" | "more" | "jq" | "yq" | "awk" | "gawk" | "sed" | "cut" | "sort"
        | "uniq" | "wc" | "tr" => true,
        "git" => {
            while let Some(t) = rest.next() {
                if matches!(
                    t,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
                ) {
                    let _ = rest.next();
                    continue;
                }
                if !t.starts_with('-') {
                    return match t.to_ascii_lowercase().as_str() {
                        "diff" | "show" | "grep" | "blame" | "log" | "ls-files" | "rev-list"
                        | "rev-parse" | "branch" | "tag" | "worktree" | "shortlog" | "reflog" => {
                            true
                        }
                        "status" => rest.any(|arg| {
                            arg == "--porcelain"
                                || arg.starts_with("--porcelain=")
                                || arg == "--short"
                                || (arg.starts_with('-')
                                    && !arg.starts_with("--")
                                    && arg.bytes().skip(1).any(|b| b == b's'))
                        }),
                        _ => false,
                    };
                }
            }
            false
        }
        _ => false,
    }
}

/// Returns `true` when the command (shell pipeline or structured `argv`) invokes an exact-read
/// tool whose stdout should never have consecutive identical lines folded.
pub fn is_exact_read_hint(hint: ShellCommandHint<'_>) -> bool {
    match hint {
        ShellCommandHint::Shell(command_hint) => {
            let stage = final_command_stage(command_hint);
            let mut tokens = stage.split_whitespace();
            let Some(first_raw) = tokens.find(|t| !is_env_assignment(t)) else {
                return false;
            };
            is_exact_read_cmd_tokens(first_raw, tokens)
        }
        ShellCommandHint::Argv(argv) => {
            let Some((first_raw, rest)) = argv.split_first() else {
                return false;
            };
            is_exact_read_cmd_tokens(first_raw, rest.iter().map(String::as_str))
        }
    }
}

/// Returns `true` when the final pipeline/compound stage is an exact-read command whose stdout
/// should never have consecutive identical lines folded.
#[cfg(test)]
pub fn is_exact_read_command(command_hint: &str) -> bool {
    is_exact_read_hint(ShellCommandHint::Shell(command_hint))
}

fn is_linter_hint(hint: ShellCommandHint<'_>) -> bool {
    match hint {
        ShellCommandHint::Shell(command_hint) => is_linter_command(command_hint),
        ShellCommandHint::Argv(argv) => {
            let Some((first_raw, rest)) = argv.split_first() else {
                return false;
            };
            let exe = normalize_cmd_name(first_raw);
            if matches!(
                exe.as_str(),
                "eslint" | "ruff" | "mypy" | "tsc" | "biome" | "pyright" | "dotnet"
            ) {
                return true;
            }
            if exe == "cargo" {
                return rest.iter().any(|t| t.eq_ignore_ascii_case("clippy"));
            }
            if exe == "go" {
                return rest.iter().any(|t| t.eq_ignore_ascii_case("vet"));
            }
            false
        }
    }
}

/// Returns `true` when the command invokes a linter or type-checker whose `warning:` lines
/// must never be folded or dropped.
fn is_linter_command(command_hint: &str) -> bool {
    let lower = command_hint.to_ascii_lowercase();
    const LINTERS: &[&str] = &[
        "cargo clippy",
        "go vet",
        "eslint",
        "ruff",
        "mypy",
        "tsc",
        "biome",
        "pyright",
        "dotnet",
    ];
    LINTERS.iter().any(|tool| {
        if tool.contains(' ') {
            lower.contains(tool)
        } else {
            lower
                .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '/' | '\\'))
                .map(normalize_cmd_name)
                .any(|tok| tok == *tool)
        }
    })
}

fn final_command_stage(cmd: &str) -> &str {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut last_sep_end = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'|' => {
                    if bytes.get(i + 1) == Some(&b'|') {
                        i += 1;
                    }
                    last_sep_end = i + 1;
                }
                b'&' if bytes.get(i + 1) == Some(&b'&') => {
                    i += 1;
                    last_sep_end = i + 1;
                }
                b';' | b'\n' => {
                    last_sep_end = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    cmd[last_sep_end..].trim()
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn normalize_cmd_name(tok: &str) -> String {
    let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\''));
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_owned()
}

#[inline]
pub(super) fn contains_ascii_ci(hb: &[u8], nb_lower: &[u8]) -> bool {
    let Some(&b0) = nb_lower.first() else {
        return true;
    };
    if nb_lower.len() > hb.len() {
        return false;
    }
    let b0_lo = b0.to_ascii_lowercase();
    let b0_hi = b0.to_ascii_uppercase();
    let rest = &nb_lower[1..];
    let last_start = hb.len() - nb_lower.len();
    let mut pos = 0usize;
    while pos <= last_start {
        let Some(rel) = (if b0_lo == b0_hi {
            memchr::memchr(b0_lo, &hb[pos..=last_start])
        } else {
            memchr::memchr2(b0_lo, b0_hi, &hb[pos..=last_start])
        }) else {
            return false;
        };
        let idx = pos + rel;
        if hb[idx + 1..idx + 1 + rest.len()].eq_ignore_ascii_case(rest) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

/// Zero-allocation fast pre-filter for `is_real_error_line` (`PERF-13`): returns `false` in
/// nanoseconds for the 99.9% of build/test lines containing neither ASCII nor CJK error substrings.
#[inline]
fn has_any_raw_error_marker(line: &str) -> bool {
    const CJK_ERROR_MARKERS: &[&str] = &["错误", "失败", "报错", "致命", "エラー", "失敗", "例外"];
    const ASCII_PREFILTER_MARKERS: &[&[u8]] = &[
        b"error",
        b"err:",
        b"failed",
        b"failure",
        b"exception",
        b"fatal",
        b"panicked at",
        b"panic:",
        b"traceback",
    ];
    let hb = line.as_bytes();
    if ASCII_PREFILTER_MARKERS
        .iter()
        .any(|m| contains_ascii_ci(hb, m))
    {
        return true;
    }
    !line.is_ascii() && CJK_ERROR_MARKERS.iter().any(|m| line.contains(m))
}

/// Returns `true` if `line` signals a real error (English or CJK), excluding zero-count summaries
/// such as `"0 errors"`, `"0 failed"`, `"Errors: 0"`, `"0个错误"`, or `"无错误"`.
fn is_real_error_line(line: &str) -> bool {
    if !has_any_raw_error_marker(line) {
        return false;
    }
    let mut lower = line.to_ascii_lowercase();
    const ZERO_COUNT_PATTERNS: &[&str] = &[
        "0 errors",
        "0 error",
        "0 failed",
        "0 failures",
        "0 failure",
        "errors: 0",
        "error: 0",
        "failed: 0",
        "failures: 0",
        "0个错误",
        "0 个错误",
        "无错误",
        "0个失败",
        "0 个失败",
        "无失败",
        "0件のエラー",
        "エラー: 0",
        "エラーなし",
        "0件の失敗",
        "失敗: 0",
    ];
    for pat in ZERO_COUNT_PATTERNS {
        if lower.contains(pat) {
            lower = strip_zero_count_pattern(&lower, pat);
        }
    }
    const CJK_ERROR_MARKERS: &[&str] = &["错误", "失败", "报错", "致命", "エラー", "失敗", "例外"];
    if !lower.is_ascii() && CJK_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    const ASCII_ERROR_MARKERS: &[&str] = &[
        "error",
        "err:",
        "failed",
        "failure",
        "exception",
        "fatal",
        "panicked at",
        "panic:",
        "traceback",
    ];
    ASCII_ERROR_MARKERS.iter().any(|m| lower.contains(m))
}

fn strip_zero_count_pattern(text: &str, pat: &str) -> String {
    let check_leading = pat.starts_with('0');
    let check_trailing = pat.ends_with('0');
    let first_ch_len = pat.chars().next().map_or(1, char::len_utf8);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find(pat) {
        let start = cursor + rel;
        let end = start + pat.len();
        let leading_ok = !check_leading
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_digit());
        let trailing_ok = !check_trailing
            || !text[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit());
        if leading_ok && trailing_ok {
            out.push_str(&text[cursor..start]);
            out.push(' ');
            cursor = end;
        } else {
            let keep_end = start + first_ch_len;
            out.push_str(&text[cursor..keep_end]);
            cursor = keep_end;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

#[inline]
fn is_warning_line(line: &str) -> bool {
    contains_ascii_ci(line.as_bytes(), b"warning:") || (!line.is_ascii() && line.contains("警告"))
}

fn is_protected_line(line: &str, preserve_warnings: bool) -> bool {
    is_real_error_line(line) || (preserve_warnings && is_warning_line(line))
}

fn join_headers_and_kept(headers: &[String], kept: &[&str]) -> String {
    let total_items = headers.len() + kept.len();
    if total_items == 0 {
        return String::new();
    }
    let body_bytes: usize = headers.iter().map(String::len).sum::<usize>()
        + kept.iter().map(|s| s.len()).sum::<usize>()
        + total_items.saturating_sub(1);
    let mut out = String::with_capacity(body_bytes);
    let mut first = true;
    for h in headers {
        if !first {
            out.push('\n');
        }
        first = false;
        out.push_str(h);
    }
    for &line in kept {
        if !first {
            out.push('\n');
        }
        first = false;
        out.push_str(line);
    }
    out
}

fn detect_profile_hint(hint: ShellCommandHint<'_>, text: &str) -> OutputProfile {
    match hint {
        ShellCommandHint::Shell(command_hint) => detect_profile(command_hint, text),
        ShellCommandHint::Argv(argv) => {
            let exe = argv
                .first()
                .map(|s| normalize_cmd_name(s))
                .unwrap_or_default();
            if matches!(exe.as_str(), "cargo" | "rustc")
                || text.contains("   Compiling ")
                || text.contains("test result: ")
                || super::diag_fold::looks_like_rustc_diagnostics(text)
            {
                return OutputProfile::Cargo;
            }
            if matches!(exe.as_str(), "tsc" | "vue-tsc")
                || (matches!(exe.as_str(), "npx" | "pnpm" | "yarn" | "bun")
                    && argv[1..]
                        .iter()
                        .any(|a| matches!(normalize_cmd_name(a).as_str(), "tsc" | "vue-tsc")))
                || super::diag_fold::looks_like_tsc_diagnostics(text)
            {
                return OutputProfile::Tsc;
            }
            if exe == "go" || super::diag_fold::looks_like_go_diagnostics(text) {
                return OutputProfile::Go;
            }
            if exe == "pytest" || text.contains("==== test session starts ====") {
                return OutputProfile::Pytest;
            }
            if matches!(exe.as_str(), "vitest" | "jest")
                || (exe == "npm" && argv[1..].iter().any(|a| a == "test"))
                || (exe == "node" && argv[1..].iter().any(|a| a == "--test"))
                || text.contains("TAP version ")
            {
                return OutputProfile::NodeTest;
            }
            if exe == "git" {
                return OutputProfile::Git;
            }
            OutputProfile::Generic
        }
    }
}

fn any_command_stage(cmd: &str, mut pred: impl FnMut(&str, &[&str]) -> bool) -> bool {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut stage_start = 0usize;
    let mut i = 0usize;

    let mut check_slice = |raw_stage: &str| -> bool {
        let trimmed = raw_stage.trim();
        if trimmed.is_empty() {
            return false;
        }
        let raw_toks: Vec<&str> = trimmed.split_whitespace().collect();
        let mut idx = 0usize;
        while idx < raw_toks.len() {
            let tok = raw_toks[idx];
            if is_env_assignment(tok) || tok.starts_with("$env:") || matches!(tok, "&" | ".") {
                idx += 1;
                continue;
            }
            let exe = normalize_cmd_name(tok);
            if matches!(
                exe.as_str(),
                "env"
                    | "nohup"
                    | "time"
                    | "nice"
                    | "timeout"
                    | "sudo"
                    | "npx"
                    | "pnpx"
                    | "bunx"
                    | "uvx"
            ) {
                idx += 1;
                while idx < raw_toks.len() && raw_toks[idx].starts_with('-') {
                    let flag = raw_toks[idx];
                    idx += 1;
                    let takes_value = (exe == "timeout"
                        && matches!(flag, "-k" | "-s" | "--kill-after" | "--signal"))
                        || (exe == "nice" && matches!(flag, "-n" | "--adjustment"))
                        || (exe == "sudo"
                            && matches!(flag, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t"))
                        || (exe == "env"
                            && matches!(flag, "-u" | "-C" | "-S" | "--unset" | "--chdir"));
                    if takes_value && idx < raw_toks.len() {
                        idx += 1;
                    }
                }
                if exe == "timeout"
                    && idx < raw_toks.len()
                    && raw_toks[idx]
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_digit)
                {
                    idx += 1;
                }
                continue;
            }
            if matches!(exe.as_str(), "npm" | "pnpm" | "yarn" | "bun")
                && let Some(&sub) = raw_toks.get(idx + 1)
                && matches!(sub, "exec" | "dlx" | "x" | "run")
                && let Some(&inner) = raw_toks.get(idx + 2)
                && !inner.starts_with('-')
            {
                let inner_exe = normalize_cmd_name(inner);
                if pred(&inner_exe, &raw_toks[idx + 3..]) {
                    return true;
                }
            }
            return pred(&exe, &raw_toks[idx + 1..]);
        }
        false
    };

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'|' => {
                    if check_slice(&cmd[stage_start..i]) {
                        return true;
                    }
                    if bytes.get(i + 1) == Some(&b'|') {
                        i += 1;
                    }
                    stage_start = i + 1;
                }
                b'&' if bytes.get(i + 1) == Some(&b'&') => {
                    if check_slice(&cmd[stage_start..i]) {
                        return true;
                    }
                    i += 1;
                    stage_start = i + 1;
                }
                b';' | b'\n' => {
                    if check_slice(&cmd[stage_start..i]) {
                        return true;
                    }
                    stage_start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    check_slice(&cmd[stage_start..])
}

fn has_stage_exe(command_hint: &str, targets: &[&str]) -> bool {
    any_command_stage(command_hint, |exe, _args| targets.contains(&exe))
}

fn detect_profile(command_hint: &str, text: &str) -> OutputProfile {
    if has_stage_exe(command_hint, &["cargo", "rustc"])
        || text.contains("   Compiling ")
        || text.contains("test result: ")
        || super::diag_fold::looks_like_rustc_diagnostics(text)
    {
        return OutputProfile::Cargo;
    }
    if has_stage_exe(command_hint, &["tsc", "vue-tsc"])
        || super::diag_fold::looks_like_tsc_diagnostics(text)
    {
        return OutputProfile::Tsc;
    }
    if has_stage_exe(command_hint, &["go"]) || super::diag_fold::looks_like_go_diagnostics(text) {
        return OutputProfile::Go;
    }
    if any_command_stage(command_hint, |exe, args| {
        matches!(exe, "pytest" | "py.test")
            || ((exe.starts_with("python") || exe == "uv")
                && args.iter().any(|a| normalize_cmd_name(a) == "pytest"))
    }) || text.contains("==== test session starts ====")
    {
        return OutputProfile::Pytest;
    }
    if any_command_stage(command_hint, |exe, args| {
        matches!(exe, "vitest" | "jest")
            || (exe == "node" && args.contains(&"--test"))
            || (matches!(exe, "npm" | "pnpm" | "yarn" | "bun")
                && args.first().copied() == Some("test"))
    }) || text.contains("TAP version ")
    {
        return OutputProfile::NodeTest;
    }
    if has_stage_exe(command_hint, &["git"]) {
        return OutputProfile::Git;
    }
    OutputProfile::Generic
}

fn compact_cargo(text: &str, exit_code: Option<i32>) -> (String, bool) {
    let mut kept: Vec<&str> = Vec::new();
    let mut compiled = 0usize;
    let mut passed_tests = 0usize;
    let mut seen_first_error = false;

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Compiling ")
            || trimmed.starts_with("Checking ")
            || trimmed.starts_with("Downloading ")
            || trimmed.starts_with("Downloaded ")
            || trimmed.starts_with("Fresh ")
        {
            compiled += 1;
            continue;
        }
        if trimmed.starts_with("test ")
            && trimmed.ends_with("... ok")
            && !is_real_error_line(trimmed)
        {
            passed_tests += 1;
            continue;
        }
        if is_real_error_line(trimmed) || is_warning_line(trimmed) || trimmed.starts_with("FAILED")
        {
            seen_first_error = true;
        }
        if exit_code == Some(0) && trimmed.is_empty() && kept.last().is_some_and(|l| l.is_empty()) {
            continue;
        }
        kept.push(line);
    }

    // Never silently drop linker/build-script errors when cargo failed without a standard error line.
    if exit_code != Some(0) && !seen_first_error && kept.is_empty() {
        return (text.to_owned(), false);
    }

    let mut headers = Vec::with_capacity(2);
    if compiled > 0 {
        headers.push(format!("[cargo: {compiled} build/check lines omitted]"));
    }
    if passed_tests > 0 {
        headers.push(format!(
            "[cargo: {passed_tests} passing test lines omitted]"
        ));
    }

    if exit_code.is_some_and(|c| c != 0) {
        let (folded_body, did_fold) = super::diag_fold::fold_rustc_lines(&kept);
        if did_fold {
            if headers.is_empty() {
                return (folded_body, true);
            }
            let mut out = headers.join("\n");
            if !folded_body.is_empty() {
                out.push('\n');
                out.push_str(&folded_body);
            }
            return (out, true);
        }
    }
    (join_headers_and_kept(&headers, &kept), false)
}

fn compact_go(text: &str, exit_code: Option<i32>, preserve_warnings: bool) -> (String, bool) {
    let mut kept: Vec<&str> = Vec::new();
    let mut passed_pkgs = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !is_real_error_line(trimmed)
            && ((trimmed.starts_with("ok  \t") || trimmed.starts_with("ok \t"))
                || (exit_code == Some(0) && trimmed.starts_with("?   \t")))
        {
            passed_pkgs += 1;
            continue;
        }
        kept.push(line);
    }
    if exit_code != Some(0) && kept.is_empty() {
        return (text.to_owned(), false);
    }
    let mut headers = Vec::with_capacity(1);
    if passed_pkgs > 0 {
        headers.push(format!("[go: {passed_pkgs} passing package lines omitted]"));
    }
    if exit_code.is_some_and(|c| c != 0) {
        let (folded_body, did_fold) = super::diag_fold::fold_go_lines(&kept);
        if did_fold {
            if headers.is_empty() {
                return (folded_body, true);
            }
            let mut out = headers.join("\n");
            if !folded_body.is_empty() {
                out.push('\n');
                out.push_str(&folded_body);
            }
            return (out, true);
        }
    }
    if passed_pkgs > 0 {
        (join_headers_and_kept(&headers, &kept), false)
    } else {
        (compact_generic(text, preserve_warnings), false)
    }
}

fn compact_node_test(text: &str, exit_code: Option<i32>) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !is_real_error_line(trimmed)
            && ((trimmed.starts_with("ok ") && !trimmed.contains("not ok"))
                || trimmed.starts_with("✔ ")
                || trimmed.starts_with("✓ ")
                || trimmed.starts_with("PASS "))
        {
            passed += 1;
            continue;
        }
        if exit_code == Some(0) && trimmed.starts_with("# Subtest:") {
            continue;
        }
        kept.push(line);
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut headers = Vec::with_capacity(1);
    if passed > 0 {
        headers.push(format!("[test: {passed} passing lines omitted]"));
    }
    join_headers_and_kept(&headers, &kept)
}

fn compact_pytest(text: &str, exit_code: Option<i32>) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !is_real_error_line(trimmed)
            && (trimmed.ends_with(" PASSED") || trimmed.contains(" PASSED ["))
        {
            passed += 1;
            continue;
        }
        kept.push(line);
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut headers = Vec::with_capacity(1);
    if passed > 0 {
        headers.push(format!("[pytest: {passed} passing lines omitted]"));
    }
    join_headers_and_kept(&headers, &kept)
}

fn compact_git(text: &str, preserve_warnings: bool) -> String {
    compact_generic(text, preserve_warnings)
}

fn compact_generic(text: &str, preserve_warnings: bool) -> String {
    enum Seg<'a> {
        Raw(&'a str),
        Repeat(usize),
    }
    let mut segs: Vec<Seg<'_>> = Vec::new();
    let mut prev: Option<&str> = None;
    let mut repeat_count = 0usize;
    let mut approx_bytes = 0usize;

    for line in text.lines() {
        let protected = is_protected_line(line, preserve_warnings);
        if !protected && prev == Some(line) {
            repeat_count += 1;
            continue;
        }
        if repeat_count > 0 {
            segs.push(Seg::Repeat(repeat_count));
            approx_bytes += 36;
            repeat_count = 0;
        }
        segs.push(Seg::Raw(line));
        approx_bytes += line.len() + 1;
        prev = if protected { None } else { Some(line) };
    }
    if repeat_count > 0 {
        segs.push(Seg::Repeat(repeat_count));
        approx_bytes += 36;
    }

    use std::fmt::Write as _;
    let mut out = String::with_capacity(approx_bytes);
    for (idx, seg) in segs.into_iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        match seg {
            Seg::Raw(line) => out.push_str(line),
            Seg::Repeat(n) => {
                let _ = write!(out, "[... repeated {n} more times]");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_cargo_build_and_passing_tests() {
        let mut raw = String::new();
        for i in 0..40 {
            raw.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
        }
        for i in 0..30 {
            raw.push_str(&format!("test mod::case_{i} ... ok\n"));
        }
        raw.push_str("test result: ok. 30 passed; 0 failed\n");

        let res = compact_shell_output("cargo test", &raw, Some(0));
        assert!(res.compacted);
        assert!(res.bytes_saved > 500);
        assert!(res.text.contains("40 build/check lines omitted"));
        assert!(res.text.contains("30 passing test lines omitted"));
        assert!(res.text.contains("test result: ok. 30 passed"));
    }

    #[test]
    fn never_drops_unrecognized_cargo_failure() {
        let mut raw = String::new();
        for i in 0..30 {
            raw.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
        }
        let res = compact_shell_output("cargo build", &raw, Some(101));
        assert!(!res.compacted);
        assert_eq!(res.text, raw);
    }

    #[test]
    fn skips_stdout_folding_for_exact_read_commands() {
        let raw = "}\n".repeat(300);
        for cmd in [
            "cat src/main.rs",
            "diff a.rs b.rs",
            "git diff HEAD~1",
            "git show abc123",
            "rg foo src/",
            "grep -n bar file.txt",
            "ls -la",
            "head -n 50 a.txt",
            "tail -n 50 a.txt",
            "nl -ba a.txt",
            "cargo test | grep foo",
        ] {
            let res = compact_shell_output(cmd, &raw, Some(0));
            assert!(!res.compacted, "should skip stdout compaction for: {cmd}");
            assert_eq!(res.text, raw);
        }
    }

    #[test]
    fn allows_stderr_folding_for_exact_read_commands() {
        let raw = "info: benign repeated diagnostic line here\n".repeat(25);
        let res = compact_shell_stream("cat missing.txt", &raw, Some(1), true);
        assert!(res.compacted);
        assert!(res.text.contains("repeated 24 more times"));
    }

    #[test]
    fn zero_count_phrases_are_not_treated_as_errors() {
        for line in [
            "Found 0 errors",
            "test result: ok. 30 passed; 0 failed",
            "Errors: 0, Warnings: 0",
            "编译完成：0个错误",
            "检查通过：无错误",
            "結果: 0件のエラー",
        ] {
            assert!(
                !is_real_error_line(line),
                "should not treat zero-count as error: {line}"
            );
        }
        assert!(is_real_error_line("0 errors, 1 failed"));
        assert!(is_real_error_line("1 error, 0 failed"));
        for line in [
            "10 errors",
            "20 failed",
            "100 failures",
            "10个错误",
            "20件のエラー",
            "Errors: 05",
        ] {
            assert!(
                is_real_error_line(line),
                "must treat non-zero count as real error: {line}"
            );
        }
    }

    #[test]
    fn preserves_repeated_cjk_error_lines_verbatim() {
        let mut raw = "ok progress line padding to exceed threshold\n".repeat(20);
        for _ in 0..4 {
            raw.push_str("错误: 编译单元无法解析\n");
        }
        for _ in 0..3 {
            raw.push_str("エラー: 予期しない例外\n");
        }
        let res = compact_shell_output("build-tool", &raw, Some(1));
        assert!(res.compacted);
        assert_eq!(res.text.matches("错误: 编译单元无法解析").count(), 4);
        assert_eq!(res.text.matches("エラー: 予期しない例外").count(), 3);
    }

    #[test]
    fn preserves_repeated_linter_warnings() {
        let mut raw = "checking file batch padding line for threshold\n".repeat(20);
        for _ in 0..4 {
            raw.push_str("warning: unused variable x\n");
        }
        for linter in [
            "cargo clippy",
            "go vet ./...",
            "eslint src/",
            "ruff check .",
            "mypy src",
            "tsc --noEmit",
            "biome check .",
            "pyright",
            "dotnet build",
        ] {
            let res = compact_shell_output(linter, &raw, Some(0));
            assert_eq!(
                res.text.matches("warning: unused variable x").count(),
                4,
                "linter must keep all warnings: {linter}"
            );
        }
        // Non-linter generic command may still fold identical warning lines.
        let generic = compact_shell_output("custom-script", &raw, Some(0));
        assert_eq!(
            generic.text.matches("warning: unused variable x").count(),
            1
        );
    }

    #[test]
    fn exact_read_detection_respects_quotes_env_prefix_argv_and_windows_cmds() {
        assert!(is_exact_read_command("FOO=bar /usr/bin/cat foo.rs"));
        assert!(is_exact_read_command("git -C repo diff --stat"));
        assert!(is_exact_read_command("git grep needle"));
        assert!(is_exact_read_command("git blame src/lib.rs"));
        assert!(is_exact_read_command("git log --oneline -n 50"));
        assert!(is_exact_read_command("git status --porcelain"));
        assert!(is_exact_read_command("git status -sb"));
        assert!(is_exact_read_command("jq -c .items[] data.json"));
        assert!(is_exact_read_command("Get-Content src/lib.rs"));
        assert!(is_exact_read_command("Select-String -Pattern foo src/"));
        assert!(is_exact_read_command("type README.md"));
        assert!(is_exact_read_command("findstr /n foo bar.txt"));
        assert!(!is_exact_read_command("echo \"a | cat b\""));
        assert_eq!(
            detect_profile("echo go", "hello world\n"),
            OutputProfile::Generic
        );
        assert_eq!(
            detect_profile("cd /srv/cargo && pytest -q", "1 passed in 0.1s\n"),
            OutputProfile::Pytest
        );
        assert_eq!(detect_profile("npx tsc --noEmit", ""), OutputProfile::Tsc);
        assert!(!is_exact_read_command("git status"));

        // Structured argv preserves pipe characters inside regex args and spaces inside exe paths.
        let rg_argv = vec!["rg".to_owned(), "foo|bar".to_owned(), "src/".to_owned()];
        assert!(is_exact_read_hint(ShellCommandHint::Argv(&rg_argv)));
        let git_win_argv = vec![
            r"C:\Program Files\Git\bin\git.exe".to_owned(),
            "diff".to_owned(),
            "--stat".to_owned(),
        ];
        assert!(is_exact_read_hint(ShellCommandHint::Argv(&git_win_argv)));
        let git_status_argv = vec![
            r"C:\Program Files\Git\bin\git.exe".to_owned(),
            "status".to_owned(),
        ];
        assert!(!is_exact_read_hint(ShellCommandHint::Argv(
            &git_status_argv
        )));
    }
}
