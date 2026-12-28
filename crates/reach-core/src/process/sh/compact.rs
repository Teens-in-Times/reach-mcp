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
    NodeTest,
    Pytest,
    Git,
    Generic,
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

/// Deterministically compacts verbose shell output for either stdout (`is_stderr = false`)
/// or stderr (`is_stderr = true`). Skips stdout folding when the final command stage is an
/// exact-read tool (`cat`, `diff`, `git diff`, `git show`, `rg`, `grep`, `ls`, `head`, `tail`, `nl`).
pub fn compact_shell_stream(
    command_hint: &str,
    text: &str,
    exit_code: Option<i32>,
    is_stderr: bool,
) -> CompactOutcome {
    let orig_len = text.len();
    if orig_len < 512 {
        return CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        };
    }
    if !is_stderr && is_exact_read_command(command_hint) {
        return CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        };
    }

    let preserve_warnings = is_linter_command(command_hint);
    let profile = detect_profile(command_hint, text);
    let candidate = match profile {
        OutputProfile::Cargo => compact_cargo(text, exit_code),
        OutputProfile::NodeTest => compact_node_test(text, exit_code),
        OutputProfile::Pytest => compact_pytest(text, exit_code),
        OutputProfile::Git => compact_git(text, preserve_warnings),
        OutputProfile::Generic => compact_generic(text, preserve_warnings),
    };

    if candidate.len() + 64 < orig_len {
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

/// Returns `true` when the final pipeline/compound stage is an exact-read command whose stdout
/// should never have consecutive identical lines folded.
pub fn is_exact_read_command(command_hint: &str) -> bool {
    let stage = final_command_stage(command_hint);
    let mut tokens = stage.split_whitespace();
    let Some(first_raw) = tokens.find(|t| !is_env_assignment(t)) else {
        return false;
    };
    let first = normalize_cmd_name(first_raw);
    match first.as_str() {
        "cat" | "diff" | "rg" | "grep" | "egrep" | "fgrep" | "ls" | "head" | "tail" | "nl" => true,
        "git" => {
            while let Some(t) = tokens.next() {
                if matches!(
                    t,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
                ) {
                    let _ = tokens.next();
                    continue;
                }
                if !t.starts_with('-') {
                    return matches!(t.to_ascii_lowercase().as_str(), "diff" | "show");
                }
            }
            false
        }
        _ => false,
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
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

/// Returns `true` if `line` signals a real error (English or CJK), excluding zero-count summaries
/// such as `"0 errors"`, `"0 failed"`, `"Errors: 0"`, `"0个错误"`, or `"无错误"`.
fn is_real_error_line(line: &str) -> bool {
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
    if CJK_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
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

fn is_warning_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("warning:") || lower.contains("警告")
}

fn is_protected_line(line: &str, preserve_warnings: bool) -> bool {
    is_real_error_line(line) || (preserve_warnings && is_warning_line(line))
}

fn detect_profile(command_hint: &str, text: &str) -> OutputProfile {
    let cmd = command_hint.to_ascii_lowercase();
    if cmd.contains("cargo ")
        || cmd.starts_with("cargo")
        || text.contains("   Compiling ")
        || text.contains("test result: ")
    {
        return OutputProfile::Cargo;
    }
    if cmd.contains("pytest") || text.contains("==== test session starts ====") {
        return OutputProfile::Pytest;
    }
    if cmd.contains("vitest")
        || cmd.contains("jest")
        || cmd.contains("npm test")
        || cmd.contains("node --test")
        || text.contains("TAP version ")
    {
        return OutputProfile::NodeTest;
    }
    if cmd.starts_with("git ") || cmd.contains(" git ") {
        return OutputProfile::Git;
    }
    OutputProfile::Generic
}

fn compact_cargo(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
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
        if exit_code == Some(0)
            && trimmed.is_empty()
            && kept.last().is_some_and(|l: &String| l.is_empty())
        {
            continue;
        }
        kept.push(line.to_owned());
    }

    // Never silently drop linker/build-script errors when cargo failed without a standard error line.
    if exit_code != Some(0) && !seen_first_error && kept.is_empty() {
        return text.to_owned();
    }

    let mut out = Vec::new();
    if compiled > 0 {
        out.push(format!("[cargo: {compiled} build/check lines omitted]"));
    }
    if passed_tests > 0 {
        out.push(format!(
            "[cargo: {passed_tests} passing test lines omitted]"
        ));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_node_test(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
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
        kept.push(line.to_owned());
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut out = Vec::new();
    if passed > 0 {
        out.push(format!("[test: {passed} passing lines omitted]"));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_pytest(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !is_real_error_line(trimmed)
            && (trimmed.ends_with(" PASSED") || trimmed.contains(" PASSED ["))
        {
            passed += 1;
            continue;
        }
        kept.push(line.to_owned());
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut out = Vec::new();
    if passed > 0 {
        out.push(format!("[pytest: {passed} passing lines omitted]"));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_git(text: &str, preserve_warnings: bool) -> String {
    compact_generic(text, preserve_warnings)
}

fn compact_generic(text: &str, preserve_warnings: bool) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut prev: Option<&str> = None;
    let mut repeat_count = 0usize;

    for line in text.lines() {
        let protected = is_protected_line(line, preserve_warnings);
        if !protected && prev == Some(line) {
            repeat_count += 1;
            continue;
        }
        if repeat_count > 0 {
            out.push(format!("[... repeated {repeat_count} more times]"));
            repeat_count = 0;
        }
        out.push(line.to_owned());
        prev = if protected { None } else { Some(line) };
    }
    if repeat_count > 0 {
        out.push(format!("[... repeated {repeat_count} more times]"));
    }
    out.join("\n")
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
    fn exact_read_detection_respects_quotes_and_env_prefix() {
        assert!(is_exact_read_command("FOO=bar /usr/bin/cat foo.rs"));
        assert!(is_exact_read_command("git -C repo diff --stat"));
        assert!(!is_exact_read_command("echo \"a | cat b\""));
        assert!(!is_exact_read_command("git status"));
    }
}
