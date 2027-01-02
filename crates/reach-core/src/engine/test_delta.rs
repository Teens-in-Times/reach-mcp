//! Instance-scoped, Git-worktree-aware failing test delta tracker (`Hand.test_deltas`).
//!
//! - **Zero global statics**: Owned per `Hand` instance (`32`-slot LRU + `30`-minute TTL), keyed
//!   by `(principal.id, canon_cwd, normalized_cmd)`.
//! - **Zero subprocess Git HEAD fingerprint (`< 0.2 ms`)**: Probes `cwd` plus up to `16` ancestor
//!   directories for `.git` directory or worktree/submodule `.git` file (`gitdir:` + optional
//!   `commondir`) with strict anti-traversal, anti-symlink/reparse-point, and anti-UNC/device guards.
//! - **Command-gated ANSI-stripped tail parsing (`<= 64` lines, `<= 32 KiB`)**: Extracts
//!   deterministic pass/fail counts and up to `16` failing test names across `cargo test` /
//!   `nextest`, `pytest`, `node --test`, `vitest`, and `jest`, emitting a single-line `<= 160 B`
//!   delta hint when failures evolve.

use crate::{
    changes::{self, normalize_target_key},
    process::ShellCommandHint,
    util::lock_or_recover,
};
use hashlink::LinkedHashMap;
use std::{
    borrow::Cow,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, UNIX_EPOCH},
};

pub(crate) const MAX_TEST_DELTA_SLOTS: usize = 32;
pub(crate) const TEST_DELTA_TTL: Duration = Duration::from_secs(30 * 60);
pub(crate) const MAX_TEST_DELTA_TAIL_LINES: usize = 64;
pub(crate) const MAX_TEST_DELTA_TAIL_BYTES: usize = 32 * 1024;
pub(crate) const MAX_FAILED_NAMES: usize = 16;
pub(crate) const MAX_TEST_DELTA_HINT_BYTES: usize = 160;
const MAX_ANCESTOR_LEVELS: usize = 16;
const MAX_CMD_KEY_BYTES: usize = 512;
const MAX_DOT_GIT_FILE_BYTES: u64 = 4_096;
const MAX_GIT_PTR_READ_BYTES: u64 = 1_024;
const MAX_GIT_REF_READ_BYTES: u64 = 256;
const MAX_OSC_LOOKAHEAD_BYTES: usize = 512;
const MAX_CSI_PARAM_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadFingerprint {
    /// Directory is not inside any Git working tree (within 16 ancestors).
    NoGit,
    /// Verified 64-bit hash over `HEAD` + loose ref OID (or `packed-refs` `(len, mtime_ns)`).
    Repo(u64),
    /// `.git` exists but is unreadable, symlinked/reparse-pointed, or rejected by traversal/UNC guards.
    Invalid,
}

impl HeadFingerprint {
    #[inline]
    fn matches(self, other: Self) -> bool {
        match (self, other) {
            (Self::NoGit, Self::NoGit) => true,
            (Self::Repo(a), Self::Repo(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TestDeltaKey {
    principal_id: String,
    canon_cwd: String,
    normalized_cmd: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedTestRun {
    pub passed: u32,
    pub failed: u32,
    pub failed_names: Vec<String>,
}

struct TestDeltaEntry {
    head_fp: HeadFingerprint,
    failed: u32,
    failed_names: Vec<String>,
    recorded_at: Instant,
}

pub(crate) struct TestDeltaStore {
    lru: Mutex<LinkedHashMap<TestDeltaKey, TestDeltaEntry>>,
}

impl Default for TestDeltaStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TestDeltaStore {
    pub(crate) fn new() -> Self {
        Self {
            lru: Mutex::new(LinkedHashMap::with_capacity(MAX_TEST_DELTA_SLOTS)),
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_and_diff_at(
        &self,
        principal_id: &str,
        cwd: &Path,
        hint: ShellCommandHint<'_>,
        exit_code: Option<i32>,
        raw_stdout: &str,
        raw_stderr: &str,
        now: Instant,
    ) -> Option<String> {
        let out_tail = take_tail_lines_str(raw_stdout, MAX_TEST_DELTA_TAIL_LINES);
        let err_tail = take_tail_lines_str(raw_stderr, MAX_TEST_DELTA_TAIL_LINES);
        let (norm_cmd, parsed) = parse_test_run_tail(hint, exit_code, &out_tail, &err_tail)?;
        self.record_parsed_run_at(principal_id, cwd, norm_cmd, parsed, now)
    }

    pub(crate) fn record_parsed_run(
        &self,
        principal_id: &str,
        cwd: &Path,
        normalized_cmd: String,
        curr: ParsedTestRun,
    ) -> Option<String> {
        self.record_parsed_run_at(principal_id, cwd, normalized_cmd, curr, Instant::now())
    }

    pub(crate) fn record_parsed_run_at(
        &self,
        principal_id: &str,
        cwd: &Path,
        normalized_cmd: String,
        curr: ParsedTestRun,
        now: Instant,
    ) -> Option<String> {
        let canon = fs::canonicalize(cwd).unwrap_or_else(|_| crate::util::clean_path(cwd));
        let head_fp = probe_git_head_fingerprint(&canon);
        let key = TestDeltaKey {
            principal_id: principal_id.to_owned(),
            canon_cwd: normalize_target_key(&canon),
            normalized_cmd,
        };

        let mut map = lock_or_recover(&self.lru);
        // Evict stale TTL entries first.
        map.retain(|_, entry| now.saturating_duration_since(entry.recorded_at) <= TEST_DELTA_TTL);

        if head_fp == HeadFingerprint::Invalid {
            map.remove(&key);
            return None;
        }

        let prev_opt = map.remove(&key);
        let delta_hint = prev_opt.as_ref().and_then(|prev| {
            if !prev.head_fp.matches(head_fp) {
                return None;
            }
            if prev.failed == 0 && curr.failed == 0 {
                return None;
            }
            Some(format_test_delta_hint(prev, &curr))
        });

        while map.len() >= MAX_TEST_DELTA_SLOTS {
            let _ = map.pop_front();
        }
        map.insert(
            key,
            TestDeltaEntry {
                head_fp,
                failed: curr.failed,
                failed_names: curr.failed_names,
                recorded_at: now,
            },
        );
        delta_hint
    }
}

#[cfg(test)]
fn take_tail_lines_str(s: &str, max_lines: usize) -> String {
    let slice = if s.len() <= MAX_TEST_DELTA_TAIL_BYTES {
        s
    } else {
        let mut st = s.len() - MAX_TEST_DELTA_TAIL_BYTES;
        while st < s.len() && !s.is_char_boundary(st) {
            st += 1;
        }
        &s[st..]
    };
    let lines: Vec<&str> = slice.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Normalize command string/argv, verify the command invokes a recognized test runner, and parse
/// the `<= 64`-line tail of stdout/stderr. Returns `None` without touching disk if the command
/// is not a test runner, has unrecognized output, or reports `0 failed` on a non-zero exit.
pub(crate) fn parse_test_run_tail(
    hint: ShellCommandHint<'_>,
    exit_code: Option<i32>,
    stdout_tail: &str,
    stderr_tail: &str,
) -> Option<(String, ParsedTestRun)> {
    if !is_recognized_test_command(hint) {
        return None;
    }
    let norm_cmd = normalize_command_key(hint)?;
    if stdout_tail.is_empty() && stderr_tail.is_empty() {
        return None;
    }

    let out_lines = collect_clean_tail_lines(stdout_tail);
    let err_lines = collect_clean_tail_lines(stderr_tail);

    let parsed = try_parse_cargo_test(&out_lines, &err_lines)
        .or_else(|| try_parse_pytest(&out_lines, &err_lines))
        .or_else(|| try_parse_vitest(&out_lines, &err_lines))
        .or_else(|| try_parse_jest(&out_lines, &err_lines))
        .or_else(|| try_parse_node_test(&out_lines, &err_lines))?;

    // Guard: never treat a non-zero exit with `0 failed` as "all fixed" (e.g. workspace compile error).
    if parsed.failed == 0 && exit_code != Some(0) {
        return None;
    }
    if parsed.passed == 0 && parsed.failed == 0 {
        return None;
    }
    Some((norm_cmd, parsed))
}

fn is_recognized_test_command(hint: ShellCommandHint<'_>) -> bool {
    match hint {
        ShellCommandHint::Argv(argv) => {
            let toks: Vec<&str> = argv.iter().map(String::as_str).collect();
            stage_tokens_invoke_test_runner(&toks)
        }
        ShellCommandHint::Shell(cmd) => {
            let bytes = cmd.as_bytes();
            let mut in_single = false;
            let mut in_double = false;
            let mut stage_start = 0usize;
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
                            let toks: Vec<&str> = cmd[stage_start..i].split_whitespace().collect();
                            if stage_tokens_invoke_test_runner(&toks) {
                                return true;
                            }
                            if bytes.get(i + 1) == Some(&b'|') {
                                i += 1;
                            }
                            stage_start = i + 1;
                        }
                        b'&' if bytes.get(i + 1) == Some(&b'&') => {
                            let toks: Vec<&str> = cmd[stage_start..i].split_whitespace().collect();
                            if stage_tokens_invoke_test_runner(&toks) {
                                return true;
                            }
                            i += 1;
                            stage_start = i + 1;
                        }
                        b';' | b'\n' => {
                            let toks: Vec<&str> = cmd[stage_start..i].split_whitespace().collect();
                            if stage_tokens_invoke_test_runner(&toks) {
                                return true;
                            }
                            stage_start = i + 1;
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            let toks: Vec<&str> = cmd[stage_start..].split_whitespace().collect();
            stage_tokens_invoke_test_runner(&toks)
        }
    }
}

fn is_shell_env_assign(tok: &str) -> bool {
    if tok.starts_with("$env:") {
        return true;
    }
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn normalize_exe_stem(tok: &str) -> String {
    let trimmed = tok.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')'));
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_owned()
}

fn stage_tokens_invoke_test_runner(raw_toks: &[&str]) -> bool {
    let mut idx = 0usize;
    while idx < raw_toks.len() {
        let tok = raw_toks[idx];
        if is_shell_env_assign(tok) || matches!(tok, "&" | ".") {
            idx += 1;
            continue;
        }
        let exe = normalize_exe_stem(tok);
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
                    || (exe == "env" && matches!(flag, "-u" | "-C" | "-S" | "--unset" | "--chdir"));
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
        let args = &raw_toks[idx + 1..];
        if matches!(exe.as_str(), "poetry" | "pipenv" | "uv")
            && args.first().copied() == Some("run")
        {
            return stage_tokens_invoke_test_runner(&args[1..]);
        }
        return match exe.as_str() {
            "pytest" | "py.test" | "vitest" | "jest" | "cargo-nextest" => true,
            "cargo" => args.iter().any(|a| {
                let s = a.trim_matches(|c| matches!(c, '"' | '\''));
                matches!(s, "test" | "t" | "nextest")
            }),
            "node" => args
                .iter()
                .any(|a| matches!(*a, "--test" | "test") || a.starts_with("--test=")),
            "npm" | "pnpm" | "yarn" | "bun" | "deno" => args.iter().any(|a| {
                let s = normalize_exe_stem(a);
                matches!(
                    s.as_str(),
                    "test" | "t" | "vitest" | "jest" | "pytest" | "unit"
                )
            }),
            s if s.starts_with("python") || s == "py" => args.iter().any(|a| {
                let stem = normalize_exe_stem(a);
                matches!(stem.as_str(), "pytest" | "py.test" | "unittest")
                    || a.contains("pytest")
                    || a.contains("unittest")
            }),
            other => {
                other.ends_with("_test")
                    || other.ends_with("-test")
                    || other.ends_with(".test")
                    || args.contains(&"--test")
            }
        };
    }
    false
}

fn normalize_command_key(hint: ShellCommandHint<'_>) -> Option<String> {
    let raw = match hint {
        ShellCommandHint::Shell(s) => Cow::Borrowed(s),
        ShellCommandHint::Argv(argv) => Cow::Owned(argv.join(" ")),
    };
    let mut out = String::with_capacity(raw.len().min(MAX_CMD_KEY_BYTES));
    for tok in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if out.len() + tok.len() > MAX_CMD_KEY_BYTES {
            return None;
        }
        out.push_str(tok);
    }
    (!out.is_empty()).then_some(out)
}

fn collect_clean_tail_lines(tail: &str) -> Vec<String> {
    let raw: Vec<&str> = tail.split('\n').collect();
    let start = raw.len().saturating_sub(MAX_TEST_DELTA_TAIL_LINES);
    let mut out = Vec::with_capacity(raw.len() - start);
    for raw_line in &raw[start..] {
        let stripped = strip_ansi_csi(raw_line);
        // Normalize `\r` progress-bar overwrites (`"Running...\rtest result: ok...\r"` -> final non-empty frame).
        let final_frame = if stripped.contains('\r') {
            stripped
                .rsplit('\r')
                .find(|seg| !seg.trim().is_empty())
                .unwrap_or("")
        } else {
            stripped.as_ref()
        };
        out.push(final_frame.to_owned());
    }
    out
}

/// Strip well-formed ANSI CSI (`\x1b[[0-9:;<=>?]*[ -/]*[@-~]`), bounded OSC (`\x1b]...(\x07|\x1b\\)`
/// up to 512 bytes), and 2-byte escape sequences without regex. Malformed CSI or unclosed OSC
/// sequences preserve subsequent printable text rather than swallowing the rest of the line.
/// Preserves `\r` and `\t` so caller can resolve `\r` carriage-return progress overwrites.
pub(crate) fn strip_ansi_csi(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == 0x1b || (b < 0x20 && b != b'\t' && b != b'\r'))
    {
        return Cow::Borrowed(input);
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b != 0x1b {
            if b >= 0x20 || b == b'\t' || b == b'\r' {
                out.push(b);
            }
            i += 1;
            continue;
        }
        match bytes.get(i + 1).copied() {
            Some(b'[') => {
                let mut j = i + 2;
                let param_limit = (j + MAX_CSI_PARAM_BYTES).min(bytes.len());
                while j < param_limit && (0x30..=0x3F).contains(&bytes[j]) {
                    j += 1;
                }
                while j < param_limit && (0x21..=0x2F).contains(&bytes[j]) {
                    j += 1;
                }
                if let Some(&final_b) = bytes.get(j)
                    && (0x40..=0x7E).contains(&final_b)
                {
                    i = j + 1;
                } else {
                    // Malformed CSI (e.g. `\x1b[10 passed`): skip `\x1b[` only and keep `"10 passed"`.
                    i += 2;
                }
            }
            Some(b']') => {
                let mut j = i + 2;
                let osc_limit = (j + MAX_OSC_LOOKAHEAD_BYTES).min(bytes.len());
                let mut closed_at: Option<usize> = None;
                while j < osc_limit {
                    if bytes[j] == 0x07 {
                        closed_at = Some(j + 1);
                        break;
                    }
                    if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                        closed_at = Some(j + 2);
                        break;
                    }
                    j += 1;
                }
                if let Some(next_i) = closed_at {
                    i = next_i;
                } else {
                    // Unclosed/oversized OSC: drop only `\x1b]` so trailing summary text survives.
                    i += 2;
                }
            }
            Some(c) if (0x40..=0x5F).contains(&c) => {
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    Cow::Owned(
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned()),
    )
}

fn push_unique_failed(names: &mut Vec<String>, raw_name: &str) {
    if names.len() >= MAX_FAILED_NAMES {
        return;
    }
    let cleaned: String = raw_name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    if cleaned.is_empty() {
        return;
    }
    if !names.iter().any(|existing| existing == &cleaned) {
        names.push(cleaned);
    }
}

fn try_parse_cargo_test(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut total_passed = 0u32;
    let mut total_failed = 0u32;
    let mut matched_summary = false;
    let mut failed_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        let mut in_failures_list = false;
        for line in lines {
            let t = line.trim();
            if t == "failures:" {
                in_failures_list = true;
                continue;
            }
            if in_failures_list {
                if t.is_empty() || t.starts_with("test result:") {
                    in_failures_list = false;
                } else if (line.starts_with("    ") || line.starts_with('\t'))
                    && !t.starts_with("---- ")
                    && !t.contains(' ')
                {
                    push_unique_failed(&mut failed_names, t);
                    continue;
                } else if t.starts_with("---- ") && t.ends_with(" stdout ----") {
                    in_failures_list = false;
                }
            }

            // `test auth::expired ... FAILED` or `test auth::expired - should panic ... FAILED`
            if let Some(rest) = t.strip_prefix("test ")
                && let Some(before_failed) = rest.strip_suffix("... FAILED")
            {
                let name = before_failed
                    .trim()
                    .split(" - should panic")
                    .next()
                    .unwrap_or("")
                    .trim();
                push_unique_failed(&mut failed_names, name);
                continue;
            }

            // Nextest: `FAIL [   0.012s] reach-core auth::expired`
            if let Some(rest) = t.strip_prefix("FAIL [")
                && let Some((_, after_bracket)) = rest.split_once(']')
            {
                let mut toks = after_bracket.split_whitespace();
                let _suite = toks.next();
                if let Some(test_name) = toks.next() {
                    push_unique_failed(&mut failed_names, test_name);
                }
                continue;
            }

            // Standard libtest: `test result: FAILED. 12 passed; 2 failed; ...`
            if let Some(rest) = t.strip_prefix("test result:") {
                if let Some((p, f)) = extract_passed_failed_counts(rest) {
                    total_passed = total_passed.saturating_add(p);
                    total_failed = total_failed.saturating_add(f);
                    matched_summary = true;
                }
                continue;
            }

            // Nextest summary: `Summary [   0.123s] 16 tests run: 14 passed, 2 failed, ...`
            if t.starts_with("Summary [")
                && t.contains(" tests run:")
                && let Some((_, rhs)) = t.split_once(" tests run:")
                && let Some((p, f)) = extract_passed_failed_counts(rhs)
            {
                total_passed = total_passed.saturating_add(p);
                total_failed = total_failed.saturating_add(f);
                matched_summary = true;
            }
        }
    }

    matched_summary.then_some(ParsedTestRun {
        passed: total_passed,
        failed: total_failed,
        failed_names,
    })
}

fn try_parse_pytest(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut summary_counts: Option<(u32, u32)> = None;
    let mut failed_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        for line in lines {
            let t = line.trim();
            // `FAILED tests/test_auth.py::test_expired - AssertionError...` or `ERROR tests/...`
            if let Some(rest) = t
                .strip_prefix("FAILED ")
                .or_else(|| t.strip_prefix("ERROR "))
            {
                let name = rest
                    .split(" - ")
                    .next()
                    .unwrap_or(rest)
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if name.contains("::") || name.ends_with(".py") {
                    push_unique_failed(&mut failed_names, name);
                }
                continue;
            }
            // `tests/test_auth.py::test_expired FAILED [ 50%]` or `... ERROR [ 50%]`
            if (t.contains("::") || t.contains(".py"))
                && (t.ends_with(" FAILED")
                    || t.contains(" FAILED [")
                    || t.ends_with(" ERROR")
                    || t.contains(" ERROR ["))
                && let Some(first_tok) = t.split_whitespace().next()
            {
                push_unique_failed(&mut failed_names, first_tok);
                continue;
            }
            // `=== 2 failed, 15 passed in 0.42s ===`
            if is_pytest_summary_banner(t) {
                let inner = t.trim_matches('=').trim();
                let before_in = inner.rsplit_once(" in ").map_or(inner, |(lhs, _)| lhs);
                if let Some((p, f)) = extract_pytest_counts(before_in) {
                    summary_counts = Some((p, f));
                }
            }
        }
    }

    let (passed, failed) = summary_counts?;
    Some(ParsedTestRun {
        passed,
        failed,
        failed_names,
    })
}

fn is_pytest_summary_banner(trimmed: &str) -> bool {
    let framed = trimmed.starts_with("===") && trimmed.ends_with("===");
    let inner = trimmed.trim_matches('=').trim();
    let Some((lhs, rhs)) = inner.rsplit_once(" in ") else {
        return false;
    };
    let time_tok = rhs.split_whitespace().next().unwrap_or("");
    let looks_secs = time_tok
        .strip_suffix('s')
        .is_some_and(|num| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    if !looks_secs {
        return false;
    }
    (framed || (!lhs.is_empty() && lhs.as_bytes()[0].is_ascii_digit()))
        && (lhs.contains("passed") || lhs.contains("failed") || lhs.contains("error"))
}

fn extract_pytest_counts(s: &str) -> Option<(u32, u32)> {
    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut saw_any = false;
    let mut prev_num: Option<u32> = None;
    for raw_tok in s.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.bytes().all(|b| b.is_ascii_digit()) {
            prev_num = tok.parse::<u32>().ok();
            continue;
        }
        if let Some(n) = prev_num.take() {
            if tok == "passed" {
                passed = passed.saturating_add(n);
                saw_any = true;
            } else if matches!(tok, "failed" | "error" | "errors") {
                failed = failed.saturating_add(n);
                saw_any = true;
            }
        }
    }
    saw_any.then_some((passed, failed))
}

fn try_parse_vitest(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut summary: Option<(u32, u32)> = None;
    let mut primary_names: Vec<String> = Vec::new();
    let mut fallback_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        for line in lines {
            let t = line.trim();
            // `FAIL  src/auth.test.ts > AuthSuite > rejects expired token`
            if let Some(rest) = t.strip_prefix("FAIL ") {
                let rest = rest.trim();
                if let Some((_, rhs)) = rest.split_once(" > ") {
                    let leaf = rhs.rsplit(" > ").next().unwrap_or(rhs).trim();
                    push_unique_failed(&mut primary_names, leaf);
                }
                continue;
            }
            if let Some(rest) = t.strip_prefix("× ").or_else(|| t.strip_prefix("✕ ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if !clean_name.eq_ignore_ascii_case("failing tests:") {
                    let leaf = clean_name.rsplit(" > ").next().unwrap_or(clean_name).trim();
                    push_unique_failed(&mut fallback_names, leaf);
                }
                continue;
            }
            // `Tests  2 failed | 14 passed (16)`
            if let Some(rest) = t.strip_prefix("Tests ")
                && !t.starts_with("Tests:")
                && rest.ends_with(')')
                && rest.contains('(')
                && let Some((p, f)) = extract_passed_failed_counts(rest)
            {
                summary = Some((p, f));
            }
        }
    }

    let (passed, failed) = summary?;
    let failed_names = if !primary_names.is_empty() {
        primary_names
    } else {
        fallback_names
    };
    Some(ParsedTestRun {
        passed,
        failed,
        failed_names,
    })
}

fn try_parse_jest(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut summary: Option<(u32, u32)> = None;
    let mut primary_names: Vec<String> = Vec::new();
    let mut fallback_names: Vec<String> = Vec::new();

    for lines in [err_lines, out_lines] {
        for line in lines {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("● ") {
                let name = rest.trim();
                if !name.eq_ignore_ascii_case("console") {
                    push_unique_failed(&mut primary_names, name);
                }
                continue;
            }
            if let Some(rest) = t.strip_prefix("✕ ").or_else(|| t.strip_prefix("× ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if !clean_name.eq_ignore_ascii_case("failing tests:") {
                    push_unique_failed(&mut fallback_names, clean_name);
                }
                continue;
            }
            // `Tests:       2 failed, 14 passed, 16 total`
            if let Some(rest) = t.strip_prefix("Tests:")
                && rest.contains("total")
                && let Some((p, f)) = extract_passed_failed_counts(rest)
            {
                summary = Some((p, f));
            }
        }
    }

    let (passed, failed) = summary?;
    let failed_names = if !primary_names.is_empty() {
        primary_names
    } else {
        fallback_names
    };
    Some(ParsedTestRun {
        passed,
        failed,
        failed_names,
    })
}

fn try_parse_node_test(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut pass_count: Option<u32> = None;
    let mut fail_count: Option<u32> = None;
    let mut saw_tests_header = false;
    let mut primary_names: Vec<String> = Vec::new();
    let mut fallback_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        let mut in_failing_section = false;
        for line in lines {
            let t = line.trim();
            // TAP: `not ok 2 - rejects expired token`
            if let Some(rest) = t.strip_prefix("not ok ") {
                let after_num = rest.trim_start_matches(|c: char| c.is_ascii_digit()).trim();
                let name = after_num.strip_prefix('-').unwrap_or(after_num).trim();
                let name = name.split(" # ").next().unwrap_or(name).trim();
                if !name.is_empty() {
                    push_unique_failed(&mut primary_names, name);
                }
                continue;
            }
            // Spec reporter: `✖ failing tests:` footer lists only leaf failing tests (not parent `describe` suites).
            if let Some(rest) = t.strip_prefix("✖ ").or_else(|| t.strip_prefix("× ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if clean_name.eq_ignore_ascii_case("failing tests:") {
                    in_failing_section = true;
                } else if in_failing_section {
                    push_unique_failed(&mut primary_names, clean_name);
                } else {
                    push_unique_failed(&mut fallback_names, clean_name);
                }
                continue;
            }
            // `ℹ tests 10` / `# tests 10` / `* pass 8` / `ℹ fail 2`
            if let Some(rest) = t
                .strip_prefix("ℹ ")
                .or_else(|| t.strip_prefix("# "))
                .or_else(|| t.strip_prefix("* "))
            {
                let mut parts = rest.split_whitespace();
                match (parts.next(), parts.next(), parts.next()) {
                    (Some("tests"), Some(n), None) if n.bytes().all(|b| b.is_ascii_digit()) => {
                        saw_tests_header = true;
                    }
                    (Some("pass"), Some(n), None) => {
                        if let Ok(v) = n.parse::<u32>() {
                            pass_count = Some(v);
                        }
                    }
                    (Some("fail"), Some(n), None) => {
                        if let Ok(v) = n.parse::<u32>() {
                            fail_count = Some(v);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let failed_names = if !primary_names.is_empty() {
        primary_names
    } else {
        fallback_names
    };
    match (saw_tests_header, pass_count, fail_count) {
        (_, Some(p), Some(f)) => Some(ParsedTestRun {
            passed: p,
            failed: f,
            failed_names,
        }),
        (true, Some(p), None) => Some(ParsedTestRun {
            passed: p,
            failed: 0,
            failed_names,
        }),
        (true, None, Some(f)) => Some(ParsedTestRun {
            passed: 0,
            failed: f,
            failed_names,
        }),
        _ => None,
    }
}

fn extract_passed_failed_counts(s: &str) -> Option<(u32, u32)> {
    let mut passed: Option<u32> = None;
    let mut failed: Option<u32> = None;
    let mut prev_num: Option<u32> = None;

    for raw_tok in
        s.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '|' | '(' | ')'))
    {
        let tok = raw_tok.trim_matches('.');
        if tok.is_empty() {
            continue;
        }
        if tok.bytes().all(|b| b.is_ascii_digit()) {
            prev_num = tok.parse::<u32>().ok();
            continue;
        }
        if let Some(n) = prev_num.take() {
            if tok.eq_ignore_ascii_case("passed") && passed.is_none() {
                passed = Some(n);
            } else if tok.eq_ignore_ascii_case("failed") && failed.is_none() {
                failed = Some(n);
            }
        }
    }

    if passed.is_none() && failed.is_none() {
        None
    } else {
        Some((passed.unwrap_or(0), failed.unwrap_or(0)))
    }
}

fn strip_trailing_duration_parens(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(without_close) = trimmed.strip_suffix(')')
        && let Some((before_paren, inside_raw)) = without_close.rsplit_once(" (")
    {
        let inside = inside_raw.trim();
        let num_part = inside
            .strip_suffix("ms")
            .or_else(|| inside.strip_suffix('s'))
            .map(str::trim);
        if num_part
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        {
            return before_paren.trim();
        }
    }
    trimmed
}

fn format_test_delta_hint(prev: &TestDeltaEntry, curr: &ParsedTestRun) -> String {
    let prefix = format!(
        "test delta: {} failed -> {} failed (",
        prev.failed, curr.failed
    );
    if curr.failed == 0 {
        let mut s = format!("{prefix}all fixed, {} passed)", curr.passed);
        cap_hint_160(&mut s);
        return s;
    }

    if prev.failed == 0 {
        return build_capped_paren_list(&prefix, "new: ", &curr.failed_names, curr.failed as usize);
    }

    let names_complete = !prev.failed_names.is_empty()
        && !curr.failed_names.is_empty()
        && (prev.failed as usize) == prev.failed_names.len()
        && (curr.failed as usize) == curr.failed_names.len();

    let (fixed_count, regressed_count) = if names_complete {
        let fixed_by_name = prev
            .failed_names
            .iter()
            .filter(|n| !curr.failed_names.contains(n))
            .count();
        let new_by_name = curr
            .failed_names
            .iter()
            .filter(|n| !prev.failed_names.contains(n))
            .count();
        (
            fixed_by_name.max(prev.failed.saturating_sub(curr.failed) as usize),
            new_by_name,
        )
    } else {
        (
            prev.failed.saturating_sub(curr.failed) as usize,
            curr.failed.saturating_sub(prev.failed) as usize,
        )
    };

    let lead = match (fixed_count > 0, regressed_count > 0) {
        (true, false) => format!("{fixed_count} fixed; remaining: "),
        (true, true) => format!("{fixed_count} fixed, {regressed_count} new; remaining: "),
        (false, true) => format!("+{regressed_count} new; failing: "),
        (false, false) => "unchanged: ".to_owned(),
    };

    if curr.failed_names.is_empty() {
        let mut fallback = match (fixed_count > 0, regressed_count > 0) {
            (true, false) => format!("{prefix}{fixed_count} fixed)"),
            (true, true) => format!("{prefix}{fixed_count} fixed, {regressed_count} new)"),
            (false, true) => format!("{prefix}+{regressed_count} new)"),
            (false, false) => format!("{prefix}unchanged)"),
        };
        cap_hint_160(&mut fallback);
        return fallback;
    }

    build_capped_paren_list(&prefix, &lead, &curr.failed_names, curr.failed as usize)
}

fn build_capped_paren_list(
    prefix: &str,
    lead: &str,
    names: &[String],
    total_failed: usize,
) -> String {
    let mut out = String::with_capacity(MAX_TEST_DELTA_HINT_BYTES);
    out.push_str(prefix);
    out.push_str(lead);

    if names.is_empty() {
        out.push_str(&format!("{total_failed})"));
        cap_hint_160(&mut out);
        return out;
    }

    let capped_names = if total_failed > 0 && names.len() > total_failed {
        &names[..total_failed]
    } else {
        names
    };
    let eff_total = total_failed.max(capped_names.len());
    let mut shown = 0usize;
    for (idx, name) in capped_names.iter().enumerate() {
        let sep = if idx == 0 { "" } else { ", " };
        let remaining_after = eff_total.saturating_sub(idx + 1);
        let reserve = if remaining_after > 0 {
            format!(", +{remaining_after} more)").len()
        } else {
            1 // closing `)`
        };
        if out.len() + sep.len() + name.len() + reserve <= MAX_TEST_DELTA_HINT_BYTES {
            out.push_str(sep);
            out.push_str(name);
            shown += 1;
        } else if idx == 0 {
            // Fit a truncated prefix of the first test name within 160 B.
            let suffix = if eff_total > 1 {
                format!("..., +{} more)", eff_total - 1)
            } else {
                "...)".to_owned()
            };
            let avail = MAX_TEST_DELTA_HINT_BYTES.saturating_sub(out.len() + suffix.len());
            let mut end = name.len().min(avail);
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            out.push_str(&name[..end]);
            out.push_str(&suffix);
            shown = eff_total;
            break;
        } else {
            break;
        }
    }

    if !out.ends_with(')') {
        let omitted = eff_total.saturating_sub(shown);
        if omitted > 0 {
            let tail = format!(", +{omitted} more)");
            if out.len() + tail.len() <= MAX_TEST_DELTA_HINT_BYTES {
                out.push_str(&tail);
            } else {
                out.push(')');
            }
        } else {
            out.push(')');
        }
    }
    cap_hint_160(&mut out);
    out
}

fn cap_hint_160(s: &mut String) {
    if s.len() <= MAX_TEST_DELTA_HINT_BYTES {
        return;
    }
    let mut end = MAX_TEST_DELTA_HINT_BYTES.saturating_sub(4);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("...)");
}

#[inline]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Zero-subprocess Git HEAD fingerprint (`< 0.2 ms`), compatible with standard `.git` directories,
/// `git worktree` `.git` files (`gitdir:` + `commondir`), and submodules.
pub(crate) fn probe_git_head_fingerprint(start_dir: &Path) -> HeadFingerprint {
    let mut cur = start_dir;
    for _ in 0..=MAX_ANCESTOR_LEVELS {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if is_symlink_or_reparse(&meta) {
                return HeadFingerprint::Invalid;
            }
            if meta.is_dir() {
                return fingerprint_from_git_dirs(&dot_git, &dot_git);
            }
            if meta.is_file() {
                if meta.len() > MAX_DOT_GIT_FILE_BYTES {
                    return HeadFingerprint::Invalid;
                }
                let Some(git_dir) = parse_dot_git_file(cur, &dot_git) else {
                    return HeadFingerprint::Invalid;
                };
                let Some(common_dir) = resolve_commondir(&git_dir) else {
                    return HeadFingerprint::Invalid;
                };
                return fingerprint_from_git_dirs(&git_dir, &common_dir);
            }
            return HeadFingerprint::Invalid;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    HeadFingerprint::NoGit
}

fn parse_dot_git_file(worktree_root: &Path, dot_git_file: &Path) -> Option<PathBuf> {
    let raw = read_tiny_regular_file(dot_git_file, MAX_GIT_PTR_READ_BYTES)?;
    let first_line = raw
        .strip_prefix('\u{feff}')
        .unwrap_or(&raw)
        .lines()
        .next()?;
    let trimmed = first_line.trim();
    // Byte-level case-insensitive prefix check avoids UTF-8 non-char-boundary string slicing!
    let tb = trimmed.as_bytes();
    let rest = if tb
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"gitdir:"))
    {
        trimmed[7..].trim()
    } else {
        return None;
    };
    let git_dir = resolve_safe_local_git_path(worktree_root, rest)?;
    verify_git_target_ancestry(worktree_root, &git_dir).then_some(git_dir)
}

fn resolve_commondir(git_dir: &Path) -> Option<PathBuf> {
    let commondir_file = git_dir.join("commondir");
    let f = match changes::open_regular_read(&commondir_file, true) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(git_dir.to_path_buf()),
        Err(_) => return None,
    };
    let raw = read_tiny_from_handle(f, MAX_GIT_PTR_READ_BYTES)?;
    let first = raw.lines().next()?.trim();
    let resolved = resolve_safe_local_git_path(git_dir, first)?;
    verify_git_target_ancestry(git_dir, &resolved).then_some(resolved)
}

fn normalize_verbatim_disk(path: &Path) -> PathBuf {
    let mut comps = path.components();
    if let Some(Component::Prefix(p)) = comps.next()
        && let std::path::Prefix::VerbatimDisk(drive) = p.kind()
        && drive.is_ascii_alphabetic()
    {
        let mut out = PathBuf::from(format!("{}:", char::from(drive)));
        for c in comps {
            out.push(c.as_os_str());
        }
        return out;
    }
    path.to_path_buf()
}

/// Ensure `target_dir` shares at least the root + top-level directory hierarchy with `anchor`
/// (blocking unrelated system probes such as `gitdir: /etc` or `gitdir: C:\Windows`) and
/// traverses zero symlink/reparse intermediate directories below their common prefix.
fn verify_git_target_ancestry(anchor: &Path, target_dir: &Path) -> bool {
    let anchor_norm = normalize_verbatim_disk(anchor);
    let target_norm = normalize_verbatim_disk(target_dir);
    let a_comps: Vec<Component<'_>> = anchor_norm.components().collect();
    let t_comps: Vec<Component<'_>> = target_norm.components().collect();
    let mut common_len = 0usize;
    let mut shared_normal = 0usize;
    for (ac, tc) in a_comps.iter().zip(t_comps.iter()) {
        let same = if cfg!(any(windows, target_os = "macos")) {
            ac.as_os_str().to_string_lossy().to_lowercase()
                == tc.as_os_str().to_string_lossy().to_lowercase()
        } else {
            ac == tc
        };
        if !same {
            break;
        }
        if matches!(ac, Component::Normal(_)) {
            shared_normal += 1;
        }
        common_len += 1;
    }
    if shared_normal == 0 {
        return false;
    }
    if t_comps.len().saturating_sub(common_len) > 24 {
        return false;
    }
    if common_len == t_comps.len() {
        return is_non_symlink_dir(target_dir);
    }
    let mut cur: PathBuf = t_comps[..common_len].iter().collect();
    for comp in &t_comps[common_len..] {
        cur.push(comp);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return false;
        }
    }
    true
}

#[inline]
fn is_slash_byte(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// Resolve a `gitdir:` or `commondir` path while strictly blocking NUL/control bytes,
/// remote UNC network paths (`\\server\share`, `//server/share`, `\/server/share`, `\\?\UNC\...`),
/// Win32 NT/device namespaces (`\\.\...`, `\\?\GLOBALROOT\...`, `\\?\Volume{...}`, `\\?\pipe\...`),
/// and Windows drive-relative paths (`G:relative`).
fn resolve_safe_local_git_path(base_dir: &Path, raw_target: &str) -> Option<PathBuf> {
    if raw_target.is_empty()
        || raw_target.len() > 1024
        || raw_target.chars().any(|c| c.is_control())
    {
        return None;
    }

    let tb = raw_target.as_bytes();
    let effective_target = if tb.len() >= 2 && is_slash_byte(tb[0]) && is_slash_byte(tb[1]) {
        // Strictly permit ONLY verbatim local drive paths `\\?\<Drive>:\...` (or `//?/<Drive>:/...`);
        // reject all UNC, device, pipe, volume, and GLOBALROOT namespaces!
        if tb.len() >= 7
            && tb[2] == b'?'
            && is_slash_byte(tb[3])
            && tb[4].is_ascii_alphabetic()
            && tb[5] == b':'
            && is_slash_byte(tb[6])
        {
            &raw_target[4..]
        } else {
            return None;
        }
    } else {
        // Reject Windows drive-relative paths like `G:sub\dir` (letter + `:` without root slash).
        if tb.len() >= 2
            && tb[0].is_ascii_alphabetic()
            && tb[1] == b':'
            && !tb.get(2).is_some_and(|&b| is_slash_byte(b))
        {
            return None;
        }
        raw_target
    };

    let p = Path::new(effective_target);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    };
    lexically_clean_bounded(&joined)
}

fn lexically_clean_bounded(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut has_prefix = false;
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                has_prefix = true;
                out.push(p.as_os_str());
            }
            Component::RootDir => {
                out.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && has_root {
                    return None;
                }
            }
            Component::Normal(seg) => {
                if has_prefix && !has_root {
                    return None;
                }
                out.push(seg);
            }
        }
    }
    if has_prefix && !has_root {
        return None;
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !is_symlink_or_reparse(&m) && m.is_dir())
}

fn read_tiny_from_handle(f: fs::File, max_bytes: u64) -> Option<String> {
    let mut buf = Vec::with_capacity(64.min(max_bytes as usize));
    f.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > max_bytes || memchr::memchr(0, &buf).is_some() {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn read_tiny_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let f = changes::open_regular_read(path, true).ok()?;
    read_tiny_from_handle(f, max_bytes)
}

fn is_safe_git_ref_rel(ref_rel: &str) -> bool {
    if !ref_rel.starts_with("refs/")
        || ref_rel.len() > 240
        || ref_rel.contains(['\\', ':'])
        || ref_rel.chars().any(|c| c.is_control())
    {
        return false;
    }
    ref_rel
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn fingerprint_from_git_dirs(git_dir: &Path, common_dir: &Path) -> HeadFingerprint {
    let Some(head_raw) = read_tiny_regular_file(&git_dir.join("HEAD"), MAX_GIT_REF_READ_BYTES)
    else {
        return HeadFingerprint::Invalid;
    };
    let head_trimmed = head_raw.trim();
    if head_trimmed.is_empty() {
        return HeadFingerprint::Invalid;
    }

    let mut h = FnvHasher::new();
    h.write(b"HEAD:");
    h.write(head_trimmed.as_bytes());

    if let Some(rest) = head_trimmed.strip_prefix("ref:") {
        let ref_rel = rest.trim();
        if !is_safe_git_ref_rel(ref_rel) {
            return HeadFingerprint::Invalid;
        }
        let loose = match try_read_safe_loose_ref(git_dir, ref_rel) {
            Ok(Some(oid)) => Some(oid),
            Ok(None) if common_dir != git_dir => match try_read_safe_loose_ref(common_dir, ref_rel)
            {
                Ok(oid_opt) => oid_opt,
                Err(()) => return HeadFingerprint::Invalid,
            },
            Ok(None) => None,
            Err(()) => return HeadFingerprint::Invalid,
        };
        if let Some(oid) = loose {
            h.write(b"|oid:");
            h.write(oid.trim().as_bytes());
        } else {
            // Loose ref packed in `packed-refs`: hash metadata `(len, mtime_ns)` in 1 stat syscall.
            h.write(b"|packed:");
            hash_packed_refs_meta(&common_dir.join("packed-refs"), &mut h);
            if common_dir != git_dir {
                hash_packed_refs_meta(&git_dir.join("packed-refs"), &mut h);
            }
        }
    }

    HeadFingerprint::Repo(h.finish())
}

/// Read a loose ref under `base_dir/ref_rel` while rejecting any symlink/reparse-point
/// intermediate directory segment (e.g. `.git/refs/heads`) or symlink leaf.
fn try_read_safe_loose_ref(base_dir: &Path, ref_rel: &str) -> Result<Option<String>, ()> {
    let mut segments = ref_rel.split('/').peekable();
    let mut cur = base_dir.to_path_buf();
    while let Some(seg) = segments.next() {
        cur.push(seg);
        if segments.peek().is_some() {
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(()),
            }
        }
    }
    match changes::open_regular_read(&cur, true) {
        Ok(f) => read_tiny_from_handle(f, MAX_GIT_REF_READ_BYTES)
            .map(Some)
            .ok_or(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn hash_packed_refs_meta(packed_path: &Path, h: &mut FnvHasher) {
    if let Ok(meta) = fs::symlink_metadata(packed_path)
        && !is_symlink_or_reparse(&meta)
        && meta.is_file()
    {
        h.write(&meta.len().to_le_bytes());
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0u128, |d| d.as_nanos());
        h.write(&mtime_ns.to_le_bytes());
    } else {
        h.write(b"none");
    }
}

struct FnvHasher(u64);

impl FnvHasher {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    const fn finish(self) -> u64 {
        let mut x = self.0;
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
}

#[cfg(test)]
#[path = "test_delta_tests.rs"]
mod tests;
