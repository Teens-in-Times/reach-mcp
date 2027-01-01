//! Instance-scoped, Git-worktree-aware failing test delta tracker (`Hand.test_deltas`).
//!
//! - **Zero global statics**: Owned per `Hand` instance (`32`-slot LRU + `30`-minute TTL), keyed
//!   by `(principal.id, canon_cwd, normalized_cmd)`.
//! - **Zero subprocess Git HEAD fingerprint (`< 0.2 ms`)**: Probes up to `16` ancestor directories
//!   for `.git` directory or worktree/submodule `.git` file (`gitdir:` + optional `commondir`) with
//!   strict anti-traversal, anti-symlink, and anti-UNC/device guards.
//! - **ANSI-stripped tail parsing (`<= 64` lines)**: Extracts deterministic pass/fail counts and
//!   up to `16` failing test names across `cargo test` / `nextest`, `pytest`, `node --test`,
//!   `vitest`, and `jest`, emitting a single-line `<= 160 B` delta hint when failures evolve.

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
pub(crate) const MAX_FAILED_NAMES: usize = 16;
pub(crate) const MAX_TEST_DELTA_HINT_BYTES: usize = 160;
const MAX_ANCESTOR_LEVELS: usize = 16;
const MAX_CMD_KEY_BYTES: usize = 512;
const MAX_DOT_GIT_FILE_BYTES: u64 = 4_096;
const MAX_GIT_PTR_READ_BYTES: u64 = 1_024;
const MAX_GIT_REF_READ_BYTES: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadFingerprint {
    /// Directory is not inside any Git working tree (within 16 ancestors).
    NoGit,
    /// Verified 64-bit hash over `HEAD` + loose ref OID (or `packed-refs` `(len, mtime_ns)`).
    Repo(u64),
    /// `.git` exists but is unreadable, symlinked, or rejected by traversal/UNC guards (never matches).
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
    let lines: Vec<&str> = s.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Normalize command string/argv and parse the `<= 64`-line tail of stdout/stderr.
/// Returns `None` without touching disk if the command output is not a recognized test run
/// or if `failed == 0` on a non-zero exit (e.g. build error after partial test binary pass).
pub(crate) fn parse_test_run_tail(
    hint: ShellCommandHint<'_>,
    exit_code: Option<i32>,
    stdout_tail: &str,
    stderr_tail: &str,
) -> Option<(String, ParsedTestRun)> {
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
    let raw: Vec<&str> = tail.lines().collect();
    let start = raw.len().saturating_sub(MAX_TEST_DELTA_TAIL_LINES);
    raw[start..]
        .iter()
        .map(|l| strip_ansi_csi(l).into_owned())
        .collect()
}

/// Strip ANSI CSI (`\x1b[[0-9;?]*[A-Za-z]`), OSC, and 2-byte escape sequences without regex.
pub(crate) fn strip_ansi_csi(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\x1b' {
            if !ch.is_control() || ch == '\t' {
                out.push(ch);
            }
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                let _ = chars.next();
                for c in chars.by_ref() {
                    let b = c as u32;
                    if (0x40..=0x7E).contains(&b) {
                        break;
                    }
                }
            }
            Some(']') => {
                let _ = chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek().copied() == Some('\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            Some(c) if (0x40..=0x5F).contains(&(c as u32)) => {
                let _ = chars.next();
            }
            _ => {}
        }
    }
    Cow::Owned(out)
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
            // `FAILED tests/test_auth.py::test_expired - AssertionError...`
            if let Some(rest) = t.strip_prefix("FAILED ") {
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
            // `tests/test_auth.py::test_expired FAILED [ 50%]`
            if (t.contains("::") || t.contains(".py"))
                && (t.ends_with(" FAILED") || t.contains(" FAILED ["))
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
    let looks_secs = time_tok.ends_with('s')
        && time_tok[..time_tok.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.');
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
    let mut failed_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        for line in lines {
            let t = line.trim();
            // `FAIL  src/auth.test.ts > AuthSuite > rejects expired token`
            if let Some(rest) = t.strip_prefix("FAIL ") {
                let rest = rest.trim();
                if let Some((_, rhs)) = rest.split_once(" > ") {
                    let leaf = rhs.rsplit(" > ").next().unwrap_or(rhs).trim();
                    push_unique_failed(&mut failed_names, leaf);
                }
                continue;
            }
            if let Some(rest) = t.strip_prefix("× ").or_else(|| t.strip_prefix("✕ ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if !clean_name.eq_ignore_ascii_case("failing tests:") {
                    push_unique_failed(&mut failed_names, clean_name);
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
    Some(ParsedTestRun {
        passed,
        failed,
        failed_names,
    })
}

fn try_parse_jest(out_lines: &[String], err_lines: &[String]) -> Option<ParsedTestRun> {
    let mut summary: Option<(u32, u32)> = None;
    let mut failed_names: Vec<String> = Vec::new();

    for lines in [err_lines, out_lines] {
        for line in lines {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("● ") {
                let name = rest.trim();
                if !name.eq_ignore_ascii_case("console") {
                    push_unique_failed(&mut failed_names, name);
                }
                continue;
            }
            if let Some(rest) = t.strip_prefix("✕ ").or_else(|| t.strip_prefix("× ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if !clean_name.eq_ignore_ascii_case("failing tests:") {
                    push_unique_failed(&mut failed_names, clean_name);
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
    let mut failed_names: Vec<String> = Vec::new();

    for lines in [out_lines, err_lines] {
        for line in lines {
            let t = line.trim();
            // TAP: `not ok 2 - rejects expired token`
            if let Some(rest) = t.strip_prefix("not ok ") {
                let after_num = rest.trim_start_matches(|c: char| c.is_ascii_digit()).trim();
                let name = after_num.strip_prefix('-').unwrap_or(after_num).trim();
                let name = name.split(" # ").next().unwrap_or(name).trim();
                if !name.is_empty() {
                    push_unique_failed(&mut failed_names, name);
                }
                continue;
            }
            // Spec reporter: `✖ rejects expired token (1.23ms)`
            if let Some(rest) = t.strip_prefix("✖ ").or_else(|| t.strip_prefix("× ")) {
                let clean_name = strip_trailing_duration_parens(rest);
                if !clean_name.eq_ignore_ascii_case("failing tests:") {
                    push_unique_failed(&mut failed_names, clean_name);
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
        && let Some(open_idx) = without_close.rfind(" (")
    {
        let inside = without_close[open_idx + 2..].trim();
        let is_dur = (inside.ends_with("ms") || inside.ends_with('s'))
            && inside
                .trim_end_matches("ms")
                .trim_end_matches('s')
                .trim()
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.');
        if is_dur {
            return trimmed[..open_idx].trim();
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

    let fixed_count = if !prev.failed_names.is_empty() || !curr.failed_names.is_empty() {
        fixed_by_name.max(prev.failed.saturating_sub(curr.failed) as usize)
    } else {
        prev.failed.saturating_sub(curr.failed) as usize
    };
    let regressed_count = if !prev.failed_names.is_empty() && !curr.failed_names.is_empty() {
        new_by_name
    } else {
        curr.failed.saturating_sub(prev.failed) as usize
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

    let mut shown = 0usize;
    for (idx, name) in names.iter().enumerate() {
        let sep = if idx == 0 { "" } else { ", " };
        let remaining_after = total_failed.max(names.len()).saturating_sub(idx + 1);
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
            let suffix = if total_failed > 1 {
                format!("..., +{} more)", total_failed - 1)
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
            shown = total_failed.max(names.len());
            break;
        } else {
            break;
        }
    }

    if !out.ends_with(')') {
        let omitted = total_failed.max(names.len()).saturating_sub(shown);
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

/// Zero-subprocess Git HEAD fingerprint (`< 0.2 ms`), compatible with standard `.git` directories,
/// `git worktree` `.git` files (`gitdir:` + `commondir`), and submodules.
pub(crate) fn probe_git_head_fingerprint(start_dir: &Path) -> HeadFingerprint {
    let mut cur = start_dir;
    for _ in 0..MAX_ANCESTOR_LEVELS {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() {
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
    let rest = if let Some(r) = trimmed.strip_prefix("gitdir:") {
        r.trim()
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("gitdir:") {
        trimmed[7..].trim()
    } else {
        return None;
    };
    let git_dir = resolve_safe_local_git_path(worktree_root, rest)?;
    is_non_symlink_dir(&git_dir).then_some(git_dir)
}

fn resolve_commondir(git_dir: &Path) -> Option<PathBuf> {
    let commondir_file = git_dir.join("commondir");
    match fs::symlink_metadata(&commondir_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(git_dir.to_path_buf()),
        Err(_) => None,
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() > MAX_GIT_PTR_READ_BYTES
            {
                return None;
            }
            let raw = read_tiny_regular_file(&commondir_file, MAX_GIT_PTR_READ_BYTES)?;
            let first = raw.lines().next()?.trim();
            let resolved = resolve_safe_local_git_path(git_dir, first)?;
            is_non_symlink_dir(&resolved).then_some(resolved)
        }
    }
}

/// Resolve a `gitdir:` or `commondir` path while strictly blocking NUL/control bytes,
/// remote UNC network paths (`\\server\share`, `//server/share`, `\\?\UNC\...`), and Win32 device
/// namespaces (`\\.\...`) so crafted `.git` files can never trigger SMB NTLM connections or hangs.
fn resolve_safe_local_git_path(base_dir: &Path, raw_target: &str) -> Option<PathBuf> {
    if raw_target.is_empty()
        || raw_target.len() > 1024
        || raw_target.chars().any(|c| c.is_control())
    {
        return None;
    }
    if raw_target.starts_with(r"\\.\") || raw_target.starts_with("//./") {
        return None;
    }
    if let Some(rest) = raw_target
        .strip_prefix(r"\\?\")
        .or_else(|| raw_target.strip_prefix("//?/"))
    {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("unc\\")
            || rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("unc/")
        {
            return None;
        }
    } else if raw_target.starts_with(r"\\") || raw_target.starts_with("//") {
        return None;
    }

    let p = Path::new(raw_target);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    };
    let cleaned = lexically_clean_bounded(&joined)?;
    Some(cleaned)
}

fn lexically_clean_bounded(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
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
            Component::Normal(seg) => out.push(seg),
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn read_tiny_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let f = changes::open_regular_read(path, true).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    f.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > max_bytes || memchr::memchr(0, &buf).is_some() {
        return None;
    }
    String::from_utf8(buf).ok()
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
        let loose =
            read_tiny_regular_file(&git_dir.join(ref_rel), MAX_GIT_REF_READ_BYTES).or_else(|| {
                (common_dir != git_dir)
                    .then(|| {
                        read_tiny_regular_file(&common_dir.join(ref_rel), MAX_GIT_REF_READ_BYTES)
                    })
                    .flatten()
            });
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

fn hash_packed_refs_meta(packed_path: &Path, h: &mut FnvHasher) {
    if let Ok(meta) = fs::symlink_metadata(packed_path)
        && !meta.file_type().is_symlink()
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
mod tests {
    use super::*;

    #[test]
    fn worktree_gitdir_commondir_head_fingerprint_invalidates_on_branch_or_commit_and_blocks_traversal()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();

        // Simulate main `.git` + linked worktree `.git` file with `gitdir:` and `commondir`.
        let main_git = root.join("main_repo").join(".git");
        let wt_git = main_git.join("worktrees").join("wt_m2");
        let refs_heads = main_git.join("refs").join("heads");
        let wt_checkout = root.join("wt_m2").join("crates").join("sub");
        fs::create_dir_all(&wt_git).unwrap();
        fs::create_dir_all(&refs_heads).unwrap();
        fs::create_dir_all(&wt_checkout).unwrap();

        fs::write(
            root.join("wt_m2").join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat_a\n").unwrap();
        fs::write(
            refs_heads.join("feat_a"),
            "1111111111111111111111111111111111111111\n",
        )
        .unwrap();
        fs::write(
            refs_heads.join("feat_b"),
            "2222222222222222222222222222222222222222\n",
        )
        .unwrap();

        let store = TestDeltaStore::new();
        let t0 = Instant::now();
        let run1 = "\x1b[31mtest auth::token_expired ... FAILED\x1b[0m\ntest auth::bad_sig ... FAILED\ntest result: \x1b[31mFAILED\x1b[0m. 10 passed; 2 failed; 0 ignored\n";
        assert!(
            store
                .observe_and_diff_at(
                    "alice",
                    &wt_checkout,
                    ShellCommandHint::Shell("cargo  test"),
                    Some(101),
                    run1,
                    "",
                    t0,
                )
                .is_none(),
            "first run establishes baseline without delta hint"
        );

        // Run 2 on same commit fixes 1 of 2 failures -> emits delta!
        let run2 = "test auth::token_expired ... FAILED\ntest result: FAILED. 11 passed; 1 failed; 0 ignored\n";
        let hint2 = store
            .observe_and_diff_at(
                "alice",
                &wt_checkout,
                ShellCommandHint::Shell("cargo test"),
                Some(101),
                run2,
                "",
                t0 + Duration::from_secs(5),
            )
            .expect("delta hint after fixing 1 failure");
        assert_eq!(
            hint2,
            "test delta: 2 failed -> 1 failed (1 fixed; remaining: auth::token_expired)"
        );

        // Principal isolation: `bob` does not see `alice`'s baseline!
        assert!(
            store
                .observe_and_diff_at(
                    "bob",
                    &wt_checkout,
                    ShellCommandHint::Shell("cargo test"),
                    Some(0),
                    "test result: ok. 12 passed; 0 failed; 0 ignored\n",
                    "",
                    t0 + Duration::from_secs(6),
                )
                .is_none()
        );

        // Run 3 for `alice`: all fixed!
        let hint3 = store
            .observe_and_diff_at(
                "alice",
                &wt_checkout,
                ShellCommandHint::Shell("cargo test"),
                Some(0),
                "test result: ok. 12 passed; 0 failed; 0 ignored\n",
                "",
                t0 + Duration::from_secs(8),
            )
            .expect("all fixed hint");
        assert_eq!(
            hint3,
            "test delta: 1 failed -> 0 failed (all fixed, 12 passed)"
        );

        // Seed a failing baseline, then switch worktree branch (`feat_a` -> `feat_b`) -> auto-invalidates!
        let _ = store.observe_and_diff_at(
            "alice",
            &wt_checkout,
            ShellCommandHint::Shell("cargo test"),
            Some(101),
            run2,
            "",
            t0 + Duration::from_secs(10),
        );
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat_b\n").unwrap();
        assert!(
            store
                .observe_and_diff_at(
                    "alice",
                    &wt_checkout,
                    ShellCommandHint::Shell("cargo test"),
                    Some(0),
                    "test result: ok. 12 passed; 0 failed; 0 ignored\n",
                    "",
                    t0 + Duration::from_secs(12),
                )
                .is_none(),
            "branch switch in worktree must invalidate stale test delta baseline"
        );

        // Malicious `HEAD` traversal & UNC `gitdir:` must return `HeadFingerprint::Invalid`.
        fs::write(
            wt_git.join("HEAD"),
            "ref: refs/heads/../../../../etc/passwd\n",
        )
        .unwrap();
        assert_eq!(
            probe_git_head_fingerprint(&wt_checkout),
            HeadFingerprint::Invalid
        );
        fs::write(
            root.join("wt_m2").join(".git"),
            "gitdir: \\\\evil.example.com\\share\\git\n",
        )
        .unwrap();
        assert_eq!(
            probe_git_head_fingerprint(&wt_checkout),
            HeadFingerprint::Invalid
        );
    }

    #[test]
    fn parses_pytest_node_vitest_jest_enforces_32_lru_30m_ttl_and_160b_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        let store = TestDeltaStore::new();
        let t0 = Instant::now();

        // 1. Pytest with ANSI + long CJK test names to verify <= 160 B UTF-8 truncation!
        let mut pytest_fail = String::new();
        for i in 0..10 {
            pytest_fail.push_str(&format!(
                "\x1b[31mFAILED\x1b[0m tests/test_模块_{i}.py::test_非常长的鉴权边界条件验证用例_{i} - AssertionError\n"
            ));
        }
        pytest_fail.push_str("\x1b[31m=== 10 failed, 42 passed in 0.85s ===\x1b[0m\n");
        assert!(
            store
                .observe_and_diff_at(
                    "u1",
                    &dir,
                    ShellCommandHint::Shell("pytest"),
                    Some(1),
                    &pytest_fail,
                    "",
                    t0,
                )
                .is_none()
        );
        let mut pytest_fail2 = String::new();
        for i in 0..8 {
            pytest_fail2.push_str(&format!(
                "FAILED tests/test_模块_{i}.py::test_非常长的鉴权边界条件验证用例_{i} - AssertionError\n"
            ));
        }
        pytest_fail2.push_str("=== 8 failed, 44 passed in 0.72s ===\n");
        let py_hint = store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("pytest"),
                Some(1),
                &pytest_fail2,
                "",
                t0 + Duration::from_secs(10),
            )
            .expect("pytest delta hint");
        assert!(
            py_hint.len() <= MAX_TEST_DELTA_HINT_BYTES,
            "len {} > 160: {py_hint}",
            py_hint.len()
        );
        assert!(py_hint.starts_with("test delta: 10 failed -> 8 failed (2 fixed; remaining: "));
        assert!(py_hint.ends_with(')'));

        // 30-minute TTL expiry resets baseline.
        assert!(
            store
                .observe_and_diff_at(
                    "u1",
                    &dir,
                    ShellCommandHint::Shell("pytest"),
                    Some(0),
                    "=== 52 passed in 0.50s ===\n",
                    "",
                    t0 + TEST_DELTA_TTL + Duration::from_secs(20),
                )
                .is_none(),
            "expired 30m TTL entry must not emit stale delta"
        );

        // 2. Node `--test`, Vitest, and Jest (stderr) parsers.
        let (_, node_parsed) = parse_test_run_tail(
            ShellCommandHint::Shell("node --test"),
            Some(1),
            "✖ token signature mismatch (2.41ms)\nℹ tests 5\nℹ pass 4\nℹ fail 1\n",
            "",
        )
        .expect("node --test");
        assert_eq!((node_parsed.passed, node_parsed.failed), (4, 1));
        assert_eq!(node_parsed.failed_names, vec!["token signature mismatch"]);

        let (_, vitest_parsed) = parse_test_run_tail(
            ShellCommandHint::Shell("vitest run"),
            Some(1),
            " FAIL  src/router.test.ts > Router > rejects bad origin\n Tests  1 failed | 9 passed (10)\n",
            "",
        )
        .expect("vitest");
        assert_eq!((vitest_parsed.passed, vitest_parsed.failed), (9, 1));
        assert_eq!(vitest_parsed.failed_names, vec!["rejects bad origin"]);

        let (_, jest_parsed) = parse_test_run_tail(
            ShellCommandHint::Shell("npx jest"),
            Some(1),
            "",
            "  ● Auth › blocks revoked session\nTests:       1 failed, 7 passed, 8 total\n",
        )
        .expect("jest stderr");
        assert_eq!((jest_parsed.passed, jest_parsed.failed), (7, 1));
        assert_eq!(
            jest_parsed.failed_names,
            vec!["Auth › blocks revoked session"]
        );

        // 3. 32-slot LRU eviction cap.
        let t_base = Instant::now();
        for idx in 0..35 {
            let cmd = format!("cargo test --test suite_{idx}");
            let _ = store.observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell(&cmd),
                Some(101),
                "test c1 ... FAILED\ntest result: FAILED. 0 passed; 1 failed\n",
                "",
                t_base + Duration::from_millis(idx),
            );
        }
        assert_eq!(lock_or_recover(&store.lru).len(), MAX_TEST_DELTA_SLOTS);
    }
}
