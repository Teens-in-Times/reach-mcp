//! Zero-leakage integer-template milestone extractor for live shell progress notifications.
//!
//! Scans tail segments in reverse across `['\n', '\r']`, strips ANSI escape sequences,
//! extracts ONLY parsed `u32`/`u64` numbers, and reconstructs static ASCII templates
//! (`Building X/Y`, `running N tests`, `P passed[, F failed]`, `progress N%`, `idle Ns`).
//! Raw command output substrings, crate names, file paths, and environment values are never copied.

use std::borrow::Cow;

pub(crate) const IDLE_MILESTONE_THRESHOLD_SECS: u64 = 10;

/// Strip ANSI CSI, OSC, and 2-byte escape sequences without regex or heap allocation on plain text.
pub(crate) fn strip_ansi(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\x1b' {
            out.push(ch);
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

fn trim_token_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ':' | ';' | ',' | '.'))
}

fn has_ascii_word_ignore_case(line: &str, word_lower: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok.eq_ignore_ascii_case(word_lower))
}

fn try_extract_building_ratio(line: &str) -> Option<String> {
    if !has_ascii_word_ignore_case(line, "building") {
        return None;
    }
    for raw_tok in line.split_ascii_whitespace() {
        let cleaned = trim_token_punct(raw_tok);
        let Some((lhs, rhs)) = cleaned.split_once('/') else {
            continue;
        };
        if lhs.is_empty()
            || rhs.is_empty()
            || !lhs.bytes().all(|b| b.is_ascii_digit())
            || !rhs.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        if let (Ok(done), Ok(total)) = (lhs.parse::<u32>(), rhs.parse::<u32>())
            && total > 0
            && done <= total
        {
            let has_zero_padded_month = lhs.len() == 2 && lhs.starts_with('0');
            let is_unframed_calendar_year = raw_tok == cleaned
                && rhs.len() == 4
                && lhs.len() <= 2
                && (1970..=2100).contains(&total)
                && done <= 12
                && !line.contains('[');
            if has_zero_padded_month || is_unframed_calendar_year {
                continue;
            }
            return Some(format!("Building {done}/{total}"));
        }
    }
    None
}

fn try_extract_test_results(line: &str) -> Option<String> {
    let mut passed: Option<u32> = None;
    let mut failed: Option<u32> = None;
    let mut prev_num: Option<u32> = None;

    for raw_tok in line.split_ascii_whitespace() {
        let cleaned = trim_token_punct(raw_tok);
        if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_digit()) {
            prev_num = cleaned.parse::<u32>().ok();
            continue;
        }
        if let Some(n) = prev_num {
            if cleaned.eq_ignore_ascii_case("passed") && passed.is_none() {
                passed = Some(n);
            } else if cleaned.eq_ignore_ascii_case("failed") && failed.is_none() {
                failed = Some(n);
            }
        }
        prev_num = None;
    }

    match (passed, failed) {
        (Some(p), Some(f)) if f > 0 => Some(format!("{p} passed, {f} failed")),
        (Some(p), _) => Some(format!("{p} passed")),
        (None, Some(f))
            if f > 0
                && (line.contains("test result:")
                    || line.contains("===")
                    || has_ascii_word_ignore_case(line, "tests")) =>
        {
            Some(format!("0 passed, {f} failed"))
        }
        _ => None,
    }
}

fn try_extract_running_tests(line: &str) -> Option<String> {
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    for win in tokens.windows(3) {
        let w0 = trim_token_punct(win[0]);
        let w1 = trim_token_punct(win[1]);
        let w2 = trim_token_punct(win[2]);
        if w0.eq_ignore_ascii_case("running")
            && !w1.is_empty()
            && w1.bytes().all(|b| b.is_ascii_digit())
            && (w2.eq_ignore_ascii_case("test") || w2.eq_ignore_ascii_case("tests"))
            && let Ok(n) = w1.parse::<u32>()
        {
            return Some(format!("running {n} tests"));
        }
    }
    None
}

fn try_extract_percentage(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut found: Option<u32> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i > 0 && bytes[i - 1].is_ascii_digit() {
            let mut start = i - 1;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            let digit_len = i - start;
            let left_ok =
                start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b'[' | b'(' | b':' | b'=');
            let right_ok = i + 1 == bytes.len()
                || matches!(
                    bytes[i + 1],
                    b' ' | b'\t' | b']' | b')' | b',' | b';' | b'.'
                );
            if (1..=3).contains(&digit_len)
                && left_ok
                && right_ok
                && let Ok(pct) = line[start..i].parse::<u32>()
                && pct <= 100
            {
                found = Some(pct);
            }
        }
        i += 1;
    }
    found.map(|pct| format!("progress {pct}%"))
}

fn extract_from_clean_line(line: &str) -> Option<String> {
    try_extract_building_ratio(line)
        .or_else(|| try_extract_test_results(line))
        .or_else(|| try_extract_running_tests(line))
        .or_else(|| try_extract_percentage(line))
}

/// Scan `raw` backwards across `\n` and `\r` segments (capturing `\r` in-place progress bars)
/// and return the newest zero-PII integer-templated milestone if matched.
pub(crate) fn extract_milestone_from_text(raw: &str) -> Option<String> {
    for seg in raw.rsplit(['\n', '\r']) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clean = strip_ansi(trimmed);
        let line = clean.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(m) = extract_from_clean_line(line) {
            return Some(m);
        }
    }
    None
}

pub(crate) fn format_idle_milestone(idle_secs: u64) -> Option<String> {
    (idle_secs >= IDLE_MILESTONE_THRESHOLD_SECS).then(|| format!("idle {idle_secs}s"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milestone_extracts_cargo_ninja_tests_and_rejects_calendar_dates() {
        assert_eq!(
            extract_milestone_from_text(
                "\r\x1b[1;32m   Building\x1b[0m [====>  ] 42/88: secret-crate"
            ),
            Some("Building 42/88".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("[12/34] Building CXX object foo/bar.cpp.o"),
            Some("Building 12/34".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("building monthly report for 01/2027"),
            None
        );
        assert_eq!(
            extract_milestone_from_text("building summary 12/2026 completed"),
            None
        );
        assert_eq!(
            extract_milestone_from_text("test result: ok. 18 passed; 0 failed; 0 ignored"),
            Some("18 passed".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("test result: FAILED. 14 passed; 2 failed"),
            Some("14 passed, 2 failed".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("Downloading archive... [67%]"),
            Some("progress 67%".to_owned())
        );
        assert_eq!(
            extract_milestone_from_text("running 9 tests\n\x1b]0;unterminated-secret-window-title"),
            Some("running 9 tests".to_owned())
        );
    }
}
