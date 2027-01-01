//! Section-aware budgeting, failure priority, overflow dedup, and Manifest TOC spill
//! for `=== <key> ===` plain-object outputs.
use std::borrow::Cow;
use std::collections::HashMap;

const MAX_SECTION_KEY_BYTES: usize = 80;
const PASS_FLOOR_BYTES: usize = 128;

pub(super) struct Section<'a> {
    pub(super) name: &'a str,
    pub(super) body: &'a str,
    orig_bytes: usize,
    orig_lines: usize,
}

fn approx_lines(s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        s.bytes().filter(|&b| b == b'\n').count() + usize::from(!s.ends_with('\n'))
    }
}

fn format_compact_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        let kb10 = (bytes as u64 * 10) / 1024;
        format!("{}.{}K", kb10 / 10, kb10 % 10)
    } else {
        let mb10 = (bytes as u64 * 10) / (1024 * 1024);
        format!("{}.{}M", mb10 / 10, mb10 % 10)
    }
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word_boundary_before(s: &str, idx: usize) -> bool {
    idx == 0 || !is_ident_byte(s.as_bytes()[idx - 1])
}

fn has_word_boundary_after(s: &str, idx: usize) -> bool {
    idx >= s.len() || !is_ident_byte(s.as_bytes()[idx])
}

fn parse_leading_i64(s: &str) -> Option<i64> {
    let trimmed = s.trim_start();
    let (sign_end, rest) = trimmed.strip_prefix('-').map_or((0, trimmed), |r| (1, r));
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let after = sign_end + digit_len;
    (digit_len > 0 && has_word_boundary_after(trimmed, after))
        .then(|| trimmed[..after].parse::<i64>().ok())
        .flatten()
}

fn has_json_false_key(lower: &str, key: &str) -> bool {
    let patterns = [
        format!("\"{key}\":"),
        format!("'{key}':"),
        format!("{key}:"),
    ];
    for pat in &patterns {
        let quoted = pat.starts_with('"') || pat.starts_with('\'');
        let mut start = 0usize;
        while let Some(rel) = lower[start..].find(pat.as_str()) {
            let pos = start + rel;
            let after_colon = pos + pat.len();
            if (quoted || has_word_boundary_before(lower, pos))
                && lower[after_colon..]
                    .trim_start()
                    .strip_prefix("false")
                    .is_some_and(|rest| rest.is_empty() || !is_ident_byte(rest.as_bytes()[0]))
            {
                return true;
            }
            start = after_colon;
        }
    }
    false
}

fn has_nonzero_exit_code(lower: &str) -> bool {
    const PATS: &[&str] = &[
        "\"exit_code\":",
        "'exit_code':",
        "exit_code:",
        "\"exitcode\":",
        "exit code:",
        "exit code",
        "\"exit_status\":",
        "'exit_status':",
        "exit_status:",
        "exit status:",
        "exit status",
    ];
    for &pat in PATS {
        let quoted = pat.starts_with('"') || pat.starts_with('\'');
        let mut start = 0usize;
        while let Some(rel) = lower[start..].find(pat) {
            let pos = start + rel;
            let after = pos + pat.len();
            let tail = lower[after..].trim_start();
            let tail = tail.strip_prefix(':').unwrap_or(tail);
            if (quoted || has_word_boundary_before(lower, pos))
                && parse_leading_i64(tail).is_some_and(|c| c != 0)
            {
                return true;
            }
            start = after;
        }
    }
    false
}

fn ends_with_zero_or_negation_en(before: &str) -> bool {
    let b = before.trim_end();
    const NEG: &[&str] = &["no", "zero", "without", "0"];
    !b.is_empty()
        && NEG.iter().any(|&neg| {
            b.strip_suffix(neg)
                .is_some_and(|h| h.is_empty() || !is_ident_byte(h.as_bytes()[h.len() - 1]))
        })
}

fn value_after_label_is_zero_or_none_en(after: &str) -> bool {
    let t = after.trim_start();
    if let Some(n) = parse_leading_i64(t) {
        return n == 0;
    }
    const NONE_WORDS: &[&str] = &["none", "null", "false", "n/a", "ok", "\"\"", "''"];
    NONE_WORDS.iter().any(|&w| {
        t.strip_prefix(w)
            .is_some_and(|r| r.is_empty() || !is_ident_byte(r.as_bytes()[0]))
    })
}

fn has_labeled_count_nonzero(lower: &str, label: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(label) {
        let pos = start + rel;
        let after = pos + label.len();
        if has_word_boundary_before(lower, pos)
            && parse_leading_i64(&lower[after..]).is_some_and(|n| n != 0)
        {
            return true;
        }
        start = after;
    }
    false
}

fn has_leading_nonzero_count_before(lower: &str, keyword: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(keyword) {
        let pos = start + rel;
        let after = pos + keyword.len();
        if has_word_boundary_after(lower, after) {
            let before = lower[..pos].trim_end();
            let digits = before.bytes().rev().take_while(u8::is_ascii_digit).count();
            let num_start = before.len() - digits;
            if digits > 0
                && has_word_boundary_before(before, num_start)
                && before[num_start..].parse::<u64>().is_ok_and(|n| n != 0)
            {
                return true;
            }
        }
        start = after;
    }
    false
}

fn has_english_error(trimmed: &str, lower: &str) -> bool {
    if lower.contains("panicked at") || lower.contains("traceback (most recent call last)") {
        return true;
    }
    let mut p = 0usize;
    while let Some(rel) = trimmed[p..].find("--- FAIL") {
        let after = p + rel + "--- FAIL".len();
        if after == trimmed.len()
            || matches!(trimmed.as_bytes()[after], b' ' | b'\t' | b':' | b'\r')
        {
            return true;
        }
        p = after;
    }
    p = 0;
    while let Some(rel) = trimmed[p..].find("FAILED") {
        let pos = p + rel;
        let after = pos + "FAILED".len();
        if has_word_boundary_before(trimmed, pos)
            && has_word_boundary_after(trimmed, after)
            && !ends_with_zero_or_negation_en(&lower[..pos])
        {
            return true;
        }
        p = after;
    }
    p = 0;
    while let Some(rel) = lower[p..].find("error[") {
        let pos = p + rel;
        if has_word_boundary_before(lower, pos) {
            return true;
        }
        p = pos + "error[".len();
    }
    p = 0;
    while let Some(rel) = lower[p..].find("error:") {
        let pos = p + rel;
        let after = pos + "error:".len();
        if has_word_boundary_before(lower, pos)
            && !ends_with_zero_or_negation_en(&lower[..pos])
            && !value_after_label_is_zero_or_none_en(&lower[after..])
        {
            return true;
        }
        p = after;
    }
    ["errors:", "failed:", "failures:"]
        .iter()
        .any(|l| has_labeled_count_nonzero(lower, l))
        || ["failed", "errors", "error", "failures"]
            .iter()
            .any(|k| has_leading_nonzero_count_before(lower, k))
}

fn value_after_cjk_label_is_zero(after: &str) -> bool {
    let t = after.trim_start();
    if let Some(n) = parse_leading_i64(t) {
        return n == 0;
    }
    const ZERO_WORDS: &[&str] = &["无报错", "无错误", "没有错误", "没有", "无", "なし", "無し"];
    ZERO_WORDS.iter().any(|&w| {
        t.strip_prefix(w).is_some_and(|rest| {
            rest.chars().next().is_none_or(|c| {
                matches!(
                    c,
                    ' ' | '\t' | '。' | '，' | ',' | ';' | '；' | ')' | '）' | '.'
                )
            })
        })
    })
}

fn has_cjk_marker(line: &str, markers: &[&str], negs: &[&str], check_zero_after: bool) -> bool {
    for &marker in markers {
        let mut start = 0usize;
        while let Some(rel) = line[start..].find(marker) {
            let pos = start + rel;
            let after = pos + marker.len();
            let before = line[..pos].trim_end();
            let negated = negs.iter().any(|&neg| before.ends_with(neg));
            if !negated && !(check_zero_after && value_after_cjk_label_is_zero(&line[after..])) {
                return true;
            }
            start = after;
        }
    }
    false
}

fn has_cjk_error(trimmed: &str) -> bool {
    const ZH_ERR_NEG: &[&str] = &["无", "没有", "0个", "0 个", "零个", "零", "未发现", "0"];
    const ZH_FAIL_NEG: &[&str] = &["无", "没有", "0个", "0 个", "零个", "零", "未", "不", "0"];
    const JA_ERR_NEG: &[&str] = &["0件の", "0 件の", "0個の", "0"];
    const JA_FAIL_NEG: &[&str] = &["0件の", "0 件の", "0"];
    has_cjk_marker(trimmed, &["错误:", "错误："], ZH_ERR_NEG, true)
        || has_cjk_marker(trimmed, &["失败:", "失败："], ZH_FAIL_NEG, true)
        || has_cjk_marker(trimmed, &["报错"], ZH_FAIL_NEG, false)
        || has_cjk_marker(trimmed, &["エラー:", "エラー："], JA_ERR_NEG, true)
        || has_cjk_marker(trimmed, &["失敗:", "失敗："], JA_FAIL_NEG, true)
}

/// Detect structured or logged failure signals in a section body with strict zero-count
/// exclusions and English / Chinese / Japanese awareness.
pub(crate) fn section_has_error_signal(body: &str) -> bool {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .any(|trimmed| {
            let lower = trimmed.to_ascii_lowercase();
            has_json_false_key(&lower, "ok")
                || has_nonzero_exit_code(&lower)
                || has_english_error(trimmed, &lower)
                || has_cjk_error(trimmed)
        })
}

fn parse_header_name(line: &str) -> Option<&str> {
    let trimmed = line.strip_suffix('\r').unwrap_or(line);
    let inner = trimmed.strip_prefix("=== ")?.strip_suffix(" ===")?;
    (!inner.is_empty() && inner.len() <= MAX_SECTION_KEY_BYTES && !inner.contains("==="))
        .then_some(inner)
}

/// Parse `=== <key> ===` top-level sections. Requires at least `min_sections` sections, only
/// optional whitespace before the first header, and a blank-line separator (`\n\n` / `\r\n\r\n`)
/// immediately before every subsequent header (matching `04_async.js` section joining).
pub(super) fn parse_sections_with_min(s: &str, min_sections: usize) -> Option<Vec<Section<'_>>> {
    let mut headers: Vec<(&str, usize, usize)> = Vec::new();
    let mut offset = 0usize;
    let mut prev_line_blank = false;
    for raw_line in s.split_inclusive('\n') {
        let line_no_nl = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let line_no_cr = line_no_nl.strip_suffix('\r').unwrap_or(line_no_nl);
        let is_header = if headers.is_empty() || prev_line_blank {
            parse_header_name(line_no_nl)
        } else {
            None
        };
        if let Some(name) = is_header {
            headers.push((name, offset, offset + raw_line.len()));
            prev_line_blank = false;
        } else if headers.is_empty() && !line_no_cr.trim().is_empty() {
            return None;
        } else {
            prev_line_blank = line_no_cr.is_empty();
        }
        offset += raw_line.len();
    }
    if headers.len() < min_sections {
        return None;
    }
    let mut out = Vec::with_capacity(headers.len());
    for (idx, &(name, _hdr_start, body_start)) in headers.iter().enumerate() {
        let raw_end = if idx + 1 < headers.len() {
            headers[idx + 1].1
        } else {
            s.len()
        };
        let mut body = &s[body_start.min(raw_end)..raw_end];
        if idx + 1 < headers.len() {
            body = body
                .strip_suffix("\r\n\r\n")
                .or_else(|| body.strip_suffix("\n\n"))
                .or_else(|| body.strip_suffix("\r\n"))
                .or_else(|| body.strip_suffix('\n'))
                .unwrap_or(body);
        }
        out.push(Section {
            name,
            body,
            orig_bytes: body.len(),
            orig_lines: approx_lines(body),
        });
    }
    Some(out)
}

/// Fair max-min water-fill distributing up to `pool` additional bytes across `indices`,
/// capping each index `i` at `caps[i]`. Returns unspent bytes.
fn water_fill_add(
    indices: &[usize],
    caps: &[usize],
    allocs: &mut [usize],
    mut pool: usize,
) -> usize {
    if indices.is_empty() || pool == 0 {
        return pool;
    }
    let mut settled = vec![false; indices.len()];
    let mut unsettled = indices.len();
    while unsettled > 0 && pool > 0 {
        let fair = pool / unsettled;
        let mut progressed = false;
        for (pos, &idx) in indices.iter().enumerate() {
            if settled[pos] {
                continue;
            }
            let need = caps[idx].saturating_sub(allocs[idx]);
            if need <= fair {
                allocs[idx] = allocs[idx].saturating_add(need);
                pool -= need;
                settled[pos] = true;
                unsettled -= 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    if unsettled > 0 && pool > 0 {
        let share = pool / unsettled;
        let mut rem = pool % unsettled;
        for (pos, &idx) in indices.iter().enumerate() {
            if settled[pos] {
                continue;
            }
            let add = share + usize::from(rem > 0);
            rem = rem.saturating_sub(1);
            let actual = add.min(caps[idx].saturating_sub(allocs[idx]));
            allocs[idx] = allocs[idx].saturating_add(actual);
            pool = pool.saturating_sub(actual);
        }
    }
    pool
}

/// Allocate `body_pool` bytes across sections: fair water-fill when all sections share the
/// same status, or 3-tier failure-priority water-fill when failing and passing sections coexist.
fn allocate_body_budgets(eff_lens: &[usize], has_err: &[bool], body_pool: usize) -> Vec<usize> {
    let n = eff_lens.len();
    let mut body_allocs = vec![0usize; n];
    let err_indices: Vec<usize> = (0..n).filter(|&i| has_err[i] && eff_lens[i] > 0).collect();
    let pass_indices: Vec<usize> = (0..n).filter(|&i| !has_err[i] && eff_lens[i] > 0).collect();
    let mixed = !err_indices.is_empty() && !pass_indices.is_empty();

    if !mixed {
        let all: Vec<usize> = (0..n).filter(|&i| eff_lens[i] > 0).collect();
        let _ = water_fill_add(&all, eff_lens, &mut body_allocs, body_pool);
        return body_allocs;
    }

    // Tier 1: passing-section visibility floor (up to 128 B each, total <= 25% of body_pool).
    let floor_caps: Vec<usize> = eff_lens
        .iter()
        .map(|&len| len.min(PASS_FLOOR_BYTES))
        .collect();
    let floor_pool = body_pool / 4;
    let unused_floor = water_fill_add(&pass_indices, &floor_caps, &mut body_allocs, floor_pool);
    let mut rem_pool = body_pool.saturating_sub(floor_pool - unused_floor);

    // Tier 2: failing sections get priority over the remaining body pool.
    rem_pool = water_fill_add(&err_indices, eff_lens, &mut body_allocs, rem_pool);

    // Tier 3: surplus after all failing sections fit flows back to passing sections.
    if rem_pool > 0 {
        let _ = water_fill_add(&pass_indices, eff_lens, &mut body_allocs, rem_pool);
    }
    body_allocs
}

/// Budget a multi-section (`>= 2` `=== <key> ===` sections) combined text strictly within
/// `max_bytes`, emitting a 1-line Manifest TOC header, folding duplicate passing sections to
/// `[same as <earlier_key>]`, prioritizing failing sections via 3-tier water-filling when mixed,
/// and applying Head+Tail truncation to oversized sections.
pub(crate) fn budget_sections(
    s: &str,
    max_bytes: usize,
    spill_key: Option<&str>,
) -> Option<String> {
    let sections = parse_sections_with_min(s, 2)?;
    let n = sections.len();
    let has_err: Vec<bool> = sections
        .iter()
        .map(|sec| section_has_error_signal(sec.body))
        .collect();

    let mut manifest = format!("[sections ({n}): ");
    for (i, sec) in sections.iter().enumerate() {
        if i > 0 {
            manifest.push_str(", ");
        }
        manifest.push_str(sec.name);
        manifest.push_str(" (");
        manifest.push_str(&format_compact_bytes(sec.orig_bytes));
        manifest.push('/');
        manifest.push_str(&sec.orig_lines.to_string());
        manifest.push('L');
        if has_err[i] {
            manifest.push_str(", err");
        }
        manifest.push(')');
    }
    match spill_key {
        Some(k) => {
            manifest.push_str(" | full in load(\"");
            manifest.push_str(k);
            manifest.push_str("\", {section, grep})]\n");
        }
        None => manifest.push_str(" | budgeted to fit output limit]\n"),
    }

    if manifest.len().saturating_add(32) >= max_bytes {
        return None;
    }
    let remaining = max_bytes - manifest.len();
    let sep_overhead = 2 * (n - 1);
    let header_lens: Vec<usize> = sections
        .iter()
        .map(|sec| 4 + sec.name.len() + 5) // "=== " + name + " ===\n"
        .collect();
    let min_headers: usize = header_lens.iter().sum::<usize>() + sep_overhead;
    if remaining <= min_headers {
        return None;
    }

    // Overflow batch deduplication for identical passing sections (failing sections stay intact).
    let mut first_pass_by_body: HashMap<&str, &str> = HashMap::new();
    let mut effective_bodies: Vec<Cow<'_, str>> = Vec::with_capacity(n);
    let mut is_dedup: Vec<bool> = Vec::with_capacity(n);
    for (i, sec) in sections.iter().enumerate() {
        if has_err[i] {
            effective_bodies.push(Cow::Borrowed(sec.body));
            is_dedup.push(false);
            continue;
        }
        if let Some(&first_name) = first_pass_by_body.get(sec.body) {
            let placeholder = format!("[same as {first_name}]");
            if sec.body.len() > placeholder.len() {
                effective_bodies.push(Cow::Owned(placeholder));
                is_dedup.push(true);
            } else {
                effective_bodies.push(Cow::Borrowed(sec.body));
                is_dedup.push(false);
            }
        } else {
            first_pass_by_body.insert(sec.body, sec.name);
            effective_bodies.push(Cow::Borrowed(sec.body));
            is_dedup.push(false);
        }
    }

    let eff_lens: Vec<usize> = effective_bodies.iter().map(|b| b.len()).collect();
    let body_pool = remaining - min_headers;
    let body_allocs = allocate_body_budgets(&eff_lens, &has_err, body_pool);

    let mut out = String::with_capacity(max_bytes);
    out.push_str(&manifest);
    for (i, sec) in sections.iter().enumerate() {
        if i > 0 {
            out.push_str("\n\n");
        }
        out.push_str("=== ");
        out.push_str(sec.name);
        out.push_str(" ===\n");
        let eff = effective_bodies[i].as_ref();
        if body_allocs[i] >= eff.len() {
            let needs_close = (eff.contains("```") || eff.contains("~~~")) && {
                let mut ft = super::wire_fence::FenceTracker::new();
                ft.feed_str(eff);
                ft.is_open()
            };
            if needs_close {
                out.push_str(&super::digest::close_and_trim_fence_bounded(
                    eff,
                    body_allocs[i],
                ));
            } else {
                out.push_str(eff);
            }
        } else {
            let src = if is_dedup[i] { sec.body } else { eff };
            out.push_str(&super::digest::render_spilled_section(
                src,
                body_allocs[i],
                spill_key,
                sec.name,
            ));
        }
    }
    if out.len() > max_bytes {
        out = super::wire_fence::trim_utf8_fence_safe_to_bytes(&out, max_bytes);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_mode::output::{SpillQueryOpts, query_stored_raw};

    #[test]
    fn keeps_short_sections_intact_and_truncates_oversized_with_manifest() {
        let small_a = "line1\nline2\n";
        let huge_b = (0..200)
            .map(|i| format!("row_{i:04}: payload_data_here"))
            .collect::<Vec<_>>()
            .join("\n");
        let small_c = "ok: true";
        let combined = format!(
            "=== smallA ===\n{small_a}\n\n=== hugeB ===\n{huge_b}\n\n=== smallC ===\n{small_c}"
        );
        let out = budget_sections(&combined, 700, Some("_out_1")).expect("sectioned");
        assert!(out.len() <= 700, "len={}", out.len());
        assert!(out.starts_with("[sections (3): smallA ("));
        assert!(out.contains("hugeB ("));
        assert!(out.contains("smallC ("));
        assert!(out.contains("load(\"_out_1\", {section, grep})"));
        assert!(out.contains("=== smallA ===\nline1\nline2"));
        assert!(out.contains("=== smallC ===\nok: true"));
        assert!(out.contains("=== hugeB ===\n"));
        assert!(out.contains("row_0000:"));
        assert!(out.contains("row_0199:"));
    }

    #[test]
    fn non_sectioned_or_single_section_returns_none() {
        assert!(budget_sections("plain text without sections", 100, None).is_none());
        assert!(budget_sections("=== onlyOne ===\nhello world", 100, None).is_none());
        assert!(
            budget_sections("preamble text\n=== a ===\n1\n\n=== b ===\n2", 100, None).is_none()
        );
    }

    #[test]
    fn error_signal_detection_handles_zero_counts_and_multilingual_signals() {
        let negatives = [
            "",
            "ok: true",
            "\"ok\": true",
            "all checks passed",
            "0 errors",
            "0 errors; 0 failed",
            "0 failed",
            "0 failures",
            "Errors: 0",
            "errors: 0",
            "failed: 0",
            "0个错误",
            "0 个错误",
            "无错误",
            "没有错误",
            "无报错",
            "0件のエラー",
            "エラーなし",
            "exit code 0",
            "exit_code: 0",
            "\"exit_code\": 0",
            "exit status 0",
            "no error: continuing",
            "error: none",
            "error: 0",
            "book: false",
            "look: false",
            "0 FAILED",
        ];
        for sample in negatives {
            assert!(
                !section_has_error_signal(sample),
                "false positive on {sample:?}"
            );
        }

        let positives = [
            "0 errors, 2 failed",
            "0 errors\npanicked at src/main.rs:10",
            "{\"ok\": false, \"step\": \"build\"}",
            "{\"ok\":false}",
            "ok: false",
            "exit_code: 1",
            "\"exit_code\": 2",
            "exit code 1",
            "exit status 101",
            "error: cannot find value",
            "error[E0382]: borrow of moved value",
            "test my_test ... FAILED",
            "FAILED",
            "panicked at 'boom'",
            "Traceback (most recent call last):",
            "--- FAIL: TestFoo (0.01s)",
            "errors: 2",
            "failed: 1",
            "错误: 文件不存在",
            "错误：连接超时",
            "失败: 构建中止",
            "失败：单元测试未通过",
            "编译报错，请检查",
            "エラー: 接続が拒否されました",
            "エラー：タイムアウト",
            "失敗: テストが落ちました",
            "失敗：ビルドエラー",
        ];
        for sample in positives {
            assert!(
                section_has_error_signal(sample),
                "missed error signal on {sample:?}"
            );
        }
    }

    #[test]
    fn failure_priority_water_fill_preserves_stack_and_floors_passing_sections() {
        let mut parts = Vec::new();
        for i in 0..9 {
            let log = format!(
                "PASS_HEAD_{i:02}\n{}",
                (0..80)
                    .map(|j| format!("ok_step_{i:02}_row_{j:03}_log_payload_data"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            assert!(log.len() >= 2000, "pass len={}", log.len());
            parts.push(format!("=== pass_{i:02} ===\n{log}"));
        }
        let stack = format!(
            "error[E0502]: cannot borrow as mutable\n{}\nTAIL_ROOT_CAUSE_MARKER",
            (0..95)
                .map(|j| format!("  frame_{j:03}: reach_core::handler::run at src/lib.rs:{j}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(stack.len() >= 4000, "stack len={}", stack.len());
        parts.push(format!("=== fail_step ===\n{stack}"));
        let combined = parts.join("\n\n");

        let out = budget_sections(&combined, 5000, Some("_out_9")).expect("sectioned");
        assert!(out.len() <= 5000, "len={}", out.len());
        assert!(out.contains("fail_step ("));
        assert!(out.contains(", err)"));
        assert!(out.contains("error[E0502]: cannot borrow as mutable"));
        assert!(out.contains("TAIL_ROOT_CAUSE_MARKER"));

        let parsed = parse_sections_with_min(&out[out.find("=== ").expect("first header")..], 10)
            .expect("all 10 sections present");
        assert_eq!(parsed.len(), 10);
        let fail_sec = parsed.iter().find(|s| s.name == "fail_step").expect("fail");
        assert!(
            fail_sec
                .body
                .contains("error[E0502]: cannot borrow as mutable")
                && fail_sec.body.contains("TAIL_ROOT_CAUSE_MARKER"),
            "fail section lost error or tail marker: {}",
            fail_sec.body
        );
        // Either head+tail preserved >= 3000 B or 7-class BuildLog digest distilled it cleanly.
        assert!(
            fail_sec.body.len() >= 3000 || fail_sec.body.contains("[digest: build_log"),
            "fail section neither retained budget nor distilled: len={} body={:?}",
            fail_sec.body.len(),
            fail_sec.body
        );
        for i in 0..9 {
            let name = format!("pass_{i:02}");
            let sec = parsed.iter().find(|s| s.name == name).expect("pass sec");
            assert!(
                sec.body.len() >= 100,
                "{name} lost floor: len={} body={:?}",
                sec.body.len(),
                sec.body
            );
        }
    }

    #[test]
    fn overflow_dedup_folds_duplicate_passing_sections_and_preserves_spill() {
        let dup_body = "status: ok\n".to_string() + &"identical passing output line\n".repeat(30);
        let huge = (0..120)
            .map(|i| format!("unique_row_{i:04}: payload_content_here"))
            .collect::<Vec<_>>()
            .join("\n");
        let combined = format!(
            "=== first ===\n{dup_body}\n\n=== second ===\n{dup_body}\n\n=== huge ===\n{huge}"
        );
        let out = budget_sections(&combined, 1200, Some("_out_2")).expect("sectioned");
        assert!(out.len() <= 1200, "len={}", out.len());
        assert!(out.contains("=== second ===\n[same as first]"), "{out}");

        // Spill still stores pre-dedup `combined`, so querying `second` returns full body.
        let queried = query_stored_raw(
            &serde_json::to_string(&combined).expect("json"),
            &SpillQueryOpts {
                section: Some("second".to_owned()),
                limit: Some(200),
                ..SpillQueryOpts::default()
            },
        )
        .expect("query second section");
        assert!(queried.contains("identical passing output line"));
        assert!(!queried.contains("[same as first]"));
    }

    #[test]
    fn cjk_zero_value_punctuation_and_negation_phrases() {
        let negatives = [
            "错误: 无。",
            "错误: 无报错",
            "错误: 没有",
            "失败: 无。",
            "エラー: なし。",
            "失敗: 無し。",
        ];
        for sample in negatives {
            assert!(
                !section_has_error_signal(sample),
                "false positive on {sample:?}"
            );
        }

        let positives = ["错误: 无效参数", "エラー: なしでは動かない"];
        for sample in positives {
            assert!(
                section_has_error_signal(sample),
                "missed error signal on {sample:?}"
            );
        }
    }

    #[test]
    fn nonzero_exit_code_single_quote_and_exit_status() {
        let negatives = [
            "exit_status: 0",
            "\"exit_status\": 0",
            "'exit_code': 0",
            "'exit_status': 0",
        ];
        for sample in negatives {
            assert!(
                !section_has_error_signal(sample),
                "false positive on {sample:?}"
            );
        }

        let positives = [
            "exit_status: 1",
            "\"exit_status\": 2",
            "'exit_code': -1",
            "'exit_status': 3",
        ];
        for sample in positives {
            assert!(
                section_has_error_signal(sample),
                "missed error signal on {sample:?}"
            );
        }
    }

    #[test]
    fn extreme_tight_budget_does_not_truncate_dedup_placeholder() {
        let dup_body = "status: ok\n".to_string() + &"identical passing output line\n".repeat(12);
        let combined = format!("=== first ===\n{dup_body}\n\n=== second ===\n{dup_body}");
        let mut saw_some = false;
        for max_bytes in 100..200 {
            let Some(out) = budget_sections(&combined, max_bytes, Some("_out_t")) else {
                continue;
            };
            saw_some = true;
            assert!(out.len() <= max_bytes, "max={max_bytes} len={}", out.len());
            let mut rest = out.as_str();
            while let Some(pos) = rest.find("[same as ") {
                let after = &rest[pos..];
                let end = after.find(']').unwrap_or_else(|| {
                    panic!("unclosed dedup placeholder at max_bytes={max_bytes}: {out:?}")
                });
                assert_eq!(&after[..=end], "[same as first]");
                rest = &after[end + 1..];
            }
        }
        assert!(saw_some, "expected at least one tight budget to succeed");
    }

    #[test]
    fn oversized_json_and_build_log_sections_auto_distill_and_support_section_jq() {
        let items: Vec<serde_json::Value> = (0..120)
            .map(|i| {
                serde_json::json!({
                    "id": i,
                    "name": format!("service_{i:03}"),
                    "status": if i == 42 { "degraded" } else { "healthy" },
                    "payload": "x".repeat(40)
                })
            })
            .collect();
        let big_json = serde_json::to_string_pretty(&serde_json::json!({
            "cluster": "tokyo",
            "items": items
        }))
        .expect("json");
        let big_log = format!(
            "{}\nerror[E0382]: borrow of moved value: `req`\n  --> src/main.rs:42:9\n   |\n42 |     use_req(req);\n   |             ^^^ value used here after move\n{}\nerror: aborting due to 1 previous error",
            (0..60)
                .map(|i| format!("   Compiling dep_{i:03} v0.1.0"))
                .collect::<Vec<_>>()
                .join("\n"),
            (0..40)
                .map(|i| format!("warning: unused variable `v_{i}`"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let combined = format!(
            "=== ok ===\nsummary: ready\n\n=== apiJson ===\n{big_json}\n\n=== buildLog ===\n{big_log}"
        );

        let out = budget_sections(&combined, 4800, Some("_out_5")).expect("sectioned");
        assert!(out.len() <= 4800, "len={}", out.len());
        assert!(out.contains("[digest: json"), "expected json digest: {out}");
        assert!(
            out.contains("load(\"_out_5\", {section: \"apiJson\", jq})"),
            "expected section+jq hint: {out}"
        );
        assert!(
            out.contains("error[E0382]"),
            "expected buildLog error preserved: {out}"
        );

        // Tighter budget where buildLog is also oversized must distill buildLog via 7-class digest.
        let tight = budget_sections(&combined, 2400, Some("_out_5")).expect("tight sectioned");
        assert!(tight.len() <= 2400, "len={}", tight.len());
        assert!(
            tight.contains("[digest: build_log") && tight.contains("error[E0382]"),
            "expected build_log digest with error: {tight}"
        );

        // Verify `load("_out_5", { section: "apiJson", jq: ".items[42].status" })` works end-to-end.
        let extracted = query_stored_raw(
            &serde_json::to_string(&combined).expect("json str"),
            &SpillQueryOpts {
                section: Some("apiJson".to_owned()),
                jq: Some(".items[42].status".to_owned()),
                ..SpillQueryOpts::default()
            },
        )
        .expect("section+jq query");
        assert_eq!(extracted.trim(), "degraded");
    }

    #[test]
    fn tight_fenced_passing_sections_never_leak_open_fence_into_failing_section() {
        let mut parts = Vec::new();
        for i in 0..10 {
            let body = format!(
                "```rust\nfn pass_{i}() {{\n{}\n}}\n```",
                "    let v = 42;\n".repeat(12)
            );
            parts.push(format!("=== pass_{i} ===\n{body}"));
        }
        parts.push(
            "=== fail_step ===\nerror[E0425]: cannot find value `missing_ident` in this scope\n  --> src/lib.rs:9:5"
                .to_owned(),
        );
        let combined = parts.join("\n\n");
        // Tight budget forces each passing section's allocation below `truncate_head_tail`'s
        // omission-marker threshold (~40 B) while keeping `fail_step` intact.
        let out = budget_sections(&combined, 1100, Some("_out_9")).expect("sectioned");
        assert!(out.len() <= 1100, "len={}", out.len());

        let mut ft = super::super::wire_fence::FenceTracker::new();
        let mut fail_header_seen_outside_fence = false;
        for line in out.split('\n') {
            if line == "=== fail_step ===" {
                assert!(
                    !ft.is_open(),
                    "=== fail_step === was swallowed inside an unclosed fence:\n{out}"
                );
                fail_header_seen_outside_fence = true;
            }
            ft.feed_line(line);
        }
        assert!(fail_header_seen_outside_fence, "missing fail_step:\n{out}");
        assert!(!ft.is_open(), "unclosed fence at end of output:\n{out}");
        assert!(out.contains("error[E0425]"), "{out}");
    }

    #[test]
    fn ndjson_section_digest_emits_query_hint_instead_of_broken_jq_hint() {
        let ndjson = (0..120)
            .map(|i| format!(r#"{{"ts":{i},"level":"info","msg":"event_payload_{i:04}"}}"#))
            .collect::<Vec<_>>()
            .join("\n");
        let combined = format!("=== ok ===\nready\n\n=== events ===\n{ndjson}");
        let out = budget_sections(&combined, 1200, Some("_out_7")).expect("sectioned");
        assert!(out.len() <= 1200, "len={}", out.len());
        assert!(
            out.contains("load(\"_out_7\", {section: \"events\", query})"),
            "NDJSON section must suggest query (not jq): {out}"
        );
        assert!(
            !out.contains("{section: \"events\", jq}"),
            "NDJSON section must not emit broken jq hint: {out}"
        );
    }
}
