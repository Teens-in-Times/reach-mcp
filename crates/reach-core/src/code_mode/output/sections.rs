//! Section-aware fair budgeting and Manifest TOC spill for `=== <key> ===` plain-object outputs.
use super::{floor_char_boundary, render::truncate_head_tail};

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

const MAX_SECTION_KEY_BYTES: usize = 80;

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

/// Budget a multi-section (`>= 2` `=== <key> ===` sections) combined text strictly within
/// `max_bytes`, emitting a 1-line Manifest TOC header so no middle key is ever silently dropped,
/// keeping short sections intact within their fair share, and splitting surplus proportionally
/// across oversized sections with newline-snapped Head+Tail truncation.
pub(super) fn budget_sections(
    s: &str,
    max_bytes: usize,
    spill_key: Option<&str>,
) -> Option<String> {
    let sections = parse_sections_with_min(s, 2)?;
    let n = sections.len();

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
        manifest.push_str("L)");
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
    let full_lens: Vec<usize> = sections
        .iter()
        .enumerate()
        .map(|(i, sec)| header_lens[i] + sec.body.len())
        .collect();
    let min_headers: usize = header_lens.iter().sum::<usize>() + sep_overhead;
    if remaining <= min_headers {
        return None;
    }

    let mut allocs = vec![0usize; n];
    let mut settled = vec![false; n];
    let mut budget_left = remaining - sep_overhead;
    let mut unsettled_count = n;

    while unsettled_count > 0 {
        let fair = budget_left / unsettled_count;
        let mut progressed = false;
        for i in 0..n {
            if !settled[i] && full_lens[i] <= fair {
                allocs[i] = full_lens[i];
                settled[i] = true;
                budget_left -= full_lens[i];
                unsettled_count -= 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    if unsettled_count > 0 {
        let unsettled_headers: usize = (0..n)
            .filter(|&i| !settled[i])
            .map(|i| header_lens[i])
            .sum();
        let body_pool = budget_left.saturating_sub(unsettled_headers);
        let total_unsettled_body: u128 = (0..n)
            .filter(|&i| !settled[i])
            .map(|i| sections[i].body.len() as u128)
            .sum();
        let mut distributed = 0usize;
        for i in 0..n {
            if settled[i] {
                continue;
            }
            let body_share = (body_pool as u128 * sections[i].body.len() as u128)
                .checked_div(total_unsettled_body)
                .map(|v| v as usize)
                .unwrap_or_else(|| body_pool.checked_div(unsettled_count).unwrap_or(0));
            let capped = body_share.min(sections[i].body.len());
            allocs[i] = header_lens[i] + capped;
            distributed += capped;
        }
        let mut rem = body_pool.saturating_sub(distributed);
        if rem > 0 {
            for i in 0..n {
                if rem == 0 {
                    break;
                }
                if !settled[i] && allocs[i] < full_lens[i] {
                    let add = rem.min(full_lens[i] - allocs[i]);
                    allocs[i] += add;
                    rem -= add;
                }
            }
        }
    }

    let mut out = String::with_capacity(max_bytes);
    out.push_str(&manifest);
    for (i, sec) in sections.iter().enumerate() {
        if i > 0 {
            out.push_str("\n\n");
        }
        out.push_str("=== ");
        out.push_str(sec.name);
        out.push_str(" ===\n");
        if allocs[i] >= full_lens[i] {
            out.push_str(sec.body);
        } else {
            let body_budget = allocs[i].saturating_sub(header_lens[i]);
            out.push_str(&truncate_head_tail(sec.body, body_budget, None));
        }
    }
    if out.len() > max_bytes {
        let end = floor_char_boundary(&out, max_bytes);
        out.truncate(end);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
