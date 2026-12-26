use crate::util::truncate_chars;

pub(in super::super) const MAX_RECOVERY_SNIPPET_BYTES: usize = 2400;

fn strip_single_line_prefix(line: &str) -> Option<(usize, &str, bool)> {
    let trimmed = line.trim_start();
    // Format A: `>   12 | content` or `    12 | content` (error_context style)
    let after_gt = trimmed.strip_prefix('>').map_or(trimmed, str::trim_start);
    let digits = after_gt.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let num = after_gt[..digits].parse::<usize>().ok()?;
    if num == 0 {
        return None;
    }
    let after_num = &after_gt[digits..];
    if let Some(rest) = after_num.strip_prefix(':') {
        if let Some(body) = rest.strip_prefix(' ') {
            return Some((num, body, false));
        }
        if rest.is_empty() {
            return Some((num, "", false));
        }
        return None;
    }
    if let Some(rest) = after_num.strip_prefix(" |") {
        if let Some(body) = rest.strip_prefix(' ') {
            return Some((num, body, true));
        }
        if rest.is_empty() {
            return Some((num, "", true));
        }
    }
    None
}

/// If every line of `s` carries a strictly consecutive 1-based line-number prefix
/// (`N: ...` or `N | ...`), return `(first_line_number, stripped_text)`.
pub(super) fn strip_consecutive_line_numbers(s: &str) -> Option<(usize, String)> {
    let trailing_eol = if s.ends_with("\r\n") {
        "\r\n"
    } else if s.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let body = s.strip_suffix(trailing_eol).unwrap_or(s);
    if body.is_empty() {
        return None;
    }
    let mut first_num: Option<usize> = None;
    let mut expected: Option<usize> = None;
    let mut stripped_lines: Vec<&str> = Vec::new();
    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let (num, content, _) = strip_single_line_prefix(line)?;
        match first_num {
            None => {
                first_num = Some(num);
                expected = num.checked_add(1);
            }
            Some(_) => {
                if expected != Some(num) {
                    return None;
                }
                expected = num.checked_add(1);
            }
        }
        stripped_lines.push(content);
    }
    let first = first_num?;
    let mut out = stripped_lines.join("\n");
    if !trailing_eol.is_empty() {
        out.push('\n');
    }
    Some((first, out))
}

pub(in super::super) fn has_line_number_prefix(s: &str) -> bool {
    let mut lines = s.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    let Some((n1, first_body, is_pipe)) = strip_single_line_prefix(first) else {
        return false;
    };
    if let Some(second) = lines.next() {
        let Some(expected) = n1.checked_add(1) else {
            return false;
        };
        return strip_single_line_prefix(second).map(|(n2, _, _)| n2) == Some(expected);
    }
    // Single indented `  80: http` is likely YAML/config, not a Read line prefix (unless `>` or ` |`).
    let trimmed = first.trim_start();
    let indented_colon = trimmed.len() != first.len() && !trimmed.starts_with('>') && !is_pipe;
    !indented_colon && !first_body.is_empty()
}

pub(super) struct ClosestSegment {
    pub(super) best_line: usize,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) snippet: String,
}

pub(super) fn push_utf8_bounded(buf: &mut String, s: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(buf.len());
    if s.len() <= remaining {
        buf.push_str(s);
        return;
    }
    let mut cut = remaining;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    buf.push_str(&s[..cut]);
}

fn extract_ascii_tokens<'a>(lines: &[&'a str], min_len: usize, limit: usize) -> Vec<&'a str> {
    let mut out = Vec::new();
    for line in lines {
        for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok.len() >= min_len && !out.contains(&tok) {
                out.push(tok);
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

pub(super) fn find_closest_segment(
    text: &str,
    old_string: &str,
    max_snippet_bytes: usize,
) -> Option<ClosestSegment> {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() {
        return None;
    }
    let needle_lines: Vec<&str> = old_string
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(16)
        .collect();
    if needle_lines.is_empty() {
        return None;
    }
    let first_tokens = extract_ascii_tokens(&needle_lines[..1], 2, 12);
    let all_tokens = extract_ascii_tokens(&needle_lines, 3, 32);
    let window = needle_lines.len().clamp(1, 12);
    let mut best_line = 0usize;
    let mut best_score = 0usize;

    for i in 0..file_lines.len() {
        let mut score = 0usize;
        let end = (i + window).min(file_lines.len());
        let slice = &file_lines[i..end];
        for fl in slice {
            let t = fl.trim();
            if t.is_empty() {
                continue;
            }
            if needle_lines.contains(&t) {
                score += 4;
            } else if needle_lines[0].len() >= 8
                && (t.contains(needle_lines[0]) || needle_lines[0].contains(t))
            {
                score += 2;
            }
        }
        let anchor = file_lines[i].trim();
        if anchor == needle_lines[0] {
            score += 6;
        } else if !first_tokens.is_empty() {
            let hits = first_tokens.iter().filter(|w| anchor.contains(**w)).count();
            if hits > 0 && hits * 2 >= first_tokens.len() {
                score += hits * 2;
            }
        }
        if !all_tokens.is_empty() {
            let tok_hits = all_tokens
                .iter()
                .filter(|tok| slice.iter().any(|fl| fl.contains(**tok)))
                .count();
            if tok_hits >= 2 || (tok_hits == 1 && all_tokens.len() == 1 && all_tokens[0].len() >= 4)
            {
                score += tok_hits;
            }
        }
        if score > best_score {
            best_score = score;
            best_line = i;
        }
    }

    if best_score < 2 {
        return None;
    }

    let needle_line_count = old_string.lines().count().max(1);
    let start = best_line.saturating_sub(3);
    let end = (best_line + needle_line_count + 4).min(file_lines.len());
    let mut snippet = String::new();
    let mut last_line_no = start + 1;
    for (idx, line) in file_lines[start..end].iter().enumerate() {
        let line_no = start + idx + 1;
        let (shown, _) = truncate_chars(line.trim_end_matches('\r'), 160);
        let entry = if snippet.is_empty() {
            format!("{line_no}: {shown}")
        } else {
            format!("\n{line_no}: {shown}")
        };
        if snippet.len().saturating_add(entry.len()) <= max_snippet_bytes {
            snippet.push_str(&entry);
            last_line_no = line_no;
        } else {
            if snippet.is_empty() {
                push_utf8_bounded(&mut snippet, &entry, max_snippet_bytes);
                last_line_no = line_no;
            }
            break;
        }
    }

    Some(ClosestSegment {
        best_line,
        start_line: start + 1,
        end_line: last_line_no,
        snippet,
    })
}

/// Render ±2-line context slices around each 1-based hit line for `AmbiguousMatch` (2..=5 hits),
/// strictly bounded to `max_bytes`.
pub(super) fn format_ambiguous_contexts(
    text: &str,
    hit_lines: &[usize],
    max_bytes: usize,
) -> String {
    let file_lines: Vec<&str> = text.lines().collect();
    if file_lines.is_empty() || hit_lines.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    for &hit in hit_lines {
        if hit == 0 || hit > file_lines.len() {
            continue;
        }
        let center = hit - 1;
        let start = center.saturating_sub(2);
        let end = (center + 3).min(file_lines.len());
        let header = if out.is_empty() {
            format!("Match L{hit}:")
        } else {
            format!("\nMatch L{hit}:")
        };
        if out.len().saturating_add(header.len()) > max_bytes {
            break;
        }
        out.push_str(&header);
        for (offset, line) in file_lines[start..end].iter().enumerate() {
            let line_no = start + offset + 1;
            let (shown, _) = truncate_chars(line.trim_end_matches('\r'), 120);
            let row = format!("\n  {line_no}: {shown}");
            if out.len().saturating_add(row.len()) > max_bytes {
                return out;
            }
            out.push_str(&row);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_line_number_prefix_matches_pipe_and_gt_formats() {
        assert!(has_line_number_prefix("12: foo"));
        assert!(has_line_number_prefix("12 | foo"));
        assert!(has_line_number_prefix("> 12: foo"));
        assert!(has_line_number_prefix(">   12 | foo"));
        assert!(has_line_number_prefix("12 | alpha\n13 | beta"));
        assert!(has_line_number_prefix("> 12: alpha\n13: beta"));
        assert!(has_line_number_prefix("12:\n13: beta"));
        assert!(!has_line_number_prefix("  80: \"a | b\""));
        assert!(!has_line_number_prefix("0: foo"));
        assert!(!has_line_number_prefix("12:"));
        assert!(!has_line_number_prefix("12 | alpha\n14 | beta"));
        assert!(!has_line_number_prefix("plain text"));
    }

    #[test]
    fn strip_consecutive_line_numbers_uses_lf_separator() {
        let res = strip_consecutive_line_numbers("1: alpha\r\n2: beta\r\n");
        assert_eq!(res, Some((1, "alpha\nbeta\n".to_owned())));
        let res2 = strip_consecutive_line_numbers("12 | alpha\n13 | beta");
        assert_eq!(res2, Some((12, "alpha\nbeta".to_owned())));
    }

    #[test]
    fn repeated_usize_max_prefixes_are_not_consecutive() {
        let max = usize::MAX;
        let sample = format!("{max}: alpha\n{max}: beta");
        assert!(strip_consecutive_line_numbers(&sample).is_none());
        assert!(!has_line_number_prefix(&sample));
    }
}
