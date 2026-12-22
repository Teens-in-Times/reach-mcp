use crate::util::truncate_chars;

pub(in super::super) const MAX_RECOVERY_SNIPPET_BYTES: usize = 1500;

fn parse_line_number_prefix(
    line: &str,
    allow_indent: bool,
    allow_empty_after_colon: bool,
) -> Option<usize> {
    let s = if allow_indent {
        line.trim_start()
    } else {
        line
    };
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let rest = s[digits..].strip_prefix(':')?;
    if !(rest.starts_with(' ') || (allow_empty_after_colon && rest.is_empty())) {
        return None;
    }
    s[..digits].parse::<usize>().ok()
}

pub(in super::super) fn has_line_number_prefix(s: &str) -> bool {
    let mut lines = s.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    if let Some(n1) = parse_line_number_prefix(first, false, false) {
        if let Some(second) = lines.next() {
            return parse_line_number_prefix(second, false, true) == Some(n1.saturating_add(1));
        }
        return true;
    }
    if let Some(n1) = parse_line_number_prefix(first, true, false)
        && let Some(second) = lines.next()
    {
        return parse_line_number_prefix(second, true, true) == Some(n1.saturating_add(1));
    }
    false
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

    let start = best_line.saturating_sub(4);
    let end = (best_line + 7).min(file_lines.len());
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
