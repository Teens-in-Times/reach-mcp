// Multi-tier descending hunk matching (exact -> trim_end -> Unicode punctuation)
// follows the approach in openai/codex (Apache-2.0).
use super::{Line, unified::parse_hunk_old_start};
use crate::error::{Code, Failure, Result};
use std::collections::VecDeque;

fn indent_width(s: &str) -> usize {
    let mut width = 0usize;
    for b in s.bytes() {
        match b {
            b' ' => width += 1,
            b'\t' => width += 4,
            _ => break,
        }
    }
    width
}

fn is_closing_delimiter_line(trimmed: &str) -> bool {
    trimmed.starts_with('}')
        || trimmed.starts_with(')')
        || trimmed.starts_with(']')
        || trimmed == "end"
        || trimmed == "endif"
}

fn markdown_heading_level(trimmed_start: &str) -> Option<usize> {
    let level = trimmed_start.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    match trimmed_start.as_bytes().get(level) {
        None | Some(b' ' | b'\t') => Some(level),
        _ => None,
    }
}

pub(super) fn anchor_block_end(content: &[Line<'_>], anchor_pos: usize) -> usize {
    let anchor_body = content[anchor_pos].body;
    let anchor_trim = anchor_body.trim_start();
    if let Some(level) = markdown_heading_level(anchor_trim) {
        for (pos, line) in content.iter().enumerate().skip(anchor_pos + 1) {
            let t = line.body.trim_start();
            if let Some(next_level) = markdown_heading_level(t)
                && next_level <= level
            {
                return pos;
            }
        }
        return content.len();
    }
    if anchor_trim.starts_with('[') && anchor_trim.trim_end().ends_with(']') {
        for (pos, line) in content.iter().enumerate().skip(anchor_pos + 1) {
            let t = line.body.trim();
            if t.starts_with('[') && t.ends_with(']') {
                return pos;
            }
        }
        return content.len();
    }
    let anchor_indent = indent_width(anchor_body);
    let mut saw_indented = false;
    let mut saw_close = false;
    for (pos, line) in content.iter().enumerate().skip(anchor_pos + 1) {
        let t = line.body.trim();
        if t.is_empty() {
            continue;
        }
        let ind = indent_width(line.body);
        if ind > anchor_indent {
            saw_indented = true;
        } else if is_closing_delimiter_line(t) {
            if ind < anchor_indent {
                return pos;
            }
            saw_close = true;
        } else if saw_indented || saw_close || ind < anchor_indent {
            return pos;
        }
    }
    content.len()
}

pub(super) fn extract_anchor(header: &str) -> &str {
    let rest = header.strip_prefix("@@").unwrap_or("").trim();
    if rest.is_empty() {
        return "";
    }
    // Tolerate standard unified-diff hunk headers like `@@ -10,5 +10,6 @@ fn foo()`
    if rest.starts_with('-')
        && let Some((_, tail)) = rest.split_once("@@")
    {
        return tail.trim();
    }
    rest
}

pub(super) struct NewLine<'a> {
    pub(super) body: &'a str,
    pub(super) ending_source: Option<usize>,
    pub(super) context_source: Option<usize>,
}

pub(super) struct UpdateHunk<'a> {
    pub(super) anchor: &'a str,
    pub(super) old_start: Option<usize>,
    pub(super) old: Vec<&'a str>,
    pub(super) new: Vec<NewLine<'a>>,
    pub(super) eof: bool,
    pub(super) old_no_newline: bool,
    pub(super) new_no_newline: bool,
}

pub(super) fn parse_update_hunk<'a>(patch: &[&'a str], i: &mut usize) -> Result<UpdateHunk<'a>> {
    let hunk_header = patch[*i];
    let anchor = extract_anchor(hunk_header);
    let old_start = parse_hunk_old_start(hunk_header);
    *i += 1;
    let mut old: Vec<&'a str> = Vec::new();
    let mut new: Vec<NewLine<'a>> = Vec::new();
    let mut removed = VecDeque::new();
    let mut last_prefix: Option<&str> = None;
    let mut old_no_newline = false;
    let mut new_no_newline = false;
    while *i + 1 < patch.len() && !patch[*i].starts_with("@@") && !patch[*i].starts_with("*** ") {
        let line = patch[*i];
        *i += 1;
        if line.starts_with("\\ No newline") {
            match last_prefix {
                Some("-") => old_no_newline = true,
                Some("+") => new_no_newline = true,
                Some(" ") => {
                    old_no_newline = true;
                    new_no_newline = true;
                }
                _ => {
                    return Err(Failure::invalid(
                        "Unexpected `\\ No newline` marker without preceding hunk line",
                    ));
                }
            }
            continue;
        }
        let (prefix, text) = line
            .split_at_checked(1)
            .ok_or_else(|| Failure::invalid("Patch lines require a prefix"))?;
        match prefix {
            " " => {
                removed.clear();
                let idx = old.len();
                new.push(NewLine {
                    body: text,
                    ending_source: Some(idx),
                    context_source: Some(idx),
                });
                old.push(text);
                last_prefix = Some(" ");
            }
            "-" => {
                removed.push_back(old.len());
                old.push(text);
                last_prefix = Some("-");
            }
            "+" => {
                new.push(NewLine {
                    body: text,
                    ending_source: removed.pop_front().or_else(|| old.len().checked_sub(1)),
                    context_source: None,
                });
                last_prefix = Some("+");
            }
            _ => return Err(Failure::invalid("Hunk lines require space, + or -")),
        }
    }
    let eof = patch.get(*i) == Some(&"*** End of File");
    if eof {
        *i += 1;
    }
    if old.is_empty() && !eof {
        return Err(Failure::invalid(
            "Update requires nonempty context; use Write to replace an empty file",
        ));
    }
    Ok(UpdateHunk {
        anchor,
        old_start,
        old,
        new,
        eof,
        old_no_newline,
        new_no_newline,
    })
}

#[derive(Clone, Copy)]
enum MatchTier {
    Exact,
    TrimEnd,
    UnicodePunct,
}

fn normalize_unicode_punct(s: &str) -> String {
    s.trim_end_matches([' ', '\t'])
        .chars()
        .map(|c| match c {
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{2018}'..='\u{201B}' => '\'',
            '\u{201C}'..='\u{201F}' => '"',
            '\u{00A0}' | '\u{2002}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => ' ',
            _ => c,
        })
        .collect()
}

fn lines_match(file_line: &str, hunk_line: &str, tier: MatchTier) -> bool {
    match tier {
        MatchTier::Exact => file_line == hunk_line,
        MatchTier::TrimEnd => {
            file_line.trim_end_matches([' ', '\t']) == hunk_line.trim_end_matches([' ', '\t'])
        }
        MatchTier::UnicodePunct => {
            normalize_unicode_punct(file_line) == normalize_unicode_punct(hunk_line)
        }
    }
}

fn search_with_tier(
    content: &[Line<'_>],
    cursor: usize,
    hunk: &UpdateHunk<'_>,
    anchor_pos: Option<usize>,
    expected_pos: Option<usize>,
    tier: MatchTier,
) -> Vec<usize> {
    let find_in = |start: usize, end: usize, eof_end: usize| -> Vec<usize> {
        content
            .windows(hunk.old.len())
            .enumerate()
            .filter(|(pos, w)| {
                *pos >= start
                    && pos + hunk.old.len() <= end
                    && w.iter()
                        .zip(hunk.old.iter())
                        .all(|(l, h)| lines_match(l.body, h, tier))
                    && ((!hunk.eof && !hunk.old_no_newline) || pos + hunk.old.len() == eof_end)
            })
            .map(|(p, _)| p)
            .collect()
    };
    let search_bounds = |start: usize, end: usize| -> Vec<usize> {
        let direct = find_in(start, end, content.len());
        if !direct.is_empty() {
            return direct;
        }
        // Fallback when EOF hunk omits a trailing empty line sentinel present at EOF.
        if hunk.eof
            && !hunk.old_no_newline
            && content.last().is_some_and(|l| l.body.is_empty())
            && hunk.old.last().is_some_and(|l| !l.is_empty())
        {
            let sentinel_end = content.len() - 1;
            if sentinel_end >= hunk.old.len() {
                return find_in(start, end.min(sentinel_end), sentinel_end);
            }
        }
        Vec::new()
    };
    let scope_by_anchor = |ap: usize, fallback_all: Option<Vec<usize>>| -> Vec<usize> {
        let scope_end = anchor_block_end(content, ap);
        let scoped = search_bounds(ap, scope_end);
        if !scoped.is_empty() {
            return scoped;
        }
        let from_anchor = search_bounds(ap, content.len());
        if !from_anchor.is_empty() {
            return from_anchor;
        }
        if let Some(all) = fallback_all {
            all
        } else if ap > cursor {
            search_bounds(cursor, content.len())
        } else {
            Vec::new()
        }
    };
    if let Some(exp) = expected_pos {
        let all = search_bounds(cursor, content.len());
        if all.len() == 1 {
            all
        } else if all.len() > 1 && all.contains(&exp) {
            vec![exp]
        } else if let Some(ap) = anchor_pos {
            scope_by_anchor(ap, Some(all))
        } else {
            all
        }
    } else if let Some(ap) = anchor_pos {
        scope_by_anchor(ap, None)
    } else {
        search_bounds(cursor, content.len())
    }
}

pub(super) fn locate_hunk_match(
    content: &[Line<'_>],
    cursor: usize,
    hunk: &UpdateHunk<'_>,
    expected_pos: Option<usize>,
    name: &str,
) -> Result<usize> {
    if hunk.old.is_empty() {
        if hunk.eof {
            return Ok(content.len());
        }
        return Err(Failure::conflict(format!(
            "Patch context missing in {name}"
        )));
    }
    let anchor_pos = if !hunk.anchor.is_empty() {
        let exact: Vec<usize> = (cursor..content.len())
            .filter(|&pos| content[pos].body.trim() == hunk.anchor)
            .collect();
        let anchors = if !exact.is_empty() {
            exact
        } else {
            (cursor..content.len())
                .filter(|&pos| content[pos].body.contains(hunk.anchor))
                .collect()
        };
        (anchors.len() == 1).then(|| anchors[0])
    } else {
        None
    };
    for tier in [
        MatchTier::Exact,
        MatchTier::TrimEnd,
        MatchTier::UnicodePunct,
    ] {
        let found = search_with_tier(content, cursor, hunk, anchor_pos, expected_pos, tier);
        if found.len() > 1 {
            return Err(Failure::new(
                Code::AmbiguousMatch,
                format!("Patch context matches {} times in {name}", found.len()),
                "Read again and provide unique context or an explicit End of File marker.",
            ));
        }
        if let [pos] = found.as_slice() {
            return Ok(*pos);
        }
    }
    Err(Failure::conflict(format!(
        "Patch context missing in {name}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_lines(items: &[&str]) -> Vec<Line<'static>> {
        items
            .iter()
            .map(|&body| Line {
                body: Box::leak(body.to_owned().into_boxed_str()),
                ending: "\n",
            })
            .collect()
    }

    fn mk_hunk<'a>(old: Vec<&'a str>, eof: bool) -> UpdateHunk<'a> {
        UpdateHunk {
            anchor: "",
            old_start: None,
            old,
            new: vec![],
            eof,
            old_no_newline: false,
            new_no_newline: false,
        }
    }

    #[test]
    fn python_leading_indent_mismatch_is_rejected() {
        let content = mk_lines(&["def f():", "    return 1"]);
        let hunk = mk_hunk(vec!["  return 1"], false);
        let err = locate_hunk_match(&content, 0, &hunk, None, "a.py").unwrap_err();
        assert_eq!(err.code, Code::Conflict);
    }

    #[test]
    fn trailing_whitespace_matches_tier_2() {
        let content = mk_lines(&["def f():  \t", "    return 1 \t"]);
        let hunk = mk_hunk(vec!["def f():", "    return 1"], false);
        assert_eq!(
            locate_hunk_match(&content, 0, &hunk, None, "a.py").unwrap(),
            0
        );
    }

    #[test]
    fn unicode_punctuation_matches_tier_3() {
        let content = mk_lines(&["let s = \u{201C}hi\u{201D}; // a\u{2014}b\u{00A0}c"]);
        let hunk = mk_hunk(vec!["let s = \"hi\"; // a-b c"], false);
        assert_eq!(
            locate_hunk_match(&content, 0, &hunk, None, "a.rs").unwrap(),
            0
        );
    }

    #[test]
    fn ambiguous_match_at_tier_1_or_2_returns_ambiguous_error() {
        let content = mk_lines(&["x = 1", "y = 2", "x = 1"]);
        let hunk = mk_hunk(vec!["x = 1"], false);
        let err = locate_hunk_match(&content, 0, &hunk, None, "a.py").unwrap_err();
        assert_eq!(err.code, Code::AmbiguousMatch);

        let content2 = mk_lines(&["x = 1 ", "y = 2", "x = 1\t"]);
        let err2 = locate_hunk_match(&content2, 0, &hunk, None, "a.py").unwrap_err();
        assert_eq!(err2.code, Code::AmbiguousMatch);
    }

    #[test]
    fn pure_eof_append_allowed_but_non_eof_empty_rejected() {
        let patch_eof = ["@@", "+tail", "*** End of File", "*** End Patch"];
        let mut i = 0;
        let hunk = parse_update_hunk(&patch_eof, &mut i).unwrap();
        assert!(hunk.eof && hunk.old.is_empty());
        let content = mk_lines(&["a", "b"]);
        assert_eq!(
            locate_hunk_match(&content, 0, &hunk, None, "a.txt").unwrap(),
            2
        );

        let patch_non_eof = ["@@", "+tail", "*** End Patch"];
        let mut j = 0;
        assert!(parse_update_hunk(&patch_non_eof, &mut j).is_err());
    }

    #[test]
    fn eof_trailing_blank_line_sentinel_fallback() {
        let content = mk_lines(&["a", "b", ""]);
        let hunk = mk_hunk(vec!["b"], true);
        assert_eq!(
            locate_hunk_match(&content, 0, &hunk, None, "a.txt").unwrap(),
            1
        );
    }
}
