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

pub(super) fn anchor_block_end(content: &[Line], anchor_pos: usize) -> usize {
    let anchor_body = content[anchor_pos].body.as_str();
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
        let ind = indent_width(&line.body);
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

pub(super) struct UpdateHunk<'a> {
    pub(super) anchor: &'a str,
    pub(super) old_start: Option<usize>,
    pub(super) old: Vec<&'a str>,
    pub(super) new: Vec<(&'a str, Option<usize>)>,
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
    let mut new: Vec<(&'a str, Option<usize>)> = Vec::new();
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
                new.push((text, Some(old.len())));
                old.push(text);
                last_prefix = Some(" ");
            }
            "-" => {
                removed.push_back(old.len());
                old.push(text);
                last_prefix = Some("-");
            }
            "+" => {
                new.push((
                    text,
                    removed.pop_front().or_else(|| old.len().checked_sub(1)),
                ));
                last_prefix = Some("+");
            }
            _ => return Err(Failure::invalid("Hunk lines require space, + or -")),
        }
    }
    let eof = patch.get(*i) == Some(&"*** End of File");
    if eof {
        *i += 1;
    }
    if old.is_empty() {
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

pub(super) fn locate_hunk_match(
    content: &[Line],
    cursor: usize,
    hunk: &UpdateHunk<'_>,
    expected_pos: Option<usize>,
    name: &str,
) -> Result<usize> {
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
    let find_in = |start: usize, end: usize| -> Vec<usize> {
        content
            .windows(hunk.old.len())
            .enumerate()
            .filter(|(pos, w)| {
                *pos >= start
                    && pos + hunk.old.len() <= end
                    && w.iter()
                        .map(|l| l.body.as_str())
                        .eq(hunk.old.iter().copied())
                    && ((!hunk.eof && !hunk.old_no_newline)
                        || pos + hunk.old.len() == content.len())
            })
            .map(|(p, _)| p)
            .collect()
    };
    let scope_by_anchor = |ap: usize, fallback_all: Option<Vec<usize>>| -> Vec<usize> {
        let scope_end = anchor_block_end(content, ap);
        let scoped = find_in(ap, scope_end);
        if !scoped.is_empty() {
            return scoped;
        }
        let from_anchor = find_in(ap, content.len());
        if !from_anchor.is_empty() {
            return from_anchor;
        }
        if let Some(all) = fallback_all {
            all
        } else if ap > cursor {
            find_in(cursor, content.len())
        } else {
            Vec::new()
        }
    };
    let found = if let Some(exp) = expected_pos {
        let all = find_in(cursor, content.len());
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
        find_in(cursor, content.len())
    };
    if found.is_empty() {
        return Err(Failure::conflict(format!(
            "Patch context missing in {name}"
        )));
    }
    if found.len() != 1 {
        return Err(Failure::new(
            Code::AmbiguousMatch,
            format!("Patch context matches {} times in {name}", found.len()),
            "Read again and provide unique context or an explicit End of File marker.",
        ));
    }
    Ok(found[0])
}
