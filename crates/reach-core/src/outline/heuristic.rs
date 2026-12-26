//! Zero-dependency structural outlines for Markdown headings and TOML sections.

use super::{MAX_EXTRACTED_SYMBOLS, ParsedOutline};
use crate::types::OutlineSymbol;

/// Extract Markdown ATX headings (`#`..`######`) while ignoring headings inside fenced code blocks.
pub(super) fn outline_markdown(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, usize, String)> = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut truncated = false;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let bytes = trimmed.as_bytes();
        if let Some(&fc) = bytes.first()
            && (fc == b'`' || fc == b'~')
        {
            let flen = bytes.iter().take_while(|&&b| b == fc).count();
            if flen >= 3 {
                if let Some((open_ch, open_len)) = fence {
                    if fc == open_ch && flen >= open_len && trimmed[flen..].trim().is_empty() {
                        fence = None;
                    }
                    continue;
                } else if fc != b'`' || !trimmed[flen..].contains('`') {
                    fence = Some((fc, flen));
                    continue;
                }
            }
        }
        if fence.is_some() {
            continue;
        }
        let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
        if (1..=6).contains(&hashes) && bytes.get(hashes) == Some(&b' ') {
            let title = trimmed[hashes..].trim().to_owned();
            if !title.is_empty() {
                if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                    truncated = true;
                    break;
                }
                raw.push((idx + 1, hashes, title));
            }
        }
    }

    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, level, ref title) = raw[i];
        let end = raw[i + 1..]
            .iter()
            .find(|(_, l, _)| *l <= level)
            .map(|(next_start, _, _)| next_start.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: format!("h{level}"),
            name: title.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("{} {}", "#".repeat(level), title),
            depth: level.saturating_sub(1),
        });
        qualified.push(title.clone());
    }

    ParsedOutline {
        language: "markdown",
        symbols,
        qualified,
        def_lines: vec![],
        truncated,
    }
}

/// Extract TOML table headers (`[table]` and `[[array_of_tables]]`), tracking multiline
/// strings and bracket depth so nested arrays and string literals are never mistaken for headers.
pub(super) fn outline_toml(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, String)> = Vec::new();
    let mut in_multiline: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut truncated = false;

    for (idx, line) in lines.iter().enumerate() {
        if in_multiline.is_none() && bracket_depth == 0 {
            let t = strip_toml_comment(line).trim();
            if t.starts_with('[') && t.ends_with(']') {
                let name = t.trim_matches(['[', ']']).trim().to_owned();
                if !name.is_empty() {
                    if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                        truncated = true;
                        break;
                    }
                    raw.push((idx + 1, name));
                }
                continue;
            }
        }
        update_toml_state(line, &mut in_multiline, &mut bracket_depth);
    }

    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, ref name) = raw[i];
        let end = raw
            .get(i + 1)
            .map(|(ns, _)| ns.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: "section".into(),
            name: name.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("[{name}]"),
            depth: usize::from(name.contains('.')),
        });
        qualified.push(name.clone());
    }

    ParsedOutline {
        language: "toml",
        symbols,
        qualified,
        def_lines: vec![],
        truncated,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn update_toml_state(line: &str, in_multiline: &mut Option<u8>, bracket_depth: &mut usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        if let Some(delim) = *in_multiline {
            if delim == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len()
                && bytes[i] == delim
                && bytes[i + 1] == delim
                && bytes[i + 2] == delim
            {
                *in_multiline = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            *in_multiline = Some(b);
            i += 3;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => *bracket_depth = bracket_depth.saturating_add(1),
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
}
