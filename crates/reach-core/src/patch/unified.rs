use crate::error::{Failure, Result};

pub(super) fn unescape_git_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with('"') && !trimmed.ends_with('"') {
        return (!trimmed.contains(['\n', '\r', '\0'])).then(|| trimmed.to_owned());
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))?;
    let mut bytes = Vec::with_capacity(inner.len());
    let src = inner.as_bytes();
    let mut idx = 0;
    while idx < src.len() {
        if src[idx] == b'"' {
            return None;
        }
        if src[idx] != b'\\' {
            bytes.push(src[idx]);
            idx += 1;
            continue;
        }
        idx += 1;
        if idx >= src.len() {
            return None;
        }
        if (b'0'..=b'7').contains(&src[idx]) {
            if idx + 2 >= src.len()
                || !(b'0'..=b'7').contains(&src[idx + 1])
                || !(b'0'..=b'7').contains(&src[idx + 2])
            {
                return None;
            }
            let val = ((src[idx] - b'0') as u16) * 64
                + ((src[idx + 1] - b'0') as u16) * 8
                + ((src[idx + 2] - b'0') as u16);
            if val > 255 {
                return None;
            }
            bytes.push(val as u8);
            idx += 3;
            continue;
        }
        let escaped: u8 = match src[idx] {
            b'\\' => b'\\',
            b'"' => b'"',
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            _ => return None,
        };
        bytes.push(escaped);
        idx += 1;
    }
    let s = String::from_utf8(bytes).ok()?;
    if s.is_empty() || s.contains(['\n', '\r', '\0']) {
        return None;
    }
    Some(s)
}

fn parse_unified_path(line: &str, prefix: &str) -> Option<String> {
    let rest = line.strip_prefix(prefix)?;
    // Strip optional timestamp after a tab (e.g. `--- a/foo.py\t2026-12-14 ...`)
    let raw = rest.split('\t').next().unwrap_or(rest).trim();
    unescape_git_path(raw)
}

fn parse_git_diff_token(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    if s.starts_with('"') {
        let bytes = s.as_bytes();
        let mut idx = 1;
        while idx < bytes.len() {
            if bytes[idx] == b'\\' {
                idx += 2;
                continue;
            }
            if bytes[idx] == b'"' {
                let tok = &s[..=idx];
                let unescaped = unescape_git_path(tok)?;
                return Some((unescaped, &s[idx + 1..]));
            }
            idx += 1;
        }
        None
    } else {
        let end = s.find(' ').unwrap_or(s.len());
        let tok = &s[..end];
        if tok.is_empty() {
            return None;
        }
        Some((tok.to_owned(), &s[end..]))
    }
}

fn parse_diff_git_paths(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("diff --git ")?.trim();
    // Unquoted paths may contain spaces; if `" b/"` splits into matching `a/<p>` and `b/<p>`, prefer it.
    if let Some(a_stripped) = rest.strip_prefix("a/") {
        for (pos, _) in a_stripped.match_indices(" b/") {
            let left = &a_stripped[..pos];
            let right = &a_stripped[pos + 3..];
            if left == right && !left.is_empty() {
                return Some((left.to_owned(), right.to_owned()));
            }
        }
    }
    let (raw_a, rem) = parse_git_diff_token(rest)?;
    let (raw_b, rem2) = parse_git_diff_token(rem)?;
    if !rem2.trim().is_empty() {
        return None;
    }
    let (a, b) = strip_paired_git_prefixes(&raw_a, &raw_b);
    Some((a.to_owned(), b.to_owned()))
}

fn strip_paired_git_prefixes<'a>(old_raw: &'a str, new_raw: &'a str) -> (&'a str, &'a str) {
    if old_raw == "/dev/null" {
        return (old_raw, new_raw.strip_prefix("b/").unwrap_or(new_raw));
    }
    if new_raw == "/dev/null" {
        return (old_raw.strip_prefix("a/").unwrap_or(old_raw), new_raw);
    }
    if let (Some(a), Some(b)) = (old_raw.strip_prefix("a/"), new_raw.strip_prefix("b/")) {
        (a, b)
    } else {
        (old_raw, new_raw)
    }
}

fn parse_hunk_counts(header: &str) -> Option<(usize, usize)> {
    let rest = header.strip_prefix("@@")?.trim_start();
    let (ranges, _) = rest.split_once("@@")?;
    let mut parts = ranges.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let parse_count = |spec: &str| -> Option<usize> {
        match spec.split_once(',') {
            Some((start, count)) => {
                let _ = start.parse::<usize>().ok()?;
                count.parse::<usize>().ok()
            }
            None => {
                let _ = spec.parse::<usize>().ok()?;
                Some(1)
            }
        }
    };
    Some((parse_count(old_part)?, parse_count(new_part)?))
}

pub(super) fn parse_hunk_old_start(header: &str) -> Option<usize> {
    let rest = header.strip_prefix("@@")?.trim_start();
    let (ranges, _) = rest.split_once("@@")?;
    let old_part = ranges.split_whitespace().next()?.strip_prefix('-')?;
    let start_str = old_part.split_once(',').map_or(old_part, |(s, _)| s);
    start_str.parse::<usize>().ok()?.checked_sub(1)
}

#[derive(Default)]
struct PendingGitHeader {
    active: bool,
    diff_paths: Option<(String, String)>,
    rename_from: Option<String>,
    rename_to: Option<String>,
    copy_from: Option<String>,
    copy_to: Option<String>,
    new_file_mode: bool,
    deleted_file_mode: bool,
    mode_change: bool,
}

fn flush_pending_git_header(
    pending: &mut PendingGitHeader,
    out: &mut String,
    blocks: &mut usize,
) -> Result<()> {
    if !pending.active {
        return Ok(());
    }
    let header = std::mem::take(pending);
    if header.copy_from.is_some() || header.copy_to.is_some() {
        return Err(Failure::invalid(
            "Git copy diffs are not supported by ApplyPatch",
        ));
    }
    if header.rename_from.is_some() || header.rename_to.is_some() {
        if header.mode_change {
            return Err(Failure::invalid(
                "File mode changes (chmod) are not supported by ApplyPatch",
            ));
        }
        let (Some(from), Some(to)) = (header.rename_from, header.rename_to) else {
            return Err(Failure::invalid(
                "Incomplete git rename header (missing rename from/to)",
            ));
        };
        out.push_str(&format!("*** Update File: {from}\n*** Move to: {to}\n"));
        *blocks += 1;
        return Ok(());
    }
    if header.new_file_mode {
        let (_, new_path) = header
            .diff_paths
            .ok_or_else(|| Failure::invalid("Cannot determine path for empty new file diff"))?;
        out.push_str(&format!("*** Add File: {new_path}\n"));
        *blocks += 1;
        return Ok(());
    }
    if header.deleted_file_mode {
        let (old_path, _) = header
            .diff_paths
            .ok_or_else(|| Failure::invalid("Cannot determine path for empty deleted file diff"))?;
        out.push_str(&format!("*** Delete File: {old_path}\n"));
        *blocks += 1;
        return Ok(());
    }
    if header.mode_change {
        return Err(Failure::invalid(
            "Mode-only git diffs (chmod) are not supported by ApplyPatch",
        ));
    }
    Err(Failure::invalid(
        "Unsupported header-only git diff block without file hunks",
    ))
}

fn is_binary_diff_marker(line: &str) -> bool {
    (line.starts_with("Binary files ") && line.ends_with(" differ")) || line == "GIT binary patch"
}

fn is_next_unified_file_header(lines: &[&str], idx: usize) -> bool {
    lines[idx].starts_with("diff --git ")
        || (lines[idx].starts_with("--- ")
            && lines
                .get(idx + 1)
                .is_some_and(|next| next.starts_with("+++ ")))
}

fn try_consume_git_header_line(
    line: &str,
    pending: &mut PendingGitHeader,
    out: &mut String,
    blocks: &mut usize,
) -> Result<bool> {
    if line.starts_with("diff --git ") {
        flush_pending_git_header(pending, out, blocks)?;
        pending.active = true;
        pending.diff_paths = parse_diff_git_paths(line);
        return Ok(true);
    }
    if is_binary_diff_marker(line) {
        return Err(Failure::invalid(
            "Binary diffs are not supported by ApplyPatch",
        ));
    }
    if let Some(rest) = line.strip_prefix("rename from ") {
        pending.active = true;
        pending.rename_from =
            Some(unescape_git_path(rest).ok_or_else(|| {
                Failure::invalid(format!("Invalid git rename from path: {rest}"))
            })?);
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("rename to ") {
        pending.active = true;
        pending.rename_to = Some(
            unescape_git_path(rest)
                .ok_or_else(|| Failure::invalid(format!("Invalid git rename to path: {rest}")))?,
        );
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("copy from ") {
        pending.active = true;
        pending.copy_from = Some(rest.trim().to_owned());
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("copy to ") {
        pending.active = true;
        pending.copy_to = Some(rest.trim().to_owned());
        return Ok(true);
    }
    if line.starts_with("new file mode ") {
        pending.active = true;
        pending.new_file_mode = true;
        return Ok(true);
    }
    if line.starts_with("deleted file mode ") {
        pending.active = true;
        pending.deleted_file_mode = true;
        return Ok(true);
    }
    if line.starts_with("old mode ") || line.starts_with("new mode ") {
        pending.active = true;
        pending.mode_change = true;
        return Ok(true);
    }
    Ok(line.starts_with("index ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
        || line.is_empty())
}

fn convert_unified_add(
    lines: &[&str],
    i: &mut usize,
    new_path: &str,
    out: &mut String,
) -> Result<bool> {
    out.push_str(&format!("*** Add File: {new_path}\n"));
    let mut rem_new: Option<usize> = None;
    while *i < lines.len() {
        let l = lines[*i];
        if let Some(rem) = rem_new {
            if rem == 0 {
                rem_new = None;
                if l.starts_with("\\ No newline") {
                    out.push_str(l);
                    out.push('\n');
                    *i += 1;
                    continue;
                }
                continue;
            }
            if l.starts_with("\\ No newline") {
                out.push_str(l);
                out.push('\n');
                *i += 1;
                continue;
            }
            if l.starts_with('+') {
                out.push_str(l);
                out.push('\n');
                rem_new = Some(rem - 1);
                *i += 1;
                continue;
            }
            return Ok(false);
        }
        if is_next_unified_file_header(lines, *i) {
            break;
        }
        if is_binary_diff_marker(l) {
            return Err(Failure::invalid(
                "Binary diffs are not supported by ApplyPatch",
            ));
        }
        if l.starts_with("@@") {
            if let Some((old_c, new_c)) = parse_hunk_counts(l) {
                if old_c != 0 {
                    return Ok(false);
                }
                rem_new = Some(new_c);
            }
            *i += 1;
            continue;
        }
        if l.starts_with("\\ No newline") {
            out.push_str(l);
            out.push('\n');
            *i += 1;
            continue;
        }
        if l.is_empty() {
            *i += 1;
            continue;
        }
        if l.starts_with('+') {
            out.push_str(l);
            out.push('\n');
            *i += 1;
            continue;
        }
        return Ok(false);
    }
    Ok(!rem_new.is_some_and(|r| r > 0))
}

fn convert_unified_delete(lines: &[&str], i: &mut usize, old_path: &str, out: &mut String) -> bool {
    out.push_str(&format!("*** Delete File: {old_path}\n"));
    let mut rem_old: Option<usize> = None;
    while *i < lines.len() {
        let l = lines[*i];
        if let Some(rem) = rem_old {
            if rem == 0 {
                rem_old = None;
                if l.starts_with("\\ No newline") {
                    *i += 1;
                    continue;
                }
                continue;
            }
            if l.starts_with("\\ No newline") {
                *i += 1;
                continue;
            }
            if l.starts_with('-') {
                rem_old = Some(rem - 1);
                *i += 1;
                continue;
            }
            return false;
        }
        if is_next_unified_file_header(lines, *i) {
            break;
        }
        if l.starts_with("@@") {
            if let Some((old_c, _)) = parse_hunk_counts(l) {
                rem_old = Some(old_c);
            }
            *i += 1;
            continue;
        }
        if l.is_empty() {
            *i += 1;
            continue;
        }
        return false;
    }
    !rem_old.is_some_and(|r| r > 0)
}

fn convert_unified_update(
    lines: &[&str],
    i: &mut usize,
    old_path: &str,
    new_path: &str,
    out: &mut String,
) -> bool {
    out.push_str(&format!("*** Update File: {old_path}\n"));
    if old_path != new_path {
        out.push_str(&format!("*** Move to: {new_path}\n"));
    }
    let mut remaining: Option<(usize, usize)> = None;
    while *i < lines.len() {
        let l = lines[*i];
        if let Some((rem_old, rem_new)) = remaining {
            if rem_old == 0 && rem_new == 0 {
                remaining = None;
                if l.starts_with("\\ No newline") {
                    out.push_str(l);
                    out.push('\n');
                    *i += 1;
                    continue;
                }
                continue;
            }
            if l.starts_with("\\ No newline") {
                out.push_str(l);
                out.push('\n');
                *i += 1;
                continue;
            }
            if l.starts_with(' ') && rem_old > 0 && rem_new > 0 {
                out.push_str(l);
                out.push('\n');
                remaining = Some((rem_old - 1, rem_new - 1));
                *i += 1;
                continue;
            }
            if l.starts_with('-') && rem_old > 0 {
                out.push_str(l);
                out.push('\n');
                remaining = Some((rem_old - 1, rem_new));
                *i += 1;
                continue;
            }
            if l.starts_with('+') && rem_new > 0 {
                out.push_str(l);
                out.push('\n');
                remaining = Some((rem_old, rem_new - 1));
                *i += 1;
                continue;
            }
            if l.is_empty() && rem_old > 0 && rem_new > 0 {
                // Some LLMs emit blank context lines inside a hunk without a leading space.
                out.push_str(" \n");
                remaining = Some((rem_old - 1, rem_new - 1));
                *i += 1;
                continue;
            }
            return false;
        }
        if is_next_unified_file_header(lines, *i) {
            break;
        }
        if l.starts_with("@@") {
            remaining = parse_hunk_counts(l);
            out.push_str(l);
            out.push('\n');
            *i += 1;
            continue;
        }
        if l.starts_with("\\ No newline") {
            out.push_str(l);
            out.push('\n');
            *i += 1;
            continue;
        }
        if l.is_empty() {
            *i += 1;
            continue;
        }
        if l.starts_with(' ') || l.starts_with('+') || l.starts_with('-') {
            out.push_str(l);
            out.push('\n');
            *i += 1;
            continue;
        }
        break;
    }
    !remaining.is_some_and(|(o, n)| o > 0 || n > 0)
}

/// Translate standard Unified Diff (`--- a/path` / `+++ b/path` / `@@ ... @@`) into
/// Reach's strict `*** Begin Patch` format so both patch dialects pass through the
/// exact same path safety, version guard, and contextual matching pipeline.
pub(super) fn convert_unified_diff(raw: &str) -> Result<Option<String>> {
    let lines: Vec<&str> = raw.trim_matches(['\r', '\n']).lines().collect();
    let mut out = String::from("*** Begin Patch\n");
    let mut blocks = 0usize;
    let mut pending = PendingGitHeader::default();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if try_consume_git_header_line(line, &mut pending, &mut out, &mut blocks)? {
            i += 1;
            continue;
        }
        let Some(raw_old) = parse_unified_path(line, "--- ") else {
            return Ok(None);
        };
        if i + 1 >= lines.len() {
            return Ok(None);
        }
        let Some(raw_new) = parse_unified_path(lines[i + 1], "+++ ") else {
            return Ok(None);
        };
        if pending.copy_from.is_some() || pending.copy_to.is_some() {
            return Err(Failure::invalid(
                "Git copy diffs are not supported by ApplyPatch",
            ));
        }
        pending = PendingGitHeader::default();
        let (old_path, new_path) = strip_paired_git_prefixes(&raw_old, &raw_new);
        let old_path = old_path.to_owned();
        let new_path = new_path.to_owned();
        i += 2;
        blocks += 1;
        if old_path == "/dev/null" && new_path != "/dev/null" {
            if !convert_unified_add(&lines, &mut i, &new_path, &mut out)? {
                return Ok(None);
            }
        } else if new_path == "/dev/null" && old_path != "/dev/null" {
            if !convert_unified_delete(&lines, &mut i, &old_path, &mut out) {
                return Ok(None);
            }
        } else if !convert_unified_update(&lines, &mut i, &old_path, &new_path, &mut out) {
            return Ok(None);
        }
    }
    flush_pending_git_header(&mut pending, &mut out, &mut blocks)?;
    if blocks == 0 {
        return Ok(None);
    }
    out.push_str("*** End Patch");
    Ok(Some(out))
}
