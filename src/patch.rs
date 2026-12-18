//! Strict contextual patch planning. Applying plans and reporting rollback belongs to changes.
use crate::{
    changes::{self, Change},
    error::{Code, Failure, Result},
    operation::PatchArgs,
    policy::Policy,
};
use std::{
    collections::{HashSet, VecDeque},
    fs,
    path::{Component, Path, PathBuf},
};
#[derive(Clone)]
struct Line {
    body: String,
    ending: &'static str,
}
fn lines(s: &str) -> Vec<Line> {
    s.split_inclusive('\n')
        .map(|s| {
            if let Some(body) = s.strip_suffix("\r\n") {
                Line {
                    body: body.into(),
                    ending: "\r\n",
                }
            } else if let Some(body) = s.strip_suffix('\n') {
                Line {
                    body: body.into(),
                    ending: "\n",
                }
            } else {
                Line {
                    body: s.into(),
                    ending: "",
                }
            }
        })
        .collect()
}
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Add,
    Update,
    Delete,
}
fn target(cwd: &Path, canonical_cwd: &Path, name: &str, policy: &Policy) -> Result<PathBuf> {
    let relative = Path::new(name);
    if name.is_empty()
        || relative.is_absolute()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Failure::invalid(
            "Patch paths must be relative, without . or ..",
        ));
    }
    let path = cwd.join(relative);
    let canon = policy.check_canonical_no_follow_leaf(&path)?;
    if !canon.starts_with(canonical_cwd) {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Patch target leaves cwd through a link",
            "Choose a path inside cwd.",
        ));
    }
    if fs::symlink_metadata(&canon).is_ok_and(|m| m.is_dir()) {
        return Err(Failure::invalid("Patch target is a directory"));
    }
    Ok(canon)
}
fn key(p: &Path) -> String {
    let p = p.to_string_lossy();
    if cfg!(windows) {
        p.replace('/', "\\").to_lowercase()
    } else if cfg!(target_os = "macos") {
        p.to_lowercase()
    } else {
        p.into_owned()
    }
}
fn normalize_hash_key(name: &str) -> String {
    let trimmed = name.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let mut s = trimmed.replace('\\', "/");
    if cfg!(windows)
        && let Some(rest) = s.strip_prefix("//?/")
        && !rest.starts_with("UNC/")
    {
        s = rest.to_owned();
    }
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    if cfg!(any(windows, target_os = "macos")) {
        s.to_lowercase()
    } else {
        s
    }
}

fn unescape_git_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('"') || trimmed.ends_with('"') {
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
            if src[idx] == b'\\' {
                idx += 1;
                if idx >= src.len() {
                    return None;
                }
                match src[idx] {
                    b'\\' => {
                        bytes.push(b'\\');
                        idx += 1;
                    }
                    b'"' => {
                        bytes.push(b'"');
                        idx += 1;
                    }
                    b'a' => {
                        bytes.push(0x07);
                        idx += 1;
                    }
                    b'b' => {
                        bytes.push(0x08);
                        idx += 1;
                    }
                    b'f' => {
                        bytes.push(0x0c);
                        idx += 1;
                    }
                    b'n' => {
                        bytes.push(b'\n');
                        idx += 1;
                    }
                    b'r' => {
                        bytes.push(b'\r');
                        idx += 1;
                    }
                    b't' => {
                        bytes.push(b'\t');
                        idx += 1;
                    }
                    b'v' => {
                        bytes.push(0x0b);
                        idx += 1;
                    }
                    b'0'..=b'7' => {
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
                    }
                    _ => return None,
                }
            } else {
                bytes.push(src[idx]);
                idx += 1;
            }
        }
        let s = String::from_utf8(bytes).ok()?;
        if s.is_empty() || s.contains(['\n', '\r', '\0']) {
            return None;
        }
        Some(s)
    } else if trimmed.contains(['\n', '\r', '\0']) {
        None
    } else {
        Some(trimmed.to_owned())
    }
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
    if rest.starts_with('"') {
        let (raw_a, rem) = parse_git_diff_token(rest)?;
        let (raw_b, rem2) = parse_git_diff_token(rem)?;
        if !rem2.trim().is_empty() {
            return None;
        }
        let (a, b) = strip_paired_git_prefixes(&raw_a, &raw_b);
        return Some((a.to_owned(), b.to_owned()));
    }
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

fn parse_hunk_old_start(header: &str) -> Option<usize> {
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

/// Translate standard Unified Diff (`--- a/path` / `+++ b/path` / `@@ ... @@`) into
/// Reach's strict `*** Begin Patch` format so both patch dialects pass through the
/// exact same path safety, version guard, and contextual matching pipeline.
fn convert_unified_diff(raw: &str) -> Result<Option<String>> {
    let lines: Vec<&str> = raw.trim_matches(['\r', '\n']).lines().collect();
    let mut out = String::from("*** Begin Patch\n");
    let mut blocks = 0usize;
    let mut pending = PendingGitHeader::default();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("diff --git ") {
            flush_pending_git_header(&mut pending, &mut out, &mut blocks)?;
            pending.active = true;
            pending.diff_paths = parse_diff_git_paths(line);
            i += 1;
            continue;
        }
        if line.starts_with("Binary files ") && line.ends_with(" differ")
            || line == "GIT binary patch"
        {
            return Err(Failure::invalid(
                "Binary diffs are not supported by ApplyPatch",
            ));
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            pending.active = true;
            pending.rename_from = Some(unescape_git_path(rest).ok_or_else(|| {
                Failure::invalid(format!("Invalid git rename from path: {rest}"))
            })?);
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename to ") {
            pending.active = true;
            pending.rename_to =
                Some(unescape_git_path(rest).ok_or_else(|| {
                    Failure::invalid(format!("Invalid git rename to path: {rest}"))
                })?);
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("copy from ") {
            pending.active = true;
            pending.copy_from = Some(rest.trim().to_owned());
            i += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("copy to ") {
            pending.active = true;
            pending.copy_to = Some(rest.trim().to_owned());
            i += 1;
            continue;
        }
        if line.starts_with("new file mode ") {
            pending.active = true;
            pending.new_file_mode = true;
            i += 1;
            continue;
        }
        if line.starts_with("deleted file mode ") {
            pending.active = true;
            pending.deleted_file_mode = true;
            i += 1;
            continue;
        }
        if line.starts_with("old mode ") || line.starts_with("new mode ") {
            pending.active = true;
            pending.mode_change = true;
            i += 1;
            continue;
        }
        if line.starts_with("index ")
            || line.starts_with("similarity index ")
            || line.starts_with("dissimilarity index ")
            || line.is_empty()
        {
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
        let is_next_file_header = |idx: usize| -> bool {
            lines[idx].starts_with("diff --git ")
                || (lines[idx].starts_with("--- ")
                    && lines
                        .get(idx + 1)
                        .is_some_and(|next| next.starts_with("+++ ")))
        };
        if old_path == "/dev/null" && new_path != "/dev/null" {
            out.push_str(&format!("*** Add File: {new_path}\n"));
            let mut rem_new: Option<usize> = None;
            while i < lines.len() {
                let l = lines[i];
                if let Some(rem) = rem_new {
                    if rem == 0 {
                        rem_new = None;
                        if l.starts_with("\\ No newline") {
                            out.push_str(l);
                            out.push('\n');
                            i += 1;
                            continue;
                        }
                        continue;
                    }
                    if l.starts_with("\\ No newline") {
                        out.push_str(l);
                        out.push('\n');
                        i += 1;
                        continue;
                    }
                    if l.starts_with('+') {
                        out.push_str(l);
                        out.push('\n');
                        rem_new = Some(rem - 1);
                        i += 1;
                        continue;
                    }
                    return Ok(None);
                }
                if is_next_file_header(i) {
                    break;
                }
                if (l.starts_with("Binary files ") && l.ends_with(" differ"))
                    || l == "GIT binary patch"
                {
                    return Err(Failure::invalid(
                        "Binary diffs are not supported by ApplyPatch",
                    ));
                }
                if l.starts_with("@@") {
                    if let Some((old_c, new_c)) = parse_hunk_counts(l) {
                        if old_c != 0 {
                            return Ok(None);
                        }
                        rem_new = Some(new_c);
                    }
                    i += 1;
                    continue;
                }
                if l.starts_with("\\ No newline") {
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                if l.is_empty() {
                    i += 1;
                    continue;
                }
                if l.starts_with('+') {
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                return Ok(None);
            }
            if rem_new.is_some_and(|r| r > 0) {
                return Ok(None);
            }
        } else if new_path == "/dev/null" && old_path != "/dev/null" {
            out.push_str(&format!("*** Delete File: {old_path}\n"));
            let mut rem_old: Option<usize> = None;
            while i < lines.len() {
                let l = lines[i];
                if let Some(rem) = rem_old {
                    if rem == 0 {
                        rem_old = None;
                        if l.starts_with("\\ No newline") {
                            i += 1;
                            continue;
                        }
                        continue;
                    }
                    if l.starts_with("\\ No newline") {
                        i += 1;
                        continue;
                    }
                    if l.starts_with('-') {
                        rem_old = Some(rem - 1);
                        i += 1;
                        continue;
                    }
                    return Ok(None);
                }
                if is_next_file_header(i) {
                    break;
                }
                if l.starts_with("@@") {
                    if let Some((old_c, _)) = parse_hunk_counts(l) {
                        rem_old = Some(old_c);
                    }
                    i += 1;
                    continue;
                }
                i += 1;
            }
        } else {
            out.push_str(&format!("*** Update File: {old_path}\n"));
            if old_path != new_path {
                out.push_str(&format!("*** Move to: {new_path}\n"));
            }
            let mut remaining: Option<(usize, usize)> = None;
            while i < lines.len() {
                let l = lines[i];
                if let Some((rem_old, rem_new)) = remaining {
                    if rem_old == 0 && rem_new == 0 {
                        remaining = None;
                        if l.starts_with("\\ No newline") {
                            out.push_str(l);
                            out.push('\n');
                            i += 1;
                            continue;
                        }
                        continue;
                    }
                    if l.starts_with("\\ No newline") {
                        out.push_str(l);
                        out.push('\n');
                        i += 1;
                        continue;
                    }
                    if l.starts_with(' ') && rem_old > 0 && rem_new > 0 {
                        out.push_str(l);
                        out.push('\n');
                        remaining = Some((rem_old - 1, rem_new - 1));
                        i += 1;
                        continue;
                    }
                    if l.starts_with('-') && rem_old > 0 {
                        out.push_str(l);
                        out.push('\n');
                        remaining = Some((rem_old - 1, rem_new));
                        i += 1;
                        continue;
                    }
                    if l.starts_with('+') && rem_new > 0 {
                        out.push_str(l);
                        out.push('\n');
                        remaining = Some((rem_old, rem_new - 1));
                        i += 1;
                        continue;
                    }
                    if l.is_empty() && rem_old > 0 && rem_new > 0 {
                        // Some LLMs emit blank context lines inside a hunk without a leading space.
                        out.push_str(" \n");
                        remaining = Some((rem_old - 1, rem_new - 1));
                        i += 1;
                        continue;
                    }
                    return Ok(None);
                }
                if is_next_file_header(i) {
                    break;
                }
                if l.starts_with("@@") {
                    remaining = parse_hunk_counts(l);
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                if l.starts_with("\\ No newline") {
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                if l.is_empty() {
                    i += 1;
                    continue;
                }
                if l.starts_with(' ') || l.starts_with('+') || l.starts_with('-') {
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                break;
            }
            if remaining.is_some_and(|(o, n)| o > 0 || n > 0) {
                return Ok(None);
            }
        }
    }
    flush_pending_git_header(&mut pending, &mut out, &mut blocks)?;
    if blocks == 0 {
        return Ok(None);
    }
    out.push_str("*** End Patch");
    Ok(Some(out))
}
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

fn anchor_block_end(content: &[Line], anchor_pos: usize) -> usize {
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

fn extract_anchor(header: &str) -> &str {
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
fn lookup_expected<'a>(
    normalized: &'a std::collections::HashMap<String, &'a str>,
    cwd: &Path,
    canonical_cwd: &Path,
    name: &str,
    path: &Path,
) -> Option<&'a str> {
    normalized
        .get(&normalize_hash_key(name))
        .copied()
        .or_else(|| {
            normalized
                .get(&normalize_hash_key(&path.to_string_lossy()))
                .copied()
        })
        .or_else(|| {
            path.strip_prefix(canonical_cwd)
                .or_else(|_| path.strip_prefix(cwd))
                .ok()
                .and_then(|rel| {
                    normalized
                        .get(&normalize_hash_key(&rel.to_string_lossy()))
                        .copied()
                })
        })
}
fn split_inline_hash(raw: &str) -> (&str, Option<&str>) {
    if let Some((path, hash)) = raw.rsplit_once(" @")
        && (crate::changes::SHORT_HASH_LEN..=64).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return (path.trim_end(), Some(hash));
    }
    (raw, None)
}
pub fn plan(cwd: &Path, args: &PatchArgs, policy: &Policy) -> Result<Vec<Change>> {
    if args.patch.len() > 1024 * 1024 {
        return Err(Failure::invalid("Patch exceeds 1 MiB"));
    }
    let canonical_cwd = fs::canonicalize(cwd)?;
    let mut expected_map: std::collections::HashMap<String, &str> =
        std::collections::HashMap::with_capacity(args.expected_sha256.len());
    for (k, v) in &args.expected_sha256 {
        let nk = normalize_hash_key(k);
        if let Some(prev) = expected_map.insert(nk, v.as_str())
            && prev != v.as_str()
        {
            return Err(Failure::invalid(format!(
                "Conflicting expected_sha256 entries for {k}"
            )));
        }
    }
    let trimmed_patch = args.patch.trim_matches(['\r', '\n']);
    let owned_patch;
    let effective_patch = if trimmed_patch.starts_with("*** Begin Patch") {
        trimmed_patch
    } else if let Some(converted) = convert_unified_diff(trimmed_patch)? {
        owned_patch = converted;
        owned_patch.as_str()
    } else {
        trimmed_patch
    };
    let patch: Vec<_> = effective_patch.lines().collect();
    if patch.first() != Some(&"*** Begin Patch") || patch.last() != Some(&"*** End Patch") {
        return Err(Failure::invalid(
            "Expected *** Begin Patch ... *** End Patch or standard unified diff (--- a/file / +++ b/file)",
        ));
    }
    let mut changes = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 1;
    while i + 1 < patch.len() {
        let header = patch[i];
        i += 1;
        let (kind, raw_name) = if let Some(p) = header.strip_prefix("*** Add File: ") {
            (Kind::Add, p)
        } else if let Some(p) = header.strip_prefix("*** Update File: ") {
            (Kind::Update, p)
        } else if let Some(p) = header.strip_prefix("*** Delete File: ") {
            (Kind::Delete, p)
        } else {
            return Err(Failure::invalid(format!(
                "Unknown patch file header: {header}"
            )));
        };
        let (name, inline_hash) = if kind == Kind::Add {
            (raw_name, None)
        } else {
            split_inline_hash(raw_name)
        };
        let path = target(cwd, &canonical_cwd, name, policy)?;
        if !seen.insert(key(&path)) {
            return Err(Failure::invalid("Duplicate patch target"));
        }
        let before = changes::bytes(&path)?;
        let map_hash = lookup_expected(&expected_map, cwd, &canonical_cwd, name, &path);
        let expected_hash = match (inline_hash, map_hash) {
            (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => {
                return Err(Failure::invalid(format!(
                    "Conflicting inline @{a} and expected_sha256 for {name}"
                )));
            }
            (Some(h), _) | (None, Some(h)) => Some(h),
            (None, None) => None,
        };
        if kind == Kind::Add {
            if before.is_some() {
                return Err(Failure::conflict(format!(
                    "Add target already exists: {name}"
                )));
            }
            if expected_hash.is_some() {
                return Err(Failure::invalid("New file must not have expected_sha256"));
            }
        } else {
            let b = before.as_deref().ok_or_else(|| {
                Failure::new(
                    Code::NotFound,
                    format!("Patch source not found: {name}"),
                    "Read the source before preparing a patch.",
                )
            })?;
            changes::verify(
                expected_hash.ok_or_else(|| {
                    let hint = if args.expected_sha256.is_empty() {
                        String::new()
                    } else {
                        let keys: Vec<&str> =
                            args.expected_sha256.keys().map(String::as_str).collect();
                        format!(" (provided keys: {keys:?})")
                    };
                    Failure::invalid(format!(
                        "Missing expected_sha256 for {name}{hint}; pass it in expected_sha256 or inline as `*** Update File: {name} @<8+hex>`"
                    ))
                })?,
                b,
            )?;
        }
        match kind {
            Kind::Add => {
                let mut text = String::new();
                let mut no_trailing_nl = false;
                while i + 1 < patch.len() && !patch[i].starts_with("*** ") {
                    if patch[i].starts_with("\\ No newline") {
                        no_trailing_nl = true;
                        i += 1;
                        continue;
                    }
                    no_trailing_nl = false;
                    text.push_str(
                        patch[i]
                            .strip_prefix('+')
                            .ok_or_else(|| Failure::invalid("Added lines must begin with +"))?,
                    );
                    text.push('\n');
                    i += 1;
                }
                if no_trailing_nl {
                    text.pop();
                }
                changes.push(Change {
                    path,
                    before,
                    after: Some(text.into_bytes()),
                });
            }
            Kind::Delete => changes.push(Change {
                path,
                before,
                after: None,
            }),
            Kind::Update => {
                let original = changes::text(before.as_deref().expect("validated source"))?;
                let (original, bom) = if let Some(s) = original.strip_prefix('\u{feff}') {
                    (s, true)
                } else {
                    (original, false)
                };
                let mut trailing = original.ends_with('\n');
                let mut content = lines(original);
                let default_ending = content
                    .iter()
                    .find(|l| !l.ending.is_empty())
                    .map(|l| l.ending)
                    .unwrap_or("\n");
                let destination = if let Some(name) =
                    patch.get(i).and_then(|l| l.strip_prefix("*** Move to: "))
                {
                    i += 1;
                    let p = target(cwd, &canonical_cwd, name, policy)?;
                    if !seen.insert(key(&p)) || changes::bytes(&p)?.is_some() {
                        return Err(Failure::conflict("Move target exists or is duplicated"));
                    }
                    Some(p)
                } else {
                    None
                };
                let mut cursor = 0;
                let mut hunks = 0;
                let mut line_delta: isize = 0;
                while i + 1 < patch.len() && patch[i].starts_with("@@") {
                    let hunk_header = patch[i];
                    let anchor = extract_anchor(hunk_header);
                    let expected_pos = parse_hunk_old_start(hunk_header)
                        .and_then(|s| s.checked_add_signed(line_delta));
                    hunks += 1;
                    i += 1;
                    let mut old: Vec<&str> = Vec::new();
                    let mut new: Vec<(&str, Option<usize>)> = Vec::new();
                    let mut removed = VecDeque::new();
                    let mut last_prefix: Option<&str> = None;
                    let mut old_no_newline = false;
                    let mut new_no_newline = false;
                    while i + 1 < patch.len()
                        && !patch[i].starts_with("@@")
                        && !patch[i].starts_with("*** ")
                    {
                        let line = patch[i];
                        i += 1;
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
                    let eof = patch.get(i) == Some(&"*** End of File");
                    if eof {
                        i += 1;
                    }
                    if old.is_empty() {
                        return Err(Failure::invalid(
                            "Update requires nonempty context; use Write to replace an empty file",
                        ));
                    }
                    let anchor_pos = if !anchor.is_empty() {
                        let exact: Vec<usize> = (cursor..content.len())
                            .filter(|&pos| content[pos].body.trim() == anchor)
                            .collect();
                        let anchors = if !exact.is_empty() {
                            exact
                        } else {
                            (cursor..content.len())
                                .filter(|&pos| content[pos].body.contains(anchor))
                                .collect()
                        };
                        (anchors.len() == 1).then(|| anchors[0])
                    } else {
                        None
                    };
                    let find_in = |start: usize, end: usize| -> Vec<usize> {
                        content
                            .windows(old.len())
                            .enumerate()
                            .filter(|(pos, w)| {
                                *pos >= start
                                    && pos + old.len() <= end
                                    && w.iter().map(|l| l.body.as_str()).eq(old.iter().copied())
                                    && ((!eof && !old_no_newline)
                                        || pos + old.len() == content.len())
                            })
                            .map(|(p, _)| p)
                            .collect()
                    };
                    let scope_by_anchor =
                        |ap: usize, fallback_all: Option<Vec<usize>>| -> Vec<usize> {
                            let scope_end = anchor_block_end(&content, ap);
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
                    let pos = found[0];
                    let touches_eof = pos + old.len() == content.len();
                    if (old_no_newline || new_no_newline) && !touches_eof {
                        return Err(Failure::invalid(format!(
                            "No-newline-at-EOF marker only applies at the end of {name}"
                        )));
                    }
                    let ending = content[pos..pos + old.len()]
                        .iter()
                        .find(|l| !l.ending.is_empty())
                        .map(|l| l.ending)
                        .unwrap_or(default_ending);
                    let updated = new
                        .iter()
                        .map(|(body, source)| Line {
                            body: (*body).into(),
                            ending: source
                                .map(|n| content[pos + n].ending)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(ending),
                        })
                        .collect::<Vec<_>>();
                    if touches_eof {
                        if new_no_newline {
                            trailing = false;
                        } else if old_no_newline {
                            trailing = true;
                        }
                    }
                    line_delta += updated.len() as isize - old.len() as isize;
                    cursor = pos + updated.len();
                    content.splice(pos..pos + old.len(), updated);
                }
                if hunks == 0 && destination.is_none() {
                    return Err(Failure::invalid(
                        "Update requires an @@ hunk or a move destination",
                    ));
                }
                if let Some(last) = content.last_mut() {
                    if !trailing {
                        last.ending = "";
                    } else if last.ending.is_empty() {
                        last.ending = default_ending;
                    }
                }
                let mut updated = if bom {
                    "\u{feff}".to_owned()
                } else {
                    String::new()
                };
                for line in content {
                    updated.push_str(&line.body);
                    updated.push_str(line.ending);
                }
                let after = Some(updated.into_bytes());
                if let Some(to) = destination {
                    changes.push(Change {
                        path,
                        before,
                        after: None,
                    });
                    changes.push(Change {
                        path: to,
                        before: None,
                        after,
                    });
                } else {
                    changes.push(Change {
                        path,
                        before,
                        after,
                    });
                }
            }
        }
        if changes.len() > 100
            || changes
                .iter()
                .map(|c| {
                    c.before.as_ref().map_or(0, Vec::len) + c.after.as_ref().map_or(0, Vec::len)
                })
                .sum::<usize>()
                > 64 * 1024 * 1024
        {
            return Err(Failure::invalid("Patch exceeds 100 changes or 64 MiB"));
        }
    }
    if changes.is_empty() {
        return Err(Failure::invalid("Empty patch"));
    }
    changes.sort_by_key(|c| c.after.is_none());
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn apply(cwd: &Path, v: &Value) -> anyhow::Result<crate::changes::Receipt> {
        let mut v = v.clone();
        if v.get("expected_sha256").is_none() {
            let hashes = fs::read_dir(cwd)?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_file())
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        json!(crate::files::hash(&fs::read(e.path()).unwrap())),
                    )
                })
                .collect::<serde_json::Map<_, _>>();
            v["expected_sha256"] = Value::Object(hashes);
        }
        let args = serde_json::from_value(v)?;
        let policy = crate::policy::Policy::unrestricted_for_test(cwd);
        Ok(crate::changes::execute(
            &super::plan(cwd, &args, &policy)?,
            args.preview,
        )?)
    }
    #[test]
    fn validates_every_file_before_writing_and_preserves_crlf() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a"), "one\r\ntwo\r\n").unwrap();
        let bad = json!({"patch":"*** Begin Patch\n*** Add File: new\n+hello\n*** Update File: a\n@@\n-missing\n+bad\n*** End Patch"});
        assert!(apply(d.path(), &bad).is_err());
        assert!(!d.path().join("new").exists());
        let good = json!({"patch":"*** Begin Patch\n*** Update File: a\n@@\n one\n-two\n+three\n*** Add File: new\n+hello\n*** End Patch"});
        apply(d.path(), &good).unwrap();
        assert_eq!(fs::read(d.path().join("a")).unwrap(), b"one\r\nthree\r\n");
        assert_eq!(fs::read(d.path().join("new")).unwrap(), b"hello\n");
        assert!(
            apply(
                d.path(),
                &json!({"patch":"*** Begin Patch\n*** Delete File: ../outside\n*** End Patch"})
            )
            .is_err()
        );
    }
    #[test]
    fn unique_context_hash_move_and_delete() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a"), "x\nx\n").unwrap();
        assert!(
            apply(
                d.path(),
                &json!({"patch":"*** Begin Patch\n*** Update File: a\n@@\n-x\n+y\n*** End Patch"})
            )
            .is_err()
        );
        let p =
            "*** Begin Patch\n*** Update File: a\n*** Move to: b\n@@\n x\n-x\n+y\n*** End Patch";
        assert!(
            apply(
                d.path(),
                &json!({"patch":p,"expected_sha256":{"a":"stale"}})
            )
            .is_err()
        );
        apply(d.path(), &json!({"patch":p})).unwrap();
        assert!(!d.path().join("a").exists());
        assert_eq!(fs::read_to_string(d.path().join("b")).unwrap(), "x\ny\n");
        apply(
            d.path(),
            &json!({"patch":"*** Begin Patch\n*** Delete File: b\n*** End Patch"}),
        )
        .unwrap();
        assert!(!d.path().join("b").exists());
    }
    #[test]
    fn mixed_line_endings_bom_and_missing_final_newline_survive_contextual_edits() {
        let d = tempfile::tempdir().unwrap();
        let original = "\u{feff}one\r\ntwo\nthree\r\nlast";
        fs::write(d.path().join("a"), original).unwrap();
        let patch =
            "*** Begin Patch\n*** Update File: a\n@@\n one\n-two\n+TWO\n three\n*** End Patch";
        let preview = apply(d.path(), &json!({"patch":patch,"preview":true})).unwrap();
        assert!(preview.preview);
        assert_eq!(fs::read_to_string(d.path().join("a")).unwrap(), original);
        apply(d.path(), &json!({"patch":patch})).unwrap();
        assert_eq!(
            fs::read_to_string(d.path().join("a")).unwrap(),
            "\u{feff}one\r\nTWO\nthree\r\nlast"
        );
    }
    #[test]
    fn anchor_disambiguates_hunks_and_windows_hash_keys_normalize() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let original = "impl A {\n    fn run() {\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        work();\n    }\n}\n";
        fs::write(sub.join("code.rs"), original).unwrap();
        let sha = crate::files::hash(original.as_bytes());
        // Leading/trailing blank lines, backslash key vs forward-slash header, and @@ anchor.
        let patch = "\n*** Begin Patch\n*** Update File: sub/code.rs\n@@ impl B\n-        work();\n+        work_b();\n*** End Patch\n\n";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": patch,
            "expected_sha256": { "sub\\code.rs": sha }
        }))
        .unwrap();
        let policy = crate::policy::Policy::unrestricted_for_test(d.path());
        changes::execute(&super::plan(d.path(), &args, &policy).unwrap(), false).unwrap();
        let updated = fs::read_to_string(sub.join("code.rs")).unwrap();
        assert!(updated.contains("impl A {\n    fn run() {\n        work();"));
        assert!(updated.contains("impl B {\n    fn run() {\n        work_b();"));
        // Inline short @hash on header works without expected_sha256 map
        let short = &crate::files::hash(updated.as_bytes())[..12];
        let inline_patch = format!(
            "*** Begin Patch\n*** Update File: sub/code.rs @{short}\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch"
        );
        let inline_args: PatchArgs =
            serde_json::from_value(json!({"patch": inline_patch})).unwrap();
        changes::execute(
            &super::plan(d.path(), &inline_args, &policy).unwrap(),
            false,
        )
        .unwrap();
        assert!(
            fs::read_to_string(sub.join("code.rs"))
                .unwrap()
                .contains("work_a();")
        );
    }
    #[test]
    fn unified_diff_format_and_quoted_expected_sha256_keys_work() {
        let d = tempfile::tempdir().unwrap();
        let policy = crate::policy::Policy::unrestricted_for_test(d.path());
        fs::create_dir_all(d.path().join("chapters")).unwrap();
        let orig = "line1\nline2\nline3\n";
        fs::write(d.path().join("chapters/a.py"), orig).unwrap();
        fs::write(d.path().join("chapters/old.py"), "bye\n").unwrap();
        let sha_a = &crate::files::hash(orig.as_bytes())[..12];
        let sha_old = &crate::files::hash(b"bye\n")[..12];

        // Standard git/unified diff + accidental quoted JSON keys (observed in real agent logs)
        let udiff = "\
diff --git a/chapters/a.py b/chapters/a.py
index 1111111..2222222 100644
--- a/chapters/a.py
+++ b/chapters/a.py
@@ -1,3 +1,3 @@
 line1
-line2
+line2_updated
 line3
--- /dev/null
+++ b/chapters/added.py
@@ -0,0 +1,2 @@
+hello
+world
--- a/chapters/old.py
+++ /dev/null
@@ -1 +0,0 @@
-bye
";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": udiff,
            "expected_sha256": {
                "\"chapters/a.py\"": sha_a,
                "'chapters/old.py'": sha_old
            }
        }))
        .unwrap();
        let planned = super::plan(d.path(), &args, &policy).unwrap();
        let receipt = changes::execute(&planned, false).unwrap();
        assert!(receipt.success, "{receipt:?}");
        assert_eq!(
            fs::read_to_string(d.path().join("chapters/a.py")).unwrap(),
            "line1\nline2_updated\nline3\n"
        );
        assert_eq!(
            fs::read_to_string(d.path().join("chapters/added.py")).unwrap(),
            "hello\nworld\n"
        );
        assert!(!d.path().join("chapters/old.py").exists());
    }

    #[test]
    fn unified_diff_deleting_double_dash_line_does_not_end_hunk() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        let initial = "SELECT 1;\n-- old comment\nSELECT 2;\n";
        fs::write(d.path().join("query.sql"), initial).unwrap();
        let sha = &crate::files::hash(initial.as_bytes())[..12];
        let udiff = "\
--- a/query.sql
+++ b/query.sql
@@ -1,3 +1,2 @@
 SELECT 1;
--- old comment
 SELECT 2;
";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": udiff,
            "expected_sha256": { "query.sql": sha }
        }))
        .unwrap();
        let planned = super::plan(d.path(), &args, &policy).unwrap();
        let receipt = changes::execute(&planned, false).unwrap();
        assert!(receipt.success, "{receipt:?}");
        assert_eq!(
            fs::read_to_string(d.path().join("query.sql")).unwrap(),
            "SELECT 1;\nSELECT 2;\n"
        );
    }

    #[test]
    fn unified_diff_paired_prefixes_counted_hunks_blank_lines_and_anchor_fallback() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        fs::create_dir_all(d.path().join("a")).unwrap();
        let initial = "first\n-- old\nlast\n";
        fs::write(d.path().join("a/file.sql"), initial).unwrap();
        let sha = &crate::files::hash(initial.as_bytes())[..12];

        // Non-git paths both starting with `a/` must NOT strip `a/` into a move;
        // `-- old` followed by `++ new` inside a counted hunk must NOT split the hunk;
        // trailing blank line between files must NOT become context.
        let udiff = "\
--- a/file.sql
+++ a/file.sql
@@ -1,3 +1,3 @@
 first
--- old
+++ new
 last

--- /dev/null
+++ b/added.txt
@@ -0,0 +1,1 @@
+ok
";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": udiff,
            "expected_sha256": { "a/file.sql": sha }
        }))
        .unwrap();
        let planned = super::plan(d.path(), &args, &policy).unwrap();
        let receipt = changes::execute(&planned, false).unwrap();
        assert!(receipt.success, "{receipt:?}");
        assert_eq!(
            fs::read_to_string(d.path().join("a/file.sql")).unwrap(),
            "first\n++ new\nlast\n"
        );
        assert_eq!(
            fs::read_to_string(d.path().join("added.txt")).unwrap(),
            "ok\n"
        );

        // Anchor that appears AFTER the hunk context falls back to cursor cleanly
        let anchor_file = "target_line\nother\nANCHOR_BELOW\n";
        fs::write(d.path().join("fb.txt"), anchor_file).unwrap();
        let sha_fb = &crate::files::hash(anchor_file.as_bytes())[..12];
        let fb_patch = "*** Begin Patch\n*** Update File: fb.txt\n@@ ANCHOR_BELOW\n-target_line\n+TARGET_LINE\n*** End Patch";
        let fb_args: PatchArgs = serde_json::from_value(json!({
            "patch": fb_patch,
            "expected_sha256": { "fb.txt": sha_fb }
        }))
        .unwrap();
        let planned = super::plan(d.path(), &fb_args, &policy).unwrap();
        changes::execute(&planned, false).unwrap();
        assert_eq!(
            fs::read_to_string(d.path().join("fb.txt")).unwrap(),
            "TARGET_LINE\nother\nANCHOR_BELOW\n"
        );
    }

    #[test]
    fn p1_7_git_pure_renames_c_quoted_paths_and_header_only_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());

        // 1. Pure 100% rename + normal edit in the same multi-file git diff, plus <100% rename with hunks.
        fs::write(d.path().join("old_name.txt"), "pure rename body\n").unwrap();
        fs::write(d.path().join("edit_me.txt"), "v1\n").unwrap();
        fs::write(d.path().join("partial_old.txt"), "line1\nline2\n").unwrap();
        fs::write(d.path().join("empty_del.txt"), "").unwrap();

        let sha_old = crate::files::hash(b"pure rename body\n");
        let sha_edit = crate::files::hash(b"v1\n");
        let sha_partial = crate::files::hash(b"line1\nline2\n");
        let sha_empty_del = crate::files::hash(b"");

        let diff = "\
diff --git a/old_name.txt b/new_name.txt
similarity index 100%
rename from old_name.txt
rename to new_name.txt
diff --git a/partial_old.txt b/partial_new.txt
similarity index 75%
rename from partial_old.txt
rename to partial_new.txt
--- a/partial_old.txt
+++ b/partial_new.txt
@@ -1,2 +1,2 @@
 line1
-line2
+line2_mod
diff --git a/empty_new.txt b/empty_new.txt
new file mode 100644
index 0000000..e69de29
diff --git a/empty_del.txt b/empty_del.txt
deleted file mode 100644
index e69de29..0000000
diff --git a/edit_me.txt b/edit_me.txt
index 1111111..2222222 100644
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v1
+v2
";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": diff,
            "expected_sha256": {
                "old_name.txt": sha_old,
                "edit_me.txt": sha_edit,
                "partial_old.txt": sha_partial,
                "empty_del.txt": sha_empty_del,
            }
        }))
        .unwrap();
        let planned = super::plan(d.path(), &args, &policy).unwrap();
        changes::execute(&planned, false).unwrap();

        assert!(!d.path().join("old_name.txt").exists());
        assert_eq!(
            fs::read_to_string(d.path().join("new_name.txt")).unwrap(),
            "pure rename body\n"
        );
        assert!(!d.path().join("partial_old.txt").exists());
        assert_eq!(
            fs::read_to_string(d.path().join("partial_new.txt")).unwrap(),
            "line1\nline2_mod\n"
        );
        assert_eq!(fs::read(d.path().join("empty_new.txt")).unwrap(), b"");
        assert!(!d.path().join("empty_del.txt").exists());
        assert_eq!(
            fs::read_to_string(d.path().join("edit_me.txt")).unwrap(),
            "v2\n"
        );

        // 2. Rename with literal a/ and b/ directory names must NOT strip prefixes, and C-quoted paths work.
        fs::create_dir_all(d.path().join("a")).unwrap();
        fs::create_dir_all(d.path().join("b")).unwrap();
        fs::write(d.path().join("a/keep_prefix.rs"), "fn f() {}\n").unwrap();
        let sha_keep = crate::files::hash(b"fn f() {}\n");
        let prefix_diff = "\
diff --git a/a/keep_prefix.rs b/b/keep_prefix.rs
similarity index 100%
rename from a/keep_prefix.rs
rename to b/keep_prefix.rs
";
        let args_prefix: PatchArgs = serde_json::from_value(json!({
            "patch": prefix_diff,
            "expected_sha256": { "a/keep_prefix.rs": sha_keep }
        }))
        .unwrap();
        changes::execute(
            &super::plan(d.path(), &args_prefix, &policy).unwrap(),
            false,
        )
        .unwrap();
        assert!(!d.path().join("a/keep_prefix.rs").exists());
        assert_eq!(
            fs::read_to_string(d.path().join("b/keep_prefix.rs")).unwrap(),
            "fn f() {}\n"
        );

        #[cfg(unix)]
        {
            fs::create_dir_all(d.path().join("dir")).unwrap();
            let quoted_src = "dir/with \"quote\".rs";
            let quoted_dst = "dir/renamed \"quote\".rs";
            fs::write(d.path().join(quoted_src), "quoted\n").unwrap();
            let sha_q = crate::files::hash(b"quoted\n");
            let qdiff = "\
diff --git \"a/dir/with \\\"quote\\\".rs\" \"b/dir/renamed \\\"quote\\\".rs\"
similarity index 100%
rename from \"dir/with \\\"quote\\\".rs\"
rename to \"dir/renamed \\\"quote\\\".rs\"
";
            let args_q: PatchArgs = serde_json::from_value(json!({
                "patch": qdiff,
                "expected_sha256": { (quoted_src): sha_q }
            }))
            .unwrap();
            changes::execute(&super::plan(d.path(), &args_q, &policy).unwrap(), false).unwrap();
            assert!(!d.path().join(quoted_src).exists());
            assert_eq!(
                fs::read_to_string(d.path().join(quoted_dst)).unwrap(),
                "quoted\n"
            );
        }

        // 3. Fail-closed on pure mode-only (chmod) diff and binary diff, even inside multi-file patches.
        let sha_edit2 = crate::files::hash(b"v2\n");
        let chmod_diff = "\
diff --git a/edit_me.txt b/edit_me.txt
old mode 100644
new mode 100755
diff --git a/edit_me.txt b/edit_me.txt
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v2
+v3
";
        let args_chmod: PatchArgs = serde_json::from_value(json!({
            "patch": chmod_diff,
            "expected_sha256": { "edit_me.txt": sha_edit2 }
        }))
        .unwrap();
        let err_chmod = super::plan(d.path(), &args_chmod, &policy)
            .err()
            .expect("expected error");
        assert!(
            err_chmod.message.contains("chmod") || err_chmod.message.contains("mode"),
            "{err_chmod:?}"
        );

        let bin_diff = "\
diff --git a/img.png b/img.png
index 1111111..2222222 100644
Binary files a/img.png and b/img.png differ
diff --git a/edit_me.txt b/edit_me.txt
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v2
+v3
";
        let args_bin: PatchArgs = serde_json::from_value(json!({
            "patch": bin_diff,
            "expected_sha256": { "edit_me.txt": sha_edit2 }
        }))
        .unwrap();
        let err_bin = super::plan(d.path(), &args_bin, &policy)
            .err()
            .expect("expected error");
        assert!(err_bin.message.contains("Binary"), "{err_bin:?}");
    }

    #[test]
    fn p1_12_unified_old_start_disambiguation_and_anchor_scoping() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());

        // 1. Unified diff old_start + cumulative line_delta disambiguates duplicate blocks.
        let dup_src = "top\nfoo\nmid\nfoo\nend\n";
        fs::write(d.path().join("dup.txt"), dup_src).unwrap();
        let sha_dup = crate::files::hash(dup_src.as_bytes());
        let udiff = "\
--- a/dup.txt
+++ b/dup.txt
@@ -1,2 +1,4 @@
 top
+extra1
+extra2
 foo
@@ -4,1 +6,1 @@
-foo
+FOO_SECOND
";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": udiff,
            "expected_sha256": { "dup.txt": sha_dup }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read_to_string(d.path().join("dup.txt")).unwrap(),
            "top\nextra1\nextra2\nfoo\nmid\nFOO_SECOND\nend\n"
        );

        // 2. Unique context match still succeeds even when old_start drifted.
        let drift_src = "a\nb\nunique_line\nd\n";
        fs::write(d.path().join("drift.txt"), drift_src).unwrap();
        let sha_drift = crate::files::hash(drift_src.as_bytes());
        let drifted_ok = "\
--- a/drift.txt
+++ b/drift.txt
@@ -99,1 +99,1 @@
-unique_line
+UNIQUE_LINE
";
        let args_drift: PatchArgs = serde_json::from_value(json!({
            "patch": drifted_ok,
            "expected_sha256": { "drift.txt": sha_drift }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args_drift, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read_to_string(d.path().join("drift.txt")).unwrap(),
            "a\nb\nUNIQUE_LINE\nd\n"
        );

        // 3. Ambiguous match with drifted old_start that does NOT match any candidate must NOT pick nearest.
        let amb_src = "dup\nx\ndup\n";
        fs::write(d.path().join("amb.txt"), amb_src).unwrap();
        let sha_amb = crate::files::hash(amb_src.as_bytes());
        let drifted_amb = "\
--- a/amb.txt
+++ b/amb.txt
@@ -2,1 +2,1 @@
-dup
+DUP
";
        let args_amb: PatchArgs = serde_json::from_value(json!({
            "patch": drifted_amb,
            "expected_sha256": { "amb.txt": sha_amb }
        }))
        .unwrap();
        let err_amb = super::plan(d.path(), &args_amb, &policy)
            .err()
            .expect("expected error");
        assert_eq!(err_amb.code, Code::AmbiguousMatch, "{err_amb:?}");

        // 4. Positive: @@ anchor scopes to earlier identical block before next same-indent header.
        let blocks_src = "impl A {\n    fn run() {\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        work();\n    }\n}\n";
        fs::write(d.path().join("blocks.rs"), blocks_src).unwrap();
        let sha_blocks = crate::files::hash(blocks_src.as_bytes());
        let patch_a = "*** Begin Patch\n*** Update File: blocks.rs\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch";
        let args_a: PatchArgs = serde_json::from_value(json!({
            "patch": patch_a,
            "expected_sha256": { "blocks.rs": sha_blocks }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args_a, &policy).unwrap(), false).unwrap();
        let after_a = fs::read_to_string(d.path().join("blocks.rs")).unwrap();
        assert!(after_a.contains("impl A {\n    fn run() {\n        work_a();"));
        assert!(after_a.contains("impl B {\n    fn run() {\n        work();"));

        // 5. Negative: genuine ambiguity INSIDE the same anchored block is still rejected.
        let same_block_src = "impl A {\n    fn run() {\n        work();\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        other();\n    }\n}\n";
        fs::write(d.path().join("same.rs"), same_block_src).unwrap();
        let sha_same = crate::files::hash(same_block_src.as_bytes());
        let patch_same = "*** Begin Patch\n*** Update File: same.rs\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch";
        let args_same: PatchArgs = serde_json::from_value(json!({
            "patch": patch_same,
            "expected_sha256": { "same.rs": sha_same }
        }))
        .unwrap();
        let err_same = super::plan(d.path(), &args_same, &policy)
            .err()
            .expect("expected error");
        assert_eq!(err_same.code, Code::AmbiguousMatch, "{err_same:?}");
    }

    #[test]
    fn p1_13_no_newline_at_eof_add_remove_and_crlf_preservation() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());

        // 1. Add file without trailing newline via unified diff.
        let add_diff = "\
--- /dev/null
+++ b/no_nl.txt
@@ -0,0 +1,2 @@
+first
+second
\\ No newline at end of file
";
        let args_add: PatchArgs = serde_json::from_value(json!({ "patch": add_diff })).unwrap();
        changes::execute(&super::plan(d.path(), &args_add, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read(d.path().join("no_nl.txt")).unwrap(),
            b"first\nsecond"
        );

        // 2. Remove trailing newline on LF file.
        fs::write(d.path().join("lf.txt"), "a\nb\n").unwrap();
        let sha_lf = crate::files::hash(b"a\nb\n");
        let rm_nl = "\
--- a/lf.txt
+++ b/lf.txt
@@ -1,2 +1,2 @@
 a
-b
+b
\\ No newline at end of file
";
        let args_rm: PatchArgs = serde_json::from_value(json!({
            "patch": rm_nl,
            "expected_sha256": { "lf.txt": sha_lf }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args_rm, &policy).unwrap(), false).unwrap();
        assert_eq!(fs::read(d.path().join("lf.txt")).unwrap(), b"a\nb");

        // 3. Add trailing newline back on CRLF file -> must use `\r\n`, not `\n`.
        fs::write(d.path().join("crlf.txt"), "a\r\nb").unwrap();
        let sha_crlf = crate::files::hash(b"a\r\nb");
        let add_nl = "\
--- a/crlf.txt
+++ b/crlf.txt
@@ -1,2 +1,2 @@
 a
-b
\\ No newline at end of file
+b
";
        let args_crlf: PatchArgs = serde_json::from_value(json!({
            "patch": add_nl,
            "expected_sha256": { "crlf.txt": sha_crlf }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args_crlf, &policy).unwrap(), false).unwrap();
        assert_eq!(fs::read(d.path().join("crlf.txt")).unwrap(), b"a\r\nb\r\n");

        // 4. Keep no trailing newline when both old and new lack it.
        fs::write(d.path().join("keep_no_nl.txt"), "a\nold").unwrap();
        let sha_keep = crate::files::hash(b"a\nold");
        let keep_diff = "\
--- a/keep_no_nl.txt
+++ b/keep_no_nl.txt
@@ -1,2 +1,2 @@
 a
-old
\\ No newline at end of file
+new
\\ No newline at end of file
";
        let args_keep: PatchArgs = serde_json::from_value(json!({
            "patch": keep_diff,
            "expected_sha256": { "keep_no_nl.txt": sha_keep }
        }))
        .unwrap();
        changes::execute(&super::plan(d.path(), &args_keep, &policy).unwrap(), false).unwrap();
        assert_eq!(
            fs::read(d.path().join("keep_no_nl.txt")).unwrap(),
            b"a\nnew"
        );
    }

    #[test]
    fn p2_3_case_folding_key_and_normalize_hash_key() {
        let k1 = key(Path::new("Dir/File.RS"));
        let k2 = key(Path::new("dir/file.rs"));
        let h1 = normalize_hash_key("./Dir\\File.RS");
        let h2 = normalize_hash_key("dir/file.rs");
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(k1, k2);
            assert_eq!(h1, h2);
        } else {
            assert_ne!(k1, k2);
            assert_eq!(h1, "Dir/File.RS");
            assert_eq!(h2, "dir/file.rs");
        }
    }

    #[test]
    fn git_copy_with_hunks_fails_closed_instead_of_moving() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src.txt");
        let dst = d.path().join("dst.txt");
        fs::write(&src, "line1\nline2\n").unwrap();
        let p = crate::policy::Policy::unrestricted_for_test(d.path());
        let diff = "diff --git a/src.txt b/dst.txt\nsimilarity index 80%\ncopy from src.txt\ncopy to dst.txt\n--- a/src.txt\n+++ b/dst.txt\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2_mod\n";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": diff,
            "expected_sha256": { "src.txt": crate::files::hash(b"line1\nline2\n") }
        }))
        .unwrap();
        let err = super::plan(d.path(), &args, &p).err().unwrap();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(src.exists());
        assert!(!dst.exists());
    }

    #[test]
    fn c_quoted_path_rejects_newline_injection_and_malformed_quotes() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a.txt"), "hello\n").unwrap();
        let p = crate::policy::Policy::unrestricted_for_test(d.path());
        let injected = "diff --git a/a.txt \"b/x\\n*** Add File: pwned.txt\\n+owned\"\nsimilarity index 100%\nrename from a.txt\nrename to \"x\\n*** Add File: pwned.txt\\n+owned\"\n";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": injected,
            "expected_sha256": { "a.txt": crate::files::hash(b"hello\n") }
        }))
        .unwrap();
        let err = super::plan(d.path(), &args, &p).err().unwrap();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(unescape_git_path("\"unclosed").is_none());
        assert!(unescape_git_path("\"inner\"quote\"").is_none());
        assert!(unescape_git_path("\"nul\\000byte\"").is_none());
    }

    #[test]
    fn unified_diff_old_start_overrides_stale_xfuncname_anchor() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("lib.rs");
        let content = "fn first() {\n    do_work();\n}\n\nmacro_block! {\n    do_work();\n}\n";
        fs::write(&f, content).unwrap();
        let p = crate::policy::Policy::unrestricted_for_test(d.path());
        let diff = "--- a/lib.rs\n+++ b/lib.rs\n@@ -6,1 +6,1 @@ fn first() {\n-    do_work();\n+    do_other();\n";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": diff,
            "expected_sha256": { "lib.rs": crate::files::hash(content.as_bytes()) }
        }))
        .unwrap();
        let plan_res = super::plan(d.path(), &args, &p).unwrap();
        let after = String::from_utf8(plan_res[0].after.clone().unwrap()).unwrap();
        assert_eq!(
            after,
            "fn first() {\n    do_work();\n}\n\nmacro_block! {\n    do_other();\n}\n"
        );
    }

    #[test]
    fn non_eof_hunk_with_no_newline_marker_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f.txt");
        fs::write(&f, "foo\nbar\n").unwrap();
        let p = crate::policy::Policy::unrestricted_for_test(d.path());
        let diff =
            "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-foo\n+FOO\n\\ No newline at end of file\n";
        let args: PatchArgs = serde_json::from_value(json!({
            "patch": diff,
            "expected_sha256": { "f.txt": crate::files::hash(b"foo\nbar\n") }
        }))
        .unwrap();
        let err = super::plan(d.path(), &args, &p).err().unwrap();
        assert_eq!(err.code, Code::InvalidArguments);
    }
}
