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
    } else {
        p.into_owned()
    }
}
fn normalize_hash_key(name: &str) -> String {
    let trimmed = name.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let mut s = trimmed.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/")
        && !rest.starts_with("UNC/")
    {
        s = rest.to_owned();
    }
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    if cfg!(windows) { s.to_lowercase() } else { s }
}

fn parse_unified_path<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(prefix)?;
    // Strip optional timestamp after a tab (e.g. `--- a/foo.py\t2026-12-14 ...`)
    let raw = rest.split('\t').next().unwrap_or(rest).trim();
    let unquoted = raw.trim_matches('"');
    if unquoted.is_empty() {
        return None;
    }
    Some(unquoted)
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

/// Translate standard Unified Diff (`--- a/path` / `+++ b/path` / `@@ ... @@`) into
/// Reach's strict `*** Begin Patch` format so both patch dialects pass through the
/// exact same path safety, version guard, and contextual matching pipeline.
fn convert_unified_diff(raw: &str) -> Option<String> {
    let lines: Vec<&str> = raw.trim_matches(['\r', '\n']).lines().collect();
    let mut out = String::from("*** Begin Patch\n");
    let mut blocks = 0usize;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("diff --git ")
            || line.starts_with("index ")
            || line.starts_with("old mode ")
            || line.starts_with("new mode ")
            || line.starts_with("new file mode ")
            || line.starts_with("deleted file mode ")
            || line.starts_with("similarity index ")
            || line.starts_with("rename from ")
            || line.starts_with("rename to ")
            || line.is_empty()
        {
            i += 1;
            continue;
        }
        let raw_old = parse_unified_path(line, "--- ")?;
        if i + 1 >= lines.len() {
            return None;
        }
        let raw_new = parse_unified_path(lines[i + 1], "+++ ")?;
        let (old_path, new_path) = strip_paired_git_prefixes(raw_old, raw_new);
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
                            i += 1;
                            continue;
                        }
                        continue;
                    }
                    if l.starts_with("\\ No newline") {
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
                    return None;
                }
                if is_next_file_header(i) {
                    break;
                }
                if l.starts_with("@@") {
                    if let Some((old_c, new_c)) = parse_hunk_counts(l) {
                        if old_c != 0 {
                            return None;
                        }
                        rem_new = Some(new_c);
                    }
                    i += 1;
                    continue;
                }
                if l.starts_with("\\ No newline") || l.is_empty() {
                    i += 1;
                    continue;
                }
                if l.starts_with('+') {
                    out.push_str(l);
                    out.push('\n');
                    i += 1;
                    continue;
                }
                return None;
            }
            if rem_new.is_some_and(|r| r > 0) {
                return None;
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
                    return None;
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
                            i += 1;
                            continue;
                        }
                        continue;
                    }
                    if l.starts_with("\\ No newline") {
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
                    return None;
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
                if l.starts_with("\\ No newline") || l.is_empty() {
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
                return None;
            }
        }
    }
    if blocks == 0 {
        return None;
    }
    out.push_str("*** End Patch");
    Some(out)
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
    } else if let Some(converted) = convert_unified_diff(trimmed_patch) {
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
                while i + 1 < patch.len() && !patch[i].starts_with("*** ") {
                    text.push_str(
                        patch[i]
                            .strip_prefix('+')
                            .ok_or_else(|| Failure::invalid("Added lines must begin with +"))?,
                    );
                    text.push('\n');
                    i += 1;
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
                let trailing = original.ends_with('\n');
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
                while i + 1 < patch.len() && patch[i].starts_with("@@") {
                    let anchor = extract_anchor(patch[i]);
                    hunks += 1;
                    i += 1;
                    let mut old: Vec<&str> = Vec::new();
                    let mut new: Vec<(&str, Option<usize>)> = Vec::new();
                    let mut removed = VecDeque::new();
                    while i + 1 < patch.len()
                        && !patch[i].starts_with("@@")
                        && !patch[i].starts_with("*** ")
                    {
                        let line = patch[i];
                        i += 1;
                        let (prefix, text) = line
                            .split_at_checked(1)
                            .ok_or_else(|| Failure::invalid("Patch lines require a prefix"))?;
                        match prefix {
                            " " => {
                                removed.clear();
                                new.push((text, Some(old.len())));
                                old.push(text);
                            }
                            "-" => {
                                removed.push_back(old.len());
                                old.push(text);
                            }
                            "+" => new.push((
                                text,
                                removed.pop_front().or_else(|| old.len().checked_sub(1)),
                            )),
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
                    let search_start = if !anchor.is_empty() {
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
                        if anchors.len() == 1 {
                            anchors[0]
                        } else {
                            cursor
                        }
                    } else {
                        cursor
                    };
                    let find_from = |start: usize| -> Vec<usize> {
                        content
                            .windows(old.len())
                            .enumerate()
                            .filter(|(pos, w)| {
                                *pos >= start
                                    && w.iter().map(|l| l.body.as_str()).eq(old.iter().copied())
                                    && (!eof || pos + old.len() == content.len())
                            })
                            .map(|(p, _)| p)
                            .collect()
                    };
                    let mut found = find_from(search_start);
                    if found.is_empty() && search_start > cursor {
                        found = find_from(cursor);
                    }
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
                    cursor = pos + updated.len();
                    content.splice(pos..pos + old.len(), updated);
                }
                if hunks == 0 && destination.is_none() {
                    return Err(Failure::invalid(
                        "Update requires an @@ hunk or a move destination",
                    ));
                }
                if !trailing && let Some(last) = content.last_mut() {
                    last.ending = "";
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
}
