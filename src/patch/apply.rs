use super::{
    Line,
    hunk::{locate_hunk_match, parse_update_hunk},
    parse::key,
};
use crate::{
    changes::{self, Change},
    error::{Code, Failure, Result},
    policy::Policy,
};
use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
};

pub(super) struct PlanCtx<'a> {
    pub(super) cwd: &'a Path,
    pub(super) canonical_cwd: &'a Path,
    pub(super) policy: &'a Policy,
}

fn lines(s: &str) -> Vec<Line<'_>> {
    s.split_inclusive('\n')
        .map(|s| {
            if let Some(body) = s.strip_suffix("\r\n") {
                Line {
                    body,
                    ending: "\r\n",
                }
            } else if let Some(body) = s.strip_suffix('\n') {
                Line { body, ending: "\n" }
            } else {
                Line {
                    body: s,
                    ending: "",
                }
            }
        })
        .collect()
}

pub(super) fn target(
    cwd: &Path,
    canonical_cwd: &Path,
    name: &str,
    policy: &Policy,
) -> Result<PathBuf> {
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

pub(super) fn plan_add_file(
    patch: &[&str],
    i: &mut usize,
    path: PathBuf,
    before: Option<Vec<u8>>,
) -> Result<Change> {
    let mut text = String::new();
    let mut no_trailing_nl = false;
    while *i + 1 < patch.len() && !patch[*i].starts_with("*** ") {
        if patch[*i].starts_with("\\ No newline") {
            no_trailing_nl = true;
            *i += 1;
            continue;
        }
        no_trailing_nl = false;
        text.push_str(
            patch[*i]
                .strip_prefix('+')
                .ok_or_else(|| Failure::invalid("Added lines must begin with +"))?,
        );
        text.push('\n');
        *i += 1;
    }
    if no_trailing_nl {
        text.pop();
    }
    Ok(Change {
        path,
        before,
        after: Some(text.into_bytes()),
        matched_by: None,
    })
}

pub(super) fn plan_update_file(
    ctx: &PlanCtx<'_>,
    patch: &[&str],
    i: &mut usize,
    name: &str,
    path: PathBuf,
    before: Option<Vec<u8>>,
    seen: &mut HashSet<String>,
) -> Result<Vec<Change>> {
    let before_bytes = before.as_deref().ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            format!("Patch source not found: {name}"),
            "Read the source before preparing a patch.",
        )
    })?;
    let original = changes::text(before_bytes)?;
    let (original, bom) = if let Some(s) = original.strip_prefix('\u{feff}') {
        (s, true)
    } else {
        (original, false)
    };
    let mut trailing = original.is_empty() || original.ends_with('\n');
    let mut content = lines(original);
    let default_ending = content
        .iter()
        .find(|l| !l.ending.is_empty())
        .map(|l| l.ending)
        .unwrap_or("\n");
    let destination =
        if let Some(dest_name) = patch.get(*i).and_then(|l| l.strip_prefix("*** Move to: ")) {
            *i += 1;
            let p = target(ctx.cwd, ctx.canonical_cwd, dest_name, ctx.policy)?;
            if !seen.insert(key(&p)) || changes::bytes_no_follow_leaf(&p)?.is_some() {
                return Err(Failure::conflict("Move target exists or is duplicated"));
            }
            Some(p)
        } else {
            None
        };
    let mut cursor = 0;
    let mut hunks = 0;
    let mut line_delta: isize = 0;
    while *i + 1 < patch.len() && patch[*i].starts_with("@@") {
        let hunk = parse_update_hunk(patch, i)?;
        let expected_pos = hunk
            .old_start
            .and_then(|s| s.checked_add_signed(line_delta));
        hunks += 1;
        let pos = locate_hunk_match(&content, cursor, &hunk, expected_pos, name)?;
        let touches_eof = pos + hunk.old.len() == content.len();
        if (hunk.old_no_newline || hunk.new_no_newline) && !touches_eof {
            return Err(Failure::invalid(format!(
                "No-newline-at-EOF marker only applies at the end of {name}"
            )));
        }
        let ending = content[pos..pos + hunk.old.len()]
            .iter()
            .find(|l| !l.ending.is_empty())
            .map(|l| l.ending)
            .unwrap_or(default_ending);
        let updated = hunk
            .new
            .iter()
            .map(|line| Line {
                body: line
                    .context_source
                    .map(|n| content[pos + n].body)
                    .unwrap_or(line.body),
                ending: line
                    .ending_source
                    .map(|n| content[pos + n].ending)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(ending),
            })
            .collect::<Vec<_>>();
        if touches_eof {
            if hunk.new_no_newline {
                trailing = false;
            } else if hunk.old_no_newline {
                trailing = true;
            }
        }
        line_delta += updated.len() as isize - hunk.old.len() as isize;
        cursor = pos + updated.len();
        content.splice(pos..pos + hunk.old.len(), updated);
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
    let exact: usize = (if bom { 3 } else { 0 })
        + content
            .iter()
            .map(|l| l.body.len() + l.ending.len())
            .sum::<usize>();
    let mut updated = String::with_capacity(exact);
    if bom {
        updated.push('\u{feff}');
    }
    for line in content {
        updated.push_str(line.body);
        updated.push_str(line.ending);
    }
    let after = Some(updated.into_bytes());
    if let Some(to) = destination {
        Ok(vec![
            Change {
                path,
                before,
                after: None,
                matched_by: None,
            },
            Change {
                path: to,
                before: None,
                after,
                matched_by: None,
            },
        ])
    } else {
        Ok(vec![Change {
            path,
            before,
            after,
            matched_by: None,
        }])
    }
}
