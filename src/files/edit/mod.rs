mod batch;
mod matching;
#[cfg(test)]
mod tests;

use batch::{
    apply_batch_line_range_edits, apply_batch_mixed_edits, apply_line_range_edit,
    resolve_batch_symbols, tag_err, validate_symbol_arg,
};
use matching::apply_single_edit;

use super::resolve;
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::{EditOp, FileEditSpec},
    policy::Policy,
};
use std::path::Path;

pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let content = &args.content;
    if content.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Content exceeds 16 MiB"));
    }
    changes::text(content.as_bytes())?;
    let before = changes::bytes_no_follow_leaf(&path)?;
    if let Some(expected) = args.expected_sha256.as_deref() {
        let old = before
            .as_ref()
            .ok_or_else(|| Failure::conflict("expected_sha256 requires an existing file"))?;
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if before.is_some() {
        return Err(Failure::conflict(
            "File already exists; read it first or pass expected_sha256 to overwrite/append",
        ));
    }
    let after = if args.append {
        let old_slice = before.as_deref().unwrap_or(&[]);
        let new_len = old_slice.len().saturating_add(content.len());
        if new_len > changes::MAX_FILE {
            return Err(Failure::invalid("Result exceeds 16 MiB"));
        }
        let mut buf = Vec::with_capacity(new_len);
        buf.extend_from_slice(old_slice);
        buf.extend_from_slice(content.as_bytes());
        buf
    } else {
        content.as_bytes().to_vec()
    };
    if after.len() > changes::MAX_FILE {
        return Err(Failure::invalid("Result exceeds 16 MiB"));
    }
    Ok(vec![changes::Change {
        path,
        before,
        after: Some(after),
        matched_by: None,
    }])
}

fn check_regular_source(op: &str, path: &Path, expected_sha256: Option<&str>) -> Result<Vec<u8>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(Failure::new(
                    Code::PermissionDenied,
                    format!("{op} target is a symbolic link"),
                    "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
                ));
            }
            if meta.is_dir() {
                return Err(Failure::invalid(format!(
                    "{op} supports a single regular file, not a directory"
                )));
            }
            if !meta.is_file() {
                return Err(Failure::invalid(format!(
                    "{op} supports a single regular file"
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Failure::new(
                Code::NotFound,
                format!(
                    "File not found: {}",
                    crate::util::clean_path(path).display()
                ),
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    let old = changes::bytes_no_follow_leaf(path)?.ok_or_else(|| {
        Failure::new(
            Code::NotFound,
            format!(
                "File not found: {}",
                crate::util::clean_path(path).display()
            ),
            "Check the path or list its parent directory.",
        )
    })?;
    changes::text(&old)?;
    if let Some(expected) = expected_sha256 {
        changes::verify(expected, &old)?;
    }
    Ok(old)
}

pub fn plan_delete(
    cwd: &Path,
    args: &crate::operation::DeleteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    if args.empty_dir {
        return Err(Failure::invalid(
            "empty_dir deletion must be executed through Hand, not the file journal planner",
        ));
    }
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let before = check_regular_source("Delete", &path, args.expected_sha256.as_deref())?;
    Ok(vec![changes::Change {
        path,
        before: Some(before),
        after: None,
        matched_by: None,
    }])
}

pub fn plan_rename(
    cwd: &Path,
    args: &crate::operation::RenameArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let from = resolve(cwd, &args.from);
    let to = resolve(cwd, &args.to);
    let from = policy.check_canonical_no_follow_leaf(&from)?;
    let to = policy.check_canonical_no_follow_leaf(&to)?;
    let before = check_regular_source("Rename", &from, args.expected_sha256.as_deref())?;
    match std::fs::symlink_metadata(&to) {
        Ok(meta) => {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(Failure::new(
                    Code::PermissionDenied,
                    "Rename destination is a symbolic link",
                    "Choose a new regular file path or use an explicit filesystem command.",
                ));
            }
            if meta.is_dir() {
                return Err(Failure::conflict(
                    "Rename destination is an existing directory",
                ));
            }
            if let (Ok(cf), Ok(ct)) = (std::fs::canonicalize(&from), std::fs::canonicalize(&to))
                && cf == ct
            {
                return Err(Failure::invalid(
                    "Rename source and destination refer to the same file (case-only renames require two steps or sh)",
                ));
            }
            return Err(Failure::conflict(
                "Rename destination already exists (refusing to overwrite)",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(vec![
        changes::Change {
            path: to,
            before: None,
            after: Some(before.clone()),
            matched_by: None,
        },
        changes::Change {
            path: from,
            before: Some(before),
            after: None,
            matched_by: None,
        },
    ])
}

struct SingleFileEdit<'a> {
    path: &'a str,
    old_string: Option<&'a str>,
    start_line: Option<crate::operation::Number<1, 4294967295>>,
    end_line: Option<crate::operation::Number<1, 4294967295>>,
    symbol: Option<&'a str>,
    new_string: Option<&'a str>,
    edits: Option<&'a [EditOp]>,
    expected_sha256: Option<&'a str>,
    replace_all: bool,
}

fn plan_single_file_edit(
    cwd: &Path,
    spec: SingleFileEdit<'_>,
    policy: &Policy,
) -> Result<changes::Change> {
    let path = resolve(cwd, spec.path);
    let path = policy.check_canonical_no_follow_leaf(&path)?;
    let display_path = crate::policy::clean_path(&path);
    let display_label = display_path.to_string_lossy();
    let before = changes::bytes_no_follow_leaf(&path)?.ok_or_else(|| {
        tag_err(
            &display_label,
            Failure::new(
                Code::NotFound,
                "Edit target not found",
                "Read the target first.",
            ),
            None,
        )
    })?;
    let expected_sha256 = spec.expected_sha256.ok_or_else(|| {
        Failure::invalid(
            "expected_sha256 is required for Edit (or read the file first in this session)",
        )
    })?;
    changes::verify(expected_sha256, &before).map_err(|err| tag_err(&display_label, err, None))?;
    let before_str = changes::text(&before).map_err(|err| tag_err(&display_label, err, None))?;
    let (body_str, has_bom) = match before_str.strip_prefix('\u{feff}') {
        Some(stripped) => (stripped, true),
        None => (before_str, false),
    };
    let has_single_range = spec.start_line.is_some() || spec.end_line.is_some();
    let (current, matched_by) = match (
        spec.edits,
        spec.old_string,
        has_single_range,
        spec.symbol,
        spec.new_string,
    ) {
        (Some(edits), None, false, None, None) => {
            let all_ranges = edits.iter().all(|op| {
                op.old_string.is_none()
                    && (op.start_line.is_some() || op.end_line.is_some() || op.symbol.is_some())
            });
            if all_ranges {
                let resolved_symbols = resolve_batch_symbols(
                    &path,
                    body_str,
                    edits,
                    spec.replace_all,
                    &display_label,
                )?;
                (
                    apply_batch_line_range_edits(
                        body_str,
                        edits,
                        &resolved_symbols,
                        &display_label,
                    )?,
                    None,
                )
            } else {
                apply_batch_mixed_edits(
                    &path,
                    body_str,
                    edits,
                    spec.replace_all,
                    &display_label,
                    &before,
                )?
            }
        }
        (None, None, false, Some(symbol), Some(new_string)) => {
            let query = validate_symbol_arg(symbol, false, false, spec.replace_all)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let parsed = crate::outline::extract(&path, body_str)
                .map_err(|err| tag_err(&display_label, err, None))?;
            let (s, e) = crate::outline::resolve_symbol_in(&path, body_str, &parsed, query)
                .map_err(|err| tag_err(&display_label, err, None))?;
            (
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(&display_label, err, None))?,
                None,
            )
        }
        (None, Some(old_string), false, None, Some(new_string)) => apply_single_edit(
            &path,
            body_str,
            old_string,
            new_string,
            spec.replace_all,
            &before,
        )
        .map_err(|err| tag_err(&display_label, err, None))?,
        (None, None, true, None, Some(new_string)) => {
            let s = spec
                .start_line
                .ok_or_else(|| {
                    tag_err(
                        &display_label,
                        Failure::invalid("start_line is required when end_line is set"),
                        None,
                    )
                })?
                .get() as usize;
            let e = spec.end_line.map(|n| n.get() as usize).unwrap_or(s);
            (
                apply_line_range_edit(body_str, s, e, new_string)
                    .map_err(|err| tag_err(&display_label, err, None))?,
                None,
            )
        }
        (Some(_), _, _, _, _) => {
            return Err(Failure::invalid(
                "Specify either `edits` or single-edit fields (`old_string`/`start_line`/`symbol`+`new_string`), not both",
            ));
        }
        (None, old_opt, range_set, Some(symbol), new_opt) => {
            validate_symbol_arg(symbol, old_opt.is_some(), range_set, spec.replace_all)
                .map_err(|err| tag_err(&display_label, err, None))?;
            if new_opt.is_none() {
                return Err(Failure::invalid("Edit with `symbol` requires `new_string`"));
            }
            unreachable!("covered by symbol edit arm above");
        }
        (_, Some(_), true, _, _) => {
            return Err(Failure::invalid(
                "Specify either `old_string` or `start_line`/`end_line`, not both",
            ));
        }
        _ => {
            return Err(Failure::invalid(
                "Edit requires (`old_string`, `start_line`, or `symbol`) + `new_string`, or `edits`",
            ));
        }
    };
    let after = if has_bom {
        let mut with_bom = String::with_capacity(current.len().saturating_add(3));
        with_bom.push('\u{feff}');
        with_bom.push_str(&current);
        with_bom.into_bytes()
    } else {
        current.into_bytes()
    };
    changes::text(&after).map_err(|err| tag_err(&display_label, err, None))?;
    if after.len() > changes::MAX_FILE {
        return Err(tag_err(
            &display_label,
            Failure::invalid("Result exceeds 16 MiB"),
            None,
        ));
    }
    Ok(changes::Change {
        path,
        before: Some(before),
        after: Some(after),
        matched_by: matched_by.map(str::to_owned),
    })
}

pub fn plan_edit(
    cwd: &Path,
    args: &crate::operation::EditArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    match (&args.path, &args.files) {
        (Some(_), Some(_)) => Err(Failure::invalid(
            "Specify either `path` or `files`, not both",
        )),
        (None, None) => Err(Failure::invalid("Edit requires either `path` or `files`")),
        (Some(path), None) => Ok(vec![plan_single_file_edit(
            cwd,
            SingleFileEdit {
                path: path.as_str(),
                old_string: args.old_string.as_deref(),
                start_line: args.start_line,
                end_line: args.end_line,
                symbol: args.symbol.as_deref(),
                new_string: args.new_string.as_deref(),
                edits: args.edits.as_deref(),
                expected_sha256: args.expected_sha256.as_deref(),
                replace_all: args.replace_all,
            },
            policy,
        )?]),
        (None, Some(files)) => {
            if args.old_string.is_some()
                || args.new_string.is_some()
                || args.edits.is_some()
                || args.start_line.is_some()
                || args.end_line.is_some()
                || args.symbol.is_some()
                || args.expected_sha256.is_some()
            {
                return Err(Failure::invalid(
                    "Top-level edit fields cannot be combined with `files`",
                ));
            }
            let mut planned = Vec::with_capacity(files.len());
            for f in files.iter() {
                let spec: &FileEditSpec = f;
                planned.push(plan_single_file_edit(
                    cwd,
                    SingleFileEdit {
                        path: spec.path.as_str(),
                        old_string: spec.old_string.as_deref(),
                        start_line: spec.start_line,
                        end_line: spec.end_line,
                        symbol: spec.symbol.as_deref(),
                        new_string: spec.new_string.as_deref(),
                        edits: spec.edits.as_deref(),
                        expected_sha256: spec.expected_sha256.as_deref(),
                        replace_all: spec.replace_all || args.replace_all,
                    },
                    policy,
                )?);
            }
            Ok(planned)
        }
    }
}
