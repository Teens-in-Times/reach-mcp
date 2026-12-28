// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Atomic single-file and multi-file `edit` change planning.
//!
//! Filesystem `write`, `delete`, and `rename` planners live in `fs_ops`; in-memory edit dispatch
//! lives in `apply`.

use super::{
    super::resolve,
    apply::{
        SingleFileEdit, apply_edit_spec_to_body, decode_editable_source, encode_edited_body,
        merge_matched_by,
    },
    batch::{combine_edit_diagnostics, push_or_fail, tag_err},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::FileEditSpec,
    policy::Policy,
    util::encoding::DetectedEncoding,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

fn plan_single_file_edit(
    cwd: &Path,
    spec: SingleFileEdit<'_>,
    policy: &Policy,
) -> Result<changes::Change> {
    let path = resolve(cwd, spec.path);
    let path = policy.check_canonical_mutation(&path)?;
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
            "Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly.",
        )
    })?;
    changes::verify(expected_sha256, &before).map_err(|err| tag_err(&display_label, err, None))?;
    let (body_str, detected_encoding) = decode_editable_source(&display_label, &before)?;
    let mut diagnostics = Vec::new();
    let Some((current, matched_by)) = apply_edit_spec_to_body(
        &path,
        &display_label,
        body_str.as_ref(),
        &before,
        &spec,
        &mut diagnostics,
    )?
    else {
        return Err(combine_edit_diagnostics(diagnostics));
    };
    let after = encode_edited_body(&display_label, &current, detected_encoding)?;
    Ok(changes::Change {
        path,
        before: Some(before),
        after: Some(after),
        matched_by: matched_by.map(str::to_owned),
    })
}

struct PlannedFile {
    path: PathBuf,
    before: Vec<u8>,
    encoding: DetectedEncoding,
    current_body: String,
    encoded_after: Vec<u8>,
    matched_by: Option<&'static str>,
}

fn plan_existing_entry(
    entry: &mut PlannedFile,
    entry_label: &str,
    single: &SingleFileEdit<'_>,
    diagnostics: &mut Vec<Failure>,
) -> Result<()> {
    if let Some(expected) = single.expected_sha256
        && let Err(before_err) = changes::verify(expected, &entry.before)
    {
        if before_err.code != Code::Conflict {
            return push_or_fail(diagnostics, tag_err(entry_label, before_err, None));
        }
        if changes::verify(expected, &entry.encoded_after).is_err() {
            return push_or_fail(diagnostics, tag_err(entry_label, before_err, None));
        }
    }
    match apply_edit_spec_to_body(
        &entry.path,
        entry_label,
        &entry.current_body,
        &entry.before,
        single,
        diagnostics,
    ) {
        Ok(Some((next_body, mb))) => {
            let next_encoded = match encode_edited_body(entry_label, &next_body, entry.encoding) {
                Ok(bytes) => bytes,
                Err(err) => return push_or_fail(diagnostics, err),
            };
            entry.current_body = next_body;
            entry.encoded_after = next_encoded;
            entry.matched_by = merge_matched_by(entry.matched_by, mb);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) => push_or_fail(diagnostics, err),
    }
}

fn plan_new_entry(
    path: PathBuf,
    entry_label: &str,
    single: &SingleFileEdit<'_>,
    diagnostics: &mut Vec<Failure>,
) -> Result<Option<PlannedFile>> {
    let Some(before) = changes::bytes_no_follow_leaf(&path)? else {
        push_or_fail(
            diagnostics,
            tag_err(
                entry_label,
                Failure::new(
                    Code::NotFound,
                    "Edit target not found",
                    "Read the target first.",
                ),
                None,
            ),
        )?;
        return Ok(None);
    };
    let Some(expected_sha256) = single.expected_sha256 else {
        push_or_fail(
            diagnostics,
            tag_err(
                entry_label,
                Failure::invalid(
                    "Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly.",
                ),
                None,
            ),
        )?;
        return Ok(None);
    };
    if let Err(err) = changes::verify(expected_sha256, &before) {
        push_or_fail(diagnostics, tag_err(entry_label, err, None))?;
        return Ok(None);
    }
    let (body_str, encoding) = match decode_editable_source(entry_label, &before) {
        Ok(pair) => pair,
        Err(err) => {
            push_or_fail(diagnostics, err)?;
            return Ok(None);
        }
    };
    match apply_edit_spec_to_body(
        &path,
        entry_label,
        body_str.as_ref(),
        &before,
        single,
        diagnostics,
    ) {
        Ok(Some((current_body, matched_by))) => {
            let encoded_after = match encode_edited_body(entry_label, &current_body, encoding) {
                Ok(bytes) => bytes,
                Err(err) => {
                    push_or_fail(diagnostics, err)?;
                    return Ok(None);
                }
            };
            Ok(Some(PlannedFile {
                path,
                before,
                encoding,
                current_body,
                encoded_after,
                matched_by,
            }))
        }
        Ok(None) => Ok(None),
        Err(err) => {
            push_or_fail(diagnostics, err)?;
            Ok(None)
        }
    }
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
            let mut planned: Vec<PlannedFile> = Vec::with_capacity(files.len());
            let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(files.len());
            let mut diagnostics: Vec<Failure> = Vec::new();
            for (file_idx, f) in files.iter().enumerate() {
                let spec: &FileEditSpec = f;
                let resolved = resolve(cwd, &spec.path);
                let path = policy.check_canonical_mutation(&resolved)?;
                let display_path = crate::policy::clean_path(&path);
                let entry_label = format!("{} files[{file_idx}]", display_path.to_string_lossy());
                let key = changes::normalize_target_key(&path);
                let single = SingleFileEdit {
                    path: spec.path.as_str(),
                    old_string: spec.old_string.as_deref(),
                    start_line: spec.start_line,
                    end_line: spec.end_line,
                    symbol: spec.symbol.as_deref(),
                    new_string: spec.new_string.as_deref(),
                    edits: spec.edits.as_deref(),
                    expected_sha256: spec.expected_sha256.as_deref(),
                    replace_all: spec.replace_all || args.replace_all,
                };
                if let Some(&slot) = index_by_key.get(&key) {
                    plan_existing_entry(
                        &mut planned[slot],
                        &entry_label,
                        &single,
                        &mut diagnostics,
                    )?;
                } else if let Some(entry) =
                    plan_new_entry(path, &entry_label, &single, &mut diagnostics)?
                {
                    let slot = planned.len();
                    planned.push(entry);
                    index_by_key.insert(key, slot);
                }
            }
            if !diagnostics.is_empty() {
                return Err(combine_edit_diagnostics(diagnostics));
            }
            Ok(planned
                .into_iter()
                .map(|entry| changes::Change {
                    path: entry.path,
                    before: Some(entry.before),
                    after: Some(entry.encoded_after),
                    matched_by: entry.matched_by.map(str::to_owned),
                })
                .collect())
        }
    }
}
