// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Atomic filesystem change planning for `write`, `delete`, and `rename`.
//!
//! Single- and multi-file content edits live in `plan`; in-memory hunk application lives in `apply`.

use super::{super::resolve, apply::encoding_failure};
use crate::{
    changes,
    error::{Code, Failure, Result},
    policy::Policy,
};
use std::path::Path;

pub fn plan_write(
    cwd: &Path,
    args: &crate::operation::WriteArgs,
    policy: &Policy,
) -> Result<Vec<changes::Change>> {
    let path = resolve(cwd, &args.path);
    let path = policy.check_canonical_mutation(&path)?;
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
        // Refuse to overwrite a non-UTF-8 file with UTF-8 via `write`; in-place edits use `edit`.
        changes::text(old)?;
        changes::verify(expected, old)?;
    } else if let Some(old) = before.as_deref() {
        let total_lines = old.iter().filter(|&&b| b == b'\n').count()
            + usize::from(!old.is_empty() && !old.ends_with(b"\n"));
        let full_sha = crate::util::hash(old);
        let short_sha = changes::short_hash(&full_sha);
        return Err(Failure::conflict(format!(
            "File already exists ({total_lines} lines, current v={short_sha}); pass expected_sha256: \"{short_sha}\" to overwrite/append, or read it first (writes/edits auto-cache SHA-256)."
        )));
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

fn check_regular_source(
    op: &str,
    path: &Path,
    expected_sha256: Option<&str>,
    require_lossless_text: bool,
) -> Result<Vec<u8>> {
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
    if require_lossless_text && changes::text(&old).is_err() {
        crate::util::encoding::verify_lossless_source_roundtrip(&old).map_err(encoding_failure)?;
    }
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
    let path = policy.check_canonical_mutation(&path)?;
    let before = match check_regular_source("Delete", &path, args.expected_sha256.as_deref(), false)
    {
        Ok(b) => b,
        Err(e) if args.if_exists && e.code == Code::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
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
    let from = policy.check_canonical_mutation(&from)?;
    let to = policy.check_canonical_mutation(&to)?;
    let before = check_regular_source("Rename", &from, args.expected_sha256.as_deref(), true)?;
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
