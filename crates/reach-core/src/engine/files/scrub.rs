use crate::{
    changes,
    engine::schedule::Work,
    error::{Code, Failure},
    operation::Mutation,
};
use std::path::{Path, PathBuf};

fn is_symbol_leak_error(err: &Failure) -> bool {
    let msg = &err.message;
    let rec = &err.recovery;
    (msg.contains("Symbol `") && msg.contains("not found in"))
        || msg.contains("symbols indexed")
        || msg.contains("Multiple symbols matched")
        || msg.contains("Ambiguous symbol")
        || msg.contains("Available symbols")
        || msg.contains("Matches:")
        || rec.contains("available symbols")
        || rec.contains("Available symbols")
        || rec.contains("Matches:")
}

pub(super) fn scrub_write_only_error(mut err: Failure, work: &Work) -> Failure {
    if is_symbol_leak_error(&err) {
        err.message = "Symbol could not be resolved in target file".into();
        err.recovery =
            "Read permission is required to inspect available symbols in this file.".into();
        return err;
    }
    match err.code {
        Code::Conflict => {
            if matches!(work, Work::Mutation(Mutation::Edit(_))) {
                err.message = "Edit target did not match current file".into();
                err.recovery = "Verify expected_sha256 and target text before retrying.".into();
            } else if matches!(work, Work::Mutation(Mutation::Write(_)))
                && (err.message.contains("existing file") || err.message.contains("already exists"))
            {
                err.message = "Target file already exists".into();
                err.recovery = "Use replace or append mode if overwriting is intended.".into();
            } else if err.message.contains("current v=")
                || (matches!(work, Work::Mutation(Mutation::Write(_)))
                    && err.message.contains("lines"))
            {
                err.message = "Version mismatch against current file".into();
                err.recovery = "Provide the current file version before retrying.".into();
            } else if matches!(work, Work::Mutation(Mutation::ApplyPatch(_))) {
                err.message = "Patch context did not match current file".into();
                err.recovery = "Verify expected_sha256 and patch context before retrying.".into();
            } else if matches!(work, Work::Mutation(Mutation::Rename(_))) {
                err.message = "Rename conflict against current workspace state".into();
                err.recovery = "Verify expected_sha256 and target paths before retrying.".into();
            } else if matches!(work, Work::Mutation(Mutation::Delete(_))) {
                err.message = "Delete conflict against current workspace state".into();
                err.recovery = "Verify expected_sha256 and target state before retrying.".into();
            } else if matches!(work, Work::Recover { .. }) {
                err.message = "File conflict against current workspace state".into();
                err.recovery = "Verify expected_sha256 and current state before retrying.".into();
            }
        }
        Code::AmbiguousMatch => {
            err.message = "Target text matched multiple locations".into();
            err.recovery = "Provide more surrounding context to disambiguate.".into();
        }
        Code::InvalidArguments if err.message.contains("Overlapping line ranges") => {
            err.message = "Edit ranges overlap in target file".into();
            err.recovery = "Provide non-overlapping edit targets.".into();
        }
        Code::InvalidArguments
            if err.message.contains("exceeds ") && err.message.contains(" lines") =>
        {
            err.message = "Line range is out of bounds for the current file".into();
        }
        _ => {}
    }
    err
}

pub(in crate::engine) fn scrub_write_only_receipt(
    receipt: &mut crate::changes::Receipt,
    work: &Work,
    is_preview: bool,
) {
    if let Some(err) = receipt.error.take() {
        receipt.error = Some(scrub_write_only_error(err, work));
    }
    for f in &mut receipt.files {
        f.diff.clear();
        f.diff_truncated = false;
        f.before_sha256 = None;
        f.sha256 = None;
        f.matched_by = None;
        f.total_lines = None;
        f.line_delta = None;
        f.edit_spans = None;
        f.seam_preview = None;
        if let Some(err) = f.error.take() {
            f.error = Some(scrub_write_only_error(err, work));
        }
        if is_preview
            || matches!(
                work,
                Work::Mutation(Mutation::Delete(_)) | Work::Recover { .. }
            )
        {
            f.added_lines = 0;
            f.removed_lines = 0;
        }
    }
}

/// Build a receipt for a delete no-op (empty directory removal or redacted write-only
/// `delete({ if_exists: true })` missing-target response).
pub(in crate::engine) fn delete_noop_receipt(
    target_path: &Path,
    preview: bool,
    cwd: Option<PathBuf>,
) -> changes::Receipt {
    let outcome = if preview {
        changes::Outcome::Planned
    } else {
        changes::Outcome::Applied
    };
    changes::Receipt {
        preview,
        success: true,
        crash_atomic: false,
        not_found: false,
        files: vec![changes::FileReceipt {
            path: crate::policy::clean_path(target_path),
            before_sha256: None,
            sha256: None,
            outcome,
            error: None,
            diff: String::new(),
            diff_truncated: false,
            added_lines: 0,
            removed_lines: 0,
            matched_by: None,
            total_lines: None,
            line_delta: None,
            edit_spans: None,
            seam_preview: None,
        }],
        error: None,
        cwd,
    }
}

/// Build the receipt for `delete({ if_exists: true })` when the target is missing:
/// returns `not_found: true` for readable callers and an existence-neutral `delete_noop_receipt`
/// for write-only (`!can_read`) callers so they cannot probe path existence.
pub(in crate::engine) fn delete_if_exists_missing_receipt(
    target_path: &Path,
    preview: bool,
    cwd: Option<PathBuf>,
    can_read: bool,
) -> changes::Receipt {
    if can_read {
        changes::Receipt {
            preview,
            success: true,
            crash_atomic: false,
            files: Vec::new(),
            error: None,
            not_found: true,
            cwd,
        }
    } else {
        delete_noop_receipt(target_path, preview, cwd)
    }
}
