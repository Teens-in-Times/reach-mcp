//! Multi-hunk edit draft staging & resume orchestration for `Hand`.
use crate::{
    changes,
    error::{Code, Failure, Result},
    files::{
        self as file_ops, EditDraftStore, StagedPrecheck, format_staged_draft_error,
        parse_draft_patch, precheck_single_file_edits,
    },
    operation::{EditArgs, Mutation},
    policy::Policy,
};
use std::path::Path;

/// Plan a `draft_id` resume call: enforces `principal` ownership, re-verifies live disk
/// `sha256 == base_sha256` (fail-closed Conflict), applies patched hunks, and either returns
/// an atomic `Change` or updates the draft & refreshes its 5m TTL if hunks still fail.
pub(crate) fn plan_draft_resume(
    args: &EditArgs,
    policy: &Policy,
    owner: &str,
    edit_drafts: &EditDraftStore,
    can_read: bool,
) -> Result<(Vec<changes::Change>, String)> {
    if !can_read {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Resuming staged edit drafts requires read permission",
            "Resend a complete edit call.",
        ));
    }
    if args.path.is_some()
        || args.files.is_some()
        || args.edits.is_some()
        || args.old_string.is_some()
        || args.start_line.is_some()
        || args.end_line.is_some()
        || args.symbol.is_some()
        || args.new_string.is_some()
    {
        return Err(Failure::invalid(
            "`draft_id` cannot be combined with `path`, `files`, `edits`, `old_string`, `start_line`, `symbol`, or `new_string`",
        ));
    }
    let raw_patch = args.patch.as_ref().ok_or_else(|| {
        Failure::invalid(
            "Resuming an edit draft requires `patch` (object map `{ \"<idx>\": EditOp }` or array `[{ index, ...EditOp }]`)",
        )
    })?;
    let resolved_id = edit_drafts.resolve_draft_id(owner, args.draft_id.as_deref())?;
    let draft_id = resolved_id.as_str();
    let draft = edit_drafts.get_owned(owner, draft_id, !args.preview)?;
    let patches = parse_draft_patch(raw_patch, draft.edits.len())?;

    let canon = policy.check_canonical_mutation(&draft.path)?;
    let before = changes::bytes_no_follow_leaf(&canon)?.ok_or_else(|| {
        if !args.preview {
            edit_drafts.remove_owned(owner, draft_id);
        }
        Failure::new(
            Code::NotFound,
            format!("File no longer exists: {}", draft.display_path),
            if args.preview {
                "Preview left the staged edit draft unchanged."
            } else {
                "The staged edit draft has been discarded."
            },
        )
    })?;
    let live_sha = file_ops::hash(&before);
    if live_sha != draft.base_sha256 {
        if !args.preview {
            edit_drafts.remove_owned(owner, draft_id);
        }
        return Err(Failure::new(
            Code::Conflict,
            format!(
                "File `{}` changed on disk since draft `{draft_id}` was staged (expected v={}, current v={})",
                draft.display_path,
                changes::short_hash(&draft.base_sha256),
                changes::short_hash(&live_sha),
            ),
            "Re-read the file and send a fresh `tools.edit` call.",
        ));
    }
    if let Some(exp) = args.expected_sha256.as_deref() {
        changes::verify(exp, &before)?;
    }

    let mut merged = draft.edits.clone();
    for (idx, op) in patches {
        merged[idx] = op;
    }

    match precheck_single_file_edits(
        &canon,
        &draft.display_path,
        &before,
        &merged,
        draft.replace_all,
    )? {
        StagedPrecheck::Ready {
            after_bytes,
            matched_by,
        } => Ok((
            vec![changes::Change {
                path: canon,
                before: Some(before),
                after: Some(after_bytes),
                matched_by,
            }],
            resolved_id,
        )),
        StagedPrecheck::Partial { succeeded, failed } => {
            if !args.preview {
                edit_drafts.update_owned(owner, draft_id, merged)?;
            }
            Err(format_staged_draft_error(
                draft_id,
                &draft.base_sha256,
                draft.edits.len(),
                &succeeded,
                &failed,
            ))
        }
    }
}

/// On a failed single-file multi-hunk `tools.edit` (`edits.len() >= 2`, non-preview, `can_read`),
/// detect whether `>= 1` hunk matched and `>= 1` hunk failed, and automatically stage a 5-minute
/// TTL draft bound to `(principal, canonical_path, base_sha256)`.
pub(super) fn try_stage_partial_edit(
    mutation: &Mutation,
    cwd: &Path,
    policy: &Policy,
    owner: &str,
    snapshots: &file_ops::SnapshotCache,
    edit_drafts: &EditDraftStore,
    can_read: bool,
) -> Option<Failure> {
    if !can_read {
        return None;
    }
    let Mutation::Edit(args) = mutation else {
        return None;
    };
    if args.preview || args.draft_id.is_some() || args.patch.is_some() || args.files.is_some() {
        return None;
    }
    let raw_path = args.path.as_deref()?;
    let edits = args.edits.as_ref()?;
    if edits.len() < 2 {
        return None;
    }
    let resolved = file_ops::resolve(cwd, raw_path);
    let canon = policy.check_canonical_mutation(&resolved).ok()?;
    let before = changes::bytes_no_follow_leaf(&canon).ok()??;
    let base_sha = file_ops::hash(&before);

    // Respect explicit or implicit OCC: never stage a draft without a valid matching SHA-256!
    let expected = args
        .expected_sha256
        .as_deref()
        .map(str::to_owned)
        .or_else(|| snapshots.latest_sha256_canonical(owner, &canon))?;
    if changes::verify(&expected, &before).is_err() {
        return None;
    }

    let display_label = crate::util::clean_path(&canon).display().to_string();
    match precheck_single_file_edits(&canon, &display_label, &before, edits, args.replace_all) {
        Ok(StagedPrecheck::Partial { succeeded, failed }) => {
            let draft_id = edit_drafts.stage(
                owner,
                canon,
                display_label,
                base_sha.clone(),
                edits.to_vec(),
                args.replace_all,
            )?;
            Some(format_staged_draft_error(
                &draft_id,
                &base_sha,
                edits.len(),
                &succeeded,
                &failed,
            ))
        }
        _ => None,
    }
}
