use super::{
    Change, FileReceipt, Outcome, Receipt, io::*, locked::Locked, normalize_target_key, validate,
};
use crate::{
    error::{Code, Failure, Result},
    types::Durability,
};
#[cfg(not(windows))]
use std::fs::{self, File};

fn try_atomic_single_update(
    change: &Change,
    after: &[u8],
    locked: &mut Option<Locked>,
    strict: bool,
    mutated: &mut bool,
) -> Result<bool> {
    let parent = change
        .path
        .parent()
        .ok_or_else(|| Failure::invalid("Missing parent"))?;
    #[cfg(not(windows))]
    let perms = match locked.as_ref() {
        Some(l) => Some(l.file.metadata()?.permissions()),
        None => None,
    };
    #[cfg(windows)]
    let perms = None;
    let (temp_path, mut guard) = write_sibling_temp(parent, after, perms, strict)?;
    #[cfg(windows)]
    {
        // Trade-off: NTFS `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` cannot overwrite a file
        // while our non-sharing (`share_mode(0)`) handle is open. The sibling temp file is
        // already written and flushed (when `strict`), so dropping `locked` exposes only
        // the `MoveFileExW` syscall itself:
        // - `Ok(())` achieves a crash-atomic swap (`crash_atomic = true`), though an external
        //   write or reparse-point swap inside that narrow gap cannot be prevented once the
        //   handle is dropped.
        // - `Err(_)` (e.g. another handle or AV scanner blocking rename) cleans up the sibling
        //   temp and falls back to reopening an exclusive handle via `Locked::open(change)?`,
        //   which strictly re-verifies `before` before in-place `store` (`crash_atomic = false`).
        drop(locked.take());
        match atomic_replace_existing(&change.path, &temp_path, strict) {
            Ok(()) => {
                *mutated = true;
                guard.disarm();
                Ok(true)
            }
            Err(_) => {
                // Clean up sibling temp and fall back to verified in-place exclusive store.
                drop(guard);
                let reopened = Locked::open(change)?;
                let slot = locked.insert(reopened);
                *mutated = true;
                slot.store(after, strict)?;
                Ok(false)
            }
        }
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        if let Some(l) = locked.as_ref() {
            verify_same_inode(
                &change.path,
                &l.file,
                "File was removed before commit",
                "File was replaced before commit",
            )?;
        }
        fs::rename(&temp_path, &change.path)?;
        *mutated = true;
        guard.disarm();
        // Immediately release the flock on the unlinked old inode BEFORE parent.sync_all()
        // and BEFORE Point::AfterApply so any rollback reopens the new target inode.
        drop(locked.take());
        if strict {
            File::open(parent)?.sync_all()?;
        }
        Ok(true)
    }
}

#[cfg(unix)]
fn try_atomic_single_create(
    change: &Change,
    after: &[u8],
    locked: &mut Option<Locked>,
    strict: bool,
    mutated: &mut bool,
) -> Result<bool> {
    let parent = change
        .path
        .parent()
        .ok_or_else(|| Failure::invalid("Missing parent"))?;
    fs::create_dir_all(parent)?;
    if let Ok(m) = fs::symlink_metadata(&change.path) {
        if m.file_type().is_symlink() {
            return Err(mutation_symlink_denied());
        }
        return Err(Failure::conflict(format!(
            "File already exists: {}",
            change.path.display()
        )));
    }
    let (temp_path, mut guard) = write_sibling_temp_for_create(parent, after, strict)?;
    match fs::hard_link(&temp_path, &change.path) {
        Ok(()) => {
            *mutated = true;
            let _ = fs::remove_file(&temp_path);
            guard.disarm();
            if strict {
                sync_parent_dir(&change.path)?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Failure::conflict(format!(
            "File already exists: {}",
            change.path.display()
        ))),
        Err(e) if is_hard_link_unsupported(&e) => {
            drop(guard);
            let reopened = Locked::open(change)?;
            let slot = locked.insert(reopened);
            *mutated = true;
            slot.store(after, strict)?;
            if strict {
                sync_parent_dir(&change.path)?;
            }
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
pub fn execute(changes: &[Change], preview: bool) -> Result<Receipt> {
    execute_inner(changes, preview, None, Durability::Balanced, false, |_| {
        Ok(())
    })
}

pub fn execute_with_options(
    changes: &[Change],
    preview: bool,
    allow_binary_restore: bool,
) -> Result<Receipt> {
    super::validate_with_options(changes, allow_binary_restore)?;
    execute_inner(changes, preview, None, Durability::Balanced, true, |_| {
        Ok(())
    })
}
pub(crate) fn execute_prepared(
    changes: &[Change],
    hashes: &[(Option<String>, Option<String>)],
    durability: Durability,
) -> Result<Receipt> {
    execute_inner(changes, false, Some(hashes), durability, true, |_| Ok(()))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    Apply(usize),
    AfterApply(usize),
    Rollback(usize),
}
#[cfg(test)]
pub(crate) fn execute_with(
    changes: &[Change],
    preview: bool,
    before_write: impl FnMut(Point) -> Result<()>,
) -> Result<Receipt> {
    execute_inner(
        changes,
        preview,
        None,
        Durability::Balanced,
        false,
        before_write,
    )
}
fn apply_diff_budget(files: &mut [FileReceipt]) {
    let mut diff_budget = 32000usize;
    for file in files {
        if file.diff.len() > diff_budget {
            let mut end = diff_budget;
            while !file.diff.is_char_boundary(end) {
                end -= 1;
            }
            file.diff.truncate(end);
            file.diff_truncated = true;
        }
        diff_budget = diff_budget.saturating_sub(file.diff.len());
    }
}

fn record_failure(receipt: &mut Receipt, idx: usize, err: Failure) {
    receipt.success = false;
    receipt.error = Some(err.clone());
    receipt.files[idx].error = Some(err);
}

fn record_rollback_outcome(file: &mut FileReceipt, rb: Result<()>) {
    file.outcome = match rb {
        Ok(()) => Outcome::RolledBack,
        Err(re) => {
            if let Some(orig) = file.error.as_mut() {
                orig.message = format!("{} (rollback failed: {})", orig.message, re.message);
            } else {
                file.error = Some(re);
            }
            Outcome::RollbackFailed
        }
    };
}

fn execute_single_update(
    change: &Change,
    before: &[u8],
    after: &[u8],
    strict: bool,
    receipt: &mut Receipt,
    before_write: &mut impl FnMut(Point) -> Result<()>,
) {
    let mut handle = match Locked::open(change) {
        Ok(f) => Some(f),
        Err(e) => {
            record_failure(receipt, 0, e);
            receipt.files[0].outcome = Outcome::Failed;
            return;
        }
    };
    let mut mutated = false;
    let step = before_write(Point::Apply(0))
        .and_then(|()| try_atomic_single_update(change, after, &mut handle, strict, &mut mutated))
        .and_then(|atomic| {
            receipt.crash_atomic = atomic;
            before_write(Point::AfterApply(0))
        });
    match step {
        Ok(()) => {
            receipt.files[0].outcome = Outcome::Applied;
        }
        Err(e) => {
            record_failure(receipt, 0, e);
            if mutated {
                let rb = before_write(Point::Rollback(0)).and_then(|()| {
                    if let Some(h) = handle.as_mut() {
                        h.store(before, strict)
                    } else {
                        // On Windows (and Unix after unlinked-inode flock drop), `handle` is None
                        // once `try_atomic_single_update` released it. `Locked::open(&revert)?`
                        // re-verifies the file still holds `after` before reverting to `before`,
                        // refusing to overwrite an intervening external modification.
                        let revert = Change {
                            path: change.path.clone(),
                            before: Some(after.to_vec()),
                            after: Some(before.to_vec()),
                            matched_by: None,
                        };
                        let mut h = Some(Locked::open(&revert)?);
                        let mut _m = false;
                        try_atomic_single_update(&revert, before, &mut h, strict, &mut _m)
                            .map(|_| ())
                    }
                });
                record_rollback_outcome(&mut receipt.files[0], rb);
            } else {
                receipt.files[0].outcome = Outcome::Failed;
            }
        }
    }
}

#[cfg(unix)]
fn execute_single_create(
    change: &Change,
    after: &[u8],
    strict: bool,
    receipt: &mut Receipt,
    before_write: &mut impl FnMut(Point) -> Result<()>,
) {
    let mut handle: Option<Locked> = None;
    let mut mutated = false;
    let step = before_write(Point::Apply(0))
        .and_then(|()| try_atomic_single_create(change, after, &mut handle, strict, &mut mutated))
        .and_then(|atomic| {
            receipt.crash_atomic = atomic;
            before_write(Point::AfterApply(0))
        });
    match step {
        Ok(()) => {
            receipt.files[0].outcome = Outcome::Applied;
        }
        Err(e) => {
            record_failure(receipt, 0, e);
            if mutated {
                let rb = before_write(Point::Rollback(0)).and_then(|()| {
                    if let Some(h) = handle.as_mut() {
                        h.discard_created(strict)
                    } else {
                        let revert = Change {
                            path: change.path.clone(),
                            before: Some(after.to_vec()),
                            after: None,
                            matched_by: None,
                        };
                        let mut h = Locked::open(&revert)?;
                        h.discard_created(strict)
                    }
                });
                record_rollback_outcome(&mut receipt.files[0], rb);
            } else {
                receipt.files[0].outcome = Outcome::Failed;
            }
        }
    }
}

fn rollback_multi(
    changes: &[Change],
    locked: &mut [Locked],
    order: &[usize],
    written_count: usize,
    strict: bool,
    receipt: &mut Receipt,
    before_write: &mut impl FnMut(Point) -> Result<()>,
) {
    let attempted = &order[..written_count];
    let unattempted = &order[written_count..];
    // Phase 1: free space by truncating and deleting newly created files that were written.
    for &j in attempted.iter().rev() {
        if changes[j].before.is_none() {
            let result =
                before_write(Point::Rollback(j)).and_then(|()| locked[j].discard_created(strict));
            record_rollback_outcome(&mut receipt.files[j], result);
        }
    }
    // Reservations for not-yet-written new files also need removal without overwriting
    // `Outcome::Failed` or the original failure error on an unattempted failed step.
    for &j in unattempted {
        if locked[j].created
            && let Err(e) = locked[j].discard_created(strict)
        {
            record_rollback_outcome(&mut receipt.files[j], Err(e));
        }
    }
    // Phase 2: restore modified and deleted existing files that were actually attempted.
    for &j in attempted.iter().rev() {
        if let Some(b) = &changes[j].before {
            if changes[j].after.is_none() && !locked[j].deleted {
                // Delete step itself failed before removing/marking the file; preserve Failed.
                continue;
            }
            let result = before_write(Point::Rollback(j)).and_then(|()| {
                if changes[j].after.is_none() {
                    #[cfg(windows)]
                    {
                        locked[j].undelete(strict)
                    }
                    #[cfg(not(windows))]
                    {
                        locked[j]
                            .undelete(strict)
                            .and_then(|()| locked[j].store(b, strict))
                    }
                } else {
                    locked[j].store(b, strict)
                }
            });
            record_rollback_outcome(&mut receipt.files[j], result);
        }
    }
}

pub(super) fn execute_inner(
    changes: &[Change],
    preview: bool,
    precomputed_hashes: Option<&[(Option<String>, Option<String>)]>,
    durability: Durability,
    already_validated: bool,
    mut before_write: impl FnMut(Point) -> Result<()>,
) -> Result<Receipt> {
    if !already_validated {
        validate(changes)?;
    }
    let strict = durability.is_strict();
    let mut receipt = Receipt {
        preview,
        success: true,
        crash_atomic: false,
        files: changes
            .iter()
            .enumerate()
            .map(|(i, c)| c.receipt(preview, precomputed_hashes.and_then(|h| h.get(i))))
            .collect::<Result<_>>()?,
        error: None,
        not_found: false,
        cwd: None,
    };
    apply_diff_budget(&mut receipt.files);
    if preview {
        return Ok(receipt);
    }
    for r in &mut receipt.files {
        r.outcome = Outcome::NotAttempted;
    }
    // Fast crash-atomic path for single-file updates (Write replace/append, Edit).
    if changes.len() == 1
        && let (Some(before), Some(after)) = (&changes[0].before, &changes[0].after)
    {
        execute_single_update(
            &changes[0],
            before,
            after,
            strict,
            &mut receipt,
            &mut before_write,
        );
        return Ok(receipt);
    }
    // Crash-atomic single-file create on Unix via sibling temp + hard_link (never rename).
    #[cfg(unix)]
    if changes.len() == 1
        && changes[0].before.is_none()
        && let Some(after) = &changes[0].after
    {
        execute_single_create(&changes[0], after, strict, &mut receipt, &mut before_write);
        return Ok(receipt);
    }
    // Acquire locks in canonical normalized-path order to eliminate cross-process livelock,
    // while keeping `locked[i]` and `receipt.files[i]` aligned with the original change index.
    let mut lock_order: Vec<usize> = (0..changes.len()).collect();
    lock_order.sort_by_key(|&i| normalize_target_key(&changes[i].path));
    let mut locked_slots: Vec<Option<Locked>> = (0..changes.len()).map(|_| None).collect();
    let discard_created_slots = |slots: &mut [Option<Locked>], files: &mut [FileReceipt]| {
        for (j, slot) in slots.iter_mut().enumerate() {
            if let Some(f) = slot.as_mut()
                && f.created
                && let Err(re) = f.discard_created(strict)
            {
                record_rollback_outcome(&mut files[j], Err(re));
            }
        }
    };
    for &i in &lock_order {
        match Locked::open(&changes[i]) {
            Ok(f) => locked_slots[i] = Some(f),
            Err(e) => {
                record_failure(&mut receipt, i, e);
                receipt.files[i].outcome = Outcome::Failed;
                discard_created_slots(&mut locked_slots, &mut receipt.files);
                return Ok(receipt);
            }
        }
    }
    // Invariant: `lock_order` is a permutation of `0..changes.len()`, so every slot is `Some`.
    // Clean up any created reservation files defensively if that invariant is ever broken.
    if locked_slots.iter().any(Option::is_none) {
        discard_created_slots(&mut locked_slots, &mut receipt.files);
        return Err(Failure::new(
            Code::Internal,
            "Missing file lock slot during batch commit",
            "Retry the file mutation.",
        ));
    }
    let mut locked: Vec<Locked> = locked_slots.into_iter().flatten().collect();
    // Execute creates/modifies BEFORE deletes while preserving `receipt.files[i]` indexing.
    let mut order: Vec<usize> = (0..changes.len()).collect();
    order.sort_by_key(|&i| changes[i].after.is_none());

    for (step_idx, &i) in order.iter().enumerate() {
        let c = &changes[i];
        let mut step_attempted_write = false;
        let result = before_write(Point::Apply(i))
            .and_then(|()| {
                step_attempted_write = true;
                match &c.after {
                    Some(b) => {
                        locked[i].store(b, strict)?;
                        #[cfg(not(windows))]
                        if locked[i].created && strict {
                            sync_parent_dir(&c.path)?;
                        }
                        Ok(())
                    }
                    None => locked[i].delete(strict),
                }
            })
            .and_then(|()| before_write(Point::AfterApply(i)));
        if let Err(e) = result {
            record_failure(&mut receipt, i, e);
            receipt.files[i].outcome = Outcome::Failed;
            let written_count = if step_attempted_write {
                step_idx + 1
            } else {
                step_idx
            };
            rollback_multi(
                changes,
                &mut locked,
                &order,
                written_count,
                strict,
                &mut receipt,
                &mut before_write,
            );
            return Ok(receipt);
        }
        receipt.files[i].outcome = Outcome::Applied;
    }
    Ok(receipt)
}
