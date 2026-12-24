//! Strict contextual patch planning. Applying plans and reporting rollback belongs to changes.
mod apply;
mod hunk;
mod parse;
#[cfg(test)]
mod tests;
mod unified;

use apply::{PlanCtx, plan_add_file, plan_update_file, target};
use parse::{
    Kind, build_expected_hash_map, key, lookup_expected, split_inline_hash, verify_target_hash,
};
use unified::convert_unified_diff;

use crate::{
    changes::{self, Change},
    error::{Failure, Result},
    operation::PatchArgs,
    policy::Policy,
};
use std::{collections::HashSet, fs, path::Path};

#[derive(Clone, Copy)]
pub(super) struct Line<'a> {
    pub(super) body: &'a str,
    pub(super) ending: &'static str,
}

const MAX_TOTAL_PATCH_BYTES: usize = 64 * 1024 * 1024;

pub fn plan(cwd: &Path, args: &PatchArgs, policy: &Policy) -> Result<Vec<Change>> {
    if args.patch.len() > 1024 * 1024 {
        return Err(Failure::invalid("Patch exceeds 1 MiB"));
    }
    let canonical_cwd = fs::canonicalize(cwd)?;
    let ctx = PlanCtx {
        cwd,
        canonical_cwd: &canonical_cwd,
        policy,
    };
    let expected_map = build_expected_hash_map(&args.expected_sha256)?;
    let trimmed_patch = args.patch.trim_matches(['\r', '\n']);
    let owned_patch;
    let mut from_unified = false;
    let effective_patch = if trimmed_patch.starts_with("*** Begin Patch") {
        trimmed_patch
    } else if let Some(converted) = convert_unified_diff(trimmed_patch)? {
        owned_patch = converted;
        from_unified = true;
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
    let mut changes: Vec<Change> = Vec::new();
    let mut total_bytes = 0usize;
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
        let (name, inline_hash) = if kind == Kind::Add || from_unified {
            (raw_name, None)
        } else {
            split_inline_hash(raw_name)
        };
        let path = target(ctx.cwd, ctx.canonical_cwd, name, ctx.policy)?;
        if !seen.insert(key(&path)) {
            return Err(Failure::invalid("Duplicate patch target"));
        }
        let before = changes::bytes_no_follow_leaf(&path)?;
        let map_hash = lookup_expected(&expected_map, ctx.cwd, ctx.canonical_cwd, name, &path);
        verify_target_hash(
            kind,
            name,
            before.as_deref(),
            inline_hash,
            map_hash,
            &args.expected_sha256,
        )?;
        let prev_len = changes.len();
        match kind {
            Kind::Add => changes.push(plan_add_file(&patch, &mut i, path, before)?),
            Kind::Delete => changes.push(Change {
                path,
                before,
                after: None,
                matched_by: None,
            }),
            Kind::Update => changes.extend(plan_update_file(
                &ctx, &patch, &mut i, name, path, before, &mut seen,
            )?),
        }
        for c in &changes[prev_len..] {
            total_bytes = total_bytes
                .saturating_add(c.before.as_ref().map_or(0, Vec::len))
                .saturating_add(c.after.as_ref().map_or(0, Vec::len));
        }
        if changes.len() > 100 || total_bytes > MAX_TOTAL_PATCH_BYTES {
            return Err(Failure::invalid("Patch exceeds 100 changes or 64 MiB"));
        }
    }
    if changes.is_empty() {
        return Err(Failure::invalid("Empty patch"));
    }
    changes.sort_by_key(|c| c.after.is_none());
    Ok(changes)
}
