use super::super::{CachedSnapshot, FileStamp, ReadEntry, SnapshotCache, WireCwd};
use super::{
    dir::{read_directory, read_directory_outline},
    large_stream::read_file_streaming,
    media,
    path_spec::{
        CacheCtx, FileSliceOpts, PathSpec, RAW_OUTPUT_BUDGET, ReadBudgets, ReadOpts,
        is_auto_full_json_path, project_wire_entry, resolve_range, split_path_spec, validate_opts,
    },
    snapshot_read::read_file_from_snapshot,
    views::{read_file_multi_range, read_file_outline, read_file_symbol},
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    operation::ReadArgs,
    policy::Policy,
};
use std::{fs, path::Path, sync::Arc, time::SystemTime};

pub(super) fn batch_image_budget_reached() -> Failure {
    Failure::new(
        Code::CapacityExceeded,
        "Image byte budget (8 MiB) reached",
        "Lower max_image_dim or read a smaller image.",
    )
}

pub(super) fn meta_stamp(meta: &fs::Metadata) -> Option<FileStamp> {
    FileStamp::from_metadata(meta)
}

pub(super) fn verified_non_racy_stamp(
    read_start: SystemTime,
    before: Option<FileStamp>,
    after: Option<FileStamp>,
) -> Option<FileStamp> {
    let st = before?;
    if after == Some(st) && SnapshotCache::is_non_racy_at(read_start, st.modified) {
        Some(st)
    } else {
        None
    }
}

pub(super) fn open_file_for_read(canon_path: &Path) -> Result<fs::File> {
    match changes::open_regular_read(canon_path, true) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Failure::new(
            Code::NotFound,
            "File not found",
            "Check the path or list its parent directory.",
        )),
        Err(e) if changes::exclusive(&e) => Err(changes::exclusively_held()),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn lookup_fresh_snapshot(
    canon_path: &Path,
    cache_ctx: CacheCtx<'_>,
) -> Option<Arc<CachedSnapshot>> {
    let cache = cache_ctx.cache?;
    let meta = fs::metadata(canon_path).ok()?;
    let st = meta_stamp(&meta)?;
    cache.get_fresh_canonical(cache_ctx.owner, canon_path, st)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_read(
    path: &Path,
    canon_path: &Path,
    a: &ReadArgs,
    opts: &ReadOpts<'_>,
    spec: &PathSpec,
    outline_matcher: Option<&regex::Regex>,
    policy: &Policy,
    wire_cwd: &WireCwd,
    cache_ctx: CacheCtx<'_>,
    budgets: &mut ReadBudgets,
) -> Result<ReadEntry> {
    let defaults = opts.defaults();
    let inline_symbol = match spec {
        PathSpec::Symbol(sym) => Some(sym.as_str()),
        PathSpec::Plain
        | PathSpec::Range(_, _)
        | PathSpec::MultiRange(_)
        | PathSpec::InvalidMultiRange(_)
        | PathSpec::Tail(_) => None,
    };
    let requested_symbol = inline_symbol.or(opts.symbol);
    let want_binary = a.binary;

    if canon_path.is_dir() {
        if want_binary || a.emit_blob {
            return Err(Failure::invalid(
                "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be used on a directory",
            ));
        }
        if matches!(spec, PathSpec::MultiRange(_)) {
            return Err(Failure::invalid(
                "Multi-range line spec cannot be used on a directory",
            ));
        }
        if opts.outline {
            let outline_depth = opts.depth.unwrap_or(3);
            return read_directory_outline(
                path,
                canon_path,
                outline_depth,
                outline_matcher,
                policy,
                wire_cwd,
            );
        }
        let (offset, limit, _) = resolve_range(spec, defaults, opts);
        return read_directory(
            path,
            canon_path,
            defaults.depth,
            offset,
            limit,
            policy,
            &mut budgets.output,
        );
    }

    if (want_binary || a.emit_blob)
        && (opts.metadata_only
            || opts.outline
            || opts.diff
            || requested_symbol.is_some()
            || matches!(spec, PathSpec::Tail(_) | PathSpec::MultiRange(_)))
    {
        return Err(Failure::invalid(
            "`binary`, `encoding: \"base64\"`, and `emit_blob` cannot be combined with `metadata_only`, `outline`, `diff`, `symbol`, `tail`, or multi-range specs",
        ));
    }
    if want_binary && a.emit_blob {
        return Err(Failure::invalid(
            "`binary`/`encoding: \"base64\"` and `emit_blob` are mutually exclusive",
        ));
    }
    if want_binary {
        return media::read_binary_chunk(
            path,
            canon_path,
            a.byte_offset,
            a.max_bytes.map(|n| n.get() as usize),
        );
    }
    if a.emit_blob {
        return media::read_inline_blob(path, canon_path);
    }
    if opts.metadata_only {
        return read_file_streaming(
            path,
            canon_path,
            FileSliceOpts::metadata(),
            defaults.image_opts,
            cache_ctx,
            budgets,
        );
    }
    if opts.outline && requested_symbol.is_none() {
        return read_file_outline(
            path,
            canon_path,
            defaults.limit,
            outline_matcher,
            cache_ctx,
            &mut budgets.output,
        );
    }

    if let PathSpec::MultiRange(ranges) = spec {
        return read_file_multi_range(
            path,
            canon_path,
            ranges,
            opts,
            defaults.image_opts,
            cache_ctx,
            budgets,
        );
    }

    let auto_since = if opts.diff && opts.since_sha256.is_none() {
        cache_ctx
            .cache
            .and_then(|c| c.latest_sha256_canonical(cache_ctx.owner, canon_path))
    } else {
        None
    };
    let auto_diff = opts.diff && opts.since_sha256.is_none();
    let effective_since = opts.since_sha256.or(auto_since.as_deref());

    if let Some(sym) = requested_symbol {
        let sym_opts = ReadOpts {
            since_sha256: effective_since,
            offset: opts.offset,
            limit: opts.limit,
            tail: opts.tail,
            depth: opts.depth,
            diff: opts.diff,
            outline: opts.outline,
            symbol_match: opts.symbol_match,
            symbol: opts.symbol,
            max_image_dim: opts.max_image_dim,
            original_image: opts.original_image,
            metadata_only: opts.metadata_only,
            raw: opts.raw,
        };
        return read_file_symbol(
            path,
            canon_path,
            sym,
            &sym_opts,
            auto_diff,
            cache_ctx,
            &mut budgets.output,
        );
    }

    let (offset, limit, tail) = resolve_range(spec, defaults, opts);
    let auto_full_medium = opts.limit.is_none()
        && opts.offset.is_none()
        && opts.tail.is_none()
        && matches!(spec, PathSpec::Plain)
        && !opts.raw
        && !opts.metadata_only;
    if auto_full_medium && is_auto_full_json_path(path) {
        budgets.output = budgets.output.max(RAW_OUTPUT_BUDGET);
    }
    let slice = FileSliceOpts {
        offset,
        limit,
        tail,
        metadata_only: false,
        raw: opts.raw,
        since_sha256: effective_since,
        auto_diff,
        auto_full_medium,
    };

    if let Some(snap) = lookup_fresh_snapshot(canon_path, cache_ctx) {
        return read_file_from_snapshot(
            path,
            canon_path,
            snap,
            true,
            slice,
            cache_ctx,
            &mut budgets.output,
        );
    }
    read_file_streaming(
        path,
        canon_path,
        slice,
        defaults.image_opts,
        cache_ctx,
        budgets,
    )
}

#[cfg(test)]
pub fn read_one(cwd: &Path, a: &ReadArgs, policy: &Policy) -> Result<ReadEntry> {
    read_one_with_cache(cwd, a, policy, "", None)
}

pub fn read_one_with_cache(
    cwd: &Path,
    a: &ReadArgs,
    policy: &Policy,
    owner: &str,
    cache: Option<&SnapshotCache>,
) -> Result<ReadEntry> {
    let opts = ReadOpts::from_read(a);
    let (path, spec) = split_path_spec(cwd, &a.path, policy);
    let wire_cwd = WireCwd::new(cwd);
    let cache_ctx = CacheCtx { owner, cache };
    let mut budgets = ReadBudgets::new(opts.raw);

    // Check path policy before option validation so denied paths never leak existence or
    // path-spec parsing differences through `InvalidArguments` vs `PermissionDenied`.
    let res = policy
        .check_canonical(&path)
        .and_then(|canon_path| {
            let outline_matcher = validate_opts(&opts, &spec)?;
            dispatch_read(
                &path,
                &canon_path,
                a,
                &opts,
                &spec,
                outline_matcher.as_ref(),
                policy,
                &wire_cwd,
                cache_ctx,
                &mut budgets,
            )
        })
        .map_err(|mut err| {
            if err.code == Code::NotFound && err.message == "File not found" {
                let clean_target = crate::util::clean_path(&path);
                let clean_cwd = crate::util::clean_path(cwd);
                err.message = format!(
                    "File not found: {} (cwd={})",
                    clean_target.display(),
                    clean_cwd.display()
                );
                if let Some(existing) =
                    detect_double_prefix_existing(&clean_cwd, &clean_target, policy)
                {
                    err.recovery = format!(
                        "Did you double-prefix the path? Existing path: {existing} (note: tools.glob() returns cwd-relative paths)."
                    );
                }
            }
            err
        });

    let mut entry = res?;
    project_wire_entry(&mut entry, &wire_cwd, &path);
    Ok(entry)
}

/// Detect accidental double-prefixed relative paths (e.g. `crates/a/crates/a/Cargo.toml` caused
/// by joining `dir + m.path` on `tools.glob({ path: dir })` results) and verify the deduplicated
/// candidate passes `Policy::check_canonical` BEFORE testing existence (zero policy oracle).
fn detect_double_prefix_existing(
    clean_cwd: &Path,
    clean_target: &Path,
    policy: &Policy,
) -> Option<String> {
    use std::path::{Component, PathBuf};

    let (base, rel) = match clean_target.strip_prefix(clean_cwd) {
        Ok(r) => (clean_cwd.to_path_buf(), r),
        Err(_) => return None,
    };
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os),
            _ => None,
        })
        .collect();
    if comps.len() < 2 {
        return None;
    }

    let eq_seg = |a: &std::ffi::OsStr, b: &std::ffi::OsStr| -> bool {
        if cfg!(windows) {
            a.to_string_lossy()
                .eq_ignore_ascii_case(&b.to_string_lossy())
        } else {
            a == b
        }
    };

    // Try longest contiguous repeated prefix slice first (e.g. `crates/reach-connect` repeated).
    let max_k = comps.len() / 2;
    for k in (1..=max_k).rev() {
        for i in 0..=(comps.len() - 2 * k) {
            let repeated = (0..k).all(|off| eq_seg(comps[i + off], comps[i + k + off]));
            if !repeated {
                continue;
            }
            let mut dedup_rel = PathBuf::new();
            for (idx, seg) in comps.iter().enumerate() {
                if idx < i + k || idx >= i + 2 * k {
                    dedup_rel.push(seg);
                }
            }
            let candidate = base.join(&dedup_rel);
            if let Ok(canon) = policy.check_canonical(&candidate)
                && canon.exists()
            {
                let display = dedup_rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                return Some(display);
            }
        }
    }
    None
}
