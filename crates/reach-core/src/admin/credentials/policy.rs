use super::UpdateRoots;
use crate::admin::{ApiError, fail, fail_from, internal};
use crate::auth::{self, Store};
use axum::http::StatusCode;
use std::path::PathBuf;

pub(super) fn parse_optional_prompt_mode(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::config::PromptMode>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::config::PromptMode::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid prompt mode (use auto, code, or remote)",
            )
        })
}

pub(super) fn parse_optional_tool_surface(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::types::ToolSurface>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    crate::types::ToolSurface::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid tool surface (use auto, split, or unified)",
            )
        })
}

pub(super) fn parse_optional_dialect(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::operation::dialect::DialectSetting>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    crate::operation::dialect::DialectSetting::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid dialect (use inherit, auto, canonical, claude_code, codex, or antigravity)",
            )
        })
}

pub(super) fn parse_optional_prompt_style(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::types::PromptStyle>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case("auto") || raw.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    crate::types::PromptStyle::parse(raw)
        .map(Some)
        .ok_or_else(|| {
            fail(
                StatusCode::BAD_REQUEST,
                "Invalid prompt style (use inherit, guided, or lean)",
            )
        })
}

pub(super) fn parse_optional_max_output_tokens(
    raw: Option<usize>,
) -> std::result::Result<Option<usize>, ApiError> {
    let Some(v) = raw else {
        return Ok(None);
    };
    if (crate::types::MIN_MAX_OUTPUT_TOKENS..=crate::types::MAX_MAX_OUTPUT_TOKENS).contains(&v) {
        Ok(Some(v))
    } else {
        Err(fail(
            StatusCode::BAD_REQUEST,
            &format!(
                "Invalid max_output_tokens (expected {}..={})",
                crate::types::MIN_MAX_OUTPUT_TOKENS,
                crate::types::MAX_MAX_OUTPUT_TOKENS
            ),
        ))
    }
}

pub(super) fn parse_optional_default_cwd_raw(raw: Option<&str>) -> Option<PathBuf> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("inherit")
    {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

pub(super) fn validate_default_cwd_for_policy(
    cwd: &std::path::Path,
    base_policy: &crate::policy::BasePolicy,
    config: &crate::Config,
    path_mode: auth::PathMode,
    roots: &[PathBuf],
    denied_paths: &[PathBuf],
) -> std::result::Result<PathBuf, ApiError> {
    if !cwd.is_absolute() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "default_cwd must be an absolute directory path",
        ));
    }
    let temp_principal = auth::Principal {
        path_mode,
        roots: roots.to_vec(),
        denied_paths: denied_paths.to_vec(),
        ..Default::default()
    };
    let pol = crate::policy::Policy::with_base(base_policy, config, &temp_principal)
        .map_err(fail_from)?;
    let canon = pol.check_canonical(cwd).map_err(|err| match err.code {
        crate::error::Code::PermissionDenied => fail(StatusCode::BAD_REQUEST, &err.message),
        _ => fail_from(err),
    })?;
    if !canon.is_dir() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "default_cwd must be an existing directory",
        ));
    }
    Ok(crate::policy::clean_path(&canon))
}

fn validate_roots(roots: Vec<PathBuf>) -> std::result::Result<Vec<PathBuf>, ApiError> {
    for root in &roots {
        if !root.is_absolute() || !root.is_dir() {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Workspace roots must be existing absolute directories",
            ));
        }
    }
    Ok(crate::policy::dedupe_roots(roots))
}

fn validate_denied_paths(paths: Vec<PathBuf>) -> std::result::Result<Vec<PathBuf>, ApiError> {
    for path in &paths {
        if !path.is_absolute() {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Denied paths must be absolute paths",
            ));
        }
    }
    Ok(crate::policy::dedupe_roots(paths))
}

pub(super) fn resolve_path_policy(
    requested_mode: Option<auth::PathMode>,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
) -> std::result::Result<(auth::PathMode, Vec<PathBuf>, Vec<PathBuf>), ApiError> {
    if !roots.is_empty() && !denied_paths.is_empty() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Cannot combine allowed roots and denied paths on the same credential",
        ));
    }
    let mode = requested_mode.unwrap_or(if !roots.is_empty() {
        auth::PathMode::Allow
    } else if !denied_paths.is_empty() {
        auth::PathMode::Deny
    } else {
        auth::PathMode::All
    });
    match mode {
        auth::PathMode::All => {
            if !roots.is_empty() || !denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'all' does not take allowed roots or denied paths",
                ));
            }
            Ok((auth::PathMode::All, Vec::new(), Vec::new()))
        }
        auth::PathMode::Allow => {
            if !denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'allow' cannot include denied paths",
                ));
            }
            if roots.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Provide at least one existing absolute workspace directory",
                ));
            }
            Ok((auth::PathMode::Allow, validate_roots(roots)?, Vec::new()))
        }
        auth::PathMode::Deny => {
            if !roots.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Path mode 'deny' cannot include allowed roots",
                ));
            }
            if denied_paths.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Provide at least one absolute path to deny",
                ));
            }
            Ok((
                auth::PathMode::Deny,
                Vec::new(),
                validate_denied_paths(denied_paths)?,
            ))
        }
    }
}

pub(super) fn mutate_credential_store<T>(
    auth_file: &std::path::Path,
    auth_cache: &auth::CachedStore,
    base_policy: Option<&crate::policy::BasePolicy>,
    mutate: impl FnOnce(&mut Store) -> std::result::Result<T, ApiError>,
) -> std::result::Result<T, ApiError> {
    let _lock = auth::acquire_file_lock(auth_file, "Credential store is busy").map_err(|e| {
        if e.to_string().contains("Credential store is busy") {
            eprintln!("Management lock contended: {e:#}");
            fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "Credential store is busy; retry shortly",
            )
        } else {
            internal(e)
        }
    })?;
    let mut store = Store::load(auth_file).map_err(internal)?;
    let out = mutate(&mut store)?;
    store.save(auth_file).map_err(internal)?;
    auth_cache.invalidate();
    if let Some(bp) = base_policy {
        bp.invalidate_roots();
    }
    Ok(out)
}

pub(super) struct ParsedRootsUpdate {
    pub(super) mode_update: Option<Option<crate::config::PromptMode>>,
    pub(super) surface_update: Option<Option<crate::types::ToolSurface>>,
    pub(super) dialect_update: Option<Option<crate::operation::dialect::DialectSetting>>,
    pub(super) prompt_style_update: Option<Option<crate::types::PromptStyle>>,
    pub(super) default_cwd_update: Option<Option<PathBuf>>,
    pub(super) max_output_tokens_update: Option<Option<usize>>,
    pub(super) has_path_update: bool,
}

pub(super) fn parse_update_roots_inputs(
    input: &UpdateRoots,
) -> std::result::Result<ParsedRootsUpdate, ApiError> {
    let mode_update = match &input.mode {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid prompt mode (use auto, null, code/local, or remote)",
                ));
            }
            Some(parse_optional_prompt_mode(Some(trimmed))?)
        }
    };
    let surface_update = match &input.surface {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid tool surface (use auto, inherit, null, split, or unified)",
                ));
            }
            Some(parse_optional_tool_surface(Some(trimmed))?)
        }
    };
    let default_cwd_update = match &input.default_cwd {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => Some(parse_optional_default_cwd_raw(Some(raw))),
    };
    let max_output_tokens_update = match input.max_output_tokens {
        None => None,
        Some(None) => Some(None),
        Some(Some(v)) => Some(parse_optional_max_output_tokens(Some(v))?),
    };
    let dialect_update = match &input.dialect {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid dialect (use inherit, null, auto, canonical, claude_code, codex, or antigravity)",
                ));
            }
            Some(parse_optional_dialect(Some(trimmed))?)
        }
    };
    let prompt_style_update = match &input.prompt_style {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Invalid prompt style (use inherit, null, guided, or lean)",
                ));
            }
            Some(parse_optional_prompt_style(Some(trimmed))?)
        }
    };
    let has_path_update =
        input.path_mode.is_some() || input.roots.is_some() || input.denied_paths.is_some();
    if !has_path_update
        && default_cwd_update.is_none()
        && mode_update.is_none()
        && surface_update.is_none()
        && dialect_update.is_none()
        && prompt_style_update.is_none()
        && max_output_tokens_update.is_none()
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Provide a path policy, default_cwd, prompt mode, tool surface, dialect, prompt_style, or max_output_tokens update",
        ));
    }
    Ok(ParsedRootsUpdate {
        mode_update,
        surface_update,
        dialect_update,
        prompt_style_update,
        default_cwd_update,
        max_output_tokens_update,
        has_path_update,
    })
}

pub(super) struct NextPathPolicy {
    pub(super) path_mode: auth::PathMode,
    pub(super) roots: Vec<PathBuf>,
    pub(super) denied_paths: Vec<PathBuf>,
    pub(super) changed: bool,
}

pub(super) fn resolve_next_path_policy(
    cred: &auth::Credential,
    resolved_policy: Option<(auth::PathMode, Vec<PathBuf>, Vec<PathBuf>)>,
    explicit_path_mode: bool,
) -> std::result::Result<NextPathPolicy, ApiError> {
    let current_mode = cred.effective_path_mode();
    if let Some((path_mode, roots, denied_paths)) = resolved_policy {
        if !explicit_path_mode && path_mode != current_mode {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Changing path_mode requires passing 'path_mode' explicitly",
            ));
        }
        Ok(NextPathPolicy {
            path_mode,
            roots,
            denied_paths,
            changed: true,
        })
    } else {
        Ok(NextPathPolicy {
            path_mode: current_mode,
            roots: cred.roots.clone(),
            denied_paths: cred.denied_paths.clone(),
            changed: false,
        })
    }
}

pub(super) fn resolve_next_default_cwd(
    default_cwd_update: &Option<Option<PathBuf>>,
    existing_cwd: Option<PathBuf>,
    next_policy: &NextPathPolicy,
    base_policy: &crate::policy::BasePolicy,
    config: &crate::Config,
) -> std::result::Result<Option<PathBuf>, ApiError> {
    match default_cwd_update {
        Some(None) => Ok(None),
        Some(Some(raw_cwd)) => Ok(Some(validate_default_cwd_for_policy(
            raw_cwd,
            base_policy,
            config,
            next_policy.path_mode,
            &next_policy.roots,
            &next_policy.denied_paths,
        )?)),
        None => {
            if next_policy.changed
                && let Some(prev_cwd) = existing_cwd.as_deref()
            {
                validate_default_cwd_for_policy(
                    prev_cwd,
                    base_policy,
                    config,
                    next_policy.path_mode,
                    &next_policy.roots,
                    &next_policy.denied_paths,
                )
                .map_err(|_| {
                    fail(
                        StatusCode::BAD_REQUEST,
                        "Existing default_cwd is no longer allowed by the new path policy; update or clear default_cwd",
                    )
                })?;
            }
            Ok(existing_cwd)
        }
    }
}
