//! MCP credential issuance, rotation, revocation, and path/dialect/surface policy updates.

use super::{Admin, ApiError, ApiResult, audit, fail, fail_from, internal};
use crate::auth::{self, Store};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issue {
    label: String,
    #[serde(default)]
    principal: Option<String>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    path_mode: Option<auth::PathMode>,
    #[serde(default)]
    roots: Vec<PathBuf>,
    #[serde(default)]
    denied_paths: Vec<PathBuf>,
    #[serde(default)]
    default_cwd: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    surface: Option<String>,
    #[serde(default)]
    dialect: Option<String>,
    #[serde(default)]
    prompt_style: Option<String>,
    #[serde(default)]
    max_output_tokens: Option<usize>,
    #[serde(default)]
    ttl_hours: Option<u64>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

fn resolve_issue_scopes(
    preset: Option<&str>,
    scopes: Option<Vec<String>>,
) -> std::result::Result<Vec<String>, ApiError> {
    match (preset.map(str::trim).filter(|s| !s.is_empty()), scopes) {
        (Some(_), Some(_)) => Err(fail(
            StatusCode::BAD_REQUEST,
            "Provide either 'preset' or 'scopes', not both",
        )),
        (Some(p), None) => match p.to_ascii_lowercase().as_str() {
            "full" => Ok(vec!["*".into()]),
            "write" => Ok(vec!["read".into(), "write".into()]),
            "read" => Ok(vec!["read".into()]),
            _ => Err(fail(
                StatusCode::BAD_REQUEST,
                "Invalid scope preset (use 'full', 'write', or 'read')",
            )),
        },
        (None, Some(s)) => Ok(s),
        (None, None) => Ok(vec!["*".into()]),
    }
}

fn endpoint(admin: &Admin) -> String {
    format!("http://{}/mcp", admin.hand.config.listen)
}

struct IssuedPolicy {
    scopes: Vec<String>,
    path_mode: auth::PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    default_cwd: Option<PathBuf>,
    mode: Option<crate::config::PromptMode>,
    surface: Option<crate::types::ToolSurface>,
    dialect: Option<crate::operation::dialect::DialectSetting>,
    prompt_style: Option<crate::types::PromptStyle>,
    max_output_tokens: Option<usize>,
}

fn issued(id: String, token: String, url: String, policy: IssuedPolicy) -> Json<Value> {
    Json(json!({
        "id": id,
        "token": token,
        "scopes": policy.scopes,
        "path_mode": policy.path_mode,
        "roots": policy.roots,
        "denied_paths": policy.denied_paths,
        "default_cwd": policy.default_cwd.as_ref().map(|p| crate::policy::clean_path(p)),
        "mode": policy.mode,
        "surface": policy.surface,
        "dialect": policy.dialect,
        "prompt_style": policy.prompt_style,
        "max_output_tokens": policy.max_output_tokens,
        "config": {
            "mcpServers": {
                "reach": {
                    "type": "http",
                    "url": url,
                    "headers": {
                        "Authorization": format!("Bearer {token}")
                    }
                }
            }
        }
    }))
}

pub(super) async fn issue(State(admin): State<Admin>, Json(input): Json<Issue>) -> ApiResult {
    let trimmed_label = input.label.trim();
    let ttl_secs = match (input.ttl_seconds, input.ttl_hours) {
        (Some(s), None) if (10..=315_360_000).contains(&s) => s,
        (None, Some(h)) if (1..=87600).contains(&h) => h * 3600,
        _ => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Provide either ttl_hours (1..=87600) or ttl_seconds (10..=315360000), not both",
            ));
        }
    };
    if trimmed_label.is_empty() || trimmed_label.chars().count() > 100 || input.label.len() > 400 {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Use a name (up to 100 characters / 400 UTF-8 bytes)",
        ));
    }
    let resolved_scopes = resolve_issue_scopes(input.preset.as_deref(), input.scopes)?;
    let prompt_mode = parse_optional_prompt_mode(input.mode.as_deref())?;
    let tool_surface = parse_optional_tool_surface(input.surface.as_deref())?;
    let dialect = parse_optional_dialect(input.dialect.as_deref())?;
    let prompt_style = parse_optional_prompt_style(input.prompt_style.as_deref())?;
    let max_output_tokens = parse_optional_max_output_tokens(input.max_output_tokens)?;
    let requested_default_cwd = parse_optional_default_cwd_raw(input.default_cwd.as_deref());
    let auth_file = admin.hand.config.auth_file.clone();
    let _auth_gate = auth::acquire_in_process_lock_gate(
        &auth_file,
        std::time::Duration::from_secs(2),
        "Credential store is busy",
    )
    .await
    .map_err(|e| {
        eprintln!("Management lock contended: {e:#}");
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential store is busy; retry shortly",
        )
    })?;
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let config = admin.hand.config.clone();
    let (id, token, policy) = tokio::task::spawn_blocking(
        move || -> std::result::Result<(String, String, IssuedPolicy), ApiError> {
            let (path_mode, roots, denied_paths) =
                resolve_path_policy(input.path_mode, input.roots, input.denied_paths)?;
            let default_cwd = requested_default_cwd
                .as_deref()
                .map(|cwd| {
                    validate_default_cwd_for_policy(
                        cwd,
                        &base_policy,
                        &config,
                        path_mode,
                        &roots,
                        &denied_paths,
                    )
                })
                .transpose()?;
            mutate_credential_store(&auth_file, &auth_cache, None, |store| {
                let principal = input
                    .principal
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("client-{}", uuid::Uuid::new_v4().simple()));
                let (id, token) = store
                    .issue(
                        &principal,
                        input.label.trim(),
                        resolved_scopes,
                        Some(ttl_secs),
                    )
                    .map_err(|_| {
                        fail(
                            StatusCode::BAD_REQUEST,
                            "Invalid principal (ASCII letters/digits/-/_/. up to 64 chars) or permissions",
                        )
                    })?;
                if let Some(cwd) = default_cwd {
                    store.set_default_cwd(&id, Some(cwd)).map_err(internal)?;
                }
                let cred = store
                    .credentials
                    .get_mut(&id)
                    .ok_or_else(|| internal("Issued credential missing from store"))?;
                cred.path_mode = Some(path_mode);
                cred.roots = roots;
                cred.denied_paths = denied_paths;
                cred.mode = prompt_mode;
                cred.surface = tool_surface;
                cred.dialect = dialect;
                cred.prompt_style = prompt_style;
                cred.max_output_tokens = max_output_tokens;
                let policy = IssuedPolicy {
                    scopes: cred.scopes.clone(),
                    path_mode: cred.effective_path_mode(),
                    roots: cred.roots.clone(),
                    denied_paths: cred.denied_paths.clone(),
                    default_cwd: cred.default_cwd.clone(),
                    mode: cred.mode,
                    surface: cred.surface,
                    dialect: cred.dialect,
                    prompt_style: cred.prompt_style,
                    max_output_tokens: cred.max_output_tokens,
                };
                Ok((id, token, policy))
            })
        },
    )
    .await
    .map_err(internal)??;
    audit(&admin, "credential.issue", &id).await;
    Ok(issued(id, token, endpoint(&admin), policy))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rotate {}

pub(super) async fn rotate(
    State(admin): State<Admin>,
    Path(id): Path<String>,
    Json(_input): Json<Rotate>,
) -> ApiResult {
    let auth_file = admin.hand.config.auth_file.clone();
    let _auth_gate = auth::acquire_in_process_lock_gate(
        &auth_file,
        std::time::Duration::from_secs(2),
        "Credential store is busy",
    )
    .await
    .map_err(|e| {
        eprintln!("Management lock contended: {e:#}");
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential store is busy; retry shortly",
        )
    })?;
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let target_id = id.clone();
    let (new, token, policy) = tokio::task::spawn_blocking(
        move || -> std::result::Result<(String, String, IssuedPolicy), ApiError> {
            mutate_credential_store(&auth_file, &auth_cache, Some(&base_policy), |store| {
                let now = auth::now();
                let old = store
                    .credentials
                    .get(&target_id)
                    .cloned()
                    .filter(|c| !c.revoked)
                    .ok_or_else(|| {
                        fail(
                            StatusCode::NOT_FOUND,
                            "Credential not found or already revoked",
                        )
                    })?;
                let ttl = old
                    .expires_at
                    .map(|exp| {
                        exp.checked_sub(now).filter(|t| *t > 0).ok_or_else(|| {
                            fail(
                                StatusCode::BAD_REQUEST,
                                "Expired credentials cannot be rotated",
                            )
                        })
                    })
                    .transpose()?;
                let old_path_mode = old.effective_path_mode();
                let (new, token) = store
                    .issue(&old.principal, &old.label, old.scopes, ttl)
                    .map_err(internal)?;
                let new_cred = store
                    .credentials
                    .get_mut(&new)
                    .ok_or_else(|| internal("Rotated credential missing from store"))?;
                new_cred.path_mode = Some(old_path_mode);
                new_cred.roots = old.roots;
                new_cred.denied_paths = old.denied_paths;
                new_cred.default_cwd = old.default_cwd;
                new_cred.mode = old.mode;
                new_cred.surface = old.surface;
                new_cred.dialect = old.dialect;
                new_cred.prompt_style = old.prompt_style;
                new_cred.max_output_tokens = old.max_output_tokens;
                let policy = IssuedPolicy {
                    scopes: new_cred.scopes.clone(),
                    path_mode: new_cred.effective_path_mode(),
                    roots: new_cred.roots.clone(),
                    denied_paths: new_cred.denied_paths.clone(),
                    default_cwd: new_cred.default_cwd.clone(),
                    mode: new_cred.mode,
                    surface: new_cred.surface,
                    dialect: new_cred.dialect,
                    prompt_style: new_cred.prompt_style,
                    max_output_tokens: new_cred.max_output_tokens,
                };
                store
                    .credentials
                    .get_mut(&target_id)
                    .ok_or_else(|| {
                        fail(
                            StatusCode::NOT_FOUND,
                            "Credential not found or already revoked",
                        )
                    })?
                    .revoked = true;
                Ok((new, token, policy))
            })
        },
    )
    .await
    .map_err(internal)??;
    audit(&admin, "credential.rotate", &id).await;
    Ok(issued(new, token, endpoint(&admin), policy))
}

fn deserialize_double_option<'de, T, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateRoots {
    #[serde(default)]
    path_mode: Option<auth::PathMode>,
    #[serde(default)]
    roots: Option<Vec<PathBuf>>,
    #[serde(default)]
    denied_paths: Option<Vec<PathBuf>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    default_cwd: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    mode: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    surface: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    dialect: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    prompt_style: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    max_output_tokens: Option<Option<usize>>,
}

struct UpdatedPolicy {
    path_mode: auth::PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    default_cwd: Option<PathBuf>,
    mode: Option<crate::config::PromptMode>,
    surface: Option<crate::types::ToolSurface>,
    dialect: Option<crate::operation::dialect::DialectSetting>,
    prompt_style: Option<crate::types::PromptStyle>,
    max_output_tokens: Option<usize>,
}

pub(super) async fn update_roots(
    State(admin): State<Admin>,
    Path(id): Path<String>,
    Json(input): Json<UpdateRoots>,
) -> ApiResult {
    let parsed = parse_update_roots_inputs(&input)?;
    let auth_file = admin.hand.config.auth_file.clone();
    let _auth_gate = auth::acquire_in_process_lock_gate(
        &auth_file,
        std::time::Duration::from_secs(2),
        "Credential store is busy",
    )
    .await
    .map_err(|e| {
        eprintln!("Management lock contended: {e:#}");
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential store is busy; retry shortly",
        )
    })?;
    let auth_cache = Arc::clone(&admin.hand.auth_cache);
    let base_policy = Arc::clone(&admin.hand.base_policy);
    let config = Arc::clone(&admin.hand.config);
    let (updated, id) = tokio::task::spawn_blocking(
        move || -> std::result::Result<(UpdatedPolicy, String), ApiError> {
            let resolved_policy = if parsed.has_path_update {
                let effective_requested = input.path_mode.or_else(|| {
                    if input.denied_paths.is_some() && input.roots.is_none() {
                        Some(auth::PathMode::Deny)
                    } else if input.roots.is_some() {
                        Some(auth::PathMode::Allow)
                    } else {
                        None
                    }
                });
                Some(resolve_path_policy(
                    effective_requested,
                    input.roots.unwrap_or_default(),
                    input.denied_paths.unwrap_or_default(),
                )?)
            } else {
                None
            };
            let explicit_path_mode = input.path_mode.is_some();
            let updated =
                mutate_credential_store(&auth_file, &auth_cache, Some(&base_policy), |store| {
                    let (next_policy, existing_cwd) = {
                        let cred = store
                            .credentials
                            .get(&id)
                            .filter(|c| !c.revoked)
                            .ok_or_else(|| {
                                fail(
                                    StatusCode::NOT_FOUND,
                                    "Credential not found or already revoked",
                                )
                            })?;
                        let next_policy =
                            resolve_next_path_policy(cred, resolved_policy, explicit_path_mode)?;
                        (next_policy, cred.default_cwd.clone())
                    };
                    let next_default_cwd = resolve_next_default_cwd(
                        &parsed.default_cwd_update,
                        existing_cwd,
                        &next_policy,
                        &base_policy,
                        &config,
                    )?;
                    if parsed.default_cwd_update.is_some() {
                        store
                            .set_default_cwd(&id, next_default_cwd)
                            .map_err(internal)?;
                    }
                    let cred = store.credentials.get_mut(&id).ok_or_else(|| {
                        fail(
                            StatusCode::NOT_FOUND,
                            "Credential not found or already revoked",
                        )
                    })?;
                    if next_policy.changed {
                        cred.path_mode = Some(next_policy.path_mode);
                        cred.roots = next_policy.roots;
                        cred.denied_paths = next_policy.denied_paths;
                    }
                    if let Some(m) = parsed.mode_update {
                        cred.mode = m;
                    }
                    if let Some(s) = parsed.surface_update {
                        cred.surface = s;
                    }
                    if let Some(d) = parsed.dialect_update {
                        cred.dialect = d;
                    }
                    if let Some(ps) = parsed.prompt_style_update {
                        cred.prompt_style = ps;
                    }
                    if let Some(t) = parsed.max_output_tokens_update {
                        cred.max_output_tokens = t;
                    }
                    Ok(UpdatedPolicy {
                        path_mode: cred.effective_path_mode(),
                        roots: cred.roots.clone(),
                        denied_paths: cred.denied_paths.clone(),
                        default_cwd: cred.default_cwd.clone(),
                        mode: cred.mode,
                        surface: cred.surface,
                        dialect: cred.dialect,
                        prompt_style: cred.prompt_style,
                        max_output_tokens: cred.max_output_tokens,
                    })
                })?;
            Ok((updated, id))
        },
    )
    .await
    .map_err(internal)??;
    audit(&admin, "credential.roots", &id).await;
    Ok(Json(json!({
        "ok": true,
        "id": id,
        "path_mode": updated.path_mode,
        "roots": updated.roots,
        "denied_paths": updated.denied_paths,
        "default_cwd": updated.default_cwd.as_ref().map(|p| crate::policy::clean_path(p)),
        "mode": updated.mode,
        "surface": updated.surface,
        "dialect": updated.dialect,
        "prompt_style": updated.prompt_style,
        "max_output_tokens": updated.max_output_tokens
    })))
}

pub(super) async fn revoke(State(admin): State<Admin>, Path(id): Path<String>) -> ApiResult {
    let auth_file = admin.hand.config.auth_file.clone();
    let _auth_gate = auth::acquire_in_process_lock_gate(
        &auth_file,
        std::time::Duration::from_secs(2),
        "Credential store is busy",
    )
    .await
    .map_err(|e| {
        eprintln!("Management lock contended: {e:#}");
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential store is busy; retry shortly",
        )
    })?;
    let auth_cache = admin.hand.auth_cache.clone();
    let base_policy = admin.hand.base_policy.clone();
    let target_id = id.clone();
    tokio::task::spawn_blocking(move || -> std::result::Result<(), ApiError> {
        mutate_credential_store(&auth_file, &auth_cache, Some(&base_policy), |store| {
            store
                .credentials
                .get_mut(&target_id)
                .ok_or_else(|| fail(StatusCode::NOT_FOUND, "Credential not found"))?
                .revoked = true;
            Ok(())
        })
    })
    .await
    .map_err(internal)??;
    audit(&admin, "credential.revoke", &id).await;
    Ok(Json(json!({"ok":true})))
}

fn parse_optional_enum<T>(
    raw: Option<&str>,
    reset_keyword: &str,
    parse_fn: fn(&str) -> Option<T>,
    invalid_msg: &'static str,
) -> std::result::Result<Option<T>, ApiError> {
    let Some(raw) = raw.map(str::trim) else {
        return Ok(None);
    };
    if raw.eq_ignore_ascii_case(reset_keyword) {
        return Ok(None);
    }
    parse_fn(raw)
        .map(Some)
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, invalid_msg))
}

fn parse_optional_prompt_mode(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::config::PromptMode>, ApiError> {
    parse_optional_enum(
        raw,
        "auto",
        crate::config::PromptMode::parse,
        "Invalid prompt mode (use auto, code, or remote)",
    )
}

fn parse_optional_tool_surface(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::types::ToolSurface>, ApiError> {
    parse_optional_enum(
        raw,
        "auto",
        crate::types::ToolSurface::parse,
        "Invalid tool surface (use auto, split, or unified)",
    )
}

fn parse_optional_dialect(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::operation::dialect::DialectSetting>, ApiError> {
    parse_optional_enum(
        raw,
        "inherit",
        crate::operation::dialect::DialectSetting::parse,
        "Invalid dialect (use inherit, auto, canonical, claude_code, codex, or antigravity)",
    )
}

fn parse_optional_prompt_style(
    raw: Option<&str>,
) -> std::result::Result<Option<crate::types::PromptStyle>, ApiError> {
    parse_optional_enum(
        raw,
        "inherit",
        crate::types::PromptStyle::parse,
        "Invalid prompt style (use inherit, guided, or lean)",
    )
}

fn parse_optional_max_output_tokens(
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

fn parse_optional_default_cwd_raw(raw: Option<&str>) -> Option<PathBuf> {
    let trimmed = raw?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("inherit")
    {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

fn validate_default_cwd_for_policy(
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

fn resolve_path_policy(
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

fn mutate_credential_store<T>(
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

struct ParsedRootsUpdate {
    mode_update: Option<Option<crate::config::PromptMode>>,
    surface_update: Option<Option<crate::types::ToolSurface>>,
    dialect_update: Option<Option<crate::operation::dialect::DialectSetting>>,
    prompt_style_update: Option<Option<crate::types::PromptStyle>>,
    default_cwd_update: Option<Option<PathBuf>>,
    max_output_tokens_update: Option<Option<usize>>,
    has_path_update: bool,
}

fn parse_update_roots_inputs(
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

struct NextPathPolicy {
    path_mode: auth::PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    changed: bool,
}

fn resolve_next_path_policy(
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

fn resolve_next_default_cwd(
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
