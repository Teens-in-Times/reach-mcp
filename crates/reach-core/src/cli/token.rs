//! Credential management subcommands (`token issue|list|revoke|update`).
use super::args::{
    ScopePreset, TokenCommand, parse_cli_default_cwd, parse_cli_max_output_tokens,
    parse_cli_path_mode, parse_cli_prompt_mode, parse_cli_tool_surface, parse_ttl_duration,
};
use anyhow::{Context, Result};
use reach_core::policy::{dedupe_roots, root_key};
use reach_core::{Config, auth::Store};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

fn effective_roots(roots: &[PathBuf], default_cwd: &Path) -> Vec<PathBuf> {
    if roots.is_empty() {
        vec![default_cwd.to_path_buf()]
    } else {
        roots.to_vec()
    }
}

fn ensure_existing_abs_dirs(paths: &[PathBuf], msg: &str) -> Result<()> {
    anyhow::ensure!(paths.iter().all(|p| p.is_absolute() && p.is_dir()), "{msg}");
    Ok(())
}

fn ensure_abs_paths(paths: &[PathBuf], msg: &str) -> Result<()> {
    anyhow::ensure!(paths.iter().all(|p| p.is_absolute()), "{msg}");
    Ok(())
}

pub(crate) fn cmd_token(config: &Config, command: TokenCommand) -> Result<()> {
    let _lock = reach_core::auth::acquire_file_lock(
        &config.auth_file,
        "Another credential change is in progress",
    )?;
    let mut store = Store::load(&config.auth_file)?;
    match command {
        TokenCommand::Issue {
            principal,
            label,
            preset,
            scopes,
            ttl,
            ttl_hours,
            ttl_seconds,
            token_file,
            path_mode,
            roots,
            denied_paths,
            mode,
            surface,
            default_cwd,
            max_output_tokens,
        } => token_issue(
            config,
            &mut store,
            IssueParams {
                principal,
                label,
                preset,
                scopes,
                ttl,
                ttl_hours,
                ttl_seconds,
                token_file,
                path_mode,
                roots,
                denied_paths,
                mode,
                surface,
                default_cwd,
                max_output_tokens,
            },
        ),
        TokenCommand::List => token_list(&store),
        TokenCommand::Revoke { id } => token_revoke(config, &mut store, id),
        TokenCommand::Update {
            id,
            path_mode,
            roots,
            add,
            remove,
            denied_paths,
            mode,
            surface,
            default_cwd,
            max_output_tokens,
        } => token_roots(
            config,
            &mut store,
            RootsParams {
                id,
                path_mode,
                roots,
                add,
                remove,
                denied_paths,
                mode,
                surface,
                default_cwd,
                max_output_tokens,
            },
        ),
    }
}

struct IssueParams {
    principal: String,
    label: String,
    preset: Option<ScopePreset>,
    scopes: Option<Vec<String>>,
    ttl: Option<String>,
    ttl_hours: u64,
    ttl_seconds: Option<u64>,
    token_file: Option<PathBuf>,
    path_mode: Option<String>,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    mode: Option<String>,
    surface: Option<String>,
    default_cwd: Option<String>,
    max_output_tokens: Option<String>,
}

struct RootsParams {
    id: String,
    path_mode: Option<String>,
    roots: Vec<PathBuf>,
    add: Vec<PathBuf>,
    remove: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    mode: Option<String>,
    surface: Option<String>,
    default_cwd: Option<String>,
    max_output_tokens: Option<String>,
}

fn resolve_issue_policy(
    default_cwd: &Path,
    path_mode: Option<&str>,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
) -> Result<(reach_core::auth::PathMode, Vec<PathBuf>, Vec<PathBuf>)> {
    anyhow::ensure!(
        roots.is_empty() || denied_paths.is_empty(),
        "Cannot combine --root and --deny-path on the same credential"
    );
    let resolved_path_mode = match path_mode {
        Some(raw) => parse_cli_path_mode(raw)?,
        None if !roots.is_empty() => reach_core::auth::PathMode::Allow,
        None if !denied_paths.is_empty() => reach_core::auth::PathMode::Deny,
        None => reach_core::auth::PathMode::All,
    };
    let (final_roots, final_denied) = match resolved_path_mode {
        reach_core::auth::PathMode::All => {
            anyhow::ensure!(
                roots.is_empty() && denied_paths.is_empty(),
                "--path-mode all cannot be combined with --root or --deny-path"
            );
            (Vec::new(), Vec::new())
        }
        reach_core::auth::PathMode::Allow => {
            anyhow::ensure!(
                denied_paths.is_empty(),
                "--path-mode allow cannot be combined with --deny-path"
            );
            let roots = effective_roots(&roots, default_cwd);
            ensure_existing_abs_dirs(&roots, "Roots must be existing absolute directories")?;
            (dedupe_roots(roots), Vec::new())
        }
        reach_core::auth::PathMode::Deny => {
            anyhow::ensure!(
                roots.is_empty(),
                "--path-mode deny cannot be combined with --root"
            );
            anyhow::ensure!(
                !denied_paths.is_empty(),
                "--path-mode deny requires at least one --deny-path"
            );
            ensure_abs_paths(&denied_paths, "Denied paths must be absolute paths")?;
            (Vec::new(), dedupe_roots(denied_paths))
        }
    };
    Ok((resolved_path_mode, final_roots, final_denied))
}

fn write_token_file_and_save(
    file: &Path,
    token: &str,
    store: &Store,
    auth_file: &Path,
) -> Result<()> {
    anyhow::ensure!(file.is_absolute(), "Token file must be absolute");
    let mut output = reach_core::auth::create_owner_only_file(file)?;
    let write_result = (|| -> Result<()> {
        output.write_all(token.as_bytes())?;
        output.sync_all()?;
        Ok(())
    })();
    drop(output);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(file);
        return Err(e);
    }
    if let Err(e) = store.save(auth_file) {
        let _ = std::fs::remove_file(file);
        return Err(e);
    }
    Ok(())
}

fn token_issue(config: &Config, store: &mut Store, params: IssueParams) -> Result<()> {
    let parsed_mode = match params.mode.as_deref() {
        Some(raw) => parse_cli_prompt_mode(raw)?,
        None => None,
    };
    let parsed_surface = match params.surface.as_deref() {
        Some(raw) => parse_cli_tool_surface(raw)?,
        None => None,
    };
    let parsed_default_cwd = match params.default_cwd.as_deref() {
        Some(raw) => parse_cli_default_cwd(raw)?,
        None => None,
    };
    let parsed_max_output_tokens = match params.max_output_tokens.as_deref() {
        Some(raw) => parse_cli_max_output_tokens(raw)?,
        None => None,
    };
    let (resolved_path_mode, final_roots, final_denied) = resolve_issue_policy(
        &config.default_cwd,
        params.path_mode.as_deref(),
        params.roots,
        params.denied_paths,
    )?;
    let scopes = match (params.preset, params.scopes) {
        (Some(preset), None) => preset.scopes(),
        (None, Some(s)) => s,
        (Some(_), Some(_)) => anyhow::bail!("Cannot combine --preset and --scopes"),
        (None, None) => vec!["*".to_owned()],
    };
    let ttl_secs = if let Some(s) = params.ttl_seconds {
        anyhow::ensure!(
            (10..=315_360_000).contains(&s),
            "Invalid --ttl-seconds {s} (expected 10..=315360000)"
        );
        s
    } else if let Some(raw_ttl) = params.ttl.as_deref() {
        parse_ttl_duration(raw_ttl)?
    } else {
        anyhow::ensure!(
            (1..=87600).contains(&params.ttl_hours),
            "Invalid --ttl-hours {} (expected 1..=87600)",
            params.ttl_hours
        );
        params.ttl_hours.checked_mul(3600).context("TTL overflow")?
    };
    let (id, token) = store.issue(&params.principal, &params.label, scopes, Some(ttl_secs))?;
    store.set_default_cwd(&id, parsed_default_cwd.clone())?;
    let cred = store
        .credentials
        .get_mut(&id)
        .context("Issued credential missing from store")?;
    cred.path_mode = Some(resolved_path_mode);
    cred.roots = final_roots;
    cred.denied_paths = final_denied;
    cred.mode = parsed_mode;
    cred.surface = parsed_surface;
    cred.max_output_tokens = parsed_max_output_tokens;
    let scopes_summary = cred.scopes.join(",");
    let mode_summary = parsed_mode.map_or("auto", |m| m.as_str());
    let surface_summary = parsed_surface.map_or("auto", |s| s.as_str());
    let default_cwd_summary = parsed_default_cwd
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "auto".to_string());
    if let Some(file) = params.token_file {
        write_token_file_and_save(&file, &token, store, &config.auth_file)?;
        println!(
            "Issued {id} for {}; secret written once to {}",
            params.principal,
            file.display()
        );
    } else {
        store.save(&config.auth_file)?;
        println!("{token}");
    }
    eprintln!(
        "Issued credential {id}: path_mode={}, scopes={scopes_summary}, mode={mode_summary}, surface={surface_summary}, default_cwd={default_cwd_summary}",
        resolved_path_mode.as_str()
    );
    Ok(())
}

fn token_list(store: &Store) -> Result<()> {
    let rows: Vec<_> = store
        .credentials
        .iter()
        .map(|(id, c)| {
            serde_json::json!({
                "id": id,
                "principal": c.principal,
                "label": c.label,
                "scopes": c.scopes,
                "path_mode": c.effective_path_mode(),
                "roots": c.roots,
                "denied_paths": c.denied_paths,
                "mode": c.mode,
                "surface": c.surface,
                "default_cwd": c.default_cwd,
                "max_output_tokens": c.max_output_tokens,
                "created_at": c.created_at,
                "expires_at": c.expires_at,
                "revoked": c.revoked
            })
        })
        .collect();
    println!("{}", serde_json::to_string_pretty(&rows)?);
    Ok(())
}

fn token_revoke(config: &Config, store: &mut Store, id: String) -> Result<()> {
    store
        .credentials
        .get_mut(&id)
        .context("Credential not found")?
        .revoked = true;
    store.save(&config.auth_file)?;
    println!("Revoked {id}; takes effect on the next request.");
    Ok(())
}

fn apply_roots_update(
    cred: &mut reach_core::auth::Credential,
    default_cwd: &Path,
    path_mode: Option<&str>,
    roots: Vec<PathBuf>,
    add: Vec<PathBuf>,
    remove: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
) -> Result<()> {
    let current_mode = cred.effective_path_mode();
    let target_mode = match path_mode {
        Some(raw) => parse_cli_path_mode(raw)?,
        None if !denied_paths.is_empty() => {
            anyhow::ensure!(
                current_mode == reach_core::auth::PathMode::Deny,
                "Credential is currently in path_mode={}; pass --path-mode deny explicitly to switch modes",
                current_mode.as_str()
            );
            reach_core::auth::PathMode::Deny
        }
        None => {
            anyhow::ensure!(
                current_mode == reach_core::auth::PathMode::Allow,
                "Credential is currently in path_mode={}; pass --path-mode allow explicitly to switch modes (this clears any denied_paths)",
                current_mode.as_str()
            );
            reach_core::auth::PathMode::Allow
        }
    };
    match target_mode {
        reach_core::auth::PathMode::All => {
            anyhow::ensure!(
                roots.is_empty() && add.is_empty() && remove.is_empty() && denied_paths.is_empty(),
                "--path-mode all cannot be combined with --root, --add, --remove, or --deny-path"
            );
            cred.path_mode = Some(reach_core::auth::PathMode::All);
            cred.roots.clear();
            cred.denied_paths.clear();
        }
        reach_core::auth::PathMode::Deny => {
            anyhow::ensure!(
                roots.is_empty() && add.is_empty() && remove.is_empty(),
                "--path-mode deny cannot be combined with --root, --add, or --remove"
            );
            anyhow::ensure!(
                !denied_paths.is_empty(),
                "--path-mode deny requires at least one --deny-path"
            );
            ensure_abs_paths(&denied_paths, "Denied paths must be absolute paths")?;
            cred.path_mode = Some(reach_core::auth::PathMode::Deny);
            cred.roots.clear();
            cred.denied_paths = dedupe_roots(denied_paths);
        }
        reach_core::auth::PathMode::Allow => {
            anyhow::ensure!(
                denied_paths.is_empty(),
                "--path-mode allow cannot be combined with --deny-path"
            );
            let updated = if !roots.is_empty() {
                ensure_existing_abs_dirs(&roots, "Roots must be existing absolute directories")?;
                dedupe_roots(roots)
            } else if !add.is_empty() || !remove.is_empty() {
                ensure_existing_abs_dirs(
                    &add,
                    "Added roots must be existing absolute directories",
                )?;
                let mut current = effective_roots(&cred.roots, default_cwd);
                current.extend(add);
                let remove_keys: std::collections::HashSet<String> =
                    remove.iter().map(|p| root_key(p)).collect();
                let filtered: Vec<PathBuf> = dedupe_roots(current)
                    .into_iter()
                    .filter(|p| !remove_keys.contains(&root_key(p)))
                    .collect();
                anyhow::ensure!(
                    !filtered.is_empty(),
                    "At least one workspace root must remain"
                );
                filtered
            } else {
                let fallback = effective_roots(&cred.roots, default_cwd);
                ensure_existing_abs_dirs(&fallback, "Roots must be existing absolute directories")?;
                dedupe_roots(fallback)
            };
            cred.path_mode = Some(reach_core::auth::PathMode::Allow);
            cred.roots = updated;
            cred.denied_paths.clear();
        }
    }
    Ok(())
}

fn token_roots(config: &Config, store: &mut Store, params: RootsParams) -> Result<()> {
    let has_path_change = params.path_mode.is_some()
        || !params.roots.is_empty()
        || !params.add.is_empty()
        || !params.remove.is_empty()
        || !params.denied_paths.is_empty();
    let parsed_default_cwd = match params.default_cwd.as_deref() {
        Some(raw) => Some(parse_cli_default_cwd(raw)?),
        None => None,
    };
    let parsed_max_output_tokens = match params.max_output_tokens.as_deref() {
        Some(raw) => Some(parse_cli_max_output_tokens(raw)?),
        None => None,
    };
    {
        let cred = store
            .credentials
            .get_mut(&params.id)
            .filter(|c| !c.revoked)
            .context("Credential not found or already revoked")?;
        if !has_path_change
            && params.mode.is_none()
            && params.surface.is_none()
            && parsed_default_cwd.is_none()
            && parsed_max_output_tokens.is_none()
        {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "path_mode": cred.effective_path_mode(),
                    "roots": cred.roots,
                    "denied_paths": cred.denied_paths,
                    "mode": cred.mode,
                    "surface": cred.surface,
                    "default_cwd": cred.default_cwd,
                    "max_output_tokens": cred.max_output_tokens,
                }))?
            );
            return Ok(());
        }
        if has_path_change {
            apply_roots_update(
                cred,
                &config.default_cwd,
                params.path_mode.as_deref(),
                params.roots,
                params.add,
                params.remove,
                params.denied_paths,
            )?;
        }
        if let Some(raw_mode) = params.mode.as_deref() {
            cred.mode = parse_cli_prompt_mode(raw_mode)?;
        }
        if let Some(raw_surface) = params.surface.as_deref() {
            cred.surface = parse_cli_tool_surface(raw_surface)?;
        }
    }
    if let Some(new_default_cwd) = parsed_default_cwd {
        store.set_default_cwd(&params.id, new_default_cwd)?;
    }
    if let Some(new_max_tokens) = parsed_max_output_tokens {
        store
            .credentials
            .get_mut(&params.id)
            .context("Credential not found")?
            .max_output_tokens = new_max_tokens;
    }
    let cred = store
        .credentials
        .get(&params.id)
        .context("Credential not found")?;
    let summary = serde_json::json!({
        "path_mode": cred.effective_path_mode(),
        "roots": cred.roots,
        "denied_paths": cred.denied_paths,
        "mode": cred.mode,
        "surface": cred.surface,
        "default_cwd": cred.default_cwd,
    });
    store.save(&config.auth_file)?;
    println!(
        "Updated access policy for {}; takes effect on the next request:\n{}",
        params.id,
        serde_json::to_string_pretty(&summary)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_issue_rejects_out_of_range_ttl_hours() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = reach_core::ReachHome::new(dir.path().to_path_buf());
        let mut cfg = Config::for_home(&home, dir.path().to_path_buf());
        cfg.listen = "127.0.0.1:0".parse().expect("addr");
        cfg.admin_listen = None;
        let mut store = Store::default();
        for bad_ttl in [0u64, 87601u64] {
            let err = token_issue(
                &cfg,
                &mut store,
                IssueParams {
                    principal: "alice".into(),
                    label: "test".into(),
                    preset: None,
                    scopes: Some(vec!["*".into()]),
                    ttl: None,
                    ttl_hours: bad_ttl,
                    ttl_seconds: None,
                    token_file: None,
                    path_mode: None,
                    roots: Vec::new(),
                    denied_paths: Vec::new(),
                    mode: None,
                    surface: None,
                    default_cwd: None,
                    max_output_tokens: None,
                },
            )
            .expect_err("out-of-range ttl_hours must fail");
            assert!(err.to_string().contains("Invalid --ttl-hours"));
        }
    }

    #[test]
    fn token_issue_and_roots_update_persist_credentials_and_reject_missing_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = reach_core::ReachHome::new(dir.path().to_path_buf());
        let workspace = dir.path().join("ws");
        std::fs::create_dir_all(&workspace).expect("mkdir ws");
        let mut cfg = Config::for_home(&home, workspace.clone());
        cfg.listen = "127.0.0.1:0".parse().expect("addr");
        cfg.admin_listen = None;
        let token_out = dir.path().join("issued.token");

        let mut store = Store::default();
        token_issue(
            &cfg,
            &mut store,
            IssueParams {
                principal: "bob".into(),
                label: "ci-worker".into(),
                preset: None,
                scopes: Some(vec!["read".into()]),
                ttl: None,
                ttl_hours: 24,
                ttl_seconds: None,
                token_file: Some(token_out.clone()),
                path_mode: Some("allow".into()),
                roots: vec![workspace.clone()],
                denied_paths: Vec::new(),
                mode: Some("remote".into()),
                surface: Some("unified".into()),
                default_cwd: None,
                max_output_tokens: Some("4096".into()),
            },
        )
        .expect("token_issue succeeds");

        assert_eq!(store.credentials.len(), 1);
        let id = store.credentials.keys().next().expect("cred id").clone();
        assert_eq!(store.credentials[&id].max_output_tokens, Some(4096));
        let written_secret = std::fs::read_to_string(&token_out).expect("read token_file");
        assert!(
            !written_secret.trim().is_empty(),
            "token_file must contain the issued secret"
        );

        token_roots(
            &cfg,
            &mut store,
            RootsParams {
                id: id.clone(),
                path_mode: None,
                roots: Vec::new(),
                add: Vec::new(),
                remove: Vec::new(),
                denied_paths: Vec::new(),
                mode: Some("code".into()),
                surface: None,
                default_cwd: None,
                max_output_tokens: Some("8192".into()),
            },
        )
        .expect("token_roots update succeeds");

        let reloaded = Store::load(&cfg.auth_file).expect("reload store");
        assert_eq!(reloaded.credentials[&id].max_output_tokens, Some(8192));
        assert_eq!(
            reloaded.credentials[&id].mode,
            Some(reach_core::PromptMode::Code)
        );

        let missing_err = token_roots(
            &cfg,
            &mut store,
            RootsParams {
                id: "cred_nonexistent".into(),
                path_mode: None,
                roots: Vec::new(),
                add: Vec::new(),
                remove: Vec::new(),
                denied_paths: Vec::new(),
                mode: None,
                surface: None,
                default_cwd: None,
                max_output_tokens: Some("2048".into()),
            },
        )
        .expect_err("missing credential must fail");
        assert!(missing_err.to_string().contains("Credential not found"));

        token_revoke(&cfg, &mut store, id.clone()).expect("revoke credential");
        let revoked_err = token_roots(
            &cfg,
            &mut store,
            RootsParams {
                id: id.clone(),
                path_mode: None,
                roots: Vec::new(),
                add: Vec::new(),
                remove: Vec::new(),
                denied_paths: Vec::new(),
                mode: None,
                surface: None,
                default_cwd: None,
                max_output_tokens: Some("2048".into()),
            },
        )
        .expect_err("revoked credential must fail");
        assert!(
            revoked_err
                .to_string()
                .contains("Credential not found or already revoked")
        );
    }
}
