//! Init, catalog, UI, and status/diagnostics subcommands.
use super::serve::{open_browser, read_pid_file, secure_directory};
use anyhow::{Context, Result};
use reach_core::{Config, auth::Store};
use std::path::{Path, PathBuf};

pub(crate) fn cmd_init(
    directory: PathBuf,
    cwd: PathBuf,
    listen: std::net::SocketAddr,
    admin_listen: std::net::SocketAddr,
    no_admin: bool,
) -> Result<()> {
    anyhow::ensure!(
        directory.is_absolute() && !directory.exists(),
        "directory must be an absolute new private directory"
    );
    secure_directory(&directory)?;
    anyhow::ensure!(
        cwd.is_absolute() && cwd.is_dir(),
        "cwd must be an existing absolute directory"
    );
    let config_file = directory.join("config.json");
    anyhow::ensure!(!config_file.exists(), "Configuration already exists");
    let auth = directory.join("credentials.json");
    anyhow::ensure!(!auth.exists(), "Credential store already exists");
    Store::default().save(&auth)?;
    let c = Config {
        listen,
        auth_file: auth,
        default_cwd: cwd,
        state_dir: directory.join("state"),
        ssh: None,
        allowed_hosts: vec![],
        requests_per_minute: 240,
        admin: if no_admin {
            None
        } else {
            Some(reach_core::config::AdminConfig {
                listen: admin_listen,
                tickets_file: directory.join("login-tickets.json"),
            })
        },
        protected_paths: vec![directory],
        protect_sensitive_paths: true,
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        connect_status_file: None,
    };
    if let Some(admin) = &c.admin {
        reach_core::admin::prepare(&admin.tickets_file)?;
    }
    c.validate()?;
    std::fs::write(&config_file, serde_json::to_vec_pretty(&c)?)?;
    println!(
        "Initialized {}. Issue a credential before serving.",
        config_file.display()
    );
    Ok(())
}

pub(crate) fn cmd_catalog() -> Result<()> {
    let p = reach_core::auth::Principal {
        credential_id: "catalog".into(),
        id: "catalog".into(),
        scopes: vec!["*".into()],
        path_mode: reach_core::auth::PathMode::All,
        roots: vec![],
        denied_paths: vec![],
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        default_cwd: None,
        request_default_cwd: None,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&reach_core::catalog::exposed(&p))?
    );
    Ok(())
}

pub(crate) fn cmd_ui(config: &Config, no_open: bool) -> Result<()> {
    let admin = config
        .admin
        .as_ref()
        .context("Management listener is disabled")?;
    let url = reach_core::admin::login_url(admin)?;
    if no_open {
        println!("{url}");
    } else {
        open_browser(&url)?;
        println!("Opened Reach management. The login link expires after 3 minutes and one use.");
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    dir_size_bounded(path, 32)
}

fn dir_size_bounded(path: &Path, max_depth: usize) -> u64 {
    if max_depth == 0 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            if let Ok(m) = entry.metadata() {
                total = total.saturating_add(m.len());
            }
        } else if ft.is_dir() {
            total = total.saturating_add(dir_size_bounded(&entry.path(), max_depth - 1));
        }
    }
    total
}

fn count_json(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .ok()
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
                .count()
        })
        .unwrap_or(0)
}

pub(crate) fn print_status(config: &Config) -> Result<()> {
    let store = Store::load(&config.auth_file)?;
    let now = reach_core::auth::now();
    let active_keys = store
        .credentials
        .values()
        .filter(|c| !c.revoked && c.expires_at.is_none_or(|t| t > now))
        .count();
    let pid = read_pid_file(&config.state_dir.join("daemon.pid"));
    let lock_held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(config.state_dir.join("instance.lock"))
        .ok()
        .is_some_and(|f| fs2::FileExt::try_lock_exclusive(&f).is_err());
    let mcp_listening =
        std::net::TcpStream::connect_timeout(&config.listen, std::time::Duration::from_millis(150))
            .is_ok();
    let admin_listening = config.admin.as_ref().map(|a| {
        std::net::TcpStream::connect_timeout(&a.listen, std::time::Duration::from_millis(150))
            .is_ok()
    });
    let backend = reach_core::terminal::backend();
    let detected = reach_core::config::detected_shells();
    let task_count = count_json(&config.state_dir.join("tasks"));
    let term_count = count_json(&config.state_dir.join("terminals"));
    let state_bytes = dir_size(&config.state_dir);
    let report = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "daemon": {
            "pid": pid,
            "instance_lock_held": lock_held,
            "mcp_listen": config.listen.to_string(),
            "mcp_reachable": mcp_listening,
            "admin_listen": config.admin.as_ref().map(|a| a.listen.to_string()),
            "admin_reachable": admin_listening,
        },
        "shell": {
            "configured": config.shell.as_str(),
            "effective": config.shell.resolve().as_str(),
            "available": detected.names(),
        },
        "prompt_mode": {
            "configured": config.mode.as_str(),
            "effective": config.resolve_prompt_mode(None, None).as_str(),
            "host_label": config.effective_host_label(),
        },
        "tool_surface": {
            "configured": config.tool_surface.as_str(),
            "effective": config.resolve_tool_surface(None, None).as_str(),
        },
        "default_cwd": config.default_cwd,
        "js_engine": config.js_engine.as_str(),
        "terminal_backend": backend,
        "exec_limits": {
            "max_processes": config.exec_limits.max_processes,
            "max_memory_mb": config.exec_limits.max_memory_mb,
            "restricted_token": config.exec_limits.restricted_token,
        },
        "credentials": {
            "total": store.credentials.len(),
            "active": active_keys,
            "with_default_cwd": store.credentials.values().filter(|c| c.default_cwd.is_some()).count(),
        },
        "ledger": {
            "tasks": task_count,
            "tasks_limit": 10000,
            "tasks_warning": task_count >= 8000,
            "terminals": term_count,
            "terminals_limit": 10000,
            "terminals_warning": term_count >= 8000,
        },
        "state_dir_bytes": state_bytes,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
