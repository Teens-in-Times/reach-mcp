//! Aggregated status (`reach status [--json]`), deep diagnostics (`reach diag`), UI, and catalog.
use super::{
    serve::{is_core_lock_held, open_browser, read_pid_file},
    service::query_service_status,
};
use anyhow::{Context, Result};
use reach_core::{
    Config, ReachHome,
    auth::Store,
    ops::connect_bridge::{connect_check_file, connect_status, connect_version},
};
use std::path::Path;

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
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
        client_max_output_tokens_cap: None,
        default_cwd: None,
        request_default_cwd: None,
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&reach_core::catalog::exposed(&p))?
    );
    Ok(())
}

pub(crate) fn cmd_ui(config: &Config, no_open: bool) -> Result<()> {
    let admin_listen = config
        .admin_listen
        .context("Management listener is disabled (`admin_listen: null`)")?;
    let url = reach_core::admin::login_url(admin_listen, &config.tickets_file)?;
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

pub(crate) fn cmd_status(home: &ReachHome, config: &Config, as_json: bool) -> Result<()> {
    let store = Store::load(&config.auth_file)?;
    let now = reach_core::auth::now();
    let active_keys = store
        .credentials
        .values()
        .filter(|c| !c.revoked && c.expires_at.is_none_or(|t| t > now))
        .count();
    let pid = read_pid_file(&home.core_pid_file());
    let lock_held = is_core_lock_held(home);
    let mcp_listening =
        std::net::TcpStream::connect_timeout(&config.listen, std::time::Duration::from_millis(150))
            .is_ok();
    let admin_listening = config.admin_listen.map(|addr| {
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(150)).is_ok()
    });
    let backend = reach_core::terminal::backend();
    let detected = reach_core::config::detected_shells();
    let task_count = count_json(&home.tasks_dir());
    let term_count = count_json(&home.terminals_dir());
    let connect = connect_status(home);
    let service = query_service_status(home);

    if as_json {
        let report = serde_json::json!({
            "home": home.root(),
            "portable": home.is_portable(),
            "core": {
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "running": lock_held || mcp_listening,
                "pid": pid,
                "lock_held": lock_held,
                "mcp_listen": config.listen.to_string(),
                "mcp_reachable": mcp_listening,
                "admin_listen": config.admin_listen.map(|a| a.to_string()),
                "admin_reachable": admin_listening,
                "default_cwd": config.default_cwd,
                "shell": config.shell.resolve().as_str(),
                "available_shells": detected.names(),
                "mode": config.mode.as_str(),
                "tool_surface": config.tool_surface.as_str(),
                "credentials_total": store.credentials.len(),
                "credentials_active": active_keys,
                "tasks": task_count,
                "terminals": term_count,
            },
            "connect": connect,
            "service": service,
            "terminal_backend": backend,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let core_state = if lock_held || mcp_listening {
        format!(
            "running (pid {}, listen {})",
            pid.map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            config.listen
        )
    } else {
        format!("stopped (listen {})", config.listen)
    };
    let admin_str = match (config.admin_listen, admin_listening) {
        (Some(a), Some(true)) => format!("{a} (reachable)"),
        (Some(a), _) => format!("{a} (unreachable)"),
        (None, _) => "disabled".to_owned(),
    };
    let connect_state = if !connect.configured {
        "not configured".to_owned()
    } else if connect.running {
        format!(
            "running (pid {}, v{})",
            connect
                .pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".to_owned()),
            connect.version.as_deref().unwrap_or("?")
        )
    } else {
        format!(
            "stopped (v{})",
            connect.version.as_deref().unwrap_or("not found")
        )
    };
    println!("REACH_HOME : {}", home.root().display());
    println!(
        "Core       : {core_state} | v{} | admin: {admin_str}",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "State      : {active_keys}/{} credentials active | {task_count} tasks | {term_count} terminals",
        store.credentials.len()
    );
    println!("Connect    : {connect_state}");
    println!(
        "Service    : {} ({})",
        if service.installed {
            "installed"
        } else {
            "not installed"
        },
        service.manager
    );
    println!(
        "Terminal   : {} (available={})",
        backend.implementation, backend.available
    );
    Ok(())
}

pub(crate) fn cmd_diag(home: &ReachHome, config: &Config) -> Result<()> {
    let core_ver = env!("CARGO_PKG_VERSION");
    let conn_ver = connect_version();
    let version_match = conn_ver.as_deref().map(|v| v == core_ver);
    let connect_cfg_path = home.connect_config_file();
    let connect_check = if connect_cfg_path.is_file() {
        match connect_check_file(&connect_cfg_path) {
            Ok(msg) => serde_json::json!({"ok": true, "message": msg}),
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
        }
    } else {
        serde_json::json!({"configured": false})
    };

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let conpty_files = exe_dir.as_ref().map(|d| {
        serde_json::json!({
            "conpty_dll": d.join("conpty.dll").is_file(),
            "openconsole_exe": d.join("x64").join("OpenConsole.exe").is_file(),
        })
    });

    let mcp_reachable =
        std::net::TcpStream::connect_timeout(&config.listen, std::time::Duration::from_millis(150))
            .is_ok();
    let admin_reachable = config.admin_listen.map(|a| {
        std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_millis(150)).is_ok()
    });
    let detected = reach_core::config::detected_shells();
    let state_bytes = dir_size(&home.state_dir());

    let report = serde_json::json!({
        "home": home.root(),
        "portable": home.is_portable(),
        "config_valid": true,
        "core_version": core_ver,
        "connect_version": conn_ver,
        "version_match": version_match,
        "connect_config": connect_check,
        "ports": {
            "mcp_listen": config.listen.to_string(),
            "mcp_reachable": mcp_reachable,
            "admin_listen": config.admin_listen.map(|a| a.to_string()),
            "admin_reachable": admin_reachable,
        },
        "shells": {
            "configured": config.shell.as_str(),
            "effective": config.shell.resolve().as_str(),
            "detected": detected.names(),
        },
        "terminal_backend": reach_core::terminal::backend(),
        "windows_conpty_runtime": conpty_files,
        "state_dir_bytes": state_bytes,
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
