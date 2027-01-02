//! Admin API handlers for reading and atomically updating v4 `config.json`.
use super::{Admin, ApiResult, audit, fail, internal};
use crate::{
    config::{Config, ReachHome},
    ops::config_store::save_config_atomic,
};
use axum::{Json, extract::State, http::StatusCode};
use serde_json::{Value, json};
use std::fs;

const RESTART_REQUIRED_FIELDS: &[&str] = &[
    "listen",
    "admin_listen",
    "default_cwd",
    "shell",
    "mode",
    "tool_surface",
    "host_label",
    "allowed_hosts",
    "protected_paths",
    "advanced.requests_per_minute",
    "advanced.default_max_output_tokens",
    "advanced.terminal_idle_s",
    "advanced.max_processes",
    "advanced.max_memory_mb",
    "advanced.durability",
    "advanced.protect_sensitive_paths",
    "advanced.protect_sensitive_reads",
    "advanced.redact_secrets",
    "advanced.telemetry",
    "advanced.dialect",
    "advanced.prompt_style",
];

fn home_from_admin(admin: &Admin) -> ReachHome {
    ReachHome::new(admin.hand.config.home_dir.clone())
}

fn serialize_config_with_advanced(cfg: &Config) -> std::result::Result<Value, serde_json::Error> {
    let mut val = serde_json::to_value(cfg)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("advanced".to_owned(), serde_json::to_value(&cfg.advanced)?);
    }
    Ok(val)
}

const CONFIG_PARSE_WARNING: &str =
    "Failed to parse config.json on disk; showing active in-memory config. Inspect executor logs.";
const CONFIG_READ_WARNING: &str =
    "Failed to read config.json on disk; showing active in-memory config. Inspect executor logs.";

fn map_save_config_error(err: anyhow::Error) -> super::ApiError {
    let is_lock_busy = err.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::WouldBlock
                || matches!(io.raw_os_error(), Some(32 | 33));
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("locked") || msg.contains("busy") || msg.contains("timed out")
    });
    if is_lock_busy {
        eprintln!("Management config lock contended: {err:#}");
        fail(
            StatusCode::CONFLICT,
            "config.json is locked by another update; retry shortly",
        )
    } else {
        internal(err)
    }
}

pub(super) async fn get_config(State(admin): State<Admin>) -> ApiResult {
    let home = home_from_admin(&admin);
    let fallback = (*admin.hand.config).clone();
    let (cfg, disk_load_warning) = tokio::task::spawn_blocking(move || {
        let path = home.config_file();
        match fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Config>(&bytes) {
                Ok(mut parsed) => {
                    parsed.bind_home(&home);
                    (parsed, None)
                }
                Err(err) => {
                    eprintln!(
                        "Management config warning: failed to parse {}: {err}",
                        path.display()
                    );
                    (fallback, Some(CONFIG_PARSE_WARNING))
                }
            },
            Err(err) => {
                eprintln!(
                    "Management config warning: failed to read {}: {err}",
                    path.display()
                );
                (fallback, Some(CONFIG_READ_WARNING))
            }
        }
    })
    .await
    .map_err(internal)?;

    let (pending_fields, pending_restart) = if disk_load_warning.is_none() {
        crate::ops::config_store::diff_config_fields(&admin.hand.config, &cfg)
    } else {
        (Vec::new(), false)
    };
    let config_val = serialize_config_with_advanced(&cfg).map_err(internal)?;
    Ok(Json(json!({
        "config": config_val,
        "home_dir": admin.hand.config.home_dir,
        "detected_shells": crate::config::detected_shells().names(),
        "restart_required_fields": RESTART_REQUIRED_FIELDS,
        "disk_load_warning": disk_load_warning,
        "pending_restart": pending_restart,
        "pending_fields": pending_fields,
    })))
}

pub(super) async fn put_config(
    State(admin): State<Admin>,
    Json(mut incoming): Json<Config>,
) -> ApiResult {
    let home = home_from_admin(&admin);
    incoming.bind_home(&home);
    let config_file = home.config_file();
    let _cfg_gate = crate::auth::acquire_in_process_lock_gate(
        &config_file,
        std::time::Duration::from_secs(2),
        "Config lock is busy",
    )
    .await
    .map_err(map_save_config_error)?;
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<_, super::ApiError> {
        incoming
            .validate()
            .map_err(|e| fail(StatusCode::BAD_REQUEST, &format!("Invalid config: {e}")))?;
        save_config_atomic(&home, &incoming).map_err(map_save_config_error)
    })
    .await
    .map_err(internal)??;

    audit(&admin, "config.update", "config.json").await;
    Ok(Json(json!({
        "ok": true,
        "saved": true,
        "restart_required": res.restart_required,
        "changed_fields": res.changed_fields,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_load_warnings_do_not_leak_paths() {
        for msg in [CONFIG_PARSE_WARNING, CONFIG_READ_WARNING] {
            assert!(!msg.contains('/'));
            assert!(!msg.contains('\\'));
        }
    }

    #[test]
    fn map_save_config_error_classifies_lock_busy_and_sanitizes_internal() {
        let busy = anyhow::anyhow!("config.json is locked by another update");
        let (status, body) = map_save_config_error(busy);
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!body.0["error"].as_str().unwrap().contains('/'));

        let timeout = anyhow::anyhow!("lock acquisition timed out");
        assert_eq!(map_save_config_error(timeout).0, StatusCode::CONFLICT);

        let would_block = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        assert_eq!(map_save_config_error(would_block).0, StatusCode::CONFLICT);

        let io_err = anyhow::anyhow!("os error 13: /secret/home/config.json");
        let (status, body) = map_save_config_error(io_err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.0["error"].as_str().unwrap().contains("/secret/home"));
    }
}
