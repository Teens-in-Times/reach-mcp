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
                    let msg = format!("Failed to parse {}: {err}", path.display());
                    eprintln!("Management config warning: {msg}");
                    (fallback, Some(msg))
                }
            },
            Err(err) => {
                let msg = format!("Failed to read {}: {err}", path.display());
                eprintln!("Management config warning: {msg}");
                (fallback, Some(msg))
            }
        }
    })
    .await
    .map_err(internal)?;

    let config_val = serialize_config_with_advanced(&cfg).map_err(internal)?;
    Ok(Json(json!({
        "config": config_val,
        "home_dir": admin.hand.config.home_dir,
        "detected_shells": crate::config::detected_shells().names(),
        "restart_required_fields": RESTART_REQUIRED_FIELDS,
        "disk_load_warning": disk_load_warning,
    })))
}

pub(super) async fn put_config(
    State(admin): State<Admin>,
    Json(mut incoming): Json<Config>,
) -> ApiResult {
    let home = home_from_admin(&admin);
    incoming.bind_home(&home);
    let res = tokio::task::spawn_blocking(move || -> std::result::Result<_, super::ApiError> {
        incoming
            .validate()
            .map_err(|e| fail(StatusCode::BAD_REQUEST, &format!("Invalid config: {e}")))?;
        save_config_atomic(&home, &incoming).map_err(internal)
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
