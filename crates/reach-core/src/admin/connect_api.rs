//! Admin API handlers for `reach-connect` configuration, lifecycle control, and keygen.
//! Strictly decoupled from `reach-connect` crate via `ops::connect_bridge` subprocesses.
use super::{Admin, ApiError, ApiResult, audit, connect_status, fail, internal};
use crate::{config::ReachHome, ops::connect_bridge};
use axum::{Json, extract::State, http::StatusCode};
use fs2::FileExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
};

const MAX_CONNECT_CONFIG_BYTES: u64 = 64 * 1024;
const DEFAULT_SELF_SIGNED_DAYS: u32 = 3650;
const MAX_SELF_SIGNED_DAYS: u32 = 36_500;

fn home_from_admin(admin: &Admin) -> ReachHome {
    ReachHome::new(admin.hand.config.home_dir.clone())
}

fn read_connect_config_json(path: &Path) -> Option<Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CONNECT_CONFIG_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

pub(super) async fn get_connect_config(State(admin): State<Admin>) -> ApiResult {
    let home = home_from_admin(&admin);
    let cfg = admin.hand.config.clone();
    let payload = tokio::task::spawn_blocking(move || {
        let binary_available = connect_bridge::locate_connect_bin().is_some();
        let path = home.connect_config_file();
        let config_exists =
            fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
        let config = read_connect_config_json(&path);
        let status = connect_status::read_connect_status(&cfg);
        let bridge = connect_bridge::connect_status(&home);
        json!({
            "binary_available": binary_available,
            "config_exists": config_exists,
            "config": config,
            "status": status,
            "running": bridge.running,
            "pid": bridge.pid,
            "version": bridge.version,
        })
    })
    .await
    .map_err(internal)?;
    Ok(Json(payload))
}

fn save_connect_config_atomic(
    home: &ReachHome,
    candidate: &Value,
) -> std::result::Result<String, ApiError> {
    if !candidate.is_object() {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "connect.json payload must be a JSON object",
        ));
    }
    if connect_bridge::locate_connect_bin().is_none() {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "reach-connect binary is unavailable; cannot validate connect.json",
        ));
    }

    fs::create_dir_all(home.root()).map_err(internal)?;
    fs::create_dir_all(home.state_dir()).map_err(internal)?;

    let pretty = serde_json::to_vec_pretty(candidate).map_err(internal)?;
    if (pretty.len() as u64) > MAX_CONNECT_CONFIG_BYTES {
        return Err(fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "connect.json exceeds 64 KiB limit",
        ));
    }

    let lock_path = home.root().join("connect.json.lock");
    if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Refusing symlinked connect.json.lock",
        ));
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(internal)?;
    lock_file.lock_exclusive().map_err(internal)?;

    // Write candidate to temp file in state/, close handle before spawning reach-connect (Windows-safe).
    let mut check_tmp = tempfile::NamedTempFile::new_in(home.state_dir()).map_err(internal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = check_tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    check_tmp.write_all(&pretty).map_err(internal)?;
    check_tmp.write_all(b"\n").map_err(internal)?;
    check_tmp.as_file().sync_all().map_err(internal)?;
    let check_path = check_tmp.into_temp_path();

    let check_out = connect_bridge::connect_check_file(&check_path).map_err(|e| {
        fail(
            StatusCode::BAD_REQUEST,
            &format!("connect.json validation failed: {e}"),
        )
    })?;
    drop(check_path);

    // Validation succeeded: refuse symlinks on connect.json / connect.json.bak and replace atomically.
    let target = home.connect_config_file();
    let backup = home.connect_backup_file();
    if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink())
        || fs::symlink_metadata(&backup).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Refusing symlinked connect.json or connect.json.bak",
        ));
    }
    if fs::symlink_metadata(&target).is_ok_and(|m| m.is_file()) {
        let prev = fs::read(&target).map_err(internal)?;
        let mut bak_tmp = tempfile::NamedTempFile::new_in(home.root()).map_err(internal)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = bak_tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        bak_tmp.write_all(&prev).map_err(internal)?;
        bak_tmp.as_file().sync_all().map_err(internal)?;
        bak_tmp.persist(&backup).map_err(|e| internal(e.error))?;
    }
    let mut dest_tmp = tempfile::NamedTempFile::new_in(home.root()).map_err(internal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = dest_tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    dest_tmp.write_all(&pretty).map_err(internal)?;
    dest_tmp.write_all(b"\n").map_err(internal)?;
    dest_tmp.as_file().sync_all().map_err(internal)?;
    dest_tmp.persist(&target).map_err(|e| internal(e.error))?;
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(home.root()) {
        let _ = dir.sync_all();
    }

    Ok(check_out)
}

pub(super) async fn put_connect_config(
    State(admin): State<Admin>,
    Json(candidate): Json<Value>,
) -> ApiResult {
    let home = home_from_admin(&admin);
    let check_out =
        tokio::task::spawn_blocking(move || save_connect_config_atomic(&home, &candidate))
            .await
            .map_err(internal)??;
    audit(&admin, "connect.config.update", "connect.json").await;
    Ok(Json(json!({
        "ok": true,
        "saved": true,
        "check_output": check_out,
    })))
}

async fn run_connect_action(admin: Admin, action: &'static str) -> ApiResult {
    let home = home_from_admin(&admin);
    let cfg = admin.hand.config.clone();
    let result = tokio::task::spawn_blocking(move || -> std::result::Result<Value, ApiError> {
        if connect_bridge::locate_connect_bin().is_none() {
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "reach-connect binary is unavailable",
            ));
        }
        let output = match action {
            "start" => connect_bridge::connect_start(&home),
            "stop" => connect_bridge::connect_stop(&home),
            "restart" => {
                let _ = connect_bridge::connect_stop(&home);
                connect_bridge::connect_start(&home)
            }
            _ => {
                return Err(fail(StatusCode::BAD_REQUEST, "Unknown connect action"));
            }
        }
        .map_err(|e| {
            fail(
                StatusCode::BAD_REQUEST,
                &format!("connect {action} failed: {e}"),
            )
        })?;
        let status = connect_status::read_connect_status(&cfg);
        let bridge = connect_bridge::connect_status(&home);
        Ok(json!({
            "ok": true,
            "action": action,
            "output": output,
            "status": status,
            "running": bridge.running,
            "pid": bridge.pid,
        }))
    })
    .await
    .map_err(internal)??;

    audit(&admin, &format!("connect.{action}"), "reach-connect").await;
    Ok(Json(result))
}

pub(super) async fn connect_start(State(admin): State<Admin>) -> ApiResult {
    run_connect_action(admin, "start").await
}

pub(super) async fn connect_stop(State(admin): State<Admin>) -> ApiResult {
    run_connect_action(admin, "stop").await
}

pub(super) async fn connect_restart(State(admin): State<Admin>) -> ApiResult {
    run_connect_action(admin, "restart").await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeygenRequest {
    kind: String,
    name: String,
    #[serde(default)]
    san: Option<String>,
    #[serde(default)]
    days: Option<u32>,
    #[serde(default)]
    force: bool,
}

pub(super) fn is_valid_key_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_san_input(san: &str) -> bool {
    let trimmed = san.trim().trim_end_matches('.');
    !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed.is_ascii()
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_ed25519_stdout(stdout: &str) -> (String, String) {
    let mut public_key_hex = String::new();
    let mut snippet_lines = Vec::new();
    let mut in_snippet = false;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("public_key_hex:") {
            public_key_hex = rest.trim().to_owned();
        } else if line.trim_start().starts_with("tenants.json snippet:") {
            in_snippet = true;
        } else if in_snippet {
            snippet_lines.push(line);
        }
    }
    (public_key_hex, snippet_lines.join("\n").trim().to_owned())
}

fn parse_self_signed_stdout(stdout: &str) -> (String, String) {
    let mut san = String::new();
    let mut spki_sha256 = String::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("san:") {
            san = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("spki_sha256:") {
            spki_sha256 = rest.trim().to_owned();
        }
    }
    (san, spki_sha256)
}

pub(super) async fn connect_keygen(
    State(admin): State<Admin>,
    Json(input): Json<KeygenRequest>,
) -> ApiResult {
    let kind = input.kind.trim().to_ascii_lowercase();
    if kind != "ed25519" && kind != "self_signed" {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Invalid keygen kind; use 'ed25519' or 'self_signed'",
        ));
    }
    if !is_valid_key_slug(&input.name) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Key name must match [a-zA-Z0-9_-]{1,48} with no path separators or dots",
        ));
    }

    let san = if kind == "self_signed" {
        let raw = input.san.as_deref().map(str::trim).unwrap_or("");
        if !is_valid_san_input(raw) {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Valid DNS hostname 'san' is required for self_signed certificates",
            ));
        }
        Some(raw.to_ascii_lowercase())
    } else {
        None
    };

    let days = input.days.unwrap_or(DEFAULT_SELF_SIGNED_DAYS);
    if !(1..=MAX_SELF_SIGNED_DAYS).contains(&days) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "days must be between 1 and 36500",
        ));
    }

    let home = home_from_admin(&admin);
    let name = input.name.clone();
    let force = input.force;
    let kind_for_task = kind.clone();

    let payload = tokio::task::spawn_blocking(move || -> std::result::Result<Value, ApiError> {
        if connect_bridge::locate_connect_bin().is_none() {
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "reach-connect binary is unavailable for keygen",
            ));
        }
        let keys_dir = home.root().join("keys");
        crate::auth::ensure_private_dir(&keys_dir).map_err(internal)?;

        if kind_for_task == "ed25519" {
            let key_path = keys_dir.join(format!("{name}.key"));
            let pub_path = keys_dir.join(format!("{name}.pub"));
            if !force && (key_path.exists() || pub_path.exists()) {
                return Err(fail(
                    StatusCode::CONFLICT,
                    "Key files already exist; set force: true to overwrite",
                ));
            }
            let mut args = vec![
                "ed25519".to_owned(),
                "--out-key".to_owned(),
                key_path.display().to_string(),
                "--out-pub".to_owned(),
                pub_path.display().to_string(),
            ];
            if force {
                args.push("--force".to_owned());
            }
            let stdout = connect_bridge::connect_keygen(&home, &args)
                .map_err(|e| fail(StatusCode::BAD_REQUEST, &format!("keygen failed: {e}")))?;
            let (public_key_hex, tenants_snippet) = parse_ed25519_stdout(&stdout);
            Ok(json!({
                "ok": true,
                "kind": "ed25519",
                "name": name,
                "key_path": key_path.display().to_string(),
                "pub_path": pub_path.display().to_string(),
                "public_key_hex": public_key_hex,
                "tenants_snippet": tenants_snippet,
            }))
        } else {
            let cert_path = keys_dir.join(format!("{name}.crt"));
            let key_path = keys_dir.join(format!("{name}.key"));
            if !force && (cert_path.exists() || key_path.exists()) {
                return Err(fail(
                    StatusCode::CONFLICT,
                    "Certificate or key files already exist; set force: true to overwrite",
                ));
            }
            let san_val = san.unwrap_or_default();
            let mut args = vec![
                "self-signed".to_owned(),
                "--san".to_owned(),
                san_val.clone(),
                "--out-cert".to_owned(),
                cert_path.display().to_string(),
                "--out-key".to_owned(),
                key_path.display().to_string(),
                "--days".to_owned(),
                days.to_string(),
            ];
            if force {
                args.push("--force".to_owned());
            }
            let stdout = connect_bridge::connect_keygen(&home, &args)
                .map_err(|e| fail(StatusCode::BAD_REQUEST, &format!("keygen failed: {e}")))?;
            let (out_san, spki_sha256) = parse_self_signed_stdout(&stdout);
            Ok(json!({
                "ok": true,
                "kind": "self_signed",
                "name": name,
                "san": if out_san.is_empty() { san_val } else { out_san },
                "days": days,
                "cert_path": cert_path.display().to_string(),
                "key_path": key_path.display().to_string(),
                "spki_sha256": spki_sha256,
            }))
        }
    })
    .await
    .map_err(internal)??;

    audit(&admin, "connect.keygen", &format!("{kind}:{}", input.name)).await;
    Ok(Json(payload))
}
