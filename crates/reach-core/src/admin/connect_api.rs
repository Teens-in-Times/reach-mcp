//! Admin API handlers for `reach-connect` configuration, lifecycle control, and keygen.
//! Strictly decoupled from `reach-connect` crate via `ops::connect_bridge` subprocesses.
use super::{Admin, ApiError, ApiResult, audit, connect_status, fail, internal};
use crate::{config::ReachHome, ops::connect_bridge};
use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read as _, Write as _},
    path::Path,
};

const MAX_CONNECT_CONFIG_BYTES: u64 = 64 * 1024;
const DEFAULT_SELF_SIGNED_DAYS: u32 = 3650;
const MAX_SELF_SIGNED_DAYS: u32 = 36_500;

fn home_from_admin(admin: &Admin) -> ReachHome {
    ReachHome::new(admin.hand.config.home_dir.clone())
}

fn read_connect_config_state(path: &Path) -> (bool, Option<Value>) {
    let Ok(mut file) = crate::changes::open_regular_read(path, true) else {
        return (false, None);
    };
    let cap = file.metadata().ok().map_or(0, |m| {
        (m.len() as usize).min(MAX_CONNECT_CONFIG_BYTES as usize + 1)
    });
    let mut bytes = Vec::with_capacity(cap);
    if std::io::Read::by_ref(&mut file)
        .take(MAX_CONNECT_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || (bytes.len() as u64) > MAX_CONNECT_CONFIG_BYTES
    {
        return (true, None);
    }
    (true, serde_json::from_slice::<Value>(&bytes).ok())
}

pub(super) async fn get_connect_config(State(admin): State<Admin>) -> ApiResult {
    let home = home_from_admin(&admin);
    let cfg = admin.hand.config.clone();
    let payload = tokio::task::spawn_blocking(move || {
        let binary_available = connect_bridge::locate_connect_bin().is_some();
        let path = home.connect_config_file();
        let (config_exists, config) = read_connect_config_state(&path);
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

fn classify_connect_error(action: &str, err: anyhow::Error, default_bad_request: bool) -> ApiError {
    let is_timeout = err.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::TimedOut;
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("subprocess timed out after") || msg.contains("timed out")
    });
    if is_timeout {
        eprintln!("Management connect {action} timed out: {err:#}");
        return fail(
            StatusCode::GATEWAY_TIMEOUT,
            "connect operation timed out; inspect executor logs",
        );
    }
    let is_lock_busy = err.chain().any(|cause| {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return io.kind() == std::io::ErrorKind::WouldBlock
                || matches!(io.raw_os_error(), Some(32 | 33));
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("locked") || msg.contains("busy") || msg.contains("already running")
    });
    if is_lock_busy {
        eprintln!("Management connect {action} busy: {err:#}");
        return fail(
            StatusCode::CONFLICT,
            "connect operation is busy; retry shortly",
        );
    }
    let is_launch_or_io = err
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some());
    if default_bad_request && !is_launch_or_io {
        eprintln!("Management connect {action} rejected: {err:#}");
        return fail(
            StatusCode::BAD_REQUEST,
            "connect.json validation failed; inspect executor logs",
        );
    }
    internal(format!("connect {action} failed: {err:#}"))
}

fn validate_connect_config_candidate(
    home: &ReachHome,
    candidate: &Value,
) -> std::result::Result<(Vec<u8>, String), ApiError> {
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

    // Validate the candidate in an isolated temp file BEFORE acquiring `connect.json.lock`,
    // so slow `reach-connect check` cold starts never hold the write lock or stall concurrent saves.
    let mut check_tmp =
        crate::auth::create_owner_only_temp_file(&home.state_dir()).map_err(internal)?;
    check_tmp.write_all(&pretty).map_err(internal)?;
    check_tmp.write_all(b"\n").map_err(internal)?;
    check_tmp.as_file().sync_all().map_err(internal)?;
    let check_path = check_tmp.into_temp_path();

    let check_out = connect_bridge::connect_check_file(&check_path)
        .map_err(|e| classify_connect_error("check", e, true))?;
    drop(check_path);
    Ok((pretty, check_out))
}

fn map_connect_lock_error(e: anyhow::Error) -> ApiError {
    let is_link_refusal = e.chain().any(|cause| {
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("symbolic link") || msg.contains("reparse point")
    });
    let is_lock_busy = e
        .to_string()
        .contains("connect.json is locked by another update")
        || e.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                io.kind() == std::io::ErrorKind::WouldBlock
                    || matches!(io.raw_os_error(), Some(32 | 33))
            })
        });
    if is_link_refusal {
        fail(
            StatusCode::BAD_REQUEST,
            "Refusing symlinked connect.json.lock",
        )
    } else if is_lock_busy {
        fail(
            StatusCode::CONFLICT,
            "connect.json is locked by another update; retry shortly",
        )
    } else {
        internal(e)
    }
}

fn commit_connect_config_atomic(
    home: &ReachHome,
    pretty: &[u8],
    check_out: String,
) -> std::result::Result<String, ApiError> {
    // Validation succeeded: serialize backup + atomic replacement under `connect.json.lock`.
    let target = home.connect_config_file();
    let _lock_file = crate::auth::acquire_file_lock_with_timeout(
        &target,
        std::time::Duration::from_secs(10),
        "connect.json is locked by another update",
    )
    .map_err(map_connect_lock_error)?;

    // Refuse symlinks on connect.json / connect.json.bak and replace atomically.
    let backup = home.connect_backup_file();
    if fs::symlink_metadata(&backup).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "Refusing symlinked connect.json or connect.json.bak",
        ));
    }
    match crate::changes::open_regular_read(&target, true) {
        Ok(mut prev_file) => {
            let fmeta = prev_file.metadata().map_err(internal)?;
            let mut prev = Vec::with_capacity(
                (fmeta.len() as usize).min(MAX_CONNECT_CONFIG_BYTES as usize + 1),
            );
            std::io::Read::by_ref(&mut prev_file)
                .take(MAX_CONNECT_CONFIG_BYTES + 1)
                .read_to_end(&mut prev)
                .map_err(internal)?;
            if (prev.len() as u64) > MAX_CONNECT_CONFIG_BYTES {
                return Err(fail(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "existing connect.json exceeds 64 KiB limit",
                ));
            }
            let mut bak_tmp =
                crate::auth::create_owner_only_temp_file(home.root()).map_err(internal)?;
            bak_tmp.write_all(&prev).map_err(internal)?;
            bak_tmp.as_file().sync_all().map_err(internal)?;
            bak_tmp.persist(&backup).map_err(|e| internal(e.error))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if crate::changes::is_symlink_or_reparse_open_error(&e) => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Refusing symlinked connect.json or connect.json.bak",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "connect.json must be a regular file",
            ));
        }
        Err(e) => return Err(internal(e)),
    }
    let mut dest_tmp = crate::auth::create_owner_only_temp_file(home.root()).map_err(internal)?;
    dest_tmp.write_all(pretty).map_err(internal)?;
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
    let home_check = home.clone();
    let (pretty, check_out) = tokio::task::spawn_blocking(move || {
        validate_connect_config_candidate(&home_check, &candidate)
    })
    .await
    .map_err(internal)??;
    let target = home.connect_config_file();
    let _gate = crate::auth::acquire_in_process_lock_gate(
        &target,
        std::time::Duration::from_secs(10),
        "connect.json is locked by another update",
    )
    .await
    .map_err(map_connect_lock_error)?;
    let check_out = tokio::task::spawn_blocking(move || {
        commit_connect_config_atomic(&home, &pretty, check_out)
    })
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
            "restart" => connect_bridge::connect_stop(&home)
                .and_then(|_| connect_bridge::connect_start(&home)),
            _ => {
                return Err(fail(StatusCode::BAD_REQUEST, "Unknown connect action"));
            }
        }
        .map_err(|e| classify_connect_error(action, e, false))?;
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

fn is_windows_reserved_device_name(raw: &str) -> bool {
    let stem = raw
        .trim()
        .split('.')
        .next()
        .unwrap_or(raw)
        .trim_end_matches(' ');
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

pub(super) fn is_valid_key_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && !is_windows_reserved_device_name(name)
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn normalize_san_input(san: &str) -> Option<String> {
    let raw = san.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(v6_raw) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return v6_raw
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| ip.to_string());
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Some(ip.to_string());
    }
    if raw.contains(['[', ']']) {
        return None;
    }
    let trimmed = raw.trim_end_matches('.');
    let is_dns = !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed.is_ascii()
        && !trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    is_dns.then(|| trimmed.to_ascii_lowercase())
}

fn parse_ed25519_stdout(stdout: &str) -> (String, String) {
    let mut public_key_hex = String::new();
    let mut snippet_lines = Vec::new();
    let mut in_snippet = false;
    for line in stdout.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("public_key_hex:") {
            public_key_hex = rest.trim().to_owned();
        } else if trimmed.starts_with("tenants.json snippet:") {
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
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("san:") {
            san = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("spki_sha256:") {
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
        let Some(normalized) = normalize_san_input(raw) else {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                "Valid DNS hostname or IP address 'san' is required for self_signed certificates",
            ));
        };
        Some(normalized)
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
                .map_err(|e| classify_connect_error("keygen", e, false))?;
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
                .map_err(|e| classify_connect_error("keygen", e, false))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_open_error_classifier_does_not_misclassify_real_acl_errors() {
        #[cfg(windows)]
        {
            let acl_err = std::io::Error::from_raw_os_error(5); // ERROR_ACCESS_DENIED
            assert!(!crate::changes::is_symlink_or_reparse_open_error(&acl_err));
            let reparse_err = std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Target path is a symbolic link or reparse point: connect.json",
            );
            assert!(crate::changes::is_symlink_or_reparse_open_error(
                &reparse_err
            ));
        }
        #[cfg(unix)]
        {
            let acl_err = std::io::Error::from_raw_os_error(13); // EACCES
            assert!(!crate::changes::is_symlink_or_reparse_open_error(&acl_err));
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let eloop_code = 40;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let eloop_code = 62;
            let eloop_err = std::io::Error::from_raw_os_error(eloop_code);
            assert!(crate::changes::is_symlink_or_reparse_open_error(&eloop_err));
        }
    }

    #[test]
    fn read_connect_config_state_handles_missing_dir_invalid_and_valid_json() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("connect.json");
        assert_eq!(read_connect_config_state(&missing), (false, None));

        // Directories must not be treated as existing regular config files.
        let as_dir = dir.path().join("dir.json");
        fs::create_dir(&as_dir).unwrap();
        assert_eq!(read_connect_config_state(&as_dir), (false, None));

        // Malformed JSON reports config_exists = true, config = None.
        let bad = dir.path().join("bad.json");
        fs::write(&bad, "{not-json").unwrap();
        assert_eq!(read_connect_config_state(&bad), (true, None));

        // Valid JSON reports config_exists = true, config = Some(...).
        let ok = dir.path().join("ok.json");
        fs::write(&ok, r#"{"endpoints":[]}"#).unwrap();
        let (exists, parsed) = read_connect_config_state(&ok);
        assert!(exists);
        assert_eq!(parsed, Some(json!({"endpoints": []})));
    }

    #[test]
    fn classify_connect_error_maps_status_codes_and_hides_paths() {
        let bad_cfg = anyhow::anyhow!("/usr/local/bin/reach-connect: invalid field foo");
        let (s400, b400) = classify_connect_error("check", bad_cfg, true);
        assert_eq!(s400, StatusCode::BAD_REQUEST);
        assert!(!b400.0["error"].as_str().unwrap().contains("/usr/local/bin"));

        let busy = anyhow::anyhow!("/opt/reach/connect.lock is locked");
        let (s409, b409) = classify_connect_error("start", busy, false);
        assert_eq!(s409, StatusCode::CONFLICT);
        assert!(!b409.0["error"].as_str().unwrap().contains("/opt/reach"));

        let timeout = anyhow::anyhow!("process /usr/bin/reach-connect timed out after 5s");
        let (s504, b504) = classify_connect_error("stop", timeout, false);
        assert_eq!(s504, StatusCode::GATEWAY_TIMEOUT);
        assert!(!b504.0["error"].as_str().unwrap().contains("/usr/bin"));

        let io_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "/opt/reach/reach-connect denied",
        ));
        let (s500, b500) = classify_connect_error("check", io_err, true);
        assert_eq!(s500, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!b500.0["error"].as_str().unwrap().contains("/opt/reach"));
    }

    #[test]
    fn keygen_stdout_parsers_accept_unindented_and_indented_output() {
        let ed_unindented = "Generated Ed25519 keypair:\nprivate_key: a.key\npublic_key:  a.pub\npublic_key_hex: deadbeef\ntenants.json snippet:\n{\n  \"node_id\": \"n1\"\n}\n";
        let (hex1, snip1) = parse_ed25519_stdout(ed_unindented);
        assert_eq!(hex1, "deadbeef");
        assert!(snip1.contains("\"node_id\""));

        let ed_indented =
            "Generated Ed25519 keypair:\n  public_key_hex: cafebabe\n  tenants.json snippet:\n{}\n";
        let (hex2, snip2) = parse_ed25519_stdout(ed_indented);
        assert_eq!(hex2, "cafebabe");
        assert_eq!(snip2, "{}");

        let cert_unindented = "Generated self-signed X.509 v3 certificate:\nsan: host.local\ncert: a.crt\nkey:  a.key\nspki_sha256: 01234567\n";
        assert_eq!(
            parse_self_signed_stdout(cert_unindented),
            ("host.local".to_owned(), "01234567".to_owned())
        );

        let cert_indented = "Generated self-signed X.509 v3 certificate:\n  san: peer.local\n  spki_sha256: 89abcdef\n";
        assert_eq!(
            parse_self_signed_stdout(cert_indented),
            ("peer.local".to_owned(), "89abcdef".to_owned())
        );
    }

    #[test]
    fn key_slug_rejects_reserved_devices_and_san_accepts_ip_literals() {
        for bad in ["CON", "prn", "Aux", "nul", "COM1", "lpt9", "-bad", "a.b"] {
            assert!(!is_valid_key_slug(bad), "must reject key slug: {bad}");
        }
        for good in ["con1", "com10", "node_1", "relay-ed25519"] {
            assert!(is_valid_key_slug(good), "must allow key slug: {good}");
        }

        assert_eq!(
            normalize_san_input("Node-1.Reach.Internal."),
            Some("node-1.reach.internal".to_owned())
        );
        assert_eq!(
            normalize_san_input("127.0.0.1"),
            Some("127.0.0.1".to_owned())
        );
        assert_eq!(normalize_san_input("::1"), Some("::1".to_owned()));
        assert_eq!(normalize_san_input("[::1]"), Some("::1".to_owned()));
        assert_eq!(normalize_san_input("[127.0.0.1]"), None);
        assert_eq!(normalize_san_input("999.999.999.999"), None);
        assert_eq!(normalize_san_input("[not-an-ip]"), None);
        assert_eq!(normalize_san_input(""), None);
    }
}
