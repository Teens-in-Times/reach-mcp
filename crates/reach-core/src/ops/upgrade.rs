//! Cross-version upgrade/rollback configuration compatibility helpers (L1).
//!
//! When `reach rollback` restores a `< 0.5.0` binary whose `#[serde(deny_unknown_fields)]`
//! schemas predate optional v0.5 keys (`dialect`, `prompt_style`, `telemetry`),
//! [`strip_v05_optional_keys_for_rollback`] backs up the v0.5 JSON files to `*.v05.bak`
//! and atomically strips those keys via owner-only temp files under exclusive file locks.

use crate::{
    auth::{acquire_file_lock_with_timeout, create_owner_only_temp_file},
    config::ReachHome,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

const ROLLBACK_STRIP_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const V05_ADVANCED_OPTIONAL_KEYS: &[&str] = &["dialect", "prompt_style", "telemetry"];
const V05_CREDENTIAL_OPTIONAL_KEYS: &[&str] = &["dialect", "prompt_style"];

/// Summary of files stripped during a `< 0.5.0` rollback.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StripV05Outcome {
    pub config_stripped: bool,
    pub credentials_stripped: bool,
}

/// Parse `(major, minor)` from a version string such as `"0.4.13"`, `"v0.5.0-rc.1"`, or `"reach 0.4.12"`.
pub fn parse_major_minor(raw: &str) -> Option<(u64, u64)> {
    let token = raw
        .split_whitespace()
        .find(|part| {
            let s = part.trim_start_matches(['v', 'V']);
            s.bytes().next().is_some_and(|b| b.is_ascii_digit()) && s.contains('.')
        })
        .unwrap_or(raw);
    let cleaned = token.trim().trim_start_matches(['v', 'V']);
    let mut parts = cleaned.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u64 = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// True iff `version` parses as a concrete semver prior to `0.5.0` (`0.0.*` .. `0.4.*`).
pub fn is_version_pre_v05(version: &str) -> bool {
    matches!(parse_major_minor(version), Some((0, minor)) if minor < 5)
}

/// Fail-safe version predicate: true iff `version` is prior to `0.5.0` OR cannot be parsed as semver.
pub fn is_version_pre_v05_or_unknown(version: &str) -> bool {
    parse_major_minor(version).is_none_or(|(major, minor)| major == 0 && minor < 5)
}

fn reject_if_symlink_or_non_regular(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "Refusing to operate on symlinked or non-regular file {}",
                path.display()
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

fn v05_backup_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".v05.bak");
    PathBuf::from(os)
}

fn is_transient_persist_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
}

fn write_owner_only_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory {}", parent.display()))?;
    let mut tmp = create_owner_only_temp_file(parent)
        .with_context(|| format!("Failed to create temp file in {}", parent.display()))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    let delays_ms = [5_u64, 15, 30, 60, 120];
    let mut attempt = 0_usize;
    loop {
        match tmp.persist(target) {
            Ok(_) => break,
            Err(err) if attempt < delays_ms.len() && is_transient_persist_error(&err.error) => {
                tmp = err.file;
                std::thread::sleep(Duration::from_millis(delays_ms[attempt]));
                attempt += 1;
            }
            Err(err) => {
                return Err(err.error)
                    .with_context(|| format!("Failed to persist {}", target.display()));
            }
        }
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

struct PreparedStrip {
    target: PathBuf,
    backup: PathBuf,
    backup_exists_non_empty: bool,
    raw_bytes: Vec<u8>,
    updated_bytes: Vec<u8>,
    lock: fs::File,
}

fn prepare_strip_json_file<F>(
    target: &Path,
    lock_msg: &'static str,
    mutator: F,
) -> Result<Option<PreparedStrip>>
where
    F: FnOnce(&mut Value) -> bool,
{
    if !reject_if_symlink_or_non_regular(target)? {
        return Ok(None);
    }
    let lock = acquire_file_lock_with_timeout(target, ROLLBACK_STRIP_LOCK_TIMEOUT, lock_msg)?;
    let exists = reject_if_symlink_or_non_regular(target)?;
    if !exists {
        let _ = lock.unlock();
        return Ok(None);
    }
    let backup = v05_backup_path(target);
    let backup_exists = reject_if_symlink_or_non_regular(&backup)?;
    let backup_exists_non_empty = backup_exists && fs::metadata(&backup).is_ok_and(|m| m.len() > 0);

    let raw_bytes =
        fs::read(target).with_context(|| format!("Failed to read {}", target.display()))?;
    let mut doc: Value = serde_json::from_slice(&raw_bytes)
        .with_context(|| format!("Failed to parse JSON in {}", target.display()))?;
    if !mutator(&mut doc) {
        let _ = lock.unlock();
        return Ok(None);
    }
    let mut updated_bytes = serde_json::to_vec_pretty(&doc)?;
    updated_bytes.push(b'\n');
    Ok(Some(PreparedStrip {
        target: target.to_path_buf(),
        backup,
        backup_exists_non_empty,
        raw_bytes,
        updated_bytes,
        lock,
    }))
}

fn commit_prepared_strip(plan: &PreparedStrip) -> Result<()> {
    if !plan.backup_exists_non_empty {
        write_owner_only_atomic(&plan.backup, &plan.raw_bytes).with_context(|| {
            format!(
                "Failed to back up {} to {}",
                plan.target.display(),
                plan.backup.display()
            )
        })?;
    }
    write_owner_only_atomic(&plan.target, &plan.updated_bytes)
}

fn strip_config_doc(doc: &mut Value) -> bool {
    let Some(root) = doc.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    let mut remove_empty_advanced = false;
    if let Some(adv) = root.get_mut("advanced").and_then(Value::as_object_mut) {
        for key in V05_ADVANCED_OPTIONAL_KEYS {
            if adv.remove(*key).is_some() {
                changed = true;
            }
        }
        remove_empty_advanced = adv.is_empty();
    }
    if changed && remove_empty_advanced {
        root.remove("advanced");
    }
    changed
}

fn strip_credentials_doc(doc: &mut Value) -> bool {
    let Some(creds) = doc
        .as_object_mut()
        .and_then(|root| root.get_mut("credentials"))
        .and_then(Value::as_object_mut)
    else {
        return false;
    };
    let mut changed = false;
    for entry in creds.values_mut() {
        if let Some(cred_obj) = entry.as_object_mut() {
            for key in V05_CREDENTIAL_OPTIONAL_KEYS {
                if cred_obj.remove(*key).is_some() {
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Atomically strip v0.5 optional keys from `config.json` and `credentials.json`
/// before handing control back to a `< 0.5.0` binary during `reach rollback`.
pub fn strip_v05_optional_keys_for_rollback(
    home: &ReachHome,
    config_override: Option<&Path>,
) -> Result<StripV05Outcome> {
    let config_path = config_override
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.config_file());
    let creds_path = home.credentials_file();

    // Phase 1: lock, read, and pre-validate both files in memory before mutating disk.
    let cfg_plan = prepare_strip_json_file(&config_path, "Config lock is busy", strip_config_doc)?;
    let creds_plan = match prepare_strip_json_file(
        &creds_path,
        "Credential store is busy",
        strip_credentials_doc,
    ) {
        Ok(plan) => plan,
        Err(err) => {
            if let Some(cfg) = cfg_plan {
                let _ = cfg.lock.unlock();
            }
            return Err(err);
        }
    };

    // Phase 2: commit atomically; if credentials write fails after config write, restore config.
    let mut config_stripped = false;
    if let Some(ref cfg) = cfg_plan {
        if let Err(err) = commit_prepared_strip(cfg) {
            let _ = cfg.lock.unlock();
            if let Some(creds) = creds_plan {
                let _ = creds.lock.unlock();
            }
            return Err(err);
        }
        config_stripped = true;
    }

    let mut credentials_stripped = false;
    if let Some(ref creds) = creds_plan {
        if let Err(err) = commit_prepared_strip(creds) {
            if let Some(ref cfg) = cfg_plan {
                let _ = write_owner_only_atomic(&cfg.target, &cfg.raw_bytes);
                let _ = cfg.lock.unlock();
            }
            let _ = creds.lock.unlock();
            return Err(err);
        }
        credentials_stripped = true;
    }

    if let Some(cfg) = cfg_plan {
        let _ = cfg.lock.unlock();
    }
    if let Some(creds) = creds_plan {
        let _ = creds.lock.unlock();
    }

    Ok(StripV05Outcome {
        config_stripped,
        credentials_stripped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    /// Strict `< 0.5.0` `AdvancedConfig` schema mirror (`deny_unknown_fields`, no `dialect`/`prompt_style`).
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyV04AdvancedConfig {
        #[serde(default)]
        requests_per_minute: Option<u32>,
        #[serde(default)]
        default_max_output_tokens: Option<usize>,
        #[serde(default)]
        terminal_idle_s: Option<u64>,
        #[serde(default)]
        max_processes: Option<u32>,
        #[serde(default)]
        max_memory_mb: Option<u64>,
        #[serde(default)]
        durability: Option<String>,
        #[serde(default)]
        protect_sensitive_paths: Option<bool>,
        #[serde(default)]
        protect_sensitive_reads: Option<bool>,
        #[serde(default)]
        redact_secrets: Option<bool>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyV04Config {
        default_cwd: PathBuf,
        #[serde(default)]
        listen: Option<String>,
        #[serde(default)]
        admin_listen: Option<String>,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        tool_surface: Option<String>,
        #[serde(default)]
        host_label: Option<String>,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        protected_paths: Vec<PathBuf>,
        #[serde(default)]
        advanced: Option<LegacyV04AdvancedConfig>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyV04Credential {
        principal: String,
        label: String,
        sha256: String,
        scopes: Vec<String>,
        #[serde(default)]
        path_mode: Option<String>,
        #[serde(default)]
        roots: Vec<PathBuf>,
        #[serde(default)]
        denied_paths: Vec<PathBuf>,
        #[serde(default)]
        default_cwd: Option<PathBuf>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        surface: Option<String>,
        #[serde(default)]
        max_output_tokens: Option<usize>,
        created_at: u64,
        expires_at: Option<u64>,
        #[serde(default)]
        revoked: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyV04Store {
        credentials: BTreeMap<String, LegacyV04Credential>,
    }

    #[test]
    fn version_pre_v05_detection_covers_v04_and_excludes_v05_plus() {
        assert!(is_version_pre_v05("0.4.13"));
        assert!(is_version_pre_v05("v0.4.13"));
        assert!(is_version_pre_v05("reach 0.4.9-rc.1"));
        assert!(is_version_pre_v05("0.0.1"));
        assert!(!is_version_pre_v05("0.5.0"));
        assert!(!is_version_pre_v05("v0.5.0-alpha.1"));
        assert!(!is_version_pre_v05("0.6.0"));
        assert!(!is_version_pre_v05("1.0.0"));
        assert!(!is_version_pre_v05("unknown"));
        assert!(is_version_pre_v05_or_unknown("0.4.13"));
        assert!(is_version_pre_v05_or_unknown("unknown"));
        assert!(is_version_pre_v05_or_unknown("reach dev"));
        assert!(!is_version_pre_v05_or_unknown("0.5.0"));
        assert!(!is_version_pre_v05_or_unknown("1.0.0"));
    }

    #[test]
    fn rollback_strips_v05_optional_keys() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));
        fs::create_dir_all(home.root()).expect("mkdir home");

        let mut cfg = crate::config::Config::for_home(&home, work.clone());
        cfg.advanced.dialect = crate::operation::dialect::DialectSetting::Codex;
        cfg.advanced.prompt_style = crate::types::PromptStyle::Lean;
        cfg.advanced.requests_per_minute = 900;
        crate::ops::config_store::save_config_atomic(&home, &cfg).expect("save v0.5 config");

        let mut store = crate::auth::Store::default();
        let (cred_id, _tok) = store
            .issue("dev", "Dev", vec!["*".into()], Some(3600))
            .expect("issue");
        let cred = store.credentials.get_mut(&cred_id).expect("cred");
        cred.roots = vec![work.clone()];
        cred.dialect = Some(crate::operation::dialect::DialectSetting::ClaudeCode);
        cred.prompt_style = Some(crate::types::PromptStyle::Lean);
        store
            .save(&home.credentials_file())
            .expect("save v0.5 creds");

        // Pre-strip: strict v0.4 schemas MUST reject the v0.5 keys.
        assert!(
            serde_json::from_slice::<LegacyV04Config>(
                &fs::read(home.config_file()).expect("read v0.5 cfg")
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<LegacyV04Store>(
                &fs::read(home.credentials_file()).expect("read v0.5 creds")
            )
            .is_err()
        );

        // Execute rollback key stripper.
        let out = strip_v05_optional_keys_for_rollback(&home, None).expect("strip v0.5 keys");
        assert!(out.config_stripped);
        assert!(out.credentials_stripped);
        assert!(v05_backup_path(&home.config_file()).is_file());
        assert!(v05_backup_path(&home.credentials_file()).is_file());

        // Post-strip: strict v0.4 schemas with #[serde(deny_unknown_fields)] MUST succeed 100%,
        // and non-v0.5 fields (requests_per_minute=900, roots) must remain intact.
        let v04_cfg: LegacyV04Config =
            serde_json::from_slice(&fs::read(home.config_file()).expect("read stripped cfg"))
                .expect("v0.4 config deserialize");
        assert_eq!(v04_cfg.default_cwd, work);
        assert_eq!(
            v04_cfg
                .advanced
                .as_ref()
                .and_then(|a| a.requests_per_minute),
            Some(900)
        );
        let _ = (
            &v04_cfg.listen,
            &v04_cfg.admin_listen,
            &v04_cfg.shell,
            &v04_cfg.mode,
            &v04_cfg.tool_surface,
            &v04_cfg.host_label,
            &v04_cfg.allowed_hosts,
            &v04_cfg.protected_paths,
        );
        if let Some(adv) = &v04_cfg.advanced {
            let _ = (
                adv.default_max_output_tokens,
                adv.terminal_idle_s,
                adv.max_processes,
                adv.max_memory_mb,
                &adv.durability,
                adv.protect_sensitive_paths,
                adv.protect_sensitive_reads,
                adv.redact_secrets,
            );
        }

        let v04_store: LegacyV04Store = serde_json::from_slice(
            &fs::read(home.credentials_file()).expect("read stripped creds"),
        )
        .expect("v0.4 store deserialize");
        let v04_cred = v04_store.credentials.get(&cred_id).expect("v04 cred");
        assert_eq!(v04_cred.principal, "dev");
        assert_eq!(v04_cred.roots, vec![work]);
        let _ = (
            &v04_cred.label,
            &v04_cred.sha256,
            &v04_cred.scopes,
            &v04_cred.path_mode,
            &v04_cred.denied_paths,
            &v04_cred.default_cwd,
            &v04_cred.mode,
            &v04_cred.surface,
            v04_cred.max_output_tokens,
            v04_cred.created_at,
            v04_cred.expires_at,
            v04_cred.revoked,
        );

        // Idempotent second run writes nothing.
        let second = strip_v05_optional_keys_for_rollback(&home, None).expect("second strip no-op");
        assert!(!second.config_stripped);
        assert!(!second.credentials_stripped);
    }

    #[test]
    fn rollback_prevalidates_both_files_and_preserves_initial_v05_backup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));
        fs::create_dir_all(home.root()).expect("mkdir home");

        let mut cfg = crate::config::Config::for_home(&home, work.clone());
        cfg.advanced.dialect = crate::operation::dialect::DialectSetting::Codex;
        crate::ops::config_store::save_config_atomic(&home, &cfg).expect("save v0.5 config");
        let original_cfg_bytes = fs::read(home.config_file()).expect("read original cfg");

        // Corrupt credentials.json: Phase 1 pre-validation MUST fail before mutating config.json!
        fs::write(home.credentials_file(), b"{broken json").expect("write corrupt creds");
        assert!(strip_v05_optional_keys_for_rollback(&home, None).is_err());
        assert_eq!(
            fs::read(home.config_file()).expect("config untouched"),
            original_cfg_bytes,
            "config.json must not be half-stripped when credentials.json fails pre-validation"
        );
        assert!(!v05_backup_path(&home.config_file()).exists());

        // Fix credentials.json, strip once, then re-introduce v0.5 key and strip again:
        // original `.v05.bak` must not be overwritten.
        fs::remove_file(home.credentials_file()).expect("rm corrupt creds");
        let first = strip_v05_optional_keys_for_rollback(&home, None).expect("first strip");
        assert!(first.config_stripped);
        let first_bak = fs::read(v05_backup_path(&home.config_file())).expect("read first bak");
        assert_eq!(first_bak, original_cfg_bytes);

        cfg.advanced.dialect = crate::operation::dialect::DialectSetting::Antigravity;
        crate::ops::config_store::save_config_atomic(&home, &cfg).expect("save second v0.5 cfg");
        let again = strip_v05_optional_keys_for_rollback(&home, None).expect("second strip");
        assert!(again.config_stripped);
        let preserved_bak =
            fs::read(v05_backup_path(&home.config_file())).expect("read preserved bak");
        assert_eq!(
            preserved_bak, original_cfg_bytes,
            "existing non-empty .v05.bak must be preserved across repeated rollbacks"
        );
    }
}
