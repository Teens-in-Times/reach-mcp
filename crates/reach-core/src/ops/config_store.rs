//! Atomic `config.json` persistence with backup (`.bak`) and field-level diffing.
use crate::{
    auth::{acquire_file_lock_with_timeout, create_owner_only_temp_file},
    config::{Config, ReachHome},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path, time::Duration};

const CONFIG_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveConfigResult {
    pub changed_fields: Vec<String>,
    pub restart_required: bool,
}

/// Compute the list of changed configuration fields between `old` and `new`.
pub fn diff_config_fields(old: &Config, new: &Config) -> (Vec<String>, bool) {
    let mut changed = Vec::new();
    if old.listen != new.listen {
        changed.push("listen".to_owned());
    }
    if old.admin_listen != new.admin_listen {
        changed.push("admin_listen".to_owned());
    }
    if old.default_cwd != new.default_cwd {
        changed.push("default_cwd".to_owned());
    }
    if old.shell != new.shell {
        changed.push("shell".to_owned());
    }
    if old.mode != new.mode {
        changed.push("mode".to_owned());
    }
    if old.tool_surface != new.tool_surface {
        changed.push("tool_surface".to_owned());
    }
    if old.host_label != new.host_label {
        changed.push("host_label".to_owned());
    }
    if old.allowed_hosts != new.allowed_hosts {
        changed.push("allowed_hosts".to_owned());
    }
    if old.protected_paths != new.protected_paths {
        changed.push("protected_paths".to_owned());
    }
    if old.advanced.requests_per_minute != new.advanced.requests_per_minute {
        changed.push("advanced.requests_per_minute".to_owned());
    }
    if old.advanced.default_max_output_tokens != new.advanced.default_max_output_tokens {
        changed.push("advanced.default_max_output_tokens".to_owned());
    }
    if old.advanced.terminal_idle_s != new.advanced.terminal_idle_s {
        changed.push("advanced.terminal_idle_s".to_owned());
    }
    if old.advanced.max_processes != new.advanced.max_processes {
        changed.push("advanced.max_processes".to_owned());
    }
    if old.advanced.max_memory_mb != new.advanced.max_memory_mb {
        changed.push("advanced.max_memory_mb".to_owned());
    }
    if old.advanced.durability != new.advanced.durability {
        changed.push("advanced.durability".to_owned());
    }
    if old.advanced.protect_sensitive_paths != new.advanced.protect_sensitive_paths {
        changed.push("advanced.protect_sensitive_paths".to_owned());
    }
    if old.advanced.protect_sensitive_reads != new.advanced.protect_sensitive_reads {
        changed.push("advanced.protect_sensitive_reads".to_owned());
    }
    if old.advanced.redact_secrets != new.advanced.redact_secrets {
        changed.push("advanced.redact_secrets".to_owned());
    }
    if old.advanced.telemetry != new.advanced.telemetry {
        changed.push("advanced.telemetry".to_owned());
    }
    if old.advanced.dialect != new.advanced.dialect {
        changed.push("advanced.dialect".to_owned());
    }
    if old.advanced.prompt_style != new.advanced.prompt_style {
        changed.push("advanced.prompt_style".to_owned());
    }
    let restart_required = !changed.is_empty();
    (changed, restart_required)
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "Refusing to operate on symlinked config file {}",
                path.display()
            );
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn write_bytes_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = create_owner_only_temp_file(dir)
        .with_context(|| format!("Failed to create temp file in {}", dir.display()))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to persist {}", target.display()))?;
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Validate `cfg`, diff against existing `config.json`, back up previous `config.json` -> `config.json.bak`,
/// and atomically write the updated JSON via temp file + `sync_all` + rename under an exclusive lock.
pub fn save_config_atomic(home: &ReachHome, cfg: &Config) -> Result<SaveConfigResult> {
    save_config_atomic_with_timeout(home, cfg, CONFIG_LOCK_TIMEOUT)
}

fn save_config_atomic_with_timeout(
    home: &ReachHome,
    cfg: &Config,
    timeout: Duration,
) -> Result<SaveConfigResult> {
    cfg.validate_schema()?;
    fs::create_dir_all(home.root())
        .with_context(|| format!("Failed to create REACH_HOME {}", home.root().display()))?;

    let target = home.config_file();
    let lock_file = acquire_file_lock_with_timeout(&target, timeout, "Config lock is busy")?;

    let backup = home.config_backup_file();
    reject_if_symlink(&target)?;
    reject_if_symlink(&backup)?;

    let existing_bytes = match fs::read(&target) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };

    let (changed_fields, restart_required) = match &existing_bytes {
        Some(bytes) => {
            if let Ok(existing) = serde_json::from_slice::<Config>(bytes) {
                diff_config_fields(&existing, cfg)
            } else {
                (vec!["*".to_owned()], true)
            }
        }
        None => (vec!["*".to_owned()], true),
    };

    if let Some(prev_bytes) = &existing_bytes {
        write_bytes_atomic(home.root(), &backup, prev_bytes).with_context(|| {
            format!(
                "Failed to back up {} to {}",
                target.display(),
                backup.display()
            )
        })?;
    }

    let mut payload = serde_json::to_vec_pretty(cfg)?;
    payload.push(b'\n');
    write_bytes_atomic(home.root(), &target, &payload)?;

    let _ = lock_file.unlock();
    Ok(SaveConfigResult {
        changed_fields,
        restart_required,
    })
}

/// Returns `true` when `version` parses as a pre-`0.5.0` SemVer release (`0.<0..=4>.x`).
pub fn is_version_lt_0_5_0(version: &str) -> bool {
    let trimmed = version.trim();
    let bare = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut parts = bare.split('.');
    let Some(major_raw) = parts.next() else {
        return false;
    };
    let Some(minor_raw) = parts.next() else {
        return false;
    };
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let (Ok(major), Ok(minor)) = (major_raw.parse::<u64>(), minor_digits.parse::<u64>()) else {
        return false;
    };
    major == 0 && minor < 5
}

/// Atomically strip v0.5+ optional keys (`advanced.telemetry`) from `config.json` before
/// restarting a rolled-back `< 0.5.0` Reach binary whose `#[serde(deny_unknown_fields)]` schema
/// pre-dates `0.5.0`.
pub fn strip_v05_optional_keys_for_pre_05_rollback(
    home: &ReachHome,
    config_override: Option<&Path>,
    target_version: &str,
) -> Result<bool> {
    if !is_version_lt_0_5_0(target_version) {
        return Ok(false);
    }
    let cfg_path = config_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.config_file());
    let lock_dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.root());
    if !cfg_path.exists() {
        return Ok(false);
    }
    let lock_file =
        acquire_file_lock_with_timeout(&cfg_path, CONFIG_LOCK_TIMEOUT, "Config lock is busy")?;
    reject_if_symlink(&cfg_path)?;
    let bytes = match fs::read(&cfg_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = lock_file.unlock();
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    let Ok(mut root) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        let _ = lock_file.unlock();
        return Ok(false);
    };
    let mut modified = false;
    if let Some(obj) = root.as_object_mut()
        && let Some(adv_val) = obj.get_mut("advanced")
        && let Some(adv_obj) = adv_val.as_object_mut()
    {
        for key in ["telemetry", "dialect", "prompt_style"] {
            if adv_obj.remove(key).is_some() {
                modified = true;
            }
        }
        if modified && adv_obj.is_empty() {
            obj.remove("advanced");
        }
    }
    if modified {
        let mut bak_os = cfg_path.as_os_str().to_os_string();
        bak_os.push(".v05.bak");
        let bak_path = std::path::PathBuf::from(bak_os);
        reject_if_symlink(&bak_path)?;
        write_bytes_atomic(lock_dir, &bak_path, &bytes).with_context(|| {
            format!(
                "Failed to back up {} to {}",
                cfg_path.display(),
                bak_path.display()
            )
        })?;
        let mut payload = serde_json::to_vec_pretty(&root)?;
        payload.push(b'\n');
        write_bytes_atomic(lock_dir, &cfg_path, &payload)?;
    }
    let _ = lock_file.unlock();
    Ok(modified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PromptMode, ShellKind};

    #[test]
    fn save_config_atomic_creates_backup_and_diffs_changed_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));

        let initial = Config::for_home(&home, work.clone());
        let first = save_config_atomic(&home, &initial).expect("initial save");
        assert!(first.restart_required);
        assert!(home.config_file().is_file());
        assert!(!home.config_backup_file().exists());

        // Saving identical config produces empty diff and creates .bak.
        let second = save_config_atomic(&home, &initial).expect("same save");
        assert!(second.changed_fields.is_empty());
        assert!(!second.restart_required);
        assert!(home.config_backup_file().is_file());

        // Modify core + advanced fields.
        let mut updated = initial.clone();
        updated.shell = ShellKind::Pwsh;
        updated.mode = PromptMode::Remote;
        updated.advanced.requests_per_minute = 900;
        let third = save_config_atomic(&home, &updated).expect("updated save");
        assert!(third.restart_required);
        assert_eq!(
            third.changed_fields,
            vec!["shell", "mode", "advanced.requests_per_minute"]
        );

        // Verify backup holds previous version and active holds new version.
        let bak: Config =
            serde_json::from_slice(&fs::read(home.config_backup_file()).expect("read bak"))
                .expect("parse bak");
        assert_eq!(bak.shell, ShellKind::Auto);
        let cur: Config = serde_json::from_slice(&fs::read(home.config_file()).expect("read cur"))
            .expect("parse cur");
        assert_eq!(cur.shell, ShellKind::Pwsh);
        assert_eq!(cur.advanced.requests_per_minute, 900);
    }

    #[test]
    fn save_config_atomic_rejects_invalid_without_overwriting() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));

        let initial = Config::for_home(&home, work);
        save_config_atomic(&home, &initial).expect("initial save");
        let before = fs::read(home.config_file()).expect("read before");

        let mut invalid = initial;
        invalid.advanced.requests_per_minute = 1; // below MIN_REQUESTS_PER_MINUTE (10)
        assert!(save_config_atomic(&home, &invalid).is_err());
        assert_eq!(fs::read(home.config_file()).expect("read after"), before);
    }

    #[cfg(unix)]
    #[test]
    fn save_config_atomic_rejects_symlinked_backup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));

        let initial = Config::for_home(&home, work);
        save_config_atomic(&home, &initial).expect("initial save");

        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "keep-me").expect("write victim");
        std::os::unix::fs::symlink(&victim, home.config_backup_file()).expect("symlink bak");

        assert!(save_config_atomic(&home, &initial).is_err());
        assert_eq!(fs::read_to_string(&victim).expect("read victim"), "keep-me");
    }

    #[test]
    fn save_config_atomic_times_out_when_lock_is_held() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("mkdir work");
        let home = ReachHome::new(tmp.path().join("home"));
        fs::create_dir_all(home.root()).expect("mkdir home");
        let _held = acquire_file_lock_with_timeout(
            &home.config_file(),
            Duration::from_secs(1),
            "hold lock",
        )
        .expect("acquire test lock");
        let cfg = Config::for_home(&home, work);
        let err = save_config_atomic_with_timeout(&home, &cfg, Duration::from_millis(120))
            .expect_err("must time out when lock is held");
        assert!(err.to_string().contains("busy"), "unexpected err: {err}");
    }

    #[test]
    fn strip_v05_optional_keys_for_pre_05_rollback_backs_up_and_strips_keys() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().join("home"));
        fs::create_dir_all(home.root()).expect("mkdir home");
        let cfg_path = home.config_file();
        fs::write(
            &cfg_path,
            r#"{"advanced":{"telemetry":"local","max_processes":8}}"#,
        )
        .expect("write cfg");

        assert!(
            strip_v05_optional_keys_for_pre_05_rollback(&home, None, "0.4.13")
                .expect("strip rollback")
        );
        let updated: serde_json::Value =
            serde_json::from_slice(&fs::read(&cfg_path).expect("read updated")).expect("json");
        assert!(updated["advanced"].get("telemetry").is_none());
        assert_eq!(updated["advanced"]["max_processes"].as_u64(), Some(8));
        let mut bak_os = cfg_path.as_os_str().to_os_string();
        bak_os.push(".v05.bak");
        assert!(std::path::PathBuf::from(bak_os).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn strip_v05_optional_keys_for_pre_05_rollback_rejects_symlinked_backup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().join("home"));
        fs::create_dir_all(home.root()).expect("mkdir home");
        let cfg_path = home.config_file();
        fs::write(&cfg_path, r#"{"advanced":{"telemetry":"local"}}"#).expect("write cfg");

        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "keep-me").expect("write victim");
        let mut bak_os = cfg_path.as_os_str().to_os_string();
        bak_os.push(".v05.bak");
        let bak_path = std::path::PathBuf::from(bak_os);
        std::os::unix::fs::symlink(&victim, &bak_path).expect("symlink v05 bak");

        assert!(strip_v05_optional_keys_for_pre_05_rollback(&home, None, "0.4.13").is_err());
        assert_eq!(fs::read_to_string(&victim).expect("read victim"), "keep-me");
    }
}
