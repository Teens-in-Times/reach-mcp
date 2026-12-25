//! Atomic `config.json` persistence with backup (`.bak`) and field-level diffing.
use crate::config::{Config, ReachHome};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs, io::Write};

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
    let restart_required = !changed.is_empty();
    (changed, restart_required)
}

/// Validate `cfg`, diff against existing `config.json`, back up previous `config.json` -> `config.json.bak`,
/// and atomically write the updated JSON via temp file + `sync_all` + rename.
pub fn save_config_atomic(home: &ReachHome, cfg: &Config) -> Result<SaveConfigResult> {
    cfg.validate_schema()?;
    fs::create_dir_all(home.root())
        .with_context(|| format!("Failed to create REACH_HOME {}", home.root().display()))?;

    let target = home.config_file();
    let (changed_fields, restart_required) = match fs::read(&target) {
        Ok(bytes) => {
            if let Ok(existing) = serde_json::from_slice::<Config>(&bytes) {
                diff_config_fields(&existing, cfg)
            } else {
                (vec!["*".to_owned()], true)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (vec!["*".to_owned()], true),
        Err(e) => return Err(e.into()),
    };

    if target.is_file() {
        fs::copy(&target, home.config_backup_file()).with_context(|| {
            format!(
                "Failed to back up {} to {}",
                target.display(),
                home.config_backup_file().display()
            )
        })?;
    }

    let payload = serde_json::to_vec_pretty(cfg)?;
    let mut tmp = tempfile::NamedTempFile::new_in(home.root())
        .with_context(|| format!("Failed to create temp config in {}", home.root().display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    tmp.write_all(&payload)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to persist {}", target.display()))?;
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(home.root()) {
        let _ = dir.sync_all();
    }

    Ok(SaveConfigResult {
        changed_fields,
        restart_required,
    })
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
}
