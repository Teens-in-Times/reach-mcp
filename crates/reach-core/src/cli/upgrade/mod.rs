//! Transactional atomic self-upgrade (`reach upgrade`) and single-slot rollback (`reach rollback`).
//!
//! Submodule layout:
//! - `archive`: release download, checksum verification, and safe archive extraction (`../upgrade_archive`).
//! - `helpers`: stale artifact cleanup, binary replacement retries, and post-swap health verification.
//! - `transaction`: atomic staging, swap, and rollback state machine (`cmd_upgrade`, `execute_rollback_transaction`).
//! - `tests`: unit and rollback transaction tests (compiled under `#[cfg(test)]`).

#[path = "../upgrade_archive/mod.rs"]
mod archive;
mod helpers;
#[cfg(test)]
mod tests;
mod transaction;

pub(crate) use helpers::cleanup_current_exe_stale_artifacts;
#[cfg(test)]
pub(crate) use helpers::cleanup_stale_upgrade_artifacts;
pub(crate) use transaction::cmd_upgrade;

use crate::cli::{lifecycle::cmd_down, tray::signal_tray_exit};
use anyhow::{Context, Result};
use reach_core::{Config, ReachHome};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) const DEFAULT_UPGRADE_REPO: &str = "Teens-in-Times/reach-mcp";
pub(super) const STAGING_DIR_NAME: &str = ".upgrade-staging";
pub(super) const ROLLBACK_DIR_NAME: &str = ".rollback";
pub(super) const ROLLBACK_FAILED_DIR_NAME: &str = ".rollback-failed";
pub(super) const ROLLBACK_META_FILE: &str = "rollback.json";
pub(super) const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct UpgradeOptions {
    pub(crate) version: Option<String>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) sha256: Option<String>,
    pub(crate) repo: String,
    pub(crate) no_restart: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RollbackMetadata {
    pub(crate) from_version: String,
    pub(crate) to_version: String,
    pub(crate) timestamp_unix: u64,
    pub(crate) files: Vec<String>,
    #[serde(default)]
    pub(crate) added_files: Vec<String>,
}

pub(crate) fn cmd_rollback(
    home: &ReachHome,
    config: Option<&Config>,
    no_restart: bool,
) -> Result<()> {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .context("Cannot determine current executable install directory")?;

    let meta = transaction::execute_rollback_transaction(
        &install_dir,
        || {
            let _ = cmd_down(home, false);
            signal_tray_exit(home);
            Ok(())
        },
        |dir| {
            if no_restart {
                return Ok(());
            }
            let config_path = config
                .map(|c| c.config_file.as_path())
                .filter(|p| !p.as_os_str().is_empty());
            helpers::verify_and_restart_installed(dir, home, config, config_path)
        },
    )?;

    println!(
        "Rolled back Reach from {} to {} ({} file(s) restored).",
        meta.to_version,
        meta.from_version,
        meta.files.len()
    );
    Ok(())
}
