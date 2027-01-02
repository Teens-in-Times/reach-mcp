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
pub(crate) use reach_core::ops::upgrade_status::{
    DEFAULT_UPGRADE_REPO, ROLLBACK_DIR_NAME, ROLLBACK_META_FILE, RollbackMetadata,
};
pub(crate) use transaction::cmd_upgrade;

use crate::cli::{lifecycle::cmd_down, tray::signal_tray_exit};
use anyhow::Result;
use reach_core::{
    Config, ReachHome,
    ops::upgrade_status::{
        UpgradeOperation, UpgradePhase, UpgradeStatusRecord, read_rollback_metadata,
        sanitize_error_summary, try_acquire_upgrade_lock, write_upgrade_status,
    },
};
use std::{path::PathBuf, time::Duration};

pub(super) const STAGING_DIR_NAME: &str = ".upgrade-staging";
pub(super) const ROLLBACK_FAILED_DIR_NAME: &str = ".rollback-failed";
pub(super) const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct UpgradeOptions {
    pub(crate) version: Option<String>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) sha256: Option<String>,
    pub(crate) repo: String,
    pub(crate) core_only: bool,
    pub(crate) no_restart: bool,
    pub(crate) stage_only: bool,
    pub(crate) install_dir: Option<PathBuf>,
    pub(crate) require_sha256: bool,
    pub(crate) cleanup_staged_archive: bool,
}

pub(crate) struct RollbackOptions {
    pub(crate) core_only: bool,
    pub(crate) no_restart: bool,
    pub(crate) install_dir: Option<PathBuf>,
}

pub(crate) fn cmd_rollback(
    home: &ReachHome,
    config: Option<&Config>,
    opts: RollbackOptions,
) -> Result<()> {
    let install_dir = helpers::resolve_install_dir(opts.install_dir)?;
    let _upgrade_lock = try_acquire_upgrade_lock(home)?;

    let slot_meta = read_rollback_metadata(&install_dir);
    let initial_core_only = opts.core_only || slot_meta.as_ref().is_some_and(|meta| meta.core_only);
    let mut status = UpgradeStatusRecord::new(
        UpgradeOperation::Rollback,
        UpgradePhase::Swapping,
        env!("CARGO_PKG_VERSION"),
        slot_meta.as_ref().map(|meta| meta.from_version.clone()),
        initial_core_only,
        Some("rollback-slot".to_owned()),
    );
    let _ = write_upgrade_status(home, &status);

    let no_restart = opts.no_restart;
    let res = transaction::execute_rollback_transaction(
        &install_dir,
        opts.core_only,
        |effective_core_only| {
            let _ = cmd_down(home, effective_core_only);
            signal_tray_exit(home);
            Ok(())
        },
        |dir, effective_core_only, meta| {
            status.core_only = effective_core_only;
            status.transition(UpgradePhase::Verifying, None, None);
            let _ = write_upgrade_status(home, &status);
            let config_path = config
                .map(|c| c.config_file.as_path())
                .filter(|p| !p.as_os_str().is_empty());
            let target_pre_v05 =
                if reach_core::ops::upgrade::parse_major_minor(&meta.from_version).is_some() {
                    reach_core::ops::upgrade::is_version_pre_v05(&meta.from_version)
                } else {
                    // Fail-safe when rollback metadata lacks a parseable version: probe `--version`,
                    // and if probing also fails, conservatively strip v0.5 optional keys (saving
                    // `.v05.bak`) so `< 0.5.0` `#[serde(deny_unknown_fields)]` cannot prevent startup.
                    helpers::query_binary_version(&dir.join(archive::primary_bin_rel()))
                        .is_none_or(|v| reach_core::ops::upgrade::is_version_pre_v05_or_unknown(&v))
                };
            if target_pre_v05 {
                reach_core::ops::upgrade::strip_v05_optional_keys_for_rollback(home, config_path)?;
            }
            if no_restart {
                return Ok(());
            }
            helpers::verify_and_restart_installed(
                dir,
                home,
                config,
                config_path,
                effective_core_only,
            )
        },
    );

    match res {
        Ok(outcome) => {
            status.core_only = outcome.effective_core_only;
            status.to_version = Some(outcome.meta.from_version.clone());
            status.transition(UpgradePhase::Succeeded, None, Some(outcome.restored_files));
            let _ = write_upgrade_status(home, &status);
            let mode_label = if outcome.effective_core_only {
                " [core-only]"
            } else {
                ""
            };
            println!(
                "Rolled back Reach{} from {} to {} ({} file(s) restored).",
                mode_label,
                outcome.meta.to_version,
                outcome.meta.from_version,
                outcome.restored_files
            );
            Ok(())
        }
        Err(err) => {
            status.transition(
                UpgradePhase::Failed,
                Some(sanitize_error_summary(&err)),
                None,
            );
            let _ = write_upgrade_status(home, &status);
            Err(err)
        }
    }
}
