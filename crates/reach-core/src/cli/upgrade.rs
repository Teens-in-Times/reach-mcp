//! Transactional atomic self-upgrade (`reach upgrade`) and single-slot rollback (`reach rollback`).

#[path = "upgrade_archive.rs"]
mod archive;
#[cfg(test)]
#[path = "upgrade_tests.rs"]
mod tests;

pub(crate) use reach_core::ops::upgrade_status::{
    DEFAULT_UPGRADE_REPO, ROLLBACK_DIR_NAME, ROLLBACK_META_FILE, RollbackMetadata,
};

use crate::cli::{
    lifecycle::cmd_down,
    tray::{probe_core_health, signal_tray_exit},
};
use anyhow::{Context, Result, anyhow, ensure};
use reach_core::{
    Config, ReachHome,
    auth::ensure_private_dir,
    ops::{
        connect_bridge::hidden_cmd as shared_hidden_cmd,
        upgrade_status::{
            MAX_UPGRADE_STATUS_BYTES, STAGED_MANIFEST_SCHEMA_VERSION, StagedUpgradeManifest,
            UpgradeOperation, UpgradePhase, UpgradeStatusRecord,
            cleanup_home_upgrade_staging_except, is_meta_dir_non_symlink,
            is_meta_regular_non_symlink, is_regular_non_symlink, read_regular_file_bounded,
            read_rollback_metadata, read_upgrade_status, sanitize_error_summary,
            try_acquire_upgrade_lock, validate_sha256_hex, write_upgrade_status,
        },
    },
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const STAGING_DIR_NAME: &str = ".upgrade-staging";
const ROLLBACK_FAILED_DIR_NAME: &str = ".rollback-failed";
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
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
    let install_dir = resolve_install_dir(opts.install_dir)?;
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
    let res = execute_rollback_transaction(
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
                    query_binary_version(&dir.join(archive::primary_bin_rel()))
                        .is_none_or(|v| reach_core::ops::upgrade::is_version_pre_v05_or_unknown(&v))
                };
            if target_pre_v05 {
                reach_core::ops::upgrade::strip_v05_optional_keys_for_rollback(home, config_path)?;
            }
            if no_restart {
                return Ok(());
            }
            verify_and_restart_installed(dir, home, config, config_path, effective_core_only)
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

pub(crate) fn cleanup_stale_upgrade_artifacts(install_dir: &Path) {
    for dir_name in [STAGING_DIR_NAME, ROLLBACK_FAILED_DIR_NAME] {
        let p = install_dir.join(dir_name);
        if p.exists() {
            let _ = fs::remove_dir_all(&p);
        }
    }
    cleanup_old_files_in(install_dir);
    let x64_dir = install_dir.join("x64");
    if x64_dir.is_dir() {
        cleanup_old_files_in(&x64_dir);
    }
}

fn cleanup_old_files_in(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".old"))
        {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Convenience helper called on `reach up` / `reach serve` startup using current executable's dir.
pub(crate) fn cleanup_current_exe_stale_artifacts() {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        cleanup_stale_upgrade_artifacts(dir);
    }
}

fn resolve_install_dir(override_dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = override_dir {
        ensure!(
            dir.is_dir(),
            "Install directory does not exist: {}",
            dir.display()
        );
        return Ok(dir);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .context("Cannot determine current executable install directory")
}

fn ensure_dir_writable(dir: &Path) -> Result<()> {
    ensure!(
        dir.is_dir(),
        "Install directory does not exist: {}",
        dir.display()
    );
    let probe = dir.join(format!(".reach-write-probe-{}", std::process::id()));
    fs::write(&probe, b"ok").with_context(|| {
        format!(
            "Install directory {} is not writable (check permissions)",
            dir.display()
        )
    })?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hidden_cmd(bin: &Path) -> Command {
    shared_hidden_cmd(bin)
}

#[cfg(unix)]
fn mark_executable_if_binary(rel: &str, path: &Path) {
    if archive::is_managed_binary(rel) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
}

#[cfg(not(unix))]
fn mark_executable_if_binary(_rel: &str, _path: &Path) {}

fn query_binary_version(bin: &Path) -> Option<String> {
    let out = hidden_cmd(bin).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .next()?
        .split_whitespace()
        .last()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Extract a staged archive into a temporary probe directory under `staging_parent`, verify
/// required payloads exist for `core_only`, and confirm the staged binary executes `--version`.
fn preflight_verify_staged_archive(
    archive_path: &Path,
    staging_parent: &Path,
    core_only: bool,
) -> Result<String> {
    let probe_dir = tempfile::Builder::new()
        .prefix("preflight-")
        .tempdir_in(staging_parent)
        .context("Failed to create preflight probe directory")?;
    archive::extract_release_archive(archive_path, probe_dir.path())?;
    let (payload_root, all_files) = archive::locate_staged_payload_root(probe_dir.path())?;
    let filtered: Vec<String> = if core_only {
        all_files
            .into_iter()
            .filter(|rel| !archive::is_connect_asset(rel))
            .collect()
    } else {
        all_files
    };
    ensure!(
        filtered.iter().any(|f| f == archive::primary_bin_rel()),
        "Staged archive does not contain required binary '{}'",
        archive::primary_bin_rel()
    );

    let reach_bin = payload_root.join(archive::primary_bin_rel());
    mark_executable_if_binary(archive::primary_bin_rel(), &reach_bin);
    let reach_ver = query_binary_version(&reach_bin).with_context(|| {
        format!(
            "Staged {} failed preflight `--version` check",
            archive::primary_bin_rel()
        )
    })?;

    if !core_only {
        let connect_rel = archive::connect_bin_rel();
        let connect_bin = payload_root.join(connect_rel);
        if connect_bin.is_file() {
            mark_executable_if_binary(connect_rel, &connect_bin);
            let connect_ver = query_binary_version(&connect_bin).with_context(|| {
                format!("Staged {connect_rel} failed preflight `--version` check")
            })?;
            ensure!(
                connect_ver == reach_ver,
                "Staged archive version mismatch: reach={reach_ver}, reach-connect={connect_ver}"
            );
        }
    }

    Ok(reach_ver)
}

/// Copy the current `reach` executable into `staging_dir` so Phase 2 detached cutover runs
/// with zero open executable image handles inside `install_dir` or `.rollback/`.
fn copy_runner_to_staging(staging_dir: &Path) -> Result<PathBuf> {
    let current = std::env::current_exe().context("Cannot locate current executable")?;
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let runner = staging_dir.join(format!(
        "runner-{}-{}{ext}",
        now_unix_secs(),
        std::process::id()
    ));
    fs::copy(&current, &runner).with_context(|| {
        format!(
            "Failed to stage detached upgrade runner copy to {}",
            runner.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700))
            .context("Failed to mark staged upgrade runner executable")?;
    }
    Ok(runner)
}

fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        for attempt in 0..10u64 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                    ) && attempt < 9 =>
                {
                    let delay = (50 * (attempt + 1)).min(250);
                    std::thread::sleep(Duration::from_millis(delay));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fs::rename(src, dst)
}

fn move_aside_file(src: &Path, aside_root: &Path, rel: impl AsRef<Path>) -> Result<bool> {
    if !src.exists() {
        return Ok(false);
    }
    let dest = aside_root.join(rel.as_ref());
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }
    rename_with_retry(src, &dest).with_context(|| {
        format!(
            "Failed to move {} aside to {}",
            src.display(),
            dest.display()
        )
    })?;
    Ok(true)
}

fn verify_and_restart_installed(
    install_dir: &Path,
    home: &ReachHome,
    config: Option<&Config>,
    config_path: Option<&Path>,
    core_only: bool,
) -> Result<()> {
    let reach_bin = install_dir.join(archive::primary_bin_rel());
    let reach_ver = query_binary_version(&reach_bin)
        .with_context(|| format!("Installed {} failed `--version` check", reach_bin.display()))?;

    if !core_only {
        let connect_bin = install_dir.join(archive::connect_bin_rel());
        if connect_bin.is_file() {
            let connect_ver = query_binary_version(&connect_bin).with_context(|| {
                format!(
                    "Installed {} failed `--version` check",
                    connect_bin.display()
                )
            })?;
            ensure!(
                connect_ver == reach_ver,
                "Version mismatch after upgrade: reach={reach_ver}, reach-connect={connect_ver}"
            );
        }
    }

    if let Some(cfg) = config {
        let mut up_cmd = hidden_cmd(&reach_bin);
        up_cmd.arg("--home").arg(home.root());
        if let Some(cfg_path) = config_path
            && cfg_path != home.config_file()
        {
            up_cmd.arg("--config").arg(cfg_path);
        }
        up_cmd.arg("up");
        if core_only {
            up_cmd.arg("--core-only");
        }
        let up_out = up_cmd
            .output()
            .with_context(|| format!("Failed to launch {} up", reach_bin.display()))?;
        ensure!(
            up_out.status.success(),
            "New reach binary failed `reach up`: {}",
            reach_core::ops::connect_bridge::format_cmd_output_detail(&up_out)
        );

        let deadline = Instant::now() + HEALTH_PROBE_TIMEOUT;
        let mut healthy = false;
        while Instant::now() < deadline {
            if probe_core_health(cfg.listen, Duration::from_millis(300)) {
                healthy = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        ensure!(
            healthy,
            "Core /health probe at {} did not succeed within {}s after restart",
            cfg.listen,
            HEALTH_PROBE_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

#[derive(Debug)]
enum UpgradeTxError {
    PreSwap(anyhow::Error),
    RolledBack(anyhow::Error),
    RollbackIncomplete(anyhow::Error),
}

#[cfg(test)]
impl UpgradeTxError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::PreSwap(e) | Self::RolledBack(e) | Self::RollbackIncomplete(e) => e,
        }
    }
}

fn ensure_no_intermediate_symlinks(base_dir: &Path, rel: impl AsRef<Path>) -> Result<()> {
    let mut cur = base_dir.to_path_buf();
    let rel = rel.as_ref();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            cur.push(comp.as_os_str());
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    ensure!(
                        is_meta_dir_non_symlink(&meta),
                        "Refusing to traverse non-directory, symlinked, or reparse-point intermediate path {}",
                        cur.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(anyhow::Error::from(e).context(format!(
                        "Failed to inspect intermediate directory {}",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Outcome returned by `execute_rollback_transaction`.
struct RollbackOutcome {
    meta: RollbackMetadata,
    effective_core_only: bool,
    restored_files: usize,
}

/// Core atomic swap transaction (staging -> single-slot `.rollback/` -> swap -> verify -> auto-rollback).
#[allow(clippy::too_many_arguments)]
fn execute_upgrade_transaction<FStop, FVerify, FRestartPrev>(
    install_dir: &Path,
    archive_path: &Path,
    to_version_hint: &str,
    core_only: bool,
    mut stop_services: FStop,
    mut verify_post_swap: FVerify,
    mut restart_previous: FRestartPrev,
) -> std::result::Result<RollbackMetadata, UpgradeTxError>
where
    FStop: FnMut() -> Result<()>,
    FVerify: FnMut(&Path) -> Result<()>,
    FRestartPrev: FnMut(&Path),
{
    ensure_dir_writable(install_dir).map_err(UpgradeTxError::PreSwap)?;

    let staging_dir = install_dir.join(STAGING_DIR_NAME);
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)
            .map_err(|e| UpgradeTxError::PreSwap(anyhow::Error::from(e)))?;
    }
    fs::create_dir_all(&staging_dir)
        .map_err(|e| UpgradeTxError::PreSwap(anyhow::Error::from(e)))?;

    let extract_res = (|| -> Result<(PathBuf, Vec<String>)> {
        archive::extract_release_archive(archive_path, &staging_dir)?;
        let (payload_root, all_files) = archive::locate_staged_payload_root(&staging_dir)?;
        let filtered: Vec<String> = if core_only {
            all_files
                .into_iter()
                .filter(|rel| !archive::is_connect_asset(rel))
                .collect()
        } else {
            all_files
        };
        ensure!(
            filtered.iter().any(|f| f == archive::primary_bin_rel()),
            "Staged archive does not contain required binary '{}'",
            archive::primary_bin_rel()
        );
        Ok((payload_root, filtered))
    })();
    let (payload_root, staged_files) = match extract_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(UpgradeTxError::PreSwap(e));
        }
    };

    // Pre-verify before stopping services that every existing target in `install_dir` is a regular
    // non-symlink file (never follow symlinks, directories, FIFOs, or reparse points).
    let rollback_probe = install_dir.join(ROLLBACK_DIR_NAME);
    if let Ok(rb_meta) = fs::symlink_metadata(&rollback_probe)
        && !is_meta_dir_non_symlink(&rb_meta)
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpgradeTxError::PreSwap(anyhow!(
            "Refusing to use symlinked, reparse-point, or non-directory rollback path {}",
            rollback_probe.display()
        )));
    }
    for rel in &staged_files {
        if let Err(e) = ensure_no_intermediate_symlinks(install_dir, rel) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(UpgradeTxError::PreSwap(e));
        }
        let live_path = install_dir.join(rel);
        match fs::symlink_metadata(&live_path) {
            Ok(meta) => {
                if !is_meta_regular_non_symlink(&meta) {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(UpgradeTxError::PreSwap(anyhow!(
                        "Refusing to replace non-regular or symlinked target path {}",
                        live_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(UpgradeTxError::PreSwap(anyhow::Error::from(e).context(
                    format!("Failed to inspect target path {}", live_path.display()),
                )));
            }
        }
    }

    // Stop running services gracefully before swapping binaries.
    if let Err(e) = stop_services() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpgradeTxError::PreSwap(e));
    }

    // Prepare single-slot `.rollback/` directory (replaces any prior rollback slot).
    let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
    if rollback_dir.exists()
        && let Err(e) = fs::remove_dir_all(&rollback_dir).with_context(|| {
            format!(
                "Failed to clear previous rollback slot at {}",
                rollback_dir.display()
            )
        })
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpgradeTxError::PreSwap(e));
    }
    if let Err(e) = fs::create_dir_all(&rollback_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpgradeTxError::PreSwap(e.into()));
    }

    let mut backed_up = Vec::new();
    let mut added_files = Vec::new();
    let abort_preswap = |backed_up: &[String], err: anyhow::Error| -> UpgradeTxError {
        for prev in backed_up {
            let _ = rename_with_retry(&rollback_dir.join(prev), &install_dir.join(prev));
        }
        let _ = fs::remove_dir_all(&rollback_dir);
        let _ = fs::remove_dir_all(&staging_dir);
        UpgradeTxError::PreSwap(err)
    };

    for rel in &staged_files {
        let live_path = install_dir.join(rel);
        let exists_regular = match fs::symlink_metadata(&live_path) {
            Ok(meta) => {
                if !is_meta_regular_non_symlink(&meta) {
                    return Err(abort_preswap(
                        &backed_up,
                        anyhow!(
                            "Refusing to back up or replace non-regular or symlinked target path {}",
                            live_path.display()
                        ),
                    ));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(abort_preswap(
                    &backed_up,
                    anyhow::Error::from(e)
                        .context(format!("Failed to inspect {}", live_path.display())),
                ));
            }
        };
        if exists_regular {
            let backup_path = rollback_dir.join(rel);
            if let Some(parent) = backup_path.parent()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return Err(abort_preswap(&backed_up, e.into()));
            }
            if let Err(err) = rename_with_retry(&live_path, &backup_path) {
                return Err(abort_preswap(
                    &backed_up,
                    anyhow::Error::from(err).context(format!(
                        "Failed to move {} into rollback slot (is another process locking it?)",
                        live_path.display()
                    )),
                ));
            }
            backed_up.push(rel.clone());
        } else {
            added_files.push(rel.clone());
        }
    }

    let meta = RollbackMetadata {
        from_version: env!("CARGO_PKG_VERSION").to_owned(),
        to_version: to_version_hint.to_owned(),
        timestamp_unix: now_unix_secs(),
        files: backed_up.clone(),
        added_files: added_files.clone(),
        core_only,
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| UpgradeTxError::PreSwap(anyhow::Error::from(e)))?;
    if let Err(err) = write_rollback_meta_atomic(&rollback_dir, &meta_bytes) {
        let mut all_restored = true;
        for prev in &backed_up {
            if rename_with_retry(&rollback_dir.join(prev), &install_dir.join(prev)).is_err() {
                all_restored = false;
            }
        }
        if all_restored {
            let _ = fs::remove_dir_all(&rollback_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(UpgradeTxError::PreSwap(
            err.context("Failed to write rollback metadata atomically"),
        ));
    }

    // Step 6: Atomically rename staged files into install_dir.
    let mut installed = Vec::new();
    let mut swap_err: Option<anyhow::Error> = None;
    for rel in &staged_files {
        let src = payload_root.join(rel);
        let dst = install_dir.join(rel);
        if let Some(parent) = dst.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            swap_err = Some(e.into());
            break;
        }
        mark_executable_if_binary(rel, &src);
        if let Err(e) = rename_with_retry(&src, &dst) {
            swap_err = Some(anyhow::Error::from(e).context(format!(
                "Failed to move staged file '{rel}' into {}",
                install_dir.display()
            )));
            break;
        }
        installed.push(rel.clone());
    }
    let _ = fs::remove_dir_all(&staging_dir);

    // Step 7 & 8: Post-swap verification + automatic rollback on any failure.
    let verify_err = match swap_err {
        Some(e) => Some(e),
        None => verify_post_swap(install_dir).err(),
    };

    if let Some(err) = verify_err {
        let _ = stop_services();
        let failed_dir = install_dir.join(ROLLBACK_FAILED_DIR_NAME);
        if failed_dir.exists() {
            let _ = fs::remove_dir_all(&failed_dir);
        }
        let _ = fs::create_dir_all(&failed_dir);
        let mut restore_failures = Vec::new();
        for rel in &installed {
            if let Err(me) = move_aside_file(&install_dir.join(rel), &failed_dir, rel) {
                restore_failures.push(format!("{rel}: {me}"));
            }
        }
        for rel in &backed_up {
            let src = rollback_dir.join(rel);
            let dst = install_dir.join(rel);
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(re) = rename_with_retry(&src, &dst) {
                restore_failures.push(format!("{rel}: {re}"));
            }
        }
        if restore_failures.is_empty() {
            restart_previous(install_dir);
            // All backed-up binaries were renamed back into install_dir; remove the now-empty
            // rollback directory so a ghost rollback.json is never left behind.
            let _ = fs::remove_dir_all(&rollback_dir);
            return Err(UpgradeTxError::RolledBack(err.context(
                "Upgrade failed; automatically rolled back to previous version",
            )));
        }
        // Do NOT invoke `restart_previous` when restoration failed on one or more files,
        // preventing launch of a mixed-version or corrupted daemon state.
        return Err(UpgradeTxError::RollbackIncomplete(err.context(format!(
            "Upgrade failed; automatic rollback encountered restore errors: {}",
            restore_failures.join("; ")
        ))));
    }

    Ok(meta)
}

/// Core single-slot rollback restoration (used by `reach rollback`).
fn execute_rollback_transaction<FStop, FPost>(
    install_dir: &Path,
    core_only_requested: bool,
    mut stop_services: FStop,
    mut post_restore: FPost,
) -> Result<RollbackOutcome>
where
    FStop: FnMut(bool) -> Result<()>,
    FPost: FnMut(&Path, bool, &RollbackMetadata) -> Result<()>,
{
    ensure_dir_writable(install_dir)?;
    let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
    let meta_path = rollback_dir.join(ROLLBACK_META_FILE);
    let meta_bytes =
        read_regular_file_bounded(&meta_path, MAX_UPGRADE_STATUS_BYTES).with_context(|| {
            format!(
                "No valid rollback slot found at {} (nothing to roll back)",
                meta_path.display()
            )
        })?;
    let meta: RollbackMetadata = serde_json::from_slice(&meta_bytes)
        .with_context(|| format!("Invalid rollback metadata in {}", meta_path.display()))?;
    ensure!(
        !meta.files.is_empty(),
        "Rollback metadata lists no files to restore"
    );

    let effective_core_only = core_only_requested || meta.core_only;

    let mut safe_files = Vec::with_capacity(meta.files.len());
    for rel in &meta.files {
        if effective_core_only && archive::is_connect_asset(rel) {
            continue;
        }
        let clean = archive::sanitize_archive_rel_path(rel)?;
        ensure!(
            is_regular_non_symlink(&rollback_dir.join(&clean)),
            "Rollback slot is missing backed-up regular file '{rel}'"
        );
        safe_files.push(clean);
    }
    ensure!(
        !safe_files.is_empty(),
        "Rollback slot contains no eligible files to restore"
    );

    let mut safe_added = Vec::with_capacity(meta.added_files.len());
    for rel in &meta.added_files {
        if effective_core_only && archive::is_connect_asset(rel) {
            continue;
        }
        safe_added.push(archive::sanitize_archive_rel_path(rel)?);
    }

    // Pre-verify before stopping services that every existing live target path in `install_dir`
    // is a regular non-symlink file so rollback never follows symlinks or fails mid-stop on a directory.
    if let Ok(rb_meta) = fs::symlink_metadata(&rollback_dir) {
        ensure!(
            is_meta_dir_non_symlink(&rb_meta),
            "Refusing to roll back from symlinked or reparse-point rollback directory {}",
            rollback_dir.display()
        );
    }
    for clean_rel in safe_files.iter().chain(safe_added.iter()) {
        ensure_no_intermediate_symlinks(install_dir, clean_rel)?;
        let live_path = install_dir.join(clean_rel);
        match fs::symlink_metadata(&live_path) {
            Ok(meta) => {
                ensure!(
                    is_meta_regular_non_symlink(&meta),
                    "Refusing to roll back over non-regular or symlinked target path {}",
                    live_path.display()
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::Error::from(e).context(format!(
                    "Failed to inspect target path {} before rollback",
                    live_path.display()
                )));
            }
        }
    }

    stop_services(effective_core_only)?;

    let failed_dir = install_dir.join(ROLLBACK_FAILED_DIR_NAME);
    if failed_dir.exists() {
        let _ = fs::remove_dir_all(&failed_dir);
    }
    fs::create_dir_all(&failed_dir)?;

    let mut moved_aside = Vec::new();
    for clean_rel in safe_files.iter().chain(safe_added.iter()) {
        match move_aside_file(&install_dir.join(clean_rel), &failed_dir, clean_rel) {
            Ok(true) => moved_aside.push(clean_rel.clone()),
            Ok(false) => {}
            Err(e) => {
                for m in &moved_aside {
                    let _ = rename_with_retry(&failed_dir.join(m), &install_dir.join(m));
                }
                return Err(e);
            }
        }
    }
    let mut restored = Vec::new();
    for clean_rel in &safe_files {
        let src = rollback_dir.join(clean_rel);
        let dst = install_dir.join(clean_rel);
        if let Some(parent) = dst.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            for r in &restored {
                let _ = rename_with_retry(&install_dir.join(r), &rollback_dir.join(r));
            }
            for m in &moved_aside {
                let _ = rename_with_retry(&failed_dir.join(m), &install_dir.join(m));
            }
            return Err(e.into());
        }
        if let Err(e) = rename_with_retry(&src, &dst) {
            for r in &restored {
                let _ = rename_with_retry(&install_dir.join(r), &rollback_dir.join(r));
            }
            for m in &moved_aside {
                let _ = rename_with_retry(&failed_dir.join(m), &install_dir.join(m));
            }
            return Err(e).with_context(|| {
                format!("Failed to restore '{}' from rollback slot", dst.display())
            });
        }
        restored.push(clean_rel.clone());
    }
    if let Err(err) = post_restore(install_dir, effective_core_only, &meta) {
        for r in &restored {
            let _ = rename_with_retry(&install_dir.join(r), &rollback_dir.join(r));
        }
        for m in &moved_aside {
            let _ = rename_with_retry(&failed_dir.join(m), &install_dir.join(m));
        }
        return Err(err);
    }
    let _ = fs::remove_dir_all(&rollback_dir);
    Ok(RollbackOutcome {
        meta,
        effective_core_only,
        restored_files: safe_files.len(),
    })
}

fn copy_and_hash_to_staging(src: &Path, dst: &Path) -> Result<String> {
    let mut input =
        File::open(src).with_context(|| format!("Failed to open archive {}", src.display()))?;
    let mut output = File::create(dst)
        .with_context(|| format!("Failed to create staging archive {}", dst.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n])?;
    }
    output.flush()?;
    Ok(hex::encode(hasher.finalize()))
}

/// Pick the staged filename for a local archive. If the original file name cannot be used as a
/// single relative path (non-UTF-8 or invalid characters), fall back to a constant name that
/// still preserves the archive extension, so `extract_release_archive` picks the right format.
fn staged_archive_file_name(local_file: &Path) -> PathBuf {
    if let Some(sanitized) = local_file
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|raw| archive::sanitize_archive_rel_path(raw).ok())
        .filter(|p| p.components().count() == 1)
    {
        return sanitized;
    }
    let name = local_file
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.ends_with(".tar.gz") {
        PathBuf::from("archive.tar.gz")
    } else if name.ends_with(".tgz") {
        PathBuf::from("archive.tgz")
    } else if name.ends_with(".zip") {
        PathBuf::from("archive.zip")
    } else {
        PathBuf::from("archive.bin")
    }
}

struct PreparedArchive {
    archive_path: PathBuf,
    sha256: String,
    target_ver: String,
    source: String,
    _temp_guard: Option<tempfile::TempDir>,
}

fn prepare_upgrade_archive(
    home: &ReachHome,
    opts: &UpgradeOptions,
    persistent_staging_dir: Option<&Path>,
) -> Result<PreparedArchive> {
    if let Some(local_file) = opts.file.as_deref() {
        ensure!(
            is_regular_non_symlink(local_file),
            "Archive file not found or is a symlink/non-regular file: {}",
            local_file.display()
        );
        let expected_sha = if let Some(sha) = opts.sha256.as_deref() {
            Some(sha.to_owned())
        } else if let Some(parent) = local_file.parent() {
            let adjacent_sums = parent.join("SHA256SUMS.txt");
            if is_regular_non_symlink(&adjacent_sums) {
                let text = fs::read_to_string(&adjacent_sums)?;
                let sums = archive::parse_sha256sums(&text)?;
                let name = local_file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                let expected =
                    archive::lookup_sha256_for_asset(&sums, name).with_context(|| {
                        format!(
                            "Adjacent {} does not list checksum for '{name}'",
                            adjacent_sums.display()
                        )
                    })?;
                Some(expected)
            } else {
                None
            }
        } else {
            None
        };

        if opts.require_sha256 && expected_sha.is_none() {
            return Err(anyhow!(
                "SHA-256 verification is required; supply sha256 or place SHA256SUMS.txt beside the archive"
            ));
        }

        let (_temp_guard, staged_archive, actual_sha) =
            if opts.cleanup_staged_archive && persistent_staging_dir.is_none() {
                // Phase 2 detached cutover: archive is already staged inside owner-private
                // upgrade-staging/, so hash it in place to avoid duplicating a 32 MiB copy.
                ensure!(
                    is_regular_non_symlink(local_file),
                    "Staged archive must be a regular non-symlink file: {}",
                    local_file.display()
                );
                let sha = archive::sha256_file_hex(local_file)?;
                (None, local_file.to_path_buf(), sha)
            } else {
                let safe_name = staged_archive_file_name(local_file);
                let (guard, dest) = if let Some(dir) = persistent_staging_dir {
                    ensure_private_dir(dir)?;
                    let name = format!(
                        "staged-{}-{}-{}",
                        now_unix_secs(),
                        std::process::id(),
                        safe_name.display()
                    );
                    (None, dir.join(name))
                } else {
                    let tmp = tempfile::Builder::new().prefix("reach-local-").tempdir()?;
                    let dest = tmp.path().join(safe_name);
                    (Some(tmp), dest)
                };
                let sha = copy_and_hash_to_staging(local_file, &dest)?;
                (guard, dest, sha)
            };

        if let Some(expected_raw) = expected_sha {
            let expected = validate_sha256_hex(&expected_raw)?;
            if actual_sha != expected {
                if persistent_staging_dir.is_some() {
                    let _ = fs::remove_file(&staged_archive);
                }
                return Err(anyhow!(
                    "SHA-256 mismatch for {}: expected {expected}, got {actual_sha}",
                    local_file.display()
                ));
            }
        } else {
            eprintln!(
                "Warning: upgrading from local archive {} without SHA-256 verification (pass --sha256 or place SHA256SUMS.txt beside it).",
                local_file.display()
            );
        }

        let label = opts
            .version
            .clone()
            .unwrap_or_else(|| "local-file".to_owned());
        Ok(PreparedArchive {
            archive_path: staged_archive,
            sha256: actual_sha,
            target_ver: label,
            source: "local-file".to_owned(),
            _temp_guard,
        })
    } else {
        let tmp = tempfile::Builder::new().prefix("reach-dl-").tempdir()?;
        let dl = archive::download_and_verify_github_release(
            &opts.repo,
            opts.version.as_deref(),
            tmp.path(),
        )?;
        let source = format!("github:{}@{}", opts.repo, dl.tag);
        if let Some(dir) = persistent_staging_dir {
            ensure_private_dir(dir)?;
            let safe_name = staged_archive_file_name(&dl.archive_path);
            let persisted = dir.join(format!(
                "staged-{}-{}-{}",
                now_unix_secs(),
                std::process::id(),
                safe_name.display()
            ));
            let actual_sha = copy_and_hash_to_staging(&dl.archive_path, &persisted)?;
            ensure!(
                actual_sha == dl.sha256,
                "Staged archive digest changed unexpectedly while persisting"
            );
            let _ = home;
            Ok(PreparedArchive {
                archive_path: persisted,
                sha256: actual_sha,
                target_ver: dl.tag,
                source,
                _temp_guard: None,
            })
        } else {
            Ok(PreparedArchive {
                archive_path: dl.archive_path,
                sha256: dl.sha256,
                target_ver: dl.tag,
                source,
                _temp_guard: Some(tmp),
            })
        }
    }
}

pub(crate) fn cmd_upgrade(
    home: &ReachHome,
    config: Option<&Config>,
    opts: UpgradeOptions,
) -> Result<()> {
    let _cleanup_staged_guard = scopeguard::guard(
        opts.cleanup_staged_archive
            .then(|| opts.file.clone())
            .flatten(),
        |path| {
            if let Some(p) = path {
                let _ = fs::remove_file(p);
            }
        },
    );

    let install_dir = resolve_install_dir(opts.install_dir.clone())?;
    ensure_dir_writable(&install_dir)?;
    let _upgrade_lock = try_acquire_upgrade_lock(home)?;

    let prior_phase2_source = if opts.cleanup_staged_archive {
        read_upgrade_status(home)
            .filter(|rec| rec.operation == UpgradeOperation::Upgrade)
            .and_then(|rec| rec.source)
    } else {
        None
    };
    let initial_source = prior_phase2_source.clone().or_else(|| {
        if opts.file.is_some() {
            Some("local-file".to_owned())
        } else {
            Some(match opts.version.as_deref() {
                Some(v) => format!("github:{}@{v}", opts.repo),
                None => format!("github:{}@latest", opts.repo),
            })
        }
    });
    // Keep Phase 2 detached cutover at Swapping rather than regressing back to Preparing.
    let initial_phase = if opts.cleanup_staged_archive {
        UpgradePhase::Swapping
    } else {
        UpgradePhase::Preparing
    };
    let mut status = UpgradeStatusRecord::new(
        UpgradeOperation::Upgrade,
        initial_phase,
        env!("CARGO_PKG_VERSION"),
        opts.version.clone(),
        opts.core_only,
        initial_source,
    );
    let _ = write_upgrade_status(home, &status);

    let staging_dir_opt = opts.stage_only.then(|| home.upgrade_staging_dir());
    let prepared = match prepare_upgrade_archive(home, &opts, staging_dir_opt.as_deref()) {
        Ok(p) => p,
        Err(err) => {
            status.transition(
                UpgradePhase::Failed,
                Some(sanitize_error_summary(&err)),
                None,
            );
            let _ = write_upgrade_status(home, &status);
            return Err(err);
        }
    };

    if opts.stage_only {
        let staging_dir = home.upgrade_staging_dir();
        let stage_res = (|| -> Result<StagedUpgradeManifest> {
            cleanup_home_upgrade_staging_except(home, &[prepared.archive_path.as_path()]);
            let probed_ver = preflight_verify_staged_archive(
                &prepared.archive_path,
                &staging_dir,
                opts.core_only,
            )?;
            let target_version = if prepared.target_ver == "local-file" {
                if probed_ver.starts_with('v') {
                    probed_ver
                } else {
                    format!("v{probed_ver}")
                }
            } else {
                prepared.target_ver.clone()
            };
            let runner_exe = copy_runner_to_staging(&staging_dir)?;
            Ok(StagedUpgradeManifest {
                schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
                staged_archive: prepared.archive_path.clone(),
                sha256: prepared.sha256.clone(),
                from_version: env!("CARGO_PKG_VERSION").to_owned(),
                target_version,
                install_dir: install_dir.clone(),
                runner_exe,
                core_only: opts.core_only,
                source: prepared.source.clone(),
            })
        })();

        return match stage_res {
            Ok(manifest) => {
                status.to_version = Some(manifest.target_version.clone());
                status.source = Some(manifest.source.clone());
                status.updated_at_unix = now_unix_secs();
                let _ = write_upgrade_status(home, &status);
                println!("{}", serde_json::to_string(&manifest)?);
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&prepared.archive_path);
                status.transition(
                    UpgradePhase::Failed,
                    Some(sanitize_error_summary(&err)),
                    None,
                );
                let _ = write_upgrade_status(home, &status);
                Err(err)
            }
        };
    }

    status.to_version = Some(prepared.target_ver.clone());
    if prior_phase2_source.is_none() {
        status.source = Some(prepared.source.clone());
    }
    status.transition(UpgradePhase::Swapping, None, None);
    let _ = write_upgrade_status(home, &status);

    let config_path = config
        .map(|c| c.config_file.as_path())
        .filter(|p| !p.as_os_str().is_empty());
    let no_restart = opts.no_restart;
    let core_only = opts.core_only;
    let tx_res = execute_upgrade_transaction(
        &install_dir,
        &prepared.archive_path,
        &prepared.target_ver,
        core_only,
        || {
            let _ = cmd_down(home, core_only);
            signal_tray_exit(home);
            Ok(())
        },
        |dir| {
            status.transition(UpgradePhase::Verifying, None, None);
            let _ = write_upgrade_status(home, &status);
            if no_restart {
                let reach_bin = dir.join(archive::primary_bin_rel());
                let _ = query_binary_version(&reach_bin).with_context(|| {
                    format!("Installed {} failed `--version` check", reach_bin.display())
                })?;
                return Ok(());
            }
            verify_and_restart_installed(dir, home, config, config_path, core_only)
        },
        |dir| {
            if !no_restart {
                let reach_bin = dir.join(archive::primary_bin_rel());
                let mut up_cmd = hidden_cmd(&reach_bin);
                up_cmd.arg("--home").arg(home.root());
                if let Some(cfg_path) = config_path
                    && cfg_path != home.config_file()
                {
                    up_cmd.arg("--config").arg(cfg_path);
                }
                up_cmd.arg("up");
                if core_only {
                    up_cmd.arg("--core-only");
                }
                let _ = up_cmd.output();
            }
        },
    );

    match tx_res {
        Ok(meta) => {
            status.transition(UpgradePhase::Succeeded, None, Some(meta.files.len()));
            let _ = write_upgrade_status(home, &status);
            let mode_label = if core_only { " [core-only]" } else { "" };
            println!(
                "Upgraded Reach{} ({} -> {}, {} file(s) backed up to {}).",
                mode_label,
                meta.from_version,
                meta.to_version,
                meta.files.len(),
                install_dir.join(ROLLBACK_DIR_NAME).display()
            );
            Ok(())
        }
        Err(UpgradeTxError::RolledBack(err)) => {
            status.transition(
                UpgradePhase::RolledBack,
                Some(sanitize_error_summary(&err)),
                None,
            );
            let _ = write_upgrade_status(home, &status);
            Err(err)
        }
        Err(UpgradeTxError::PreSwap(err) | UpgradeTxError::RollbackIncomplete(err)) => {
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

fn write_rollback_meta_atomic(rollback_dir: &Path, meta_bytes: &[u8]) -> Result<()> {
    let tmp_path = rollback_dir.join(format!("{ROLLBACK_META_FILE}.tmp.{}", std::process::id()));
    let mut f = File::create(&tmp_path)
        .with_context(|| format!("Failed to create {}", tmp_path.display()))?;
    f.write_all(meta_bytes)?;
    f.sync_all()?;
    drop(f);
    let final_path = rollback_dir.join(ROLLBACK_META_FILE);
    rename_with_retry(&tmp_path, &final_path).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Failed to rename {} to {}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod transaction_inline_tests {
    use super::*;

    #[test]
    fn staged_archive_file_name_sanitizes_and_preserves_extension() {
        assert_eq!(
            staged_archive_file_name(Path::new("/tmp/reach-v4.0.0-linux-x86_64.tar.gz")),
            PathBuf::from("reach-v4.0.0-linux-x86_64.tar.gz")
        );
        assert_eq!(
            staged_archive_file_name(Path::new("bad\0name.tar.gz")),
            PathBuf::from("archive.tar.gz")
        );
        assert_eq!(
            staged_archive_file_name(Path::new("bad\0name.tgz")),
            PathBuf::from("archive.tgz")
        );
        assert_eq!(
            staged_archive_file_name(Path::new("bad\0name.zip")),
            PathBuf::from("archive.zip")
        );
        assert_eq!(
            staged_archive_file_name(Path::new("bad\0name.bin")),
            PathBuf::from("archive.bin")
        );
    }

    #[test]
    fn write_rollback_meta_atomic_fails_when_blocked_by_dir_and_restores_backup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let install_dir = tmp.path().join("install");
        let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
        fs::create_dir_all(&rollback_dir).expect("mkdir rollback");
        let orig = install_dir.join("reach");
        let backed = rollback_dir.join("reach");
        fs::write(&backed, b"orig-binary").expect("write backed");
        // Block rollback.json with a directory so rename fails.
        fs::create_dir_all(rollback_dir.join(ROLLBACK_META_FILE)).expect("mkdir meta blocker");

        let err = write_rollback_meta_atomic(&rollback_dir, b"{}")
            .expect_err("must fail when rollback.json is a directory");
        assert!(err.to_string().contains("rollback") || err.to_string().contains("rename"));

        let restored = rename_with_retry(&backed, &orig);
        assert!(restored.is_ok());
        assert_eq!(fs::read(&orig).expect("read restored"), b"orig-binary");
    }
}
