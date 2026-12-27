//! Filesystem, retry-rename, version probing, health-check restart, and artifact cleanup helpers.

use super::{HEALTH_PROBE_TIMEOUT, ROLLBACK_FAILED_DIR_NAME, STAGING_DIR_NAME, archive};
use crate::cli::tray::state::probe_core_health;
use anyhow::{Context, Result, ensure};
use reach_core::{Config, ReachHome, ops::connect_bridge::hidden_cmd as shared_hidden_cmd};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Best-effort startup cleanup of stale upgrade/rollback artifacts (never touches active `.rollback/`).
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

pub(super) fn resolve_install_dir(override_dir: Option<PathBuf>) -> Result<PathBuf> {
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

pub(super) fn ensure_dir_writable(dir: &Path) -> Result<()> {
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

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn hidden_cmd(bin: &Path) -> Command {
    shared_hidden_cmd(bin)
}

#[cfg(unix)]
pub(super) fn mark_executable_if_binary(rel: &str, path: &Path) {
    if archive::is_managed_binary(rel) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
}

#[cfg(not(unix))]
pub(super) fn mark_executable_if_binary(_rel: &str, _path: &Path) {}

pub(super) fn query_binary_version(bin: &Path) -> Option<String> {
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
pub(super) fn preflight_verify_staged_archive(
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
pub(super) fn copy_runner_to_staging(staging_dir: &Path) -> Result<PathBuf> {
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

pub(super) fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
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

pub(super) fn move_aside_file(
    src: &Path,
    aside_root: &Path,
    rel: impl AsRef<Path>,
) -> Result<bool> {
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

pub(super) fn verify_and_restart_installed(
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
