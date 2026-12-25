//! Transactional atomic self-upgrade (`reach upgrade`) and single-slot rollback (`reach rollback`).
#[path = "upgrade_archive.rs"]
mod archive;

use super::{lifecycle::cmd_down, tray::signal_tray_exit, tray::state::probe_core_health};
use anyhow::{Context, Result, ensure};
use reach_core::{Config, ReachHome};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) const DEFAULT_UPGRADE_REPO: &str = "Teens-in-Times/reach-mcp";
const STAGING_DIR_NAME: &str = ".upgrade-staging";
const ROLLBACK_DIR_NAME: &str = ".rollback";
const ROLLBACK_FAILED_DIR_NAME: &str = ".rollback-failed";
const ROLLBACK_META_FILE: &str = "rollback.json";
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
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

fn move_aside_file(src: &Path, aside_root: &Path, rel: &str) -> Result<bool> {
    if !src.exists() {
        return Ok(false);
    }
    let dest = aside_root.join(rel);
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

/// Core atomic swap transaction (staging -> single-slot `.rollback/` -> swap -> verify -> auto-rollback).
fn execute_upgrade_transaction<FStop, FVerify, FRestartPrev>(
    install_dir: &Path,
    archive_path: &Path,
    to_version_hint: &str,
    mut stop_services: FStop,
    mut verify_post_swap: FVerify,
    mut restart_previous: FRestartPrev,
) -> Result<RollbackMetadata>
where
    FStop: FnMut() -> Result<()>,
    FVerify: FnMut(&Path) -> Result<()>,
    FRestartPrev: FnMut(&Path),
{
    ensure_dir_writable(install_dir)?;

    let staging_dir = install_dir.join(STAGING_DIR_NAME);
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir)?;
    }
    fs::create_dir_all(&staging_dir)?;

    let extract_res = (|| -> Result<(PathBuf, Vec<String>)> {
        archive::extract_release_archive(archive_path, &staging_dir)?;
        archive::locate_staged_payload_root(&staging_dir)
    })();
    let (payload_root, staged_files) = match extract_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(e);
        }
    };

    // Stop running services gracefully before swapping binaries.
    stop_services()?;

    // Prepare single-slot `.rollback/` directory (replaces any prior rollback slot).
    let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
    if rollback_dir.exists() {
        fs::remove_dir_all(&rollback_dir).with_context(|| {
            format!(
                "Failed to clear previous rollback slot at {}",
                rollback_dir.display()
            )
        })?;
    }
    fs::create_dir_all(&rollback_dir)?;

    let mut backed_up = Vec::new();
    let mut added_files = Vec::new();
    for rel in &staged_files {
        let live_path = install_dir.join(rel);
        if live_path.is_file() {
            let backup_path = rollback_dir.join(rel);
            if let Some(parent) = backup_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Err(err) = rename_with_retry(&live_path, &backup_path) {
                // Restore already moved files and remove partial rollback slot before aborting.
                for prev in &backed_up {
                    let _ = rename_with_retry(&rollback_dir.join(prev), &install_dir.join(prev));
                }
                let _ = fs::remove_dir_all(&rollback_dir);
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err).with_context(|| {
                    format!(
                        "Failed to move {} into rollback slot (is another process locking it?)",
                        live_path.display()
                    )
                });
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
    };
    fs::write(
        rollback_dir.join(ROLLBACK_META_FILE),
        serde_json::to_vec_pretty(&meta)?,
    )?;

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
        restart_previous(install_dir);
        if restore_failures.is_empty() {
            return Err(
                err.context("Upgrade failed; automatically rolled back to previous version")
            );
        }
        return Err(err.context(format!(
            "Upgrade failed; automatic rollback encountered restore errors: {}",
            restore_failures.join("; ")
        )));
    }

    Ok(meta)
}

/// Core single-slot rollback restoration (used by `reach rollback`).
fn execute_rollback_transaction<FStop, FPost>(
    install_dir: &Path,
    mut stop_services: FStop,
    mut post_restore: FPost,
) -> Result<RollbackMetadata>
where
    FStop: FnMut() -> Result<()>,
    FPost: FnMut(&Path) -> Result<()>,
{
    ensure_dir_writable(install_dir)?;
    let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
    let meta_path = rollback_dir.join(ROLLBACK_META_FILE);
    ensure!(
        meta_path.is_file(),
        "No rollback slot found at {} (nothing to roll back)",
        meta_path.display()
    );
    let meta: RollbackMetadata = serde_json::from_slice(&fs::read(&meta_path)?)
        .with_context(|| format!("Invalid rollback metadata in {}", meta_path.display()))?;
    ensure!(
        !meta.files.is_empty(),
        "Rollback metadata lists no files to restore"
    );
    for rel in &meta.files {
        archive::sanitize_archive_rel_path(rel)?;
        ensure!(
            rollback_dir.join(rel).is_file(),
            "Rollback slot is missing backed-up file '{rel}'"
        );
    }

    stop_services()?;

    let failed_dir = install_dir.join(ROLLBACK_FAILED_DIR_NAME);
    if failed_dir.exists() {
        let _ = fs::remove_dir_all(&failed_dir);
    }
    fs::create_dir_all(&failed_dir)?;

    let mut moved_aside = Vec::new();
    for rel in meta.files.iter().chain(meta.added_files.iter()) {
        match move_aside_file(&install_dir.join(rel), &failed_dir, rel) {
            Ok(true) => moved_aside.push(rel.clone()),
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
    for rel in &meta.files {
        let src = rollback_dir.join(rel);
        let dst = install_dir.join(rel);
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
        restored.push(rel.clone());
    }
    let _ = fs::remove_dir_all(&rollback_dir);

    post_restore(install_dir)?;
    Ok(meta)
}

fn verify_and_restart_installed(
    install_dir: &Path,
    home: &ReachHome,
    config: Option<&Config>,
) -> Result<()> {
    let reach_bin = install_dir.join(archive::primary_bin_rel());
    let reach_ver = query_binary_version(&reach_bin)
        .with_context(|| format!("Installed {} failed `--version` check", reach_bin.display()))?;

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

    if let Some(cfg) = config {
        let up_out = hidden_cmd(&reach_bin)
            .arg("--home")
            .arg(home.root())
            .arg("up")
            .output()
            .with_context(|| format!("Failed to launch {} up", reach_bin.display()))?;
        ensure!(
            up_out.status.success(),
            "New reach binary failed `reach up`: {}",
            String::from_utf8_lossy(&up_out.stderr).trim()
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

pub(crate) fn cmd_upgrade(
    home: &ReachHome,
    config: Option<&Config>,
    opts: UpgradeOptions,
) -> Result<()> {
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .context("Cannot determine current executable install directory")?;
    ensure_dir_writable(&install_dir)?;

    let _download_guard: Option<tempfile::TempDir>;
    let (archive_path, target_ver) = if let Some(local_file) = opts.file {
        ensure!(
            local_file.is_file(),
            "Archive file not found: {}",
            local_file.display()
        );
        if let Some(expected_sha) = &opts.sha256 {
            archive::verify_file_sha256(&local_file, expected_sha)?;
        } else if let Some(parent) = local_file.parent() {
            let adjacent_sums = parent.join("SHA256SUMS.txt");
            if adjacent_sums.is_file() {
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
                archive::verify_file_sha256(&local_file, &expected)?;
            } else {
                eprintln!(
                    "Warning: upgrading from local archive {} without SHA-256 verification (pass --sha256 or place SHA256SUMS.txt beside it).",
                    local_file.display()
                );
            }
        }
        _download_guard = None;
        let label = opts.version.unwrap_or_else(|| "local-file".to_owned());
        (local_file, label)
    } else {
        let tmp = tempfile::Builder::new().prefix("reach-dl-").tempdir()?;
        let dl = archive::download_and_verify_github_release(
            &opts.repo,
            opts.version.as_deref(),
            tmp.path(),
        )?;
        let path = dl.archive_path;
        let tag = dl.tag;
        _download_guard = Some(tmp);
        (path, tag)
    };

    let no_restart = opts.no_restart;
    let meta = execute_upgrade_transaction(
        &install_dir,
        &archive_path,
        &target_ver,
        || {
            let _ = cmd_down(home, false);
            signal_tray_exit(home);
            Ok(())
        },
        |dir| {
            if no_restart {
                let reach_bin = dir.join(archive::primary_bin_rel());
                let _ = query_binary_version(&reach_bin).with_context(|| {
                    format!("Installed {} failed `--version` check", reach_bin.display())
                })?;
                return Ok(());
            }
            verify_and_restart_installed(dir, home, config)
        },
        |dir| {
            if !no_restart {
                let reach_bin = dir.join(archive::primary_bin_rel());
                let _ = hidden_cmd(&reach_bin)
                    .arg("--home")
                    .arg(home.root())
                    .arg("up")
                    .output();
            }
        },
    )?;

    println!(
        "Upgraded Reach ({} -> {}, {} file(s) backed up to {}).",
        meta.from_version,
        meta.to_version,
        meta.files.len(),
        install_dir.join(ROLLBACK_DIR_NAME).display()
    );
    Ok(())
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

    let meta = execute_rollback_transaction(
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
            verify_and_restart_installed(dir, home, config)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    fn build_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = fs::File::create(path).expect("create zip");
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).expect("start_file");
            writer.write_all(data).expect("write_all");
        }
        writer.finish().expect("finish zip");
    }

    #[test]
    fn zip_slip_and_absolute_paths_are_rejected() {
        assert!(archive::sanitize_archive_rel_path("../evil.exe").is_err());
        assert!(archive::sanitize_archive_rel_path("a/../../evil.exe").is_err());
        assert!(archive::sanitize_archive_rel_path("/etc/passwd").is_err());
        assert!(archive::sanitize_archive_rel_path("C:\\Windows\\evil.exe").is_err());
        assert!(archive::sanitize_archive_rel_path("x64\\OpenConsole.exe").is_ok());

        let tmp = tempfile::tempdir().expect("tempdir");
        let zip_path = tmp.path().join("slip.zip");
        build_test_zip(&zip_path, &[("../escape.txt", b"pwned")]);
        let stage = tmp.path().join("stage");
        fs::create_dir_all(&stage).expect("mkdir stage");
        let err =
            archive::extract_release_archive(&zip_path, &stage).expect_err("must reject zip-slip");
        assert!(err.to_string().contains("traversal"));
    }

    #[test]
    fn sha256sums_parser_and_fail_closed_verification() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let payload = tmp.path().join("reach-v4.0.0-windows-x86_64.zip");
        fs::write(&payload, b"hello reach v4").expect("write payload");
        let actual = archive::sha256_file_hex(&payload).expect("sha256");

        let sums_txt = format!(
            "# comment\n{actual}  reach-v4.0.0-windows-x86_64.zip\n\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *other.tar.gz\n"
        );
        let parsed = archive::parse_sha256sums(&sums_txt).expect("parse sha256sums");
        assert_eq!(
            archive::lookup_sha256_for_asset(&parsed, "reach-v4.0.0-windows-x86_64.zip").as_deref(),
            Some(actual.as_str())
        );
        assert_eq!(
            archive::lookup_sha256_for_asset(&parsed, "missing.zip"),
            None
        );

        archive::verify_file_sha256(&payload, &actual).expect("valid sha256");
        let bad = "0".repeat(64);
        assert!(archive::verify_file_sha256(&payload, &bad).is_err());
    }

    #[test]
    fn full_offline_upgrade_and_explicit_rollback_and_cleanup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let install_dir = tmp.path().join("install");
        fs::create_dir_all(install_dir.join("x64")).expect("mkdir install");

        let bin = archive::primary_bin_rel();
        let conn = archive::connect_bin_rel();
        fs::write(install_dir.join(bin), b"old-reach-v3").expect("old reach");
        fs::write(install_dir.join(conn), b"old-connect-v3").expect("old connect");
        fs::write(install_dir.join("stale.old"), b"leftover").expect("stale.old");

        let zip_path = tmp.path().join("release.zip");
        build_test_zip(
            &zip_path,
            &[
                (bin, b"new-reach-v4"),
                (conn, b"new-connect-v4"),
                ("x64/OpenConsole.exe", b"new-openconsole"),
            ],
        );

        let meta = execute_upgrade_transaction(
            &install_dir,
            &zip_path,
            "v4.0.0",
            || Ok(()),
            |dir| {
                assert_eq!(fs::read(dir.join(bin)).expect("read new"), b"new-reach-v4");
                Ok(())
            },
            |_| panic!("rollback should not run on success"),
        )
        .expect("upgrade transaction");

        assert_eq!(meta.to_version, "v4.0.0");
        assert!(meta.files.contains(&bin.to_owned()));
        assert!(meta.files.contains(&conn.to_owned()));
        assert!(meta.added_files.contains(&"x64/OpenConsole.exe".to_owned()));
        assert!(
            install_dir
                .join(ROLLBACK_DIR_NAME)
                .join(ROLLBACK_META_FILE)
                .is_file()
        );
        assert_eq!(
            fs::read(install_dir.join(bin)).expect("live"),
            b"new-reach-v4"
        );

        // Explicit rollback restores original binaries and removes newly added files.
        let rb = execute_rollback_transaction(&install_dir, || Ok(()), |_| Ok(()))
            .expect("explicit rollback");
        assert_eq!(rb.to_version, "v4.0.0");
        assert_eq!(
            fs::read(install_dir.join(bin)).expect("restored"),
            b"old-reach-v3"
        );
        assert_eq!(
            fs::read(install_dir.join(conn)).expect("restored conn"),
            b"old-connect-v3"
        );
        assert!(!install_dir.join("x64/OpenConsole.exe").exists());
        assert!(!install_dir.join(ROLLBACK_DIR_NAME).exists());
        assert!(install_dir.join(ROLLBACK_FAILED_DIR_NAME).is_dir());

        // Startup cleanup removes `.rollback-failed/` and `*.old` cleanly.
        cleanup_stale_upgrade_artifacts(&install_dir);
        assert!(!install_dir.join(ROLLBACK_FAILED_DIR_NAME).exists());
        assert!(!install_dir.join("stale.old").exists());
    }

    #[test]
    fn automatic_rollback_triggers_when_post_swap_verification_fails() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let install_dir = tmp.path().join("install");
        fs::create_dir_all(&install_dir).expect("mkdir");

        let bin = archive::primary_bin_rel();
        fs::write(install_dir.join(bin), b"good-v3").expect("write v3");

        let zip_path = tmp.path().join("broken.zip");
        build_test_zip(&zip_path, &[(bin, b"broken-v4")]);

        let mut restarted_prev = false;
        let err = execute_upgrade_transaction(
            &install_dir,
            &zip_path,
            "v4.0.0-bad",
            || Ok(()),
            |_| anyhow::bail!("simulated /health failure"),
            |_| {
                restarted_prev = true;
            },
        )
        .expect_err("must fail and roll back");

        assert!(err.to_string().contains("automatically rolled back"));
        assert!(restarted_prev);
        assert_eq!(
            fs::read(install_dir.join(bin)).expect("restored v3"),
            b"good-v3"
        );
    }

    #[test]
    fn sha256sums_rejects_conflicting_duplicate_entries() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let conflict = format!("{a}  reach.zip\n{b}  reach.zip\n");
        let err = archive::parse_sha256sums(&conflict).expect_err("must reject conflicting digest");
        assert!(err.to_string().to_ascii_lowercase().contains("conflicting"));

        let same = format!("{a}  reach.zip\n{a}  reach.zip\n");
        let parsed = archive::parse_sha256sums(&same).expect("identical duplicates allowed");
        assert_eq!(
            archive::lookup_sha256_for_asset(&parsed, "reach.zip").as_deref(),
            Some(a.as_str())
        );
    }

    #[test]
    fn github_repo_tag_and_download_url_validation() {
        assert!(archive::validate_github_repo("Teens-in-Times/reach-mcp").is_ok());
        assert!(archive::validate_github_repo("bad/repo/extra").is_err());
        assert!(archive::validate_github_repo("../evil/repo").is_err());
        assert!(archive::validate_github_repo("owner/repo?foo=bar").is_err());

        assert!(archive::validate_release_tag("v4.0.0-rc.1").is_ok());
        assert!(archive::validate_release_tag("v4.0.0/../evil").is_err());
        assert!(archive::validate_release_tag("").is_err());

        assert!(
            archive::validate_https_download_url(
                "https://github.com/owner/repo/releases/download/v4.0.0/reach.zip"
            )
            .is_ok()
        );
        assert!(
            archive::validate_https_download_url("http://github.com/owner/repo/reach.zip").is_err()
        );
        assert!(
            archive::validate_https_download_url(
                "https://github.com/owner/repo/reach.zip\n--output"
            )
            .is_err()
        );
    }

    fn make_tar_header(name: &str, typeflag: u8, size: usize) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        let copy_len = nb.len().min(100);
        h[..copy_len].copy_from_slice(&nb[..copy_len]);
        let size_oct = format!("{size:011o}");
        h[124..135].copy_from_slice(size_oct.as_bytes());
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let cksum = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(cksum.as_bytes());
        h
    }

    fn push_tar_entry(raw: &mut Vec<u8>, name: &str, typeflag: u8, data: &[u8]) {
        raw.extend_from_slice(&make_tar_header(name, typeflag, data.len()));
        raw.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            raw.resize(raw.len() + (512 - rem), 0);
        }
    }

    #[test]
    fn tar_gz_supports_pax_and_gnu_longname_and_rejects_fifo() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write as _;

        let tmp = tempfile::tempdir().expect("tempdir");
        let long_path = format!(
            "reach-v4.0.0/{}/bin/reach",
            "deep_nested_segment_0123456789".repeat(4)
        );
        let pax_record = format!("path={long_path}\n");
        let pax_len = pax_record.len() + format!("{}", pax_record.len() + 4).len() + 1;
        let pax_payload = format!("{pax_len} {pax_record}");
        assert_eq!(pax_payload.len(), pax_len);

        let mut tar_bytes = Vec::new();
        push_tar_entry(
            &mut tar_bytes,
            "PaxHeaders/entry",
            b'x',
            pax_payload.as_bytes(),
        );
        push_tar_entry(&mut tar_bytes, "truncated", b'0', b"pax-binary");
        let gnu_name = format!("{}/helper.txt\0", "gnu_long_dir_0123456789".repeat(5));
        push_tar_entry(&mut tar_bytes, "././@LongLink", b'L', gnu_name.as_bytes());
        push_tar_entry(&mut tar_bytes, "short", b'0', b"gnu-data");
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let tgz = tmp.path().join("long.tar.gz");
        let mut enc = GzEncoder::new(fs::File::create(&tgz).unwrap(), Compression::default());
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap();

        let out = tmp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        archive::extract_release_archive(&tgz, &out).expect("extract PAX/GNU longname tar.gz");
        assert_eq!(fs::read(out.join(&long_path)).unwrap(), b"pax-binary");
        assert_eq!(
            fs::read(out.join(gnu_name.trim_end_matches('\0'))).unwrap(),
            b"gnu-data"
        );

        // FIFO entry must be rejected fail-closed.
        let mut fifo_tar = Vec::new();
        push_tar_entry(&mut fifo_tar, "bad.fifo", b'6', &[]);
        fifo_tar.resize(fifo_tar.len() + 1024, 0);
        let fifo_tgz = tmp.path().join("fifo.tar.gz");
        let mut enc2 = GzEncoder::new(fs::File::create(&fifo_tgz).unwrap(), Compression::default());
        enc2.write_all(&fifo_tar).unwrap();
        enc2.finish().unwrap();
        let err = archive::extract_release_archive(&fifo_tgz, &out).expect_err("must reject FIFO");
        assert!(err.to_string().contains("special device/FIFO"));
    }

    #[test]
    fn move_aside_file_propagates_error_without_deleting_src() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("reach");
        fs::write(&src, b"live-binary").expect("write live binary");

        let aside_root = tmp.path().join("aside");
        let blocking_dir = aside_root.join("reach");
        fs::create_dir_all(blocking_dir.join("nested")).expect("create non-empty blocking dir");

        let err = move_aside_file(&src, &aside_root, "reach")
            .expect_err("rename over non-empty directory must fail");
        assert!(err.to_string().contains("Failed to move"));
        assert_eq!(
            fs::read(&src).expect("src must still exist"),
            b"live-binary",
            "move_aside_file must never delete src on rename failure"
        );
    }
}
