//! Atomic upgrade/rollback swap transactions and `reach upgrade` / `reach rollback` entry points.

use super::{
    ROLLBACK_DIR_NAME, ROLLBACK_FAILED_DIR_NAME, ROLLBACK_META_FILE, RollbackMetadata,
    STAGING_DIR_NAME, UpgradeOptions, archive,
    helpers::{
        ensure_dir_writable, hidden_cmd, mark_executable_if_binary, move_aside_file, now_unix_secs,
        query_binary_version, rename_with_retry, verify_and_restart_installed,
    },
};
use crate::cli::{lifecycle::cmd_down, tray::signal_tray_exit};
use anyhow::{Context, Result, ensure};
use reach_core::{Config, ReachHome};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Core atomic swap transaction (staging -> single-slot `.rollback/` -> swap -> verify -> auto-rollback).
pub(super) fn execute_upgrade_transaction<FStop, FVerify, FRestartPrev>(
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
    let meta_bytes = serde_json::to_vec_pretty(&meta)?;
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
        return Err(err).context("Failed to write rollback metadata atomically");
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
pub(super) fn execute_rollback_transaction<FStop, FPost>(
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
    let mut safe_files = Vec::with_capacity(meta.files.len());
    for rel in &meta.files {
        let clean = archive::sanitize_archive_rel_path(rel)?;
        ensure!(
            rollback_dir.join(&clean).is_file(),
            "Rollback slot is missing backed-up file '{rel}'"
        );
        safe_files.push(clean);
    }
    let mut safe_added = Vec::with_capacity(meta.added_files.len());
    for rel in &meta.added_files {
        safe_added.push(archive::sanitize_archive_rel_path(rel)?);
    }

    stop_services()?;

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
    let _ = fs::remove_dir_all(&rollback_dir);

    post_restore(install_dir)?;
    Ok(meta)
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
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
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
        let expected_sha = if let Some(sha) = opts.sha256 {
            Some(sha)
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
                Some(expected)
            } else {
                None
            }
        } else {
            None
        };

        let tmp = tempfile::Builder::new().prefix("reach-local-").tempdir()?;
        let safe_name = staged_archive_file_name(&local_file);
        let staged_archive = tmp.path().join(safe_name);
        let actual_sha = copy_and_hash_to_staging(&local_file, &staged_archive)?;

        if let Some(expected_raw) = expected_sha {
            let expected = expected_raw.trim().to_ascii_lowercase();
            ensure!(
                expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid expected SHA-256 digest: '{expected_raw}'"
            );
            ensure!(
                actual_sha == expected,
                "SHA-256 mismatch for {}: expected {expected}, got {actual_sha}",
                local_file.display()
            );
        } else {
            eprintln!(
                "Warning: upgrading from local archive {} without SHA-256 verification (pass --sha256 or place SHA256SUMS.txt beside it).",
                local_file.display()
            );
        }

        _download_guard = Some(tmp);
        let label = opts.version.unwrap_or_else(|| "local-file".to_owned());
        (staged_archive, label)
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

    let config_path = config
        .map(|c| c.config_file.as_path())
        .filter(|p| !p.as_os_str().is_empty());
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
            verify_and_restart_installed(dir, home, config, config_path)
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
                let _ = up_cmd.arg("up").output();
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

fn write_rollback_meta_atomic(rollback_dir: &Path, bytes: &[u8]) -> Result<()> {
    let target = rollback_dir.join(ROLLBACK_META_FILE);
    let mut tmp = tempfile::NamedTempFile::new_in(rollback_dir)
        .with_context(|| format!("Failed to create temp file in {}", rollback_dir.display()))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    let tmp_path = tmp.into_temp_path();
    rename_with_retry(&tmp_path, &target)
        .with_context(|| format!("Failed to rename temp file to {}", target.display()))?;
    // Prevent TempPath drop from removing the already-renamed path.
    let _ = tmp_path.keep();
    #[cfg(unix)]
    if let Ok(d) = File::open(rollback_dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_archive_file_name_preserves_archive_extension_on_fallback() {
        assert_eq!(
            staged_archive_file_name(Path::new("reach-v1.2.3-windows-x86_64.tar.gz")),
            PathBuf::from("reach-v1.2.3-windows-x86_64.tar.gz")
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
