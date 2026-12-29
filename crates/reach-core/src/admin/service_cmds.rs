//! Detached subprocess command builders and two-phase staging/rollback helpers for Admin
//! service endpoints (`/api/service/{restart,upgrade,rollback,upgrade/status}`).

use super::{ApiError, fail};
use crate::{
    auth::ensure_private_dir,
    config::ReachHome,
    ops::{
        connect_bridge::{format_cmd_detail, hidden_cmd, run_cmd_with_timeout},
        upgrade_status::{
            STAGED_MANIFEST_SCHEMA_VERSION, StagedUpgradeManifest, is_regular_non_symlink,
            sanitize_error_summary, validate_sha256_hex,
        },
    },
    util::now_secs,
};
use anyhow::{Context, Result};
use axum::http::StatusCode;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const STAGE_UPGRADE_TIMEOUT: Duration = Duration::from_secs(180);
const STAGE_CMD_MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedUpgradeRequest {
    pub(crate) version: Option<String>,
    pub(crate) repo: String,
    pub(crate) file: Option<PathBuf>,
    pub(crate) sha256: Option<String>,
    pub(crate) core_only: bool,
    pub(crate) no_restart: bool,
}

pub(super) fn current_install_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

fn apply_home_or_config_args(cmd: &mut Command, home_dir: &Path, config_file: &Path) {
    let default_cfg = ReachHome::new(home_dir.to_path_buf()).config_file();
    if !config_file.as_os_str().is_empty() && config_file != default_cfg {
        cmd.arg("--config").arg(config_file);
    } else {
        cmd.arg("--home").arg(home_dir);
    }
}

fn configure_detached_process(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Windows (Win32 Error 87).
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
}

pub(super) fn build_restart_command(exe: &Path, home_dir: &Path, config_file: &Path) -> Command {
    let mut cmd = Command::new(exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("restart");
    configure_detached_process(&mut cmd);
    cmd
}

pub(super) fn build_stage_upgrade_command(
    exe: &Path,
    home_dir: &Path,
    config_file: &Path,
    req: &ValidatedUpgradeRequest,
) -> Command {
    let mut cmd = hidden_cmd(exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("upgrade")
        .arg("--stage-only")
        .arg("--require-sha256");
    if req.core_only {
        cmd.arg("--core-only");
    }
    if let Some(ref version) = req.version {
        cmd.arg("--version").arg(version);
    }
    if let Some(ref file) = req.file {
        cmd.arg("--file").arg(file);
    } else {
        cmd.arg("--repo").arg(&req.repo);
    }
    if let Some(ref sha256) = req.sha256 {
        cmd.arg("--sha256").arg(sha256);
    }
    cmd
}

pub(super) fn build_detached_upgrade_command(
    manifest: &StagedUpgradeManifest,
    home_dir: &Path,
    config_file: &Path,
    no_restart: bool,
) -> Command {
    let mut cmd = Command::new(&manifest.runner_exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("upgrade")
        .arg("--file")
        .arg(&manifest.staged_archive)
        .arg("--sha256")
        .arg(&manifest.sha256)
        .arg("--version")
        .arg(&manifest.target_version)
        .arg("--install-dir")
        .arg(&manifest.install_dir)
        .arg("--require-sha256")
        .arg("--cleanup-staged-archive");
    if manifest.core_only {
        cmd.arg("--core-only");
    }
    if no_restart {
        cmd.arg("--no-restart");
    }
    configure_detached_process(&mut cmd);
    cmd
}

pub(super) fn build_detached_rollback_command(
    runner_exe: &Path,
    install_dir: &Path,
    home_dir: &Path,
    config_file: &Path,
    core_only: bool,
    no_restart: bool,
) -> Command {
    let mut cmd = Command::new(runner_exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("rollback").arg("--install-dir").arg(install_dir);
    if core_only {
        cmd.arg("--core-only");
    }
    if no_restart {
        cmd.arg("--no-restart");
    }
    configure_detached_process(&mut cmd);
    cmd
}

pub(super) fn spawn_detached_restart(home_dir: PathBuf, config_file: PathBuf) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Admin restart failed: cannot locate current executable");
        return false;
    };
    let mut cmd = build_restart_command(&exe, &home_dir, &config_file);
    if let Err(err) = cmd.spawn() {
        eprintln!("Admin restart spawn failed: {err}");
        return false;
    }
    true
}

#[derive(Debug)]
pub(super) enum StagePhaseError {
    BadRequest(String),
    BadGateway(String),
    Internal(String),
}

impl StagePhaseError {
    pub(super) fn into_api_error(self) -> ApiError {
        match self {
            Self::BadRequest(msg) => fail(StatusCode::BAD_REQUEST, &msg),
            Self::BadGateway(msg) => fail(StatusCode::BAD_GATEWAY, &msg),
            Self::Internal(msg) => fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
        }
    }
}

fn is_strictly_contained_regular_file(root: &Path, candidate: &Path) -> bool {
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if !is_regular_non_symlink(candidate) {
        return false;
    }
    let Ok(canon_root) = fs::canonicalize(root) else {
        return false;
    };
    let Ok(canon_cand) = fs::canonicalize(candidate) else {
        return false;
    };
    canon_cand.starts_with(&canon_root)
}

fn classify_stage_exit_error(detail: &str, is_remote: bool) -> StagePhaseError {
    let lower = detail.to_ascii_lowercase();
    let msg = sanitize_error_summary(&anyhow::anyhow!("Upgrade staging failed: {detail}"));
    if is_remote
        && (lower.contains("github releases api")
            || lower.contains("download failed")
            || lower.contains("failed to execute curl")
            || lower.contains("timed out"))
    {
        StagePhaseError::BadGateway(msg)
    } else if lower.contains("is not writable")
        || lower.contains("cannot determine current executable")
        || lower.contains("failed to stage detached upgrade runner")
        || lower.contains("failed to create private state dir")
    {
        StagePhaseError::Internal(msg)
    } else {
        StagePhaseError::BadRequest(msg)
    }
}

pub(super) fn run_stage_upgrade_phase1(
    home_dir: &Path,
    config_file: &Path,
    req: &ValidatedUpgradeRequest,
) -> std::result::Result<StagedUpgradeManifest, StagePhaseError> {
    let exe = std::env::current_exe()
        .context("Cannot locate current executable")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let expected_install_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .context("Cannot determine current executable install directory")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let cmd = build_stage_upgrade_command(&exe, home_dir, config_file, req);
    let out = run_cmd_with_timeout(cmd, STAGE_UPGRADE_TIMEOUT, STAGE_CMD_MAX_OUTPUT_BYTES)
        .map_err(|e| {
            let summary = sanitize_error_summary(&e);
            if summary.to_ascii_lowercase().contains("timed out") {
                StagePhaseError::BadGateway(summary)
            } else {
                StagePhaseError::Internal(summary)
            }
        })?;
    if !out.status.success() {
        let detail = format_cmd_detail(&out.stdout, &out.stderr);
        return Err(classify_stage_exit_error(&detail, req.file.is_none()));
    }
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let manifest_line = stdout_text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .context("Upgrade staging returned empty manifest")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let manifest: StagedUpgradeManifest = serde_json::from_str(manifest_line.trim())
        .context("Failed to parse staged upgrade manifest")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;

    // Defense-in-depth validation of staged artifacts before handing off to detached Phase 2.
    let home = ReachHome::new(home_dir.to_path_buf());
    let staging_root = home.upgrade_staging_dir();
    if manifest.schema_version != STAGED_MANIFEST_SCHEMA_VERSION {
        return Err(StagePhaseError::Internal(format!(
            "Unsupported staged upgrade manifest schema version {}",
            manifest.schema_version
        )));
    }
    validate_sha256_hex(&manifest.sha256)
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    if !is_strictly_contained_regular_file(&staging_root, &manifest.staged_archive) {
        return Err(StagePhaseError::Internal(
            "Staged archive path failed canonical staging containment check".to_owned(),
        ));
    }
    if !is_strictly_contained_regular_file(&staging_root, &manifest.runner_exe) {
        return Err(StagePhaseError::Internal(
            "Staged runner path failed canonical staging containment check".to_owned(),
        ));
    }
    let canon_manifest_dir = fs::canonicalize(&manifest.install_dir)
        .map_err(|e| StagePhaseError::Internal(format!("Invalid staged install dir: {e}")))?;
    let canon_expected_dir = fs::canonicalize(&expected_install_dir)
        .map_err(|e| StagePhaseError::Internal(format!("Invalid active install dir: {e}")))?;
    if canon_manifest_dir != canon_expected_dir {
        return Err(StagePhaseError::Internal(
            "Staged install directory does not match active executable directory".to_owned(),
        ));
    }
    Ok(manifest)
}

pub(super) fn stage_rollback_runner(home: &ReachHome) -> Result<(PathBuf, PathBuf)> {
    let exe = std::env::current_exe().context("Cannot locate current executable")?;
    let install_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .context("Cannot determine current executable install directory")?;
    let staging_dir = home.upgrade_staging_dir();
    ensure_private_dir(&staging_dir).with_context(|| {
        format!(
            "Failed to create private staging dir {}",
            staging_dir.display()
        )
    })?;
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let runner = staging_dir.join(format!(
        "runner-rb-{}-{}{ext}",
        now_secs(),
        std::process::id()
    ));
    fs::copy(&exe, &runner).with_context(|| {
        format!(
            "Failed to stage detached rollback runner to {}",
            runner.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700))
            .context("Failed to mark staged rollback runner executable")?;
    }
    Ok((install_dir, runner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::upgrade_status::DEFAULT_UPGRADE_REPO;

    #[test]
    fn build_restart_command_propagates_non_default_config_path() {
        let exe = Path::new("/usr/local/bin/reach");
        let home = Path::new("/tmp/reach-home");
        let custom_cfg = Path::new("/tmp/reach-home/alt.json");
        let cmd = build_restart_command(exe, home, custom_cfg);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec!["--config", "/tmp/reach-home/alt.json", "restart"]
        );

        let default_cfg = home.join("config.json");
        let cmd2 = build_restart_command(exe, home, &default_cfg);
        let args2: Vec<String> = cmd2
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args2, vec!["--home", "/tmp/reach-home", "restart"]);
    }

    #[test]
    fn build_upgrade_and_rollback_commands_propagate_flags_and_install_dir() {
        let home = Path::new("/tmp/reach-home");
        let default_cfg = home.join("config.json");
        let sha = "a".repeat(64);
        let req = ValidatedUpgradeRequest {
            version: Some("v0.4.7".to_owned()),
            repo: DEFAULT_UPGRADE_REPO.to_owned(),
            file: None,
            sha256: Some(sha.clone()),
            core_only: true,
            no_restart: false,
        };
        let stage_cmd =
            build_stage_upgrade_command(Path::new("/bin/reach"), home, &default_cfg, &req);
        let stage_args: Vec<String> = stage_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            stage_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "upgrade",
                "--stage-only",
                "--require-sha256",
                "--core-only",
                "--version",
                "v0.4.7",
                "--repo",
                DEFAULT_UPGRADE_REPO,
                "--sha256",
                &sha,
            ]
        );

        let manifest = StagedUpgradeManifest {
            schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
            staged_archive: PathBuf::from("/tmp/reach-home/state/upgrade-staging/pkg.tar.gz"),
            sha256: sha.clone(),
            from_version: "0.4.6".to_owned(),
            target_version: "v0.4.7".to_owned(),
            install_dir: PathBuf::from("/opt/reach"),
            runner_exe: PathBuf::from("/tmp/reach-home/state/upgrade-staging/runner"),
            core_only: true,
            source: "github:Teens-in-Times/reach-mcp@v0.4.7".to_owned(),
        };
        let det_cmd = build_detached_upgrade_command(&manifest, home, &default_cfg, true);
        let det_args: Vec<String> = det_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            det_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "upgrade",
                "--file",
                "/tmp/reach-home/state/upgrade-staging/pkg.tar.gz",
                "--sha256",
                &sha,
                "--version",
                "v0.4.7",
                "--install-dir",
                "/opt/reach",
                "--require-sha256",
                "--cleanup-staged-archive",
                "--core-only",
                "--no-restart",
            ]
        );

        let rb_cmd = build_detached_rollback_command(
            Path::new("/tmp/runner"),
            Path::new("/opt/reach"),
            home,
            &default_cfg,
            true,
            false,
        );
        let rb_args: Vec<String> = rb_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rb_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "rollback",
                "--install-dir",
                "/opt/reach",
                "--core-only",
            ]
        );
    }

    #[test]
    fn staging_containment_rejects_parent_dir_and_outside_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("staging");
        fs::create_dir_all(&root).expect("mkdir staging");
        let inside = root.join("archive.zip");
        let outside = tmp.path().join("outside.zip");
        fs::write(&inside, b"ok").expect("write inside");
        fs::write(&outside, b"bad").expect("write outside");

        assert!(is_strictly_contained_regular_file(&root, &inside));
        assert!(!is_strictly_contained_regular_file(&root, &outside));
        let traversal = root.join("..").join("outside.zip");
        assert!(!is_strictly_contained_regular_file(&root, &traversal));
    }

    #[test]
    fn classify_stage_exit_error_distinguishes_upstream_bad_input_and_internal() {
        assert!(matches!(
            classify_stage_exit_error("GitHub Releases API query failed: 503", true),
            StagePhaseError::BadGateway(_)
        ));
        assert!(matches!(
            classify_stage_exit_error("SHA-256 mismatch for archive.zip", false),
            StagePhaseError::BadRequest(_)
        ));
        assert!(matches!(
            classify_stage_exit_error("Install directory /opt/reach is not writable", true),
            StagePhaseError::Internal(_)
        ));
    }
}
