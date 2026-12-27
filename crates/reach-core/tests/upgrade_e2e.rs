//! End-to-end two-phase `--core-only` upgrade & rollback integration tests using the real `reach` binary.

use reach_core::{
    ReachHome,
    ops::upgrade_status::{
        STAGED_MANIFEST_SCHEMA_VERSION, StagedUpgradeManifest, UpgradeOperation, UpgradePhase,
        read_rollback_slot_summary, read_upgrade_status,
    },
};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path, process::Command};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn reach_bin_name() -> &'static str {
    if cfg!(windows) { "reach.exe" } else { "reach" }
}

fn connect_bin_name() -> &'static str {
    if cfg!(windows) {
        "reach-connect.exe"
    } else {
        "reach-connect"
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_zip(path: &Path, entries: &[(&str, &[u8])]) -> String {
    let file = fs::File::create(path).expect("create test zip");
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, data) in entries {
        writer.start_file(*name, opts).expect("start zip entry");
        writer.write_all(data).expect("write zip entry");
    }
    writer.finish().expect("finish zip");
    let bytes = fs::read(path).expect("read zip bytes");
    sha256_hex(&bytes)
}

/// Build a compact executable payload for the test archive so unstripped Linux debug binaries
/// (which include full DWARF + V8 symbols and exceed the archive entry size cap) never trip
/// the release-archive budget while still executing real `--version` preflight/post-swap checks.
#[cfg(unix)]
fn test_payload_binaries(_reach_exe: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        b"#!/bin/sh\necho \"reach 0.4.6\"\n".to_vec(),
        b"#!/bin/sh\necho \"reach 9.9.9\"\n".to_vec(),
    )
}

#[cfg(not(unix))]
fn test_payload_binaries(reach_exe: &Path) -> (Vec<u8>, Vec<u8>) {
    let bytes = fs::read(reach_exe).expect("read compiled reach binary");
    (bytes.clone(), bytes)
}

#[test]
fn two_phase_core_only_stage_upgrade_and_inherited_rollback_e2e() {
    let reach_exe = Path::new(env!("CARGO_BIN_EXE_reach"));
    let (old_reach_bytes, new_reach_bytes) = test_payload_binaries(reach_exe);

    let tmp = tempfile::tempdir().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&home_dir).expect("mkdir home");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let home = ReachHome::new(home_dir.clone());

    let bin_name = reach_bin_name();
    let conn_name = connect_bin_name();
    fs::write(install_dir.join(bin_name), &old_reach_bytes).expect("seed installed reach");
    fs::write(install_dir.join(conn_name), b"live-connect-untouched")
        .expect("seed installed reach-connect");

    let zip_path = tmp.path().join("reach-v9.9.9-test.zip");
    let zip_sha = build_zip(
        &zip_path,
        &[
            (bin_name, &new_reach_bytes),
            (conn_name, b"must-not-replace-connect"),
        ],
    );

    // 0. `--stage-only --require-sha256` fails closed when checksum is absent and records Failed status.
    let fail_out = Command::new(reach_exe)
        .args(["--home"])
        .arg(&home_dir)
        .args([
            "upgrade",
            "--stage-only",
            "--require-sha256",
            "--core-only",
            "--file",
        ])
        .arg(&zip_path)
        .arg("--install-dir")
        .arg(&install_dir)
        .output()
        .expect("run unverified stage-only");
    assert!(
        !fail_out.status.success(),
        "stage-only with --require-sha256 must fail without checksum"
    );
    let failed_status = read_upgrade_status(&home).expect("failed status persisted");
    assert_eq!(failed_status.operation, UpgradeOperation::Upgrade);
    assert_eq!(failed_status.phase, UpgradePhase::Failed);
    assert!(failed_status.error.is_some());

    // 1. Phase 1 (`--stage-only`): verifies SHA-256, runs preflight `--version`, stages runner & archive.
    let stage_out = Command::new(reach_exe)
        .arg("--home")
        .arg(&home_dir)
        .args([
            "upgrade",
            "--stage-only",
            "--require-sha256",
            "--core-only",
            "--version",
            "v9.9.9",
            "--file",
        ])
        .arg(&zip_path)
        .arg("--sha256")
        .arg(&zip_sha)
        .arg("--install-dir")
        .arg(&install_dir)
        .output()
        .expect("run stage-only");
    assert!(
        stage_out.status.success(),
        "stage-only failed: stderr={}",
        String::from_utf8_lossy(&stage_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&stage_out.stdout);
    let manifest: StagedUpgradeManifest =
        serde_json::from_str(stdout.trim()).expect("parse StagedUpgradeManifest");
    assert_eq!(manifest.schema_version, STAGED_MANIFEST_SCHEMA_VERSION);
    assert_eq!(manifest.sha256, zip_sha);
    assert_eq!(manifest.target_version, "v9.9.9");
    assert!(manifest.core_only);
    assert!(
        manifest
            .staged_archive
            .starts_with(home.upgrade_staging_dir())
    );
    assert!(manifest.runner_exe.starts_with(home.upgrade_staging_dir()));
    assert!(manifest.staged_archive.is_file());
    assert!(manifest.runner_exe.is_file());

    let prep_status = read_upgrade_status(&home).expect("preparing status persisted");
    assert_eq!(prep_status.phase, UpgradePhase::Preparing);
    assert_eq!(prep_status.to_version.as_deref(), Some("v9.9.9"));

    // 2. Phase 2: invoke the staged runner binary directly (zero handles in install_dir).
    let apply_out = Command::new(&manifest.runner_exe)
        .arg("--home")
        .arg(&home_dir)
        .args(["upgrade", "--file"])
        .arg(&manifest.staged_archive)
        .arg("--sha256")
        .arg(&manifest.sha256)
        .arg("--version")
        .arg(&manifest.target_version)
        .arg("--install-dir")
        .arg(&manifest.install_dir)
        .args([
            "--require-sha256",
            "--cleanup-staged-archive",
            "--core-only",
            "--no-restart",
        ])
        .output()
        .expect("run staged runner upgrade");
    assert!(
        apply_out.status.success(),
        "phase 2 upgrade failed: stderr={}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    assert!(
        !manifest.staged_archive.exists(),
        "staged archive should be removed after Phase 2 completes"
    );
    assert_eq!(
        fs::read(install_dir.join(conn_name)).expect("read live connect"),
        b"live-connect-untouched",
        "core-only upgrade must leave reach-connect untouched"
    );

    let slot = read_rollback_slot_summary(&install_dir).expect("rollback slot written");
    assert!(slot.core_only);
    assert_eq!(slot.to_version, "v9.9.9");
    assert_eq!(slot.file_count, 1);

    let ok_status = read_upgrade_status(&home).expect("succeeded status persisted");
    assert_eq!(ok_status.operation, UpgradeOperation::Upgrade);
    assert_eq!(ok_status.phase, UpgradePhase::Succeeded);
    assert!(ok_status.core_only);
    assert!(ok_status.finished_at_unix.is_some());
    assert_eq!(ok_status.files_backed_up, 1);

    // 3. Rollback WITHOUT explicit `--core-only` inherits `slot.core_only == true` and keeps connect untouched.
    let rb_out = Command::new(&manifest.runner_exe)
        .arg("--home")
        .arg(&home_dir)
        .arg("rollback")
        .arg("--install-dir")
        .arg(&install_dir)
        .arg("--no-restart")
        .output()
        .expect("run rollback");
    assert!(
        rb_out.status.success(),
        "rollback failed: stderr={}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    assert_eq!(
        fs::read(install_dir.join(conn_name)).expect("connect after rollback"),
        b"live-connect-untouched"
    );
    assert!(
        read_rollback_slot_summary(&install_dir).is_none(),
        "rollback slot should be consumed"
    );
    let rb_status = read_upgrade_status(&home).expect("rollback status persisted");
    assert_eq!(rb_status.operation, UpgradeOperation::Rollback);
    assert_eq!(rb_status.phase, UpgradePhase::Succeeded);
    assert!(rb_status.core_only);
}
