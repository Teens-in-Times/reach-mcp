//! Unit tests for upgrade archive safety, SHA-256 verification, and atomic rollback transactions.

use super::{
    ROLLBACK_DIR_NAME, ROLLBACK_FAILED_DIR_NAME, ROLLBACK_META_FILE, archive,
    cleanup_stale_upgrade_artifacts,
    helpers::move_aside_file,
    transaction::{execute_rollback_transaction, execute_upgrade_transaction},
};
use std::{fs, io::Write, path::Path};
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
        false,
        || Ok(()),
        |dir| {
            assert_eq!(fs::read(dir.join(bin)).expect("read new"), b"new-reach-v4");
            Ok(())
        },
        |_| panic!("rollback should not run on success"),
    )
    .map_err(|e| e.into_anyhow())
    .expect("upgrade transaction");

    assert_eq!(meta.to_version, "v4.0.0");
    assert!(!meta.core_only);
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
    let rb = execute_rollback_transaction(
        &install_dir,
        false,
        |core_only| {
            assert!(!core_only);
            Ok(())
        },
        |_, core_only, _| {
            assert!(!core_only);
            Ok(())
        },
    )
    .expect("explicit rollback");
    assert_eq!(rb.meta.to_version, "v4.0.0");
    assert!(!rb.effective_core_only);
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
    let tx_err = execute_upgrade_transaction(
        &install_dir,
        &zip_path,
        "v4.0.0-bad",
        false,
        || Ok(()),
        |_| anyhow::bail!("simulated /health failure"),
        |_| {
            restarted_prev = true;
        },
    )
    .expect_err("must fail and roll back");
    assert!(matches!(
        tx_err,
        super::transaction::UpgradeTxError::RolledBack(_)
    ));
    let err = tx_err.into_anyhow();

    assert!(err.to_string().contains("automatically rolled back"));
    assert!(restarted_prev);
    assert_eq!(
        fs::read(install_dir.join(bin)).expect("restored v3"),
        b"good-v3"
    );
    assert!(
        !install_dir.join(ROLLBACK_DIR_NAME).exists(),
        "clean automatic rollback must remove .rollback/ so no ghost rollback slot remains"
    );
    assert!(
        reach_core::ops::upgrade_status::read_rollback_slot_summary(&install_dir).is_none(),
        "rollback summary must be None after automatic rollback"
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
        archive::validate_https_download_url("https://github.com/owner/repo/reach.zip\n--output")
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
    h[257..265].copy_from_slice(b"ustar\x0000");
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

#[test]
fn core_only_upgrade_and_rollback_preserve_reach_connect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(install_dir.join("x64")).expect("mkdir install");

    let bin = archive::primary_bin_rel();
    let conn = archive::connect_bin_rel();
    fs::write(install_dir.join(bin), b"old-reach-v46").expect("old reach");
    fs::write(install_dir.join(conn), b"live-connect-v46").expect("old connect");

    let zip_path = tmp.path().join("release.zip");
    build_test_zip(
        &zip_path,
        &[
            (bin, b"new-reach-v47"),
            (conn, b"new-connect-v47"),
            ("x64/OpenConsole.exe", b"new-openconsole"),
        ],
    );

    let meta = execute_upgrade_transaction(
        &install_dir,
        &zip_path,
        "v0.4.7",
        true,
        || Ok(()),
        |dir| {
            assert_eq!(
                fs::read(dir.join(bin)).expect("new reach"),
                b"new-reach-v47"
            );
            assert_eq!(
                fs::read(dir.join(conn)).expect("connect untouched"),
                b"live-connect-v46"
            );
            Ok(())
        },
        |_| panic!("rollback should not run on success"),
    )
    .map_err(|e| e.into_anyhow())
    .expect("core-only upgrade");

    assert!(meta.core_only);
    assert!(meta.files.contains(&bin.to_owned()));
    assert!(!meta.files.contains(&conn.to_owned()));
    assert!(!install_dir.join(ROLLBACK_DIR_NAME).join(conn).exists());
    assert_eq!(
        fs::read(install_dir.join(conn)).expect("connect still live"),
        b"live-connect-v46"
    );

    // Even without passing --core-only explicitly, rollback inherits meta.core_only == true.
    let mut stop_saw_core_only = false;
    let mut post_saw_core_only = false;
    let rb = execute_rollback_transaction(
        &install_dir,
        false,
        |core_only| {
            stop_saw_core_only = core_only;
            Ok(())
        },
        |_, core_only, _| {
            post_saw_core_only = core_only;
            Ok(())
        },
    )
    .expect("core-only rollback");

    assert!(rb.effective_core_only);
    assert!(stop_saw_core_only);
    assert!(post_saw_core_only);
    assert_eq!(
        fs::read(install_dir.join(bin)).expect("restored reach"),
        b"old-reach-v46"
    );
    assert_eq!(
        fs::read(install_dir.join(conn)).expect("connect untouched after rollback"),
        b"live-connect-v46"
    );
    assert!(!install_dir.join("x64/OpenConsole.exe").exists());
}

#[test]
fn core_only_rollback_on_full_backup_preserves_connect_and_auto_rollback_preserves_connect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&install_dir).expect("mkdir install");

    let bin = archive::primary_bin_rel();
    let conn = archive::connect_bin_rel();
    fs::write(install_dir.join(bin), b"reach-v1").expect("reach v1");
    fs::write(install_dir.join(conn), b"connect-v1").expect("connect v1");

    // 1. Full upgrade writes both reach and reach-connect to .rollback/.
    let full_zip = tmp.path().join("full.zip");
    build_test_zip(&full_zip, &[(bin, b"reach-v2"), (conn, b"connect-v2")]);
    execute_upgrade_transaction(
        &install_dir,
        &full_zip,
        "v2",
        false,
        || Ok(()),
        |_| Ok(()),
        |_| panic!("unexpected rollback"),
    )
    .map_err(|e| e.into_anyhow())
    .expect("full upgrade");

    // 2. Explicit --core-only rollback restores only reach, leaving connect-v2 untouched.
    let rb = execute_rollback_transaction(
        &install_dir,
        true,
        |core_only| {
            assert!(core_only);
            Ok(())
        },
        |_, core_only, _| {
            assert!(core_only);
            Ok(())
        },
    )
    .expect("core-only rollback on full backup");
    assert!(rb.effective_core_only);
    assert_eq!(
        fs::read(install_dir.join(bin)).expect("reach v1"),
        b"reach-v1"
    );
    assert_eq!(
        fs::read(install_dir.join(conn)).expect("connect stays v2"),
        b"connect-v2"
    );

    // 3. Failing core-only upgrade auto-rolls back reach while keeping connect-v2 untouched.
    let bad_zip = tmp.path().join("bad.zip");
    build_test_zip(&bad_zip, &[(bin, b"reach-v3-bad"), (conn, b"connect-v3")]);
    let tx_err = execute_upgrade_transaction(
        &install_dir,
        &bad_zip,
        "v3-bad",
        true,
        || Ok(()),
        |_| anyhow::bail!("health probe failed"),
        |_| {},
    )
    .expect_err("must fail and auto-rollback");
    assert!(matches!(
        tx_err,
        super::transaction::UpgradeTxError::RolledBack(_)
    ));
    assert_eq!(
        fs::read(install_dir.join(bin)).expect("reach restored v1"),
        b"reach-v1"
    );
    assert_eq!(
        fs::read(install_dir.join(conn)).expect("connect untouched v2"),
        b"connect-v2"
    );
    assert!(
        !install_dir.join(ROLLBACK_DIR_NAME).exists(),
        "clean core-only automatic rollback must remove .rollback/"
    );
}

#[test]
fn rollback_incomplete_never_restarts_previous_daemon() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&install_dir).expect("mkdir install");

    let bin = archive::primary_bin_rel();
    let conn = archive::connect_bin_rel();
    fs::write(install_dir.join(bin), b"good-reach-v1").expect("reach v1");
    fs::write(install_dir.join(conn), b"good-connect-v1").expect("connect v1");

    let zip_path = tmp.path().join("bad-v2.zip");
    build_test_zip(
        &zip_path,
        &[(bin, b"bad-reach-v2"), (conn, b"bad-connect-v2")],
    );

    let mut restart_previous_called = false;
    let tx_err = execute_upgrade_transaction(
        &install_dir,
        &zip_path,
        "v2.0.0-broken",
        false,
        || Ok(()),
        |dir| {
            // Inject single-file rollback fault: corrupt the backed-up `reach-connect` inside
            // `.rollback/` by removing it so restoring `backed_up` fails on that file.
            let backed_conn = dir.join(ROLLBACK_DIR_NAME).join(conn);
            fs::remove_file(&backed_conn).expect("inject missing backup fault");
            anyhow::bail!("simulated post-swap health check failure")
        },
        |_| {
            restart_previous_called = true;
        },
    )
    .expect_err("must fail with RollbackIncomplete");

    assert!(
        matches!(
            tx_err,
            super::transaction::UpgradeTxError::RollbackIncomplete(_)
        ),
        "expected RollbackIncomplete, got {tx_err:?}"
    );
    assert!(
        !restart_previous_called,
        "restart_previous MUST NEVER be called when restore_failures is non-empty!"
    );
}

#[cfg(unix)]
#[test]
fn preswap_refuses_symlinked_live_binary_without_following_link() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let outside = tmp.path().join("outside-target");
    fs::write(&outside, b"protected-outside-binary").expect("write outside");

    let bin = archive::primary_bin_rel();
    std::os::unix::fs::symlink(&outside, install_dir.join(bin)).expect("symlink live bin");

    let zip_path = tmp.path().join("v2.zip");
    build_test_zip(&zip_path, &[(bin, b"new-reach-v2")]);

    let mut stop_called = false;
    let tx_err = execute_upgrade_transaction(
        &install_dir,
        &zip_path,
        "v2.0.0",
        true,
        || {
            stop_called = true;
            Ok(())
        },
        |_| Ok(()),
        |_| {},
    )
    .expect_err("must reject symlinked live target in PreSwap");

    assert!(
        matches!(tx_err, super::transaction::UpgradeTxError::PreSwap(_)),
        "expected PreSwap error, got {tx_err:?}"
    );
    assert!(
        !stop_called,
        "PreSwap check must reject symlink before stopping services"
    );
    assert_eq!(
        fs::read(&outside).expect("outside intact"),
        b"protected-outside-binary"
    );
}

#[cfg(unix)]
#[test]
fn rollback_refuses_symlinked_live_binary_before_stopping_services() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    let bin = archive::primary_bin_rel();
    fs::create_dir_all(&install_dir).expect("mkdir");
    fs::write(install_dir.join(bin), b"v1-bin").expect("write v1");

    let zip_v2 = tmp.path().join("v2.zip");
    build_test_zip(&zip_v2, &[(bin, b"v2-bin")]);
    execute_upgrade_transaction(
        &install_dir,
        &zip_v2,
        "v2.0.0",
        true,
        || Ok(()),
        |_| Ok(()),
        |_| {},
    )
    .expect("upgrade to v2");

    // Replace live binary with a symlink to an outside file before running rollback.
    let outside = tmp.path().join("outside-bin");
    fs::write(&outside, b"protected-outside").expect("write outside");
    fs::remove_file(install_dir.join(bin)).expect("rm live");
    std::os::unix::fs::symlink(&outside, install_dir.join(bin)).expect("symlink live");

    let mut stop_called = false;
    let Err(err) = super::transaction::execute_rollback_transaction(
        &install_dir,
        true,
        |_| {
            stop_called = true;
            Ok(())
        },
        |_, _, _| Ok(()),
    ) else {
        panic!("rollback must reject symlinked live target");
    };
    assert!(
        err.to_string().contains("non-regular or symlinked"),
        "unexpected err: {err:#}"
    );
    assert!(
        !stop_called,
        "rollback must refuse symlinked live target BEFORE stopping services"
    );
    assert_eq!(fs::read(&outside).expect("outside"), b"protected-outside");
}

#[cfg(windows)]
#[test]
fn windows_preswap_refuses_ntfs_directory_junction_before_stopping_services() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&install_dir).expect("mkdir install");

    let outside_x64 = tmp.path().join("outside-x64");
    fs::create_dir_all(&outside_x64).expect("mkdir outside-x64");
    let sentinel = outside_x64.join("OpenConsole.exe");
    fs::write(&sentinel, b"protected-outside-openconsole").expect("write sentinel");

    let junction_x64 = install_dir.join("x64");
    let mklink_out = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&junction_x64)
        .arg(&outside_x64)
        .output()
        .expect("run mklink /J for x64");
    assert!(
        mklink_out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink_out.stderr)
    );

    // Note: std `FileType::is_symlink()` is `false` on NTFS junctions (`IO_REPARSE_TAG_MOUNT_POINT`),
    // so this directly exercises `FILE_ATTRIBUTE_REPARSE_POINT` enforcement in `is_meta_dir_non_symlink`
    // on the managed `x64/OpenConsole.exe` subdirectory payload.
    let bin = archive::primary_bin_rel();
    fs::write(install_dir.join(bin), b"v1-reach").expect("write v1 bin");
    let zip_v2 = tmp.path().join("v2.zip");
    build_test_zip(
        &zip_v2,
        &[
            (bin, b"v2-reach"),
            ("x64/OpenConsole.exe", b"hijacked-openconsole"),
        ],
    );

    let mut stop_called = false;
    let tx_err = execute_upgrade_transaction(
        &install_dir,
        &zip_v2,
        "v2.0.0",
        true,
        || {
            stop_called = true;
            Ok(())
        },
        |_| Ok(()),
        |_| {},
    )
    .expect_err("must reject NTFS directory junction intermediate path in PreSwap");
    assert!(
        matches!(tx_err, super::transaction::UpgradeTxError::PreSwap(_)),
        "expected PreSwap error on intermediate junction, got {tx_err:?}"
    );
    assert!(
        !stop_called,
        "PreSwap check must reject NTFS directory junction before stopping services"
    );
    assert_eq!(
        fs::read(&sentinel).expect("sentinel intact"),
        b"protected-outside-openconsole"
    );

    // Also verify `.rollback` directory junction is rejected before stopping services.
    fs::remove_dir(&junction_x64).expect("remove x64 junction");
    let outside_rb = tmp.path().join("outside-rollback");
    fs::create_dir_all(&outside_rb).expect("mkdir outside-rollback");
    let junction_rb = install_dir.join(ROLLBACK_DIR_NAME);
    let mklink_rb = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&junction_rb)
        .arg(&outside_rb)
        .output()
        .expect("run mklink /J for rollback");
    assert!(mklink_rb.status.success());

    let zip_v2_bin_only = tmp.path().join("v2-bin.zip");
    build_test_zip(&zip_v2_bin_only, &[(bin, b"v2-reach")]);
    let mut stop_rb_called = false;
    let rb_err = execute_upgrade_transaction(
        &install_dir,
        &zip_v2_bin_only,
        "v2.0.0",
        true,
        || {
            stop_rb_called = true;
            Ok(())
        },
        |_| Ok(()),
        |_| {},
    )
    .expect_err("must reject NTFS directory junction at .rollback in PreSwap");
    assert!(matches!(
        rb_err,
        super::transaction::UpgradeTxError::PreSwap(_)
    ));
    assert!(!stop_rb_called);
}

#[test]
fn rollback_strips_v05_optional_keys() {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pre05AdvancedSchema {
        requests_per_minute: u32,
        default_max_output_tokens: usize,
        #[serde(default)]
        redact_secrets: bool,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pre05ConfigSchema {
        listen: String,
        default_cwd: String,
        advanced: Pre05AdvancedSchema,
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = reach_core::ReachHome::new(tmp.path().join("home"));
    fs::create_dir_all(home.root()).expect("mkdir home");
    let cfg_path = home.config_file();
    fs::write(
        &cfg_path,
        r#"{
  "listen": "127.0.0.1:42373",
  "default_cwd": "G:\\Project",
  "advanced": {
    "requests_per_minute": 600,
    "default_max_output_tokens": 10000,
    "redact_secrets": true,
    "telemetry": "off",
    "dialect": "claude_code",
    "prompt_style": "lean"
  }
}"#,
    )
    .expect("write v0.5 config.json");

    use reach_core::ops::config_store::{
        is_version_lt_0_5_0, strip_v05_optional_keys_for_pre_05_rollback,
    };
    assert!(is_version_lt_0_5_0("0.4.13"));
    assert!(is_version_lt_0_5_0("v0.4.99"));
    assert!(!is_version_lt_0_5_0("0.5.0"));
    assert!(!is_version_lt_0_5_0("v0.5.1"));

    let stripped = strip_v05_optional_keys_for_pre_05_rollback(&home, None, "0.4.13")
        .expect("strip v0.5 keys for pre-0.5.0 rollback");
    assert!(stripped);

    let cleaned = fs::read_to_string(&cfg_path).expect("read cleaned config.json");
    let parsed: Pre05ConfigSchema = serde_json::from_str(&cleaned)
        .expect("strict pre-0.5.0 deny_unknown_fields schema must deserialize cleanly");
    assert_eq!(parsed.listen, "127.0.0.1:42373");
    assert_eq!(parsed.default_cwd, "G:\\Project");
    assert_eq!(parsed.advanced.requests_per_minute, 600);
    assert_eq!(parsed.advanced.default_max_output_tokens, 10000);
    assert!(parsed.advanced.redact_secrets);
    assert!(!cleaned.contains("\"telemetry\""));
}

#[test]
fn rollback_post_restore_error_restores_live_binaries_and_rollback_slot() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let install_dir = tmp.path().join("install");
    fs::create_dir_all(&install_dir).expect("mkdir install");
    let bin = super::archive::primary_bin_rel();
    fs::write(install_dir.join(bin), b"v04-reach").expect("seed v0.4");

    let zip_v05 = tmp.path().join("v05.zip");
    build_test_zip(&zip_v05, &[(bin, b"v05-reach")]);
    execute_upgrade_transaction(
        &install_dir,
        &zip_v05,
        "v0.5.0",
        true,
        || Ok(()),
        |_| Ok(()),
        |_| {},
    )
    .expect("upgrade to v0.5");

    let Err(err) = execute_rollback_transaction(
        &install_dir,
        true,
        |_| Ok(()),
        |_, _, _| anyhow::bail!("simulated v0.5 strip lock timeout"),
    ) else {
        panic!("post_restore failure must abort rollback");
    };
    assert!(
        err.to_string()
            .contains("simulated v0.5 strip lock timeout")
    );
    assert_eq!(
        fs::read(install_dir.join(bin)).expect("live binary restored"),
        b"v05-reach",
        "live v0.5 binary must be restored on post_restore failure"
    );
    assert_eq!(
        fs::read(install_dir.join(ROLLBACK_DIR_NAME).join(bin)).expect("rollback slot intact"),
        b"v04-reach",
        "rollback slot binary must remain intact for retry"
    );
}
