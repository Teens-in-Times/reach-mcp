use super::*;
#[test]
fn prepared_crash_journal_restores_only_explicit_current_versions() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("a");
    fs::write(&file, b"before\r\n").unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(b"before\r\n".to_vec()),
        after: Some(b"after\r\n".to_vec()),
        matched_by: None,
    }];
    prepare(&root, id, "owner", &changes).unwrap();
    fs::write(&file, b"partial").unwrap();
    let policy = Policy::unrestricted_for_test(&workspace);
    let inspected = inspect(&root, id, "owner", &policy).unwrap();
    assert!(inspected.recorded_receipt.is_none());
    assert!(!inspected.files[0].matches_before);
    let mut versions = BTreeMap::new();
    versions.insert(file.clone(), Version::of(Some(b"partial")));
    let plan = restore_plan(&root, id, "owner", &workspace, &versions, &policy).unwrap();
    fs::write(&file, b"external").unwrap();
    assert!(!changes::execute(&plan, false).unwrap().success);
    assert_eq!(fs::read(&file).unwrap(), b"external");
    versions.insert(file.clone(), Version::of(Some(b"external")));
    let plan = restore_plan(&root, id, "owner", &workspace, &versions, &policy).unwrap();
    assert!(changes::execute(&plan, false).unwrap().success);
    assert_eq!(fs::read(&file).unwrap(), b"before\r\n");
    assert!(inspect(&root, id, "another", &policy).is_err());
}
#[test]
fn finish_commit_reports_durability_lost_when_manifest_write_fails() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("big.txt");
    let big = vec![b'a'; INLINE_BEFORE_FILE_LIMIT + 1024];
    fs::write(&file, &big).unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(big),
        after: Some(b"small".to_vec()),
        matched_by: None,
    }];
    let mut prepared = prepare_inner(&root, id, "owner", &changes, Durability::Balanced).unwrap();
    // Remove the journal directory so `persist_manifest_dir` fails during `finish_commit`.
    fs::remove_dir_all(root.join(id.to_string())).unwrap();
    let receipt = Receipt {
        preview: false,
        success: true,
        crash_atomic: false,
        files: vec![],
        error: None,
        not_found: false,
        cwd: None,
    };
    let commit = finish_commit(&root, &mut prepared, receipt, Durability::Balanced).unwrap();
    assert!(commit.receipt.success);
    let err = commit.recording_error.expect("expected DurabilityLost");
    assert_eq!(err.code, Code::DurabilityLost);
}
#[test]
fn directory_backed_journal_tracks_manifest_len_in_disk_bytes() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("big.txt");
    let big = vec![b'x'; INLINE_BEFORE_FILE_LIMIT + 512];
    fs::write(&file, &big).unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(big),
        after: Some(b"after".to_vec()),
        matched_by: None,
    }];
    let committed = commit(&root, id, "owner", &changes).unwrap();
    assert!(committed.recording_error.is_none());
    let actual = disk_usage_for(&root, id).unwrap();
    assert_eq!(committed.disk_bytes, actual);
}
#[test]
fn control_char_heavy_inline_before_falls_back_to_directory_journal() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("ctrl.txt");
    // 200 KiB of 0x01 control chars expands 6x (\u0001) -> ~1.2 MiB > MAX_MANIFEST_BYTES / 2.
    let before = vec![0x01u8; 200 * 1024];
    fs::write(&file, &before).unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(before.clone()),
        after: Some(b"clean".to_vec()),
        matched_by: None,
    }];
    let committed =
        commit_with_durability(&root, id, "owner", &changes, Durability::Strict).unwrap();
    assert!(committed.recording_error.is_none());
    assert!(!flat_path(&root, id).exists());
    assert!(manifest_path(&root, id).is_file());
    let policy = Policy::unrestricted_for_test(&workspace);
    let inspected = inspect(&root, id, "owner", &policy).unwrap();
    assert!(inspected.recorded_receipt.is_some());
}
#[test]
fn load_tolerates_truncated_utf8_on_trailing_delta_line() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("a.txt");
    fs::write(&file, b"before").unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(b"before".to_vec()),
        after: Some(b"after".to_vec()),
        matched_by: None,
    }];
    prepare_inner(&root, id, "owner", &changes, Durability::Strict).unwrap();
    // Append invalid truncated UTF-8 bytes as a torn line 2.
    let mut f = OpenOptions::new()
        .append(true)
        .open(flat_path(&root, id))
        .unwrap();
    f.write_all(&[b'{', b'"', 0xE4, 0xB8]).unwrap();
    drop(f);
    let m = load(&root, id, "owner").unwrap();
    assert!(matches!(m.phase, Phase::Prepared));
}
#[test]
fn normalize_windows_version_key_maps_unc_verbatim_prefix() {
    assert_eq!(
        normalize_windows_version_key(r"\\?\UNC\Server\Share\dir\File.txt"),
        normalize_windows_version_key(r"\\server\share\dir\file.txt")
    );
    assert_eq!(
        normalize_windows_version_key(r"\\?\C:\Users\Alice\a.txt"),
        normalize_windows_version_key(r"c:/users/alice/a.txt")
    );
}
#[test]
fn remove_cleans_both_flat_json_and_leftover_dir() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recovery");
    fs::create_dir_all(&root).unwrap();
    let id = Uuid::new_v4();
    fs::write(flat_path(&root, id), b"{}\n").unwrap();
    let dir = root.join(id.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("0.before"), b"data").unwrap();
    remove(&root, id).unwrap();
    assert!(!flat_path(&root, id).exists());
    assert!(!dir.exists());
}
#[test]
fn restore_plan_resolves_relative_keys_and_rejects_duplicate_normalized_keys() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("a.txt");
    fs::write(&file, b"before").unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(b"before".to_vec()),
        after: Some(b"after".to_vec()),
        matched_by: None,
    }];
    prepare(&root, id, "owner", &changes).unwrap();
    fs::write(&file, b"after").unwrap();
    let policy = Policy::unrestricted_for_test(&workspace);

    // Relative path resolved against cwd succeeds.
    let mut rel_versions = BTreeMap::new();
    rel_versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"after")));
    let plan = restore_plan(&root, id, "owner", &workspace, &rel_versions, &policy).unwrap();
    assert_eq!(plan.len(), 1);

    // Canonical absolute path returned by inspect also succeeds.
    let inspected = inspect(&root, id, "owner", &policy).unwrap();
    let abs_versions: BTreeMap<PathBuf, Version> = inspected
        .files
        .into_iter()
        .map(|f| (f.path, f.current))
        .collect();
    assert_eq!(
        restore_plan(&root, id, "owner", &workspace, &abs_versions, &policy)
            .unwrap()
            .len(),
        1
    );

    // Duplicate normalized keys (`a.txt` and `./a.txt`) must be rejected with InvalidArguments.
    let mut dup_versions = BTreeMap::new();
    dup_versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"after")));
    dup_versions.insert(PathBuf::from("./a.txt"), Version::of(Some(b"after")));
    let err = restore_plan(&root, id, "owner", &workspace, &dup_versions, &policy)
        .err()
        .unwrap();
    assert_eq!(err.code, Code::InvalidArguments);
}

#[test]
fn sweep_orphans_cleans_temps_incomplete_dirs_and_orphans_without_following_symlinks() {
    let d = tempfile::tempdir().unwrap();
    let tasks_dir = d.path().join("tasks");
    let recovery_root = d.path().join("recovery");
    let outside = d.path().join("outside");
    fs::create_dir_all(&tasks_dir).unwrap();
    fs::create_dir_all(&recovery_root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Tasks dir temp file vs real record.
    let task_tmp = tasks_dir.join(".reach-tmp-1-deadbeef-1");
    let task_rec = tasks_dir.join("tasks.json");
    fs::write(&task_tmp, b"tmp").unwrap();
    fs::write(&task_rec, b"{}").unwrap();

    // Recovery temp file.
    let rec_tmp = recovery_root.join(".reach-tmp-1-deadbeef-2");
    fs::write(&rec_tmp, b"tmp").unwrap();

    let live_flat = Uuid::new_v4();
    let orphan_flat = Uuid::new_v4();
    let live_dir = Uuid::new_v4();
    let incomplete_dir = Uuid::new_v4();
    let orphan_dir = Uuid::new_v4();

    fs::write(flat_path(&recovery_root, live_flat), b"{}\n").unwrap();
    fs::write(flat_path(&recovery_root, orphan_flat), b"{}\n").unwrap();

    let live_dir_path = recovery_root.join(live_dir.to_string());
    fs::create_dir_all(&live_dir_path).unwrap();
    fs::write(live_dir_path.join("manifest.json"), b"{}\n").unwrap();
    let inner_tmp = live_dir_path.join(".reach-tmp-1-deadbeef-3");
    fs::write(&inner_tmp, b"tmp").unwrap();

    let incomplete_dir_path = recovery_root.join(incomplete_dir.to_string());
    fs::create_dir_all(&incomplete_dir_path).unwrap();
    fs::write(incomplete_dir_path.join("0.before"), b"data").unwrap();

    let orphan_dir_path = recovery_root.join(orphan_dir.to_string());
    fs::create_dir_all(&orphan_dir_path).unwrap();
    fs::write(orphan_dir_path.join("manifest.json"), b"{}\n").unwrap();

    #[cfg(unix)]
    let (outside_file, outside_dir_sentinel, sym_orphan_dir, sym_tmp) = {
        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, b"secret").unwrap();
        let outside_sub = outside.join("sub");
        fs::create_dir_all(&outside_sub).unwrap();
        let outside_dir_sentinel = outside_sub.join("sentinel.txt");
        fs::write(&outside_dir_sentinel, b"do-not-delete").unwrap();
        let sym_orphan_dir = recovery_root.join(Uuid::new_v4().to_string());
        std::os::unix::fs::symlink(&outside_sub, &sym_orphan_dir).unwrap();
        let sym_tmp = recovery_root.join(".reach-tmp-symlink");
        std::os::unix::fs::symlink(&outside_file, &sym_tmp).unwrap();
        (outside_file, outside_dir_sentinel, sym_orphan_dir, sym_tmp)
    };

    let mut live = std::collections::HashSet::new();
    live.insert(live_flat);
    live.insert(live_dir);
    live.insert(incomplete_dir);

    sweep_orphans(&tasks_dir, &recovery_root, &live);

    assert!(!task_tmp.exists());
    assert!(task_rec.is_file());
    assert!(!rec_tmp.exists());
    assert!(flat_path(&recovery_root, live_flat).is_file());
    assert!(!flat_path(&recovery_root, orphan_flat).exists());
    assert!(live_dir_path.join("manifest.json").is_file());
    assert!(!inner_tmp.exists());
    assert!(!incomplete_dir_path.exists());
    assert!(!orphan_dir_path.exists());

    #[cfg(unix)]
    {
        assert!(outside_file.is_file());
        assert!(outside_dir_sentinel.is_file());
        assert!(fs::symlink_metadata(&sym_orphan_dir).is_ok());
        assert!(fs::symlink_metadata(&sym_tmp).is_ok());
    }
}

#[cfg(unix)]
#[test]
fn inspect_and_restore_plan_refuse_leaf_symlink() {
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = d.path().join("recovery");
    let file = workspace.join("a.txt");
    let other = workspace.join("other.txt");
    fs::write(&file, b"before").unwrap();
    fs::write(&other, b"secret").unwrap();
    let id = Uuid::new_v4();
    let changes = vec![Change {
        path: file.clone(),
        before: Some(b"before".to_vec()),
        after: Some(b"after".to_vec()),
        matched_by: None,
    }];
    prepare(&root, id, "owner", &changes).unwrap();
    fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&other, &file).unwrap();
    let policy = Policy::unrestricted_for_test(&workspace);
    let err = inspect(&root, id, "owner", &policy).unwrap_err();
    assert_eq!(err.code, Code::PermissionDenied);
    let mut versions = BTreeMap::new();
    versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"secret")));
    let err2 = restore_plan(&root, id, "owner", &workspace, &versions, &policy)
        .err()
        .unwrap();
    assert_eq!(err2.code, Code::PermissionDenied);
}
#[cfg(windows)]
#[test]
#[ignore = "Child fixture: parent passes an isolated directory and kills it mid-commit"]
fn crash_during_commit_fixture() {
    let root = PathBuf::from(
        std::env::var_os("REACH_FILE_CRASH_FIXTURE").expect("parent test directory required"),
    );
    let workspace = root.join("workspace");
    let id = Uuid::parse_str(&fs::read_to_string(root.join("id")).unwrap()).unwrap();
    let plan = ["a", "b"]
        .into_iter()
        .map(|name| Change {
            path: workspace.join(name),
            before: Some(format!("before-{name}").into_bytes()),
            after: Some(format!("after-{name}").into_bytes()),
            matched_by: None,
        })
        .collect::<Vec<_>>();
    commit_with(&root.join("recovery"), id, "test", &plan, |changes| {
        changes::execute_with(changes, false, |point| {
            if point == changes::Point::AfterApply(0) {
                fs::write(root.join("ready"), b"first file committed").unwrap();
                loop {
                    std::thread::park_timeout(std::time::Duration::from_secs(1));
                }
            }
            Ok(())
        })
    })
    .unwrap();
}
#[cfg(windows)]
#[test]
fn actual_executor_death_between_files_leaves_recoverable_before_images() {
    use std::{
        os::windows::process::CommandExt,
        process::Command,
        time::{Duration, Instant},
    };
    let d = tempfile::tempdir().unwrap();
    let workspace = d.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    for name in ["a", "b"] {
        fs::write(workspace.join(name), format!("before-{name}")).unwrap();
    }
    let id = Uuid::new_v4();
    fs::write(d.path().join("id"), id.to_string()).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "journal::tests::crash_during_commit_fixture",
        ])
        .env("REACH_FILE_CRASH_FIXTURE", d.path())
        .creation_flags(0x08000000)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !d.path().join("ready").exists() && Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let ready = d.path().join("ready").exists();
    let _ = child.kill();
    child.wait().unwrap();
    assert!(ready, "Child did not reach the actual mid-commit barrier");
    assert_eq!(fs::read(workspace.join("a")).unwrap(), b"after-a");
    assert_eq!(fs::read(workspace.join("b")).unwrap(), b"before-b");
    let policy = Policy::unrestricted_for_test(&workspace);
    let inspection = inspect(&d.path().join("recovery"), id, "test", &policy).unwrap();
    assert!(inspection.recorded_receipt.is_none());
    assert!(inspection.files[0].matches_proposed);
    assert!(inspection.files[1].matches_before);
    let versions = inspection
        .files
        .into_iter()
        .map(|f| (f.path, f.current))
        .collect();
    let restored = restore_plan(
        &d.path().join("recovery"),
        id,
        "test",
        &workspace,
        &versions,
        &policy,
    )
    .unwrap();
    assert!(changes::execute(&restored, false).unwrap().success);
    assert_eq!(fs::read(workspace.join("a")).unwrap(), b"before-a");
    assert_eq!(fs::read(workspace.join("b")).unwrap(), b"before-b");
}

#[test]
fn duplicate_prepare_rejects_overwrite_for_flat_manifest() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("recovery");
    let id = Uuid::new_v4();
    let first = vec![Change {
        path: d.path().join("a.txt"),
        before: Some(b"first-before".to_vec()),
        after: Some(b"first-after".to_vec()),
        matched_by: None,
    }];
    let second = vec![Change {
        path: d.path().join("b.txt"),
        before: Some(b"second-before".to_vec()),
        after: Some(b"second-after".to_vec()),
        matched_by: None,
    }];
    prepare(&root, id, "first-owner", &first).unwrap();
    let err = prepare(&root, id, "second-owner", &second).unwrap_err();
    assert!(
        !err.message.is_empty(),
        "duplicate prepare should return an error"
    );
    let raw = fs::read_to_string(flat_path(&root, id)).unwrap();
    assert!(
        raw.contains("first-owner") && !raw.contains("second-owner"),
        "existing flat manifest must not be overwritten: {raw}"
    );
}

#[test]
fn normalize_windows_version_key_handles_non_ascii_verbatim_paths() {
    assert_eq!(normalize_windows_version_key(r"\\?\a中"), "a中");
    assert_eq!(normalize_windows_version_key(r"\\?\ab中"), "ab中");
    assert_eq!(normalize_windows_version_key(r"\\?\a😀"), "a😀");
    assert_eq!(normalize_windows_version_key(r"\\?\😀"), "😀");
    assert_eq!(normalize_windows_version_key(r"\\?\a"), "a");
    assert_eq!(
        normalize_windows_version_key(r"\\?\C:\Dir\a中.txt"),
        r"c:\dir\a中.txt"
    );
    assert_eq!(
        normalize_windows_version_key(r"\\?\UNC\Server\Share\a中.txt"),
        r"\\server\share\a中.txt"
    );
    assert_eq!(
        normalize_windows_version_key(r"\\?\unc\SERVER\share/sub/😀.png"),
        r"\\server\share\sub\😀.png"
    );
    let _ = normalize_version_key(Path::new(r"\\?\a中"));
    let _ = normalize_version_key(Path::new(r"\\?\ab中"));
}
