use super::*;
#[test]
fn conflict_and_injected_failure_preserve_external_and_restore_each_file() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    fs::write(&a, b"old").unwrap();
    let changes = vec![
        Change {
            path: a.clone(),
            before: Some(b"old".to_vec()),
            after: Some(b"new".to_vec()),
            matched_by: None,
        },
        Change {
            path: b.clone(),
            before: None,
            after: Some(b"b".to_vec()),
            matched_by: None,
        },
    ];
    assert!(execute(&changes, true).unwrap().preview);
    assert!(!b.exists());
    fs::write(&a, b"external").unwrap();
    assert!(!execute(&changes, false).unwrap().success);
    assert_eq!(fs::read(&a).unwrap(), b"external");
    assert!(!b.exists());
    fs::write(&a, b"old").unwrap();
    let report = execute_with(&changes, false, |i| {
        if i == Point::Apply(1) {
            Err(Failure::new(Code::Io, "injected disk failure", "inspect"))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert!(!report.success);
    assert_eq!(report.files[0].outcome, Outcome::RolledBack);
    assert_eq!(report.files[1].outcome, Outcome::Failed);
    assert_eq!(fs::read(&a).unwrap(), b"old");
    assert!(!b.exists());
}
#[test]
fn failed_rollback_is_reported_per_file_and_does_not_claim_restoration() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    fs::write(&a, b"old-a").unwrap();
    fs::write(&b, b"old-b").unwrap();
    let changes = vec![
        Change {
            path: a.clone(),
            before: Some(b"old-a".to_vec()),
            after: Some(b"new-a".to_vec()),
            matched_by: None,
        },
        Change {
            path: b.clone(),
            before: Some(b"old-b".to_vec()),
            after: Some(b"new-b".to_vec()),
            matched_by: None,
        },
    ];
    let r = execute_with(&changes, false, |point| {
        if matches!(point, Point::Apply(1) | Point::Rollback(0)) {
            Err(Failure::new(
                Code::Io,
                "injected storage failure",
                "inspect recovery data",
            ))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert!(!r.success);
    assert_eq!(r.files[0].outcome, Outcome::RollbackFailed);
    assert_eq!(r.files[1].outcome, Outcome::Failed);
    assert_eq!(fs::read(&a).unwrap(), b"new-a");
    assert_eq!(fs::read(&b).unwrap(), b"old-b");
}
#[cfg(windows)]
#[test]
fn windows_commit_excludes_external_writes_and_rename_until_handles_close() {
    use std::sync::mpsc;
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a");
    fs::write(&path, b"old").unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let target = path.clone();
    let worker = std::thread::spawn(move || {
        execute_with(
            &[Change {
                path: target,
                before: Some(b"old".to_vec()),
                after: Some(b"new".to_vec()),
                matched_by: None,
            }],
            false,
            |point| {
                if point == Point::Apply(0) {
                    ready_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }
                Ok(())
            },
        )
    });
    ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let external = fs::OpenOptions::new().write(true).open(&path);
    let renamed = fs::rename(&path, d.path().join("renamed"));
    release_tx.send(()).unwrap();
    let r = worker.join().unwrap().unwrap();
    assert!(external.is_err());
    assert!(renamed.is_err());
    assert!(r.success);
    assert_eq!(fs::read(path).unwrap(), b"new");
}
#[test]
fn multi_file_diff_output_has_a_global_budget() {
    let d = tempfile::tempdir().unwrap();
    let changes = (0..8)
        .map(|i| Change {
            path: d.path().join(i.to_string()),
            before: None,
            after: Some(("line\n".repeat(5000)).into_bytes()),
            matched_by: None,
        })
        .collect::<Vec<_>>();
    let r = execute(&changes, true).unwrap();
    assert!(r.files.iter().map(|f| f.diff.len()).sum::<usize>() <= 32000);
    assert!(r.files.iter().any(|f| f.diff_truncated));
    assert!(fs::read_dir(d.path()).unwrap().next().is_none());
}
#[test]
fn validate_rejects_duplicate_normalized_target_paths() {
    let d = tempfile::tempdir().unwrap();
    let sub = d.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let a = d.path().join("target.txt");
    let a_alias = sub.join("..").join("target.txt");
    let changes = vec![
        Change {
            path: a,
            before: None,
            after: Some(b"one".to_vec()),
            matched_by: None,
        },
        Change {
            path: a_alias,
            before: None,
            after: Some(b"two".to_vec()),
            matched_by: None,
        },
    ];
    let err = validate(&changes).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
}
#[test]
fn single_file_after_apply_failure_rolls_back_content() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("single.txt");
    fs::write(&a, b"original").unwrap();
    let changes = vec![Change {
        path: a.clone(),
        before: Some(b"original".to_vec()),
        after: Some(b"updated".to_vec()),
        matched_by: None,
    }];
    let r = execute_with(&changes, false, |point| {
        if point == Point::AfterApply(0) {
            Err(Failure::new(Code::Io, "injected after-apply", "inspect"))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert!(!r.success);
    assert_eq!(r.files[0].outcome, Outcome::RolledBack);
    assert_eq!(fs::read(&a).unwrap(), b"original");
}
#[test]
fn creates_and_modifies_run_before_deletes_preserving_receipt_order() {
    let d = tempfile::tempdir().unwrap();
    let del = d.path().join("del.txt");
    let create = d.path().join("create.txt");
    fs::write(&del, b"keep-me").unwrap();
    let changes = vec![
        Change {
            path: del.clone(),
            before: Some(b"keep-me".to_vec()),
            after: None,
            matched_by: None,
        },
        Change {
            path: create.clone(),
            before: None,
            after: Some(b"new-file".to_vec()),
            matched_by: None,
        },
    ];
    let mut applied_order = Vec::new();
    let r = execute_with(&changes, false, |point| {
        if let Point::Apply(idx) = point {
            applied_order.push(idx);
            if idx == 1 {
                return Err(Failure::new(Code::Io, "fail create", "inspect"));
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(applied_order, vec![1]);
    assert!(!r.success);
    assert_eq!(r.files[0].outcome, Outcome::NotAttempted);
    assert_eq!(r.files[1].outcome, Outcome::Failed);
    assert_eq!(fs::read(&del).unwrap(), b"keep-me");
    assert!(!create.exists());
}
#[cfg(unix)]
#[test]
fn unix_undelete_fails_rollback_when_path_externally_occupied_and_restores_mode() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a.txt");
    let b = d.path().join("b.txt");
    fs::write(&a, b"old-a").unwrap();
    fs::write(&b, b"old-b").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
    let changes = vec![
        Change {
            path: a.clone(),
            before: Some(b"old-a".to_vec()),
            after: None,
            matched_by: None,
        },
        Change {
            path: b.clone(),
            before: Some(b"old-b".to_vec()),
            after: None,
            matched_by: None,
        },
    ];
    let a_for_hook = a.clone();
    let r = execute_with(&changes, false, move |point| {
        if point == Point::Apply(1) {
            // Occupy the just-deleted path `a` externally before rollback runs.
            fs::write(&a_for_hook, b"external-occupant").unwrap();
            return Err(Failure::new(Code::Io, "fail second delete", "inspect"));
        }
        Ok(())
    })
    .unwrap();
    assert!(!r.success);
    assert_eq!(r.files[0].outcome, Outcome::RollbackFailed);
    assert_eq!(fs::read(&a).unwrap(), b"external-occupant");

    // When not externally occupied, undelete restores both content and original mode.
    fs::write(&a, b"old-a").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
    let r2 = execute_with(&changes, false, |point| {
        if point == Point::Apply(1) {
            Err(Failure::new(Code::Io, "fail second delete", "inspect"))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert!(!r2.success);
    assert_eq!(r2.files[0].outcome, Outcome::RolledBack);
    assert_eq!(fs::read(&a).unwrap(), b"old-a");
    assert_eq!(
        fs::metadata(&a).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
#[cfg(unix)]
#[test]
fn unix_single_file_atomic_update_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("script.sh");
    fs::write(&a, b"#!/bin/sh\necho old\n").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o750)).unwrap();
    let changes = vec![Change {
        path: a.clone(),
        before: Some(b"#!/bin/sh\necho old\n".to_vec()),
        after: Some(b"#!/bin/sh\necho new\n".to_vec()),
        matched_by: None,
    }];
    let r = execute(&changes, false).unwrap();
    assert!(r.success);
    assert!(r.crash_atomic);
    assert_eq!(
        fs::metadata(&a).unwrap().permissions().mode() & 0o777,
        0o750
    );
}
#[cfg(unix)]
#[test]
fn unix_single_file_create_is_crash_atomic_and_conflicts_if_existing() {
    let d = tempfile::tempdir().unwrap();
    let target = d.path().join("created.txt");
    let changes = vec![Change {
        path: target.clone(),
        before: None,
        after: Some(b"hello world".to_vec()),
        matched_by: None,
    }];
    let r = execute_inner(&changes, false, None, Durability::Strict, false, |_| Ok(())).unwrap();
    assert!(r.success);
    assert!(r.crash_atomic);
    assert_eq!(fs::read(&target).unwrap(), b"hello world");
    // No leftover temp files.
    let names: Vec<String> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["created.txt".to_string()]);

    // Attempting to create the already-existing file must return Conflict without overwriting.
    let r2 = execute(&changes, false).unwrap();
    assert!(!r2.success);
    assert_eq!(r2.error.as_ref().unwrap().code, Code::Conflict);
    assert_eq!(fs::read(&target).unwrap(), b"hello world");
}
#[cfg(unix)]
#[test]
fn unix_flock_would_block_maps_to_conflict() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("locked.txt");
    fs::write(&a, b"old").unwrap();
    let held = OpenOptions::new().read(true).write(true).open(&a).unwrap();
    fs2::FileExt::try_lock_exclusive(&held).unwrap();
    let changes = vec![Change {
        path: a.clone(),
        before: Some(b"old".to_vec()),
        after: Some(b"new".to_vec()),
        matched_by: None,
    }];
    let r = execute(&changes, false).unwrap();
    assert!(!r.success);
    assert_eq!(r.error.as_ref().unwrap().code, Code::Conflict);
    drop(held);
    assert_eq!(fs::read(&a).unwrap(), b"old");
}
#[cfg(unix)]
#[test]
fn unix_delete_rejects_replaced_inode_with_conflict() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a.txt");
    let b = d.path().join("b.txt");
    fs::write(&a, b"old-a").unwrap();
    fs::write(&b, b"old-b").unwrap();
    let changes = vec![
        Change {
            path: a.clone(),
            before: Some(b"old-a".to_vec()),
            after: Some(b"new-a".to_vec()),
            matched_by: None,
        },
        Change {
            path: b.clone(),
            before: Some(b"old-b".to_vec()),
            after: None,
            matched_by: None,
        },
    ];
    let b_clone = b.clone();
    let tmp = d.path().join("replacement.txt");
    let r = execute_with(&changes, false, move |point| {
        if point == Point::Apply(1) {
            fs::write(&tmp, b"brand-new-inode").unwrap();
            fs::rename(&tmp, &b_clone).unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert!(!r.success);
    assert_eq!(r.files[1].error.as_ref().unwrap().code, Code::Conflict);
    // The externally replaced inode at b must NOT have been deleted.
    assert_eq!(fs::read(&b).unwrap(), b"brand-new-inode");
    // And file a was rolled back cleanly.
    assert_eq!(fs::read(&a).unwrap(), b"old-a");
}

#[test]
fn normalize_windows_target_key_handles_non_ascii_verbatim_paths() {
    assert_eq!(normalize_windows_target_key(r"\\?\a中"), "a中");
    assert_eq!(normalize_windows_target_key(r"\\?\ab中"), "ab中");
    assert_eq!(normalize_windows_target_key(r"\\?\a😀"), "a😀");
    assert_eq!(normalize_windows_target_key(r"\\?\😀"), "😀");
    assert_eq!(normalize_windows_target_key(r"\\?\a"), "a");
    assert_eq!(
        normalize_windows_target_key(r"\\?\C:\Dir\a中.txt"),
        r"c:\dir\a中.txt"
    );
    assert_eq!(
        normalize_windows_target_key(r"\\?\UNC\Server\Share\a中.txt"),
        r"\\server\share\a中.txt"
    );
    assert_eq!(
        normalize_windows_target_key(r"\\?\unc\SERVER\share/sub/😀.png"),
        r"\\server\share\sub\😀.png"
    );
    // Exercise the Path entrypoint directly without panicking on any OS.
    let _ = normalize_target_key(Path::new(r"\\?\a中"));
    let _ = normalize_target_key(Path::new(r"\\?\ab中"));
}

#[cfg(unix)]
#[test]
fn unix_single_file_create_respects_umask() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let probe = d.path().join("probe.txt");
    let probe_file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)
        .unwrap();
    let expected_mode = probe_file.metadata().unwrap().permissions().mode() & 0o777;
    drop(probe_file);

    let created = d.path().join("created.txt");
    let report = execute(
        &[Change {
            path: created.clone(),
            before: None,
            after: Some(b"hello".to_vec()),
            matched_by: None,
        }],
        false,
    )
    .unwrap();
    assert!(report.success);
    let actual_mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        actual_mode, expected_mode,
        "single-file create mode ({actual_mode:#o}) must match OS default umask mode ({expected_mode:#o})"
    );
}

#[cfg(unix)]
#[test]
fn multi_file_failed_delete_preserves_failed_outcome_on_rollback() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a.txt");
    let b = d.path().join("b.txt");
    fs::write(&a, b"orig_a").unwrap();
    fs::write(&b, b"orig_b").unwrap();

    let changes = vec![
        Change {
            path: a.clone(),
            before: Some(b"orig_a".to_vec()),
            after: Some(b"new_a".to_vec()),
            matched_by: None,
        },
        Change {
            path: b.clone(),
            before: Some(b"orig_b".to_vec()),
            after: None,
            matched_by: None,
        },
    ];
    let receipt = execute_with(&changes, false, |point| {
        if point == Point::Apply(1) {
            // Replace b with a fresh inode so verify_same_inode fails before delete.
            let tmp = d.path().join("b_replacement.txt");
            fs::write(&tmp, b"external_b").unwrap();
            fs::rename(&tmp, &b).unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert!(!receipt.success);
    assert_eq!(receipt.files[0].outcome, Outcome::RolledBack);
    assert_eq!(
        receipt.files[1].outcome,
        Outcome::Failed,
        "failed delete must remain Failed instead of being overwritten to RolledBack"
    );
    assert_eq!(fs::read(&a).unwrap(), b"orig_a");
}

#[test]
fn multi_file_reverse_sorted_batch_locks_all_slots_and_commits() {
    let d = tempfile::tempdir().unwrap();
    let z_del = d.path().join("z_remove.txt");
    let a_upd = d.path().join("a_update.txt");
    let m_new = d.path().join("m_create.txt");
    fs::write(&z_del, b"bye").unwrap();
    fs::write(&a_upd, b"old").unwrap();

    let changes = vec![
        Change {
            path: z_del.clone(),
            before: Some(b"bye".to_vec()),
            after: None,
            matched_by: None,
        },
        Change {
            path: a_upd.clone(),
            before: Some(b"old".to_vec()),
            after: Some(b"updated".to_vec()),
            matched_by: None,
        },
        Change {
            path: m_new.clone(),
            before: None,
            after: Some(b"created".to_vec()),
            matched_by: None,
        },
    ];

    let receipt = execute(&changes, false).unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.files.len(), 3);
    assert!(
        receipt.files.iter().all(|f| f.outcome == Outcome::Applied),
        "expected every batch entry to be Applied"
    );
    assert!(!z_del.exists());
    assert_eq!(fs::read(&a_upd).unwrap(), b"updated");
    assert_eq!(fs::read(&m_new).unwrap(), b"created");
}
