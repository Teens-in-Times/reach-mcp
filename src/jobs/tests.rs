use super::*;
fn success() -> Completion {
    Completion::Completed {
        result: TaskOutput::Files(crate::changes::Receipt {
            preview: false,
            success: true,
            crash_atomic: false,
            files: vec![],
            error: None,
        }),
    }
}
#[tokio::test]
async fn durable_retry_identity_ownership_cancel_and_restart_never_replay() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open(d.path()).unwrap();
    let (first, new) = jobs
        .start_owned("a", Kind::Write, d.path(), &("write", 1), None)
        .unwrap();
    assert!(new);
    let id = first.record.lock().unwrap().task_id;
    assert!(
        !jobs
            .start_owned("a", Kind::Write, d.path(), &("write", 1), Some(id))
            .unwrap()
            .1
    );
    assert_eq!(
        jobs.start_owned("a", Kind::Write, d.path(), &("write", 2), Some(id))
            .err()
            .unwrap()
            .code,
        Code::Conflict
    );
    assert_eq!(
        jobs.start_owned("b", Kind::Write, d.path(), &("write", 1), Some(id))
            .err()
            .unwrap()
            .code,
        Code::NotFound
    );
    let (queued, _) = jobs
        .start_owned("a", Kind::Write, d.path(), &("write", 2), None)
        .unwrap();
    jobs.cancel(&queued).unwrap();
    assert!(!jobs.running(&queued).unwrap());
    jobs.finish(
        &queued,
        Completion::Cancelled {
            result: None,
            not_started: true,
        },
    );
    let (unfinished, _) = jobs
        .start_owned("a", Kind::Shell, d.path(), &"command", None)
        .unwrap();
    let unfinished_id = unfinished.record.lock().unwrap().task_id;
    jobs.running(&first).unwrap();
    jobs.finish(&first, success());
    drop(jobs);
    let recovered = Jobs::open(d.path()).unwrap();
    assert!(matches!(
        recovered.report(&recovered.get(id).unwrap(), 0).await.phase,
        Phase::Completed { .. }
    ));
    let (retried, new) = recovered
        .start_owned("a", Kind::Shell, d.path(), &"command", Some(unfinished_id))
        .unwrap();
    assert!(!new);
    assert!(matches!(
        retried.record.lock().unwrap().phase,
        Phase::Interrupted { .. }
    ));
}
#[tokio::test]
async fn expiration_bounds_logs_and_recovery_but_retains_retry_tombstones() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        retained: 1,
        ledger: 3,
        log_bytes: 4,
        ..Default::default()
    };
    let jobs = Jobs::with_limits(d.path(), limits.clone()).unwrap();
    let first_id = Uuid::new_v4();
    let (first, _) = jobs
        .start_owned("a", Kind::Shell, d.path(), &1, Some(first_id))
        .unwrap();
    let id = first.record.lock().unwrap().task_id;
    let path = jobs.logs(id).0;
    fs::write(&path, b"too large").unwrap();
    jobs.finish(&first, success());
    assert!(matches!(
        jobs.report(&first, 0).await.phase,
        Phase::Expired {}
    ));
    assert!(!path.exists());
    assert!(
        !jobs
            .start_owned("a", Kind::Shell, d.path(), &1, Some(id))
            .unwrap()
            .1
    );
    let journal_dir = jobs.recovery_root().join(id.to_string());
    fs::create_dir_all(&journal_dir).unwrap();
    fs::write(journal_dir.join("abandoned.before"), b"before").unwrap();
    drop(jobs);
    let recovered = Jobs::with_limits(d.path(), limits).unwrap();
    assert!(!journal_dir.exists());
    assert!(
        !recovered
            .start_owned("a", Kind::Shell, d.path(), &1, Some(id))
            .unwrap()
            .1
    );
    for n in 2..=3 {
        let (t, _) = recovered
            .start_owned("a", Kind::Write, d.path(), &n, Some(Uuid::new_v4()))
            .unwrap();
        recovered.finish(&t, success());
    }
    assert_eq!(
        recovered
            .start_owned("a", Kind::Write, d.path(), &4, Some(Uuid::new_v4()))
            .err()
            .unwrap()
            .code,
        Code::CapacityExceeded
    );
}
#[tokio::test]
async fn ephemeral_expired_tasks_are_reclaimed_without_bricking_ledger() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        retained: 1,
        ledger: 3,
        ..Default::default()
    };
    let jobs = Jobs::with_limits(d.path(), limits).unwrap();
    for n in 0..8 {
        let (t, _) = jobs
            .start_owned("a", Kind::Write, d.path(), &n, None)
            .unwrap();
        jobs.finish(&t, success());
    }
    let (used, cap) = jobs.ledger_stats();
    assert_eq!(cap, 3);
    assert!(
        used <= 1,
        "expired ephemeral records should be reclaimed: {used}"
    );
}
#[tokio::test]
async fn output_wait_wakes_on_new_bytes_and_utf8_pages_keep_source_cursors() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Arc::new(Jobs::open(d.path()).unwrap());
    let (task, _) = jobs
        .start_owned("a", Kind::Shell, d.path(), &"command", None)
        .unwrap();
    jobs.running(&task).unwrap();
    let j = jobs.clone();
    let t = task.clone();
    let waiting = tokio::spawn(async move {
        j.poll(&t, 5, Some(0), Some(0), 4, false, OutputEncoding::Text)
            .await
    });
    tokio::task::yield_now().await;
    let id = task.record.lock().unwrap().task_id;
    fs::write(jobs.logs(id).0, "ab中").unwrap();
    task.streams.lock().unwrap()[0] = Some(StreamStats {
        total: 5,
        stored: 5,
    });
    task.changed.notify_waiters();
    let first = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.output.stdout.next_offset, 2);
    assert!(matches!(first.output.stdout.data,Data::Text{text,..}if text=="ab"));
    assert!(matches!(first.task.phase, Phase::Running));
    let second = jobs
        .poll(&task, 0, Some(2), Some(0), 4, false, OutputEncoding::Text)
        .await
        .unwrap();
    assert!(matches!(second.output.stdout.data,Data::Text{text,..}if text=="中"));
    assert_eq!(second.output.stdout.next_offset, 5);
}
#[test]
fn utf8_tail_trim_preserves_multibyte_char_after_invalid_prefix() {
    // 0xff invalid prefix + "a" + first 2 bytes of '中' (0xe4, 0xb8, 0xad)
    let mixed = [0xff, b'a', 0xe4, 0xb8];
    assert_eq!(trim_incomplete_utf8_tail(&mixed), &[0xff, b'a']);
    // Complete '中' stays untouched
    let complete = [0xff, b'a', 0xe4, 0xb8, 0xad];
    assert_eq!(trim_incomplete_utf8_tail(&complete), &complete);
}
#[cfg(windows)]
#[tokio::test]
async fn failed_durable_outcome_becomes_unknown_and_restart_is_interrupted() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open(d.path()).unwrap();
    let (task, _) = jobs
        .start_owned("a", Kind::Write, d.path(), &1, None)
        .unwrap();
    let id = task.record.lock().unwrap().task_id;
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(jobs.root.join(format!("{id}.json")))
        .unwrap();
    jobs.finish(&task, success());
    assert!(matches!(
        jobs.report(&task, 0).await.phase,
        Phase::Unknown {
            error: Failure {
                code: Code::DurabilityLost,
                ..
            },
            ..
        }
    ));
    drop(lock);
    drop(jobs);
    let recovered = Jobs::open(d.path()).unwrap();
    assert!(matches!(
        recovered.report(&recovered.get(id).unwrap(), 0).await.phase,
        Phase::Interrupted { .. }
    ));
    assert!(
        !recovered
            .start_owned("a", Kind::Write, d.path(), &1, Some(id))
            .unwrap()
            .1
    );
}

#[test]
fn clean_terminal_noise_strips_ansi_and_collapses_cr_progress_bars() {
    let noisy =
        "\x1b[32mBuilding\x1b[0m\r\nframe=10\rframe=50\rframe=100\r\n\x1b]0;title\x07done\n";
    let cleaned = clean_terminal_noise(noisy);
    assert_eq!(cleaned, "Building\r\nframe=100\r\ndone\n");
    // Plain CRLF text without ANSI or interior CR stays identical
    assert_eq!(clean_terminal_noise("a\r\nb\r\n"), "a\r\nb\r\n");
}

#[tokio::test]
async fn balanced_ndjson_ledger_and_flat_journal_survive_restart_and_truncated_tail() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open_with_durability(d.path(), Durability::Balanced).unwrap();
    let (t1, created) = jobs
        .start_owned_with_phase_internal("alice", Kind::Edit, d.path(), &1, None, None, true)
        .unwrap();
    assert!(created);
    let id1 = t1.record.lock().unwrap().task_id;
    let rep = jobs.finish_and_snapshot(
        &t1,
        Completion::Completed {
            result: TaskOutput::Files(changes::Receipt {
                preview: false,
                success: true,
                crash_atomic: true,
                files: vec![],
                error: None,
            }),
        },
    );
    assert!(matches!(rep.phase, Phase::Completed { .. }));

    // Simulate a torn line-2 write on a second task: restart must recover line 1 and mark Interrupted.
    let (t2, _) = jobs
        .start_owned_with_phase_internal("alice", Kind::Write, d.path(), &2, None, None, true)
        .unwrap();
    let id2 = t2.record.lock().unwrap().task_id;
    {
        use std::io::Write;
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join("tasks").join(format!("{id2}.json")))
            .unwrap();
        f.write_all(b"{\"phase\":{\"status\":\"completed\" TRUNCATED")
            .unwrap();
    }
    drop(jobs);

    let reopened = Jobs::open_with_durability(d.path(), Durability::Balanced).unwrap();
    assert!(matches!(
        reopened.report(&reopened.get(id1).unwrap(), 0).await.phase,
        Phase::Completed { .. }
    ));
    assert!(matches!(
        reopened.report(&reopened.get(id2).unwrap(), 0).await.phase,
        Phase::Interrupted { .. }
    ));
}

#[tokio::test]
async fn expired_tombstone_conflict_and_not_started_cancel_accounting() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        retained: 1,
        ledger: 4,
        log_bytes: 4,
        ..Default::default()
    };
    let jobs = Jobs::with_limits(d.path(), limits).unwrap();

    // 1. Explicit operation_id that expires gets compacted into `ExpiredTombstone`:
    //    same fingerprint returns the Expired task without replaying; mismatched payload returns Conflict.
    let op_id = Uuid::new_v4();
    let (t1, created) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &("cmd", 1), Some(op_id))
        .unwrap();
    assert!(created);
    fs::write(jobs.logs(op_id).0, b"too large to retain").unwrap();
    jobs.finish(&t1, success());
    assert!(matches!(jobs.report(&t1, 0).await.phase, Phase::Expired {}));

    let (retry_same, retry_created) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &("cmd", 1), Some(op_id))
        .unwrap();
    assert!(!retry_created);
    assert!(matches!(
        jobs.report(&retry_same, 0).await.phase,
        Phase::Expired {}
    ));

    let conflict = jobs
        .start_owned("alice", Kind::Shell, d.path(), &("cmd", 2), Some(op_id))
        .err()
        .unwrap();
    assert_eq!(conflict.code, Code::Conflict);

    // 2. Finishing a never-started cancelled Shell task marks `log_sizes_known = true`.
    let (t2, _) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &("cmd", 3), None)
        .unwrap();
    assert!(!t2.log_sizes_known.load(Ordering::Acquire));
    jobs.finish(
        &t2,
        Completion::Cancelled {
            result: None,
            not_started: true,
        },
    );
    let cancelled = jobs.report(&t2, 0).await;
    assert!(matches!(
        cancelled.phase,
        Phase::Cancelled {
            not_started: true,
            ..
        }
    ));
    assert!(t2.log_sizes_known.load(Ordering::Acquire));
}
