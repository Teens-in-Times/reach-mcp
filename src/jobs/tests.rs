use super::output::Data;
use super::record::CommandOutput;
use super::*;
use crate::{
    changes,
    error::{Code, Failure},
    operation::Kind,
    types::Durability,
};
use std::{
    fs::{self, OpenOptions},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn success() -> Completion {
    Completion::Completed {
        result: TaskOutput::Files(crate::changes::Receipt {
            preview: false,
            success: true,
            crash_atomic: false,
            files: vec![],
            error: None,
            cwd: None,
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
                cwd: None,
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

#[tokio::test]
async fn load_record_tolerates_truncated_trailing_utf8_delta() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open_with_durability(d.path(), Durability::Balanced).unwrap();
    let (t, _) = jobs
        .start_owned_with_phase_internal("alice", Kind::Write, d.path(), &10, None, None, true)
        .unwrap();
    let id = t.record.lock().unwrap().task_id;
    {
        use std::io::Write;
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.path().join("tasks").join(format!("{id}.json")))
            .unwrap();
        // Torn line 2 containing incomplete multi-byte UTF-8 sequence.
        f.write_all(&[b'{', b'"', 0xE4, 0xB8]).unwrap();
    }
    drop(jobs);
    let reopened = Jobs::open_with_durability(d.path(), Durability::Balanced).unwrap();
    assert!(matches!(
        reopened.report(&reopened.get(id).unwrap(), 0).await.phase,
        Phase::Interrupted { .. }
    ));
}

#[tokio::test]
async fn active_task_guard_finishes_unfinished_task_on_drop_and_releases_quota() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        active: 1,
        per_owner: 1,
        ..Default::default()
    };
    let jobs = Arc::new(Jobs::with_limits(d.path(), limits).unwrap());
    let (t, _) = jobs
        .start_owned("alice", Kind::Write, d.path(), &1, None)
        .unwrap();
    assert_eq!(jobs.active_count(), 1);
    {
        let _guard = ActiveTaskGuard::new(jobs.clone(), t.clone());
        // Drop without finishing (simulating panic/early abort).
    }
    assert_eq!(jobs.active_count(), 0);
    assert!(matches!(
        jobs.report(&t, 0).await.phase,
        Phase::Failed { .. }
    ));
    // Quota is released and new work can proceed immediately.
    let (_t2, created) = jobs
        .start_owned("alice", Kind::Write, d.path(), &2, None)
        .unwrap();
    assert!(created);
}

#[tokio::test]
async fn poll_single_stream_offset_and_tail_watermark_avoid_spurious_wakeup() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Arc::new(Jobs::open(d.path()).unwrap());
    let (task, _) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &"cmd", None)
        .unwrap();
    jobs.running(&task).unwrap();
    let id = task.record.lock().unwrap().task_id;
    // Seed stderr with existing bytes while stdout is still empty.
    fs::write(jobs.logs(id).1, b"warn").unwrap();
    task.streams.lock().unwrap()[1] = Some(StreamStats {
        total: 4,
        stored: 4,
    });

    // Waiting on stdout only (`out: Some(0), err: None`) must NOT return immediately due to stderr.
    let j = jobs.clone();
    let t = task.clone();
    let waiter = tokio::spawn(async move {
        j.poll(&t, 5, Some(0), None, 64, false, OutputEncoding::Text)
            .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !waiter.is_finished(),
        "stdout-only poll woke up spuriously on stderr bytes"
    );
    fs::write(jobs.logs(id).0, b"hello").unwrap();
    task.streams.lock().unwrap()[0] = Some(StreamStats {
        total: 5,
        stored: 5,
    });
    task.changed.notify_waiters();
    let rep = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(rep.output.stdout.next_offset, 5);

    // Waiting with `tail: true, out: None, err: None` must wait on the initial watermark.
    let j2 = jobs.clone();
    let t2 = task.clone();
    let tail_waiter = tokio::spawn(async move {
        j2.poll(&t2, 5, None, None, 64, true, OutputEncoding::Text)
            .await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !tail_waiter.is_finished(),
        "tail poll busy-spun on already-existing bytes"
    );
    fs::write(jobs.logs(id).0, b"hello world").unwrap();
    task.streams.lock().unwrap()[0] = Some(StreamStats {
        total: 11,
        stored: 11,
    });
    task.changed.notify_waiters();
    let rep2 = tokio::time::timeout(Duration::from_secs(2), tail_waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(rep2.output.stdout.next_offset, 11);
}

#[tokio::test]
async fn ephemeral_cleanup_removes_both_flat_and_dir_recovery_and_reclaims_ledger() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        retained: 1,
        ledger: 2,
        ..Default::default()
    };
    let jobs = Jobs::with_limits(d.path(), limits).unwrap();
    let (t1, _) = jobs
        .start_owned("alice", Kind::Write, d.path(), &1, None)
        .unwrap();
    let id1 = t1.record.lock().unwrap().task_id;
    // Plant both a flat recovery file and a leftover recovery directory for t1.
    let flat_rec = jobs.recovery_root().join(format!("{id1}.json"));
    let dir_rec = jobs.recovery_root().join(id1.to_string());
    fs::write(&flat_rec, b"{}\n").unwrap();
    fs::create_dir_all(&dir_rec).unwrap();
    fs::write(dir_rec.join("0.before"), b"old").unwrap();
    jobs.finish(&t1, success());
    tokio::time::sleep(Duration::from_millis(5)).await;

    // Second task finishes -> t1 is evicted; both recovery artifacts must be removed.
    let (t2, _) = jobs
        .start_owned("alice", Kind::Write, d.path(), &2, None)
        .unwrap();
    jobs.finish(&t2, success());
    jobs.cleanup_sync().unwrap();
    assert!(!flat_rec.exists());
    assert!(!dir_rec.exists());

    // Third task must succeed without CapacityExceeded because t1 was reclaimed.
    let (_t3, created) = jobs
        .start_owned("alice", Kind::Write, d.path(), &3, None)
        .unwrap();
    assert!(created);
}

#[tokio::test]
async fn durability_lost_preserves_command_output_for_timed_out_and_cancelled() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open_with_durability(d.path(), Durability::Balanced).unwrap();
    let (t, _) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &"slow", None)
        .unwrap();
    let id = t.record.lock().unwrap().task_id;
    // Remove the task record file so `persist_delta` fails with NotFound -> DurabilityLost.
    fs::remove_file(jobs.root.join(format!("{id}.json"))).unwrap();
    let cmd_out = Box::new(CommandOutput {
        exit_code: None,
        pid: Some(42),
        stdout: "partial".into(),
        stderr: String::new(),
        stdout_tail: None,
        stderr_tail: None,
        stdout_bytes: 7,
        stderr_bytes: 0,
        stdout_stored: 7,
        stderr_stored: 0,
        stdout_next_offset: 7,
        stderr_next_offset: 0,
        stdout_encoding_errors: false,
        stderr_encoding_errors: false,
        output_truncated: false,
        logs_truncated: false,
        error_context: vec![],
        hint: None,
    });
    jobs.finish(&t, Completion::TimedOut { result: cmd_out });
    let rep = jobs.report(&t, 0).await;
    assert!(matches!(
        rep.phase,
        Phase::Unknown {
            error: Failure {
                code: Code::DurabilityLost,
                ..
            },
            result: Some(TaskOutput::Command(ref c)),
        } if c.stdout == "partial"
    ));
}

#[tokio::test]
async fn jobs_input_lock_acquisition_is_bounded_by_timeout() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Arc::new(Jobs::open(d.path()).unwrap());
    let (task, _) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &"stdin-lock", None)
        .unwrap();
    // Hold the stdin mutex guard to simulate a slow/wedged concurrent write.
    let _held = task.stdin.clone().lock_owned().await;
    let err = jobs
        .input_with_timeout(&task, "hello", false, Duration::from_millis(80))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::Io);
}

#[tokio::test]
async fn jobs_shutdown_cancels_active_tasks_closes_slots_and_rejects_late_submissions() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Jobs::open(d.path()).unwrap();
    let (t1, created) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &"long-task", None)
        .unwrap();
    assert!(created);
    assert!(!t1.cancel.is_cancelled());
    assert!(!jobs.slots.is_closed());

    jobs.shutdown();

    assert!(t1.cancel.is_cancelled());
    assert!(jobs.slots.is_closed());
    let err = jobs
        .start_owned("alice", Kind::Write, d.path(), &"late-task", None)
        .err()
        .unwrap();
    assert_eq!(err.code, Code::InvalidState);
}

#[tokio::test]
async fn cleanup_pass_and_recount_skip_unaccounted_tasks_between_finish_phases() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        retained: 1,
        ledger: 10,
        ..Default::default()
    };
    let jobs = Jobs::with_limits(d.path(), limits).unwrap();

    // First task finishes normally -> accounted = true, retained_count = 1.
    let (t1, _) = jobs
        .start_owned("alice", Kind::Write, d.path(), &1, None)
        .unwrap();
    jobs.finish(&t1, success());
    assert!(t1.accounted.load(Ordering::Acquire));

    // Second task simulates the window between finish() Phase 1 (terminal on disk/record)
    // and Phase 2 (accounted = true under registry lock).
    let (t2, _) = jobs
        .start_owned("alice", Kind::Write, d.path(), &2, None)
        .unwrap();
    let id2 = t2.record.lock().unwrap().task_id;
    {
        let mut r = t2.record.lock().unwrap();
        r.phase = success().into();
        r.finished_ms = Some(now());
    }
    assert!(!t2.accounted.load(Ordering::Acquire));

    // cleanup_sync() must skip the unaccounted task and neither evict it nor count it.
    jobs.cleanup_sync().unwrap();
    {
        let reg = jobs.registry.lock().unwrap();
        assert!(reg.tasks.contains_key(&id2));
        assert_eq!(reg.retained_count, 1);
    }
    assert!(matches!(
        t2.record.lock().unwrap().phase,
        Phase::Completed { .. }
    ));
}

#[tokio::test]
async fn report_and_poll_cancellable_exit_promptly_when_request_ct_cancelled() {
    let d = tempfile::tempdir().unwrap();
    let jobs = Arc::new(Jobs::open(d.path()).unwrap());
    let (task, _) = jobs
        .start_owned("alice", Kind::Shell, d.path(), &"long-poll", None)
        .unwrap();
    jobs.running(&task).unwrap();

    // 1. report_cancellable exits promptly on ct.cancel()
    let ct_report = CancellationToken::new();
    let ct_trigger = ct_report.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        ct_trigger.cancel();
    });
    let started = std::time::Instant::now();
    let rep = jobs.report_cancellable(&task, 300, Some(&ct_report)).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(rep.phase, Phase::Running));

    // 2. poll_cancellable exits promptly with Interrupted on ct.cancel()
    let ct_poll = CancellationToken::new();
    let ct_trigger2 = ct_poll.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        ct_trigger2.cancel();
    });
    let started2 = std::time::Instant::now();
    let err = jobs
        .poll_cancellable(
            &task,
            300,
            Some(0),
            Some(0),
            1024,
            false,
            OutputEncoding::Text,
            Some(&ct_poll),
        )
        .await
        .unwrap_err();
    assert!(started2.elapsed() < Duration::from_secs(2));
    assert_eq!(err.code, Code::Interrupted);
}
