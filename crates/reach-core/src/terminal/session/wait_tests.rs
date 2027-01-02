use super::super::ops::advance_wait_progress;
use super::*;

fn make_pty_session(root: &std::path::Path) -> (Uuid, Arc<Session>) {
    let id = Uuid::new_v4();
    let ts = now();
    let record = Record {
        terminal_id: id,
        pty: true,
        owner: "alice".into(),
        cwd: root.to_path_buf(),
        program: "test".into(),
        pid: None,
        state: State::Running,
        rows: 24,
        cols: 80,
        created_ms: ts,
        last_client_ms: ts,
        ended_ms: None,
        exit_code: None,
        output_closed: false,
        output_expired: false,
        error: None,
        fingerprint: format!("fp-{id}"),
        close_reason: None,
        caller_id: false,
        screen: None,
        stream: None,
    };
    let s = Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)));
    (id, s)
}

#[test]
fn subsequent_pty_wait_for_ignores_stale_scrollback_on_screen_bump() {
    let d = tempfile::tempdir().unwrap();
    let (id, s) = make_pty_session(d.path());
    let proc_id = crate::types::format_proc_id(id);

    let (v1, turn1_end) = {
        let mut o = lock_or_recover(&s.output);
        let o = o.as_mut().unwrap();
        o.push(b"TURN1_DONE\r\n");
        for i in 0..30 {
            o.push(format!("line {i}\r\n").as_bytes());
        }
        let sc = o
            .screen_with_options(None, 0, 120, 200, true)
            .unwrap()
            .unwrap();
        assert!(sc.scrollback.iter().any(|l| l.contains("TURN1_DONE")));
        (sc.version, o.end())
    };
    s.advance_last_wait_screen(turn1_end, v1.clone());

    let first_args = ProcReadArgs {
        id: proc_id.clone(),
        view: Some(View::Screen),
        scrollback: crate::types::Number::new(200),
        wait_for: Some("TURN1_DONE".into()),
        ..Default::default()
    };
    let first_pred = parse_wait_for(first_args.wait_for.as_deref()).unwrap();
    let (first_cfg, _) = WaitConfig::from_args(&first_args, &s, first_pred, 60);
    assert!(!first_cfg.scan_stream_only_for_wait);
    let mut first_matcher = WaitMatchState::new(first_cfg.cursor, first_cfg.cursor);
    let first_sample = sample_output_once(&s, &first_cfg, true, false, &mut first_matcher).unwrap();
    assert!(
        first_matcher.is_hit(
            first_cfg.wait_for.as_ref(),
            State::Running,
            false,
            first_sample.stream.as_ref(),
            (!first_cfg.scan_stream_only_for_wait)
                .then_some(first_sample.screen.as_ref())
                .flatten(),
        )
    );

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"still working...\r\n");
    }

    let second_args = ProcReadArgs {
        id: proc_id,
        view: Some(View::Screen),
        cursor: Some(turn1_end),
        since_screen: Some(v1),
        scrollback: crate::types::Number::new(200),
        wait_for: Some("TURN1_DONE".into()),
        ..Default::default()
    };
    let second_pred = parse_wait_for(second_args.wait_for.as_deref()).unwrap();
    let (second_cfg, _) = WaitConfig::from_args(&second_args, &s, second_pred, 60);
    assert!(second_cfg.scan_stream_only_for_wait);
    let mut second_matcher = WaitMatchState::new(second_cfg.cursor, second_cfg.cursor);
    let second_sample =
        sample_output_once(&s, &second_cfg, true, false, &mut second_matcher).unwrap();
    assert!(
        second_sample
            .screen
            .as_ref()
            .is_some_and(|sc| sc.scrollback.iter().any(|l| l.contains("TURN1_DONE")))
    );
    assert!(
        !second_matcher.is_hit(
            second_cfg.wait_for.as_ref(),
            State::Running,
            false,
            second_sample.stream.as_ref(),
            (!second_cfg.scan_stream_only_for_wait)
                .then_some(second_sample.screen.as_ref())
                .flatten(),
        )
    );

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"TURN1_DONE\r\n");
    }
    let third_sample =
        sample_output_once(&s, &second_cfg, true, false, &mut second_matcher).unwrap();
    assert!(
        second_matcher.is_hit(
            second_cfg.wait_for.as_ref(),
            State::Running,
            false,
            third_sample.stream.as_ref(),
            (!second_cfg.scan_stream_only_for_wait)
                .then_some(third_sample.screen.as_ref())
                .flatten(),
        )
    );
}

#[test]
fn direct_read_without_advancing_baseline_does_not_scan_from_zero() {
    let d = tempfile::tempdir().unwrap();
    let (id, s) = make_pty_session(d.path());
    let proc_id = crate::types::format_proc_id(id);

    let v1 = {
        let mut o = lock_or_recover(&s.output);
        let o = o.as_mut().unwrap();
        o.push(b"OLD_DONE\r\n");
        o.screen_with_options(None, 0, 120, 200, true)
            .unwrap()
            .unwrap()
            .version
    };
    let args = ProcReadArgs {
        id: proc_id.clone(),
        view: Some(View::Screen),
        since_screen: Some(v1.clone()),
        wait_for: Some("OLD_DONE".into()),
        ..Default::default()
    };
    let pred = parse_wait_for(args.wait_for.as_deref()).unwrap();
    let (cfg, _) = WaitConfig::from_args(&args, &s, pred.clone(), 60);
    assert!(!cfg.scan_stream_only_for_wait);

    let end = lock_or_recover(&s.output).as_ref().unwrap().end();
    s.advance_last_wait_screen(end, v1.clone());
    let (cfg2, _) = WaitConfig::from_args(&args, &s, pred, 60);
    assert!(cfg2.scan_stream_only_for_wait);
    assert_eq!(cfg2.cursor, end);

    let mut matcher = WaitMatchState::new(cfg2.cursor, cfg2.cursor);
    let sample = sample_output_once(&s, &cfg2, true, false, &mut matcher).unwrap();
    assert!(
        !matcher.is_hit(
            cfg2.wait_for.as_ref(),
            State::Running,
            false,
            sample.stream.as_ref(),
            (!cfg2.scan_stream_only_for_wait)
                .then_some(sample.screen.as_ref())
                .flatten(),
        )
    );
}

#[tokio::test]
async fn timed_out_pty_wait_for_preserves_split_marker_overlap() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    let (v1, turn1_end) = {
        let mut o = lock_or_recover(&s.output);
        let o = o.as_mut().unwrap();
        o.push(b"prompt>\r\n");
        let sc = o
            .screen_with_options(None, 0, 120, 200, true)
            .unwrap()
            .unwrap();
        (sc.version, o.end())
    };
    s.advance_last_wait_screen(turn1_end, v1);
    s.last_wait_cursor.store(turn1_end, Ordering::Release);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"DO");
    }
    let turn2 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(250),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(turn2.end_cursor, turn1_end + 2);
    assert!(s.last_wait_cursor.load(Ordering::Acquire) <= turn1_end);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"NE\r\n");
    }
    let turn3 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(1000),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert!(
        turn3
            .screen
            .as_ref()
            .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
    );
}

#[tokio::test]
async fn first_turn_timed_out_pty_wait_for_preserves_split_marker_overlap() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"prompt>\r\nDO");
    }
    let turn1 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(250),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(turn1.end_cursor, 11);
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"NE\r\n");
    }
    let turn2 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(1000),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert!(
        turn2
            .screen
            .as_ref()
            .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
    );
}

#[tokio::test]
async fn advance_wait_progress_preserves_wait_for_overlap_when_stream_is_present() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    let (sc, st, sampled_end) = {
        let mut o = lock_or_recover(&s.output);
        let o = o.as_mut().unwrap();
        o.push(b"prompt>\r\nDO");
        let sc = o
            .screen_with_options(None, 0, 120, 200, true)
            .unwrap()
            .unwrap();
        let st = o.stream(0, 4096).unwrap();
        (sc, st, o.end())
    };
    assert_eq!(sampled_end, 11);
    assert_eq!(st.next_cursor, 11);

    advance_wait_progress(&s, 8, Some(u64::MAX), Some(&sc), Some(&st), true);
    assert_eq!(
        s.last_wait_cursor.load(Ordering::Acquire),
        8,
        "stream.next_cursor must not clobber wait_for overlap rollback"
    );

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"NE\r\n");
    }
    let follow = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(1000),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert!(
        follow
            .screen
            .as_ref()
            .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
    );
}

fn make_non_pty_session(root: &std::path::Path) -> (Uuid, Arc<Session>) {
    let id = Uuid::new_v4();
    let ts = now();
    let record = Record {
        terminal_id: id,
        pty: false,
        owner: "alice".into(),
        cwd: root.to_path_buf(),
        program: "test".into(),
        pid: None,
        state: State::Running,
        rows: 24,
        cols: 80,
        created_ms: ts,
        last_client_ms: ts,
        ended_ms: None,
        exit_code: None,
        output_closed: false,
        output_expired: false,
        error: None,
        fingerprint: format!("fp-{id}"),
        close_reason: None,
        caller_id: false,
        screen: None,
        stream: None,
    };
    let s = Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)));
    (id, s)
}

#[tokio::test]
async fn non_pty_wait_for_timeout_does_not_replay_tail_on_plain_wait() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_non_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"hello DO");
    }
    let t1 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(250),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        t1.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("hello DO")
    );
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

    let t2 = mgr
        .wait_proc_cancellable("alice", &proc_id, Some(0), None, None)
        .await
        .unwrap();
    assert_eq!(
        t2.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("")
    );
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"NE\n");
    }
    let t3 = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(1000),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        t3.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("NE\n")
    );
    assert_eq!(t3.end_cursor, 11);
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 11);
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), u64::MAX);
}

#[test]
fn wait_clock_keeps_exit_grace_when_wait_for_unmatched_on_eof() {
    let now_inst = tokio::time::Instant::now();
    let mut clock = WaitClock::new(now_inst + Duration::from_secs(5));
    let (eff, should_return) = clock.evaluate(WaitTick {
        state: State::Running,
        output_closed: true,
        changed: true,
        wait_for_hit: false,
        has_wait_for: true,
        ignores_output_eof_while_active: false,
        abort_on_process_exit: false,
        settle_ms: 0,
        cur_end: 10,
        now_inst,
        ct_cancelled: false,
    });
    assert!(!should_return);
    assert_eq!(eff, now_inst + Duration::from_millis(500));
}

#[test]
fn wait_clock_drain_deadline_grants_at_least_500ms_after_exit() {
    let now_inst = tokio::time::Instant::now();
    let mut short_clock = WaitClock::new(now_inst + Duration::from_millis(50));
    let (short_eff, short_ret) = short_clock.evaluate(WaitTick {
        state: State::Exited,
        output_closed: false,
        changed: false,
        wait_for_hit: false,
        has_wait_for: false,
        ignores_output_eof_while_active: false,
        abort_on_process_exit: false,
        settle_ms: 0,
        cur_end: 0,
        now_inst,
        ct_cancelled: false,
    });
    assert!(!short_ret);
    assert_eq!(short_eff, now_inst + Duration::from_millis(500));

    let mut long_clock = WaitClock::new(now_inst + Duration::from_millis(2000));
    let (long_eff, long_ret) = long_clock.evaluate(WaitTick {
        state: State::Exited,
        output_closed: false,
        changed: false,
        wait_for_hit: false,
        has_wait_for: false,
        ignores_output_eof_while_active: false,
        abort_on_process_exit: false,
        settle_ms: 0,
        cur_end: 0,
        now_inst,
        ct_cancelled: false,
    });
    assert!(!long_ret);
    assert_eq!(long_eff, now_inst + Duration::from_millis(2000));
}

#[tokio::test]
async fn non_pty_plain_wait_advancing_cursor_clears_stale_scan_rollback() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_non_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"hello DO");
    }
    let _ = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(50),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"NE_old\n");
    }
    let plain = mgr
        .wait_proc_cancellable("alice", &proc_id, Some(0), None, None)
        .await
        .unwrap();
    assert_eq!(
        plain.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("NE_old\n")
    );
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 15);
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), u64::MAX);

    let late = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(50),
            None,
            Some("DONE".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        late.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("")
    );
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 12);
}

#[tokio::test]
async fn non_pty_short_wait_for_clamps_longer_previous_scan_rollback() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_non_pty_session(d.path());
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    let proc_id = crate::types::format_proc_id(id);

    {
        let mut o = lock_or_recover(&s.output);
        o.as_mut().unwrap().push(b"OK_padding_12345");
    }
    let _ = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(50),
            None,
            Some("LONG_MARKER_1234".into()),
            None,
        )
        .await
        .unwrap();
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 16);
    assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 1);

    let started = std::time::Instant::now();
    let _ = mgr
        .wait_proc_cancellable_with_match(
            "alice",
            &proc_id,
            Some(80),
            None,
            Some("OK".into()),
            None,
        )
        .await
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(40),
        "short wait_for must not immediately false-match already-delivered 'OK'"
    );
}

#[test]
fn sample_output_once_skips_vt100_snapshot_until_wait_for_matches_and_decouples_expired_lock() {
    let d = tempfile::tempdir().unwrap();
    let (id, s) = make_pty_session(d.path());
    let proc_id = crate::types::format_proc_id(id);

    // Seed baseline screen version so subsequent PTY `wait_for` uses `scan_stream_only_for_wait`.
    let (v0, end0) = {
        let mut guard = lock_or_recover(&s.output);
        let o = guard.as_mut().unwrap();
        o.push(b"PS C:\\> ");
        let sc = o
            .screen_with_options(None, 0, 120, 200, true)
            .unwrap()
            .unwrap();
        (sc.version, o.end())
    };
    s.advance_last_wait_screen(end0, v0.clone());

    let args = ProcReadArgs {
        id: proc_id,
        view: Some(View::Both),
        cursor: Some(end0),
        since_screen: Some(v0),
        scrollback: crate::types::Number::new(200),
        wait_ms: crate::types::Number::new(30_000),
        wait_for: Some("/BUILD_OK_\\d+/".into()),
        ..Default::default()
    };
    let pred = parse_wait_for(args.wait_for.as_deref()).unwrap();
    let (cfg, _) = WaitConfig::from_args(&args, &s, pred, 60);
    assert!(cfg.scan_stream_only_for_wait);
    let mut matcher = WaitMatchState::new(cfg.cursor, cfg.cursor);

    // Push 10 unmatched intermediate chunks: `sample_output_once` must NOT compute `screen_version`
    // or extract 200 lines of scrollback (`version_cache` stays `None`).
    for idx in 0..10 {
        {
            let mut guard = lock_or_recover(&s.output);
            guard
                .as_mut()
                .unwrap()
                .push(format!("compiling crate {idx}...\r\n").as_bytes());
            assert!(!guard.as_ref().unwrap().has_cached_screen_version());
        }
        let inter = sample_output_once(&s, &cfg, true, true, &mut matcher).unwrap();
        assert!(inter.screen.is_none());
        assert!(inter.stream.is_none());
        assert!(
            !lock_or_recover(&s.output)
                .as_ref()
                .unwrap()
                .has_cached_screen_version(),
            "intermediate unmatched tick must skip vt100 screen_with_options"
        );
    }

    // Now push the matching chunk: `sample_output_once` materializes both `screen` and `stream`!
    {
        let mut guard = lock_or_recover(&s.output);
        guard.as_mut().unwrap().push(b"done: BUILD_OK_2026\r\n");
    }
    let hit_sample = sample_output_once(&s, &cfg, true, true, &mut matcher).unwrap();
    assert!(hit_sample.screen.is_some());
    assert!(
        hit_sample
            .stream
            .as_ref()
            .and_then(|st| st.text.as_deref())
            .is_some_and(|t| t.contains("BUILD_OK_2026"))
    );
    assert!(
        lock_or_recover(&s.output)
            .as_ref()
            .unwrap()
            .has_cached_screen_version()
    );

    // Brand-new PTY (`cursor == 0`) with `since_screen: Some(v_blank)` (as used by `proc_send`
    // before any output arrives) also sets `scan_stream_only_for_wait` and skips intermediate
    // `screen_with_options` calls until `wait_for` matches.
    let (fresh_id, fresh_s) = make_pty_session(d.path());
    let fresh_blank_ver = lock_or_recover(&fresh_s.output)
        .as_mut()
        .unwrap()
        .screen_version();
    let fresh_args = ProcReadArgs {
        id: crate::types::format_proc_id(fresh_id),
        view: Some(View::Screen),
        cursor: Some(0),
        since_screen: Some(fresh_blank_ver),
        wait_ms: crate::types::Number::new(30_000),
        wait_for: Some("/READY_PROMPT/".into()),
        ..Default::default()
    };
    let fresh_pred = parse_wait_for(fresh_args.wait_for.as_deref()).unwrap();
    let (fresh_cfg, _) = WaitConfig::from_args(&fresh_args, &fresh_s, fresh_pred, 60);
    assert!(fresh_cfg.scan_stream_only_for_wait);
    let mut fresh_matcher = WaitMatchState::new(fresh_cfg.cursor, fresh_cfg.cursor);
    lock_or_recover(&fresh_s.output)
        .as_mut()
        .unwrap()
        .push(b"booting...\r\n");
    let fresh_inter =
        sample_output_once(&fresh_s, &fresh_cfg, true, true, &mut fresh_matcher).unwrap();
    assert!(fresh_inter.screen.is_none());
    assert!(
        !lock_or_recover(&fresh_s.output)
            .as_ref()
            .unwrap()
            .has_cached_screen_version()
    );

    // `expected_screen` conflict combined with `wait_for` is caught deterministically.
    let conflict_args = ProcReadArgs {
        id: crate::types::format_proc_id(fresh_id),
        view: Some(View::Screen),
        expected_screen: Some("stale-version".into()),
        wait_ms: crate::types::Number::new(5_000),
        wait_for: Some("/READY_PROMPT/".into()),
        ..Default::default()
    };
    let conflict_pred = parse_wait_for(conflict_args.wait_for.as_deref()).unwrap();
    let (conflict_cfg, _) = WaitConfig::from_args(&conflict_args, &fresh_s, conflict_pred, 60);
    let mut conflict_matcher = WaitMatchState::new(conflict_cfg.cursor, conflict_cfg.cursor);
    let conflict_err =
        match sample_output_once(&fresh_s, &conflict_cfg, true, true, &mut conflict_matcher) {
            Ok(_) => panic!("expected screen pagination conflict"),
            Err(e) => e,
        };
    assert_eq!(conflict_err.code, Code::Conflict);

    // Expired output (`None`) drops `s.output` cleanly before reading `s.record` and returns `OutputExpired`.
    *lock_or_recover(&s.output) = None;
    lock_or_recover(&s.record).state = State::IdleExpired;
    let err = match sample_output_once(&s, &cfg, true, false, &mut matcher) {
        Ok(_) => panic!("expected OutputExpired"),
        Err(e) => e,
    };
    assert_eq!(err.code, Code::OutputExpired);
}

#[test]
fn slash_regex_distinguishes_unix_paths_escaped_slashes_and_flags() {
    for literal_path in [
        "/usr/bin/python",
        "/tmp/foo/i",
        "/var/log/m",
        "/opt/app/s",
        "/etc/conf/ims",
        "/bin/ii",
        "plain_substring",
    ] {
        match parse_wait_for(Some(literal_path)).expect("must parse as literal") {
            Some(WaitPredicate::Literal(lit)) => assert_eq!(lit, literal_path),
            other => panic!(
                "expected Literal for {literal_path:?}, got {}",
                other.is_some()
            ),
        }
    }

    match parse_wait_for(Some(r"/\/api\/v1\/ready/i")).expect("escaped slash regex") {
        Some(WaitPredicate::Regex(c)) => assert!(c.regex.is_match("/API/V1/READY")),
        _ => panic!("expected Regex"),
    }
    match parse_wait_for(Some(r"/^PROMPT>\s*$/im")).expect("multiline crlf regex") {
        Some(WaitPredicate::Regex(c)) => {
            assert!(c.multiline_window);
            assert!(
                c.regex.is_match(
                    "header\r\nnprompt> \r\n"
                        .replace("nprompt", "prompt")
                        .as_str()
                )
            );
        }
        _ => panic!("expected Regex"),
    }
    assert!(parse_wait_for(Some("//")).is_err());
    assert!(parse_wait_for(Some("/[unclosed/")).is_err());
    assert!(parse_wait_for(Some("port:0")).is_err());
    assert!(parse_wait_for(Some("port:65536")).is_err());
}

#[test]
fn strip_ansi_with_offset_preserves_multibyte_utf8_across_cursor() {
    // "\x1b[32m你好\x1b[0m" -> '你' (3 bytes: E4 BD A0), '好' (3 bytes: E5 A5 BD)
    let raw = "\x1b[32m你好世界\x1b[0m".as_bytes();
    // Offset 5 is start of '你', offset 8 is start of '好', offset 9 & 10 are interior bytes of '好'!
    for interior in [8usize, 9, 10] {
        let (clean, min_pos) = strip_ansi_bytes_with_offset(raw, interior);
        assert_eq!(clean, "你好世界");
        assert!(!clean.contains('\u{FFFD}'));
        // Snaps cleanly to start of '好' (byte 3 in "你好世界")!
        assert_eq!(min_pos, "你".len());
    }
    // Offset 11 is start of '世' -> '好' was fully pre-cursor so min_pos == "你好".len() == 6
    let (clean_after, min_after) = strip_ansi_bytes_with_offset(raw, 11);
    assert_eq!(clean_after, "你好世界");
    assert_eq!(min_after, "你好".len());
}

#[test]
fn regex_cache_evicts_over_32_and_skips_patterns_over_1kib() {
    for idx in 0..40 {
        let pat = format!("/token_{idx}_\\d+/");
        assert!(matches!(
            parse_wait_for(Some(&pat)).unwrap(),
            Some(WaitPredicate::Regex(_))
        ));
    }
    let store =
        WAIT_REGEX_CACHE.get_or_init(|| Mutex::new(hashlink::LruCache::new(WAIT_FOR_CACHE_MAX)));
    assert!(lock_or_recover(store).len() <= 32);

    let large_pat = format!("/{}/", "a".repeat(1_100));
    assert!(large_pat.len() > 1_024);
    assert!(matches!(
        parse_wait_for(Some(&large_pat)).unwrap(),
        Some(WaitPredicate::Regex(_))
    ));
    assert!(
        !lock_or_recover(store).contains_key(&large_pat),
        "> 1 KiB pattern must not be cached"
    );
}

#[test]
fn bug19_zero_width_regex_never_matches_stale_pre_cursor_or_ansi_only_post_cursor_bytes() {
    let mut out = Output::new(24, 80, 64 * 1024);
    let _ = out.push(b"stale prompt line\n");
    let min_cursor = out.end();
    let mut scan_anchor = min_cursor;

    for raw_pat in ["/$/m", r"/\b/", "/a*/", r"/\z/"] {
        let Some(WaitPredicate::Regex(compiled)) = parse_wait_for(Some(raw_pat)).unwrap() else {
            panic!("expected regex for {raw_pat}");
        };
        assert!(
            !scan_output_regex(&out, &compiled, min_cursor, &mut scan_anchor, true),
            "zero new bytes at min_cursor must NOT match {raw_pat}"
        );
    }

    // Invisible post-cursor ANSI sequence (zero visible stripped chars) must also not false-match.
    let _ = out.push(b"\x1b[0m");
    let Some(WaitPredicate::Regex(eol_re)) = parse_wait_for(Some("/$/m")).unwrap() else {
        panic!("expected regex");
    };
    assert!(
        !scan_output_regex(&out, &eol_re, min_cursor, &mut scan_anchor, true),
        "post-cursor ANSI-only bytes must not match stale line end"
    );

    // Once real visible post-cursor text arrives, zero-width and line-end regexes match promptly.
    let _ = out.push(b"fresh\n");
    assert!(scan_output_regex(
        &out,
        &eol_re,
        min_cursor,
        &mut scan_anchor,
        true
    ));
}

#[test]
fn regex_window_handles_ring_wraparound_eviction_and_split_utf8_deferral() {
    // Small 48-byte ring buffer forces continuous eviction + wraparound across ANSI & 4-byte UTF-8.
    let mut out = Output::new(24, 80, 48);
    for i in 0..15 {
        out.push(format!("\x1b[33mstep-{i:02}\x1b[0m\r\n").as_bytes());
    }
    let stale_min_cursor = 10u64; // evicted long ago (`out.end() > 200`, `start = end - 48`)
    let mut anchor = stale_min_cursor;
    let mut reused_buf = Vec::new();

    let Some(WaitPredicate::Regex(emoji_re)) = parse_wait_for(Some(r"/部署完成🚀:\d+/")).unwrap()
    else {
        panic!("expected regex");
    };

    // Push "部署完成" + first 2 bytes of 4-byte '🚀' ([0xF0, 0x9F, 0x9A, 0x80]).
    out.push("部署完成".as_bytes());
    out.push(&[0xF0, 0x9F]);
    let meta1 = prepare_regex_window(&out, &emoji_re, stale_min_cursor, anchor, &mut reused_buf)
        .expect("window must be non-empty");
    assert!(!eval_regex_window(
        &reused_buf,
        meta1,
        &emoji_re,
        stale_min_cursor,
        &mut anchor,
        true
    ));
    // Anchor must hold back the 2 incomplete UTF-8 lead/continuation bytes.
    assert_eq!(anchor, out.end() - 2);

    // Push remaining 2 bytes of '🚀' + ANSI color + ":42\r\n" -> must match cleanly without U+FFFD!
    out.push(&[0x9A, 0x80]);
    out.push(b"\x1b[32m:42\x1b[0m\r\n");
    let meta2 = prepare_regex_window(&out, &emoji_re, stale_min_cursor, anchor, &mut reused_buf)
        .expect("window must be non-empty");
    assert!(eval_regex_window(
        &reused_buf,
        meta2,
        &emoji_re,
        stale_min_cursor,
        &mut anchor,
        true
    ));

    // When `min_cursor` equals `out.end()`, `prepare_regex_window` fast-exits with `None`.
    let at_end = out.end();
    assert!(prepare_regex_window(&out, &emoji_re, at_end, at_end, &mut reused_buf).is_none());
    assert!(reused_buf.is_empty());
}

#[test]
fn perf_scan_output_regex_zero_b64_benchmark() {
    let chunk = b"\x1b[38;5;39m[2026-12-30T00:00:00Z]\x1b[0m INFO worker::pipeline step=compile status=running progress=42% \xe4\xb8\xad\xe6\x96\x87\r\n";
    let Some(WaitPredicate::Regex(single_re)) =
        parse_wait_for(Some(r"/__NEVER_MATCH_SENTINEL_\d+__/")).unwrap()
    else {
        panic!("regex");
    };
    let Some(WaitPredicate::Regex(multi_re)) =
        parse_wait_for(Some(r"/^\[2026.*__NEVER_MATCH_SENTINEL__$/ms")).unwrap()
    else {
        panic!("multiline regex");
    };
    let mut reused_buf = Vec::with_capacity(64 * 1024);

    // Benchmark A: 64 KiB ring prefilled + 500 incremental chunks with multiline regex (16 KiB lookback + chunk)
    let mut out_inc_multi = Output::new(24, 80, 64 * 1024);
    while out_inc_multi.end() < 64 * 1024 {
        out_inc_multi.push(chunk);
    }
    let min_cur_a = out_inc_multi.end();
    let mut anchor_a = min_cur_a;
    let mut lock_copy_multi = Duration::ZERO;
    let t_a = std::time::Instant::now();
    for _ in 0..500 {
        out_inc_multi.push(chunk);
        let tc = std::time::Instant::now();
        let meta = prepare_regex_window(
            &out_inc_multi,
            &multi_re,
            min_cur_a,
            anchor_a,
            &mut reused_buf,
        );
        lock_copy_multi += tc.elapsed();
        if let Some(m) = meta {
            assert!(!eval_regex_window(
                &reused_buf,
                m,
                &multi_re,
                min_cur_a,
                &mut anchor_a,
                true
            ));
        }
    }
    let dur_inc_multi = t_a.elapsed();

    // Benchmark B: 64 KiB ring prefilled + 500 incremental chunks with single-line regex (2 KiB lookback + chunk)
    let mut out_inc_single = Output::new(24, 80, 64 * 1024);
    while out_inc_single.end() < 64 * 1024 {
        out_inc_single.push(chunk);
    }
    let min_cur_b = out_inc_single.end();
    let mut anchor_b = min_cur_b;
    let mut lock_copy_single = Duration::ZERO;
    let t_b = std::time::Instant::now();
    for _ in 0..500 {
        out_inc_single.push(chunk);
        let tc = std::time::Instant::now();
        let meta = prepare_regex_window(
            &out_inc_single,
            &single_re,
            min_cur_b,
            anchor_b,
            &mut reused_buf,
        );
        lock_copy_single += tc.elapsed();
        if let Some(m) = meta {
            assert!(!eval_regex_window(
                &reused_buf,
                m,
                &single_re,
                min_cur_b,
                &mut anchor_b,
                true
            ));
        }
    }
    let dur_inc_single = t_b.elapsed();

    // Benchmark C: Full 64 KiB ring window x 500 regex scans
    let mut out_full = Output::new(24, 80, 64 * 1024);
    while out_full.end() < 64 * 1024 {
        out_full.push(chunk);
    }
    let mut lock_copy_full = Duration::ZERO;
    let t_c = std::time::Instant::now();
    for _ in 0..500 {
        let mut anchor_c = 0u64;
        let tc = std::time::Instant::now();
        let meta = prepare_regex_window(&out_full, &single_re, 0, anchor_c, &mut reused_buf);
        lock_copy_full += tc.elapsed();
        if let Some(m) = meta {
            assert!(!eval_regex_window(
                &reused_buf,
                m,
                &single_re,
                0,
                &mut anchor_c,
                true
            ));
        }
    }
    let dur_full_64k = t_c.elapsed();

    println!(
        "AFTER_ZERO_B64: inc_multi_500={dur_inc_multi:?} (in_lock_copy={lock_copy_multi:?}) \
         inc_single_500={dur_inc_single:?} (in_lock_copy={lock_copy_single:?}) \
         full_64k_500={dur_full_64k:?} (in_lock_copy={lock_copy_full:?})"
    );
}
