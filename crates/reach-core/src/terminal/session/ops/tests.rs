use super::*;
#[cfg(not(windows))]
use crate::types::ProcOpenArgs;

fn make_session(mgr: &Terminals, owner: &str, pty: bool) -> (Uuid, Arc<Session>) {
    let id = Uuid::new_v4();
    let ts = now();
    let record = Record {
        terminal_id: id,
        pty,
        owner: owner.into(),
        cwd: mgr.root.clone(),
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
    let s = Session::new(mgr.root.clone(), record, Some(Output::new(24, 80, 4096)));
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
    (id, s)
}

#[tokio::test]
async fn explicit_cursor_replay_does_not_advance_default_cursor() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", false);
    lock_or_recover(&s.output)
        .as_mut()
        .unwrap()
        .push(b"0123456789abcdef");
    s.last_wait_cursor.store(4, Ordering::Release);

    // Explicit cursor: 0 reads full 16 bytes but must NOT advance default cursor past 4.
    let replay = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                cursor: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        replay.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("0123456789abcdef")
    );
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 4);

    // Subsequent omitted-cursor read resumes at byte 4 and advances to 16.
    let inc = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        inc.stream.as_ref().and_then(|st| st.text.as_deref()),
        Some("456789abcdef")
    );
    assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 16);
}

#[tokio::test]
async fn pty_settle_ms_coalesces_split_chunks_and_zero_disables() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    let pid = crate::types::format_proc_id(id);

    // Explicit settle_ms (150ms) coalesces 2ms echo + 25ms output with generous CI headroom.
    let s_bg = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(2)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"echo-part ");
        s_bg.changed.notify_waiters();
        tokio::time::sleep(Duration::from_millis(25)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"cmd-output\r\n");
        s_bg.changed.notify_waiters();
    });
    let coalesced = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                view: Some(View::Both),
                wait_ms: crate::types::Number::new(500),
                settle_ms: crate::types::Number::new(150),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let text = coalesced
        .stream
        .as_ref()
        .and_then(|st| st.text.as_deref())
        .unwrap_or("");
    assert!(
        text.contains("echo-part") && text.contains("cmd-output"),
        "expected default 50ms settle_ms to coalesce both chunks, got {text:?}"
    );

    // settle_ms: Some(0) disables coalescing and returns immediately on first chunk.
    let (id2, s2) = make_session(&mgr, "alice", true);
    let pid2 = crate::types::format_proc_id(id2);
    let s2_bg = s2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        lock_or_recover(&s2_bg.output)
            .as_mut()
            .unwrap()
            .push(b"first-only ");
        s2_bg.changed.notify_waiters();
        tokio::time::sleep(Duration::from_millis(120)).await;
        lock_or_recover(&s2_bg.output)
            .as_mut()
            .unwrap()
            .push(b"late-chunk\r\n");
        s2_bg.changed.notify_waiters();
    });
    let fast = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid2,
                view: Some(View::Both),
                wait_ms: crate::types::Number::new(500),
                settle_ms: crate::types::Number::new(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let fast_text = fast
        .stream
        .as_ref()
        .and_then(|st| st.text.as_deref())
        .unwrap_or("");
    assert!(
        fast_text.contains("first-only") && !fast_text.contains("late-chunk"),
        "expected settle_ms=0 to return immediately on first chunk, got {fast_text:?}"
    );
}

#[tokio::test]
async fn pty_wait_for_returns_immediately_skipping_settle() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    let s_bg = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"READY> ");
        s_bg.changed.notify_waiters();
    });
    let start = std::time::Instant::now();
    let res = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                view: Some(View::Both),
                wait_ms: crate::types::Number::new(2000),
                settle_ms: crate::types::Number::new(1500),
                wait_for: Some("READY>".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(400),
        "wait_for should skip remaining settle_ms, elapsed={elapsed:?}"
    );
    let text = res
        .stream
        .as_ref()
        .and_then(|st| st.text.as_deref())
        .unwrap_or("");
    assert!(text.contains("READY>"));
}

#[tokio::test]
async fn pty_wait_for_unmatched_waits_until_deadline_and_validation_rejects_bad_input() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    let pid = crate::types::format_proc_id(id);

    // Empty and >256-byte wait_for rejected on both read and send.
    let err_empty = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some(String::new()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_empty.code, Code::InvalidArguments);

    let err_long = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("x".repeat(MAX_WAIT_FOR_BYTES + 1)),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_long.code, Code::InvalidArguments);

    let send_err = mgr
        .send(
            "alice",
            ProcSendArgs {
                id: pid.clone(),
                text: Some("hi".into()),
                paste: false,
                key: None,
                ctrl: false,
                alt: false,
                eof: false,
                close: false,
                resize: None,
                wait_ms: None,
                view: None,
                encoding: crate::types::OutputEncoding::Text,
                input_id: None,
                settle_ms: None,
                wait_for: Some(String::new()),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(send_err.code, Code::InvalidArguments);

    let send_no_wait = mgr
        .send(
            "alice",
            ProcSendArgs {
                id: pid.clone(),
                text: Some("hi".into()),
                paste: false,
                key: None,
                ctrl: false,
                alt: false,
                eof: false,
                close: false,
                resize: None,
                wait_ms: None,
                view: None,
                encoding: crate::types::OutputEncoding::Text,
                input_id: None,
                settle_ms: None,
                wait_for: Some("READY".into()),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(send_no_wait.code, Code::InvalidArguments);

    // Unmatched wait_for continues waiting until deadline even after unrelated output arrives.
    let s_bg = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"other-output\r\n");
        s_bg.changed.notify_waiters();
    });
    let start = std::time::Instant::now();
    let res = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid,
                view: Some(View::Both),
                wait_ms: crate::types::Number::new(150),
                wait_for: Some("NEVER_APPEARS".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(130),
        "unmatched wait_for should wait until deadline, elapsed={elapsed:?}"
    );
    assert!(res.screen.is_some());
}

#[tokio::test]
async fn pty_read_with_wait_ms_and_no_since_screen_waits_for_update_and_returns_snapshot() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    let s_bg = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"hello-snapshot\r\n");
        s_bg.changed.notify_waiters();
    });
    let start = std::time::Instant::now();
    let res = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                view: Some(View::Screen),
                wait_ms: crate::types::Number::new(500),
                settle_ms: crate::types::Number::new(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(30),
        "read with wait_ms and no since_screen should not early-exit on empty screen, elapsed={elapsed:?}"
    );
    let sc = res.screen.expect("expected full screen snapshot");
    assert!(
        sc.lines.iter().any(|l| l.contains("hello-snapshot")),
        "expected snapshot to contain hello-snapshot: {:?}",
        sc.lines
    );
    assert_eq!(s.last_wait_screen_version(), Some(sc.version.clone()));
}

#[cfg(not(windows))]
#[tokio::test]
async fn pty_escaped_grandchild_converges_output_closed() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
        "command": "setsid sh -c 'sleep 30' </dev/null & echo hi-pty-escaped",
        "pty": true
    }))
    .unwrap();
    let start = std::time::Instant::now();
    let mut rec = mgr.create("alice", d.path(), open_args).unwrap();
    let pid = rec.proc_id();
    while rec.state.active() || !rec.output_closed {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "PTY escaped grandchild did not converge in time: state={:?}, output_closed={}",
            rec.state,
            rec.output_closed
        );
        let read = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "view": "stream",
                    "wait_ms": 1500
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        rec = read.terminal;
        if rec.state.active() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    assert_eq!(rec.state, State::Exited);
    assert!(rec.output_closed);
}

#[tokio::test]
async fn wait_for_matches_stream_past_limit_and_with_base64() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let id = Uuid::new_v4();
    let ts = now();
    let record = Record {
        terminal_id: id,
        pty: false,
        owner: "alice".into(),
        cwd: mgr.root.clone(),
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
    let s = Session::new(mgr.root.clone(), record, Some(Output::new(24, 80, 32_768)));
    rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());

    // Push >12 KiB of logs followed by a marker split across two chunks beyond default limit.
    let s_bg = s.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let pad = vec![b'x'; 13_000];
        lock_or_recover(&s_bg.output).as_mut().unwrap().push(&pad);
        s_bg.changed.notify_waiters();
        tokio::time::sleep(Duration::from_millis(5)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b"Listening on ");
        s_bg.changed.notify_waiters();
        tokio::time::sleep(Duration::from_millis(5)).await;
        lock_or_recover(&s_bg.output)
            .as_mut()
            .unwrap()
            .push(b":3000\n");
        s_bg.changed.notify_waiters();
    });

    let start = std::time::Instant::now();
    let res = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                view: Some(View::Stream),
                limit: crate::types::Number::new(1024),
                wait_ms: crate::types::Number::new(3000),
                wait_for: Some("Listening on :3000".into()),
                encoding: crate::types::OutputEncoding::Base64,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "wait_for past limit + base64 should match promptly, took {elapsed:?}"
    );
    assert!(
        res.stream
            .as_ref()
            .and_then(|st| st.data_base64.as_deref())
            .is_some()
    );
}

#[tokio::test]
async fn pty_wait_for_already_on_screen_returns_immediately() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    {
        let mut out = lock_or_recover(&s.output);
        let o = out.as_mut().unwrap();
        o.push(b"READY> ");
        let ver = o.screen_version().to_owned();
        let end = o.end();
        s.advance_last_wait_screen(end, ver);
    }

    let start = std::time::Instant::now();
    let res = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: crate::types::format_proc_id(id),
                view: Some(View::Screen),
                wait_ms: crate::types::Number::new(3000),
                wait_for: Some("READY>".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "wait_for already visible on screen must return immediately, took {elapsed:?}"
    );
    let sc = res.screen.expect("expected screen snapshot");
    assert!(sc.lines.iter().any(|l| l.contains("READY>")));
}

#[tokio::test]
async fn pty_read_trims_trailing_blanks_by_default_and_preserves_explicit_slice() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", true);
    let proc_id = crate::types::format_proc_id(id);
    {
        let mut out = lock_or_recover(&s.output);
        let o = out.as_mut().unwrap();
        o.resize(20, 60);
        o.push(b"\x1b[2J\x1b[Hline-one\r\n\r\nline-three");
    }

    // Default read (no start_row / rows) trims trailing blanks.
    let def = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id.clone(),
                view: Some(View::Screen),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let sc = def.screen.expect("default screen");
    assert_eq!(sc.rows, 20);
    assert_eq!(sc.lines.len(), 3, "expected trimmed lines: {:?}", sc.lines);
    assert_eq!(sc.lines[0], "line-one");
    assert_eq!(sc.lines[1], "");
    assert_eq!(sc.lines[2], "line-three");
    assert!(sc.next_row.is_none());

    // since_screen with trimmed version reports unchanged (None).
    let same = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id.clone(),
                view: Some(View::Screen),
                since_screen: Some(sc.version.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(same.screen.is_none());

    // Explicit rows/start_row preserves exact slice and next_row pagination.
    let slice = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id.clone(),
                view: Some(View::Screen),
                start_row: crate::types::Number::new(0),
                rows: crate::types::Number::new(10),
                expected_screen: Some(sc.version.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let sl = slice.screen.expect("sliced screen");
    assert_eq!(sl.lines.len(), 10);
    assert_eq!(sl.next_row, Some(10));
    assert_eq!(sl.version, sc.version);

    // Explicit start_row=0 alone (without rows) disables trailing blank trimming.
    let start_only = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id.clone(),
                view: Some(View::Screen),
                start_row: crate::types::Number::new(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(start_only.screen.expect("start_only").lines.len(), 20);

    // Explicit rows=20 alone (without start_row) disables trailing blank trimming.
    let rows_only = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: proc_id,
                view: Some(View::Screen),
                rows: crate::types::Number::new(20),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(rows_only.screen.expect("rows_only").lines.len(), 20);
}

#[tokio::test]
async fn proc_send_close_mutual_exclusion_and_sovereignty() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let (id, s) = make_session(&mgr, "alice", false);
    let pid = crate::types::format_proc_id(id);

    let invalid_combos: Vec<serde_json::Value> = vec![
        serde_json::json!({ "id": pid, "close": true, "text": "hi" }),
        serde_json::json!({ "id": pid, "close": true, "key": "enter" }),
        serde_json::json!({ "id": pid, "close": true, "eof": true }),
        serde_json::json!({ "id": pid, "close": true, "resize": { "cols": 80, "rows": 24 } }),
        serde_json::json!({ "id": pid, "close": true, "paste": true }),
        serde_json::json!({ "id": pid, "close": true, "wait_for": "ready" }),
        serde_json::json!({ "id": pid, "close": true, "wait_ms": 100 }),
        serde_json::json!({ "id": pid, "close": true, "input_id": Uuid::new_v4() }),
        serde_json::json!({ "id": pid, "close": true, "ctrl": true }),
        serde_json::json!({ "id": pid, "close": true, "alt": true }),
        serde_json::json!({ "id": pid, "close": true, "view": "screen" }),
        serde_json::json!({ "id": pid, "close": true, "encoding": "base64" }),
        serde_json::json!({ "id": pid, "close": true, "settle_ms": 100 }),
    ];
    for combo in invalid_combos {
        let args: ProcSendArgs = serde_json::from_value(combo.clone()).unwrap();
        let err = mgr.send("alice", args).await.unwrap_err();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "expected InvalidArguments for {combo}, got {err:?}"
        );
    }
    // Session must remain running after rejected combinations.
    assert_eq!(lock_or_recover(&s.record).state, State::Running);

    // Cross-owner sovereignty: bob cannot close alice's process.
    let bob_args: ProcSendArgs = serde_json::from_value(serde_json::json!({
        "id": pid,
        "close": true
    }))
    .unwrap();
    let bob_err = mgr.send("bob", bob_args).await.unwrap_err();
    assert_ne!(bob_err.code, Code::InvalidArguments);
    assert_eq!(lock_or_recover(&s.record).state, State::Running);

    // Owner close succeeds and repeat close is idempotent.
    let close_args: ProcSendArgs = serde_json::from_value(serde_json::json!({
        "id": pid,
        "close": true
    }))
    .unwrap();
    let first = mgr.send("alice", close_args.clone()).await.unwrap();
    assert_eq!(first.id, pid);
    assert!(
        matches!(first.state, Some(State::Closing | State::Closed)),
        "expected Closing or Closed, got {:?}",
        first.state
    );
    assert!(first.delivery.is_none());
    assert!(!first.resized);
    assert!(!first.eof_sent);

    let second = mgr.send("alice", close_args.clone()).await.unwrap();
    assert_eq!(second.id, pid);
    assert!(
        matches!(second.state, Some(State::Closing | State::Closed)),
        "expected Closing or Closed on repeat close, got {:?}",
        second.state
    );

    // Tombstone close also remains idempotent and owner-scoped.
    let mut rec = lock_or_recover(&s.record).clone();
    rec.state = State::Closed;
    rwlock_write_or_recover(&mgr.sessions).remove(&id);
    rwlock_write_or_recover(&mgr.tombstones).insert(id, ExpiredTerminalTombstone::from_record(rec));
    let from_tombstone = mgr.send("alice", close_args.clone()).await.unwrap();
    assert_eq!(from_tombstone.id, pid);
    assert_eq!(from_tombstone.state, Some(State::Closed));
    assert!(mgr.send("bob", close_args).await.is_err());
}

#[cfg(not(windows))]
#[tokio::test]
async fn proc_send_close_terminates_live_process() {
    let d = tempfile::tempdir().unwrap();
    let mgr = Terminals::open(d.path()).unwrap();
    let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
        "command": "sleep 60",
        "pty": false
    }))
    .unwrap();
    let rec = mgr.create("alice", d.path(), open_args).unwrap();
    let pid = rec.proc_id();
    assert_eq!(rec.state, State::Running);

    let close_args: ProcSendArgs = serde_json::from_value(serde_json::json!({
        "id": pid,
        "close": true
    }))
    .unwrap();
    let receipt = mgr.send("alice", close_args).await.unwrap();
    assert_eq!(receipt.id, pid);
    assert_eq!(receipt.state, Some(State::Closed));

    let after = mgr.list_filtered("alice", true);
    let entry = after
        .iter()
        .find(|r| r.terminal_id == rec.terminal_id)
        .expect("closed record still present");
    assert_eq!(entry.state, State::Closed);
    assert!(!entry.state.active());
}
