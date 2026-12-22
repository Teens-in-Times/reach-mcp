use super::*;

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
    lock_or_recover(&mgr.sessions).insert(id, s.clone());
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
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert_eq!(rec.state, State::Exited);
    assert!(rec.output_closed);
}
