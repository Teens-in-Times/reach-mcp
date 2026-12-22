//! Persistent processes (`proc_open`, `proc_read`, `proc_send`) — both piped daemons (`pty: false`)
//! and interactive PTYs (`pty: true`), independent of cells and MCP transport sessions.
mod protocol;
mod queue;
mod record;
mod session;

pub use crate::types::{Backend, Key, ProcOpenArgs, ProcReadArgs, ProcSendArgs, View};
pub use record::{Delivery, ReadReceipt, Record, SendReceipt, State};
pub use session::{Limits, Terminals};

pub fn backend() -> Backend {
    #[cfg(windows)]
    {
        crate::windows_pty::capabilities()
    }
    #[cfg(not(windows))]
    {
        Backend {
            implementation: "unix_pty_unverified".into(),
            available: true,
            alternate_screen: true,
            process_tree_owned_before_start: false,
            error: None,
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::protocol::{
        KeyAction, NormalizedInput, encode, normalize_windows_conpty_text, parse_key,
    };
    use super::queue::{
        Message, RESPONSE_CAPACITY, Sent, TrySendInputError, input_channel,
        resolve_or_enqueue_input,
    };
    use super::session::{BackendControls, Controls, Session, now};
    use super::*;
    use crate::{
        error::Code, terminal_output::Output, types::format_proc_id, util::lock_or_recover,
    };
    use portable_pty::{MasterPty, PtySize};
    use std::time::Duration;
    use std::{
        io::{Read, Write},
        path::Path,
        sync::{Arc, Mutex},
    };
    use tokio::sync::Notify;
    use uuid::Uuid;

    fn dummy_record(
        terminal_id: Uuid,
        pty: bool,
        owner: &str,
        cwd: &Path,
        state: State,
        ts: u64,
        fingerprint: impl Into<String>,
    ) -> Record {
        Record {
            terminal_id,
            pty,
            owner: owner.into(),
            cwd: cwd.to_path_buf(),
            program: "bash".into(),
            pid: None,
            state,
            rows: 24,
            cols: 80,
            created_ms: ts,
            last_client_ms: ts,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: fingerprint.into(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        }
    }

    fn dummy_session(root: &Path, record: Record) -> Arc<Session> {
        Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)))
    }

    #[test]
    fn input_channel_decouples_responses_from_user_input_and_detects_disconnect() {
        let (sender, responses, receiver) = input_channel();
        for _ in 0..RESPONSE_CAPACITY {
            assert!(responses.try_send(b"\x1b[0n".to_vec()));
        }
        assert!(!responses.try_send(b"\x1b[0n".to_vec()));
        let sent = Arc::new(Sent {
            fingerprint: "fp".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(sender.try_send(b"\x03".to_vec(), false, sent).is_ok());
        match receiver.recv() {
            Some(Message::Input(b, eof, _)) => {
                assert_eq!(b, b"\x03");
                assert!(!eof);
            }
            _ => panic!("expected prioritized user input"),
        }
        drop(receiver);
        let sent2 = Arc::new(Sent {
            fingerprint: "fp2".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(matches!(
            sender.try_send(b"x".to_vec(), false, sent2),
            Err(TrySendInputError::Disconnected)
        ));
    }

    #[test]
    fn normalized_proc_send_modifiers_and_eof() {
        let pid = format_proc_id(Uuid::new_v4());
        let a: ProcSendArgs = serde_json::from_value(serde_json::json!({
            "id": pid,
            "key": "c",
            "ctrl": true
        }))
        .unwrap();
        let norm = a.normalize_input().unwrap();
        assert_eq!(norm.key, Some(KeyAction::Ctrl(b'c')));
        assert!(!norm.eof);

        let b: ProcSendArgs = serde_json::from_value(serde_json::json!({
            "id": pid,
            "text": "hello\n",
            "eof": true
        }))
        .unwrap();
        let norm_b = b.normalize_input().unwrap();
        assert_eq!(norm_b.text.as_deref(), Some("hello\n"));
        assert!(norm_b.eof);

        // ctrl/alt modifiers also accept single-character text (matching ProcSendArgs docs).
        let c: ProcSendArgs = serde_json::from_value(serde_json::json!({
            "id": pid,
            "text": "c",
            "ctrl": true
        }))
        .unwrap();
        let norm_c = c.normalize_input().unwrap();
        assert_eq!(norm_c.key, Some(KeyAction::Ctrl(b'c')));
        assert!(norm_c.text.is_none());

        assert_eq!(parse_key("alt+x").unwrap(), KeyAction::Alt(b'x'));
        assert_eq!(parse_key("enter").unwrap(), KeyAction::Key(Key::Enter));
    }

    #[test]
    fn encode_bracketed_paste_and_application_cursor() {
        let d = tempfile::tempdir().unwrap();
        let r = dummy_record(
            Uuid::new_v4(),
            true,
            "alice",
            d.path(),
            State::Running,
            now(),
            "fp",
        );
        let s = dummy_session(d.path(), r);
        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"\x1b[?2004h\x1b[?1h");
        }
        let inp = NormalizedInput {
            text: Some("hi".into()),
            paste: true,
            key: Some(KeyAction::Key(Key::Up)),
            eof: false,
        };
        let encoded = encode(&inp, &s).unwrap();
        assert_eq!(encoded, b"\x1b[200~hi\x1b[201~\x1bOA");
    }

    struct DummyMaster;
    impl MasterPty for DummyMaster {
        fn resize(&self, _size: PtySize) -> anyhow::Result<()> {
            Ok(())
        }
        fn get_size(&self) -> anyhow::Result<PtySize> {
            Ok(PtySize::default())
        }
        fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
            Err(anyhow::anyhow!("unused"))
        }
        fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
            Err(anyhow::anyhow!("unused"))
        }
        #[cfg(unix)]
        fn process_group_leader(&self) -> Option<i32> {
            None
        }
        #[cfg(unix)]
        fn as_raw_fd(&self) -> Option<std::os::unix::io::RawFd> {
            None
        }
        #[cfg(unix)]
        fn tty_name(&self) -> Option<std::path::PathBuf> {
            None
        }
    }
    #[derive(Debug)]
    struct DummyKiller;
    impl portable_pty::ChildKiller for DummyKiller {
        fn kill(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
            Box::new(DummyKiller)
        }
    }

    #[test]
    fn enqueue_dedups_by_input_id() {
        let d = tempfile::tempdir().unwrap();
        let r = dummy_record(
            Uuid::new_v4(),
            true,
            "alice",
            d.path(),
            State::Running,
            now(),
            "fp",
        );
        let s = dummy_session(d.path(), r);
        let (sender, _resp, _rx) = input_channel();
        *lock_or_recover(&s.controls) = Some(Controls {
            sender,
            backend: BackendControls::Pty {
                master: Box::new(DummyMaster),
                killer: Box::new(DummyKiller),
                #[cfg(not(windows))]
                fg_pgid: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            },
        });
        let iid = Uuid::new_v4();
        let first =
            resolve_or_enqueue_input(&s, Some(iid), "fp1".into(), b"a".to_vec(), false).unwrap();
        let second =
            resolve_or_enqueue_input(&s, Some(iid), "fp1".into(), b"a".to_vec(), false).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let err = resolve_or_enqueue_input(&s, Some(iid), "fp2".into(), b"b".to_vec(), false)
            .err()
            .unwrap();
        assert_eq!(err.code, Code::Conflict);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn piped_proc_open_send_eof_and_read_work() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "argv": ["cat"],
            "pty": false
        }))
        .unwrap();
        let rec = mgr.create("alice", d.path(), open_args).unwrap();
        assert!(!rec.pty);
        let pid = rec.proc_id();
        assert!(pid.starts_with("p_"));

        let send_args: ProcSendArgs = serde_json::from_value(serde_json::json!({
            "id": pid,
            "text": "hello piped\n",
            "eof": true,
            "wait_ms": 2000
        }))
        .unwrap();
        let receipt = mgr.send("alice", send_args).await.unwrap();
        assert!(receipt.eof_sent);
        let text = receipt
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or_default();
        assert!(text.contains("hello piped"), "unexpected stream: {text:?}");

        // Wait briefly for exit.
        let rr = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: pid,
                    view: None,
                    cursor: Some(0),
                    limit: None,
                    since_screen: None,
                    expected_screen: None,
                    start_row: None,
                    rows: None,
                    scrollback: None,
                    wait_ms: Some(crate::types::Number::new(1000).unwrap()),
                    encoding: crate::types::OutputEncoding::Text,
                    settle_ms: None,
                    wait_for: None,
                },
            )
            .await
            .unwrap();
        let rr_text = rr.stream.unwrap().text.unwrap_or_default();
        assert!(rr_text.contains("hello piped"));
        let _ = Duration::from_millis(1);
    }

    #[tokio::test]
    async fn caller_id_tombstone_demotion_ttl_and_eviction() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let now_ms = now();

        // 1. Expired caller_id session within TTL demotes from `sessions` to `tombstones`.
        let id_recent = Uuid::new_v4();
        let mut r_recent = dummy_record(
            id_recent,
            false,
            "alice",
            d.path(),
            State::Exited,
            now_ms - 60_000,
            "fp-recent",
        );
        r_recent.caller_id = true;
        r_recent.ended_ms = Some(now_ms - 30_000);
        r_recent.output_closed = true;
        r_recent.output_expired = true;
        super::record::save(&mgr.root, &r_recent).unwrap();
        lock_or_recover(&mgr.sessions)
            .insert(id_recent, Session::new(mgr.root.clone(), r_recent, None));

        // 2. Expired caller_id session past 7d TTL is evicted and its JSON deleted.
        let id_old = Uuid::new_v4();
        let old_ts = now_ms.saturating_sub(8 * 24 * 60 * 60 * 1000);
        let mut r_old = dummy_record(
            id_old,
            false,
            "alice",
            d.path(),
            State::Exited,
            old_ts,
            "fp-old",
        );
        r_old.caller_id = true;
        r_old.ended_ms = Some(old_ts);
        r_old.output_closed = true;
        r_old.output_expired = true;
        super::record::save(&mgr.root, &r_old).unwrap();
        lock_or_recover(&mgr.sessions).insert(id_old, Session::new(mgr.root.clone(), r_old, None));

        mgr.sweep();

        assert!(lock_or_recover(&mgr.sessions).is_empty());
        assert!(lock_or_recover(&mgr.tombstones).contains_key(&id_recent));
        assert!(!lock_or_recover(&mgr.tombstones).contains_key(&id_old));
        assert!(mgr.root.join(format!("{id_recent}.json")).exists());
        assert!(!mgr.root.join(format!("{id_old}.json")).exists());

        // Query semantics stay compatible for in-TTL tombstone.
        assert_eq!(mgr.is_pty_owned("alice", id_recent), Some(false));
        assert!(mgr.list("alice").iter().any(|r| r.terminal_id == id_recent));
        let err = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: format_proc_id(id_recent),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::OutputExpired);
        assert_eq!(
            mgr.close("alice", id_recent).unwrap().terminal_id,
            id_recent
        );

        // 3. Overflow past LEDGER_SOFT_LIMIT evicts oldest tombstones and deletes their JSONs.
        let mut oldest_ids = Vec::new();
        {
            let mut tombstones = lock_or_recover(&mgr.tombstones);
            tombstones.clear();
            let base = now_ms - 100_000;
            for i in 0..(super::session::LEDGER_SOFT_LIMIT + 5) {
                let id = Uuid::new_v4();
                let mut r = dummy_record(
                    id,
                    false,
                    "alice",
                    d.path(),
                    State::Exited,
                    base + i as u64,
                    format!("fp-{i}"),
                );
                r.caller_id = true;
                r.ended_ms = Some(base + i as u64);
                r.output_closed = true;
                r.output_expired = true;
                if i < 5 {
                    super::record::save(&mgr.root, &r).unwrap();
                    oldest_ids.push(id);
                }
                tombstones.insert(id, super::session::ExpiredTerminalTombstone::from_record(r));
            }
        }
        mgr.sweep();
        assert_eq!(
            lock_or_recover(&mgr.tombstones).len(),
            super::session::LEDGER_SOFT_LIMIT
        );
        for old_id in oldest_ids {
            assert!(!lock_or_recover(&mgr.tombstones).contains_key(&old_id));
            assert!(!mgr.root.join(format!("{old_id}.json")).exists());
        }
    }

    #[test]
    fn restart_recovers_from_over_10k_caller_id_records() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("terminals");
        std::fs::create_dir_all(&root).unwrap();
        let now_ms = now();
        let total = super::session::MAX_LEDGER_ENTRIES + 5;
        let mut oldest_id = None;
        let mut newest_id = None;
        for i in 0..total {
            let id = Uuid::new_v4();
            let ts = now_ms.saturating_sub((total - i) as u64 * 10);
            if i == 0 {
                oldest_id = Some(id);
            }
            if i == total - 1 {
                newest_id = Some(id);
            }
            let body = serde_json::json!({
                "record": {
                    "terminal_id": id,
                    "pty": false,
                    "owner": "alice",
                    "cwd": d.path(),
                    "program": "echo",
                    "state": "exited",
                    "rows": 24,
                    "cols": 80,
                    "created_ms": ts,
                    "last_client_ms": ts,
                    "ended_ms": ts,
                    "output_closed": true,
                    "output_expired": true,
                    "caller_id": true
                },
                "fingerprint": format!("fp-{i}")
            });
            std::fs::write(root.join(format!("{id}.json")), body.to_string()).unwrap();
        }

        let mgr = Terminals::with_limits(d.path(), Limits::default()).unwrap();
        let (used, cap) = mgr.ledger_stats();
        assert_eq!(cap, super::session::MAX_LEDGER_ENTRIES);
        assert_eq!(used, super::session::LEDGER_SOFT_LIMIT);
        assert!(!root.join(format!("{}.json", oldest_id.unwrap())).exists());
        assert!(root.join(format!("{}.json", newest_id.unwrap())).exists());
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn piped_escaped_grandchild_converges_output_closed() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "command": "setsid sh -c 'sleep 30' </dev/null & echo hi-escaped",
            "pty": false
        }))
        .unwrap();
        let start = std::time::Instant::now();
        let mut rec = mgr.create("alice", d.path(), open_args).unwrap();
        let pid = rec.proc_id();
        // When the escaped setsid grandchild keeps stdout/stderr open, the exit thread waits up to
        // 500ms before stopping pipe readers, which exceeds create()'s 120ms fast-exit probe.
        while rec.state.active() || !rec.output_closed {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "escaped grandchild did not converge in time: state={:?}, output_closed={}",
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
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "convergence took too long: {:?}",
            start.elapsed()
        );
        assert_eq!(rec.state, State::Exited);
        assert!(
            rec.output_closed,
            "output_closed must converge to true even when escaped grandchild holds pipe"
        );
        let full = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "view": "stream",
                    "cursor": 0,
                    "wait_ms": 0
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let text = full
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or_default();
        assert!(text.contains("hi-escaped"), "unexpected stream: {text:?}");
    }

    #[test]
    fn windows_conpty_newline_guardrail_four_conditions_and_ctrl_j() {
        // 1. All 4 conditions met (Windows + PTY + !paste + contains '\n'): CRLF and bare LF -> CR.
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "echo hi\r\n").as_deref(),
            Some("echo hi\r")
        );
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "echo hi\n").as_deref(),
            Some("echo hi\r")
        );
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "a\r\nb\nc\r\n").as_deref(),
            Some("a\rb\rc\r")
        );
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "中文\r\n行2\n").as_deref(),
            Some("中文\r行2\r")
        );

        // 2. No '\n' present -> untouched (no rewrite, no alias_rewrites increment).
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "echo hi\r"),
            None
        );
        assert_eq!(
            normalize_windows_conpty_text(true, true, false, "echo hi"),
            None
        );

        // 3. Any of the other 3 conditions false -> strictly untouched.
        assert_eq!(
            normalize_windows_conpty_text(false, true, false, "echo hi\r\n"),
            None,
            "Linux/macOS PTY must never be rewritten"
        );
        assert_eq!(
            normalize_windows_conpty_text(true, false, false, "echo hi\r\n"),
            None,
            "pty: false pipe must never be rewritten"
        );
        assert_eq!(
            normalize_windows_conpty_text(true, true, true, "echo hi\r\n"),
            None,
            "paste: true must never be rewritten"
        );

        // 4. key: "ctrl+j" and { ctrl: true, text: "j" } encode to raw LF (0x0a), never touched.
        let d = tempfile::tempdir().unwrap();
        let s = Session::new(
            d.path().to_path_buf(),
            dummy_record(Uuid::new_v4(), true, "a", d.path(), State::Running, 0, "fp"),
            Some(Output::new(24, 80, 1024)),
        );
        let ctrl_j_key: ProcSendArgs =
            serde_json::from_value(serde_json::json!({"id": "p_1", "key": "ctrl+j"})).unwrap();
        let norm_key = ctrl_j_key.normalize_input().unwrap();
        assert!(norm_key.text.is_none());
        assert_eq!(encode(&norm_key, &s).unwrap(), vec![0x0a]);

        let ctrl_j_mod: ProcSendArgs =
            serde_json::from_value(serde_json::json!({"id": "p_1", "text": "j", "ctrl": true}))
                .unwrap();
        let norm_mod = ctrl_j_mod.normalize_input().unwrap();
        assert!(norm_mod.text.is_none());
        assert_eq!(encode(&norm_mod, &s).unwrap(), vec![0x0a]);
    }

    #[tokio::test]
    async fn proc_read_omitted_cursor_continues_incrementally_and_waits() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        #[cfg(windows)]
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "argv": [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-Command",
                "while (($l = [Console]::In.ReadLine()) -ne $null) { [Console]::Out.WriteLine('OUT:' + $l); [Console]::Out.Flush() }"
            ],
            "pty": false
        }))
        .unwrap();
        #[cfg(not(windows))]
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "argv": ["sh", "-c", r#"while IFS= read -r l; do printf 'OUT:%s
        ' "$l"; done"#],
            "pty": false
        }))
        .unwrap();

        let rec = mgr.create("alice", d.path(), open_args).unwrap();
        let pid = rec.proc_id();

        // 1. proc_send(wait_ms) reads LINE1 and advances session cursor.
        let s1 = mgr
            .send(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "text": "LINE1\n",
                    "wait_ms": 5000
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let t1 = s1
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("");
        assert!(t1.contains("OUT:LINE1"), "expected OUT:LINE1, got {t1:?}");
        let after_s1 = s1.stream.as_ref().unwrap().next_cursor;
        assert!(after_s1 > 0);

        // 2. proc_read omitting cursor starts at after_s1, genuinely waits wait_ms, and does NOT duplicate LINE1.
        let wait_start = std::time::Instant::now();
        let idle = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "wait_ms": 250
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let wait_elapsed = wait_start.elapsed();
        let idle_stream = idle.stream.as_ref().unwrap();
        assert!(
            idle_stream.text.as_deref().unwrap_or("").is_empty(),
            "omitted cursor must not replay prior output: {idle_stream:?}"
        );
        assert_eq!(idle_stream.next_cursor, after_s1);
        assert!(
            wait_elapsed >= Duration::from_millis(180),
            "omitted cursor must genuinely wait wait_ms instead of short-circuiting: {wait_elapsed:?}"
        );

        // 3. Second proc_send (without wait_ms) -> proc_read omitting cursor returns ONLY LINE2.
        let _ = mgr
            .send(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "text": "LINE2\n"
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let r2 = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "wait_ms": 5000
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let t2 = r2
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("");
        assert!(t2.contains("OUT:LINE2"), "expected OUT:LINE2, got {t2:?}");
        assert!(
            !t2.contains("OUT:LINE1"),
            "incremental proc_read must not duplicate LINE1: {t2:?}"
        );
        let after_r2 = r2.stream.as_ref().unwrap().next_cursor;
        assert!(after_r2 > after_s1);

        // 4. Explicit cursor: 0 replays full output from start without regressing session cursor.
        let replay = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "cursor": 0,
                    "limit": 12
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let replay_text = replay
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("");
        assert!(
            replay_text.contains("OUT:LINE1"),
            "explicit cursor: 0 must replay from start: {replay_text:?}"
        );

        let after_replay = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "wait_ms": 180
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            after_replay.stream.as_ref().unwrap().next_cursor,
            after_r2,
            "explicit cursor: 0 replay must not regress session cursor"
        );
        assert!(
            after_replay
                .stream
                .as_ref()
                .unwrap()
                .text
                .as_deref()
                .unwrap_or("")
                .is_empty()
        );

        let _ = mgr.close("alice", rec.terminal_id);
    }

    #[tokio::test]
    async fn proc_read_waits_briefly_for_exit_state_after_eof_on_fast_exit() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        #[cfg(windows)]
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "argv": [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-Command",
                "while (($l = [Console]::In.ReadLine()) -ne $null) { [Console]::Out.WriteLine('BYE:' + $l); [Console]::Out.Flush(); if ($l -eq 'QUIT') { exit 0 } }"
            ],
            "pty": false
        }))
        .unwrap();
        #[cfg(not(windows))]
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "argv": ["sh", "-c", "while IFS= read -r l; do printf 'BYE:%s\\n' \"$l\"; if [ \"$l\" = QUIT ]; then exit 0; fi; done"],
            "pty": false
        }))
        .unwrap();

        let rec = mgr.create("alice", d.path(), open_args).unwrap();
        let pid = rec.proc_id();
        let sent = mgr
            .send(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "text": "QUIT\n",
                    "wait_ms": 5000
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        let out = sent
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("");
        assert!(out.contains("BYE:QUIT"), "expected BYE:QUIT, got {out:?}");

        let after = mgr
            .read(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "id": pid,
                    "view": "stream",
                    "wait_ms": 2000
                }))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            after.state,
            State::Exited,
            "proc_read after EOF should converge to Exited in a single call"
        );
        assert_eq!(after.exit_code, Some(0));
    }
}
