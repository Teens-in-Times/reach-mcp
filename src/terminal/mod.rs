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
    use super::protocol::{KeyAction, NormalizedInput, encode, parse_key};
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
    #[cfg(not(windows))]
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
        let rec = mgr.create("alice", d.path(), open_args).unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "create took too long: {elapsed:?}"
        );
        assert_eq!(rec.state, State::Exited);
        assert!(
            rec.output_closed,
            "output_closed must converge to true even when escaped grandchild holds pipe"
        );
        let text = rec
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or_default();
        assert!(text.contains("hi-escaped"), "unexpected stream: {text:?}");
    }
}
