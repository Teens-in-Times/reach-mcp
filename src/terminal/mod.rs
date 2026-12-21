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
        use base64::Engine as _;
        let decoded = receipt
            .stream
            .as_ref()
            .map(|s| {
                String::from_utf8(
                    base64::engine::general_purpose::STANDARD
                        .decode(&s.data_base64)
                        .unwrap(),
                )
                .unwrap()
            })
            .unwrap_or_default();
        let text = decoded.as_str();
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
                },
            )
            .await
            .unwrap();
        let rr_text = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(&rr.stream.unwrap().data_base64)
                .unwrap(),
        )
        .unwrap();
        assert!(rr_text.contains("hello piped"));
        let _ = Duration::from_millis(1);
    }
}
