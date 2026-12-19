//! Persistent PTYs are resources, not command tasks and not MCP transport sessions.
mod protocol;
mod queue;
mod record;
mod session;

pub use crate::types::{Backend, Id, InputArgs, Key, OpenArgs, ReadArgs, ResizeArgs, View};
pub use record::{Delivery, InputReceipt, ReadReceipt, Record, State};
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
    use super::record::save;
    use super::session::{Controls, MAX_EXPIRED_EPHEMERAL, Session, now, size};
    use super::*;
    use crate::{error::Code, terminal_output::Output, util::lock_or_recover};
    use portable_pty::{MasterPty, PtySize};
    use std::{
        io::{Read, Write},
        path::Path,
        sync::{Arc, Mutex, atomic::Ordering},
        time::Duration,
    };
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    fn dummy_record(
        terminal_id: Uuid,
        owner: &str,
        cwd: &Path,
        state: State,
        ts: u64,
        fingerprint: impl Into<String>,
    ) -> Record {
        Record {
            terminal_id,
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
        }
    }

    fn dummy_session(root: &Path, record: Record) -> Arc<Session> {
        Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)))
    }

    #[test]
    fn input_channel_decouples_responses_from_user_input_and_detects_disconnect() {
        let (sender, responses, receiver) = input_channel();
        // Saturate the response queue; user Ctrl+C must still enqueue and be prioritized first.
        for _ in 0..RESPONSE_CAPACITY {
            assert!(responses.try_send(b"\x1b[0n".to_vec()));
        }
        assert!(!responses.try_send(b"\x1b[0n".to_vec()));
        let sent = Arc::new(Sent {
            fingerprint: "fp".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(sender.try_send(b"\x03".to_vec(), sent).is_ok());
        match receiver.recv() {
            Some(Message::Input(b, _)) => assert_eq!(b, b"\x03"),
            _ => panic!("expected prioritized user input"),
        }
        drop(receiver);
        let sent2 = Arc::new(Sent {
            fingerprint: "fp2".into(),
            delivery: Mutex::new((Delivery::Queued, None)),
            changed: Notify::new(),
        });
        assert!(matches!(
            sender.try_send(b"x".to_vec(), sent2),
            Err(TrySendInputError::Disconnected)
        ));
    }

    #[test]
    fn normalized_input_aliases_and_validation() {
        let tid = Uuid::new_v4();
        let a: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "key": "ctrl+c"
        }))
        .unwrap();
        let b: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "key": "CTRL_C"
        }))
        .unwrap();
        let na = a.normalize().unwrap();
        let nb = b.normalize().unwrap();
        assert_eq!(na, nb);
        assert_eq!(
            na,
            NormalizedInput {
                text: None,
                paste: false,
                key: Some(KeyAction::Ctrl(b'c')),
            }
        );
        assert_eq!(
            serde_json::to_vec(&na).unwrap(),
            serde_json::to_vec(&nb).unwrap()
        );

        for (lhs, rhs) in [
            ("esc", "ESCAPE"),
            ("shift+tab", "Shift_Tab"),
            ("pageup", "page_up"),
            ("pagedown", "PAGE_DOWN"),
            ("alt+x", "ALT_x"),
            ("alt+X", "ALT_X"),
        ] {
            let la: InputArgs = serde_json::from_value(serde_json::json!({
                "terminal_id": tid,
                "key": lhs
            }))
            .unwrap();
            let ra: InputArgs = serde_json::from_value(serde_json::json!({
                "terminal_id": tid,
                "key": rhs
            }))
            .unwrap();
            assert_eq!(
                la.normalize().unwrap(),
                ra.normalize().unwrap(),
                "{lhs} vs {rhs}"
            );
        }
        assert_eq!(parse_key("alt+X").unwrap(), KeyAction::Alt(b'X'));
        assert_eq!(parse_key("alt+x").unwrap(), KeyAction::Alt(b'x'));
        assert_ne!(parse_key("alt+X").unwrap(), parse_key("alt+x").unwrap());

        // Combined text + key normalizes identically across key aliases
        let combo_a: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "abc",
            "key": "ctrl+c"
        }))
        .unwrap();
        let combo_b: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "abc",
            "key": "ctrl_c"
        }))
        .unwrap();
        let nca = combo_a.normalize().unwrap();
        let ncb = combo_b.normalize().unwrap();
        assert_eq!(nca, ncb);
        assert_eq!(
            nca,
            NormalizedInput {
                text: Some("abc".into()),
                paste: false,
                key: Some(KeyAction::Ctrl(b'c')),
            }
        );
        assert_eq!(
            serde_json::to_vec(&nca).unwrap(),
            serde_json::to_vec(&ncb).unwrap()
        );

        // Reject neither text nor key, and paste: true with key only
        for bad in [
            serde_json::json!({"terminal_id": tid}),
            serde_json::json!({"terminal_id": tid, "key": "enter", "paste": true}),
        ] {
            let args: InputArgs = serde_json::from_value(bad).unwrap();
            assert!(args.normalize().is_err());
        }
    }

    #[test]
    fn bracketed_paste_rejects_paste_end_escape() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dummy_record(Uuid::new_v4(), "a", dir.path(), State::Running, 1, "fp");
        let s = dummy_session(dir.path(), rec);
        let err = encode(
            &NormalizedInput {
                text: Some("hello\x1b[201~evil".into()),
                paste: true,
                key: None,
            },
            &s,
        )
        .unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        let err_with_key = encode(
            &NormalizedInput {
                text: Some("hello\x1b[201~evil".into()),
                paste: true,
                key: Some(KeyAction::Key(Key::Enter)),
            },
            &s,
        )
        .unwrap_err();
        assert_eq!(err_with_key.code, Code::InvalidArguments);
    }

    #[test]
    fn combined_text_and_key_encoding_and_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dummy_record(Uuid::new_v4(), "a", dir.path(), State::Running, 1, "fp");
        let s = dummy_session(dir.path(), rec);
        let tid = Uuid::new_v4();

        let sql: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "SELECT 1;",
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&sql.normalize().unwrap(), &s).unwrap(),
            b"SELECT 1;\r"
        );

        // Enable bracketed paste mode on the session output VT screen.
        if let Some(o) = lock_or_recover(&s.output).as_mut() {
            o.push(b"\x1b[?2004h");
        }
        let pasted: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "hello",
            "paste": true,
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&pasted.normalize().unwrap(), &s).unwrap(),
            b"\x1b[200~hello\x1b[201~\r"
        );

        // Exact 8 KiB passes; text + key exceeding 8 KiB is rejected.
        let exact = NormalizedInput {
            text: Some("a".repeat(8191)),
            paste: false,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        assert_eq!(encode(&exact, &s).unwrap().len(), 8192);

        let too_big = NormalizedInput {
            text: Some("a".repeat(8192)),
            paste: false,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        let err = encode(&too_big, &s).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        // With bracketed paste enabled (\x1b[?2004h), the 12-byte wrapper
        // (\x1b[200~ + \x1b[201~) counts toward the 8 KiB limit.
        let pasted_exact = NormalizedInput {
            text: Some("a".repeat(8179)),
            paste: true,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        assert_eq!(encode(&pasted_exact, &s).unwrap().len(), 8192);

        let pasted_too_big = NormalizedInput {
            text: Some("a".repeat(8180)),
            paste: true,
            key: Some(KeyAction::Key(Key::Enter)),
        };
        let err = encode(&pasted_too_big, &s).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);

        // Empty text combined with key is valid and encodes to the key sequence alone.
        let empty_text_with_key: InputArgs = serde_json::from_value(serde_json::json!({
            "terminal_id": tid,
            "text": "",
            "key": "enter"
        }))
        .unwrap();
        assert_eq!(
            encode(&empty_text_with_key.normalize().unwrap(), &s).unwrap(),
            b"\r"
        );
    }

    #[test]
    fn sweep_reclaims_expired_ephemeral_records_and_waits_for_output_closed() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::with_limits(
            dir.path(),
            Limits {
                retention: Duration::from_millis(1),
                retained: 1,
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Exited session with output_closed == false must NOT expire output yet.
        let open_id = Uuid::new_v4();
        let mut open_rec = dummy_record(open_id, "a", dir.path(), State::Exited, 1, "open");
        open_rec.ended_ms = Some(1);
        open_rec.exit_code = Some(0);
        lock_or_recover(&m.sessions).insert(open_id, dummy_session(&m.root, open_rec));

        // 2. Caller-provided operation_id expired session must be preserved.
        let caller_uuid = Uuid::new_v4();
        let mut caller_rec = dummy_record(caller_uuid, "a", dir.path(), State::Closed, 1, "caller");
        caller_rec.ended_ms = Some(1);
        caller_rec.exit_code = Some(0);
        caller_rec.output_closed = true;
        caller_rec.output_expired = true;
        caller_rec.caller_id = true;
        save(&m.root, &caller_rec).unwrap();
        lock_or_recover(&m.sessions).insert(caller_uuid, dummy_session(&m.root, caller_rec));

        // 3. Insert MAX_EXPIRED_EPHEMERAL + 10 expired ephemeral sessions.
        let mut eph_ids = Vec::new();
        for i in 0..(MAX_EXPIRED_EPHEMERAL + 10) {
            let id = Uuid::new_v4();
            eph_ids.push(id);
            let mut rec = dummy_record(
                id,
                "a",
                dir.path(),
                State::Closed,
                (i + 2) as u64,
                format!("eph-{i}"),
            );
            rec.ended_ms = Some((i + 2) as u64);
            rec.exit_code = Some(0);
            rec.output_closed = true;
            rec.output_expired = true;
            lock_or_recover(&m.sessions).insert(id, dummy_session(&m.root, rec));
        }

        m.sweep();
        let sessions = lock_or_recover(&m.sessions);
        assert!(!lock_or_recover(&sessions.get(&open_id).unwrap().record).output_expired);
        assert!(sessions.contains_key(&caller_uuid));
        // Oldest 10 ephemeral sessions must have been reclaimed.
        assert_eq!(sessions.len(), MAX_EXPIRED_EPHEMERAL + 2);
        assert!(!sessions.contains_key(&eph_ids[0]));
        assert!(sessions.contains_key(eph_ids.last().unwrap()));
    }

    #[test]
    fn reclaimed_session_update_never_resurrects_deleted_json() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::with_limits(
            dir.path(),
            Limits {
                retention: Duration::from_millis(1),
                retained: 1,
                ..Default::default()
            },
        )
        .unwrap();

        let mut victims = Vec::new();
        for idx in 0..(MAX_EXPIRED_EPHEMERAL + 3) {
            let id = Uuid::new_v4();
            let mut rec = dummy_record(
                id,
                "a",
                dir.path(),
                State::Exited,
                10 + idx as u64,
                format!("reclaim-{idx}"),
            );
            rec.ended_ms = Some(10 + idx as u64);
            rec.exit_code = Some(0);
            rec.output_closed = true;
            rec.output_expired = true;
            save(&m.root, &rec).unwrap();
            let s = dummy_session(&m.root, rec);
            victims.push((id, s.clone()));
            lock_or_recover(&m.sessions).insert(id, s);
        }

        m.sweep();
        let (reclaimed_id, reclaimed_session) = &victims[0];
        let json_path = m.root.join(format!("{reclaimed_id}.json"));
        assert!(!json_path.exists(), "reclaimed json must be deleted");
        assert!(reclaimed_session.reclaimed.load(Ordering::Acquire));

        // Late background update on the reclaimed Session must NOT recreate the deleted json file.
        reclaimed_session.update(|r| r.output_closed = true);
        assert!(
            !json_path.exists(),
            "Session::update resurrected deleted json for reclaimed terminal"
        );
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn unix_pty_kill_escalates_for_sighup_sigterm_ignoring_child_without_esrch_error() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let rec = m
            .create(
                "alice",
                dir.path(),
                OpenArgs {
                    cwd: None,
                    program: Some("bash".into()),
                    args: vec!["-c".into(), "trap '' HUP TERM; echo READY; sleep 30".into()],
                    env: std::collections::BTreeMap::new(),
                    rows: None,
                    cols: None,
                    operation_id: None,
                },
            )
            .unwrap();
        let id = rec.terminal_id;

        // Wait until the trap is active and READY is printed.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if receipt
                .screen
                .as_ref()
                .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("READY")))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for READY"
            );
        }

        m.close("alice", id).unwrap();

        // Child ignores HUP & TERM -> killer must escalate to SIGKILL after grace period
        // and reach-pty-exit must finish cleanly with no ESRCH error.
        let close_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if !receipt.terminal.state.active() {
                assert_eq!(receipt.terminal.state, State::Closed);
                assert!(
                    receipt.terminal.error.is_none(),
                    "unexpected error on closed PTY: {:?}",
                    receipt.terminal.error
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < close_deadline,
                "SIGHUP/SIGTERM-ignoring PTY child was not killed in time"
            );
        }
    }

    #[tokio::test]
    async fn terminal_read_cancellable_exits_promptly_on_ct_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let id = Uuid::new_v4();
        let rec = dummy_record(id, "alice", dir.path(), State::Running, now(), "ct-read");
        lock_or_recover(&m.sessions).insert(id, dummy_session(&m.root, rec));

        let ct = CancellationToken::new();
        let trigger = ct.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            trigger.cancel();
        });
        let started = std::time::Instant::now();
        let receipt = m
            .read_cancellable(
                "alice",
                serde_json::from_value(serde_json::json!({
                    "terminal_id": id,
                    "cursor": 0,
                    "view": "stream",
                    "wait_seconds": 300
                }))
                .unwrap(),
                Some(&ct),
            )
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(receipt.terminal.terminal_id, id);
    }

    #[test]
    fn ephemeral_inputs_exceeding_4096_do_not_exhaust_retry_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let rec = dummy_record(
            id,
            "alice",
            dir.path(),
            State::Running,
            now(),
            "long-session",
        );
        let s = dummy_session(dir.path(), rec);
        let (sender, _responses, receiver) = input_channel();
        struct NoopMaster;
        impl MasterPty for NoopMaster {
            fn resize(&self, _size: PtySize) -> anyhow::Result<()> {
                Ok(())
            }
            fn get_size(&self) -> anyhow::Result<PtySize> {
                Ok(size(24, 80))
            }
            fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
                anyhow::bail!("unused")
            }
            fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
                anyhow::bail!("unused")
            }
            #[cfg(unix)]
            fn process_group_leader(&self) -> Option<std::ffi::c_int> {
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
        struct NoopKiller;
        impl portable_pty::ChildKiller for NoopKiller {
            fn kill(&mut self) -> std::io::Result<()> {
                Ok(())
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(NoopKiller)
            }
        }
        *lock_or_recover(&s.controls) = Some(Controls {
            sender,
            master: Box::new(NoopMaster),
            killer: Box::new(NoopKiller),
            #[cfg(not(windows))]
            fg_pgid: Arc::new(std::sync::atomic::AtomicI32::new(0)),
        });

        // Send 4100 ephemeral inputs (explicit_id = None): must never hit CapacityExceeded or grow s.inputs.
        for i in 0..4100usize {
            let sent =
                resolve_or_enqueue_input(&s, None, format!("fp-{i}"), b"a".to_vec()).unwrap();
            let msg = receiver.recv().expect("queued input");
            assert!(matches!(
                msg,
                Message::Input(ref bytes, ref queued) if bytes == b"a" && Arc::ptr_eq(queued, &sent)
            ));
        }
        assert_eq!(lock_or_recover(&s.inputs).len(), 0);

        // Explicit input_id still deduplicates and rejects conflicting fingerprints.
        let explicit = Uuid::new_v4();
        let first =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-same".into(), b"x".to_vec()).unwrap();
        let replay =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-same".into(), b"x".to_vec()).unwrap();
        assert!(Arc::ptr_eq(&first, &replay));
        assert_eq!(lock_or_recover(&s.inputs).len(), 1);
        let conflict =
            resolve_or_enqueue_input(&s, Some(explicit), "fp-other".into(), b"y".to_vec());
        assert_eq!(
            conflict.err().expect("expected conflict").code,
            Code::Conflict
        );

        lock_or_recover(&s.controls).take();
        drop(receiver);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn fast_exiting_command_transitions_to_exited_not_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let m = Terminals::open(dir.path()).unwrap();
        let rec = m
            .create(
                "alice",
                dir.path(),
                OpenArgs {
                    cwd: None,
                    program: Some("true".into()),
                    args: vec![],
                    env: std::collections::BTreeMap::new(),
                    rows: None,
                    cols: None,
                    operation_id: None,
                },
            )
            .unwrap();
        let id = rec.terminal_id;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let receipt = m
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "terminal_id": id,
                        "view": "screen",
                        "wait_seconds": 1
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            if !receipt.terminal.state.active() {
                assert_eq!(receipt.terminal.state, State::Exited);
                assert_eq!(receipt.terminal.exit_code, Some(0));
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for fast-exiting command"
            );
        }
    }
}
