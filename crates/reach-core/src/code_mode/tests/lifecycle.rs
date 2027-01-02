use super::super::*;
use super::harness::{TestEnv, poll_until};
use crate::Config;
use crate::ShellKind;
use crate::auth::Store;
use crate::engine::Hand;
use serde_json::Value as JsonValue;
use std::time::Instant;

#[tokio::test]
async fn yield_wait_uniform_error_and_exit_preserve_store() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read"]);
    let other = env.issue("other", &["read"]);

    let first = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("step1");
                    yield_control();
                    await new Promise(r => setTimeout(r, 150));
                    text("step2");
                "#
                .into(),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(first.status, CellStatus::Yielded, "{first:?}");

    // Other principal sees identical recovery hint as a truly missing cell_id.
    let err_other = env
        .hand
        .code_mode
        .cancel_cell(&other, &first.cell_id)
        .await
        .unwrap_err();
    let err_missing = env
        .hand
        .code_mode
        .wait(
            &other,
            WaitArgs {
                id: Some("cell-doesnotexist".into()),
                wait_ms: Some(100),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_other.code, Code::NotFound);
    assert_eq!(err_other.recovery, err_missing.recovery);

    let second = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                id: Some(first.cell_id),
                wait_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(second.status, CellStatus::Completed, "{second:?}");
    let (t2, _) = second.render();
    assert!(!t2.contains("step1") && t2.contains("step2"), "{t2}");

    // exit() inside try/catch toJSON cannot be swallowed and preserves prior store writes.
    let exited = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    store("early", 7);
                    text("before");
                    try { text({ toJSON() { exit(); return "x"; } }); } catch {}
                    text("after");
                "#
                .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(exited.status, CellStatus::Completed, "{exited:?}");
    let (te, _) = exited.render();
    assert!(te.contains("before") && !te.contains("after"), "{te}");

    let check = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"text(load("early"));"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(check.render().0.contains("7"));
}

#[tokio::test]
async fn shell_null_op_id_disconnect_fire_and_forget_and_exit_truncation() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "exec", "tasks"]);

    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";

    // 1. Explicit `operation_id: null` must not bypass active_shells tracking on terminate.
    let null_op_cell = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(r#"await tools.shell({{ command: {sleep_cmd:?}, timeout_s: 30 }});"#),
                yield_ms: Some(300),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(null_op_cell.status, CellStatus::Yielded);
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &null_op_cell.cell_id)
        .await
        .unwrap();
    let _ = poll_until(Duration::from_secs(6), || env.hand.jobs.active_count() == 0).await;
    assert_eq!(
        env.hand.jobs.active_count(),
        0,
        "operation_id: null must still be cancelled when cell terminates"
    );

    // 2. Dropping the initial execute() future before cell_id is returned aborts immediately.
    let started = Instant::now();
    let dropped = tokio::time::timeout(
        Duration::from_millis(80),
        env.hand.code_mode.execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: "while (true) {}".into(),
                yield_ms: Some(300_000),
                max_output_tokens: None,
                ..Default::default()
            },
        ),
    )
    .await;
    assert!(
        dropped.is_err(),
        "expected initial call to time out locally"
    );
    let _ = poll_until(Duration::from_secs(2), || {
        env.hand.code_mode.active_count() == 0
    })
    .await;
    assert_eq!(
        env.hand.code_mode.active_count(),
        0,
        "dropped initial execute() must not linger until yield_time_ms"
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    // 3. Yielded cell exiting with an un-awaited Shell cancels it immediately (not after 60s TTL)
    //    while keeping the final Completed output readable via Wait.
    let faf = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        yield_control();
                        tools.sh({{ command: {sleep_cmd:?}, timeout_s: 30 }});
                        await new Promise(r => setTimeout(r, 1200));
                        text("done_without_await");
                    "#
                ),
                yield_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(faf.status, CellStatus::Yielded);
    // Ensure the fire-and-forget shell tool call actually became inflight before asserting
    // that it is cancelled/reaped as soon as the yielded cell exits.
    let saw_inflight = poll_until(Duration::from_secs(2), || {
        env.hand.code_mode.inflight_tool_calls() > 0
    })
    .await;
    assert!(
        saw_inflight,
        "expected un-awaited tools.sh to register an inflight tool call before cell exit"
    );
    let faf_done = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                id: Some(faf.cell_id),
                wait_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(faf_done.status, CellStatus::Completed);
    assert!(faf_done.render().0.contains("done_without_await"));
    let _ = poll_until(Duration::from_millis(2500), || {
        env.hand.code_mode.inflight_tool_calls() == 0 && env.hand.jobs.active_count() == 0
    })
    .await;
    assert_eq!(
        env.hand.code_mode.inflight_tool_calls(),
        0,
        "un-awaited Shell in exited yielded cell must release its inflight slot immediately"
    );
    assert_eq!(
        env.hand.jobs.active_count(),
        0,
        "un-awaited Shell in exited yielded cell must be cancelled immediately"
    );

    // 4. Calling exit() inside toJSON() passed to text() must not falsely mark truncated.
    let exit_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text({ toJSON() { exit(); return "late"; } });"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(exit_out.status, CellStatus::Completed);
    assert!(!exit_out.truncated, "exit() must not flag output truncated");

    // 5. Pre-cancelled Shell submission fails immediately without creating a job record.
    let cancel_flag = Arc::new(AtomicBool::new(true));
    let before_ledger = env.hand.jobs.ledger_stats().0;
    let Err(err) = env
        .hand
        .execute_for_cancellable(
            &p,
            "Sh",
            serde_json::json!({ "command": sleep_cmd, "timeout_s": 30 }),
            cancel_flag,
            None,
            None,
        )
        .await
    else {
        panic!("expected pre-cancelled Shell submission to fail");
    };
    assert_eq!(err.code, Code::Interrupted);
    assert_eq!(env.hand.jobs.ledger_stats().0, before_ledger);
    assert_eq!(env.hand.jobs.active_count(), 0);

    // 6. merge_store preserves JS store() write order deterministically during LRU eviction.
    let raw_val = |v: JsonValue| -> common::SharedRawJson {
        Arc::new(
            serde_json::value::RawValue::from_string(serde_json::to_string(&v).unwrap()).unwrap(),
        )
    };
    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
    let key = "lru".to_string();
    let batch1: Vec<_> = (0..common::MAX_STORE_KEYS_PER_PRINCIPAL)
        .map(|i| (format!("k{i:02}"), Some((raw_val(JsonValue::from(i)), 2))))
        .collect();
    merge_store(&stores, &key, batch1);
    merge_store(
        &stores,
        &key,
        vec![
            ("z_first".into(), Some((raw_val(JsonValue::from(1)), 1))),
            ("a_second".into(), Some((raw_val(JsonValue::from(2)), 1))),
        ],
    );
    let reg = stores.read().unwrap();
    let bucket = &reg.buckets[&key];
    assert_eq!(bucket.entries.len(), common::MAX_STORE_KEYS_PER_PRINCIPAL);
    assert!(!bucket.entries.contains_key("k00"));
    assert!(!bucket.entries.contains_key("k01"));
    assert!(bucket.entries["z_first"].seq < bucket.entries["a_second"].seq);

    // 7. merge_store recomputes value size and skips spoofed oversized entries (`bytes = 0`).
    drop(reg);
    let huge = raw_val(JsonValue::String(
        "Z".repeat(common::MAX_STORED_VALUE_BYTES + 1024),
    ));
    merge_store(&stores, &key, vec![("spoof".into(), Some((huge, 0)))]);
    let reg = stores.read().unwrap();
    assert!(!reg.buckets[&key].entries.contains_key("spoof"));
    assert_eq!(
        reg.buckets[&key].entries.len(),
        common::MAX_STORE_KEYS_PER_PRINCIPAL
    );
}

#[tokio::test]
async fn phase2_shell_wait_inheritance_background_footnote_and_config_default_tokens() {
    // 1. Config.default_max_output_tokens validation & runtime effect
    let dir = tempfile::tempdir().unwrap();
    let auth_file = dir.path().join("auth.json");
    Store::default().save(&auth_file).unwrap();
    let make_cfg = |default_max_output_tokens: Option<usize>| Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: dir.path().to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            default_max_output_tokens: default_max_output_tokens.unwrap_or(10_000),
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (dir.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth_file.clone(),
        state_dir: dir.path().join("state"),
        tickets_file: (dir.path().join("state")).join("login-tickets.json"),
    };
    assert!(make_cfg(Some(127)).validate().is_err());
    assert!(make_cfg(Some(50_001)).validate().is_err());
    assert!(make_cfg(Some(128)).validate().is_ok());

    let hand = Hand::open(make_cfg(Some(128))).unwrap();
    let p_tok = {
        let mut store = Store::load(&auth_file).unwrap();
        let (cred_id, _) = store
            .issue("tok", "tok", vec!["*".into()], Some(3600))
            .unwrap();
        store.save(&auth_file).unwrap();
        Principal {
            credential_id: cred_id,
            id: "tok".into(),
            scopes: vec!["*".into()],
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
            max_output_tokens: None,
            request_max_output_tokens: None,
            client_default_max_output_tokens: None,
            client_max_output_tokens_cap: None,
            default_cwd: None,
            request_default_cwd: None,
            client_kind: crate::types::CodingAgentKind::Generic,
            ..Default::default()
        }
    };
    let out_default = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            p_tok.clone(),
            false,
            ExecArgs {
                code: "text('x'.repeat(2000));".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        out_default.truncated,
        "expected default_max_output_tokens=128 to truncate 2000-byte output"
    );
    let out_override = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            p_tok.clone(),
            false,
            ExecArgs {
                code: "text('x'.repeat(2000));".into(),
                max_output_tokens: Some(1000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        !out_override.truncated,
        "explicit max_output_tokens=1000 should override config default"
    );

    // 2. v2.0 `sh` always awaits completion cleanly (no background footnote) and yields cleanly on slow runs.
    let env = TestEnv::new();
    let p = env.issue("shell_p2", &["*"]);

    #[cfg(unix)]
    let sleep_2s = r#"await tools.sh({ argv: ["sh", "-c", "sleep 1; echo done_ok"] })"#;
    #[cfg(windows)]
    let sleep_2s = r#"await tools.sh({ command: "Start-Sleep -Seconds 1; Write-Output done_ok" })"#;

    let completed = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!("const r = {sleep_2s}; text(r.exit_code, r.stdout?.trim());"),
                yield_ms: Some(6500),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(completed.status, CellStatus::Completed, "{completed:?}");
    let (rendered_ok, _) = completed.render();
    assert!(
        rendered_ok.contains("0 done_ok"),
        "expected sh to await completion: {rendered_ok}"
    );
    assert!(
        !rendered_ok.contains("[note: Shell task"),
        "completed sh should have 0-byte footnote overhead: {rendered_ok}"
    );
}

#[test]
fn p1_16_reply_failure_meta_terminal_replies_and_fallbacks() {
    let make_record =
        |state: crate::terminal::State, error: Option<Failure>| crate::terminal::Record {
            terminal_id: uuid::Uuid::nil(),
            pty: true,
            owner: "test".into(),
            cwd: PathBuf::from("/tmp"),
            program: "sh".into(),
            pid: None,
            state,
            rows: 24,
            cols: 80,
            created_ms: 0,
            last_client_ms: 0,
            ended_ms: None,
            exit_code: None,
            output_closed: true,
            output_expired: false,
            error,
            fingerprint: String::new(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };

    let sample_err = Failure::new(Code::Internal, "no pty", "Install a PTY backend.");
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::ProcOpen(make_record(
            crate::terminal::State::Interrupted,
            Some(sample_err.clone()),
        ))),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    // Crash-recovered Interrupted proc with error == None falls back to "interrupted".
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::ProcOpen(make_record(
            crate::terminal::State::Interrupted,
            None,
        ))),
        (Some("interrupted".to_string()), None)
    );
    // ProcSend with explicit error vs Delivery::Unknown fallback.
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::ProcSend(
            crate::terminal::SendReceipt {
                id: format!("p_{}", uuid::Uuid::nil()),
                delivery: Some(crate::terminal::Delivery::Unknown),
                resized: false,
                eof_sent: false,
                error: Some(sample_err),
                state: None,
                exit_code: None,
                screen: None,
                stream: None,
                conpty_newline_rewritten: false,
                wait_for_matched: None,
            }
        )),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::ProcSend(
            crate::terminal::SendReceipt {
                id: format!("p_{}", uuid::Uuid::nil()),
                delivery: Some(crate::terminal::Delivery::Unknown),
                resized: false,
                eof_sent: false,
                error: None,
                state: None,
                exit_code: None,
                screen: None,
                stream: None,
                conpty_newline_rewritten: false,
                wait_for_matched: None,
            }
        )),
        (Some("delivery_unknown".to_string()), None)
    );
}

#[tokio::test]
async fn p2_15_v8_yield_control_inside_timer_after_sync_yield() {
    let env = TestEnv::new();
    let p = env.issue("p2-15", &["read"]);

    let first = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("sync_part");
                    yield_control();
                    await new Promise(resolve => {
                        setTimeout(() => {
                            text("timer_part");
                            yield_control();
                            setTimeout(() => {
                                text("final_part");
                                resolve();
                            }, 200);
                        }, 20);
                    });
                "#
                .into(),
                yield_ms: Some(2000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(first.status, CellStatus::Yielded, "{first:?}");
    let (r1, _) = first.render();
    assert!(r1.contains("sync_part"), "{r1}");

    let second = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                id: Some(first.cell_id.clone()),
                wait_ms: Some(2000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        second.status,
        CellStatus::Yielded,
        "expected timer callback yield_control() to yield again: {second:?}"
    );
    let (r2, _) = second.render();
    assert!(r2.contains("timer_part"), "{r2}");

    let third = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                id: Some(first.cell_id),
                wait_ms: Some(2000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(third.status, CellStatus::Completed, "{third:?}");
    let (r3, _) = third.render();
    assert!(r3.contains("final_part"), "{r3}");
}

#[test]
fn p2_16_engine_name_matches_active_backend() {
    let cm = CodeMode::new();
    let expected = RuntimeBackend::for_v8_default().engine_name();
    assert_eq!(cm.engine_name(), expected);
}

#[test]
fn p2_17_ts_schema_alignment_for_recover_info_shell_mut() {
    let specs = schema::build_specs(&crate::catalog::tools());
    let recover = specs
        .iter()
        .find(|s| s.op_name == "Recover")
        .expect("Recover spec");
    assert!(
        recover.ts_signature.contains("recover(")
            && recover.ts_signature.contains("MutRes")
            && recover.full_ts_signature.contains("restore?:boolean"),
        "unexpected Recover TS: {} / {}",
        recover.ts_signature,
        recover.full_ts_signature
    );

    let info = specs
        .iter()
        .find(|s| s.op_name == "Info")
        .expect("Info spec");
    for needle in [
        "stateless_http:boolean",
        "js_engine:string",
        "pty:boolean",
        "terminal_backend:",
    ] {
        assert!(
            info.ts_signature.contains(needle),
            "Info TS missing `{needle}`: {}",
            info.ts_signature
        );
    }

    let exec_desc = render_tool_description("Exec", &specs, false);
    let sh_line = exec_desc
        .lines()
        .find(|l| l.starts_with("type ShellRes="))
        .expect("ShellRes line");
    assert!(
        sh_line.contains("exit_code?:number;") && sh_line.contains("spill_key?:string"),
        "ShellRes should declare v2.0 shape: {sh_line}"
    );

    let mut_line = exec_desc
        .lines()
        .find(|l| l.starts_with("type MutRes="))
        .expect("MutRes line");
    assert!(
        mut_line.contains("status:string;") && mut_line.contains("id?:string;"),
        "MutRes should declare v2.0 shape: {mut_line}"
    );
}

#[tokio::test]
async fn v213_finished_cell_cache_releases_runtime_immediately_and_survives_delayed_wait() {
    let env = TestEnv::new();
    let alice = env.issue("alice", &["read"]);
    let bob = env.issue("bob", &["read"]);

    // 1. Yielded cell finishes while no observer is attached -> active_count drops to 0
    //    immediately (runtime/worker released), yet delayed Wait still retrieves full output.
    let yielded = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice.clone(),
            true,
            ExecArgs {
                code: r#"
                    yield_control();
                    await new Promise(r => setTimeout(r, 40));
                    text("delayed_ok:" + "x".repeat(400));
                "#
                .into(),
                yield_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded);
    let cid = yielded.cell_id.clone();

    // Wait until the actor parks the finished cell and frees its active slot.
    let freed = poll_until(Duration::from_secs(2), || {
        env.hand.code_mode.active_count() == 0
    })
    .await;
    assert!(
        freed,
        "finished yielded cell must release active_count immediately without waiting for Wait"
    );

    // Cross-principal Wait and Cancel must fail uniformly and NOT consume Alice's cached result.
    let bob_wait = env
        .hand
        .code_mode
        .wait_cell(&bob, &cid, Some(500), None)
        .await
        .unwrap_err();
    assert_eq!(bob_wait.code, Code::NotFound);
    let bob_cancel = env
        .hand
        .code_mode
        .cancel_cell(&bob, &cid)
        .await
        .unwrap_err();
    assert_eq!(bob_cancel.code, Code::NotFound);

    // Wait({ include_closed: false }) stays active-only; include_closed: true shows completed.
    assert!(
        env.hand
            .code_mode
            .list_cells(&alice.credential_id, false)
            .is_empty()
    );
    let closed = env.hand.code_mode.list_cells(&alice.credential_id, true);
    assert!(
        closed
            .iter()
            .any(|s| s.id == cid && s.status == CellStatus::Completed),
        "expected {cid} in include_closed list: {closed:?}"
    );

    // Delayed Wait retrieves the full output cleanly (and consumes it one-shot).
    let done = env
        .hand
        .code_mode
        .wait_cell(&alice, &cid, Some(1000), None)
        .await
        .unwrap();
    assert_eq!(done.status, CellStatus::Completed);
    let rendered = done.render().0;
    assert!(rendered.contains("delayed_ok:"), "{rendered}");

    // v0.4.3: Second Wait on a recently closed cell is idempotent (already_finished: true).
    let second = env
        .hand
        .code_mode
        .wait_cell(&alice, &cid, Some(500), None)
        .await
        .unwrap();
    assert!(second.already_finished);
    assert_eq!(second.status, CellStatus::Completed);

    // 2. Cancel on an already-finished unclaimed cell returns its terminal output and consumes it.
    let yielded2 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice.clone(),
            true,
            ExecArgs {
                code: r#"yield_control(); await new Promise(r => setTimeout(r, 30)); text("cancel_reads_cached");"#.into(),
                yield_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _ = poll_until(Duration::from_secs(2), || {
        env.hand.code_mode.active_count() == 0
    })
    .await;
    assert_eq!(env.hand.code_mode.active_count(), 0);
    let cancelled_done = env
        .hand
        .code_mode
        .cancel_cell(&alice, &yielded2.cell_id)
        .await
        .unwrap();
    assert_eq!(cancelled_done.status, CellStatus::Completed);
    assert!(cancelled_done.already_finished);
    assert!(!cancelled_done.is_error());
    assert!(cancelled_done.render().0.contains("cancel_reads_cached"));
    // Second Cancel on an already-consumed finished cell is idempotent (non-error, already_finished).
    let cancelled_again = env
        .hand
        .code_mode
        .cancel_cell(&alice, &yielded2.cell_id)
        .await
        .unwrap();
    assert!(cancelled_again.already_finished);
    assert!(!cancelled_again.is_error());
    assert_eq!(cancelled_again.status, CellStatus::Completed);
    // v0.4.3: Wait on an already-consumed finished cell is idempotent (non-error, already_finished).
    let waited_after_cancel = env
        .hand
        .code_mode
        .wait_cell(&alice, &yielded2.cell_id, Some(250), None)
        .await
        .unwrap();
    assert!(waited_after_cancel.already_finished);
    assert!(!waited_after_cancel.is_error());
    assert_eq!(waited_after_cancel.status, CellStatus::Completed);

    // 3. TTL expiry + evict_idle() prunes unclaimed finished cells cleanly.
    env.hand
        .code_mode
        .set_finished_cell_ttl_for_test(Duration::from_millis(60));
    let yielded3 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice.clone(),
            true,
            ExecArgs {
                code: r#"yield_control(); await new Promise(r => setTimeout(r, 20)); text("will_expire");"#.into(),
                yield_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _ = poll_until(Duration::from_secs(2), || {
        env.hand.code_mode.active_count() == 0
    })
    .await;
    // Intentionally wait past the 60ms finished_cell_ttl_for_test deadline before evict_idle().
    tokio::time::sleep(Duration::from_millis(90)).await;
    env.hand.code_mode.evict_idle();
    let expired = env
        .hand
        .code_mode
        .wait_cell(&alice, &yielded3.cell_id, Some(500), None)
        .await
        .unwrap();
    assert!(expired.already_finished);
    assert!(!expired.render().0.contains("will_expire"));

    // 4. Hard-deadline timeout while unattached parks the Terminated error so Wait sees it.
    let short_env = TestEnv::new();
    short_env
        .hand
        .code_mode
        .set_cell_lifetime_for_test(Duration::from_millis(150));
    let sp = short_env.issue("short", &["read"]);
    let y_timeout = short_env
        .hand
        .code_mode
        .execute(
            Arc::new(short_env.hand.clone()),
            sp.clone(),
            true,
            ExecArgs {
                code: r#"text("before_timeout"); yield_control(); await new Promise(r => setTimeout(r, 10000));"#.into(),
                yield_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(y_timeout.status, CellStatus::Yielded);
    let _ = poll_until(Duration::from_secs(2), || {
        short_env.hand.code_mode.active_count() == 0
    })
    .await;
    assert_eq!(short_env.hand.code_mode.active_count(), 0);
    let timed_out = short_env
        .hand
        .code_mode
        .wait_cell(&sp, &y_timeout.cell_id, Some(500), None)
        .await
        .unwrap();
    assert_eq!(timed_out.status, CellStatus::Terminated);
    assert!(
        timed_out
            .error
            .as_deref()
            .is_some_and(|e| e.contains("10-minute")),
        "{timed_out:?}"
    );
}

#[test]
fn v213_finished_cell_registry_enforces_per_principal_global_and_byte_caps() {
    use crate::code_mode::finished::{
        FinishedCell, FinishedCellRegistry, MAX_FINISHED_CELLS_GLOBAL,
        MAX_FINISHED_CELLS_PER_PRINCIPAL,
    };
    let mut reg = FinishedCellRegistry::default();
    let ttl = Duration::from_secs(900);
    let now = tokio::time::Instant::now();

    // Per-principal cap (32) evicts oldest for that owner while keeping other principals intact.
    for i in 0..(MAX_FINISHED_CELLS_PER_PRINCIPAL + 4) {
        reg.insert(
            FinishedCell {
                owner: "alice".into(),
                client_kind: crate::types::CodingAgentKind::Generic,
                cell_id: format!("c_a_{i}"),
                status: CellStatus::Completed,
                error: None,
                raw: crate::code_mode::output::RawSnapshot::default(),
                approx_bytes: 16,
                truncated_recorded: false,
                finished_at: now,
                audit: None,
                pending_telemetry: None,
            },
            ttl,
        );
    }
    assert_eq!(reg.len(), MAX_FINISHED_CELLS_PER_PRINCIPAL);
    assert!(reg.take_owned("alice", "c_a_0", now, ttl).is_none());
    assert!(
        reg.take_owned(
            "alice",
            &format!("c_a_{}", MAX_FINISHED_CELLS_PER_PRINCIPAL + 3),
            now,
            ttl
        )
        .is_some()
    );

    // Global cap (128) across multiple principals.
    reg.clear();
    for p in 0..6 {
        for i in 0..MAX_FINISHED_CELLS_PER_PRINCIPAL {
            reg.insert(
                FinishedCell {
                    owner: format!("u_{p}"),
                    client_kind: crate::types::CodingAgentKind::Generic,
                    cell_id: format!("c_{p}_{i}"),
                    status: CellStatus::Completed,
                    error: None,
                    raw: crate::code_mode::output::RawSnapshot::default(),
                    approx_bytes: 16,
                    truncated_recorded: false,
                    finished_at: now,
                    audit: None,
                    pending_telemetry: None,
                },
                ttl,
            );
        }
    }
    assert_eq!(reg.len(), MAX_FINISHED_CELLS_GLOBAL);
}
