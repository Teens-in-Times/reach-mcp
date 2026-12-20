use super::super::*;
use super::harness::TestEnv;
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
                yield_time_ms: Some(5000),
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
                cell_id: "cell-doesnotexist".into(),
                yield_time_ms: Some(100),
                max_output_tokens: None,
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
                cell_id: first.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: None,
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
                yield_time_ms: None,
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
                yield_time_ms: None,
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
                code: format!(
                    r#"await tools.shell({{ command: {sleep_cmd:?}, operation_id: null, wait_seconds: 30 }});"#
                ),
                yield_time_ms: Some(300),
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
    for _ in 0..120 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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
                yield_time_ms: Some(300_000),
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
    for _ in 0..40 {
        if env.hand.code_mode.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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
                        tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }});
                        await new Promise(r => setTimeout(r, 300));
                        text("done_without_await");
                    "#
                ),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(faf.status, CellStatus::Yielded);
    tokio::time::sleep(Duration::from_millis(450)).await;
    for _ in 0..40 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        env.hand.jobs.active_count(),
        0,
        "un-awaited Shell in exited yielded cell must be cancelled immediately"
    );
    let faf_done = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                cell_id: faf.cell_id,
                yield_time_ms: Some(1000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(faf_done.status, CellStatus::Completed);
    assert!(faf_done.render().0.contains("done_without_await"));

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
                yield_time_ms: None,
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
            "Shell",
            serde_json::json!({ "command": sleep_cmd, "wait_seconds": 30 }),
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
    let stores = Arc::new(Mutex::new(StoreRegistry::default()));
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
    let reg = stores.lock().unwrap();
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
    let reg = stores.lock().unwrap();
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
        auth_file: auth_file.clone(),
        default_cwd: dir.path().to_path_buf(),
        state_dir: dir.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: ShellKind::Auto,
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: JsEngine::default(),
        default_max_output_tokens,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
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
            default_cwd: None,
            request_default_cwd: None,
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

    // 2. Shell wait_seconds inheritance from yield_time_ms + background footnote
    let env = TestEnv::new();
    let p = env.issue("shell_p2", &["*"]);

    #[cfg(unix)]
    let sleep_2s = r#"await tools.shell({ argv: ["sh", "-c", "sleep 2; echo done_ok"] })"#;
    #[cfg(windows)]
    let sleep_2s =
        r#"await tools.shell({ command: "Start-Sleep -Seconds 2; Write-Output done_ok" })"#;

    let completed = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    "const r = {sleep_2s}; text(r.status, r.exit_code, r.stdout?.trim());"
                ),
                yield_time_ms: Some(6500),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(completed.status, CellStatus::Completed);
    let (rendered_ok, _) = completed.render();
    assert!(
        rendered_ok.contains("exited 0 done_ok"),
        "expected inherited wait_seconds to wait >2s and complete: {rendered_ok}"
    );
    assert!(
        !rendered_ok.contains("[note: Shell task"),
        "completed shell should have 0-byte footnote overhead: {rendered_ok}"
    );

    #[cfg(unix)]
    let slow_cmd =
        r#"await tools.shell({ argv: ["sh", "-c", "sleep 5; echo late"], wait_seconds: 1 })"#;
    #[cfg(windows)]
    let slow_cmd = r#"await tools.shell({ command: "Start-Sleep -Seconds 5; Write-Output late", wait_seconds: 1 })"#;

    let bg = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!("const r = {slow_cmd}; text('st=' + r.status);"),
                yield_time_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bg.status, CellStatus::Completed);
    let (rendered_bg, _) = bg.render();
    assert!(rendered_bg.contains("st=running"), "{rendered_bg}");
    assert!(
        rendered_bg.contains("[note: Shell task ")
            && rendered_bg
                .contains("is still running in background; inspect via Tasks({ task_id: \""),
        "expected background shell footnote: {rendered_bg}"
    );

    // If the same cell cancels the background shell task, the footnote is NOT appended.
    let cancelled_bg = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!("const r = {slow_cmd}; await tools.cancel({{ task_id: r.task_id }}); text('cancelled');"),
                yield_time_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cancelled_bg.status, CellStatus::Completed);
    let (rendered_cancel, _) = cancelled_bg.render();
    assert!(
        !rendered_cancel.contains("[note: Shell task"),
        "cancelled shell should not emit background footnote: {rendered_cancel}"
    );

    // If a cell fails after starting a background shell, it still emits the background footnote.
    let failed_bg = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!("const r = {slow_cmd}; throw new Error('boom');"),
                yield_time_ms: Some(5000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(failed_bg.status, CellStatus::Failed);
    let (rendered_fail, _) = failed_bg.render();
    assert!(
        rendered_fail.contains("[note: Shell task ")
            && rendered_fail.contains("is still running in background"),
        "failed cell should still report running background shell: {rendered_fail}"
    );

    // If a background shell finishes naturally before the cell completes (without being polled),
    // the footnote reports `finished in background` rather than stale `is still running`.
    #[cfg(unix)]
    let quick_bg_cmd = r#"await tools.shell({ argv: ["sh", "-c", "sleep 0.2; echo quick_done"], wait_seconds: 0 })"#;
    #[cfg(windows)]
    let quick_bg_cmd = r#"await tools.shell({ command: "Start-Sleep -Milliseconds 200; Write-Output quick_done", wait_seconds: 0 })"#;

    #[cfg(unix)]
    let quick_bg_wait_ms = 1200;
    #[cfg(windows)]
    let quick_bg_wait_ms = 3000;

    let finished_bg = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: format!("const r = {quick_bg_cmd}; await new Promise(res => setTimeout(res, {quick_bg_wait_ms})); text('done');"),
                yield_time_ms: Some(8000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(finished_bg.status, CellStatus::Completed);
    let (rendered_fin, _) = finished_bg.render();
    assert!(
        rendered_fin.contains("finished in background; inspect via Tasks({ task_id: \""),
        "expected accurate finished-in-background footnote: {rendered_fin}"
    );
}

#[test]
fn p1_16_reply_failure_meta_terminal_replies_and_fallbacks() {
    let make_record =
        |state: crate::terminal::State, error: Option<Failure>| crate::terminal::Record {
            terminal_id: uuid::Uuid::nil(),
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
        };

    let sample_err = Failure::new(Code::Internal, "no pty", "Install a PTY backend.");
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalOpen(make_record(
            crate::terminal::State::Interrupted,
            Some(sample_err.clone()),
        ))),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalClose(make_record(
            crate::terminal::State::Interrupted,
            Some(sample_err.clone()),
        ))),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    // Crash-recovered Interrupted terminal with error == None falls back to "interrupted".
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalOpen(make_record(
            crate::terminal::State::Interrupted,
            None,
        ))),
        (Some("interrupted".to_string()), None)
    );
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalClose(make_record(
            crate::terminal::State::Interrupted,
            None,
        ))),
        (Some("interrupted".to_string()), None)
    );
    // TerminalInput with explicit error vs Delivery::Unknown fallback.
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalInput(
            crate::terminal::InputReceipt {
                terminal_id: uuid::Uuid::nil(),
                input_id: uuid::Uuid::nil(),
                delivery: crate::terminal::Delivery::Unknown,
                error: Some(sample_err),
            }
        )),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    assert_eq!(
        reply_failure_meta(&crate::results::Reply::TerminalInput(
            crate::terminal::InputReceipt {
                terminal_id: uuid::Uuid::nil(),
                input_id: uuid::Uuid::nil(),
                delivery: crate::terminal::Delivery::Unknown,
                error: None,
            }
        )),
        (Some("delivery_unknown".to_string()), None)
    );
}

#[cfg(feature = "js-quickjs")]
#[tokio::test]
async fn p2_15_quickjs_yield_control_inside_timer_after_sync_yield() {
    let env = TestEnv::with_engine(JsEngine::QuickJs);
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
                yield_time_ms: Some(2000),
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
                cell_id: first.cell_id.clone(),
                yield_time_ms: Some(2000),
                max_output_tokens: None,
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
                cell_id: first.cell_id,
                yield_time_ms: Some(2000),
                max_output_tokens: None,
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
    for requested in [JsEngine::QuickJs, JsEngine::V8] {
        let cm = CodeMode::new_with_engine(requested);
        let expected = RuntimeBackend::for_engine(requested).engine().as_str();
        assert_eq!(cm.engine_name(), expected);
    }
}

#[test]
fn p2_17_ts_schema_alignment_for_recover_info_shell_mut() {
    let specs = schema::build_specs(&crate::catalog::tools());
    let recover = specs
        .iter()
        .find(|s| s.op_name == "Recover")
        .expect("Recover spec");
    assert!(
        recover.ts_signature.contains(
            "MutRes|{source_task_id:string;files:{path:string;before:any;proposed:any;current:any;matches_before:boolean;matches_proposed:boolean}[];recorded_receipt?:any}"
        ),
        "unexpected Recover TS: {}",
        recover.ts_signature
    );

    let info = specs
        .iter()
        .find(|s| s.op_name == "Info")
        .expect("Info spec");
    for needle in [
        "stateless_http:boolean",
        "alternate_screen:boolean",
        "process_tree_owned_before_start:boolean",
        "error?:string",
    ] {
        assert!(
            info.ts_signature.contains(needle),
            "Info TS missing `{needle}`: {}",
            info.ts_signature
        );
    }

    let exec_desc = render_tool_description("Exec", &specs, false);
    let shell_line = exec_desc
        .lines()
        .find(|l| l.starts_with("type ShellRes="))
        .expect("ShellRes line");
    assert!(
        shell_line.contains("status:\"queued\"|\"running\"|\"exited\";"),
        "ShellRes status should be narrowed: {shell_line}"
    );
    for forbidden in ["\"timed_out\"", "\"cancelled\"", "\"failed\""] {
        assert!(
            !shell_line.contains(forbidden),
            "ShellRes must not contain {forbidden}: {shell_line}"
        );
    }

    let mut_line = exec_desc
        .lines()
        .find(|l| l.starts_with("type MutRes="))
        .expect("MutRes line");
    assert!(
        mut_line.contains("status:\"preview\"|\"queued\"|\"running\"|\"completed\";"),
        "MutRes status should be narrowed: {mut_line}"
    );
    for forbidden in ["\"failed\"", "\"cancelled\""] {
        assert!(
            !mut_line.contains(forbidden),
            "MutRes must not contain {forbidden}: {mut_line}"
        );
    }
}
