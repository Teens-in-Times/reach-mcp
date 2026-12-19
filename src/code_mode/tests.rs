use super::*;
use crate::{Config, ShellKind, auth::Store};
use base64::Engine;

struct TestEnv {
    dir: tempfile::TempDir,
    hand: Hand,
    auth_file: std::path::PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        Self::with_engine(Default::default())
    }

    fn with_engine(js_engine: crate::JsEngine) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).unwrap();
        let cfg = Config {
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
            js_engine,
            default_max_output_tokens: None,
            mode: Default::default(),
            host_label: None,
        };
        let hand = Hand::open(cfg).unwrap();
        Self {
            dir,
            hand,
            auth_file,
        }
    }

    fn issue(&self, id: &str, scopes: &[&str]) -> Principal {
        let mut store = Store::load(&self.auth_file).unwrap();
        let (cred_id, _) = store
            .issue(
                id,
                id,
                scopes.iter().map(|s| (*s).into()).collect(),
                Some(3600),
            )
            .unwrap();
        store.credentials.get_mut(&cred_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
        store.save(&self.auth_file).unwrap();
        Principal {
            credential_id: cred_id,
            id: id.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            path_mode: crate::auth::PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            prompt_mode: None,
            request_prompt_mode: None,
        }
    }
}

#[test]
fn pragma_removed_and_bom_stripped() {
    // Stage 2: `// @exec:` pragma is removed; it is treated as an ordinary JS comment.
    let p = parse_exec_source(
        "\u{feff}// @exec: {\"yield_time_ms\": 2500, \"max_output_tokens\": 512}\r\ntext('hi');",
        None,
        None,
    )
    .unwrap();
    assert_eq!(p.yield_time_ms, DEFAULT_YIELD_TIME_MS);
    assert_eq!(p.max_output_tokens, DEFAULT_MAX_OUTPUT_TOKENS);
    assert!(p.code.starts_with("// @exec:"));

    let p2 = parse_exec_source("text('hi');", Some(9000), Some(1024)).unwrap();
    assert_eq!(p2.yield_time_ms, 9000);
    assert_eq!(p2.max_output_tokens, 1024);

    assert!(parse_exec_source("   ", None, None).is_err());

    // Optional args rendered with `a?:` and nested Recover versions not collapsed to `any`.
    let specs = schema::build_specs(&catalog::tools());
    let tasks = specs.iter().find(|s| s.js_name == "tasks").unwrap();
    assert!(
        tasks.ts_signature.starts_with("tasks(a?:"),
        "{}",
        tasks.ts_signature
    );
    let recover = specs.iter().find(|s| s.js_name == "recover").unwrap();
    assert!(recover.cold);
    assert!(
        recover.full_ts_signature.contains("\"present\""),
        "{}",
        recover.full_ts_signature
    );
}

#[tokio::test]
async fn text_console_store_load_and_principal_isolation() {
    let env = TestEnv::new();
    let alice = env.issue("alice", &["*"]);
    let alice_ro = env.issue("alice", &["read"]);
    let bob = env.issue("bob", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            alice.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("hello");
                    console.log("count", 3, { ok: true });
                    store("answer", { v: 42 });
                    text(load("answer").v);
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    assert!(rendered.contains("hello"), "{rendered}");
    assert!(rendered.contains("count 3 {\"ok\":true}"), "{rendered}");
    assert!(rendered.contains("42"), "{rendered}");

    // Same read-write credential shares store between Explore and Exec.
    let out2 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            alice.clone(),
            false,
            ExecArgs {
                code: r#"text(JSON.stringify(load("answer")));"#.into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out2.render().0.contains("{\"v\":42}"));

    // Separate read-only token sharing principal `alice` is isolated from read-write store.
    let out_ro = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            alice_ro,
            true,
            ExecArgs {
                code: r#"store("answer", "poison"); text("ro=" + String(load("missing")));"#.into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_ro.status, CellStatus::Completed);
    let check_rw = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            alice,
            true,
            ExecArgs {
                code: r#"text(JSON.stringify(load("answer")));"#.into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(check_rw.render().0.contains("{\"v\":42}"));

    // Bob cannot see Alice's stored key.
    let out3 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            bob,
            true,
            ExecArgs {
                code: r#"text(String(load("answer")));"#.into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out3.render().0.contains("undefined"));
}

#[tokio::test]
async fn concurrent_tools_as_settled_readonly_and_failed_mutation_rejects() {
    let env = TestEnv::new();
    std::fs::write(env.dir.path().join("a.txt"), "alpha\n").unwrap();
    std::fs::write(env.dir.path().join("b.txt"), "beta\n").unwrap();
    let p = env.issue("dev", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("has_edit=" + ("edit" in tools));
                    text("has_shell=" + ("shell" in tools));
                    text("has_read=" + (typeof tools.read === "function"));
                    const [ra, rb] = await Promise.all([
                        tools.read({ path: "a.txt" }),
                        tools.read({ path: "b.txt" }),
                    ]);
                    text(ra.text.trim() + "+" + rb.text.trim());
                    const settled = [];
                    for await (const r of as_settled([
                        tools.glob({ pattern: "*.txt" }),
                        tools.read({ path: "missing.txt" }),
                    ])) {
                        settled.push(r.status);
                    }
                    text("settled=" + settled.sort().join(","));
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (txt, _) = out.render();
    assert!(
        txt.contains("has_edit=false") && txt.contains("has_shell=false"),
        "{txt}"
    );
    assert!(txt.contains("1: alpha+1: beta"), "{txt}");
    assert!(txt.contains("settled=fulfilled,rejected"), "{txt}");

    // Failed edit (wrong sha256) MUST reject the Promise instead of silently resolving.
    let bad_edit = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    try {
                        await tools.edit({ path: "a.txt", old_string: "alpha", new_string: "x", expected_sha256: "000000000000" });
                        text("SILENT_SUCCESS");
                    } catch (e) {
                        text("REJECTED:" + e.message.slice(0, 60));
                    }
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bad_edit.status, CellStatus::Completed, "{bad_edit:?}");
    assert!(
        bad_edit.render().0.contains("REJECTED:"),
        "{}",
        bad_edit.render().0
    );

    // Valid read -> edit -> read succeeds in one round-trip.
    let out_rw = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            false,
            ExecArgs {
                code: r#"
                    const r = await tools.read({ path: "a.txt" });
                    const sha = r.sha256;
                    await tools.edit({ path: "a.txt", old_string: "alpha", new_string: "omega", expected_sha256: sha.slice(0, 12) });
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_rw.status, CellStatus::Completed, "{out_rw:?}");
    assert_eq!(
        std::fs::read_to_string(env.dir.path().join("a.txt")).unwrap(),
        "omega\n"
    );
}

#[tokio::test]
async fn yield_wait_uniform_error_and_exit_preserve_store() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read"]);
    let other = env.issue("other", &["read"]);

    let first = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
async fn limits_termination_shell_cancel_revocation_and_image_validation() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "exec", "tasks"]);

    // Infinite loop yields and terminates cleanly.
    let yielded = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: "while (true) {}".into(),
                yield_time_ms: Some(60),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded);
    let stopped = env
        .hand
        .code_mode
        .cancel_cell(&p, &yielded.cell_id)
        .await
        .unwrap();
    assert_eq!(stopped.status, CellStatus::Terminated);

    // ArrayBuffer 64 MiB cap rejects oversized allocation cleanly with RangeError.
    let ab = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    try { new Uint8Array(100 * 1024 * 1024); text("AB_OK"); }
                    catch (e) { text("AB_ERR:" + e.name); }
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(ab.render().0.contains("AB_ERR:RangeError"), "{ab:?}");

    // setTimeout pending cap at 256.
    let timers = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    let n = 0;
                    try { for (let i = 0; i < 300; i++) { setTimeout(() => {}, 60000); n++; } }
                    catch (e) { text("timers=" + n); }
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(timers.render().0.contains("timers=256"), "{timers:?}");

    // store() enforces 64-key cap and 256-byte key cap in-cell.
    let st = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    try { store("k".repeat(300), 1); text("LONG_OK"); } catch (e) { text("long_key_err"); }
                    let n = 0;
                    try { for (let i = 0; i < 70; i++) { store("k" + i, i); n++; } } catch (e) { text("keys=" + n); }
                "#
                .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let st_txt = st.render().0;
    assert!(
        st_txt.contains("long_key_err") && st_txt.contains("keys=64"),
        "{st_txt}"
    );

    // image() validates MIME allowlist & base64, and does NOT serialize `data` into JSON.
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"pngbytes");
    let img_ok = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: format!(r#"image("data:image/png;base64,{b64}"); text("ok");"#),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(img_ok.status, CellStatus::Completed, "{img_ok:?}");
    assert_eq!(img_ok.render().1.len(), 1);
    let serialized = serde_json::to_string(&img_ok).unwrap();
    assert!(
        !serialized.contains(&b64),
        "image data must not be duplicated in JSON"
    );

    for bad in [
        r#"image("https://example.com/a.png");"#,
        r#"image("data:image/svg+xml;base64,PHN2Zz4=");"#,
        r#"image("data:image/png;base64,!!!not-base64!!!");"#,
    ] {
        let r = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: bad.into(),
                    yield_time_ms: None,
                    max_output_tokens: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, CellStatus::Failed, "{bad}");
    }

    // Live revocation stops subsequent nested tools.* inside an already-running cell.
    let rev_p = env.issue("rev", &["read"]);
    let running = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            rev_p.clone(),
            true,
            ExecArgs {
                code: r#"
                    await new Promise(r => setTimeout(r, 150));
                    try { await tools.info(); text("STILL_ALLOWED"); }
                    catch (e) { text("REVOKED_OK:" + e.message); }
                "#
                .into(),
                yield_time_ms: Some(30),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(running.status, CellStatus::Yielded);
    let mut store = Store::load(&env.auth_file).unwrap();
    store
        .credentials
        .get_mut(&rev_p.credential_id)
        .unwrap()
        .revoked = true;
    store.save(&env.auth_file).unwrap();
    let after_rev = env
        .hand
        .code_mode
        .wait(
            &rev_p,
            WaitArgs {
                cell_id: running.cell_id,
                yield_time_ms: Some(3000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    assert!(
        after_rev.render().0.contains("REVOKED_OK:"),
        "{after_rev:?}"
    );

    // Terminating a cell with an active Shell task cancels the child Shell task too.
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let sh_cell = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"await tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }});"#
                ),
                yield_time_ms: Some(300),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sh_cell.status, CellStatus::Yielded);
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &sh_cell.cell_id)
        .await
        .unwrap();
    for _ in 0..120 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let active = env.hand.jobs.active_count();
    assert_eq!(
        active, 0,
        "terminating cell must cancel its in-flight Shell task"
    );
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
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
async fn review_fixes_rab_budgets_deadline_audit_cancel_and_piggyback() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write", "exec", "tasks"]);

    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";

    // F9: Resizable ArrayBuffers are rejected (including constructor alias & getter TOCTOU),
    // while fixed ArrayBuffers and TypedArray .buffer continue working.
    // F12: Forbidden globals deleted, dynamic import rejected, as_settled Map, stream_settled,
    // content iterable, and clearTimeout.
    let sandbox = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const checks = [];
                    const expectRange = (name, fn) => {
                        try { fn(); checks.push(name + ":FAIL"); }
                        catch (e) { checks.push(name + ":" + (e instanceof RangeError ? "OK" : e.name)); }
                    };
                    expectRange("rab_ctor", () => new ArrayBuffer(0, { maxByteLength: 1024 }));
                    const Ctor = new Uint8Array(0).buffer.constructor;
                    expectRange("rab_alias", () => new Ctor(0, { maxByteLength: 1024 }));
                    expectRange("rab_reflect", () => Reflect.construct(ArrayBuffer, [0, { maxByteLength: 1024 }]));
                    const fixed = new ArrayBuffer(16);
                    checks.push("fixed_inst:" + (fixed instanceof ArrayBuffer));
                    checks.push("fixed_slice:" + fixed.slice(0, 4).byteLength);
                    checks.push("u8_inst:" + (new Uint8Array(4).buffer instanceof ArrayBuffer));
                    if (typeof fixed.resize === "function") {
                        expectRange("rab_resize", () => fixed.resize(8));
                    }
                    let reads = 0;
                    const toctou = new ArrayBuffer(16, { get maxByteLength() { return reads++ ? 1024 : undefined; } });
                    checks.push("toctou_fixed:" + (!toctou.resizable && toctou.byteLength === 16));

                    checks.push("globals:" + [typeof Atomics, typeof SharedArrayBuffer, typeof WebAssembly].join(","));
                    try { await import("./x.js"); checks.push("dyn_import:FAIL"); }
                    catch { checks.push("dyn_import:OK"); }

                    const map = new Map([["a", Promise.resolve(1)], ["b", Promise.reject(new Error("no"))]]);
                    const seen = {};
                    await stream_settled(map, (r) => { seen[r.index] = r.status; });
                    checks.push("map:" + seen.a + "," + seen.b);

                    let fired = false;
                    const tid = setTimeout(() => { fired = true; }, 10);
                    clearTimeout(tid);
                    await new Promise((r) => setTimeout(r, 40));
                    checks.push("clearTimeout:" + (!fired));

                    text(checks.join(" "));
                    content([{ type: "text", text: "c1" }, { type: "text", text: "c2" }]);
                "#
                .into(),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(sandbox.status, CellStatus::Completed, "{sandbox:?}");
    let txt = sandbox.render().0;
    for needle in [
        "rab_ctor:OK",
        "rab_alias:OK",
        "rab_reflect:OK",
        "fixed_inst:true",
        "fixed_slice:4",
        "u8_inst:true",
        "toctou_fixed:true",
        "globals:undefined,undefined,undefined",
        "dyn_import:OK",
        "map:fulfilled,rejected",
        "clearTimeout:true",
        "c1",
        "c2",
    ] {
        assert!(txt.contains(needle), "missing {needle} in:\n{txt}");
    }

    // F12: Static import is rejected at compile/link time.
    let static_imp = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"import x from "fs"; text(x);"#.into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(static_imp.status, CellStatus::Failed);

    // F8: Exhausting 64 MiB ArrayBuffer budget and accessing Uint8Array.buffer fails cleanly (no abort).
    let f8 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"globalThis.keep = new ArrayBuffer(64 * 1024 * 1024); new Uint8Array(16).buffer; text("NO");"#
                    .into(),
                yield_time_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(f8.status, CellStatus::Failed, "{f8:?}");

    // F11: Pending nested tool input bytes are capped at 16 MiB per cell.
    let f11 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const big = "x".repeat(3_500_000);
                    let rejected = false;
                    for (let i = 0; i < 6; i++) {
                        try { tools.info({ pad: big }).catch(() => {}); }
                        catch (e) { if (String(e).includes("input buffer exceeded")) { rejected = true; break; } }
                    }
                    text("rejected=" + rejected);
                "#
                .into(),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(f11.status, CellStatus::Completed, "{f11:?}");
    assert!(f11.render().0.contains("rejected=true"), "{f11:?}");

    // F6: inject_reply_images enforces aggregate 16 MiB base64 budget per nested reply.
    let make_img = |len: usize| crate::image::Image {
        path: PathBuf::from("pic.png"),
        mime_type: "image/png".into(),
        bytes: len,
        sha256: "0".repeat(64),
        width: Some(1),
        height: Some(1),
        original_width: None,
        original_height: None,
        resized: false,
        data: "A".repeat(len),
    };
    let batch_reply = crate::operation::Reply::ReadMany(crate::files::ReadBatch {
        files: vec![
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
            crate::files::ReadEntry::Image(make_img(6 * 1024 * 1024)),
        ],
    });
    let mut val = serde_json::to_value(&batch_reply).unwrap();
    inject_reply_images(&batch_reply, &mut val);
    let arr = val["files"].as_array().unwrap();
    assert!(arr[0].get("data").is_some());
    assert!(arr[1].get("data").is_some());
    assert!(arr[2].get("data").is_none());
    assert_eq!(arr[2]["data_omitted"], JsonValue::Bool(true));

    // F3: Single cell launching 32 slow shells cannot starve global_tool_slots (32) for another cell.
    let hog = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        for (let i = 0; i < 32; i++) {{
                            tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }}).catch(() => {{}});
                        }}
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hog.status, CellStatus::Yielded);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let fast_other = tokio::time::timeout(
        Duration::from_secs(5),
        env.hand.code_mode.execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"const info = await tools.info(); text("ok:" + !!info);"#.into(),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        ),
    )
    .await
    .expect("second cell must not be starved by 32 pending calls in first cell")
    .unwrap();
    assert!(fast_other.render().0.contains("ok:true"));
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &hog.cell_id)
        .await
        .unwrap();
    for _ in 0..40 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // F16: Queued non-Shell file mutation is cancelled when cell terminates before it starts.
    let target_file = env.dir.path().join("queued_never_written.txt");
    let queued = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        for (let i = 0; i < 4; i++) {{
                            tools.shell({{ command: {sleep_cmd:?}, wait_seconds: 30 }}).catch(() => {{}});
                        }}
                        await new Promise(r => setTimeout(r, 250));
                        tools.write({{ path: "queued_never_written.txt", mode: "create", content: "nope" }}).catch((e) => {{
                            if (String(e).includes("invalid_arguments")) text("BAD_WRITE_ARGS");
                        }});
                        await new Promise(r => setTimeout(r, 100));
                        yield_control();
                        await new Promise(r => setTimeout(r, 30000));
                    "#
                ),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!queued.render().0.contains("BAD_WRITE_ARGS"));
    assert_eq!(queued.status, CellStatus::Yielded);
    let _ = env
        .hand
        .code_mode
        .cancel_cell(&p, &queued.cell_id)
        .await
        .unwrap();
    for _ in 0..40 {
        if env.hand.jobs.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !target_file.exists(),
        "queued Write should have been cancelled when cell terminated"
    );

    // F19: Pre-cancelled TerminalOpen fails without creating a terminal session.
    let term_p = env.issue("term_dev", &["terminal"]);
    let Err(term_err) = env
        .hand
        .execute_for_cancellable(
            &term_p,
            "TerminalOpen",
            serde_json::json!({}),
            Arc::new(AtomicBool::new(true)),
            None,
            None,
        )
        .await
    else {
        panic!("expected pre-cancelled TerminalOpen to fail");
    };
    assert_eq!(term_err.code, Code::Interrupted);
    assert!(env.hand.terminals.list("term_dev").is_empty());

    // F4: Denied (revoked) nested tool calls write audit rows with ok=false.
    let rev = env.issue("audit_rev", &["read"]);
    let rev_cell = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            rev.clone(),
            true,
            ExecArgs {
                code: r#"
                    yield_control();
                    await new Promise(r => setTimeout(r, 150));
                    try { await tools.info(); } catch {}
                "#
                .into(),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut store = Store::load(&env.auth_file).unwrap();
    store
        .credentials
        .get_mut(&rev.credential_id)
        .unwrap()
        .revoked = true;
    store.save(&env.auth_file).unwrap();
    let _ = env
        .hand
        .code_mode
        .wait(
            &rev,
            WaitArgs {
                cell_id: rev_cell.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let audit_log = std::fs::read_to_string(env.dir.path().join("state/audit.jsonl")).unwrap();
    assert!(
        audit_log.lines().any(|l| l.contains("\"audit_rev\"")
            && l.contains("\"code:Info\"")
            && l.contains("\"ok\":false")),
        "expected denied code:Info audit entry in:\n{audit_log}"
    );
    assert!(
        audit_log
            .lines()
            .any(|l| l.contains("\"code:Shell\"") && l.contains("\"ok\":false")),
        "expected cancelled code:Shell audit entry in:\n{audit_log}"
    );

    // F2 + F5: Hard deadline firing before yield_time_ms returns Terminated + is_error() == true.
    let short_env = TestEnv::new();
    short_env
        .hand
        .code_mode
        .set_cell_lifetime_for_test(Duration::from_millis(150));
    let sp = short_env.issue("short", &["read"]);
    let expired = short_env
        .hand
        .code_mode
        .execute(
            short_env.hand.clone(),
            sp,
            true,
            ExecArgs {
                code: "while (true) {}".into(),
                yield_time_ms: Some(5_000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(expired.status, CellStatus::Terminated, "{expired:?}");
    assert!(expired.error.is_some(), "{expired:?}");
    assert!(expired.is_error(), "{expired:?}");

    // F20 + F21: Grep retains file_hashes when hitting limit mid-file, and files_only prints (v=hash).
    std::fs::write(env.dir.path().join("multi.txt"), "hit1\nhit2\nhit3\nhit4\n").unwrap();
    let grep_lim = env
        .hand
        .execute_for(
            &p,
            "Grep",
            serde_json::json!({ "pattern": "hit", "limit": 2 }),
        )
        .await
        .unwrap();
    let grep_json = serde_json::to_value(&grep_lim).unwrap();
    assert_eq!(grep_json["matches"].as_array().unwrap().len(), 2);
    assert!(
        grep_json["file_hashes"].get("multi.txt").is_some(),
        "file_hashes missing multi.txt on limit cutoff: {grep_json}"
    );
    let grep_fo = env
        .hand
        .execute_for(
            &p,
            "Grep",
            serde_json::json!({ "pattern": "hit", "files_only": true }),
        )
        .await
        .unwrap();
    let fo_rendered = crate::format::reply(&grep_fo);
    assert!(
        fo_rendered.contains("multi.txt (v="),
        "files_only render missing (v=hash): {fo_rendered}"
    );

    // F18: Delayed Shell failure (wait_seconds: 0) still exposes error_context on Tasks and Poll.
    std::fs::write(env.dir.path().join("err.rs"), "fn main() { oops }\n").unwrap();
    #[cfg(windows)]
    let fail_cmd =
        "Start-Sleep -Milliseconds 200; [Console]::Error.WriteLine(' --> err.rs:1:13'); exit 1";
    #[cfg(not(windows))]
    let fail_cmd = "sleep 0.2; echo ' --> err.rs:1:13' >&2; exit 1";
    let started_sh = env
        .hand
        .execute_for(
            &p,
            "Shell",
            serde_json::json!({ "command": fail_cmd, "wait_seconds": 0 }),
        )
        .await
        .unwrap();
    let task_id = serde_json::to_value(&started_sh).unwrap()["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    let waited = env
        .hand
        .inspect_task(&p, uuid::Uuid::parse_str(&task_id).unwrap(), 10)
        .await
        .unwrap();
    let waited_json = serde_json::to_value(&waited).unwrap();
    assert_eq!(waited_json["status"], "exited", "{waited_json}");
    assert!(
        waited_json.get("submitted_ms").is_none()
            && waited_json.get("stdout_stored").is_none()
            && waited_json.get("stderr_stored").is_none(),
        "Tasks wire projection must omit internal telemetry: {waited_json}"
    );
    let ctx = waited_json["error_context"].as_array();
    assert!(
        ctx.is_some_and(|a| !a.is_empty()),
        "Tasks report missing error_context after delayed completion: {waited_json}"
    );
    let polled = env
        .hand
        .execute_for(&p, "Poll", serde_json::json!({ "task_id": task_id }))
        .await
        .unwrap();
    let polled_json = serde_json::to_value(&polled).unwrap();
    assert!(
        polled_json["error_context"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "Poll report missing error_context: {polled_json}"
    );

    // Code Mode durable tasks without explicit operation_id (or with null) remain ephemeral
    // (`caller_id = false`), while explicit operation_id preserves `caller_id = true`.
    let explicit_id = Uuid::new_v4();
    let eph = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    r#"
                        const w1 = await tools.write({{ path: "e1.txt", mode: "create", content: "1" }});
                        const w2 = await tools.write({{ path: "e2.txt", mode: "create", content: "2", operation_id: null }});
                        const w3 = await tools.write({{ path: "e3.txt", mode: "create", content: "3", operation_id: {id:?} }});
                        text(JSON.stringify([w1.task_id, w2.task_id, w3.task_id]));
                    "#,
                    id = explicit_id.to_string(),
                ),
                yield_time_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(eph.status, CellStatus::Completed, "{eph:?}");
    let out_text = match &eph.items[0] {
        OutputItem::Text { text } => text,
        other => panic!("expected text output, got {other:?}"),
    };
    let ids: Vec<String> = serde_json::from_str(out_text).unwrap();
    let is_caller_id = |id_str: &str| {
        let tid = Uuid::parse_str(id_str).unwrap();
        let t = env.hand.jobs.get_owned(&p.id, tid).unwrap();
        t.record.lock().unwrap().caller_id
    };
    assert!(
        !is_caller_id(&ids[0]),
        "omitted operation_id must be ephemeral"
    );
    assert!(
        !is_caller_id(&ids[1]),
        "null operation_id must be ephemeral"
    );
    assert!(
        is_caller_id(&ids[2]),
        "explicit operation_id must retain caller_id"
    );
}

#[tokio::test]
async fn inputs_global_is_frozen_null_proto_validated_and_guides_match_scope() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write"]);

    let tricky = "C:\\Users\\app\\config\r\n`backticks` ${not_interp} \"quotes\" 'single' 中文";
    let inputs = vec![
        InputEntry {
            key: "src/tricky.js".to_string(),
            value: tricky.to_string(),
        },
        InputEntry {
            key: "__proto__".to_string(),
            value: "polluted?".to_string(),
        },
        InputEntry {
            key: "pyproject.toml".to_string(),
            value: "[project]\nname = \"demo\"\n".to_string(),
        },
    ];

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    const awaitedInputs = await Promise.resolve(INPUTS);
                    const res = {
                        nullProto: Object.getPrototypeOf(INPUTS) === null,
                        frozen: Object.isFrozen(INPUTS),
                        rawDeleted: !("__REACH_RAW_INPUTS__" in globalThis),
                        protoOwn: INPUTS["__proto__"],
                        dotted: INPUTS["pyproject.toml"],
                        plainClean: ({}).polluted === undefined && Object.prototype.toString.call({}) === "[object Object]",
                        keys: Object.keys(INPUTS).sort(),
                        exact: INPUTS["src/tricky.js"],
                        inMissing: (() => { Object.prototype.has = () => true; try { return "no_such_key" in INPUTS; } finally { delete Object.prototype.has; } })(),
                        notThenable: awaitedInputs === INPUTS,
                        jsonOk: JSON.parse(JSON.stringify(INPUTS))["pyproject.toml"].includes("demo"),
                        missingErr: (() => { try { return INPUTS.no_such_key; } catch (e) { return `${e.name}:${e.message}`; } })(),
                        mutateErr: (() => { try { INPUTS.x = "1"; return false; } catch (e) { return e instanceof TypeError; } })(),
                        reassignErr: (() => { try { globalThis.INPUTS = {}; return false; } catch (e) { return e instanceof TypeError; } })(),
                    };
                    for (const [path, content] of Object.entries(INPUTS)) {
                        if (path.endsWith(".js")) {
                            await tools.write({ cwd: ".", path, mode: "create", content });
                        }
                    }
                    text(JSON.stringify(res));
                "#
                .into(),
                inputs,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let txt = match &out.items[0] {
        OutputItem::Text { text } => text,
        other => panic!("expected text, got {other:?}"),
    };
    let parsed: JsonValue = serde_json::from_str(txt).unwrap();
    assert_eq!(parsed["nullProto"], true);
    assert_eq!(parsed["frozen"], true);
    assert_eq!(parsed["rawDeleted"], true);
    assert_eq!(parsed["protoOwn"], "polluted?");
    assert_eq!(parsed["dotted"], "[project]\nname = \"demo\"\n");
    assert_eq!(parsed["plainClean"], true);
    assert_eq!(parsed["exact"], tricky);
    assert_eq!(parsed["inMissing"], false);
    assert_eq!(parsed["notThenable"], true);
    assert_eq!(parsed["jsonOk"], true);
    let missing_err = parsed["missingErr"].as_str().unwrap();
    assert!(missing_err.starts_with("ReferenceError:"), "{missing_err}");
    assert!(missing_err.contains("no_such_key"), "{missing_err}");
    assert!(missing_err.contains("src/tricky.js"), "{missing_err}");
    assert_eq!(parsed["mutateErr"], true);
    assert_eq!(parsed["reassignErr"], true);
    assert_eq!(
        std::fs::read_to_string(env.dir.path().join("src/tricky.js")).unwrap(),
        tricky
    );

    // Omitted `inputs` still exposes an empty frozen `INPUTS`, and `;BASE64` data URI works.
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"pngbytes");
    let empty_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: format!(
                    r#"image("DATA:image/png;BASE64,{b64}"); text(Object.keys(INPUTS).length + ":" + Object.isFrozen(INPUTS));"#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_out.status, CellStatus::Completed, "{empty_out:?}");
    assert!(empty_out.render().0.contains("0:true"));
    assert_eq!(empty_out.render().1.len(), 1);

    // Explicit protocol-named key (`then`) is preserved as an own property.
    let then_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text(INPUTS.then);"#.into(),
                inputs: vec![InputEntry {
                    key: "then".into(),
                    value: "literal-then".into(),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(then_out.status, CellStatus::Completed, "{then_out:?}");
    assert!(then_out.render().0.contains("literal-then"));

    // Validation caps: duplicate key, >64 keys, >256B key, >8 MiB total, >8 MiB code.
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: vec![
                        InputEntry {
                            key: "dup".into(),
                            value: "a".into(),
                        },
                        InputEntry {
                            key: "dup".into(),
                            value: "b".into(),
                        },
                    ],
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let too_many: Vec<InputEntry> = (0..=common::MAX_INPUT_KEYS)
        .map(|i| InputEntry {
            key: format!("k{i}"),
            value: "v".into(),
        })
        .collect();
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: too_many,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let long_key = vec![InputEntry {
        key: "k".repeat(common::MAX_INPUT_KEY_BYTES + 1),
        value: "v".into(),
    }];
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: long_key,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let huge_val = vec![InputEntry {
        key: "big".into(),
        value: "x".repeat(common::MAX_INPUT_TOTAL_BYTES + 1),
    }];
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: huge_val,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: " ".repeat(common::MAX_INPUT_TOTAL_BYTES + 1),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );

    // Guide & tool descriptions reflect actual scope and INPUTS / parent-dir behavior.
    let no_term_guide = catalog::guide(&p, env.dir.path(), ShellKind::Auto);
    assert!(no_term_guide.contains("Shell requires `exec`"));
    assert!(!no_term_guide.contains("sandboxed V8 isolate"));
    assert!(!no_term_guide.contains("`Tasks`"), "{no_term_guide}");
    let with_term = env.issue("term", &["read", "exec", "terminal"]);
    assert!(
        catalog::guide(&with_term, env.dir.path(), ShellKind::Auto).contains("terminals persist")
    );
    let exec_desc =
        render_tool_description("Exec", &env.hand.code_mode.enabled_specs(&p, false), false);
    assert!(exec_desc.contains("INPUTS"));
    assert!(exec_desc.contains("type MutRes="));
    assert!(exec_desc.contains("type EditOp="));
    assert!(exec_desc.contains("r.sha256"));
    assert!(exec_desc.contains("delete(") && exec_desc.contains("rename("));
    assert!(!exec_desc.contains("type ShellRes="));
    assert!(!exec_desc.contains("sandboxed V8 isolate"));

    let explore_desc =
        render_tool_description("Explore", &env.hand.code_mode.enabled_specs(&p, true), true);
    assert!(explore_desc.contains("type Err="));
    assert!(explore_desc.contains("INPUTS"));
    assert!(!explore_desc.contains("type MutRes="));
    assert!(!explore_desc.contains("delete("));

    // Every registered operation must declare an explicit non-`any` TS return type.
    for spec in schema::build_specs(&crate::operation::Operation::definitions()) {
        assert!(
            !spec.ts_signature.ends_with("Promise<any>"),
            "missing TS return type for {}: {}",
            spec.op_name,
            spec.ts_signature
        );
    }
    let full = env.issue("full", &["read", "write", "exec", "tasks"]);
    let full_desc = render_tool_description(
        "Exec",
        &env.hand.code_mode.enabled_specs(&full, false),
        false,
    );
    assert!(full_desc.contains("type ShellRes="));
    assert!(full_desc.contains("r.exit_code!==0"));
}

#[tokio::test]
async fn v070_cell_cwd_metadata_only_delete_rename_and_error_dedup() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write", "exec", "tasks"]);
    let ro = env.issue("ro", &["read"]);

    // 1. Error prefix deduplication.
    let err1 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"throw new Error("boom");"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r1 = err1.render().0;
    assert!(r1.contains("Error: boom"), "{r1}");
    assert!(!r1.contains("Error: Error:"), "{r1}");

    let err2 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"throw new ReferenceError("nope");"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r2 = err2.render().0;
    assert!(r2.contains("ReferenceError: nope"), "{r2}");
    assert!(!r2.contains("Error: ReferenceError:"), "{r2}");

    let err3 = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            ro.clone(),
            true,
            ExecArgs {
                code: r#"await Promise.any([]);"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r3 = err3.render().0;
    assert!(r3.contains("AggregateError:"), "{r3}");
    assert!(!r3.contains("Error: AggregateError:"), "{r3}");

    // 2. Invalid top-level `cwd` fails upfront without leaking an active cell.
    let bad_cwd = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: "text(1)".into(),
                cwd: Some(PathBuf::from("does-not-exist-dir")),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_cwd.code, Code::InvalidArguments);
    assert_eq!(env.hand.code_mode.active_count(), 0);

    // 3. Batch `metadata_only: true` reads 20 x 4 KiB files (80 KiB > 48 KiB budget) without failing;
    //    normal read hits CapacityExceeded with a recovery hint pointing to `metadata_only: true`.
    let sub = env.dir.path().join("batch");
    std::fs::create_dir_all(&sub).unwrap();
    let mut names = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:02}.txt");
        let chunk = format!("{}\n", "b".repeat(500)).repeat(10); // 10 lines x 500 chars (~5 KiB/file)
        let body = if i == 0 {
            format!("\u{feff}line1\r\nline2\r\n{chunk}")
        } else {
            chunk
        };
        std::fs::write(sub.join(&name), body).unwrap();
        names.push(name);
    }
    std::fs::write(sub.join("pic.png"), b"\x89PNG\r\n\x1a\n\x00\x00").unwrap();
    let names_json = serde_json::to_string(&names).unwrap();
    let meta_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            ro.clone(),
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("batch")),
                code: format!(
                    r#"
                    const paths = {names_json};
                    const meta = await tools.read_many({{ paths, metadata_only: true }});
                    const full = await tools.read_many({{ paths }});
                    let pngCode = null;
                    try {{
                        const png = await tools.read({{ path: "pic.png", metadata_only: true }});
                        pngCode = png.error ? png.error.code : "ok";
                    }} catch (e) {{
                        pngCode = e.code;
                    }}
                    text(JSON.stringify({{
                        metaCount: meta.files.length,
                        metaAllOk: meta.files.every(f => f.metadata_only === true && typeof f.sha256 === "string" && f.sha256.length === 16 && f.text === undefined),
                        f0: {{ bytes: meta.files[0].bytes, lines: meta.files[0].total_lines, enc: meta.files[0].encoding, line_endings: meta.files[0].line_endings }},
                        fullErrors: full.files.filter(f => f.error).map(f => ({{ code: f.error.code, rec: f.error.recovery }})),
                        pngCode,
                    }}));
                    "#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(meta_out.status, CellStatus::Completed, "{meta_out:?}");
    let mv: JsonValue = match &meta_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(mv["metaCount"], 20);
    assert_eq!(mv["metaAllOk"], true, "{mv}");
    assert_eq!(mv["f0"]["enc"], "utf8_bom");
    assert_eq!(mv["f0"]["line_endings"], "mixed");
    assert_eq!(mv["f0"]["lines"], 12);
    assert!(mv["f0"]["bytes"].as_u64().unwrap() > 5000);
    let full_errs = mv["fullErrors"].as_array().unwrap();
    assert!(!full_errs.is_empty(), "expected 48 KiB budget cap: {mv}");
    assert_eq!(full_errs[0]["code"], "capacity_exceeded");
    assert!(
        full_errs[0]["rec"]
            .as_str()
            .unwrap()
            .contains("metadata_only: true")
    );
    assert_eq!(mv["pngCode"], "unsupported_encoding");

    // 4. `cwd` inheritance + `Delete` & `Rename` (guards, dir refusal, Recover restore).
    let proj = env.dir.path().join("proj");
    std::fs::create_dir_all(proj.join("adir")).unwrap();
    std::fs::write(proj.join("existing.txt"), "keep\n").unwrap();
    let dr_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                cwd: Some(PathBuf::from("proj")),
                inputs: vec![InputEntry {
                    key: "orig.txt".into(),
                    value: "hello-v070\r\n".into(),
                }],
                code: r#"
                    const w = await tools.write({ path: "orig.txt", mode: "create", content: INPUTS["orig.txt"] });
                    const sha = w.sha256;

                    // Per-call cwd override reaches sibling directory.
                    const sib = await tools.read({ cwd: "../batch", path: "f00.txt", metadata_only: true });

                    // Rename refuses directory, existing target, same file, and wrong sha.
                    const errs = [];
                    for (const fn of [
                        () => tools.delete({ path: "adir" }),
                        () => tools.rename({ from: "adir", to: "adir2" }),
                        () => tools.rename({ from: "orig.txt", to: "existing.txt" }),
                        () => tools.rename({ from: "orig.txt", to: "./orig.txt" }),
                        () => tools.delete({ path: "orig.txt", expected_sha256: "000000000000" }),
                    ]) {
                        try { await fn(); errs.push("UNEXPECTED_OK"); } catch (e) { errs.push(String(e)); }
                    }

                    // Rename across new nested dir with short sha prefix.
                    const rn = await tools.rename({ from: "orig.txt", to: "nested/moved.txt", expected_sha256: sha.slice(0, 12) });
                    const movedSha = rn.files[0].sha256;

                    // Delete moved file, then inspect & restore via Recover.
                    const del = await tools.delete({ path: "nested/moved.txt", expected_sha256: movedSha });
                    const insp = await tools.recover({ source_task_id: del.task_id });
                    const movedAbs = insp.files[0].path;
                    await tools.recover({
                        source_task_id: del.task_id,
                        recovery: { action: "restore", versions: { [movedAbs]: { state: "absent" } } },
                    });
                    const restored = await tools.read({ path: "nested/moved.txt" });

                    text(JSON.stringify({
                        sibOk: sib.metadata_only === true,
                        errCount: errs.length,
                        noUnexpected: !errs.includes("UNEXPECTED_OK"),
                        shaMatch: sha === movedSha,
                        delRecoverable: del.recovery_available === true,
                        restoredSha: restored.sha256 === sha,
                    }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(dr_out.status, CellStatus::Completed, "{dr_out:?}");
    let dv: JsonValue = match &dr_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(dv["sibOk"], true, "{dv}");
    assert_eq!(dv["errCount"], 5, "{dv}");
    assert_eq!(dv["noUnexpected"], true, "{dv}");
    assert_eq!(dv["shaMatch"], true, "{dv}");
    assert_eq!(dv["delRecoverable"], true, "{dv}");
    assert_eq!(dv["restoredSha"], true, "{dv}");
    assert!(!proj.join("orig.txt").exists());
    assert!(proj.join("nested/moved.txt").exists());
}

#[tokio::test]
async fn dual_engine_parity_and_v072_ergonomics() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    assert!(!engines.is_empty());

    // Schema declarations include array bounds and `js_engine` in Info.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema", &["read", "write"]);
    let mut specs_with_term = env0.hand.code_mode.enabled_specs(&rw0, false);
    if !specs_with_term.iter().any(|s| s.op_name == "Terminals") {
        specs_with_term.push(crate::code_mode::ToolSpecEntry {
            js_name: "terminals".into(),
            op_name: "Terminals".into(),
            description: "List owned terminal sessions.".into(),
            read_only: true,
            cold: false,
            ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            full_ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            params: vec![],
        });
    }
    let exec_desc = render_tool_description("Exec", &specs_with_term, false);
    assert!(
        exec_desc.contains("/*1..=50*/") && exec_desc.contains("type EditOp="),
        "expected EditOp alias and small bounds in TS declaration: {exec_desc}"
    );
    let info_spec = specs_with_term
        .iter()
        .find(|s| s.op_name == "Info")
        .unwrap();
    assert!(
        info_spec.cold && info_spec.full_ts_signature.contains("js_engine:string"),
        "expected cold Info spec with js_engine: {:?}",
        info_spec
    );

    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("parity", &["read", "write"]);

        // Cell 1: variadic text(), performance.now(), store/store_keys, structured err.code/recovery, info().js_engine.
        let c1 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        const info = await tools.info();
                        const t0 = performance.now();
                        await new Promise(r => setTimeout(r, 15));
                        const t1 = performance.now();
                        store("a", 1);
                        store("b", 2);
                        let errCode = null;
                        let errRecovery = null;
                        try {
                            await tools.delete({ path: "does-not-exist-xyz.txt" });
                        } catch (e) {
                            errCode = e.code;
                            errRecovery = e.recovery;
                        }
                        text("multi", 42, { ok: true });
                        text(JSON.stringify({
                            engine: info.js_engine,
                            perfOk: typeof t0 === "number" && Number.isFinite(t0) && t1 >= t0,
                            keys: store_keys().sort(),
                            errCode,
                            hasRecovery: typeof errRecovery === "string" && errRecovery.length > 0,
                        }));
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.status, CellStatus::Completed, "engine={engine:?} {c1:?}");
        assert_eq!(
            c1.items[0],
            OutputItem::Text {
                text: r#"multi 42 {"ok":true}"#.into()
            },
            "engine={engine:?}"
        );
        let v1: JsonValue = match &c1.items[1] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v1["engine"], engine.as_str(), "{v1}");
        assert_eq!(v1["perfOk"], true, "{v1}");
        assert_eq!(v1["keys"], serde_json::json!(["a", "b"]), "{v1}");
        assert_eq!(v1["errCode"], "not_found", "{v1}");
        assert_eq!(v1["hasRecovery"], true, "{v1}");

        // Cell 2: `store(k, undefined)` deletes key in current cell AND persists deletion to Cell 3.
        let c2 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        store("a", undefined);
                        text(JSON.stringify({
                            aGone: load("a") === undefined,
                            keys: store_keys(),
                        }));
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.status, CellStatus::Completed, "engine={engine:?} {c2:?}");
        let v2: JsonValue = match &c2.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v2["aGone"], true, "{v2}");
        assert_eq!(v2["keys"], serde_json::json!(["b"]), "{v2}");

        let c3 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text(JSON.stringify({ aGone: load("a") === undefined, b: load("b"), keys: store_keys() }));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c3.status, CellStatus::Completed, "engine={engine:?} {c3:?}");
        let v3: JsonValue = match &c3.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v3["aGone"], true, "{v3}");
        assert_eq!(v3["b"], 2, "{v3}");
        assert_eq!(v3["keys"], serde_json::json!(["b"]), "{v3}");
    }

    // QuickJS-NG 64 MiB catchable OOM isolation: host stays healthy and serves next cell.
    #[cfg(feature = "js-quickjs")]
    {
        let env = TestEnv::with_engine(crate::JsEngine::QuickJs);
        let p = env.issue("oom", &["read"]);
        let oom = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const chunks = [];
                        while (true) {
                            chunks.push(new Uint8Array(8 * 1024 * 1024));
                        }
                    "#
                    .into(),
                    yield_time_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(oom.status, CellStatus::Failed, "{oom:?}");
        assert!(
            oom.error
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("memory")),
            "expected memory error on QuickJS 64 MiB limit, got: {oom:?}"
        );

        let alive = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"text("host_survived_qjs_oom");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(alive.status, CellStatus::Completed, "{alive:?}");
        assert!(alive.render().0.contains("host_survived_qjs_oom"));
    }
}

#[tokio::test]
async fn recursion_exception_store_yield_and_dual_engine_security_regressions() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    assert!(!engines.is_empty());

    // Schema & catalog updates: engine-neutral runtime guide + new fields.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema-v072", &["*"]);
    let rw0_guide = crate::catalog::guide(&rw0, env0.dir.path(), ShellKind::Auto);
    assert!(
        !rw0_guide.contains("V8 worker") && !rw0_guide.contains("QuickJS"),
        "guide should be engine-neutral: {rw0_guide}"
    );
    let mut specs_with_term = env0.hand.code_mode.enabled_specs(&rw0, false);
    if !specs_with_term.iter().any(|s| s.op_name == "Terminals") {
        specs_with_term.push(crate::code_mode::ToolSpecEntry {
            js_name: "terminals".into(),
            op_name: "Terminals".into(),
            description: "List owned terminal sessions.".into(),
            read_only: true,
            cold: false,
            ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            full_ts_signature: "terminals(): Promise<{ terminals: TermRec[] }>".into(),
            params: vec![],
        });
    }
    let exec_desc = render_tool_description("Exec", &specs_with_term, false);
    assert!(!exec_desc.contains("rel_path"), "{exec_desc}");
    assert!(!exec_desc.contains("mimeType"), "{exec_desc}");
    assert!(exec_desc.contains("type ShellRes="), "{exec_desc}");
    assert!(exec_desc.contains("type MutRes="), "{exec_desc}");
    assert!(exec_desc.contains("type FileEntry="), "{exec_desc}");
    assert!(exec_desc.contains("type TermRec="), "{exec_desc}");

    // 1. Infinite recursion fails cleanly without crashing the host, and next cell still runs.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("rec", &["read", "write"]);
        let rec = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: "function f() { return f(); } f();".into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rec.status, CellStatus::Failed, "engine={engine:?} {rec:?}");

        let ok = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text("after_recursion_ok");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ok.status, CellStatus::Completed, "engine={engine:?} {ok:?}");
        assert!(ok.render().0.contains("after_recursion_ok"));
    }

    // 2. QuickJS exception formatting must never mutually recurse on adversarial error objects.
    #[cfg(feature = "js-quickjs")]
    {
        let env = TestEnv::with_engine(crate::JsEngine::QuickJs);
        let p = env.issue("qjs-exc", &["read"]);
        let cases = [
            "const o = { toString() { throw o; } }; throw o;",
            "globalThis.String = 42; throw { toString() { return 'x'; } };",
            "globalThis.String = () => { throw new Error('str_boom'); }; throw { a: 1 };",
            "const e = new Error('msg'); Object.defineProperty(e, 'name', { get() { throw new Error('name_boom'); } }); Object.defineProperty(e, 'stack', { get() { throw new Error('stack_boom'); } }); throw e;",
        ];
        for (idx, code) in cases.iter().enumerate() {
            let res = env
                .hand
                .code_mode
                .execute(
                    env.hand.clone(),
                    p.clone(),
                    true,
                    ExecArgs {
                        code: (*code).into(),
                        yield_time_ms: Some(10_000),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(res.status, CellStatus::Failed, "case {idx}: {res:?}");
            assert!(res.error.is_some(), "case {idx}: {res:?}");
        }
        let alive = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"text("qjs_exc_survived");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(alive.status, CellStatus::Completed, "{alive:?}");
        assert!(alive.render().0.contains("qjs_exc_survived"));
    }

    // 3. store(k, undefined) OOM/tombstone fix, 64 deletes + fresh write, and yield_control() coalescing.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("store-yield", &["read", "write"]);

        // 3a. Delete 1000 non-existent keys then write "keep" -> "keep" persists.
        let c1 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 1000; i++) store("ghost_" + i, undefined);
                        store("keep", "yes");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.status, CellStatus::Completed, "engine={engine:?} {c1:?}");

        // 3b. Verify "keep" persisted, then populate 64 existing keys.
        let c2 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("keep=" + load("keep"));
                        store("keep", undefined);
                        for (let i = 0; i < 64; i++) store("k" + i, i);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.status, CellStatus::Completed, "engine={engine:?} {c2:?}");
        assert!(
            c2.render().0.contains("keep=yes"),
            "engine={engine:?} {c2:?}"
        );

        // 3c. Delete all 64 existing keys then write "fresh" -> deletes applied before upserts.
        let c3 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 64; i++) store("k" + i, undefined);
                        store("fresh", 99);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c3.status, CellStatus::Completed, "engine={engine:?} {c3:?}");

        let c4 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text(JSON.stringify({ fresh: load("fresh"), keys: store_keys() }));"#
                        .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c4.status, CellStatus::Completed, "engine={engine:?} {c4:?}");
        let v4: JsonValue = match &c4.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v4["fresh"], 99, "engine={engine:?} {v4}");
        assert_eq!(
            v4["keys"],
            serde_json::json!(["fresh"]),
            "engine={engine:?} {v4}"
        );

        // 3d. High-frequency yield_control() loop does not OOM and finishes cleanly.
        let cy = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 50000; i++) yield_control();
                        text("yield_flood_ok");
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut final_cy = cy;
        let mut yield_rounds = 0usize;
        while final_cy.status == CellStatus::Yielded && yield_rounds < 32 {
            yield_rounds += 1;
            final_cy = env
                .hand
                .code_mode
                .wait(
                    &p,
                    WaitArgs {
                        cell_id: final_cy.cell_id,
                        yield_time_ms: Some(10_000),
                        max_output_tokens: None,
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(
            final_cy.status,
            CellStatus::Completed,
            "engine={engine:?} {final_cy:?}"
        );
        assert!(final_cy.render().0.contains("yield_flood_ok"));
    }

    // 4. Multi-credential isolation (same principal.id, distinct credential_id) + revoked store write.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let cred_a = env.issue("shared-user", &["read", "write"]);
        let cred_b = env.issue("shared-user", &["read", "write"]);
        assert_eq!(cred_a.id, cred_b.id);
        assert_ne!(cred_a.credential_id, cred_b.credential_id);

        // cred_a writes to store(); cred_b must NOT see it.
        let sa = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"store("secret", "from_a");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sa.status, CellStatus::Completed, "engine={engine:?} {sa:?}");

        let sb = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                cred_b.clone(),
                false,
                ExecArgs {
                    code: r#"text("seen=" + String(load("secret")));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sb.status, CellStatus::Completed, "engine={engine:?} {sb:?}");
        assert!(
            sb.render().0.contains("seen=undefined"),
            "engine={engine:?} {sb:?}"
        );

        // cred_a starts a yielded cell; cred_b must NOT be allowed to Wait on it.
        let yielded_a = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"await new Promise(r => setTimeout(r, 300)); text("a_done");"#.into(),
                    yield_time_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            yielded_a.status,
            CellStatus::Yielded,
            "engine={engine:?} {yielded_a:?}"
        );
        let cross_wait = env
            .hand
            .code_mode
            .cancel_cell(&cred_b, &yielded_a.cell_id)
            .await;
        assert!(
            cross_wait.is_err(),
            "engine={engine:?} cross-credential Wait must fail"
        );
        let _ = env
            .hand
            .code_mode
            .cancel_cell(&cred_a, &yielded_a.cell_id)
            .await;

        // Revoking credential mid-cell prevents store() writes from persisting via merge_store.
        let rev_cell = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"
                        await new Promise(r => setTimeout(r, 250));
                        store("secret", "mutated_after_revoke");
                        text("done");
                    "#
                    .into(),
                    yield_time_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rev_cell.status, CellStatus::Yielded);
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = true;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let _ = env
            .hand
            .code_mode
            .wait(
                &cred_a,
                WaitArgs {
                    cell_id: rev_cell.cell_id,
                    yield_time_ms: Some(2_000),
                    max_output_tokens: None,
                },
            )
            .await;
        // Re-enable credential to inspect its store bucket: "mutated_after_revoke" must NOT have persisted.
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = false;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let check_rev = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"text("val=" + load("secret"));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(check_rev.status, CellStatus::Completed);
        assert!(
            check_rev.render().0.contains("val=from_a"),
            "engine={engine:?} revoked cell should not persist store writes: {check_rev:?}"
        );
    }

    // 5. Hanging await fails immediately + dual-engine parity (helpers.js, numeric delay, Symbol keys,
    //    uncatchable exit(), resolve_tool prototype pollution, text()/console.log() alignment).
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("parity2", &["read", "write"]);

        // 5a. Hanging top-level await fails immediately instead of waiting for the 10-minute cap.
        let t0 = std::time::Instant::now();
        let hung = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: "await new Promise(() => {});".into(),
                    yield_time_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hung.status,
            CellStatus::Failed,
            "engine={engine:?} {hung:?}"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "engine={engine:?} hanging await took too long: {:?}",
            t0.elapsed()
        );

        // 5b. helpers.js guards, numeric-string setTimeout, Symbol store/load errors, text/console parity.
        let parity = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        let n = 0;
                        const abToctou = new ArrayBuffer({ valueOf() { return ++n === 1 ? 8 : 65 * 1024 * 1024; } });
                        const toctou = n === 1 && abToctou.byteLength === 8;

                        let strBypass = false;
                        try { new Uint8Array("67108865"); }
                        catch (e) { strBypass = e.name === "RangeError"; }

                        // Frozen array-like / iterable targets must not violate ES Proxy invariants.
                        const frozenLenArr = new Uint8Array(Object.freeze({ length: "2", 0: 10, 1: 20 }));
                        const frozenNullIter = new Uint8Array(Object.freeze({ [Symbol.iterator]: null, length: 1, 0: 7 }));
                        const frozenIter = new Uint8Array(Object.freeze({ [Symbol.iterator]() { return [3, 4].values(); } }));
                        const frozenTaOk =
                            frozenLenArr.length === 2 && frozenLenArr[0] === 10 && frozenLenArr[1] === 20 &&
                            frozenNullIter.length === 1 && frozenNullIter[0] === 7 &&
                            frozenIter.length === 2 && frozenIter[0] === 3 && frozenIter[1] === 4;

                        let badIterTypeErr = false;
                        try { new Uint8Array(Object.freeze({ [Symbol.iterator]: 123 })); }
                        catch (e) { badIterTypeErr = e.name === "TypeError"; }

                        let transferBlocked = true;
                        if (typeof ArrayBuffer.prototype.transfer === "function") {
                            transferBlocked = false;
                            try { new ArrayBuffer(8).transfer(65 * 1024 * 1024); }
                            catch (e) { transferBlocked = e.name === "RangeError"; }
                        }

                        let symStoreErr = false;
                        try { store(Symbol("k"), 1); } catch (_) { symStoreErr = true; }
                        let symLoadErr = false;
                        try { load(Symbol("k")); } catch (_) { symLoadErr = true; }

                        let numericDelayOk = false;
                        await new Promise(r => setTimeout(() => { numericDelayOk = true; r(); }, "15"));

                        const circ = { a: 1 };
                        circ.self = circ;
                        const undJson = { toJSON() { return undefined; } };
                        text(circ, Symbol("s"), undJson);
                        console.log(circ, Symbol("s"), undJson);

                        // Prototype pollution on Object.prototype must not break resolve_tool.
                        Object.defineProperty(Object.prototype, "code", {
                            configurable: true,
                            get() { throw new Error("proto_polluted"); }
                        });
                        let protoSafe = false;
                        try {
                            await tools.delete({ path: "missing-proto-test.txt" });
                        } catch (e) {
                            protoSafe = e.code === "not_found";
                        } finally {
                            delete Object.prototype.code;
                        }

                        text(JSON.stringify({
                            toctou,
                            strBypass,
                            frozenTaOk,
                            badIterTypeErr,
                            transferBlocked,
                            symStoreErr,
                            symLoadErr,
                            numericDelayOk,
                            protoSafe,
                        }));
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            parity.status,
            CellStatus::Completed,
            "engine={engine:?} {parity:?}"
        );
        // text() and console.log() must format circular/Symbol/toJSON->undefined identically.
        assert_eq!(
            parity.items[0], parity.items[1],
            "engine={engine:?} {:?}",
            parity.items
        );
        let pv: JsonValue = match &parity.items[2] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(pv["toctou"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["strBypass"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["frozenTaOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["badIterTypeErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["transferBlocked"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symStoreErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symLoadErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["numericDelayOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["protoSafe"], true, "engine={engine:?} {pv}");

        // 5c. exit() is uncatchable even inside try/catch.
        let exited = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("before_exit");
                        try { exit(); } catch (e) { text("CAUGHT_EXIT"); }
                        text("after_exit");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            exited.status,
            CellStatus::Completed,
            "engine={engine:?} {exited:?}"
        );
        let rendered = exited.render().0;
        assert!(
            rendered.contains("before_exit"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("CAUGHT_EXIT"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("after_exit"),
            "engine={engine:?} {rendered}"
        );
    }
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
        }
    };
    let out_default = hand
        .code_mode
        .execute(
            hand.clone(),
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
            hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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
            env.hand.clone(),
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

#[tokio::test]
async fn unhandled_promise_rejections_fail_cell_unless_handled_or_exited() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        JsEngine::V8,
    ];

    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = Principal::full("unhandled_rej");

        // 1. Single unhandled rejection fails the cell with formatted error text.
        let r1 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("boom_unhandled")); text("ok");"#.to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r1.status, CellStatus::Failed);
        let err1 = r1.error.as_deref().unwrap_or("");
        assert!(
            err1.contains("Unhandled promise rejection") && err1.contains("boom_unhandled"),
            "engine={engine:?} unexpected error: {err1}"
        );

        // 2. Multiple unhandled rejections report the first plus remaining count.
        let r2 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("first_rej")); Promise.reject(new Error("second_rej"));"#
                        .to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r2.status, CellStatus::Failed);
        let err2 = r2.error.as_deref().unwrap_or("");
        assert!(
            err2.contains("first_rej") && err2.contains("(+1 more unhandled rejection(s))"),
            "engine={engine:?} unexpected error: {err2}"
        );

        // 3. Rejection handled later on a subsequent microtask clears tracking and succeeds.
        let r3 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"const p = Promise.reject(new Error("handled_later")); await Promise.resolve(); p.catch(() => {}); text("caught");"#
                        .to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r3.status, CellStatus::Completed, "error: {:?}", r3.error);
        assert!(r3.error.is_none());

        // 4. Explicit exit() after an unhandled rejection still succeeds cleanly.
        let r4 = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p,
                false,
                ExecArgs {
                    code: r#"Promise.reject(new Error("ignored_on_exit")); exit();"#.to_string(),
                    yield_time_ms: Some(5000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r4.status, CellStatus::Completed, "error: {:?}", r4.error);
        assert!(r4.error.is_none());
    }

    // 5. Overflowed rejections still report failure even if all tracked entries are later handled.
    let mut ur = common::UnhandledRejections::default();
    for i in 0..(common::MAX_TRACKED_UNHANDLED_REJECTIONS + 2) {
        ur.record(i as u64, format!("err_{i}"));
    }
    for i in 0..common::MAX_TRACKED_UNHANDLED_REJECTIONS {
        ur.mark_handled(i as u64);
    }
    let overflow_err = ur.take_error().expect("overflow error");
    assert!(
        overflow_err.contains("2 unhandled rejection(s)"),
        "{overflow_err}"
    );
    assert!(ur.take_error().is_none());
}

#[test]
fn merge_store_ignores_noop_deletes_and_invalid_writes_before_eviction() {
    let stores = Arc::new(Mutex::new(StoreRegistry::default()));
    let val = || -> common::SharedRawJson {
        Arc::from(serde_json::value::RawValue::from_string("1".to_string()).unwrap())
    };

    // Fill registry to MAX_STORE_BUCKETS_GLOBAL.
    for i in 0..MAX_STORE_BUCKETS_GLOBAL {
        merge_store(
            &stores,
            &format!("b{i}"),
            vec![("k".to_string(), Some((val(), 1)))],
        );
    }
    assert_eq!(
        stores.lock().unwrap().buckets.len(),
        MAX_STORE_BUCKETS_GLOBAL
    );

    // Pure delete on a non-existent bucket must neither create a bucket nor evict b0.
    merge_store(&stores, "ghost", vec![("missing".to_string(), None)]);
    {
        let reg = stores.lock().unwrap();
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
        assert!(!reg.buckets.contains_key("ghost"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Invalid oversized key on a non-existent bucket must neither create nor evict.
    let huge_key = "x".repeat(common::MAX_STORE_KEY_BYTES + 1);
    merge_store(&stores, "ghost2", vec![(huge_key, Some((val(), 1)))]);
    {
        let reg = stores.lock().unwrap();
        assert!(!reg.buckets.contains_key("ghost2"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Valid delete on an existing bucket removes the entry without evicting other buckets.
    merge_store(&stores, "b0", vec![("k".to_string(), None)]);
    {
        let reg = stores.lock().unwrap();
        assert!(reg.buckets.get("b0").unwrap().entries.is_empty());
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
    }

    // Valid upsert on a new bucket evicts the oldest untouched bucket (b1, since b0 was just touched).
    merge_store(
        &stores,
        "new_bucket",
        vec![("k".to_string(), Some((val(), 1)))],
    );
    {
        let reg = stores.lock().unwrap();
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
        assert!(reg.buckets.contains_key("new_bucket"));
        assert!(!reg.buckets.contains_key("b1"));
    }
}

#[tokio::test]
async fn stage2_help_invalid_args_signature_print_empty_hint_and_yield_message() {
    let env = TestEnv::new();
    let p = env.issue("s2", &["*"]);

    // 1. Synchronous help() listing + exact & prefix lookup (cold & hot tools).
    let help_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    const all = help();
                    const rec = help("recover");
                    const inf = help("info");
                    const inp = help("input");
                    const term = help("terminal");
                    const sh = help("shell");
                    text(JSON.stringify({ all, rec, inf, inp, term, sh }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(help_out.status, CellStatus::Completed, "{help_out:?}");
    let hv: JsonValue = match &help_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    let all = hv["all"].as_str().unwrap();
    assert!(
        all.contains("Tools:") && all.contains("Additional (cold):"),
        "{all}"
    );
    assert!(
        all.contains("recover") && all.contains("info") && all.contains("input"),
        "{all}"
    );
    let rec = hv["rec"].as_str().unwrap();
    assert!(
        rec.contains("tools.recover(")
            && rec.contains("source_task_id:string")
            && rec.contains("preview?:boolean"),
        "{rec}"
    );
    let sh = hv["sh"].as_str().unwrap();
    assert!(
        sh.contains("tools.shell(") && sh.contains("Params:"),
        "{sh}"
    );
    let inf = hv["inf"].as_str().unwrap();
    assert!(
        inf.contains("tools.info(") && inf.contains("js_engine"),
        "{inf}"
    );
    let inp = hv["inp"].as_str().unwrap();
    assert!(
        inp.contains("tools.input(") && inp.contains("task_id"),
        "{inp}"
    );
    let term = hv["term"].as_str().unwrap();
    assert!(
        term.contains("tools.terminal_open(") && term.contains("tools.terminals("),
        "{term}"
    );

    // 2. InvalidArguments from nested tools.<op> auto-attaches `Signature: tools.<sig>` to err.recovery.
    let inv_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    try {
                        await tools.write({ path: "bad.txt", bogus_field: 123 });
                        text("UNEXPECTED_OK");
                    } catch (e) {
                        text(JSON.stringify({ code: e.code, recovery: e.recovery }));
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(inv_out.status, CellStatus::Completed, "{inv_out:?}");
    let iv: JsonValue = match &inv_out.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(iv["code"], "invalid_arguments", "{iv}");
    let rec_str = iv["recovery"].as_str().unwrap();
    assert!(
        rec_str.contains("Signature: tools.write("),
        "expected auto-attached signature in recovery: {rec_str}"
    );

    // 3. Silent `print(...)` alias works; empty-output cell appends explicit hint without mentioning `print`.
    let print_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"print("hello_via_print", 42);"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(print_out.status, CellStatus::Completed, "{print_out:?}");
    assert!(print_out.render().0.contains("hello_via_print 42"));

    let empty_out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"const x = 1 + 1;"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_out.status, CellStatus::Completed, "{empty_out:?}");
    let (empty_rendered, _) = empty_out.render();
    assert!(
        empty_rendered.contains("[no output; call text(...) or console.log(...) to emit results]"),
        "expected empty-output hint: {empty_rendered}"
    );
    assert!(
        !empty_rendered.contains("print"),
        "empty-output hint must NOT mention print: {empty_rendered}"
    );

    // 4. Self-explaining yield message + WaitArgs.max_output_tokens (rejecting legacy max_tokens).
    let yielded = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"await new Promise(r => setTimeout(r, 300)); text("A".repeat(4000));"#
                    .into(),
                yield_time_ms: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    let (yield_rendered, _) = yielded.render();
    assert!(
        yield_rendered.contains(&format!(
            "Script running with cell ID {}. Call Wait({{ cell_id }}) or Cancel({{ cell_id }}).",
            yielded.cell_id
        )),
        "expected self-explaining yield header: {yield_rendered}"
    );

    let legacy_wait: std::result::Result<WaitArgs, _> = serde_json::from_value(serde_json::json!({
        "cell_id": yielded.cell_id,
        "max_tokens": 256
    }));
    assert!(
        legacy_wait.is_err(),
        "legacy WaitArgs.max_tokens must be rejected"
    );

    let waited = env
        .hand
        .code_mode
        .wait(
            &p,
            WaitArgs {
                cell_id: yielded.cell_id,
                yield_time_ms: Some(5000),
                max_output_tokens: Some(128),
            },
        )
        .await
        .unwrap();
    assert_eq!(waited.status, CellStatus::Completed, "{waited:?}");
    assert!(
        waited.truncated,
        "expected WaitArgs.max_output_tokens=128 to truncate output"
    );
}

#[tokio::test]
async fn hot_tool_invalid_args_returns_full_signature_with_hoisted_params() {
    let env = TestEnv::new();
    let p = env.issue("hot-sig", &["*"]);
    let res = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            true,
            ExecArgs {
                code: r#"
                    try {
                        await tools.read({ path: "a.txt", cwd: 123 });
                        text("unexpected_ok");
                    } catch (e) {
                        text(JSON.stringify({ code: e.code, recovery: e.recovery }));
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res.status, CellStatus::Completed, "{res:?}");
    let v: JsonValue = match &res.items[0] {
        OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(v["code"], "invalid_arguments", "{v}");
    let rec = v["recovery"].as_str().unwrap_or("");
    assert!(
        rec.contains("cwd?:string"),
        "expected full_ts_signature with hoisted cwd param in recovery, got: {rec}"
    );
}

#[test]
fn p1_14_drain_budgeted_implicit_newlines_and_blank_lines() {
    // 1. 10,000 empty text("") calls must not bypass 512 B budget or falsely set truncated.
    let mut buf = VecDeque::new();
    for _ in 0..10_000 {
        buf.push_back(OutputItem::Text {
            text: String::new(),
        });
    }
    let (items, truncated) = drain_budgeted(&mut buf, 128, false);
    assert!(
        !truncated,
        "trailing-only blank lines should not falsely set truncated"
    );
    assert!(
        items.is_empty(),
        "expected empty items, got {}",
        items.len()
    );
    let out = CellOutput {
        cell_id: "c1".into(),
        status: CellStatus::Completed,
        items,
        truncated,
        wall_time_ms: 1,
        error: None,
        background_shell_tasks: Vec::new(),
    };
    let (rendered_empty, _) = out.render();
    assert!(
        rendered_empty.contains("[no output;") && rendered_empty.len() <= 512,
        "{rendered_empty}"
    );

    // 2. 10,000 empty text("") calls followed by non-empty tail must truncate within 512 B.
    let mut buf2 = VecDeque::new();
    for _ in 0..10_000 {
        buf2.push_back(OutputItem::Text {
            text: String::new(),
        });
    }
    buf2.push_back(OutputItem::Text {
        text: "TAIL_END".into(),
    });
    let (items2, truncated2) = drain_budgeted(&mut buf2, 128, false);
    assert!(
        truncated2,
        "expected truncation when total rendered text > 512 B"
    );
    assert_eq!(items2.len(), 1);
    let OutputItem::Text { text } = &items2[0] else {
        panic!("expected text item");
    };
    assert!(text.len() <= 512, "len={} > 512", text.len());
    assert!(text.contains("TAIL_END"), "{text}");

    // 3. Over-budget join preserves internal blank lines from text("") matching render().
    let mut buf3 = VecDeque::new();
    buf3.push_back(OutputItem::Text {
        text: "alpha".into(),
    });
    buf3.push_back(OutputItem::Text {
        text: String::new(),
    });
    buf3.push_back(OutputItem::Text {
        text: "beta".into(),
    });
    buf3.push_back(OutputItem::Text {
        text: "x".repeat(2000),
    });
    let (items3, truncated3) = drain_budgeted(&mut buf3, 128, false);
    assert!(truncated3);
    let OutputItem::Text { text: joined } = &items3[0] else {
        panic!("expected text item");
    };
    assert!(
        joined.starts_with("alpha\n\nbeta\n"),
        "expected preserved blank line in over-budget join, got: {joined:?}"
    );

    // 4. render() accounts for implicit '\n' on items not ending with '\n'.
    let meta_out = CellOutput {
        cell_id: "c2".into(),
        status: CellStatus::Completed,
        items: vec![
            OutputItem::Text { text: "abc".into() },
            OutputItem::Text {
                text: String::new(),
            },
            OutputItem::Text { text: "z\n".into() },
        ],
        truncated: false,
        wall_time_ms: 1,
        error: None,
        background_shell_tasks: Vec::new(),
    };
    let (rendered_meta, _) = meta_out.render();
    assert!(
        rendered_meta.ends_with("Output:\nabc\n\nz"),
        "expected implicit newlines in rendered output, got: {rendered_meta:?}"
    );
}

#[tokio::test]
async fn p1_15_unhandled_rejections_overflow_and_reentrant_handling() {
    // 1. Unit tests on UnhandledRejections overflow tracking & miss safety.
    let mut ur = common::UnhandledRejections::default();
    let total = common::MAX_TRACKED_UNHANDLED_REJECTIONS + 40;
    for i in 0..total {
        ur.record(i as u64, format!("err_{i}"));
    }
    // Bogus misses must never decrement tracked overflow keys.
    for bogus in 10_000..10_200 {
        ur.mark_handled(bogus);
    }
    // Handle all except the last one, plus duplicate mark_handled on an already-handled key.
    for i in 0..(total - 1) {
        ur.mark_handled(i as u64);
    }
    ur.mark_handled(0);
    ur.mark_handled(1);
    let err = ur
        .take_error()
        .expect("1 remaining unhandled overflow rejection must still report error");
    assert!(err.contains("1 unhandled rejection(s)"), "{err}");

    // When all >64 rejections are handled, take_error() must return None.
    for i in 0..total {
        ur.record(i as u64, format!("err_{i}"));
    }
    for i in 0..total {
        ur.mark_handled(i as u64);
    }
    assert!(ur.take_error().is_none());

    // 2. End-to-end JS tests on enabled engines: >64 parallel rejections all handled later succeed;
    // leaving 1 unhandled still fails.
    let engines = [
        #[cfg(feature = "js-quickjs")]
        JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("p1-15", &["read"]);

        let ok = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const ps = [];
                        for (let i = 0; i < 80; i++) {
                            ps.push(Promise.reject(new Error("boom_" + i)));
                        }
                        await new Promise(r => setTimeout(r, 15));
                        for (const pr of ps) {
                            pr.catch(() => {});
                        }
                        await new Promise(r => setTimeout(r, 15));
                        text("all_handled");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            ok.status,
            CellStatus::Completed,
            "engine={engine:?} error={:?}",
            ok.error
        );
        assert!(ok.error.is_none(), "engine={engine:?} error={:?}", ok.error);

        let fail = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p,
                true,
                ExecArgs {
                    code: r#"
                        const ps = [];
                        for (let i = 0; i < 80; i++) {
                            ps.push(Promise.reject(new Error("leak_" + i)));
                        }
                        await new Promise(r => setTimeout(r, 15));
                        for (let i = 0; i < 79; i++) {
                            ps[i].catch(() => {});
                        }
                        await new Promise(r => setTimeout(r, 15));
                        text("one_leaked");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            fail.status,
            CellStatus::Failed,
            "engine={engine:?} expected failure on 1 unhandled overflow rejection"
        );
    }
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
        reply_failure_meta(&crate::operation::Reply::TerminalOpen(make_record(
            crate::terminal::State::Interrupted,
            Some(sample_err.clone()),
        ))),
        (
            Some("internal".to_string()),
            Some("Install a PTY backend.".to_string())
        )
    );
    assert_eq!(
        reply_failure_meta(&crate::operation::Reply::TerminalClose(make_record(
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
        reply_failure_meta(&crate::operation::Reply::TerminalOpen(make_record(
            crate::terminal::State::Interrupted,
            None,
        ))),
        (Some("interrupted".to_string()), None)
    );
    assert_eq!(
        reply_failure_meta(&crate::operation::Reply::TerminalClose(make_record(
            crate::terminal::State::Interrupted,
            None,
        ))),
        (Some("interrupted".to_string()), None)
    );
    // TerminalInput with explicit error vs Delivery::Unknown fallback.
    assert_eq!(
        reply_failure_meta(&crate::operation::Reply::TerminalInput(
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
        reply_failure_meta(&crate::operation::Reply::TerminalInput(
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
            env.hand.clone(),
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

#[tokio::test]
async fn wave2_a1_auto_capture_return_value_and_explicit_output_precedence() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a1", &["read"]);

    // 1. Top-level return string, object, Promise, and bare single expression are auto-captured.
    let cases = [
        (r#"return "hello";"#, "hello"),
        (r#"return { a: 1 };"#, r#"{"a":1}"#),
        (r#"return Promise.resolve(42);"#, "42"),
        (r#"1 + 2"#, "3"),
    ];
    for (code, expected) in cases {
        let out = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                p.clone(),
                true,
                ExecArgs {
                    code: code.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(out.status, CellStatus::Completed, "code={code}: {out:?}");
        let (rendered, _) = out.render();
        assert!(
            rendered.contains(expected),
            "code={code}: expected `{expected}` in `{rendered}`"
        );
    }

    // 2. Explicit empty text("") suppresses return-value capture.
    let empty_explicit = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text(""); return "MUST_NOT_APPEAR";"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_explicit.status, CellStatus::Completed);
    let (r_empty, _) = empty_explicit.render();
    assert!(
        !r_empty.contains("MUST_NOT_APPEAR"),
        "explicit empty text(\"\") must suppress auto-capture: {r_empty}"
    );

    // 3. Explicit console.log("x") suppresses return-value capture.
    let log_explicit = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            true,
            ExecArgs {
                code: r#"console.log("x"); return "MUST_NOT_OVERRIDE";"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(log_explicit.status, CellStatus::Completed);
    let (r_log, _) = log_explicit.render();
    assert!(r_log.contains("x"), "{r_log}");
    assert!(
        !r_log.contains("MUST_NOT_OVERRIDE"),
        "explicit console.log must suppress auto-capture: {r_log}"
    );
}

#[tokio::test]
async fn wave2_a2_single_arg_shortcuts_and_read_many_guard() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a2", &["*"]);
    std::fs::write(env.dir.path().join("a.txt"), "alpha\n").unwrap();
    std::fs::write(env.dir.path().join("b.txt"), "beta\n").unwrap();
    std::fs::write(env.dir.path().join("tmp.txt"), "temp\n").unwrap();

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            false,
            ExecArgs {
                code: r#"
                    const r1 = await tools.read("a.txt");
                    const rm = await tools.read(["a.txt", "b.txt"]);
                    let emptyErr = "";
                    try {
                        await tools.read([]);
                    } catch (e) {
                        emptyErr = e.code || e.message;
                    }
                    const gl = await tools.glob("*.txt");
                    const sh = await tools.shell("echo shortcut_ok");
                    await tools.delete("tmp.txt");
                    await tools.rename("a.txt", "renamed.txt");
                    return {
                        r1: r1.text,
                        rmCount: rm.files.length,
                        rm0: rm.files[0].text,
                        rm1: rm.files[1].text,
                        emptyErr,
                        globCount: gl.matches.length,
                        shellOut: sh.stdout.trim(),
                    };
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    assert!(rendered.contains("alpha"), "{rendered}");
    assert!(rendered.contains("beta"), "{rendered}");
    assert!(rendered.contains("\"rmCount\":2"), "{rendered}");
    assert!(
        rendered.contains("\"emptyErr\":\"invalid_arguments\""),
        "{rendered}"
    );
    assert!(rendered.contains("\"globCount\":3"), "{rendered}");
    assert!(rendered.contains("shortcut_ok"), "{rendered}");
    assert!(!env.dir.path().join("tmp.txt").exists());
    assert!(!env.dir.path().join("a.txt").exists());
    assert!(env.dir.path().join("renamed.txt").exists());

    // When `read_many` is absent from enabled_tools, `tools.read(["a.txt", "b.txt"])` throws TypeError.
    let only_read: Vec<schema::ToolSpecEntry> = schema::build_specs(&catalog::tools())
        .into_iter()
        .filter(|s| s.js_name == "read")
        .collect();
    assert_eq!(only_read.len(), 1);
    let enabled_raw =
        serde_json::value::RawValue::from_string(serde_json::to_string(&only_read).unwrap())
            .unwrap();
    let backend = RuntimeBackend::for_engine(JsEngine::default());
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
    let _sender = backend
        .spawn(
            "wave2-a2-no-read-many".into(),
            common::RuntimeSpec {
                source: r#"await tools.read(["a.txt", "b.txt"]);"#.into(),
                enabled_tools: Arc::new(only_read),
                stored_values: std::collections::HashMap::new(),
                inputs: vec![],
            },
            &enabled_raw,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            event_tx,
        )
        .await
        .unwrap();

    let mut result_err = None;
    while let Some(ev) = event_rx.recv().await {
        if let common::RuntimeEvent::Result { error_text, .. } = ev {
            result_err = error_text;
            break;
        }
    }
    backend.shutdown();
    let err_msg = result_err.expect("tools.read(string[]) without read_many must fail");
    assert!(
        err_msg.contains("TypeError") && err_msg.contains("requires tools.read_many"),
        "unexpected error message: {err_msg}"
    );
}

#[tokio::test]
async fn wave2_a3_tools_proxy_unknown_tool_guidance() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a3", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            false,
            ExecArgs {
                code: r#"
                    const probes = ["cat", "rg", "bash", "rm", "mv", "ls", "unknown_xyz"];
                    const results = {};
                    for (const name of probes) {
                        try {
                            const _ = tools[name];
                            results[name] = { ok: true };
                        } catch (e) {
                            results[name] = {
                                isTypeError: e instanceof TypeError,
                                message: String(e.message),
                            };
                        }
                    }
                    return results;
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let (_, body) = rendered.split_once("Output:\n").expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body.trim()).expect("valid JSON output");

    for (alias, expected_hint) in [
        ("cat", "tools.read"),
        ("rg", "tools.grep"),
        ("bash", "tools.shell"),
        ("rm", "tools.delete"),
        ("mv", "tools.rename"),
        ("unknown_xyz", "Available tools:"),
    ] {
        assert_eq!(v[alias]["isTypeError"], true, "{alias}: {}", v[alias]);
        let msg = v[alias]["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_hint),
            "tools.{alias} expected hint `{expected_hint}`, got `{msg}`"
        );
    }
    let ls_msg = v["ls"]["message"].as_str().unwrap_or("");
    assert_eq!(v["ls"]["isTypeError"], true);
    assert!(
        ls_msg.contains("tools.read") && ls_msg.contains("tools.glob"),
        "tools.ls expected read + glob hints, got `{ls_msg}`"
    );
}

#[tokio::test]
async fn wave2_a4_in_dir_nesting_cwd_concurrency_and_immutability() {
    let env = TestEnv::new();
    let p = env.issue("wave2-a4", &["read"]);

    std::fs::create_dir_all(env.dir.path().join("sub")).unwrap();
    std::fs::create_dir_all(env.dir.path().join("a/b")).unwrap();
    std::fs::create_dir_all(env.dir.path().join("b")).unwrap();
    let abs_other = env.dir.path().join("abs_other");
    std::fs::create_dir_all(&abs_other).unwrap();

    std::fs::write(env.dir.path().join("sub/f.txt"), "sub-content\n").unwrap();
    std::fs::write(env.dir.path().join("a/who.txt"), "from-a\n").unwrap();
    std::fs::write(env.dir.path().join("a/b/deep.txt"), "deep-content\n").unwrap();
    std::fs::write(env.dir.path().join("b/who.txt"), "from-b\n").unwrap();
    std::fs::write(abs_other.join("other.txt"), "abs-content\n").unwrap();

    let code = format!(
        r#"
            const single = await inDir("sub").read("f.txt");
            const nested = await inDir("a").inDir("b").read("deep.txt");

            const relArg = {{ path: "deep.txt", cwd: "b" }};
            const joined = await inDir("a").read(relArg);

            const plainArg = {{ path: "f.txt" }};
            await inDir("sub").read(plainArg);

            const absDir = {abs_dir};
            const overridden = await inDir("a").read({{ path: "other.txt", cwd: absDir }});

            const [ca, cb] = await Promise.all([
                inDir("a").read("who.txt"),
                inDir("b").read("who.txt"),
            ]);

            return {{
                single: single.text,
                nested: nested.text,
                joined: joined.text,
                overridden: overridden.text,
                ca: ca.text,
                cb: cb.text,
                relArgCwdUnchanged: relArg.cwd === "b",
                plainArgHasNoCwd: !("cwd" in plainArg),
            }};
        "#,
        abs_dir = serde_json::to_string(&abs_other).unwrap(),
    );

    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            true,
            ExecArgs {
                code,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let (_, body) = rendered.split_once("Output:\n").expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body.trim()).expect("valid JSON output");

    assert!(v["single"].as_str().unwrap().contains("sub-content"), "{v}");
    assert!(
        v["nested"].as_str().unwrap().contains("deep-content"),
        "{v}"
    );
    assert!(
        v["joined"].as_str().unwrap().contains("deep-content"),
        "{v}"
    );
    assert!(
        v["overridden"].as_str().unwrap().contains("abs-content"),
        "{v}"
    );
    assert!(v["ca"].as_str().unwrap().contains("from-a"), "{v}");
    assert!(v["cb"].as_str().unwrap().contains("from-b"), "{v}");
    assert_eq!(v["relArgCwdUnchanged"], true, "{v}");
    assert_eq!(v["plainArgHasNoCwd"], true, "{v}");
}

#[tokio::test]
async fn wave3_fixer1_sandbox_and_wrapper_regressions() {
    let env = TestEnv::new();
    let p = env.issue("wave3-fixer1", &["read"]);

    std::fs::create_dir_all(env.dir.path().join("sub/nested")).unwrap();
    std::fs::write(env.dir.path().join("a.txt"), "root-alpha\n").unwrap();
    std::fs::write(env.dir.path().join("sub/a.txt"), "sub-alpha\n").unwrap();
    std::fs::write(
        env.dir.path().join("sub/nested/hit.txt"),
        "needle-inside-nested\n",
    )
    .unwrap();

    // 1. inDir("sub").info() must NOT inject `cwd` (no unknown-field error);
    //    inDir("sub").glob({ pattern, dir }) and grep({ pattern, dir }) join `dir` into `cwd`
    //    without mutating caller object, while simultaneous `cwd` + `dir` preserves backend conflict;
    //    whitespace-only `cwd` falls back to `scopedDir`.
    let out_indir = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    const info = await inDir("sub").info();
                    const globArg = { pattern: "*.txt", dir: "nested" };
                    const globRes = await inDir("sub").glob(globArg);
                    const grepRes = await inDir("sub").grep({ pattern: "needle-inside-nested", dir: "nested" });
                    const blankCwdRead = await inDir("sub").read({ path: "a.txt", cwd: "   " });

                    let conflictErr = "";
                    try {
                        await inDir("sub").glob({ pattern: "*.txt", dir: "nested", cwd: "other" });
                    } catch (e) {
                        conflictErr = String(e.code || e.message);
                    }

                    return {
                        infoOk: Boolean(info && typeof info === "object"),
                        globPaths: globRes.matches.map((m) => m.path || m),
                        globArgDirUnchanged: globArg.dir === "nested" && !("cwd" in globArg),
                        grepMatchCount: grepRes.matches.length,
                        blankCwdText: blankCwdRead.text,
                        conflictErr,
                    };
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_indir.status, CellStatus::Completed, "{out_indir:?}");
    let (rendered_indir, _) = out_indir.render();
    let (_, body_indir) = rendered_indir
        .split_once("Output:\n")
        .expect("Output section");
    let v: serde_json::Value = serde_json::from_str(body_indir.trim()).expect("valid JSON output");
    assert_eq!(v["infoOk"], true, "{v}");
    assert_eq!(v["globArgDirUnchanged"], true, "{v}");
    let glob_paths = v["globPaths"].as_array().expect("globPaths array");
    assert!(
        glob_paths
            .iter()
            .any(|p| p.as_str().unwrap_or("").ends_with("hit.txt")),
        "expected hit.txt in {v}"
    );
    assert!(
        v["grepMatchCount"].as_u64().unwrap_or(0) >= 1,
        "expected grep match in sub/nested: {v}"
    );
    assert!(
        v["blankCwdText"]
            .as_str()
            .unwrap_or("")
            .contains("sub-alpha"),
        "whitespace-only cwd should fall back to scopedDir: {v}"
    );
    assert!(
        !v["conflictErr"].as_str().unwrap_or("").is_empty(),
        "simultaneous cwd + dir must be rejected by backend: {v}"
    );

    // 2. Trailing comment after semicolon still wraps as expression and captures return value.
    let out_trailing = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"await tools.read("a.txt"); // trailing comment"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_trailing.status,
        CellStatus::Completed,
        "{out_trailing:?}"
    );
    let (rendered_trailing, _) = out_trailing.render();
    assert!(
        rendered_trailing.contains("root-alpha"),
        "expected trailing-comment expression to capture return value: {rendered_trailing}"
    );

    // 3. Leading comment before function declaration must NOT wrap as expression or output function source.
    let out_fn_decl = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: "// comment\nfunction f() { return 1; }".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_fn_decl.status, CellStatus::Completed, "{out_fn_decl:?}");
    let (rendered_fn, _) = out_fn_decl.render();
    assert!(
        !rendered_fn.contains("function f"),
        "leading-comment function declaration must not leak function source: {rendered_fn}"
    );

    // 4. Failed image() or content() inside try/catch must NOT suppress return-value auto-capture.
    let out_img_recover = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"try { image("not-valid"); } catch { return "recovered"; }"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_img_recover.status,
        CellStatus::Completed,
        "{out_img_recover:?}"
    );
    let (rendered_img_recover, _) = out_img_recover.render();
    assert!(
        rendered_img_recover.contains("recovered"),
        "caught image() error must not swallow return value: {rendered_img_recover}"
    );

    let out_content_recover = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            true,
            ExecArgs {
                code: r#"try { content({ [Symbol.iterator]() { throw new Error("bad"); } }); } catch { return "iter_recovered"; }"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        out_content_recover.status,
        CellStatus::Completed,
        "{out_content_recover:?}"
    );
    let (rendered_content_recover, _) = out_content_recover.render();
    assert!(
        rendered_content_recover.contains("iter_recovered"),
        "caught content() iterator error must not swallow return value: {rendered_content_recover}"
    );
}

#[tokio::test]
async fn explore_glob_subdir_pipes_directly_into_read_many() {
    let env = TestEnv::new();
    std::fs::create_dir_all(env.dir.path().join("src/sub")).unwrap();
    std::fs::write(
        env.dir.path().join("src/admin.rs"),
        "pub fn export_marker_a() {}\n",
    )
    .unwrap();
    std::fs::write(
        env.dir.path().join("src/sub/deep.rs"),
        "pub fn export_marker_b() {}\n",
    )
    .unwrap();
    std::fs::write(
        env.dir.path().join("other.rs"),
        "pub fn export_marker_other() {}\n",
    )
    .unwrap();

    let p = env.issue("explore-glob-pipe", &["read"]);
    let out = env
        .hand
        .code_mode
        .execute(
            env.hand.clone(),
            p,
            true,
            ExecArgs {
                code: r#"
const rsGlob = await tools.glob({ pattern: "**/*.rs", path: "src", limit: 2000, include_ignored: true });
const rsPaths = rsGlob.matches.map(m => m.path);
const res = await tools.read_many({ paths: rsPaths, metadata_only: true });
const grepRes = await tools.grep({ pattern: "export_marker_", path: "src" });
return {
  rsPaths,
  okCount: res.files.filter(f => !f.error).length,
  errCount: res.files.filter(f => f.error).length,
  readPaths: res.files.map(f => f.path),
  grepPaths: grepRes.matches.map(m => m.path),
  grepHashKeys: Object.keys(grepRes.file_hashes || {}).sort(),
};
"#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    let json_payload = rendered
        .split_once("Output:\n")
        .map(|(_, body)| body.trim())
        .unwrap_or_else(|| panic!("missing Output section: {rendered}"));
    let parsed: serde_json::Value =
        serde_json::from_str(json_payload).unwrap_or_else(|e| panic!("{e}: {rendered}"));
    assert_eq!(
        parsed["rsPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(parsed["okCount"], 2);
    assert_eq!(parsed["errCount"], 0);
    assert_eq!(
        parsed["readPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(
        parsed["grepPaths"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
    assert_eq!(
        parsed["grepHashKeys"],
        serde_json::json!(["src/admin.rs", "src/sub/deep.rs"])
    );
}

#[tokio::test]
async fn dual_engine_v102_explore_exec_guidance_and_wire_ergonomics() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let full = env.issue("v102-full", &["*"]);
        let write_only = env.issue("v102-wo", &["write"]);

        // 1. Explore cell calling tools.shell / tools.write / tools.bash directs caller to Exec.
        let explore_res = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                full.clone(),
                true,
                ExecArgs {
                    code: r#"
                        const msgs = {};
                        for (const k of ["shell", "write", "bash", "rm"]) {
                            try { tools[k]; } catch (e) { msgs[k] = e.message; }
                        }
                        const info = await tools.info();
                        let infoErr = null;
                        try {
                            await tools.info({ tool: "write" });
                        } catch (e) {
                            infoErr = { code: e.code, recovery: e.recovery };
                        }
                        text(JSON.stringify({
                            msgs,
                            hasBackendErrorKey: Object.prototype.hasOwnProperty.call(info.terminal_backend, "error"),
                            infoErr,
                        }));
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            explore_res.status,
            CellStatus::Completed,
            "{engine:?}: {explore_res:?}"
        );
        let v: serde_json::Value = match &explore_res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        for k in ["shell", "write", "bash", "rm"] {
            let m = v["msgs"][k].as_str().unwrap();
            assert!(
                m.contains("read-only Explore") && m.contains("Exec"),
                "{engine:?} {k}: expected Explore->Exec guidance, got: {m}"
            );
        }
        assert_eq!(v["hasBackendErrorKey"], false, "{engine:?}: {v}");
        assert_eq!(v["infoErr"]["code"], "invalid_arguments", "{engine:?}: {v}");
        assert!(
            v["infoErr"]["recovery"]
                .as_str()
                .unwrap()
                .contains("help(\"write\")"),
            "{engine:?}: {v}"
        );

        // 2. Write-only Exec cell calling tools.shell says "not available under current scopes" (never blames Explore).
        let wo_res = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                write_only.clone(),
                false,
                ExecArgs {
                    code: r#"
                        let msg = "";
                        try { tools.shell; } catch (e) { msg = e.message; }
                        text(msg);
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            wo_res.status,
            CellStatus::Completed,
            "{engine:?}: {wo_res:?}"
        );
        let wo_msg = wo_res.render().0;
        assert!(
            wo_msg.contains("not available under current scopes") && !wo_msg.contains("Explore"),
            "{engine:?}: unexpected write-only Exec error: {wo_msg}"
        );

        // 3. Exec cell: ShellRes.stdout/stderr always strings (no "undefined" concat, .slice() safe),
        //    and single-file write hoists outcome + implicit OCC rewrite on omitted mode works.
        let exec_res = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                full.clone(),
                false,
                ExecArgs {
                    code: r#"
                        const sh = await tools.shell({ command: "echo ok_v102" });
                        const combined = sh.stdout + sh.stderr;
                        const w1 = await tools.write({ path: "demo.txt", content: "one\n" });
                        const w2 = await tools.write({ path: "demo.txt", content: "two\n" });
                        text(JSON.stringify({
                            stdoutType: typeof sh.stdout,
                            stderrType: typeof sh.stderr,
                            stderrSlice: sh.stderr.slice(-10),
                            hasUndefined: combined.includes("undefined"),
                            w1Outcome: w1.outcome,
                            w2Outcome: w2.outcome,
                        }));
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            exec_res.status,
            CellStatus::Completed,
            "{engine:?}: {exec_res:?}"
        );
        let ev: serde_json::Value = match &exec_res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(ev["stdoutType"], "string", "{engine:?}: {ev}");
        assert_eq!(ev["stderrType"], "string", "{engine:?}: {ev}");
        assert_eq!(ev["stderrSlice"], "", "{engine:?}: {ev}");
        assert_eq!(ev["hasUndefined"], false, "{engine:?}: {ev}");
        assert_eq!(ev["w1Outcome"], "applied", "{engine:?}: {ev}");
        assert_eq!(ev["w2Outcome"], "applied", "{engine:?}: {ev}");
    }
}

#[tokio::test]
async fn dual_engine_atob_btoa_rfc_and_security() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let ro = env.issue("b64-ro", &["read"]);
        let res = env
            .hand
            .code_mode
            .execute(
                env.hand.clone(),
                ro,
                true,
                ExecArgs {
                    code: r#"
                        const vectors = [
                            ["", ""],
                            ["f", "Zg=="],
                            ["fo", "Zm8="],
                            ["foo", "Zm9v"],
                            ["foob", "Zm9vYg=="],
                            ["fooba", "Zm9vYmE="],
                            ["foobar", "Zm9vYmFy"],
                        ];
                        for (const [plain, b64] of vectors) {
                            if (btoa(plain) !== b64) throw new Error(`btoa(${JSON.stringify(plain)}) failed`);
                            if (atob(b64) !== plain) throw new Error(`atob(${JSON.stringify(b64)}) failed`);
                        }

                        // ASCII whitespace (\t \n \f \r space) stripped; forgiving unpadded base64 allowed.
                        const wsOk =
                            atob(" \t\n\f\r Zm 9v \r\n Ym Fy \t ") === "foobar" &&
                            atob("Zg") === "f" &&
                            atob("Zm8") === "fo" &&
                            atob("Zh") === "f"; // lower 2 unused bits ignored

                        // Full binary 0..255 round-trip.
                        let allBytes = "";
                        for (let i = 0; i < 256; i++) allBytes += String.fromCharCode(i);
                        const roundTripped = atob(btoa(allBytes));
                        let binaryOk = roundTripped.length === 256;
                        for (let i = 0; binaryOk && i < 256; i++) {
                            if (roundTripped.charCodeAt(i) !== i) binaryOk = false;
                        }

                        // btoa(undefined) coerces to "undefined", while missing arg throws TypeError;
                        // atob(undefined) coerces to "undefined" (len 9 % 4 === 1) and throws.
                        const undefOk = btoa(undefined) === "dW5kZWZpbmVk";
                        let atobUndefThrew = false;
                        try { atob(undefined); } catch { atobUndefThrew = true; }
                        let missingArgOk = true;
                        for (const fn of [btoa, atob]) {
                            let threwType = false;
                            try { fn(); } catch (e) { threwType = e instanceof TypeError; }
                            if (!threwType) missingArgOk = false;
                        }

                        // Non-Latin1 in btoa and invalid inputs in atob must throw.
                        let invalidOk = atobUndefThrew;
                        for (const bad of ["中文", "😀", "\u0100"]) {
                            let threw = false;
                            try { btoa(bad); } catch { threw = true; }
                            if (!threw) invalidOk = false;
                        }
                        for (const bad of [
                            "a",
                            "a===",
                            "A===",
                            "====",
                            "AAAAA",
                            "ab=",
                            "Zg=",
                            "Zm8==",
                            "Zg==Zg==",
                            "Zm=8",
                            "Zg=a",
                            "Zg===",
                            "Zg!\x3d",
                            "Zg\x0b==",
                            "Zg\u00a0==",
                            "\ufeffZg==",
                            "中文",
                        ]) {
                            let threw = false;
                            try { atob(bad); } catch { threw = true; }
                            if (!threw) invalidOk = false;
                        }

                        // Oversized btoa input (> 16 MiB) throws RangeError.
                        let maxCapOk = false;
                        try {
                            btoa("a".repeat(16 * 1024 * 1024 + 1));
                        } catch (e) {
                            maxCapOk = e instanceof RangeError;
                        }

                        // Large payload round-trip (> 8192 bytes) exercises chunked flush/join paths.
                        let largeBytes = "";
                        for (let i = 0; i < 10000; i++) largeBytes += String.fromCharCode(i & 0xff);
                        const largeB64 = btoa(largeBytes);
                        const largeOut = atob(largeB64);
                        let largeChunkOk = largeOut.length === 10000;
                        for (let i = 0; largeChunkOk && i < 10000; i++) {
                            if (largeOut.charCodeAt(i) !== (i & 0xff)) largeChunkOk = false;
                        }

                        // Locked global properties.
                        const dBtoa = Object.getOwnPropertyDescriptor(globalThis, "btoa");
                        const dAtob = Object.getOwnPropertyDescriptor(globalThis, "atob");
                        const lockedOk =
                            dBtoa && !dBtoa.writable && !dBtoa.configurable &&
                            dAtob && !dAtob.writable && !dAtob.configurable;

                        // Byte decoding / TextDecoder integration (if TextDecoder exists in runtime).
                        const sample = atob("SGVsbG8=");
                        const bytes = Uint8Array.from(sample, (ch) => ch.charCodeAt(0));
                        const textDecoderOk =
                            typeof TextDecoder === "function"
                                ? new TextDecoder().decode(bytes) === "Hello"
                                : bytes.length === 5 && bytes[0] === 72 && bytes[4] === 111;

                        // Prototype pollution immunity.
                        const origCharCodeAt = String.prototype.charCodeAt;
                        const origJoin = Array.prototype.join;
                        const origPush = Array.prototype.push;
                        String.prototype.charCodeAt = () => 9999;
                        Array.prototype.join = () => "POLLUTED";
                        Array.prototype.push = () => -1;
                        Object.prototype[65] = 42;
                        Object.prototype[0] = "X";
                        Object.defineProperty(Array.prototype, 0, {
                            configurable: true,
                            set() { throw new Error("setter polluted"); },
                        });
                        let pollutionOk = false;
                        try {
                            const chunked = "abc".repeat(2000);
                            const chunkedB64 = btoa(chunked);
                            pollutionOk =
                                btoa("foobar") === "Zm9vYmFy" &&
                                atob("Zm9vYmFy") === "foobar" &&
                                atob(chunkedB64) === chunked;
                        } finally {
                            String.prototype.charCodeAt = origCharCodeAt;
                            Array.prototype.join = origJoin;
                            Array.prototype.push = origPush;
                            delete Object.prototype[65];
                            delete Object.prototype[0];
                            delete Array.prototype[0];
                        }

                        text(JSON.stringify({
                            wsOk,
                            binaryOk,
                            undefOk,
                            missingArgOk,
                            invalidOk,
                            maxCapOk,
                            largeChunkOk,
                            lockedOk,
                            textDecoderOk,
                            pollutionOk,
                        }));
                    "#
                    .into(),
                    yield_time_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.status, CellStatus::Completed, "{engine:?}: {res:?}");
        let v: serde_json::Value = match &res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        for key in [
            "wsOk",
            "binaryOk",
            "undefOk",
            "missingArgOk",
            "invalidOk",
            "maxCapOk",
            "largeChunkOk",
            "lockedOk",
            "textDecoderOk",
            "pollutionOk",
        ] {
            assert_eq!(v[key], true, "{engine:?} {key} failed: {v}");
        }
    }
}
