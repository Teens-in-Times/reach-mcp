use super::*;
use crate::audit::telemetry as telemetry_persist;
use crate::code_mode::CellStageTracker;
use crate::operation::OperationKind;
use crate::process::LiveTail;
use crate::types::CodingAgentKind;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

struct M0Fixture {
    _root: tempfile::TempDir,
    home: crate::ReachHome,
    hand: Hand,
    mcp_app: Router,
    token_a: String,
    token_b: String,
}

fn m0_fixture() -> M0Fixture {
    let root = tempfile::tempdir().expect("tempdir");
    let home = crate::ReachHome::new(root.path().join(".reach_home"));
    std::fs::create_dir_all(home.root()).expect("create home");
    let auth_path = home.credentials_file();
    let mut store = Store::default();
    let (_, token_a) = store
        .issue("alice", "Alice", vec!["*".into()], Some(3600))
        .expect("issue alice");
    let (_, token_b) = store
        .issue("bob", "Bob", vec!["*".into()], Some(3600))
        .expect("issue bob");
    store.save(&auth_path).expect("save auth");

    let mut config = Config::for_home(&home, root.path().to_path_buf());
    config.listen = "127.0.0.1:1".parse().expect("listen addr");
    config.admin_listen = None;
    config.advanced.requests_per_minute = 600;
    let hand = Hand::open(config).expect("open hand");
    let mcp_app = crate::http::router(hand.clone(), CancellationToken::new());
    M0Fixture {
        _root: root,
        home,
        hand,
        mcp_app,
        token_a,
        token_b,
    }
}

async fn mcp_post(
    app: &Router,
    token: &str,
    user_agent: Option<&str>,
    payload: Value,
) -> (StatusCode, String, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"));
    if let Some(ua) = user_agent {
        builder = builder.header("user-agent", ua);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(payload.to_string())).expect("body"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    (status, ctype, raw)
}

#[tokio::test]
async fn telemetry_zero_pii_blocks_env_keys_secrets_and_freeform_maps() {
    let fx = m0_fixture();
    std::fs::write(fx._root.path().join("hello.txt"), "hello world\n").expect("write hello.txt");

    // 1. Tier 1: Freeform `ExecArgs.inputs` object & array keys + `ShellArgs.env` keys must NEVER
    // enter unknown_fields_by_key or alias_rewrites_by_key.
    #[cfg(windows)]
    let echo_cmd = "Write-Output ok";
    #[cfg(not(windows))]
    let echo_cmd = "echo ok";

    let (_, _, ok_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("claude-code/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "inputs": {
                        "OPENAI_API_KEY": "sk-proj-super-secret-value",
                        "STRIPE_SECRET": "rk_live_987654321",
                        "custom_freeform_alice_map_entry": "/Users/alice/.ssh/id_ed25519"
                    },
                    "code": format!(
                        r#"
                        const r = await tools.read({{ file_path: "hello.txt" }});
                        const s = await tools.shell({{
                            command: {},
                            env: {{
                                OPENAI_API_KEY: "sk-env-secret",
                                STRIPE_SECRET: "rk-env-secret",
                                AWS_SECRET_ACCESS_KEY: "aws-secret",
                                MY_DATABASE_URI: "postgres://alice:hunter2@db.internal/prod"
                            }}
                        }});
                        return {{ ok: r.ok, code: s.exit_code }};
                        "#,
                        serde_json::to_string(echo_cmd).expect("cmd json")
                    )
                }
            }
        }),
    )
    .await;
    let ok_val: Value = serde_json::from_str(&ok_raw).expect("parse Exec JSON");
    assert_ne!(ok_val["result"]["isError"], true, "{ok_raw}");

    // 2. Tier 2 + Tier 3: Fire unknown fields on both outer `Exec` and inner `Read` / `Edit` / `Shell`:
    //    - ALL_CAPS env vars (`OPENAI_API_KEY`, `STRIPE_SECRET`, `AWS_REGION`)
    //    - Sensitive substrings (`openai_api_key`, `stripe_secret`, `access_token`, `db_password`,
    //      `user_pwd`, `oauth_client`, `user_cred`, `pg_dsn`, `webhook_sig`, `session_cookie`,
    //      `bearer_jwt`, `private_pem`, `tax_ssn`)
    //    - File paths & non-identifiers (`/Users/alice/secret.pem`, `C:\Users\alice\id_rsa`)
    //    - Positive near-miss typos (`file_paht`, `replacemnt`), harness probe (`dangerouslyDisableSandbox`),
    //      and unrelated identifier (`completely_unrecognized_widget` -> `_other`).
    let _ = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("claude-code/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "code": "return 1;",
                    "OPENAI_API_KEY": "sk-outer-leak"
                }
            }
        }),
    )
    .await;

    let (_, _, probe_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("claude-code/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "code": r#"
                        const badCalls = [
                            () => tools.read({ path: "hello.txt", OPENAI_API_KEY: "sk-1" }),
                            () => tools.read({ path: "hello.txt", STRIPE_SECRET: "rk-1" }),
                            () => tools.read({ path: "hello.txt", AWS_REGION: "us-east-1" }),
                            () => tools.read({ path: "hello.txt", openai_api_key: "sk-2" }),
                            () => tools.read({ path: "hello.txt", stripe_secret: "rk-2" }),
                            () => tools.read({ path: "hello.txt", access_token: "tok" }),
                            () => tools.read({ path: "hello.txt", db_password: "pw" }),
                            () => tools.read({ path: "hello.txt", user_pwd: "pw" }),
                            () => tools.read({ path: "hello.txt", oauth_header: "au" }),
                            () => tools.read({ path: "hello.txt", client_cred: "cr" }),
                            () => tools.read({ path: "hello.txt", pg_dsn: "dsn" }),
                            () => tools.read({ path: "hello.txt", webhook_sig: "sig" }),
                            () => tools.read({ path: "hello.txt", session_cookie: "ck" }),
                            () => tools.read({ path: "hello.txt", bearer_val: "br" }),
                            () => tools.read({ path: "hello.txt", private_material: "pem" }),
                            () => tools.read({ path: "hello.txt", holder_ssn: "000" }),
                            () => tools.read({ path: "hello.txt", "/Users/alice/secret.pem": 1 }),
                            () => tools.read({ path: "hello.txt", "C:\\Users\\alice\\id_rsa": 1 }),
                            () => tools.read({ file_paht: "hello.txt" }),
                            () => tools.edit({ path: "hello.txt", old_string: "a", replacemnt: "b" }),
                            () => tools.shell({ command: "echo 1", dangerouslyDisableSandbox: true }),
                            () => tools.shell({ command: "echo 1", cvv: "123" }),
                            () => tools.read({ path: "hello.txt", otp: "999999" }),
                            () => tools.read({ path: "hello.txt", completely_unrecognized_widget: true })
                        ];
                        for (const fn of badCalls) {
                            try { await fn(); } catch (_) {}
                        }
                        return "probed";
                    "#
                }
            }
        }),
    )
    .await;
    let probe_val: Value = serde_json::from_str(&probe_raw).expect("parse probe JSON");
    assert_ne!(probe_val["result"]["isError"], true, "{probe_raw}");

    // Flush Audit single-writer thread so `<state_dir>/telemetry.json` is written atomically.
    fx.hand.audit.flush();
    let tel_path = fx.home.telemetry_file();
    assert!(
        tel_path.is_file(),
        "expected telemetry.json at {}",
        tel_path.display()
    );

    let mem_json = serde_json::to_string(&fx.hand.audit.telemetry().snapshot()).expect("snap json");
    let disk_json = std::fs::read_to_string(&tel_path).expect("read telemetry.json");

    let forbidden = [
        "OPENAI_API_KEY",
        "openai_api_key",
        "STRIPE_SECRET",
        "stripe_secret",
        "AWS_REGION",
        "AWS_SECRET_ACCESS_KEY",
        "MY_DATABASE_URI",
        "custom_freeform_alice_map_entry",
        "access_token",
        "db_password",
        "user_pwd",
        "oauth_header",
        "client_cred",
        "pg_dsn",
        "webhook_sig",
        "session_cookie",
        "bearer_val",
        "private_material",
        "holder_ssn",
        "secret.pem",
        "id_rsa",
        "id_ed25519",
        "sk-proj",
        "rk_live",
        "hunter2",
        "\"cvv\"",
        "\"otp\"",
        "completely_unrecognized_widget",
    ];
    for needle in forbidden {
        assert!(
            !mem_json.contains(needle),
            "PII/secret `{needle}` leaked into in-memory TelemetrySnapshot: {mem_json}"
        );
        assert!(
            !disk_json.contains(needle),
            "PII/secret `{needle}` leaked into persisted telemetry.json: {disk_json}"
        );
    }

    // Persisted file MUST NOT contain `recent_friction` or principal `alice`.
    assert!(!disk_json.contains("recent_friction"), "{disk_json}");
    assert!(!disk_json.contains("alice"), "{disk_json}");

    // Verify positive Friction Radar signal survived intact for ClaudeCode (with Read.file_path now counted under dialect_hits)!
    assert!(
        fx.hand.audit.telemetry().snapshot().ergonomics.dialect_hits >= 1,
        "ClaudeCode Read.file_path must count as dialect_hit: {mem_json}"
    );
    for expected in [
        "claude_code",
        "inputs",
        "file_paht",
        "replacemnt",
        "dangerouslyDisableSandbox",
        "_other",
    ] {
        assert!(
            mem_json.contains(expected) && disk_json.contains(expected),
            "expected legitimate Friction Radar signal `{expected}` in mem & disk:\nmem={mem_json}\ndisk={disk_json}"
        );
    }

    // Verify byte-accounting conservation across per-agent buckets and global snapshot.
    let snap = fx.hand.audit.telemetry().snapshot();
    let sum_agent_out: u64 = snap
        .by_agent
        .values()
        .map(|a| a.stats.output_bytes_total)
        .sum();
    assert_eq!(sum_agent_out, snap.output_bytes_total);

    // Verify tampered `telemetry.json` on disk with sensitive alias keys or invalid op names is scrubbed on reload.
    let mut tampered: Value = serde_json::from_str(&disk_json).expect("parse disk json");
    if let Some(arr) = tampered["alias_rewrites_by_key"].as_array_mut() {
        arr.push(
            json!({ "agent": "claude_code", "op": "Read", "field": "openAiApiKey", "count": 9 }),
        );
        arr.push(json!({ "agent": "claude_code", "op": "Read\nInject", "field": "file_path", "count": 9 }));
    }
    let tampered_path = fx._root.path().join("tampered-telemetry.json");
    std::fs::write(&tampered_path, serde_json::to_vec(&tampered).expect("vec"))
        .expect("write tampered");
    let reloaded_clean =
        serde_json::to_string(&telemetry_persist::load_or_new(&tampered_path).snapshot())
            .expect("snap");
    assert!(!reloaded_clean.contains("openAiApiKey"), "{reloaded_clean}");
    assert!(!reloaded_clean.contains("Inject"), "{reloaded_clean}");
}

#[tokio::test]
async fn telemetry_single_writer_reset_epoch_no_resurrection() {
    // Part 1: Deterministic pre-reset stale snapshot barriers must refuse to overwrite post-reset disk state.
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let audit = crate::audit::Audit::open_with_options(
        &state_dir,
        5 * 1024 * 1024,
        Duration::from_millis(15),
    )
    .expect("open audit");
    let tel_path = state_dir.join("telemetry.json");

    audit
        .telemetry()
        .record_cell_start_for_agent(CodingAgentKind::Codex);
    audit
        .telemetry()
        .record_alias_rewrite_key(CodingAgentKind::Codex, "Shell", "cmd");
    audit.flush();
    assert!(tel_path.is_file());

    // Capture a dirty epoch & snapshot right before reset, then reset and verify stale epoch cannot write.
    audit
        .telemetry()
        .record_cell_start_for_agent(CodingAgentKind::ClaudeCode);
    let (stale_epoch, _stale_snap) = audit
        .telemetry()
        .persisted_snapshot_with_epoch()
        .expect("pre-reset snapshot");
    audit.reset_telemetry();
    assert!(
        audit.telemetry().reset_epoch() > stale_epoch,
        "reset_epoch must advance monotonically across reset"
    );
    // Attempting to restore dirty for stale epoch must be a no-op, and flush_if_dirty must not resurrect data.
    audit.telemetry().restore_dirty_if_epoch(stale_epoch);
    assert!(
        !telemetry_persist::flush_if_dirty(audit.telemetry(), &tel_path).expect("flush_if_dirty")
    );

    let reloaded_1 = telemetry_persist::load_or_new(&tel_path).snapshot();
    assert_eq!(reloaded_1.code_mode.cells_total, 0);
    assert!(reloaded_1.by_agent.is_empty());
    assert!(reloaded_1.top_alias_rewrites.is_empty());

    // Part 2: Concurrent multi-thread writer + `Audit::flush` + `Audit::reset_telemetry` stress race.
    let audit = Arc::new(audit);
    let writers_active = Arc::new(AtomicBool::new(true));
    let mut handles = Vec::new();
    for t_idx in 0..4 {
        let a = Arc::clone(&audit);
        let active = Arc::clone(&writers_active);
        handles.push(std::thread::spawn(move || {
            let agent = if t_idx % 2 == 0 {
                CodingAgentKind::ClaudeCode
            } else {
                CodingAgentKind::Antigravity
            };
            let mut i = 0u64;
            while active.load(Ordering::Acquire) {
                a.telemetry().record_cell_start_for_agent(agent);
                a.telemetry()
                    .record_alias_rewrite_key(agent, "Read", "file_path");
                if i.is_multiple_of(16) {
                    a.flush();
                }
                i += 1;
            }
        }));
    }
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(8));
        audit.reset_telemetry();
    }
    writers_active.store(false, Ordering::Release);
    for h in handles {
        h.join().expect("writer thread join");
    }

    // Final reset raced against concurrent `flush()` calls: once `reset_telemetry()` returns,
    // zero pre-reset counts may survive in memory OR resurrect on disk.
    let a_flusher = Arc::clone(&audit);
    let flusher = std::thread::spawn(move || {
        for _ in 0..8 {
            a_flusher.flush();
        }
    });
    flusher.join().expect("flusher join");
    audit.reset_telemetry();
    audit.flush();

    let mem_after = audit.telemetry().snapshot();
    assert_eq!(mem_after.code_mode.cells_total, 0);
    assert_eq!(mem_after.ergonomics.alias_rewrites, 0);
    assert!(mem_after.by_agent.is_empty());
    assert!(mem_after.top_alias_rewrites.is_empty());

    let disk_after = telemetry_persist::load_or_new(&tel_path).snapshot();
    assert_eq!(disk_after.code_mode.cells_total, 0);
    assert_eq!(disk_after.ergonomics.alias_rewrites, 0);
    assert!(disk_after.by_agent.is_empty());
    assert!(disk_after.top_alias_rewrites.is_empty());
}

#[tokio::test]
async fn stage_tracker_parallel_fast_ops_never_clobber_long_shell() {
    // 1. Direct `CellStageTracker` unit verification: 1 long `Shell` + 7 concurrent fast `Read`s
    // (full `MAX_INFLIGHT_TOOLS_PER_CELL = 8`) finishing in arbitrary order never clobber `Shell`.
    let stage = CellStageTracker::new();
    let tail = Arc::new(LiveTail::new());
    tail.push_stream(
        b"\r\x1b[1;32m   Building\x1b[0m [====>   ] 42/88: confidential-core-crate",
        true,
    );
    let shell_guard = stage.enter(OperationKind::Shell, Some(Arc::clone(&tail)));
    assert_eq!(shell_guard.op_seq(), 1);

    let mut read_guards = Vec::new();
    for _ in 0..7 {
        read_guards.push(stage.enter(OperationKind::Read, None));
    }
    assert_eq!(stage.inflight_count(), 8);
    let hint_all = stage.format_stage_hint().expect("stage hint with 8 active");
    assert_eq!(hint_all, "op #1: shell - Building 42/88, +7 active");
    assert!(!hint_all.contains("confidential"));

    // Fast reads complete out-of-order (plus an 8th fast read entering and finishing).
    read_guards.swap_remove(3);
    read_guards.swap_remove(0);
    drop(read_guards);
    let extra_fast_read = stage.enter(OperationKind::Read, None);
    drop(extra_fast_read);

    assert_eq!(stage.inflight_count(), 1);
    assert_eq!(
        stage.format_stage_hint().as_deref(),
        Some("op #1: shell - Building 42/88")
    );
    drop(shell_guard);
    assert_eq!(stage.inflight_count(), 0);
    assert!(stage.format_stage_hint().is_none());

    // 2. End-to-end Streamable HTTP MCP test:
    //    (a) Request WITHOUT `progressToken` emits zero `notifications/progress` and increments
    //        `progress_notifications_sent` by 0.
    //    (b) `Exec` WITH `progressToken` running `Promise.all` (8 fast `tools.read` + 1 long
    //        `tools.shell` emitting Cargo progress) streams sanitized `Building 42/88` milestone,
    //        yields `c_<hex>`, and subsequent `Wait({ id: "c_<hex>" })` WITH `progressToken`
    //        seamlessly rebinds the same `CellStageTracker` and continues streaming stage progress!
    let fx = m0_fixture();
    for i in 0..8 {
        std::fs::write(
            fx._root.path().join(format!("fast_{i}.txt")),
            format!("v{i}"),
        )
        .expect("write fast file");
    }

    // (a) No `progressToken` -> plain JSON response, zero progress notifications emitted.
    #[cfg(windows)]
    let short_sleep_cmd = "Start-Sleep -Milliseconds 2200; Write-Output NO_TOK_OK";
    #[cfg(not(windows))]
    let short_sleep_cmd = "sleep 2.2; echo NO_TOK_OK";

    let before_notifs = fx
        .hand
        .audit
        .telemetry()
        .snapshot()
        .ergonomics
        .progress_notifications_sent;
    let (st_no_tok, ct_no_tok, raw_no_tok) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("codex/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "code": format!(
                        "const r = await tools.shell({}); return r.stdout;",
                        serde_json::to_string(short_sleep_cmd).expect("cmd")
                    ),
                    "yield_ms": 10000
                }
            }
        }),
    )
    .await;
    assert_eq!(st_no_tok, StatusCode::OK);
    assert!(
        ct_no_tok.contains("application/json"),
        "expected zero-SSE JSON response without progressToken, got {ct_no_tok}"
    );
    assert!(
        !raw_no_tok.contains("notifications/progress"),
        "{raw_no_tok}"
    );
    let after_no_tok_notifs = fx
        .hand
        .audit
        .telemetry()
        .snapshot()
        .ergonomics
        .progress_notifications_sent;
    assert_eq!(after_no_tok_notifs, before_notifs);

    // (b) `Exec` yields at ~2.5s while `Promise.all` runs 1 long shell (5.5s) + 8 fast reads,
    //     then `Wait` rebinds with a new `progressToken` and receives seamless stage heartbeats.
    #[cfg(windows)]
    let (build_sim_shell, build_sim_cmd) = (
        "cmd",
        "echo Building [====^> ] 42/88: private_billing_crate>&2 & ping -n 7 127.0.0.1 >nul & echo BUILD_ALL_DONE",
    );
    #[cfg(not(windows))]
    let (build_sim_shell, build_sim_cmd) = (
        "bash",
        "printf 'Building [====> ] 42/88: private_billing_crate\\r' >&2; sleep 6; echo BUILD_ALL_DONE",
    );

    let js_code = format!(
        r#"
        const shPromise = tools.shell({{ shell: "{}", command: {}, timeout_ms: 25000 }});
        const reads = await Promise.all([
            tools.read("fast_0.txt"),
            tools.read("fast_1.txt"),
            tools.read("fast_2.txt"),
            tools.read("fast_3.txt"),
            tools.read("fast_4.txt"),
            tools.read("fast_5.txt"),
            tools.read("fast_6.txt"),
            tools.read("fast_7.txt"),
        ]);
        const shRes = await shPromise;
        text(JSON.stringify({{ reads: reads.length, out: (shRes.stdout || "").trim() }}));
        "#,
        build_sim_shell,
        serde_json::to_string(build_sim_cmd).expect("build cmd")
    );

    let (st_exec, ct_exec, sse_exec) = mcp_post(
        &fx.mcp_app,
        &fx.token_b,
        Some("claude-code/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "code": js_code,
                    "yield_ms": 2500
                },
                "_meta": { "progressToken": "tok-exec-stage" }
            }
        }),
    )
    .await;
    assert_eq!(st_exec, StatusCode::OK);
    assert!(ct_exec.contains("text/event-stream"), "{ct_exec}");
    assert!(
        sse_exec.contains("notifications/progress") && sse_exec.contains("tok-exec-stage"),
        "Exec SSE must include initial progress notification: {sse_exec}"
    );

    // Extract the yielded `c_<hex>` cell ID from the final JSON-RPC result event in `sse_exec`
    // and confirm `peek_milestone` did NOT consume `read_cursor` (yielded `[live shell delta]` intact).
    let exec_result_json: Value = sse_exec
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .find(|v| v.get("id") == Some(&json!(11)))
        .unwrap_or_else(|| panic!("missing id=11 response in Exec SSE: {sse_exec}"));
    assert!(
        result_text(&exec_result_json).contains("[live shell delta]"),
        "peek_milestone must preserve unread [live shell delta] on yield: {exec_result_json}"
    );
    let cell_id = yielded_cell_id(&exec_result_json);

    // Now call `Wait({ id: cell_id, wait_ms: 15000 })` with `_meta.progressToken = "tok-wait-rebind"`.
    // The new request's `ProgressStageSlot` rebinds the yielded cell's `CellStageTracker` and
    // streams `"Wait running (... op #1: shell - Building 42/88)"` before completion!
    let (st_wait, ct_wait, sse_wait) = mcp_post(
        &fx.mcp_app,
        &fx.token_b,
        Some("claude-code/1.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "Wait",
                "arguments": {
                    "id": cell_id,
                    "wait_ms": 15000
                },
                "_meta": { "progressToken": "tok-wait-rebind" }
            }
        }),
    )
    .await;
    assert_eq!(st_wait, StatusCode::OK);
    assert!(ct_wait.contains("text/event-stream"), "{ct_wait}");
    assert!(
        sse_wait.contains("tok-wait-rebind") && sse_wait.contains("shell - Building 42/88"),
        "Wait SSE must rebind CellStageTracker and emit sanitized milestone: {sse_wait}"
    );

    // Validate every emitted progress notification is pure ASCII, <= 120 bytes, and zero-leakage.
    let mut progress_msgs = Vec::new();
    for data_line in sse_exec
        .lines()
        .chain(sse_wait.lines())
        .filter_map(|l| l.strip_prefix("data: "))
    {
        if let Ok(v) = serde_json::from_str::<Value>(data_line)
            && v.get("method") == Some(&json!("notifications/progress"))
        {
            let msg = v["params"]["message"].as_str().expect("progress message");
            assert!(msg.is_ascii(), "non-ASCII progress message: {msg}");
            assert!(
                msg.len() <= 120,
                "oversized progress message ({}): {msg}",
                msg.len()
            );
            assert!(
                !msg.contains("private_billing_crate"),
                "progress message leaked crate name: {msg}"
            );
            progress_msgs.push(msg.to_owned());
        }
    }
    assert!(
        progress_msgs.len() >= 2,
        "expected progress notifications across both Exec and Wait: {progress_msgs:?}"
    );

    let wait_result_json: Value = sse_wait
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .find(|v| v.get("id") == Some(&json!(12)))
        .unwrap_or_else(|| panic!("missing id=12 response in Wait SSE: {sse_wait}"));
    assert!(
        result_text(&wait_result_json).contains("BUILD_ALL_DONE"),
        "expected final cell completion output: {wait_result_json}"
    );
}

#[tokio::test]
async fn outer_and_js_bridge_gcd_aliases_workdir_session_id_and_positional_dedup() {
    let fx = m0_fixture();
    let sub = fx._root.path().join("nested");
    std::fs::create_dir_all(&sub).expect("create nested dir");
    std::fs::write(sub.join("sample.txt"), "line_one\nline_two\nline_three\n")
        .expect("write sample.txt");

    // 1. Outer `Exec` `workdir` + V8 `cd(...)` with inner `workdir`, positional+alias dedup,
    //    `StartLine` raw_text stripping, and Claude Code `grep` short flags (`-i`, `-C`, `-n`).
    let (_, _, exec_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("codex-mcp-client/0.180.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "workdir": fx._root.path().to_string_lossy(),
                    "code": r#"
                        cd(".");
                        const r1 = await tools.read("sample.txt", { file_path: "sample.txt", StartLine: 2, EndLine: 3, workdir: "nested" });
                        const g1 = await tools.grep({ pattern: "LINE_TWO", SearchPath: "nested", head_limit: 5, output_mode: "content", "-i": true, "-C": 1, "-n": true });
                        let conflictCaught = false;
                        try {
                            await tools.read("sample.txt", { file_path: "different.txt", workdir: "nested" });
                        } catch (_) {
                            conflictCaught = true;
                        }
                        return { raw: r1.raw_text, hits: g1.matches.length, conflictCaught };
                    "#
                }
            }
        }),
    )
    .await;
    let exec_val: Value = serde_json::from_str(&exec_raw).expect("parse Exec JSON");
    assert_ne!(exec_val["result"]["isError"], true, "{exec_raw}");
    let out_txt = result_text(&exec_val);
    assert!(
        out_txt.contains("line_two") && out_txt.contains("line_three"),
        "{out_txt}"
    );
    assert!(
        !out_txt.contains("2: line_two"),
        "StartLine hint must strip 2: prefix: {out_txt}"
    );
    assert!(
        out_txt.contains("\"conflictCaught\":true")
            || out_txt.contains("\"conflictCaught\": true")
            || out_txt.contains("conflictCaught: true"),
        "{out_txt}"
    );

    // 2. Conflicting outer `cwd` + `workdir` and `cell_id` + `session_id` fail closed.
    let (_, _, dup_cwd_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("codex-mcp-client/0.180.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "cwd": fx._root.path().to_string_lossy(),
                    "workdir": fx._root.path().to_string_lossy(),
                    "code": "return 1;"
                }
            }
        }),
    )
    .await;
    let dup_cwd_val: Value = serde_json::from_str(&dup_cwd_raw).expect("parse dup cwd");
    assert_eq!(dup_cwd_val["result"]["isError"], true, "{dup_cwd_raw}");

    let (_, _, dup_wait_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("codex-mcp-client/0.180.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "Wait",
                "arguments": {
                    "cell_id": "c_123456",
                    "session_id": "c_123456"
                }
            }
        }),
    )
    .await;
    let dup_wait_val: Value = serde_json::from_str(&dup_wait_raw).expect("parse dup wait");
    assert_eq!(dup_wait_val["result"]["isError"], true, "{dup_wait_raw}");

    // 3. Outer `Wait` with `session_id` decodes cleanly and records `session_id` alias rewrite.
    let _ = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("codex-mcp-client/0.180.0"),
        json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {
                "name": "Wait",
                "arguments": {
                    "session_id": "c_deadbeef"
                }
            }
        }),
    )
    .await;

    fx.hand.audit.flush();
    let snap = fx.hand.audit.telemetry().snapshot();
    let codex_stats = snap
        .by_agent
        .get(&CodingAgentKind::Codex)
        .expect("Codex telemetry bucket");
    assert!(codex_stats.stats.alias_rewrites >= 5, "{snap:?}");
    let alias_fields: Vec<&str> = snap
        .top_alias_rewrites
        .iter()
        .map(|e| e.field.as_str())
        .collect();
    assert!(
        alias_fields.contains(&"workdir") || alias_fields.contains(&"session_id"),
        "expected workdir/session_id in top_alias_rewrites: {alias_fields:?}"
    );
}

#[tokio::test]
async fn review_fixes_parked_truncation_antigravity_scoped_edit_and_null_outer_aliases() {
    let fx = m0_fixture();

    // 1. P1-2 + P2-4 + P2-5a: Antigravity single-hunk & multi-hunk `ReplacementChunks` carrying
    //    BOTH `TargetContent` AND `StartLine`..`EndLine` (disambiguating identical blocks and
    //    surviving multi-hunk line-delta drift), fail-closed Conflict when far out of range,
    //    outer `workdir: null` tolerance, and `head_limit > 1000` clamp.
    let mut lines = Vec::new();
    lines.push("fn alpha() {".to_string());
    lines.push("    let value = 1;".to_string());
    lines.push("}".to_string());
    for i in 0..40 {
        lines.push(format!("// filler line {i}"));
    }
    lines.push("fn beta() {".to_string());
    lines.push("    let value = 1;".to_string());
    lines.push("}".to_string());
    let src_path = fx._root.path().join("scoped.rs");
    std::fs::write(&src_path, lines.join("\n") + "\n").expect("write scoped.rs");

    let (_, _, agy_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_a,
        Some("antigravity-client/1.6.4"),
        json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "cwd": fx._root.path().to_string_lossy(),
                    "workdir": null,
                    "code": r#"
                        await tools.read({ TargetFile: "scoped.rs" });
                        const e1 = await tools.edit({
                            TargetFile: "scoped.rs",
                            TargetContent: "    let value = 1;",
                            ReplacementContent: "    let value = 200;",
                            StartLine: 44,
                            EndLine: 46
                        });
                        const e2 = await tools.edit({
                            TargetFile: "scoped.rs",
                            ReplacementChunks: [
                                {
                                    TargetContent: "    let value = 1;",
                                    ReplacementContent: "    let a = 10;\n    let b = 20;\n    let c = 30;\n    let d = 40;\n    let value = 100;",
                                    AllowMultiple: false,
                                    StartLine: 1,
                                    EndLine: 3
                                },
                                {
                                    TargetContent: "    let value = 200;",
                                    ReplacementContent: "    let value = 999;",
                                    AllowMultiple: false,
                                    StartLine: 44,
                                    EndLine: 46
                                }
                            ]
                        });
                        let farRejected = false;
                        try {
                            await tools.edit({
                                TargetFile: "scoped.rs",
                                TargetContent: "    let value = 999;",
                                ReplacementContent: "    let value = 0;",
                                StartLine: 1,
                                EndLine: 3
                            });
                        } catch (_) {
                            farRejected = true;
                        }
                        const g = await tools.grep({ pattern: "value", path: "scoped.rs", head_limit: 5000 });
                        const finalDoc = await tools.read({ path: "scoped.rs", raw: true });
                        return { ok1: e1.ok, ok2: e2.ok, farRejected, hits: g.matches.length, text: finalDoc.raw_text };
                    "#
                }
            }
        }),
    )
    .await;
    let agy_val: Value = serde_json::from_str(&agy_raw).expect("parse agy Exec");
    assert_ne!(agy_val["result"]["isError"], true, "{agy_raw}");
    let disk_scoped = std::fs::read_to_string(&src_path).expect("read scoped.rs");
    assert!(disk_scoped.contains("let value = 100;"), "{disk_scoped}");
    assert!(disk_scoped.contains("let value = 999;"), "{disk_scoped}");
    let agy_txt = result_text(&agy_val);
    assert!(
        agy_txt.contains("=== farRejected ===\ntrue")
            || agy_txt.contains("\"farRejected\":true")
            || agy_txt.contains("farRejected: true"),
        "{agy_txt}"
    );

    // 2. P1-1: Background-finished yielded cell consumed via budgeted `Wait` records
    //    `cells_completed` once AND records deferred `output_truncated_cells` on delivery!
    let before_snap = fx.hand.audit.telemetry().snapshot();
    let (_, _, yield_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_b,
        Some("claude-code/2.1.358"),
        json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "yield_ms": 20,
                    "code": r#"
                        await new Promise(r => setTimeout(r, 120));
                        return "Z".repeat(4000);
                    "#
                }
            }
        }),
    )
    .await;
    let yield_val: Value = serde_json::from_str(&yield_raw).expect("parse yield");
    let yield_txt = result_text(&yield_val);
    let cell_id = yield_txt
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|tok| crate::types::is_cell_id(tok))
        .expect("extract yielded cell id")
        .to_owned();

    tokio::time::sleep(Duration::from_millis(260)).await;

    let (_, _, wait_raw) = mcp_post(
        &fx.mcp_app,
        &fx.token_b,
        Some("claude-code/2.1.358"),
        json!({
            "jsonrpc": "2.0",
            "id": 33,
            "method": "tools/call",
            "params": {
                "name": "Wait",
                "arguments": {
                    "id": cell_id,
                    "session_id": null,
                    "max_output_tokens": 64
                }
            }
        }),
    )
    .await;
    let wait_val: Value = serde_json::from_str(&wait_raw).expect("parse wait");
    assert_ne!(wait_val["result"]["isError"], true, "{wait_raw}");

    let after_snap = fx.hand.audit.telemetry().snapshot();
    assert_eq!(
        after_snap.code_mode.cells_completed,
        before_snap.code_mode.cells_completed + 1,
        "parked cell completion must be counted once"
    );
    assert!(
        after_snap.code_mode.output_truncated_cells > before_snap.code_mode.output_truncated_cells,
        "budget-truncated Wait delivery from FinishedCell must increment output_truncated_cells"
    );
    assert!(after_snap.ergonomics.bound_clamps >= 1);
}
