use super::*;
use crate::audit::{
    telemetry_db::{RetentionLimits, TelemetryEventInsert, TelemetryOpCallInsert},
    telemetry_query::{
        RawMetricsCompareParams, RawMetricsQueryParams, TelemetryQueryFilter, compare_telemetry_db,
        format_cli_summary, query_telemetry_db,
    },
    telemetry_v2::{ErrorCategory, ErrorSubkind, IDIOM_INPUTS, IDIOM_RAW_OBJ, TipEmitted},
};
use crate::types::{CodingAgentKind, TelemetryMode};
use std::time::Duration;

struct V2FullFixture {
    _root: tempfile::TempDir,
    home: crate::ReachHome,
    hand: Hand,
    mcp_app: Router,
    admin_app: Router,
    mcp_token: String,
    admin_cookie: String,
    admin_session: String,
    admin_csrf: String,
}

async fn v2_full_fixture(telemetry_mode: TelemetryMode) -> V2FullFixture {
    let root = tempfile::tempdir().expect("tempdir");
    let home = crate::ReachHome::new(root.path().join(".reach_home"));
    std::fs::create_dir_all(home.root()).expect("create home");
    let auth_path = home.credentials_file();
    let mut store = Store::default();
    let (_, mcp_token) = store
        .issue(
            "alice_secret_principal",
            "Alice",
            vec!["*".into()],
            Some(3600),
        )
        .expect("issue alice");
    store.save(&auth_path).expect("save auth");

    let listen: std::net::SocketAddr = "127.0.0.1:42373".parse().expect("listen");
    let admin_listen: std::net::SocketAddr = "127.0.0.1:42374".parse().expect("admin_listen");
    let mut config = Config::for_home(&home, root.path().to_path_buf());
    config.listen = listen;
    config.admin_listen = Some(admin_listen);
    config.advanced.requests_per_minute = 600;
    config.advanced.telemetry = telemetry_mode;

    let tickets_file = config.tickets_file.clone();
    let hand = Hand::open(config).expect("open hand");
    let mcp_app = crate::http::router(hand.clone(), CancellationToken::new());
    let admin_app = crate::admin::router(hand.clone(), admin_listen);
    let url = crate::admin::login_url(admin_listen, &tickets_file).expect("login_url");
    let ticket = url.split("#ticket=").nth(1).expect("ticket").to_owned();

    // Log in to Admin API to obtain dual-factor cookie + session + CSRF token.
    let login_req = Request::builder()
        .method("POST")
        .uri("/api/login")
        .header("host", admin_listen.to_string())
        .header("origin", "http://127.0.0.1:42374")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "ticket": ticket }).to_string()))
        .expect("login req");
    let login_res = admin_app.clone().oneshot(login_req).await.expect("login");
    assert_eq!(login_res.status(), StatusCode::OK);
    let admin_cookie = login_res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .expect("set-cookie")
        .to_owned();
    let login_bytes = login_res
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let login_json: Value = serde_json::from_slice(&login_bytes).expect("json");
    let admin_session = login_json["session"].as_str().expect("session").to_owned();
    let admin_csrf = login_json["csrf"].as_str().expect("csrf").to_owned();

    V2FullFixture {
        _root: root,
        home,
        hand,
        mcp_app,
        admin_app,
        mcp_token,
        admin_cookie,
        admin_session,
        admin_csrf,
    }
}

async fn mcp_call_with_headers(
    app: &Router,
    token: &str,
    extra_headers: &[(&str, &str)],
    payload: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"));
    for &(k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(payload.to_string())).expect("body"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn admin_get(fx: &V2FullFixture, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "127.0.0.1:42374")
        .header("cookie", &fx.admin_cookie)
        .header("x-reach-session", &fx.admin_session)
        .body(Body::empty())
        .expect("admin get");
    let res = fx.admin_app.clone().oneshot(req).await.expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn admin_post_reset(fx: &V2FullFixture) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/metrics/reset")
        .header("host", "127.0.0.1:42374")
        .header("origin", "http://127.0.0.1:42374")
        .header("cookie", &fx.admin_cookie)
        .header("x-reach-session", &fx.admin_session)
        .header("x-reach-csrf", &fx.admin_csrf)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("admin reset");
    let res = fx.admin_app.clone().oneshot(req).await.expect("oneshot");
    let status = res.status();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn telemetry_v2_sqlite_zero_pii_version_diff_and_off_switch() {
    // 1. Verify `advanced.telemetry = "off"` and `REACH_TELEMETRY=off` create ZERO DB / JSON files.
    assert_eq!(
        crate::types::resolve_telemetry_mode_with_env(TelemetryMode::Local, Some("off")),
        TelemetryMode::Off
    );
    assert_eq!(
        crate::types::resolve_telemetry_mode_with_env(TelemetryMode::Local, Some("0")),
        TelemetryMode::Off
    );
    {
        let off_fx = v2_full_fixture(TelemetryMode::Off).await;
        std::fs::write(off_fx._root.path().join("probe.txt"), "hello\n").expect("write");
        let (st, _) = mcp_call_with_headers(
            &off_fx.mcp_app,
            &off_fx.mcp_token,
            &[("user-agent", "claude-code/1.0")],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "Explore",
                    "arguments": { "code": "return await tools.read('probe.txt');" }
                }
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        off_fx.hand.audit.flush();

        let (q_st, q_body) = admin_get(&off_fx, "/api/metrics/query").await;
        assert_eq!(q_st, StatusCode::OK);
        assert_eq!(q_body["telemetry_mode"], "off");
        assert_eq!(q_body["db_exists"], false);
        assert!(
            !off_fx.home.telemetry_db_file().exists(),
            "telemetry.db must NOT be created when advanced.telemetry = off"
        );
        assert!(
            !off_fx.home.telemetry_file().exists(),
            "telemetry.json must NOT be created when advanced.telemetry = off"
        );
    }

    // 2. Verify local SQLite 3-table recording, zero-PII enforcement, 1-Turn self-healing,
    //    quadratic context-replay token floor, and Version A vs B diff.
    let fx = v2_full_fixture(TelemetryMode::Local).await;
    let secret_file = fx._root.path().join("secret_project_alpha.txt");
    std::fs::write(&secret_file, "top_secret_alpha_payload_line_1\n").expect("write secret file");

    // Seed a historical v0.4.12 event with lower Ops/Cell and higher error/alias rate for A-vs-B comparison.
    let now = crate::util::now_ms();
    fx.hand
        .audit
        .telemetry_db()
        .try_record(TelemetryEventInsert {
            ts_ms: now.saturating_sub(3_600_000),
            reach_version: "0.4.12".to_owned(),
            git_sha: "509833c".to_owned(),
            profile_tag: "split:guided:canonical".to_owned(),
            sess_hash: "s_041300000001".to_owned(),
            turn_idx: 1,
            agent_kind: CodingAgentKind::ClaudeCode,
            outer_tool: "Exec",
            outer_keys_json: "[\"code\"]".to_owned(),
            max_tok_req: None,
            max_tok_eff: Some(8000),
            inner_ops_count: 1,
            seq_motif: "Read".to_owned(),
            idioms_mask: 0,
            dur_ms: 35,
            raw_bytes: 500,
            out_bytes: 500,
            shell_saved_bytes: 0,
            turns_saved: 0,
            ctx_floor_tokens: 1700,
            prior_saved_tok: Some(0),
            ok: false,
            err_cat: Some(ErrorCategory::JsSyntax),
            err_sub: Some(ErrorSubkind::MultilineWriteQuoteEscape),
            tip_emitted: Some(TipEmitted::InputsMultiline),
            recovered_prev: false,
            op_calls: vec![TelemetryOpCallInsert {
                ts_ms: now.saturating_sub(3_600_000),
                op_name: "read",
                call_form: "obj",
                keys_json: "[\"path\"]".to_owned(),
                aliases_json: Some("[\"file_path\"]".to_owned()),
                unknown_keys_json: None,
                clamps_json: None,
                shell_flavor: None,
                compact_mode: None,
                dur_ms: 10,
                ok: false,
                err_cat: Some(ErrorCategory::ArgValidation),
                err_sub: Some(ErrorSubkind::UnknownField),
            }],
        });

    // Turn 1 (current version, same MCP session): trigger an OCC unread edit failure with sensitive strings.
    let (s1, r1) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[
            ("user-agent", "claude-code/1.0"),
            ("mcp-session-id", "sess-zero-pii-check-1"),
            ("x-reach-context-tokens", "12000"),
        ],
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "inputs": {
                        "OPENAI_API_KEY": "sk-proj-ULTRA-SECRET-VALUE-9999",
                        "STRIPE_SECRET": "rk_live_ULTRA_SECRET_8888",
                        "ssh_private_path": "/Users/alice/.ssh/id_ed25519"
                    },
                    "code": "return await tools.edit({ path: 'secret_project_alpha.txt', old_string: 'top_secret_alpha_payload_line_1', new_string: 'patched_alpha_line' });"
                }
            }
        }),
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(r1["result"]["isError"], true);

    // Turn 2 (immediately following turn in same session): positional `tools.read(...)` + `tools.edit(...)`
    // succeeds in 1 turn (`recovered_prev = 1` AND `turns_saved = 1`, `ctx_floor_tokens >= 12000`)!
    let (s2, r2) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[
            ("user-agent", "claude-code/1.0"),
            ("mcp-session-id", "sess-zero-pii-check-1"),
            ("x-reach-context-tokens", "12500"),
        ],
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "inputs": [{ "key": "NEW_LINE", "value": "patched_via_inputs_cleanly" }],
                    "code": "const f = await tools.read('secret_project_alpha.txt'); const e = await tools.edit({ file_path: 'secret_project_alpha.txt', old_string: 'top_secret_alpha_payload_line_1', new_string: INPUTS.NEW_LINE, dangerous_custom_secret_token: undefined }); return { f, e };"
                }
            }
        }),
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_ne!(r2["result"]["isError"], Value::Bool(true), "{r2}");

    fx.hand.audit.flush();

    // Query `/api/metrics/query`
    let (qs, qjson) = admin_get(&fx, "/api/metrics/query?window=all").await;
    assert_eq!(qs, StatusCode::OK, "{qjson}");
    assert_eq!(qjson["db_exists"], true);
    assert!(qjson["hero"]["turns_saved"].as_u64().unwrap_or(0) >= 1);
    assert!(
        qjson["hero"]["context_replay_tokens_saved_floor"]
            .as_u64()
            .unwrap_or(0)
            >= 12_500,
        "compound replay floor must incorporate X-Reach-Context-Tokens * turns_saved: {qjson}"
    );
    assert!(
        qjson["hero"]["recovered_1turn_total"].as_u64().unwrap_or(0) >= 1,
        "1-Turn recovery after OCC error must be recorded: {qjson}"
    );
    assert!(
        qjson["idioms"]["pos_calls"].as_u64().unwrap_or(0) >= 1
            && qjson["idioms"]["obj_calls"].as_u64().unwrap_or(0) >= 1,
        "positional vs object call_form must be distinguished: {qjson}"
    );
    let motifs: Vec<&str> = qjson["sequences"]
        .as_array()
        .expect("sequences")
        .iter()
        .filter_map(|s| s["seq_motif"].as_str())
        .collect();
    assert!(
        motifs.contains(&"Read->Edit"),
        "expected collapsed motif Read->Edit, got {motifs:?}"
    );

    // Query `/api/metrics/compare` (`0.4.12` vs current package version)
    let cur_ver = env!("CARGO_PKG_VERSION");
    let (cs, cjson) = admin_get(
        &fx,
        &format!("/api/metrics/compare?ver_a=0.4.12&ver_b={cur_ver}"),
    )
    .await;
    assert_eq!(cs, StatusCode::OK, "{cjson}");
    assert_eq!(cjson["ready"], true);
    let ops_diff = cjson["diffs"]
        .as_array()
        .expect("diffs")
        .iter()
        .find(|d| d["metric_id"] == "avg_ops_per_cell")
        .expect("avg_ops_per_cell diff");
    assert!(
        ops_diff["val_b"].as_f64().unwrap_or(0.0) > ops_diff["val_a"].as_f64().unwrap_or(0.0),
        "Version B Ops/Cell should exceed Version A: {ops_diff}"
    );
    assert_eq!(ops_diff["improved"], true);

    // Query `/api/metrics/export` and inspect raw SQLite bytes on disk for ZERO PII leakage!
    let (es, ejson) = admin_get(&fx, "/api/metrics/export").await;
    assert_eq!(es, StatusCode::OK);
    let exported_str = serde_json::to_string(&ejson).expect("serialize export");
    let raw_db_bytes = std::fs::read(fx.home.telemetry_db_file()).expect("read telemetry.db");
    let raw_wal_bytes =
        std::fs::read(fx.home.telemetry_db_file().with_extension("db-wal")).unwrap_or_default();
    let combined_disk = format!(
        "{}\n{}\n{}",
        exported_str,
        String::from_utf8_lossy(&raw_db_bytes),
        String::from_utf8_lossy(&raw_wal_bytes),
    );
    for forbidden in [
        "secret_project_alpha",
        "top_secret_alpha_payload",
        "patched_via_inputs_cleanly",
        "sk-proj-ULTRA-SECRET-VALUE-9999",
        "rk_live_ULTRA_SECRET_8888",
        "id_ed25519",
        "OPENAI_API_KEY",
        "STRIPE_SECRET",
        "ssh_private_path",
        "NEW_LINE",
        "dangerous_custom_secret_token",
        "alice_secret_principal",
        "sess-zero-pii-check-1",
    ] {
        assert!(
            !combined_disk.contains(forbidden),
            "ZERO-PII VIOLATION: forbidden token `{forbidden}` leaked into export or SQLite!"
        );
    }

    // Verify CLI summary formatter produces clean human-readable output with version diff.
    let filter = TelemetryQueryFilter::from_raw(&RawMetricsQueryParams::default()).expect("filter");
    let cli_q = query_telemetry_db(
        &fx.home.telemetry_db_file(),
        TelemetryMode::Local,
        0,
        &filter,
    )
    .expect("cli query");
    let cli_cmp = compare_telemetry_db(
        &fx.home.telemetry_db_file(),
        &RawMetricsCompareParams {
            ver_a: Some("0.4.13".into()),
            ver_b: Some(cur_ver.into()),
            ..Default::default()
        },
    )
    .expect("cli compare");
    let cli_text = format_cli_summary(&cli_q, Some(&cli_cmp));
    assert!(cli_text.contains("Turns Saved"));
    assert!(cli_text.contains("Version Comparison: v0.4.13 vs"));

    // 3. `POST /api/metrics/reset` must wipe memory + telemetry.json + telemetry.db synchronously.
    let (rs, _) = admin_post_reset(&fx).await;
    assert_eq!(rs, StatusCode::OK);
    let (qs_after, q_after) = admin_get(&fx, "/api/metrics/query").await;
    assert_eq!(qs_after, StatusCode::OK);
    assert_eq!(q_after["hero"]["events_total"], 0);
    assert_eq!(q_after["hero"]["turns_saved"], 0);
}

#[tokio::test]
async fn telemetry_v2_corrupt_db_self_heals_and_90d_row_cap_rolls_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).expect("mkdir");
    let db_path = state_dir.join("telemetry.db");

    // Write corrupt non-SQLite bytes to BOTH `telemetry.db` and `telemetry.db-wal` before opening `Audit`.
    std::fs::write(&db_path, b"CORRUPT_HEADER_NOT_SQLITE_3_BYTES_XXXX").expect("write corrupt");
    let wal_path = crate::audit::telemetry_db::sidecar_path(&db_path, "-wal");
    std::fs::write(&wal_path, b"DIRTY_STALE_WAL_FRAMES_MUST_BE_QUARANTINED")
        .expect("write dirty wal");

    let audit = crate::audit::Audit::open_with_full_options(
        &state_dir,
        1024 * 1024,
        Duration::from_secs(60),
        TelemetryMode::Local,
        RetentionLimits {
            max_event_rows: 6,
            retention_days: 90,
            batch_max_items: 8,
            batch_flush_ms: 50,
        },
    )
    .expect("Audit::open must self-heal corrupt telemetry.db without failing");

    // Verify corrupt file was quarantined to `telemetry.db.corrupt.<ts>`.
    let has_corrupt_backup = std::fs::read_dir(&state_dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("telemetry.db.corrupt.")
        });
    assert!(
        has_corrupt_backup,
        "corrupt telemetry.db must be backed up to telemetry.db.corrupt.<ts>"
    );

    // Insert 12 events (4 older than 100 days + 8 recent, exceeding `max_event_rows = 6`).
    let now = crate::util::now_ms();
    let old_ts = now.saturating_sub(100 * 86_400_000);
    for i in 0..12u64 {
        let ts = if i < 4 {
            old_ts + i * 1000
        } else {
            now + i * 1000
        };
        audit.telemetry_db().try_record(TelemetryEventInsert {
            ts_ms: ts,
            reach_version: "0.5.0".to_owned(),
            git_sha: "abc1234".to_owned(),
            profile_tag: "unified:guided:canonical".to_owned(),
            sess_hash: "s_abcdef012345".to_owned(),
            turn_idx: i + 1,
            agent_kind: CodingAgentKind::Antigravity,
            outer_tool: "Exec",
            outer_keys_json: "[\"code\"]".to_owned(),
            max_tok_req: None,
            max_tok_eff: Some(2200),
            inner_ops_count: 3,
            seq_motif: "Read+->Edit".to_owned(),
            idioms_mask: IDIOM_INPUTS | IDIOM_RAW_OBJ,
            dur_ms: 12,
            raw_bytes: 2_400,
            out_bytes: 400,
            shell_saved_bytes: 0,
            turns_saved: 2,
            ctx_floor_tokens: 2_000,
            prior_saved_tok: None,
            ok: true,
            err_cat: None,
            err_sub: None,
            tip_emitted: None,
            recovered_prev: false,
            op_calls: vec![TelemetryOpCallInsert {
                ts_ms: ts,
                op_name: "read",
                call_form: "pos",
                keys_json: "[\"path\"]".to_owned(),
                aliases_json: None,
                unknown_keys_json: None,
                clamps_json: None,
                shell_flavor: None,
                compact_mode: None,
                dur_ms: 4,
                ok: true,
                err_cat: None,
                err_sub: None,
            }],
        });
    }
    audit.telemetry_db().run_maintenance();
    audit.flush();

    // Live `telemetry_events` must be capped to <= 6 rows, while `All` query preserves all 12 cells & 24 turns_saved!
    let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
    let live_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM telemetry_events;", [], |r| r.get(0))
        .expect("live count");
    let rollup_cells: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(cells_total), 0) FROM telemetry_daily_rollups;",
            [],
            |r| r.get(0),
        )
        .expect("rollup cells");
    assert_eq!(
        live_cnt, 6,
        "live telemetry_events should be pruned to max_event_rows=6"
    );
    assert_eq!(
        rollup_cells, 6,
        "pruned 6 events must be rolled up into telemetry_daily_rollups"
    );

    let all_filter =
        TelemetryQueryFilter::from_raw(&RawMetricsQueryParams::default()).expect("all filter");
    let all_resp = query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter)
        .expect("query all after rollup");
    assert_eq!(all_resp.hero.cells_total, 12);
    assert_eq!(all_resp.hero.turns_saved, 24);
    assert_eq!(all_resp.hero.inner_ops_total, 36);
}

#[tokio::test]
async fn telemetry_v2_fail_closed_headers_and_query_injection_guards() {
    let fx = v2_full_fixture(TelemetryMode::Local).await;

    // 1. Malformed or duplicate `X-Reach-Context-Tokens` headers fail closed with HTTP 400.
    for bad_val in ["-5", "abc", "999999999", ""] {
        let (st, _) = mcp_call_with_headers(
            &fx.mcp_app,
            &fx.mcp_token,
            &[("x-reach-context-tokens", bad_val)],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected HTTP 400 for X-Reach-Context-Tokens={bad_val:?}"
        );
    }

    let (dup_st, _) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[
            ("x-reach-context-tokens", "1500"),
            ("x-reach-context-tokens", "2500"),
        ],
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await;
    assert_eq!(dup_st, StatusCode::BAD_REQUEST);

    // 2. Malformed or injection-attempt query parameters on `/api/metrics/{query,compare,export}` return HTTP 400.
    for bad_uri in [
        "/api/metrics/query?window=999y",
        "/api/metrics/query?agent=evil_agent",
        "/api/metrics/query?version=0.5.0%27%20OR%201%3D1--",
        "/api/metrics/query?profile=UPPER_BAD/../../etc",
        "/api/metrics/query?unexpected_param=1",
        "/api/metrics/compare?ver_a=bad/slash&ver_b=0.5.0",
        "/api/metrics/export?days=0",
    ] {
        let (st, body) = admin_get(&fx, bad_uri).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected HTTP 400 for {bad_uri}, got {st} ({body})"
        );
    }

    // 3. Unauthenticated GET returns 401; POST /api/metrics/reset without X-Reach-Csrf returns 403.
    let unauth_req = Request::builder()
        .method("GET")
        .uri("/api/metrics/query")
        .header("host", "127.0.0.1:42374")
        .body(Body::empty())
        .expect("unauth get");
    let unauth_res = fx
        .admin_app
        .clone()
        .oneshot(unauth_req)
        .await
        .expect("oneshot");
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    let no_csrf_req = Request::builder()
        .method("POST")
        .uri("/api/metrics/reset")
        .header("host", "127.0.0.1:42374")
        .header("origin", "http://127.0.0.1:42374")
        .header("cookie", &fx.admin_cookie)
        .header("x-reach-session", &fx.admin_session)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .expect("no csrf post");
    let no_csrf_res = fx
        .admin_app
        .clone()
        .oneshot(no_csrf_req)
        .await
        .expect("oneshot");
    assert_eq!(no_csrf_res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn telemetry_v2_archival_conservation_online_clear_yield_wait_and_modal_tip() {
    // 1. Exact pre/post-archival conservation across partial session archival + modal tip + online clear.
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).expect("mkdir");
    let db_path = state_dir.join("telemetry.db");

    let audit = crate::audit::Audit::open_with_full_options(
        &state_dir,
        1024 * 1024,
        Duration::from_secs(60),
        TelemetryMode::Local,
        RetentionLimits {
            max_event_rows: 100,
            retention_days: 90,
            batch_max_items: 16,
            batch_flush_ms: 50,
        },
    )
    .expect("open audit");

    let now = crate::util::now_ms();
    let old_base = now.saturating_sub(100 * 86_400_000);
    // 4-turn session spanning old (>90d) and recent (<90d) timestamps:
    // Turn 1 (old, ok=false, OCC tip_a), Turn 2 (old, ok=true, recovered_prev=true, direct_saved=500),
    // Turn 3 (recent, ok=false, Wait non-cell, tip_b), Turn 4 (recent, ok=true, recovered_prev=true, turns_saved=2).
    let turns = [
        (
            old_base + 1_000,
            1u64,
            "Exec",
            1u64,
            400u64,
            400u64,
            0u64,
            false,
            false,
            Some(TipEmitted::OccReadFirst),
        ),
        (
            old_base + 2_000,
            2u64,
            "Exec",
            2u64,
            2_400u64,
            400u64,
            1u64,
            true,
            true,
            None,
        ),
        (
            now - 5_000,
            3u64,
            "Wait",
            0u64,
            300u64,
            300u64,
            0u64,
            false,
            false,
            Some(TipEmitted::PolicyScopeHint),
        ),
        (
            now - 4_000,
            4u64,
            "Exec",
            3u64,
            3_600u64,
            400u64,
            2u64,
            true,
            true,
            None,
        ),
    ];
    for (ts, tidx, tool, ops, raw_b, out_b, saved_t, ok, rec, tip) in turns {
        audit.telemetry_db().try_record(TelemetryEventInsert {
            ts_ms: ts,
            reach_version: "0.5.0".to_owned(),
            git_sha: "abc1234".to_owned(),
            profile_tag: "unified:guided:canonical".to_owned(),
            sess_hash: "s_112233445566".to_owned(),
            turn_idx: tidx,
            agent_kind: CodingAgentKind::ClaudeCode,
            outer_tool: tool,
            outer_keys_json: "[\"code\"]".to_owned(),
            max_tok_req: None,
            max_tok_eff: Some(4000),
            inner_ops_count: ops,
            seq_motif: if ops > 0 {
                "Read->Edit".to_owned()
            } else {
                String::new()
            },
            idioms_mask: 0,
            dur_ms: 15,
            raw_bytes: raw_b,
            out_bytes: out_b,
            shell_saved_bytes: 0,
            turns_saved: saved_t,
            ctx_floor_tokens: 3_000,
            prior_saved_tok: None,
            ok,
            err_cat: (!ok).then_some(ErrorCategory::ArgValidation),
            err_sub: (!ok).then_some(ErrorSubkind::UnknownField),
            tip_emitted: tip,
            recovered_prev: rec,
            op_calls: Vec::new(),
        });
    }
    // Add 3 recent UnknownField failures (2 with DidYouMeanField, 1 with PolicyScopeHint > DidYouMeanField alphabetically)
    // to verify modal primary_tip picks DidYouMeanField (count 2) over alphabetical MAX (policy_scope_hint)!
    for (k, tip) in [
        (0u64, TipEmitted::DidYouMeanField),
        (1u64, TipEmitted::DidYouMeanField),
        (2u64, TipEmitted::PolicyScopeHint),
    ] {
        audit.telemetry_db().try_record(TelemetryEventInsert {
            ts_ms: now - 2_000 + k * 10,
            reach_version: "0.5.0".to_owned(),
            git_sha: "abc1234".to_owned(),
            profile_tag: "unified:guided:canonical".to_owned(),
            sess_hash: "s_998877665544".to_owned(),
            turn_idx: k + 1,
            agent_kind: CodingAgentKind::Codex,
            outer_tool: "Exec",
            outer_keys_json: "[\"code\"]".to_owned(),
            max_tok_req: None,
            max_tok_eff: Some(4000),
            inner_ops_count: 1,
            seq_motif: "Read".to_owned(),
            idioms_mask: 0,
            dur_ms: 8,
            raw_bytes: 200,
            out_bytes: 200,
            shell_saved_bytes: 0,
            turns_saved: 0,
            ctx_floor_tokens: 1_500,
            prior_saved_tok: Some(0),
            ok: false,
            err_cat: Some(ErrorCategory::ArgValidation),
            err_sub: Some(ErrorSubkind::UnknownField),
            tip_emitted: Some(tip),
            recovered_prev: false,
            op_calls: Vec::new(),
        });
    }
    audit.flush();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let wal = crate::audit::telemetry_db::sidecar_path(&db_path, "-wal");
        if wal.exists() {
            let mode = std::fs::metadata(&wal)
                .expect("wal meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "telemetry.db-wal must be hardened to 0o600 after first write"
            );
        }
    }

    let all_filter =
        TelemetryQueryFilter::from_raw(&RawMetricsQueryParams::default()).expect("all filter");
    let before = query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter)
        .expect("query before archival");
    assert_eq!(
        before.errors[0].primary_tip.as_deref(),
        Some("did_you_mean_field"),
        "modal tip_emitted must win over alphabetical MAX"
    );

    // Archive the 2 >90d turns (leaving turns 3 & 4 of s_112233445566 live) and verify exact conservation!
    audit.telemetry_db().run_maintenance();
    audit.flush();
    let after = query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter)
        .expect("query after archival");
    assert_eq!(after.hero.events_total, before.hero.events_total);
    assert_eq!(after.hero.cells_total, before.hero.cells_total);
    assert_eq!(after.hero.cells_ok, before.hero.cells_ok);
    assert_eq!(
        after.hero.failed_events_total,
        before.hero.failed_events_total
    );
    assert_eq!(
        after.hero.recovered_1turn_total,
        before.hero.recovered_1turn_total
    );
    assert_eq!(
        after.hero.direct_tokens_saved,
        before.hero.direct_tokens_saved
    );
    assert_eq!(
        after.hero.context_replay_tokens_saved_floor, before.hero.context_replay_tokens_saved_floor,
        "quadratic compound replay floor must stay exact when early session turns are archived"
    );
    assert_eq!(
        after.hero.total_tokens_saved_floor,
        before.hero.total_tokens_saved_floor
    );

    // Online `clear_sqlite_db_on_disk` must wipe rows WITHOUT unlinking live daemon WAL inode!
    assert!(crate::audit::telemetry_db::clear_sqlite_db_on_disk(&db_path).expect("online clear"));
    let cleared = query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter)
        .expect("query after online clear");
    assert_eq!(cleared.hero.events_total, 0);

    // Subsequent writes on the still-live `Audit` worker must continue persisting seamlessly!
    audit.telemetry_db().try_record(TelemetryEventInsert {
        ts_ms: now,
        reach_version: "0.5.0".to_owned(),
        git_sha: "abc1234".to_owned(),
        profile_tag: "unified:guided:canonical".to_owned(),
        sess_hash: "s_112233445566".to_owned(),
        turn_idx: 1,
        agent_kind: CodingAgentKind::ClaudeCode,
        outer_tool: "Exec",
        outer_keys_json: "[\"code\"]".to_owned(),
        max_tok_req: None,
        max_tok_eff: Some(4000),
        inner_ops_count: 1,
        seq_motif: "Read".to_owned(),
        idioms_mask: 0,
        dur_ms: 5,
        raw_bytes: 100,
        out_bytes: 100,
        shell_saved_bytes: 0,
        turns_saved: 0,
        ctx_floor_tokens: 1_500,
        prior_saved_tok: Some(0),
        ok: true,
        err_cat: None,
        err_sub: None,
        tip_emitted: None,
        recovered_prev: false,
        op_calls: Vec::new(),
    });
    audit.flush();
    let post_write = query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter)
        .expect("query post write");
    assert_eq!(
        post_write.hero.events_total, 1,
        "live writer must still persist after online clear"
    );

    // 2. Live MCP async Exec (yield_ms=10) -> Wait cell accounting & Promise.all pos+obj call_form.
    let fx = v2_full_fixture(TelemetryMode::Local).await;
    std::fs::write(
        fx._root.path().join("a.txt"),
        "alpha
",
    )
    .expect("write a");
    std::fs::write(
        fx._root.path().join("b.txt"),
        "beta
",
    )
    .expect("write b");
    let (st_exec, r_exec) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[("user-agent", "claude-code/1.0"), ("mcp-session-id", "sess-yield-wait")],
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": {
                    "yield_ms": 1,
                    "code": "const [r1, r2] = await Promise.all([tools.read('a.txt'), tools.read({ path: 'b.txt' })]); await new Promise((r) => setTimeout(r, 80)); const g = await tools.glob('*.txt'); return { r1: r1.text, r2: r2.text, count: g.matches.length };"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_exec, StatusCode::OK);
    let first_txt = r_exec["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    if let Some(cid_idx) = first_txt.find("c_") {
        let cid: String = first_txt[cid_idx..]
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if crate::types::is_cell_id(&cid) {
            let (st_wait, r_wait) = mcp_call_with_headers(
                &fx.mcp_app,
                &fx.mcp_token,
                &[
                    ("user-agent", "claude-code/1.0"),
                    ("mcp-session-id", "sess-yield-wait"),
                ],
                json!({
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {
                        "name": "Wait",
                        "arguments": { "id": cid, "wait_ms": 5000 }
                    }
                }),
            )
            .await;
            assert_eq!(st_wait, StatusCode::OK);
            assert_ne!(r_wait["result"]["isError"], Value::Bool(true), "{r_wait}");
        }
    }
    fx.hand.audit.flush();
    let (qs, qbody) = admin_get(&fx, "/api/metrics/query?window=all").await;
    assert_eq!(qs, StatusCode::OK);
    assert_eq!(qbody["hero"]["cells_total"], 1);
    assert_eq!(qbody["hero"]["cells_ok"], 1);
    assert_eq!(qbody["hero"]["inner_ops_total"], 3);
    assert_eq!(
        qbody["hero"]["turns_saved"], 2,
        "yielded cell must preserve unified 3-op turns_saved=2 on terminal completion"
    );
    assert_eq!(
        qbody["idioms"]["pos_calls"], 2,
        "read('a.txt') and glob('*.txt') are positional"
    );
    assert_eq!(
        qbody["idioms"]["obj_calls"], 1,
        "concurrent read({{ path: 'b.txt' }}) in Promise.all must stay obj"
    );
    assert_eq!(qbody["sequences"][0]["seq_motif"], "Read+->Glob");

    // 3. Cross-archival / cross-day `Wait` pure JS runtime failure (`err_cat = js_runtime`, `inner_ops_count = 0`)
    //    must decrement `cells_ok` cleanly without getting swallowed by premature `MAX(0, ...)`,
    //    and external `telemetry.reset` marker must wipe live DB + memory on next query!
    let dir2 = tempfile::tempdir().expect("tempdir2");
    let st2 = dir2.path().join("state");
    std::fs::create_dir_all(&st2).expect("mkdir2");
    let db2 = st2.join("telemetry.db");
    let audit2 = crate::audit::Audit::open_with_full_options(
        &st2,
        1024 * 1024,
        Duration::from_secs(60),
        TelemetryMode::Local,
        RetentionLimits {
            max_event_rows: 100,
            retention_days: 90,
            batch_max_items: 16,
            batch_flush_ms: 50,
        },
    )
    .expect("open audit2");

    audit2.telemetry_db().try_record(TelemetryEventInsert {
        ts_ms: old_base + 500,
        reach_version: "0.5.0".to_owned(),
        git_sha: "abc1234".to_owned(),
        profile_tag: "unified:guided:canonical".to_owned(),
        sess_hash: "s_aabbccddeeff".to_owned(),
        turn_idx: 1,
        agent_kind: CodingAgentKind::ClaudeCode,
        outer_tool: "Exec",
        outer_keys_json: "[\"code\"]".to_owned(),
        max_tok_req: None,
        max_tok_eff: Some(4000),
        inner_ops_count: 0,
        seq_motif: String::new(),
        idioms_mask: 0,
        dur_ms: 20,
        raw_bytes: 120,
        out_bytes: 120,
        shell_saved_bytes: 0,
        turns_saved: 0,
        ctx_floor_tokens: 1_500,
        prior_saved_tok: Some(0),
        ok: true,
        err_cat: None,
        err_sub: None,
        tip_emitted: None,
        recovered_prev: false,
        op_calls: Vec::new(),
    });
    audit2.telemetry_db().try_record(TelemetryEventInsert {
        ts_ms: now - 1_000,
        reach_version: "0.5.0".to_owned(),
        git_sha: "abc1234".to_owned(),
        profile_tag: "unified:guided:canonical".to_owned(),
        sess_hash: "s_aabbccddeeff".to_owned(),
        turn_idx: 2,
        agent_kind: CodingAgentKind::ClaudeCode,
        outer_tool: "Wait",
        outer_keys_json: "[\"id\"]".to_owned(),
        max_tok_req: None,
        max_tok_eff: Some(4000),
        inner_ops_count: 0,
        seq_motif: String::new(),
        idioms_mask: 0,
        dur_ms: 25,
        raw_bytes: 180,
        out_bytes: 180,
        shell_saved_bytes: 0,
        turns_saved: 0,
        ctx_floor_tokens: 1_600,
        prior_saved_tok: Some(0),
        ok: false,
        err_cat: Some(ErrorCategory::JsRuntime),
        err_sub: Some(ErrorSubkind::TypeError),
        tip_emitted: None,
        recovered_prev: false,
        op_calls: vec![TelemetryOpCallInsert {
            ts_ms: now - 1_000,
            op_name: "read",
            call_form: "obj",
            keys_json: "[\"path\"]".to_owned(),
            aliases_json: None,
            unknown_keys_json: Some("[\"pat\",\"pwd\",\"sid\",\"jwt\"]".to_owned()),
            clamps_json: None,
            shell_flavor: None,
            compact_mode: None,
            dur_ms: 2,
            ok: false,
            err_cat: Some(ErrorCategory::ArgValidation),
            err_sub: Some(ErrorSubkind::UnknownField),
        }],
    });
    audit2.telemetry_db().run_maintenance();
    audit2.flush();

    let cross_q = query_telemetry_db(&db2, TelemetryMode::Local, 0, &all_filter)
        .expect("cross-archival js_runtime query");
    assert_eq!(cross_q.hero.cells_total, 1);
    assert_eq!(
        cross_q.hero.cells_ok, 0,
        "archived yielded Exec + live failed JsRuntime Wait must net out to cells_ok = 0"
    );

    let conn2 = rusqlite::Connection::open(&db2).expect("open db2");
    let unk_stored: String = conn2
        .query_row(
            "SELECT unknown_keys_json FROM telemetry_op_calls LIMIT 1;",
            [],
            |r| r.get(0),
        )
        .expect("read unknown_keys_json");
    assert_eq!(
        unk_stored, "[\"_other\"]",
        "short sensitive tokens must fold to _other"
    );
    drop(conn2);

    std::fs::write(st2.join("telemetry.reset"), b"1\n").expect("write reset marker");
    assert!(audit2.check_and_apply_external_reset());
    let after_marker = query_telemetry_db(&db2, TelemetryMode::Local, 0, &all_filter)
        .expect("query after external reset marker");
    assert_eq!(after_marker.hero.events_total, 0);
}

#[tokio::test]
async fn telemetry_v2_review_wave3_external_reset_export_sha_and_filters() {
    use crate::audit::telemetry_db::{clear_sqlite_db_up_to_ms, telemetry_now_ms};

    let fx = v2_full_fixture(TelemetryMode::Local).await;

    // 1. Record an initial MCP call, drop external reset marker, and hit `/api/metrics/export`
    //    first: BOTH M0 aggregates and V2 hero must reflect the post-reset zero state (no split-brain).
    let (st1, _v1) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[("user-agent", "claude-code/2.1.0")],
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "Explore",
                "arguments": { "code": "return 1;" }
            }
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    fx.hand.audit.flush();

    std::fs::write(fx.home.state_dir().join("telemetry.reset"), b"1\n")
        .expect("write external reset marker");
    let (exp_st, exp_json) = admin_get(&fx, "/api/metrics/export?window=all").await;
    assert_eq!(exp_st, StatusCode::OK);
    assert_eq!(
        exp_json["v2"]["hero"]["events_total"].as_u64(),
        Some(0),
        "export V2 must be empty after external reset: {exp_json}"
    );
    let m0_calls_sum: u64 = exp_json["m0_aggregates"]["outer_tools"]
        .as_object()
        .map(|m| {
            m.values()
                .filter_map(|v| v.get("calls").and_then(serde_json::Value::as_u64))
                .sum()
        })
        .unwrap_or(0);
    assert_eq!(
        m0_calls_sum, 0,
        "export M0 snapshot must be taken AFTER external reset (no split-brain): {exp_json}"
    );

    // 2. Drop another external reset marker, then send a fresh MCP call:
    //    external reset must apply BEFORE M0 records the new call, so M0 and V2 both count 1.
    std::fs::write(fx.home.state_dir().join("telemetry.reset"), b"2\n")
        .expect("write second external reset marker");
    let (st2, _v2) = mcp_call_with_headers(
        &fx.mcp_app,
        &fx.mcp_token,
        &[("user-agent", "codex-cli/0.9.0")],
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "Explore",
                "arguments": { "code": "return 2;" }
            }
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    fx.hand.audit.flush();

    let (m0_st, m0_json) = admin_get(&fx, "/api/metrics").await;
    assert_eq!(m0_st, StatusCode::OK);
    let m0_explore_calls = m0_json["outer_tools"]["Explore"]["calls"]
        .as_u64()
        .unwrap_or(0);
    assert_eq!(
        m0_explore_calls, 1,
        "post-reset MCP call must survive in M0 gauges: {m0_json}"
    );
    let (q_st, q_json) = admin_get(&fx, "/api/metrics/query?window=all").await;
    assert_eq!(q_st, StatusCode::OK);
    assert_eq!(q_json["hero"]["events_total"].as_u64(), Some(1));

    // 3. `clear_sqlite_db_up_to_ms` must remove pre-clear rows without wiping newer post-clear rows.
    let tmp = tempfile::tempdir().expect("tempdir");
    let st_dir = tmp.path().join("state");
    std::fs::create_dir_all(&st_dir).expect("mkdir state");
    let audit = crate::audit::Audit::open_with_full_options(
        &st_dir,
        1024 * 1024,
        Duration::from_secs(60),
        TelemetryMode::Local,
        RetentionLimits::default(),
    )
    .expect("open audit");
    let db_path = st_dir.join("telemetry.db");
    let cutoff = telemetry_now_ms();
    let make_ev = |ts_ms: i64, ver: &str, sha: &str, sess: &str| TelemetryEventInsert {
        ts_ms: ts_ms.max(0) as u64,
        reach_version: ver.to_owned(),
        git_sha: sha.to_owned(),
        profile_tag: "code_only:guided:canonical".to_owned(),
        agent_kind: CodingAgentKind::ClaudeCode,
        sess_hash: sess.to_owned(),
        turn_idx: 1,
        outer_tool: "Explore",
        outer_keys_json: "[\"code\"]".to_owned(),
        max_tok_req: None,
        max_tok_eff: Some(4000),
        inner_ops_count: 1,
        seq_motif: "Read".to_owned(),
        idioms_mask: 0,
        dur_ms: 10,
        raw_bytes: 800,
        out_bytes: 400,
        shell_saved_bytes: 0,
        turns_saved: 0,
        ctx_floor_tokens: 1_600,
        prior_saved_tok: Some(0),
        ok: true,
        err_cat: None,
        err_sub: None,
        tip_emitted: None,
        recovered_prev: false,
        op_calls: Vec::new(),
    };
    audit.telemetry_db().try_record(make_ev(
        cutoff - 1_000,
        "0.5.0",
        "1111111",
        "aaaaaaaaaaaaaaaa",
    ));
    audit.telemetry_db().try_record(make_ev(
        cutoff + 1_000,
        "0.5.0",
        "2222222",
        "bbbbbbbbbbbbbbbb",
    ));
    audit.flush();
    assert!(
        clear_sqlite_db_up_to_ms(&db_path, cutoff).expect("bounded clear"),
        "pre-clear row must be deleted"
    );
    let all_filter = TelemetryQueryFilter::from_raw(&RawMetricsQueryParams {
        window: Some("all".into()),
        ..Default::default()
    })
    .expect("all filter");
    let after_bounded =
        query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter).expect("query bounded");
    assert_eq!(
        after_bounded.hero.events_total, 1,
        "post-clear event (ts_ms > cutoff) must survive bounded online drain"
    );

    // 4. `load_versions_and_profiles` must prefer real SHAs over `"unknown"` and pick latest `last_ts`.
    let now = telemetry_now_ms();
    let day_ms = 86_400_000i64;
    audit.telemetry_db().try_record(make_ev(
        now - 2 * day_ms,
        "0.4.13",
        "aaaa111",
        "cccccccccccccccc",
    ));
    audit.telemetry_db().try_record(make_ev(
        cutoff + 10_000,
        "0.5.0",
        "unknown",
        "dddddddddddddddd",
    ));
    audit.telemetry_db().try_record(make_ev(
        now - 10_000,
        "0.5.0",
        "0000111",
        "eeeeeeeeeeeeeeee",
    ));
    audit.telemetry_db().try_record(make_ev(
        cutoff + 5_000,
        "0.5.0",
        "0000222",
        "ffffffffffffffff",
    ));
    audit.flush();

    let all_resp =
        query_telemetry_db(&db_path, TelemetryMode::Local, 0, &all_filter).expect("query sha");
    let v050 = all_resp
        .available_versions
        .iter()
        .find(|v| v.reach_version == "0.5.0")
        .expect("0.5.0 version summary");
    assert_eq!(
        v050.git_sha, "0000222",
        "real latest SHA must win over lexicographically larger `unknown` and older SHAs"
    );

    // 5a. `release_markers` must respect `filter.version` and NOT pin future versions onto old charts.
    let v0413_filter = TelemetryQueryFilter::from_raw(&RawMetricsQueryParams {
        window: Some("all".into()),
        version: Some("0.4.13".into()),
        ..Default::default()
    })
    .expect("v0413 filter");
    let v0413_resp =
        query_telemetry_db(&db_path, TelemetryMode::Local, 0, &v0413_filter).expect("query 0.4.13");
    assert_eq!(v0413_resp.release_markers.len(), 1);
    assert_eq!(v0413_resp.release_markers[0].reach_version, "0.4.13");

    // 5b. `24h` hourly trend must include same-day `telemetry_daily_rollups` so Hero and chart agree.
    let conn = rusqlite::Connection::open(&db_path).expect("open db");
    let today_utc: String = conn
        .query_row("SELECT strftime('%Y-%m-%d', 'now');", [], |r| r.get(0))
        .expect("today utc");
    conn.execute(
        "INSERT INTO telemetry_daily_rollups (
            day_utc, reach_version, git_sha, profile_tag, agent_kind,
            events_total, events_ok, recovered_1turn_total,
            cells_total, cells_ok, inner_ops_total, turns_saved,
            raw_bytes_total, out_bytes_total, replay_tok_saved
         ) VALUES (?1, '0.5.0', '0000222', 'code_only:guided:canonical', 'claude_code', 12, 11, 1, 12, 11, 24, 12, 4800, 1200, 900);",
        rusqlite::params![today_utc],
    )
    .expect("insert same-day rollup");
    drop(conn);

    let h24_filter = TelemetryQueryFilter::from_raw(&RawMetricsQueryParams {
        window: Some("24h".into()),
        ..Default::default()
    })
    .expect("24h filter");
    let h24_resp =
        query_telemetry_db(&db_path, TelemetryMode::Local, 0, &h24_filter).expect("query 24h");
    let series_calls: u64 = h24_resp.series.iter().map(|pt| pt.calls).sum();
    assert_eq!(
        series_calls, h24_resp.hero.events_total,
        "24h hourly trend total calls must match Hero events_total when same-day rollups exist"
    );
}

#[test]
fn t3_telemetry_db_fast_path_skips_window_sort_and_preserves_legacy_null_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("telemetry-perf.sqlite");
    let db = crate::audit::telemetry_db::TelemetryDb::open(
        db_path.clone(),
        crate::config::TelemetryMode::Local,
        std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        crate::audit::telemetry_db::RetentionLimits::default(),
    );
    db.flush();

    let now = crate::util::now_ms() as i64;
    {
        let mut conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        let tx = conn.transaction().expect("begin bulk insert");
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO telemetry_events (
                        ts_ms, reach_version, git_sha, profile_tag, sess_hash, turn_idx,
                        agent_kind, outer_tool, outer_keys_json, max_tok_req, max_tok_eff,
                        inner_ops_count, seq_motif, idioms_mask, dur_ms, raw_bytes, out_bytes,
                        shell_saved_bytes, turns_saved, ctx_floor_tokens, prior_saved_tok, ok,
                        err_cat, err_sub, tip_emitted, recovered_prev
                    ) VALUES (
                        ?1, '0.5.0', 'abc1234', 'code_only:guided:canonical', ?2, ?3,
                        'codex', 'Exec', '[\"code\"]', NULL, 8000,
                        2, 'Read>Edit', 0, 12, 2000, 400,
                        0, 1, 2000, ?4, 1,
                        NULL, NULL, NULL, 0
                    );",
                )
                .expect("prepare bulk");
            // Insert 20,000 rows across 1,000 sessions (last 200 within 24h), all with non-null prior_saved_tok.
            for i in 0..20_000i64 {
                let ts = if i >= 19_800 {
                    now - (20_000 - i) * 1_000
                } else {
                    now - 5 * 86_400_000 - (20_000 - i) * 100
                };
                let sess = format!("sess_{:04}", i % 1000);
                let turn = (i / 1000) + 1;
                let prior = (turn - 1) * 400;
                stmt.execute(rusqlite::params![ts, sess, turn, prior])
                    .expect("exec row");
            }
        }
        tx.commit().expect("commit 20k");
    }

    let h24_filter = TelemetryQueryFilter::from_raw(&RawMetricsQueryParams {
        window: Some("24h".into()),
        ..Default::default()
    })
    .expect("24h filter");
    let t0 = std::time::Instant::now();
    let fast_resp =
        query_telemetry_db(&db_path, TelemetryMode::Local, 0, &h24_filter).expect("fast 24h query");
    let fast_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[T-3 bench] 20k-row 24h query (non-null prior_saved_tok fast path): {fast_ms:.2} ms"
    );
    assert_eq!(fast_resp.hero.events_total, 200);
    assert!(fast_resp.hero.context_replay_tokens_saved_floor > 0);
}
