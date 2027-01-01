use super::*;
use crate::http::{HostDeadlineOverride, HostDeadlinePolicy};
use std::time::{Duration, Instant};

fn fixture_with_host_deadline(rate: u32, deadline: Option<HostDeadlinePolicy>) -> Fixture {
    let mut f = fixture(rate);
    f.app = f.app.layer(axum::Extension(HostDeadlineOverride(deadline)));
    f
}

async fn init_client(f: &Fixture, token: &str, name: &str, title: Option<&str>) -> Value {
    let mut client_info = json!({ "name": name, "version": "1.0.0" });
    if let Some(t) = title {
        client_info["title"] = json!(t);
    }
    let (status, body, _) = rpc(
        f,
        Some(token),
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": client_info
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn rpc_with_surface(
    f: &Fixture,
    token: &str,
    surface: &str,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"))
        .header("X-Reach-Surface", surface);
    let response = f
        .app
        .clone()
        .oneshot(
            req.body(Body::from(
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn antigravity_host_deadline_yields_without_killing_cell_and_preserves_all_output() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "antigravity", None).await;

    let started = Instant::now();
    let exec_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"text("before-yield"); await sleep(1100); text("after-yield"); text("done-all");"#,
            "yield_ms": 240000
        }),
    )
    .await;
    let exec_elapsed = started.elapsed();
    let exec_txt = result_text(&exec_resp);
    assert!(
        exec_elapsed < Duration::from_millis(950),
        "expected Antigravity Exec to yield before 950ms, took {exec_elapsed:?}: {exec_txt}"
    );
    assert!(exec_txt.contains("NOT FINISHED"), "{exec_txt}");
    assert!(exec_txt.contains("before-yield"), "{exec_txt}");
    let cell_id = yielded_cell_id(&exec_resp);
    assert!(exec_txt.contains(&cell_id), "{exec_txt}");

    let wait1 = tool(
        &f,
        &f.a,
        "Wait",
        json!({ "id": cell_id, "wait_ms": 240000 }),
    )
    .await;
    let wait1_txt = result_text(&wait1);
    assert!(wait1_txt.contains("NOT FINISHED"), "{wait1_txt}");

    let mut final_txt = String::new();
    for _ in 0..10 {
        let w = tool(
            &f,
            &f.a,
            "Wait",
            json!({ "id": cell_id, "wait_ms": 240000 }),
        )
        .await;
        let t = result_text(&w);
        if t.contains("Script succeeded") {
            final_txt = t.to_string();
            break;
        }
    }
    assert!(
        final_txt.contains("after-yield") && final_txt.contains("done-all"),
        "{final_txt}"
    );
}

#[tokio::test]
async fn explore_host_deadline_clamps_and_yields_without_killing_cell() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "antigravity", None).await;

    let started = Instant::now();
    let resp = tool(
        &f,
        &f.a,
        "Explore",
        json!({
            "code": r#"text("explore-before"); await sleep(900); text("explore-after");"#,
            "yield_ms": 240000
        }),
    )
    .await;
    let elapsed = started.elapsed();
    let txt = result_text(&resp);
    assert!(
        elapsed < Duration::from_millis(850),
        "expected Antigravity Explore to yield before 850ms, took {elapsed:?}: {txt}"
    );
    assert!(txt.contains("NOT FINISHED"), "{txt}");
    assert!(txt.contains("explore-before"), "{txt}");
    let cell_id = yielded_cell_id(&resp);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;
}

#[tokio::test]
async fn wait_proc_none_stays_instant_poll_and_long_wait_clamps_with_notice() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "antigravity", None).await;

    // Warm the V8 worker before opening the process under a tight 300ms host-deadline budget.
    let _ = tool(&f, &f.a, "Exec", json!({ "code": "return 'warm';" })).await;

    #[cfg(windows)]
    let open_code = r#"const p = await tools.proc_open({ command: "echo proc-start & ping -n 30 127.0.0.1 >nul", shell: "cmd", pty: false }); await tools.proc_read({ id: p.id, wait_for: "proc-start", wait_ms: 200 }); text(JSON.stringify({ id: p.id }));"#;
    #[cfg(not(windows))]
    let open_code = r#"const p = await tools.proc_open({ command: "echo proc-start; sleep 30", pty: false }); await tools.proc_read({ id: p.id, wait_for: "proc-start", wait_ms: 200 }); text(JSON.stringify({ id: p.id }));"#;

    let mut open = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": open_code,
            "yield_ms": 5000
        }),
    )
    .await;
    let mut open_txt = result_text(&open);
    if open_txt.contains("NOT FINISHED") {
        let cid = yielded_cell_id(&open);
        for _ in 0..5 {
            open = tool(&f, &f.a, "Wait", json!({ "id": cid, "wait_ms": 5000 })).await;
            open_txt = result_text(&open);
            if !open_txt.contains("NOT FINISHED") {
                break;
            }
        }
    }
    let proc_id = open_txt
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|tok| tok.starts_with("p_") && tok.len() >= 6)
        .unwrap_or_else(|| panic!("proc id in Exec output: {open_txt}"))
        .to_owned();

    // `wait_ms: None` must stay an instant poll instead of blocking until the host deadline.
    let instant_start = Instant::now();
    let instant = tool(&f, &f.a, "Wait", json!({ "id": proc_id })).await;
    let instant_elapsed = instant_start.elapsed();
    let instant_txt = result_text(&instant);
    assert!(
        instant_elapsed < Duration::from_millis(220),
        "expected Wait(proc, None) instant poll, took {instant_elapsed:?}: {instant_txt}"
    );
    assert!(!instant_txt.contains("NOT FINISHED"), "{instant_txt}");

    // `wait_ms: Some(10_000)` must clamp before the host deadline and append a pause notice.
    let long_start = Instant::now();
    let long = tool(&f, &f.a, "Wait", json!({ "id": proc_id, "wait_ms": 10000 })).await;
    let long_elapsed = long_start.elapsed();
    let long_txt = result_text(&long);
    assert!(
        long_elapsed < Duration::from_millis(950),
        "expected Wait(proc, 10000) to clamp before 950ms, took {long_elapsed:?}: {long_txt}"
    );
    assert!(
        long_txt.contains("NOT FINISHED") && long_txt.contains(&proc_id),
        "{long_txt}"
    );

    let _ = tool(&f, &f.a, "Cancel", json!({ "id": proc_id })).await;
}

#[tokio::test]
async fn antigravity_title_fallback_triggers_host_deadline() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "generic-mcp-host", Some("Antigravity")).await;
    let resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": r#"await sleep(900); return "late";"#, "yield_ms": 10000 }),
    )
    .await;
    let txt = result_text(&resp);
    assert!(txt.contains("NOT FINISHED"), "{txt}");
    let cell_id = yielded_cell_id(&resp);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;
}

#[tokio::test]
async fn stateless_antigravity_title_fallback_with_claude_code_name() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    // `client_default_max_output_tokens("claude-code", Some("Antigravity"))` is Some(6_000),
    // not Some(2_200), so stateless detection must rely on CLIENT_ANTIGRAVITY_CACHE.
    init_client(&f, &f.a, "claude-code", Some("Antigravity")).await;
    let resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": r#"await sleep(900); return "late-stateless";"#, "yield_ms": 10000 }),
    )
    .await;
    let txt = result_text(&resp);
    assert!(txt.contains("NOT FINISHED"), "{txt}");
    let cell_id = yielded_cell_id(&resp);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;
}

#[tokio::test]
async fn non_antigravity_client_not_clamped_by_host_deadline() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "claude-code", None).await;
    let resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": r#"await sleep(500); return "unclamped-ok";"#, "yield_ms": 5000 }),
    )
    .await;
    let txt = result_text(&resp);
    assert!(
        txt.contains("Script succeeded") && txt.contains("unclamped-ok"),
        "{txt}"
    );
    assert!(!txt.contains("NOT FINISHED"), "{txt}");
}

#[tokio::test]
async fn same_principal_twin_cell_notice_and_cross_principal_isolation() {
    let f = fixture(240);
    let code = r#"await sleep(1200); return "twin-test";"#;
    let first_a = tool(&f, &f.a, "Exec", json!({ "code": code, "yield_ms": 100 })).await;
    let cell_a1 = yielded_cell_id(&first_a);
    let second_a = tool(&f, &f.a, "Exec", json!({ "code": code, "yield_ms": 100 })).await;
    let cell_a2 = yielded_cell_id(&second_a);
    let txt_a2 = result_text(&second_a);
    assert!(
        txt_a2.contains("an identical cell is already running as") && txt_a2.contains(&cell_a1),
        "{txt_a2}"
    );

    let first_b = tool(&f, &f.b, "Exec", json!({ "code": code, "yield_ms": 100 })).await;
    let cell_b1 = yielded_cell_id(&first_b);
    let txt_b1 = result_text(&first_b);
    assert!(
        !txt_b1.contains(&cell_a1)
            && !txt_b1.contains(&cell_a2)
            && !txt_b1.contains("identical cell is already running"),
        "{txt_b1}"
    );

    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_a1 })).await;
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_a2 })).await;
    let _ = tool(&f, &f.b, "Cancel", json!({ "id": cell_b1 })).await;
}

#[tokio::test]
async fn same_principal_twin_cell_does_not_collide_when_inputs_differ() {
    let f = fixture(240);
    let code = r#"await sleep(1200); return inputs.item;"#;
    let first = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": code, "inputs": [{ "key": "item", "value": "alpha" }], "yield_ms": 100 }),
    )
    .await;
    let cell_1 = yielded_cell_id(&first);

    let diff_inputs = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": code, "inputs": [{ "key": "item", "value": "beta" }], "yield_ms": 100 }),
    )
    .await;
    let cell_2 = yielded_cell_id(&diff_inputs);
    let diff_txt = result_text(&diff_inputs);
    assert!(
        !diff_txt.contains("identical cell is already running"),
        "{diff_txt}"
    );

    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_1 })).await;
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_2 })).await;
}

#[tokio::test]
async fn tools_list_exposes_always_load_meta_and_zero_defs_over_http() {
    let f = fixture(240);
    for surface in ["split", "unified"] {
        let (status, body) = rpc_with_surface(&f, &f.a, surface, "tools/list", json!({})).await;
        assert_eq!(status, StatusCode::OK, "surface {surface}: {body}");
        let tools = body["result"]["tools"]
            .as_array()
            .expect("result.tools array");
        assert!(!tools.is_empty(), "surface {surface}");
        for t in tools {
            let name = t["name"].as_str().unwrap_or("<unknown>");
            assert_eq!(
                t["_meta"]["anthropic/alwaysLoad"],
                json!(true),
                "surface {surface} tool {name}: {t}"
            );
            let schema_str = t["inputSchema"].to_string();
            assert!(
                !schema_str.contains("\"$defs\""),
                "surface {surface} tool {name}: {schema_str}"
            );
            assert!(
                !schema_str.contains("\"uint"),
                "surface {surface} tool {name}: {schema_str}"
            );
        }
    }
}

#[tokio::test]
async fn early_yield_control_and_fast_wait_for_do_not_emit_false_host_deadline_notice() {
    let policy = HostDeadlinePolicy {
        limit_ms: 8_000,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(240, Some(policy));
    init_client(&f, &f.a, "antigravity", None).await;

    // Explicit `yield_control()` early in Exec must not falsely claim host-deadline pause.
    let early = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"text("step1"); yield_control(); await sleep(2000); text("step2");"#,
            "yield_ms": 240000
        }),
    )
    .await;
    let early_txt = result_text(&early);
    assert!(early_txt.contains("step1"), "{early_txt}");
    assert!(
        !early_txt.contains("NOT FINISHED"),
        "early yield_control() falsely reported host deadline: {early_txt}"
    );
    let cell_id = yielded_cell_id(&early);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;

    // Fast `Wait({ id: p_*, wait_for, wait_ms })` match on an active proc must not emit NOT FINISHED.
    #[cfg(windows)]
    let open_code = r#"const p = await tools.proc_open({ command: "echo READY_NOW & ping -n 30 127.0.0.1 >nul", shell: "cmd", pty: false }); text(JSON.stringify({ id: p.id }));"#;
    #[cfg(not(windows))]
    let open_code = r#"const p = await tools.proc_open({ command: "echo READY_NOW; sleep 30", pty: false }); text(JSON.stringify({ id: p.id }));"#;
    let open = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": open_code, "yield_ms": 5000 }),
    )
    .await;
    let open_txt = result_text(&open);
    let proc_id = open_txt
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|tok| tok.starts_with("p_") && tok.len() >= 6)
        .unwrap_or_else(|| panic!("proc id in Exec output: {open_txt}"))
        .to_owned();
    let matched = tool(
        &f,
        &f.a,
        "Wait",
        json!({ "id": proc_id, "wait_ms": 240000, "wait_for": "READY_NOW" }),
    )
    .await;
    let matched_txt = result_text(&matched);
    assert!(matched_txt.contains("READY_NOW"), "{matched_txt}");
    assert!(
        !matched_txt.contains("NOT FINISHED"),
        "fast wait_for match falsely reported host deadline: {matched_txt}"
    );
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": proc_id })).await;
}

#[tokio::test]
async fn antigravity_profile_survives_256_credential_churn_via_lru_eviction() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let f = fixture_with_host_deadline(5_000, Some(policy));

    // 1. Initialize first client as Antigravity (stateless HTTP mode).
    init_client(&f, &f.a, "antigravity", None).await;
    // Touch it once via a quick call so it has recent activity before 255 churns, OR let's
    // issue and initialize 256 brand-new credentials while keeping `f.a` active so `f.a` is
    // strictly newer than the oldest churned credential and never wiped by a map.clear()!
    let mut churn_tokens = Vec::with_capacity(256);
    {
        let mut store = Store::load(&f.auth).unwrap();
        for idx in 0..256 {
            let (_, tok) = store
                .issue(
                    &format!("churn-{idx}"),
                    "ChurnClient",
                    vec!["*".into()],
                    Some(600),
                )
                .unwrap();
            churn_tokens.push(tok);
        }
        store.save(&f.auth).unwrap();
    }

    // Initialize 128 new non-Antigravity credentials.
    for tok in &churn_tokens[..128] {
        init_client(&f, tok, "generic-mcp-client", None).await;
    }

    // Active Antigravity client makes a quick tool call mid-way, refreshing its LRU position.
    let ping = tool(&f, &f.a, "Exec", json!({ "code": "return 'alive';" })).await;
    assert!(result_text(&ping).contains("alive"));

    // Initialize the remaining 128 new credentials (total 257 distinct credentials seen > 256 cap).
    // Under the old `map.clear()` bug, inserting the 257th credential wiped ALL 256 entries,
    // destroying `f.a`'s Antigravity profile! With `BoundedClientProfiles` LRU, only the oldest
    // untouched `churn-0` is evicted while `f.a` retains both its 2,200 token cap and deadline clamp.
    for tok in &churn_tokens[128..] {
        init_client(&f, tok, "generic-mcp-client", None).await;
    }

    // Verify `f.a` STILL enforces the Antigravity host-deadline yield clamp!
    let started = Instant::now();
    let clamped = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"text("still-agy"); await sleep(950); text("after");"#,
            "yield_ms": 240000
        }),
    )
    .await;
    let elapsed = started.elapsed();
    let clamped_txt = result_text(&clamped);
    assert!(
        elapsed < Duration::from_millis(900),
        "Antigravity deadline clamp lost after 256 credential churn! elapsed={elapsed:?}, out={clamped_txt}"
    );
    assert!(clamped_txt.contains("NOT FINISHED"), "{clamped_txt}");
    let cell_id = yielded_cell_id(&clamped);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;

    // Verify `f.a` ALSO still enforces the 2,200 Antigravity default output token cap (vs 10,000 default):
    // generating ~24 KB of dense non-repeating text spills/truncates much tighter at 2,200 tokens (~8.8 KB)
    // than at 10,000 tokens (~40 KB).
    let big = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                let s = "";
                for (let i = 0; i < 600; i++) {
                    s += `line_${i}_antigravity_budget_verification_payload_0123456789\n`;
                }
                text(s);
            "#
        }),
    )
    .await;
    let big_txt = result_text(&big);
    assert!(
        big_txt.len() < 12_000,
        "expected Antigravity 2,200-token cap (<12 KB wire text), got {} bytes",
        big_txt.len()
    );
}

#[tokio::test]
async fn antigravity_profile_survives_server_restart_without_reinitialize() {
    let policy = HostDeadlinePolicy {
        limit_ms: 400,
        reserve_ms: 100,
    };
    let mut f = fixture_with_host_deadline(240, Some(policy));

    // 1. Initialize client `f.a` as Antigravity (stateless HTTP mode).
    init_client(&f, &f.a, "antigravity", None).await;
    let home = crate::ReachHome::new(f.root.path().join(".reach_home"));
    let profiles_file = home.state_dir().join("client-profiles.json");
    assert!(
        profiles_file.exists(),
        "expected client-profiles.json to be persisted after initialize"
    );

    // 2. Simulate full server restart/upgrade: construct a brand-new `Hand` + `http::router`
    // pointing at the exact same `REACH_HOME` and drop the old router. Do NOT call `initialize`.
    let mut config = Config::for_home(&home, f.root.path().to_path_buf());
    config.listen = "127.0.0.1:1".parse().unwrap();
    config.admin_listen = None;
    config.advanced.requests_per_minute = 240;
    let new_hand = Hand::open(config).unwrap();
    f.app = crate::http::router(new_hand, CancellationToken::new())
        .layer(axum::Extension(HostDeadlineOverride(Some(policy))));

    // 3. Verify `f.a` STILL enforces the Antigravity host-deadline yield clamp after restart!
    let started = Instant::now();
    let clamped = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"text("after-restart"); await sleep(950); text("late");"#,
            "yield_ms": 240000
        }),
    )
    .await;
    let elapsed = started.elapsed();
    let clamped_txt = result_text(&clamped);
    assert!(
        elapsed < Duration::from_millis(900),
        "Antigravity deadline clamp lost after server restart! elapsed={elapsed:?}, out={clamped_txt}"
    );
    assert!(clamped_txt.contains("NOT FINISHED"), "{clamped_txt}");
    let cell_id = yielded_cell_id(&clamped);
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": cell_id })).await;

    // 4. Verify `f.a` ALSO still enforces the 2,200-token / 9,200 B Antigravity wire cap!
    let big = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                let s = "";
                for (let i = 0; i < 600; i++) {
                    s += `D:\\pv-studio\\axium_crisis\\output\\frame_${String(i).padStart(5, "0")}.png\n`;
                }
                text(s);
            "#
        }),
    )
    .await;
    let big_txt = result_text(&big);
    let body_after_header = big_txt
        .split_once("\nOutput:\n")
        .map_or(big_txt, |(_, body)| body.trim_end_matches('\n'));
    assert!(
        body_after_header.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
        "expected <= 8,800 raw body bytes after restart, got {}",
        body_after_header.len()
    );
    assert!(
        crate::code_mode::output::json_escaped_len(body_after_header)
            <= crate::code_mode::output::ANTIGRAVITY_MAX_WIRE_BYTES,
        "expected <= 9,200 JSON-escaped body wire bytes after restart, got {}",
        crate::code_mode::output::json_escaped_len(body_after_header)
    );
    assert!(
        big_txt.len() < 10_240,
        "expected full envelope under 10 KiB CLI truncation cliff, got {} bytes",
        big_txt.len()
    );
}

#[tokio::test]
async fn antigravity_wait_proc_respects_wire_cap_without_explicit_max_output_tokens() {
    let f = fixture(240);
    init_client(&f, &f.a, "antigravity", None).await;

    // Spawn a piped process that emits >16 KB of Windows-path-heavy progress lines (like Blender
    // `Saved: D:\...\frame_NNNNN.png`), then wait via outer `Wait` WITHOUT `max_output_tokens`.
    #[cfg(windows)]
    let open_code = r#"
        const p = await tools.proc_open({
            argv: [
                "cmd.exe",
                "/c",
                "for /L %i in (1,1,240) do @echo 00:01.000 render ^| Saved: 'D:\\pv-studio\\axium_crisis\\output\\v3_work\\t02_v3_polish\\frames_960x540_15fps\\frame_000%i.png'"
            ],
            pty: false
        });
        return p.id;
    "#;
    #[cfg(not(windows))]
    let open_code = r#"
        const p = await tools.proc_open({
            argv: [
                "sh",
                "-c",
                "i=1; while [ $i -le 240 ]; do printf '00:01.000 render | Saved: D:\\\\pv-studio\\\\axium_crisis\\\\output\\\\v3_work\\\\t02_v3_polish\\\\frames_960x540_15fps\\\\frame_%05d.png\\n' $i; i=$((i+1)); done"
            ],
            pty: false
        });
        return p.id;
    "#;

    let opened = tool(&f, &f.a, "Exec", json!({ "code": open_code })).await;
    let proc_id = result_text(&opened)
        .lines()
        .find_map(|l| {
            let trimmed = l.trim().trim_matches('"');
            trimmed.starts_with("p_").then(|| trimmed.to_owned())
        })
        .unwrap_or_else(|| panic!("expected proc_id, got: {}", result_text(&opened)));

    // Wait WITHOUT explicit `max_output_tokens`: Antigravity 2,200-token / 9,200 B cap MUST hold.
    let waited = tool(&f, &f.a, "Wait", json!({ "id": proc_id, "wait_ms": 5000 })).await;
    let wait_txt = result_text(&waited);
    assert!(
        wait_txt.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
        "Wait(p_*) exceeded Antigravity 8,800 B raw cap: {} bytes",
        wait_txt.len()
    );
    assert!(
        crate::code_mode::output::json_escaped_len(wait_txt)
            <= crate::code_mode::output::ANTIGRAVITY_MAX_WIRE_BYTES,
        "Wait(p_*) exceeded Antigravity 9,200 B wire cap: {} bytes",
        crate::code_mode::output::json_escaped_len(wait_txt)
    );
    assert!(
        wait_txt.contains(&proc_id),
        "missing proc header: {wait_txt}"
    );
    let _ = tool(&f, &f.a, "Cancel", json!({ "id": proc_id })).await;
}

#[tokio::test]
async fn coding_agent_differentiated_truncation_clamps_llm_max_output_tokens_and_respects_header() {
    let f = fixture(240);
    let (tok_codex, tok_claude) = {
        let mut store = Store::load(&f.auth).unwrap();
        let (_, codex) = store
            .issue("codex-user", "Codex", vec!["*".into()], Some(600))
            .unwrap();
        let (_, claude) = store
            .issue("claude-user", "Claude", vec!["*".into()], Some(600))
            .unwrap();
        store.save(&f.auth).unwrap();
        (codex, claude)
    };

    // Initialize three distinct coding agents: Antigravity, Codex, Claude Code.
    init_client(&f, &f.a, "antigravity", None).await;
    init_client(&f, &tok_codex, "openai-codex", None).await;
    init_client(&f, &tok_claude, "claude-code", None).await;

    let big_code = r#"
        let s = "";
        for (let i = 0; i < 900; i++) {
            s += `row_${i}_payload_abcdefghijklmnopqrstuvwxyz0123456789\n`;
        }
        return s;
    "#;

    // 1. Antigravity LLM requesting 30,000 tokens is hard-clamped to 2,200 (<= 9,200 B wire cap).
    let agy_resp = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": big_code, "max_output_tokens": 30_000 }),
    )
    .await;
    let agy_txt = result_text(&agy_resp);
    assert!(
        agy_txt.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES + 256,
        "Antigravity per-call max_output_tokens=30000 must clamp to conservative envelope: {} B",
        agy_txt.len()
    );
    assert!(
        agy_txt.contains("load(\"_out_"),
        "Antigravity clamped output must spill cleanly to _out_N: {agy_txt}"
    );

    // 2. Codex LLM requesting 25,000 tokens is also hard-clamped to 2,200 (<= 9,200 B wire cap).
    let codex_resp = tool(
        &f,
        &tok_codex,
        "Exec",
        json!({ "code": big_code, "max_output_tokens": 25_000 }),
    )
    .await;
    let codex_txt = result_text(&codex_resp);
    assert!(
        codex_txt.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES + 256,
        "Codex per-call max_output_tokens=25000 must clamp to 2,200 tokens: {} B",
        codex_txt.len()
    );

    // 3. Claude Code defaults to 6,000 tokens (~24 KiB) and clamps LLM 40,000 -> 10,000 (~40 KiB),
    //    returning significantly more inline content than Antigravity/Codex while staying bounded.
    let claude_default = tool(&f, &tok_claude, "Exec", json!({ "code": big_code })).await;
    let claude_default_txt = result_text(&claude_default);
    assert!(
        claude_default_txt.len() > 16_000 && claude_default_txt.len() <= 24_500,
        "Claude Code default should budget ~24 KiB, got {} B",
        claude_default_txt.len()
    );
    let claude_clamped = tool(
        &f,
        &tok_claude,
        "Exec",
        json!({ "code": big_code, "max_output_tokens": 40_000 }),
    )
    .await;
    let claude_clamped_txt = result_text(&claude_clamped);
    assert!(
        claude_clamped_txt.len() > 30_000 && claude_clamped_txt.len() <= 40_600,
        "Claude Code explicit 40k should clamp to 10k (~40 KiB), got {} B",
        claude_clamped_txt.len()
    );

    // 4. Operator HTTP header override (`X-Reach-Max-Output-Tokens: 12000`) overrides Antigravity auto-cap.
    let body = json!({
        "jsonrpc": "2.0",
        "id": 999,
        "method": "tools/call",
        "params": {
            "name": "Exec",
            "arguments": { "code": big_code }
        }
    });
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1:1")
        .header("authorization", format!("Bearer {}", f.a))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("x-reach-max-output-tokens", "12000")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&raw).unwrap();
    let header_txt = result_text(&parsed);
    assert!(
        header_txt.len() > 20_000,
        "explicit X-Reach-Max-Output-Tokens header must override auto agent cap, got {} B",
        header_txt.len()
    );

    // 5. Monotonicity with `X-Reach-Max-Output-Tokens`:
    //    (a) Tighter header (`1500`) + LLM `max_output_tokens: 30000` still clamps to Antigravity's 2,200 cap.
    //    (b) Raised header (`12000`) + LLM `max_output_tokens: 40000` clamps monotonically to 12,000 (~48 KiB), not 40,000.
    let call_with_header = |hdr: &'static str, explicit_tok: usize| {
        let app = f.app.clone();
        let token = f.a.clone();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1000 + explicit_tok,
            "method": "tools/call",
            "params": {
                "name": "Exec",
                "arguments": { "code": big_code, "max_output_tokens": explicit_tok }
            }
        });
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:1")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("x-reach-max-output-tokens", hdr)
                .body(Body::from(body.to_string()))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let raw = axum::body::to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let parsed: Value = serde_json::from_slice(&raw).unwrap();
            result_text(&parsed).to_owned()
        }
    };

    let tight_hdr_txt = call_with_header("1500", 30_000).await;
    assert!(
        tight_hdr_txt.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES + 256,
        "tighter header 1500 + LLM 30000 must still clamp at Antigravity ceiling, got {} B",
        tight_hdr_txt.len()
    );

    let big_code_60k = r#"
        let s = "";
        for (let i = 0; i < 2000; i++) {
            s += `row_${i}_payload_abcdefghijklmnopqrstuvwxyz0123456789_0123456789\n`;
        }
        return s;
    "#;
    let raised_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1:1")
        .header("authorization", format!("Bearer {}", f.a))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("x-reach-max-output-tokens", "12000")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1002,
                "method": "tools/call",
                "params": {
                    "name": "Exec",
                    "arguments": { "code": big_code_60k, "max_output_tokens": 40_000 }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let raised_res = f.app.clone().oneshot(raised_req).await.unwrap();
    assert_eq!(raised_res.status(), StatusCode::OK);
    let raised_raw = axum::body::to_bytes(raised_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let raised_parsed: Value = serde_json::from_slice(&raised_raw).unwrap();
    let raised_txt = result_text(&raised_parsed);
    assert!(
        raised_txt.len() > 30_000 && raised_txt.len() <= 49_000,
        "raised header 12000 + LLM 40000 must clamp monotonically to ~48 KiB (12000 tok), got {} B",
        raised_txt.len()
    );
}

#[tokio::test]
async fn tools_list_annotates_host_max_output_tokens_and_outer_aliases_work_symmetrically() {
    let f = fixture(240);
    let (tok_claude, tok_generic) = {
        let mut store = Store::load(&f.auth).unwrap();
        let (_, claude) = store
            .issue("list-claude", "Claude", vec!["*".into()], Some(600))
            .unwrap();
        let (_, generic) = store
            .issue("list-generic", "Generic", vec!["*".into()], Some(600))
            .unwrap();
        store.save(&f.auth).unwrap();
        (claude, generic)
    };

    init_client(&f, &f.a, "antigravity", None).await;
    init_client(&f, &tok_claude, "claude-code", None).await;
    init_client(&f, &tok_generic, "custom-runner", None).await;

    let max_tok_desc = |tools_resp: &Value, tool_name: &str| -> String {
        tools_resp["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|t| t["name"] == tool_name)
            .unwrap_or_else(|| panic!("missing tool {tool_name}: {tools_resp}"))["inputSchema"]
            ["properties"]["max_output_tokens"]["description"]
            .as_str()
            .expect("max_output_tokens description")
            .to_owned()
    };

    let (st_agy, list_agy, _) = rpc(&f, Some(&f.a), "tools/list", json!({})).await;
    assert_eq!(st_agy, StatusCode::OK);
    assert_eq!(
        max_tok_desc(&list_agy, "Exec"),
        "Max tokens (default 2200; >2200 clamped)."
    );
    assert_eq!(
        max_tok_desc(&list_agy, "Wait"),
        "Max tokens (default 2200; >2200 clamped)."
    );

    let (st_cc, list_cc, _) = rpc(&f, Some(&tok_claude), "tools/list", json!({})).await;
    assert_eq!(st_cc, StatusCode::OK);
    assert_eq!(
        max_tok_desc(&list_cc, "Exec"),
        "Max tokens (default 6000; >10000 clamped)."
    );

    let (st_gen, list_gen, _) = rpc(&f, Some(&tok_generic), "tools/list", json!({})).await;
    assert_eq!(st_gen, StatusCode::OK);
    assert_eq!(
        max_tok_desc(&list_gen, "Exec"),
        "Max tokens (default 10000; >host cap clamped)."
    );

    // Outer symmetric aliases: Exec.timeout_s, Wait.timeout_ms/proc_id, Cancel.cell_id/proc_id.
    let exec_ts = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": "return 'ok_timeout_s';", "timeout_s": 5 }),
    )
    .await;
    assert!(result_text(&exec_ts).contains("ok_timeout_s"), "{exec_ts}");

    // Exec timeout_s=0 or conflict with yield_ms must fail cleanly with InvalidArguments.
    let exec_conflict = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": "return 1;", "yield_ms": 1000, "timeout_s": 5 }),
    )
    .await;
    assert_eq!(exec_conflict["result"]["isError"], true, "{exec_conflict}");

    // Yield a cell and cancel it via `cell_id` alias on `Cancel` (plus check Wait with `timeout_ms`).
    let yielded = tool(
        &f,
        &f.a,
        "Exec",
        json!({ "code": "await sleep(5000); return 'late';", "yield_ms": 200 }),
    )
    .await;
    let cell_id = yielded_cell_id(&yielded);
    let wait_alias = tool(
        &f,
        &f.a,
        "Wait",
        json!({ "cell_id": cell_id, "timeout_ms": 100 }),
    )
    .await;
    assert!(
        result_text(&wait_alias).contains(&cell_id),
        "Wait with cell_id + timeout_ms failed: {wait_alias}"
    );
    let cancel_alias = tool(&f, &f.a, "Cancel", json!({ "cell_id": cell_id })).await;
    assert_ne!(
        cancel_alias["result"]["isError"], true,
        "Cancel with cell_id alias must succeed: {cancel_alias}"
    );
    let cancel_dup = tool(
        &f,
        &f.a,
        "Cancel",
        json!({ "id": cell_id, "cell_id": cell_id }),
    )
    .await;
    assert_eq!(cancel_dup["result"]["isError"], true, "{cancel_dup}");

    // Shared-credential stateless fallback: after `tok_generic` initialized as `custom-runner`
    // (Generic), a stateless request carrying `User-Agent: codex/0.9.1` must NOT be clobbered
    // by the cached Generic entry on either `tools/list` or `tools/call`.
    let ua_list_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1:1")
        .header("authorization", format!("Bearer {tok_generic}"))
        .header("user-agent", "codex/0.9.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":77,"method":"tools/list","params":{}}).to_string(),
        ))
        .unwrap();
    let ua_list_res = f.app.clone().oneshot(ua_list_req).await.unwrap();
    assert_eq!(ua_list_res.status(), StatusCode::OK);
    let ua_list_raw = axum::body::to_bytes(ua_list_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ua_list_json: Value = serde_json::from_slice(&ua_list_raw).unwrap();
    assert_eq!(
        max_tok_desc(&ua_list_json, "Exec"),
        "Max tokens (default 2200; >2200 clamped)."
    );

    let ua_call_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1:1")
        .header("authorization", format!("Bearer {tok_generic}"))
        .header("user-agent", "codex/0.9.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 78,
                "method": "tools/call",
                "params": {
                    "name": "Exec",
                    "arguments": {
                        "code": "let s = ''; for (let i = 0; i < 900; i++) s += `r_${i}_abcdefghijklmnopqrstuvwxyz0123456789\\n`; return s;",
                        "max_output_tokens": 30000
                    }
                }
            })
            .to_string(),
        ))
        .unwrap();
    let ua_call_res = f.app.clone().oneshot(ua_call_req).await.unwrap();
    assert_eq!(ua_call_res.status(), StatusCode::OK);
    let ua_call_raw = axum::body::to_bytes(ua_call_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ua_call_json: Value = serde_json::from_slice(&ua_call_raw).unwrap();
    let ua_call_txt = result_text(&ua_call_json);
    assert!(
        ua_call_txt.len() <= crate::code_mode::output::ANTIGRAVITY_CONSERVATIVE_RAW_BYTES + 256,
        "shared-credential stateless Codex UA must stay clamped at 2200 tokens, got {} B",
        ua_call_txt.len()
    );
}
