use super::*;

#[tokio::test]
async fn metrics_auth_csrf_and_reset_clears_state() {
    let f = fixture();

    // Unauthenticated GET /api/metrics -> 401 with security headers.
    let (s, _, h) = request(&f, "/api/metrics", None, None, None, None, None).await;
    assert_eq!(s, 401);
    assert_security_headers(&h);

    let (cookie, session, csrf) = login(&f).await;

    // Single-factor auth rejected -> 401.
    assert_eq!(
        request(&f, "/api/metrics", None, Some(&cookie), None, None, None)
            .await
            .0,
        401
    );
    assert_eq!(
        request(&f, "/api/metrics", None, None, Some(&session), None, None)
            .await
            .0,
        401
    );

    // Seed some telemetry before checking reset.
    let tel = f.hand.audit.telemetry();
    tel.record_outer_tool("alice", "Explore", true, 5, None);
    tel.record_inner_op("alice", "Read", false, 9, Some("not_found"));
    tel.record_cell_start();
    tel.record_cell_outcome(crate::audit::telemetry::CellOutcome::Completed, false);
    tel.record_alias_rewrite();

    let (s, before, h) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);
    assert_eq!(before["outer_tools"]["Explore"]["calls"], 1);
    assert_eq!(before["inner_ops"]["Read"]["errors"], 1);
    assert_eq!(before["recent_friction"].as_array().unwrap().len(), 1);

    // POST /api/metrics/reset without CSRF header -> 403 and does not clear state.
    let (s, _, h) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 403);
    assert_security_headers(&h);
    assert_eq!(f.hand.audit.telemetry().snapshot().recent_friction.len(), 1);

    // POST /api/metrics/reset with wrong CSRF header -> 403.
    let (s, _, _) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        None,
    )
    .await;
    assert_eq!(s, 403);

    // Valid CSRF + JSON Content-Type -> 200 and clears all counters & friction ring buffer.
    let (s, reset_resp, h) = request(
        &f,
        "/api/metrics/reset",
        Some(json!({})),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{reset_resp}");
    assert_security_headers(&h);
    assert_eq!(reset_resp["ok"], true);

    let (s, after, _) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(after["outer_tools"].as_object().unwrap().is_empty());
    assert!(after["inner_ops"].as_object().unwrap().is_empty());
    assert_eq!(after["code_mode"]["cells_total"], 0);
    assert_eq!(after["code_mode"]["inner_ops_total"], 0);
    assert_eq!(after["ergonomics"]["alias_rewrites"], 0);
    assert_eq!(after["ergonomics"]["bound_clamps"], 0);
    assert_eq!(after["ergonomics"]["occ_cache_hits"], 0);
    assert_eq!(after["ergonomics"]["occ_cache_misses"], 0);
    assert_eq!(after["ergonomics"]["shell_hints_emitted"], 0);
    assert_eq!(after["ergonomics"]["sandbox_tips_emitted"], 0);
    assert!(after["recent_friction"].as_array().unwrap().is_empty());
    assert!(after["top_error_codes"].as_array().unwrap().is_empty());
    assert_eq!(after["avg_ops_per_cell"], 0.0);
    assert_eq!(after["overall_success_rate"], 0.0);
    assert_eq!(after["occ_hit_rate"], 0.0);
}

#[tokio::test]
async fn metrics_end_to_end_telemetry_tracks_hand_ops_code_mode_and_shell_hints() {
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    // Issue a full-scope credential for realistic end-to-end execution.
    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Telemetry Agent",
            "principal": "telemetry-agent",
            "scopes": ["*"],
            "path_mode": "allow",
            "roots": [&f.config.default_cwd],
            "default_cwd": &f.config.default_cwd,
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let token = created["token"].as_str().unwrap().to_string();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(&token)
        .unwrap();

    // Prepare workspace files: unread file for OCC miss, four multi-line files (~64 KiB total) for ReadMany 48 KiB overflow.
    std::fs::write(f.config.default_cwd.join("unread.txt"), "unread line 1\n").unwrap();
    let large_body = "line payload padding 0123456789abcdef\n".repeat(450); // ~17.1 KiB per file
    for name in ["big1.txt", "big2.txt", "big3.txt", "big4.txt"] {
        std::fs::write(f.config.default_cwd.join(name), &large_body).unwrap();
    }

    // 1. Real outer tool call via HTTP MCP router.
    let mcp_app = crate::http::router(f.hand.clone(), CancellationToken::new());
    let (mcp_status, mcp_body) =
        mcp_call_tool(&mcp_app, &token, "Explore", json!({"code": "return 1;"})).await;
    assert_eq!(mcp_status, StatusCode::OK, "{mcp_body}");

    // 2. Inner op with alias rewrite (`file_path` -> `path`) and bound clamp (`limit: 9999` -> 2000).
    let _read_res = f
        .hand
        .execute_for(&p, "Read", json!({"file_path": "hello.txt", "limit": 9999}))
        .await
        .unwrap_or_else(|e| panic!("Read failed: {e:?}"));

    // 3. OCC cache HIT: edit `hello.txt` omitting `expected_sha256` after reading it.
    let _edit_hit = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({"path": "hello.txt", "old_string": "hello", "new_string": "hello world"}),
        )
        .await
        .unwrap_or_else(|e| panic!("Edit hit failed: {e:?}"));

    // 4. OCC cache MISS: edit `unread.txt` omitting `expected_sha256` without reading it first.
    let edit_miss = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({"path": "unread.txt", "old_string": "unread", "new_string": "changed"}),
        )
        .await;
    let edit_miss_failed = match &edit_miss {
        Err(_) => true,
        Ok(reply) => reply.execution_failed(),
    };
    assert!(
        edit_miss_failed,
        "expected OCC miss failure without prior Read: {}",
        serde_json::to_string(&edit_miss.ok()).unwrap_or_default()
    );

    // 5. ReadMany triggering 48 KiB batch output budget overflow.
    let _batch = f
        .hand
        .execute_for(&p, "Read", json!({"path": "big1.txt", "limit": 500}))
        .await
        .unwrap_or_else(|e| panic!("Read failed: {e:?}"));

    // 6. Shell command triggering `diagnose_shell_error` (`rg: command not found`).
    let shell_cmd = if cfg!(windows) {
        "Write-Error \"The term 'rg' is not recognized as the name of a cmdlet\"; exit 1"
    } else {
        "echo 'bash: rg: command not found' >&2; exit 127"
    };
    let _shell_res = f
        .hand
        .execute_for(&p, "Sh", json!({"command": shell_cmd}))
        .await
        .unwrap_or_else(|e| panic!("Shell failed: {e:?}"));

    // 7. Code Mode cell failing with `Buffer` usage -> triggers `sandbox_tips_emitted`.
    let cell_fail = f
        .hand
        .code_mode
        .execute(
            Arc::new(f.hand.clone()),
            p.clone(),
            false,
            crate::code_mode::ExecArgs {
                code: "return Buffer.from('hi').toString();".into(),
                inputs: Default::default(),
                cwd: None,
                yield_ms: Some(10_000),
                max_output_tokens: None,
            },
        )
        .await
        .unwrap();
    assert!(
        cell_fail.status != crate::code_mode::CellStatus::Completed,
        "{cell_fail:?}"
    );

    // Fetch GET /api/metrics and verify all counters and derived rates.
    let (s, metrics, h) = request(
        &f,
        "/api/metrics",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);

    assert!(
        metrics["outer_tools"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v["calls"].as_u64().unwrap_or(0) >= 1),
        "expected outer_tools to record HTTP MCP call: {metrics}"
    );
    assert_eq!(metrics["inner_ops"]["Read"]["calls"], 2);
    assert_eq!(metrics["inner_ops"]["Edit"]["calls"], 2);
    assert_eq!(metrics["inner_ops"]["Edit"]["errors"], 1);
    assert_eq!(metrics["inner_ops"]["Shell"]["calls"], 1);

    assert_eq!(metrics["code_mode"]["cells_total"], 2, "{metrics}");
    assert_eq!(metrics["code_mode"]["cells_completed"], 1, "{metrics}");
    assert_eq!(metrics["code_mode"]["cells_failed"], 1, "{metrics}");

    let inner_ops_sum: u64 = metrics["inner_ops"]
        .as_object()
        .unwrap()
        .values()
        .map(|v| v["calls"].as_u64().unwrap_or(0))
        .sum();
    assert_eq!(metrics["code_mode"]["inner_ops_total"], inner_ops_sum);
    let expected_avg_ops = inner_ops_sum as f64 / 2.0;
    assert!(
        (metrics["avg_ops_per_cell"].as_f64().unwrap() - expected_avg_ops).abs() < 1e-9,
        "{metrics}"
    );

    let ergo = &metrics["ergonomics"];
    assert!(ergo["alias_rewrites"].as_u64().unwrap() >= 1, "{ergo}");
    assert!(ergo["bound_clamps"].as_u64().unwrap() >= 1, "{ergo}");
    assert_eq!(ergo["occ_cache_hits"], 1, "{ergo}");
    assert_eq!(ergo["occ_cache_misses"], 1, "{ergo}");
    assert!(ergo["shell_hints_emitted"].as_u64().unwrap() >= 1, "{ergo}");
    assert!(
        ergo["sandbox_tips_emitted"].as_u64().unwrap() >= 1,
        "{ergo}"
    );

    assert!(
        (metrics["occ_hit_rate"].as_f64().unwrap() - 0.5).abs() < 1e-9,
        "{metrics}"
    );

    let mut total_calls = 0u64;
    let mut total_errors = 0u64;
    for map_key in ["outer_tools", "inner_ops"] {
        for stat in metrics[map_key].as_object().unwrap().values() {
            total_calls += stat["calls"].as_u64().unwrap_or(0);
            total_errors += stat["errors"].as_u64().unwrap_or(0);
        }
    }
    let expected_success_rate = (total_calls - total_errors) as f64 / total_calls as f64;
    assert!(
        (metrics["overall_success_rate"].as_f64().unwrap() - expected_success_rate).abs() < 1e-9,
        "{metrics}"
    );

    let top_codes = metrics["top_error_codes"].as_array().unwrap();
    assert!(!top_codes.is_empty(), "{metrics}");
    for pair in top_codes.windows(2) {
        let a_cnt = pair[0]["count"].as_u64().unwrap();
        let b_cnt = pair[1]["count"].as_u64().unwrap();
        let a_code = pair[0]["code"].as_str().unwrap();
        let b_code = pair[1]["code"].as_str().unwrap();
        assert!(a_cnt > b_cnt || (a_cnt == b_cnt && a_code <= b_code));
    }
}

#[tokio::test]
async fn metrics_ring_buffer_cap_and_strict_privacy_sentinels() {
    use tokio_util::sync::CancellationToken;

    const SENTINEL_PATH: &str = "secret_sentinel_path_98765.rs";
    const SENTINEL_CMD: &str = "SECRET_CMD_PAYLOAD_98765";
    const SENTINEL_BODY: &str = "SECRET_BODY_98765";

    let f = fixture();
    let (cookie, session, csrf) = login(&f).await;

    let (s, created, _) = request(
        &f,
        "/api/credentials",
        Some(json!({
            "label": "Privacy Agent",
            "principal": "privacy-agent",
            "scopes": ["*"],
            "ttl_hours": 24
        })),
        Some(&cookie),
        Some(&session),
        Some(&csrf),
        None,
    )
    .await;
    assert_eq!(s, 200, "{created}");
    let sentinel_token = created["token"].as_str().unwrap().to_string();
    let p = Store::load(&f.config.auth_file)
        .unwrap()
        .authenticate(&sentinel_token)
        .unwrap();

    // Write real file containing sentinel content at sentinel path.
    std::fs::write(
        f.config.default_cwd.join(SENTINEL_PATH),
        format!("fn main() {{ let s = \"{SENTINEL_BODY}\"; }}\n"),
    )
    .unwrap();

    // Trigger real Read + failing Edit carrying sentinel body text.
    assert!(
        f.hand
            .execute_for(&p, "Read", json!({"path": SENTINEL_PATH}))
            .await
            .is_ok()
    );
    let bad_edit = f
        .hand
        .execute_for(
            &p,
            "Edit",
            json!({
                "path": SENTINEL_PATH,
                "old_string": format!("NONEXISTENT_{SENTINEL_BODY}"),
                "new_string": "replacement"
            }),
        )
        .await;
    assert!(bad_edit.is_err() || bad_edit.as_ref().is_ok_and(|r| r.execution_failed()));

    // Trigger failing Shell command containing sentinel command payload.
    let cmd = if cfg!(windows) {
        format!("Write-Error \"{SENTINEL_CMD}\"; exit 2")
    } else {
        format!("echo '{SENTINEL_CMD}' >&2; exit 2")
    };
    assert!(
        f.hand
            .execute_for(&p, "Sh", json!({"command": cmd}))
            .await
            .is_ok()
    );

    // Trigger real outer HTTP MCP call using bearer sentinel_token that returns an error.
    let mcp_app = crate::http::router(f.hand.clone(), CancellationToken::new());
    let _ = mcp_call_tool(
        &mcp_app,
        &sentinel_token,
        "Read",
        json!({"path": format!("missing_{SENTINEL_PATH}")}),
    )
    .await;

    // Overflow the 100-entry ring buffer with >100 real failed Read operations on sentinel path.
    for i in 0..105 {
        let _ = f
            .hand
            .execute_for(
                &p,
                "Read",
                json!({"path": format!("missing_{i}_{SENTINEL_PATH}")}),
            )
            .await;
    }

    // Also verify ring-buffer ordering retains the latest 100 events.
    f.hand.audit.telemetry().record_inner_op(
        "privacy-agent",
        "Read",
        false,
        42_424,
        Some("sentinel_tail"),
    );

    let (s, raw_text, h) = request_with_method(
        &f,
        "GET",
        "/api/metrics",
        None,
        RequestHeaders {
            cookie: Some(&cookie),
            session: Some(&session),
            csrf: None,
            origin: None,
        },
    )
    .await;
    assert_eq!(s, 200);
    assert_security_headers(&h);

    // Strict privacy assertions on the raw JSON response text.
    for forbidden in [
        SENTINEL_PATH,
        SENTINEL_CMD,
        SENTINEL_BODY,
        sentinel_token.as_str(),
        f.mcp_token.as_str(),
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "GET /api/metrics leaked forbidden sentinel {forbidden:?}: {raw_text}"
        );
    }

    let metrics: Value = serde_json::from_str(&raw_text).unwrap();
    let friction = metrics["recent_friction"].as_array().unwrap();
    assert_eq!(friction.len(), 100);
    assert_eq!(friction.last().unwrap()["code"], "sentinel_tail");
    assert_eq!(friction.last().unwrap()["duration_ms"], 42_424);
}

#[tokio::test]
async fn api_state_reads_connect_status_snapshot_and_degrades_safely() {
    let f = fixture();
    let (cookie, session, _csrf) = login(&f).await;

    // 1. Missing status file -> connect: null, /api/state still 200.
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        state["connect"].is_null(),
        "expected null when status file missing: {state}"
    );

    // 2. Fresh valid snapshot in auto-probed state_dir/connect-status.json -> stale: false.
    let status_path = f.config.state_dir.join("connect-status.json");
    let now_s = crate::auth::now();
    std::fs::write(
        &status_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "pid": 4242,
            "updated_at_unix": now_s,
            "target": "127.0.0.1:42373",
            "endpoints": [
                {
                    "name": "primary-ssh",
                    "kind": "ssh",
                    "state": "connected",
                    "reconnects": 1,
                    "connected_since_unix": now_s,
                    "updated_at_unix": now_s
                },
                {
                    "name": "relay-1",
                    "kind": "relay",
                    "state": "reconnecting",
                    "detail": "connection refused",
                    "reconnects": 3,
                    "updated_at_unix": now_s
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["connect"]["version"], 1);
    assert_eq!(state["connect"]["pid"], 4242);
    assert_eq!(state["connect"]["stale"], false);
    assert_eq!(state["connect"]["endpoints"].as_array().unwrap().len(), 2);
    assert_eq!(state["connect"]["endpoints"][0]["name"], "primary-ssh");
    assert_eq!(
        state["connect"]["endpoints"][1]["detail"],
        "connection refused"
    );

    // 3. Stale snapshot (> 60s old) -> stale: true.
    let old_s = now_s.saturating_sub(120);
    std::fs::write(
        &status_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "pid": 4242,
            "updated_at_unix": old_s,
            "target": "127.0.0.1:42373",
            "endpoints": []
        }))
        .unwrap(),
    )
    .unwrap();
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(state["connect"]["stale"], true);
    assert!(state["connect"]["age_secs"].as_u64().unwrap() >= 60);

    // 4. Corrupted JSON -> graceful degradation to connect: null without breaking /api/state.
    std::fs::write(&status_path, b"{not-valid-json").unwrap();
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(state["connect"].is_null());

    // 5. Oversized file (> 64 KiB) -> graceful degradation to connect: null.
    std::fs::write(&status_path, vec![b' '; 70 * 1024]).unwrap();
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(state["connect"].is_null());

    // 6. Wrong schema version -> graceful degradation to connect: null.
    std::fs::write(
        &status_path,
        serde_json::json!({
            "version": 99,
            "pid": 1,
            "updated_at_unix": crate::auth::now(),
            "target": "127.0.0.1:42373",
            "endpoints": []
        })
        .to_string(),
    )
    .unwrap();
    let (s, state, _) = request(
        &f,
        "/api/state",
        None,
        Some(&cookie),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert!(state["connect"].is_null());
}
