use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use reach_core::{
    Config, DialectKind, DialectSetting, PromptMode, PromptStyle, ReachHome, ShellKind,
    ToolSurface,
    auth::{Principal, Store},
    catalog,
    code_mode::CodeMode,
    engine::Hand,
    operation::{Operation, OperationKind},
};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

#[test]
fn worst_case_windows_cwd_and_64char_host_label_fits_budgets() {
    // 101-char Windows deep path + 64-char host_label + 64-char principal id + PowerShell + 50000 tokens
    let win_cwd_101 = r"C:\Users\enterprise_developer_account\workspaces\monorepo_services\packages\core_runtime_engine_v0500";
    assert_eq!(win_cwd_101.len(), 101);
    let host_64 = "prod-win11-workstation-cluster-eastasia-node-0042-highmem-runner";
    assert_eq!(host_64.len(), 64);
    let principal_64 = "enterprise_principal_identifier_with_64_characters_padding_00001";
    assert_eq!(principal_64.len(), 64);

    let mut rows = Vec::new();
    for surface in [ToolSurface::Unified, ToolSurface::Split] {
        for mode in [PromptMode::Code, PromptMode::Remote] {
            for style in [PromptStyle::Guided, PromptStyle::Lean] {
                for dialect in DialectKind::ALL {
                    let p = Principal {
                        id: principal_64.to_string(),
                        credential_id: "cred-budget".to_string(),
                        scopes: vec!["*".to_string()],
                        prompt_mode: Some(mode),
                        tool_surface: Some(surface),
                        max_output_tokens: Some(50_000),
                        client_default_max_output_tokens: Some(10_000),
                        client_max_output_tokens_cap: Some(10_000),
                        dialect,
                        configured_prompt_style: Some(style),
                        prompt_style: style,
                        ..Principal::default()
                    };
                    let host = (mode == PromptMode::Remote).then_some(host_64);
                    let cwd_path = Path::new(win_cwd_101);
                    let guide = catalog::guide_with_mode_and_surface(
                        &p,
                        cwd_path,
                        ShellKind::Powershell,
                        mode,
                        host,
                        surface,
                    );
                    let rendered = catalog::exposed_catalog(
                        &p,
                        Some(cwd_path),
                        ShellKind::Powershell,
                        mode,
                        host,
                        surface,
                        50_000,
                    );
                    assert!(
                        !rendered.downgraded_to_lean,
                        "normal worst-case 32-combo must NOT require emergency Lean downgrade ({surface:?}/{mode:?}/{style:?}/{dialect:?})"
                    );
                    assert_eq!(rendered.effective_style, style);
                    let tools_json = serde_json::to_string(&rendered.tools).unwrap();
                    // Verify flat 0-$defs / 0-$ref / 0-$schema / 0-nullable outer schemas for every dialect
                    assert!(!tools_json.contains("\"$defs\""), "{tools_json}");
                    assert!(!tools_json.contains("\"$ref\""), "{tools_json}");
                    assert!(!tools_json.contains("\"$schema\""), "{tools_json}");
                    assert!(!tools_json.contains("\"nullable\""), "{tools_json}");

                    let total = guide.len() + tools_json.len();
                    let cap = catalog::prompt_byte_budget(surface);
                    assert!(
                        total <= cap,
                        "{surface:?}/{mode:?}/{style:?}/{dialect:?} exceeded {cap} B: {total} B (guide={} + tools={})",
                        guide.len(),
                        tools_json.len()
                    );
                    rows.push(format!(
                        "{surface:?} | {mode:?} | {style:?} | {dialect:?} => {total} B <= {cap} B"
                    ));
                }
            }
        }
    }
    assert_eq!(rows.len(), 32);
    println!(
        "=== M1 32-COMBINATION WORST-CASE BYTE TABLE ===\n{}",
        rows.join("\n")
    );
}

#[test]
fn dialect_roundtrip_and_duplicate_conflict_fail_closed() {
    for dialect in DialectKind::ALL {
        let overlay = dialect.overlay();
        assert!(overlay.rules.len() <= reach_core::operation::MAX_DELTAS_PER_HARNESS);
        for &op_kind in OperationKind::ALL {
            let sample = match op_kind {
                OperationKind::Read => {
                    json!({ "path": "src/lib.rs", "offset": 10, "limit": 20, "cwd": "sub" })
                }
                OperationKind::Glob => json!({ "pattern": "*.rs", "path": "src", "cwd": "sub" }),
                OperationKind::Grep => json!({ "pattern": "fn main", "path": "src", "cwd": "sub" }),
                OperationKind::Shell => {
                    json!({ "command": "cargo check", "timeout_ms": 120_000, "cwd": "sub" })
                }
                OperationKind::ProcOpen => json!({ "command": "pwsh", "cwd": "sub" }),
                OperationKind::ProcRead => json!({ "id": "p_123456", "wait_ms": 500 }),
                OperationKind::ProcSend => {
                    json!({ "id": "p_123456", "text": "exit\n", "wait_ms": 500 })
                }
                OperationKind::Write => json!({ "path": "a.txt", "content": "hi", "cwd": "sub" }),
                OperationKind::Edit => {
                    json!({ "path": "a.txt", "old_string": "a", "new_string": "b", "cwd": "sub" })
                }
                OperationKind::Delete => json!({ "path": "a.txt", "cwd": "sub" }),
                OperationKind::Transfer => {
                    json!({ "action": "export_url", "path": "a.txt", "cwd": "sub" })
                }
                OperationKind::Recover => json!({ "last": true, "cwd": "sub" }),
                OperationKind::Info => json!({}),
            };
            // Project canonical keys to active dialect native keys, then decode back
            let mut projected = serde_json::Map::new();
            let obj = sample.as_object().unwrap();
            if op_kind == OperationKind::Read && overlay.has_read_line_range() {
                for (k, v) in obj {
                    match k.as_str() {
                        "offset" => {
                            projected.insert("start_line".into(), v.clone());
                        }
                        "limit" => {
                            projected.insert("end_line".into(), json!(10 + 20 - 1));
                        }
                        other => {
                            let nk = overlay.inner_param(op_kind, other);
                            projected.insert(nk.into(), v.clone());
                        }
                    }
                }
            } else {
                for (k, v) in obj {
                    let nk = overlay.inner_param(op_kind, k);
                    projected.insert(nk.into(), v.clone());
                }
            }
            let (decoded_canonical, _) = Operation::decode_with_stats_for_dialect(
                op_kind.as_str(),
                DialectKind::Canonical,
                sample.clone(),
            )
            .unwrap();
            let (decoded_projected, stats) = Operation::decode_with_stats_for_dialect(
                op_kind.as_str(),
                dialect,
                Value::Object(projected),
            )
            .unwrap();
            assert_eq!(
                serde_json::to_value(&decoded_canonical).unwrap(),
                serde_json::to_value(&decoded_projected).unwrap(),
                "roundtrip mismatch on {dialect:?} / {op_kind:?}"
            );
            assert_eq!(
                stats.alias_rewrites, 0,
                "active native fields on {dialect:?} / {op_kind:?} must count as dialect_hits ({}), never alias_rewrites",
                stats.dialect_hits
            );
        }
    }

    // ClaudeCode timeout: 120000 -> 120_000 ms (0 alias rewrites, 1 dialect hit)
    let (sh_op, sh_stats) = Operation::decode_with_stats_for_dialect(
        "Shell",
        DialectKind::ClaudeCode,
        json!({ "command": "echo 1", "timeout": 120_000 }),
    )
    .unwrap();
    match sh_op {
        Operation::Shell(sh) => assert_eq!(
            serde_json::to_value(&sh).unwrap()["timeout_ms"],
            json!(120_000)
        ),
        other => panic!("expected Shell, got {other:?}"),
    }
    assert_eq!(sh_stats.dialect_hits, 1);
    assert_eq!(sh_stats.alias_rewrites, 0);

    // Codex proc_open({ cmd, workdir }) -> 2 dialect hits, 0 alias rewrites
    let (po_op, po_stats) = Operation::decode_with_stats_for_dialect(
        "ProcOpen",
        DialectKind::Codex,
        json!({ "cmd": "pwsh", "workdir": "crates" }),
    )
    .unwrap();
    match po_op {
        Operation::ProcOpen(po) => {
            assert_eq!(po.cwd.as_deref(), Some(std::path::Path::new("crates")))
        }
        other => panic!("expected ProcOpen, got {other:?}"),
    }
    assert_eq!(po_stats.dialect_hits, 2);
    assert_eq!(po_stats.alias_rewrites, 0);

    // Conflicting duplicate canonical + dialect native keys fail closed
    assert!(
        Operation::decode_with_stats_for_dialect(
            "Read",
            DialectKind::ClaudeCode,
            json!({ "path": "a.rs", "file_path": "a.rs" }),
        )
        .is_err()
    );
    assert!(
        Operation::decode_with_stats_for_dialect(
            "Shell",
            DialectKind::Codex,
            json!({ "command": "echo 1", "cmd": "echo 1" }),
        )
        .is_err()
    );

    // Dialect-projected Did you mean suggestions (zero half-translated split)
    let err = Operation::decode_with_stats_for_dialect(
        "Edit",
        DialectKind::Antigravity,
        json!({ "file_path": "a.rs", "targt": "old", "replacement": "new" }),
    )
    .unwrap_err();
    assert!(
        err.recovery.contains("Did you mean 'target'?"),
        "expected Antigravity native `target` suggestion, got: {}",
        err.recovery
    );
    assert!(
        err.recovery.contains("path")
            && err.recovery.contains("replacement")
            && !err.recovery.contains("old_string"),
        "expected Antigravity projected signature in recovery, got: {}",
        err.recovery
    );
    let cc_err = Operation::decode_with_stats_for_dialect(
        "Edit",
        DialectKind::ClaudeCode,
        json!({ "file_paht": "a.rs", "old_string": "old", "new_string": "new" }),
    )
    .unwrap_err();
    assert!(
        cc_err.recovery.contains("Did you mean 'file_path'?")
            && cc_err.recovery.contains("file_path"),
        "expected ClaudeCode projected `file_path` suggestion, got: {}",
        cc_err.recovery
    );
}

async fn mcp_call(
    app: &axum::Router,
    uri: &str,
    token: &str,
    extra_headers: &[(&str, &str)],
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"));
    for &(k, v) in extra_headers {
        req = req.header(k, v);
    }
    let resp = app
        .clone()
        .oneshot(
            req.body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": params
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn v8_cd_workdir_and_positional_file_path_harmony() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("sub").join("child")).unwrap();
    fs::write(dir.path().join("a.rs"), "pub fn alpha() -> i32 { 42 }\n").unwrap();
    fs::write(
        dir.path().join("sub").join("child").join("here.txt"),
        "ok\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("secret_wo.txt"),
        "TOP_SECRET_LINE_CONTENT\n",
    )
    .unwrap();

    let home = ReachHome::new(dir.path().join(".reach_home"));
    fs::create_dir_all(home.root()).unwrap();
    let mut store = Store::default();
    let (_, shared_tok) = store
        .issue("shared", "Shared", vec!["*".into()], Some(600))
        .unwrap();
    let (wo_cred, wo_tok) = store
        .issue("wo", "WriteOnly", vec!["write".into()], Some(600))
        .unwrap();
    let _ = wo_cred;
    store.save(&home.credentials_file()).unwrap();

    let mut cfg = Config::for_home(&home, dir.path().to_path_buf());
    cfg.listen = "127.0.0.1:1".parse().unwrap();
    cfg.admin_listen = None;
    cfg.advanced.requests_per_minute = 600;
    cfg.advanced.dialect = DialectSetting::Auto;
    let mut hand = Hand::open(cfg).unwrap();
    hand.code_mode = Arc::new(CodeMode::with_worker_exe(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_reach"
    ))));
    let app = reach_core::http::router(hand.clone(), CancellationToken::new());

    // 1. Fail-closed HTTP 400 on invalid/duplicate/conflicting X-Reach-Dialect & X-Reach-Prompt-Style
    for (bad_uri, bad_hdrs) in [
        ("/mcp", &[("X-Reach-Dialect", "unknown_harness")][..]),
        (
            "/mcp?dialect=codex",
            &[("X-Reach-Dialect", "claude_code")][..],
        ),
        ("/mcp?%20dialect=codex", &[][..]),
        ("/mcp?dialect=%20codex", &[][..]),
        ("/mcp?%20prompt_style=lean", &[][..]),
        ("/mcp?prompt_style=%20lean", &[][..]),
        ("/mcp", &[("X-Reach-Prompt-Style", "auto")][..]),
        (
            "/mcp?prompt_style=lean",
            &[("X-Reach-Prompt-Style", "guided")][..],
        ),
    ] {
        let (st, _) = mcp_call(
            &app,
            bad_uri,
            &shared_tok,
            bad_hdrs,
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri={bad_uri}");
    }

    // 2. SessionDialectMap anti-cross-talk: ClaudeCode initializes session-A on shared_tok, then Codex
    //    initializes session-B (overwriting client-profiles.json with Codex). Session-A stays locked to ClaudeCode!
    let (st_a, _) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-claude-a")],
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "claude-code", "version": "2.1.358" }
        }),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);

    let (st_b, _) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-codex-b")],
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "openai-codex", "version": "0.180.0" }
        }),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    // Session-A tools/list (even with generic UA) still projects ClaudeCode (`timeout?:number/*ms*/`, outer `cwd`)
    let (_, list_a) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-claude-a")],
        "tools/list",
        json!({}),
    )
    .await;
    let explore_a = list_a["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    let exec_a_props = &list_a["result"]["tools"][1]["inputSchema"]["properties"];
    assert!(
        explore_a.contains("file_path:string") && explore_a.contains("// 1) Fan-out"),
        "{explore_a}"
    );
    assert!(exec_a_props.get("cwd").is_some() && exec_a_props.get("workdir").is_none());

    // Session-B tools/list projects Codex (`cmd?`, `workdir?`, outer `workdir` & `yield_time_ms`, Wait `cell_id`)
    let (_, list_b) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-codex-b")],
        "tools/list",
        json!({}),
    )
    .await;
    let exec_b_desc = list_b["result"]["tools"][1]["description"]
        .as_str()
        .unwrap();
    let exec_b_props = &list_b["result"]["tools"][1]["inputSchema"]["properties"];
    let wait_b_props = &list_b["result"]["tools"][2]["inputSchema"]["properties"];
    assert!(
        exec_b_desc.contains("cmd?:string") && exec_b_desc.contains("// All: workdir?."),
        "{exec_b_desc}"
    );
    assert!(exec_b_props.get("workdir").is_some() && exec_b_props.get("yield_time_ms").is_some());
    assert!(wait_b_props.get("cell_id").is_some() && wait_b_props.get("id").is_none());

    // X-Reach-Prompt-Style: lean omits Guided 1-shot examples while keeping TS input types
    let (_, list_lean) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[
            ("Mcp-Session-Id", "sess-codex-b"),
            ("X-Reach-Prompt-Style", "lean"),
        ],
        "tools/list",
        json!({}),
    )
    .await;
    let explore_lean = list_lean["result"]["tools"][0]["description"]
        .as_str()
        .unwrap();
    assert!(!explore_lean.contains("// 1) Fan-out"), "{explore_lean}");
    assert!(
        explore_lean.contains("declare const tools:"),
        "{explore_lean}"
    );

    // 3. V8 `cd("sub"); await tools.shell({ cmd, workdir: "child" })`, `tools.read("a.rs", { file_path: "a.rs" })`
    //    with alias_rewrites == 0, conflicting `{ file_path: "b.rs" }` rejected, and multi-dialect `help("edit")` isolated!
    hand.audit.reset_telemetry();
    #[cfg(windows)]
    let pwd_cmd = "Get-ChildItem -Name";
    #[cfg(not(windows))]
    let pwd_cmd = "ls";

    let (_, codex_exec) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-codex-b")],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": format!(
                    r#"
                    const rSame = await tools.read("a.rs", {{ file_path: "a.rs" }});
                    const rSameCanon = await tools.read("a.rs", {{ path: "a.rs" }});
                    let diffRejected = false;
                    try {{
                        await tools.read("a.rs", {{ file_path: "b.rs" }});
                    }} catch (_) {{
                        diffRejected = true;
                    }}
                    let canonConflictRejected = false;
                    try {{
                        await tools.read("a.rs", {{ path: "b.rs" }});
                    }} catch (_) {{
                        canonConflictRejected = true;
                    }}
                    let procIdConflictRejected = false;
                    try {{
                        await tools.proc_read("p_111111", {{ id: "p_222222" }});
                    }} catch (_) {{
                        procIdConflictRejected = true;
                    }}
                    let editOldConflictRejected = false;
                    try {{
                        await tools.edit("a.rs", "alpha", "beta", {{ old_string: "gamma" }});
                    }} catch (_) {{
                        editOldConflictRejected = true;
                    }}
                    if (!procIdConflictRejected || !editOldConflictRejected) {{
                        throw new Error("positional id/old_string conflict not rejected");
                    }}
                    cd("sub");
                    const sh = await tools.shell({{ cmd: {}, workdir: "child" }});
                    const helpEdit = help("edit");
                    if (!rSameCanon.ok || !diffRejected || !canonConflictRejected) {{
                        throw new Error("ergonomics conflict check failed");
                    }}
                    return {{ ok: rSame.ok, diffRejected, canonConflictRejected, out: sh.stdout, helpEdit }};
                    "#,
                    serde_json::to_string(pwd_cmd).unwrap()
                )
            }
        }),
    )
    .await;
    assert_ne!(codex_exec["result"]["isError"], true, "{codex_exec}");
    let codex_txt = codex_exec["result"]["content"][0]["text"].as_str().unwrap();
    assert!(codex_txt.contains("here.txt"), "{codex_txt}");
    assert!(
        codex_txt.contains("workdir")
            && codex_txt.contains("old_string")
            && !codex_txt.contains("file_path"),
        "{codex_txt}"
    );
    hand.audit.flush();
    let snap_after_codex: Value =
        serde_json::from_str(&fs::read_to_string(home.telemetry_file()).unwrap()).unwrap();
    assert_eq!(
        snap_after_codex["ergonomics"]["alias_rewrites"],
        json!(0),
        "Codex native cmd/workdir + deduplicated positional file_path must yield 0 alias_rewrites: {snap_after_codex}"
    );
    assert!(
        snap_after_codex["ergonomics"]["dialect_hits"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "{snap_after_codex}"
    );

    // PascalCase `Cwd` under `cd("sub")` merges cleanly without injecting conflicting `cwd`.
    let (_, pascal_cwd_exec) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-codex-b")],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": format!(
                    r#"cd("sub"); const r = await tools.shell({{ cmd: {}, Cwd: "child" }}); return r.stdout;"#,
                    serde_json::to_string(pwd_cmd).unwrap()
                )
            }
        }),
    )
    .await;
    assert_ne!(
        pascal_cwd_exec["result"]["isError"], true,
        "{pascal_cwd_exec}"
    );
    assert!(
        pascal_cwd_exec["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("here.txt"),
        "{pascal_cwd_exec}"
    );
    hand.audit.flush();
    let snap_after_pascal: Value =
        serde_json::from_str(&fs::read_to_string(home.telemetry_file()).unwrap()).unwrap();
    let hits_before_invalid = snap_after_pascal["ergonomics"]["dialect_hits"]
        .as_u64()
        .unwrap_or(0);

    // Invalid Cancel/Wait arguments must fail closed BEFORE incrementing dialect_hits!
    let (_, bad_cancel) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("Mcp-Session-Id", "sess-codex-b")],
        "tools/call",
        json!({
            "name": "Cancel",
            "arguments": { "cell_id": "not_a_valid_id" }
        }),
    )
    .await;
    assert_eq!(bad_cancel["result"]["isError"], json!(true), "{bad_cancel}");
    hand.audit.flush();
    let snap_after_bad_cancel: Value =
        serde_json::from_str(&fs::read_to_string(home.telemetry_file()).unwrap()).unwrap();
    assert_eq!(
        snap_after_bad_cancel["ergonomics"]["dialect_hits"].as_u64(),
        Some(hits_before_invalid),
        "failed Cancel validation must not increment dialect_hits: {snap_after_bad_cancel}"
    );

    // Also verify shared `client-profiles.json` retained Session-A's primary ClaudeCode profile
    // instead of being clobbered when Session-B initialized concurrently with its own Mcp-Session-Id!
    let persisted_profiles: Value = serde_json::from_str(
        &fs::read_to_string(home.state_dir().join("client-profiles.json")).unwrap(),
    )
    .unwrap();
    let persisted_str = persisted_profiles.to_string();
    assert!(
        persisted_str.contains("claude_code") && !persisted_str.contains("codex"),
        "Session-B with explicit Mcp-Session-Id must not clobber primary persisted profile: {persisted_str}"
    );

    // Antigravity `help("edit")` on the same shared V8 CodeMode worker pool sees `target` & `replacement` (zero specs_cache bleed!)
    let (_, agy_exec) = mcp_call(
        &app,
        "/mcp",
        &shared_tok,
        &[("X-Reach-Dialect", "antigravity")],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": { "code": "return help('edit');" }
        }),
    )
    .await;
    let agy_help = agy_exec["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        agy_help.contains("target")
            && agy_help.contains("replacement")
            && !agy_help.contains("old_string"),
        "Antigravity help('edit') must be isolated from Codex specs_cache: {agy_help}"
    );

    // 4. Write-only (!can_read) scrubbing across all 4 dialects never leaks file content or SHA-256!
    for dialect_hdr in ["canonical", "claude_code", "codex", "antigravity"] {
        let (_, wo_res) = mcp_call(
            &app,
            "/mcp?surface=unified",
            &wo_tok,
            &[("X-Reach-Dialect", dialect_hdr)],
            "tools/call",
            json!({
                "name": "Exec",
                "arguments": {
                    "code": r#"
                        let errMsg = "";
                        try {
                            await tools.edit({ path: "secret_wo.txt", expected_sha256: "00000000", old_string: "TOP_SECRET_LINE_CONTENT", new_string: "X" });
                        } catch (e) {
                            errMsg = String(e && e.message ? e.message : e);
                        }
                        return errMsg;
                    "#
                }
            }),
        )
        .await;
        let wo_txt = wo_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        // sha256("TOP_SECRET_LINE_CONTENT\n") starts with d2f09c3b
        assert!(
            !wo_txt.contains("TOP_SECRET_LINE_CONTENT")
                && !wo_txt.contains("d2f09c3b")
                && !wo_txt.contains("seam_preview"),
            "write-only leaked under dialect={dialect_hdr}: {wo_txt}"
        );
    }
}

#[test]
fn five_surface_prose_and_full_ts_signature_have_zero_half_translation() {
    let defs = Operation::definitions();
    let claude_specs =
        reach_core::code_mode::schema::build_specs_for_dialect(&defs, DialectKind::ClaudeCode);
    let claude_shell = claude_specs
        .iter()
        .find(|s| s.js_name == "shell")
        .expect("claude shell");
    assert!(
        claude_shell
            .full_ts_signature
            .contains("timeout?:number/*ms;"),
        "ClaudeCode shell full_ts_signature must preserve ms unit hint: {}",
        claude_shell.full_ts_signature
    );

    for dialect in DialectKind::ALL {
        let overlay = dialect.overlay();
        let specs = reach_core::code_mode::schema::build_specs_for_dialect(&defs, dialect);
        for spec in &specs {
            let op_kind = OperationKind::ALL
                .iter()
                .copied()
                .find(|k| k.name() == spec.op_name)
                .expect("valid OperationKind");
            for canonical in [
                "path",
                "cwd",
                "command",
                "timeout_ms",
                "old_string",
                "new_string",
                "offset",
                "limit",
            ] {
                let native = overlay.inner_param(op_kind, canonical);
                if native != canonical {
                    let stale_tick = format!("`{canonical}`");
                    assert!(
                        !spec.description.contains(&stale_tick),
                        "dialect={dialect:?} op={} description leaked stale {stale_tick}: {}",
                        spec.js_name,
                        spec.description
                    );
                    for (pname, pdoc) in &spec.params {
                        assert_ne!(
                            pname, canonical,
                            "dialect={dialect:?} op={} param name not projected",
                            spec.js_name
                        );
                        assert!(
                            !pdoc.contains(&stale_tick),
                            "dialect={dialect:?} op={} param `{pname}` doc leaked stale {stale_tick}: {pdoc}",
                            spec.js_name
                        );
                    }
                    if let Some(ref ex) = spec.example {
                        let stale_obj_key = format!(" {canonical}:");
                        assert!(
                            !ex.contains(&stale_obj_key),
                            "dialect={dialect:?} op={} example leaked stale key `{canonical}:`: {ex}",
                            spec.js_name
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn guided_exceeding_byte_budget_auto_downgrades_to_lean_and_clamps_null_aliases() {
    let p = Principal {
        id: "budget-guard-principal".to_string(),
        credential_id: "cred-guard".to_string(),
        scopes: vec!["*".to_string()],
        prompt_mode: Some(PromptMode::Code),
        tool_surface: Some(ToolSurface::Unified),
        dialect: DialectKind::Codex,
        prompt_style: PromptStyle::Guided,
        ..Principal::default()
    };

    // Tight 6,000-byte ceiling forces `Guided` (~6,550 B) to auto-downgrade to `Lean` (~5,309 B).
    let downgraded = catalog::exposed_catalog_with_budget(
        &p,
        Some(Path::new("/workspace/app")),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Unified,
        10_000,
        6_000,
    );
    assert!(downgraded.downgraded_to_lean);
    assert_eq!(downgraded.effective_style, PromptStyle::Lean);
    let exec_desc = downgraded.tools[0].description.as_deref().unwrap_or("");
    assert!(
        exec_desc.contains("declare const tools:") && !exec_desc.contains("// 1) Fan-out"),
        "downgraded catalog must omit Guided examples while keeping TS declarations: {exec_desc}"
    );
    let total_after = catalog::guide_with_mode_and_surface(
        &p,
        Path::new("/workspace/app"),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Unified,
    )
    .len()
        + serde_json::to_string(&downgraded.tools).unwrap().len();
    assert!(
        total_after <= 6_000,
        "downgraded Lean catalog ({total_after} B) must fit inside 6,000 B ceiling"
    );

    // `offset: 0` with `start_line: null` still clamps `offset -> 1` and records `bound_clamps == 1`
    let (op_clamped, st_clamped) = Operation::decode_with_stats_for_dialect(
        "Read",
        DialectKind::ClaudeCode,
        json!({ "file_path": "a.rs", "offset": 0, "start_line": null }),
    )
    .expect("offset:0 + start_line:null must clamp cleanly");
    assert_eq!(st_clamped.bound_clamps, 1);
    assert_eq!(st_clamped.dialect_hits, 1);
    if let Operation::Read(r) = op_clamped {
        assert_eq!(serde_json::to_value(&r).unwrap()["offset"], json!(1));
    } else {
        panic!("expected Read");
    }

    // `start_line: null` + `end_line: 50` treats null start_line as omitted (1..=50 -> limit=50)
    let (op_null_sl, _) = Operation::decode_with_stats_for_dialect(
        "Read",
        DialectKind::Antigravity,
        json!({ "path": "a.rs", "start_line": null, "end_line": 50 }),
    )
    .expect("start_line:null + end_line:50 must decode cleanly");
    if let Operation::Read(r) = op_null_sl {
        assert_eq!(serde_json::to_value(&r).unwrap()["limit"], json!(50));
    } else {
        panic!("expected Read");
    }

    // Double-null aliases and `overwrite: null` collapse without false conflict error.
    let (w_ok, _) = Operation::decode_with_stats_for_dialect(
        "Write",
        DialectKind::ClaudeCode,
        json!({ "file_path": "a.rs", "content": "ok", "overwrite": null, "cwd": null, "workdir": null }),
    )
    .expect("Write with overwrite:null and double-null cwd/workdir must decode cleanly");
    assert!(matches!(w_ok, Operation::Write(_)));

    // ClaudeCode `Shell.timeout < 100` hint recommends native `timeout`, not `timeout_ms`.
    let claude_tmo_err = Operation::decode_with_stats_for_dialect(
        "Shell",
        DialectKind::ClaudeCode,
        json!({ "command": "echo hi", "timeout": 30 }),
    )
    .expect_err("timeout < 100 must fail");
    assert!(
        claude_tmo_err.message.contains("via `timeout`")
            && !claude_tmo_err.message.contains("`timeout_ms`"),
        "ClaudeCode shell timeout error must project native `timeout`: {}",
        claude_tmo_err.message
    );

    // Antigravity `start_line: 0` + `end_line: 10` error names `start_line`, not `offset`.
    let agy_zero_err = Operation::decode_with_stats_for_dialect(
        "Read",
        DialectKind::Antigravity,
        json!({ "path": "a.rs", "start_line": 0, "end_line": 10 }),
    )
    .expect_err("start_line:0 + end_line:10 must fail");
    assert!(
        agy_zero_err.message.contains("`start_line`") && !agy_zero_err.message.contains("`offset`"),
        "Antigravity Read error must project `start_line`: {}",
        agy_zero_err.message
    );
}

#[tokio::test]
async fn claude_ls_file_path_alias_and_codex_outer_unknown_field_projection() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    let sub = work.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("note.txt"), "hello\n").unwrap();

    let home = ReachHome::new(dir.path().join("home"));
    fs::create_dir_all(home.root()).unwrap();
    let mut cfg = Config::for_home(&home, work.clone());
    cfg.advanced.dialect = DialectSetting::Auto;
    let mut store = Store::default();
    let (cid, tok) = store.issue("dev", "dev", vec!["*".into()], None).unwrap();
    store.credentials.get_mut(&cid).unwrap().roots = vec![work.clone()];
    store.save(&cfg.auth_file).unwrap();

    let mut hand = Hand::open(cfg).unwrap();
    hand.code_mode = Arc::new(CodeMode::with_worker_exe(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_reach"
    ))));
    let app = reach_core::http::router(hand, CancellationToken::new());

    // 1. ClaudeCode `tools.ls({ file_path: "sub" })` must not inject conflicting `path: "."`.
    let (st_ls, body_ls) = mcp_call(
        &app,
        "/mcp?surface=unified",
        &tok,
        &[("X-Reach-Dialect", "claude_code")],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": { "code": "return await tools.ls({ file_path: 'sub' });" }
        }),
    )
    .await;
    assert_eq!(st_ls, StatusCode::OK);
    assert_ne!(body_ls["result"]["isError"], json!(true), "{body_ls}");
    let ls_txt = body_ls["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(ls_txt.contains("note.txt"), "{ls_txt}");

    // 2. Codex outer unknown field `workdr` projects both expected fields and `Did you mean 'workdir'?`.
    let (st_bad, body_bad) = mcp_call(
        &app,
        "/mcp?surface=unified",
        &tok,
        &[("X-Reach-Dialect", "codex")],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": { "code": "return 1;", "workdr": "sub" }
        }),
    )
    .await;
    assert_eq!(st_bad, StatusCode::OK);
    assert_eq!(body_bad["result"]["isError"], json!(true), "{body_bad}");
    let bad_txt = body_bad["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        bad_txt.contains("Did you mean 'workdir'?")
            && bad_txt.contains("`workdir`")
            && !bad_txt.contains("`cwd`"),
        "Codex outer unknown field must project `workdir` without leaking `cwd`: {bad_txt}"
    );
}
