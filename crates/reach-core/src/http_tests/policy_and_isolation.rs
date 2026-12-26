use super::*;

#[tokio::test]
async fn outer_tasks_inspects_file_mutation_task_and_rejects_poll_only_args() {
    let f = fixture(240);

    // Create a file-mutation task via Exec -> tools.write (v2.0 uses `id`, no `mode`).
    let write_res = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": "const r = await tools.write({ path: 'note.txt', content: 'hello\\n' }); text(r.id);"
        }),
    )
    .await;
    assert_ne!(write_res["result"]["isError"], true, "{write_res}");
    let raw_write = write_res["result"]["content"][0]["text"]
        .as_str()
        .expect("file mutation id");
    let task_id = raw_write
        .split_once("Output:\n")
        .map(|(_, body)| body)
        .unwrap_or(raw_write)
        .trim()
        .to_string();
    assert!(!task_id.is_empty());

    // v2.0 removes outer `Tasks` tool completely.
    let legacy_tasks = tool(&f, &f.a, "Tasks", json!({})).await;
    assert_eq!(legacy_tasks["error"]["code"], -32602, "{legacy_tasks}");

    // v2.0 `Wait({})` lists active cells and persistent procs, and rejects unknown legacy poll args.
    let listed = tool(&f, &f.a, "Wait", json!({})).await;
    assert_ne!(listed["result"]["isError"], true, "{listed}");
    let bad_wait = tool(&f, &f.a, "Wait", json!({"stdout_offset": 0})).await;
    assert_eq!(bad_wait["result"]["isError"], true, "{bad_wait}");
}

#[tokio::test]
async fn unauth_malformed_tokens_short_circuit_before_store_load_and_use_isolated_bucket() {
    // 1. Separate unauth bucket rate-limits failed/missing auth without affecting authenticated principals.
    let f = fixture(2);
    let fake_valid_fmt = format!("reach_{}.{}", "a".repeat(32), "0".repeat(64));

    // Exhaust unauth bucket with 2 invalid requests (1 missing + 1 malformed).
    assert_eq!(rpc(&f, None, "tools/list", json!({})).await.0, 401);
    assert_eq!(
        rpc(&f, Some("not-a-reach-token"), "tools/list", json!({}))
            .await
            .0,
        401
    );
    // 3rd unauth request (malformed OR valid-format wrong token) is rate-limited with Retry-After.
    let (status, _, headers) = rpc(&f, Some("still-malformed"), "tools/list", json!({})).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));
    let (status, _, headers) = rpc(&f, Some(&fake_valid_fmt), "tools/list", json!({})).await;
    assert_eq!(status, 429);
    assert!(headers.contains_key("retry-after"));

    // Legitimate authenticated principal still has its full independent bucket (2/min).
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 200);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 200);
    assert_eq!(rpc(&f, Some(&f.a), "tools/list", json!({})).await.0, 429);

    // 2. Missing/malformed tokens MUST short-circuit BEFORE `guard.auth.load().await`:
    // remove credentials.json so `load()` would fail with 503 if reached.
    let f2 = fixture(10);
    std::fs::remove_file(&f2.auth).unwrap();
    assert_eq!(
        rpc(&f2, None, "tools/list", json!({})).await.0,
        401,
        "missing Authorization must return 401 without calling auth.load()"
    );
    assert_eq!(
        rpc(&f2, Some("bad_format_token"), "tools/list", json!({}))
            .await
            .0,
        401,
        "malformed Bearer token must return 401 without calling auth.load()"
    );
    // By contrast, a syntactically valid 103-char reach_<32hex>.<64hex> token reaches auth.load() -> 503.
    assert_eq!(
        rpc(&f2, Some(&fake_valid_fmt), "tools/list", json!({}))
            .await
            .0,
        503
    );
}

#[tokio::test]
async fn http_path_mode_all_deny_and_self_protection_enforcement() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("workspace");
    let sibling = outer.path().join("sibling");
    let denied_dir = sibling.join("secret-zone");
    let protected_dir = outer.path().join("reach-private");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&denied_dir).unwrap();
    std::fs::create_dir_all(&protected_dir).unwrap();
    let sibling_file = sibling.join("hello.txt");
    let denied_file = denied_dir.join("blocked.txt");
    let protected_file = protected_dir.join("vault.txt");
    std::fs::write(&sibling_file, "SIBLING_OK").unwrap();
    std::fs::write(&denied_file, "DENIED_SECRET").unwrap();
    std::fs::write(&protected_file, "PROTECTED_SECRET").unwrap();

    let auth = protected_dir.join("credentials.json");
    let mut store = Store::default();
    let (all_id, tok_all) = store
        .issue("yolo", "YOLO", vec!["*".into()], Some(600))
        .unwrap();
    store.credentials.get_mut(&all_id).unwrap().path_mode = Some(crate::auth::PathMode::All);
    let (deny_id, tok_deny) = store
        .issue("denier", "Denier", vec!["*".into()], Some(600))
        .unwrap();
    {
        let c = store.credentials.get_mut(&deny_id).unwrap();
        c.path_mode = Some(crate::auth::PathMode::Deny);
        c.denied_paths = vec![denied_dir.clone()];
    }
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: workspace.clone(),
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![protected_dir.clone()],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (protected_dir.join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth.clone(),
        state_dir: protected_dir.join("state"),
        tickets_file: (protected_dir.join("state")).join("login-tickets.json"),
    };
    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root: outer,
        a: tok_all.clone(),
        b: tok_deny.clone(),
        read: tok_deny.clone(),
        auth: auth.clone(),
    };

    // 1. PathMode::All reads sibling outside default_cwd, still denies auth_file & protected_dir.
    let all_read = tool(
        &f,
        &tok_all,
        "Explore",
        json!({
            "code": format!(
                "const ok = await tools.read({{ path: {} }}); let authErr = '', protErr = ''; try {{ await tools.read({{ path: {} }}); }} catch (e) {{ authErr = e.code; }} try {{ await tools.read({{ path: {} }}); }} catch (e) {{ protErr = e.code; }} text(JSON.stringify({{ text: ok.text, authErr, protErr }}));",
                serde_json::to_string(&sibling_file).unwrap(),
                serde_json::to_string(&auth).unwrap(),
                serde_json::to_string(&protected_file).unwrap(),
            )
        }),
    )
    .await;
    let txt = all_read["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("SIBLING_OK"), "{txt}");
    assert!(txt.contains("\"authErr\":\"permission_denied\""), "{txt}");
    assert!(txt.contains("\"protErr\":\"permission_denied\""), "{txt}");

    // 2. PathMode::Deny reads sibling, blocks denied_dir in Read/Glob/Grep/Dir listing.
    let deny_check = tool(
        &f,
        &tok_deny,
        "Explore",
        json!({
            "code": format!(
                "const ok = await tools.read({{ path: {} }}); let dErr = ''; try {{ await tools.read({{ path: {} }}); }} catch (e) {{ dErr = e.code; }} const gl = await tools.glob({{ cwd: {}, pattern: '**/*' }}); const gr = await tools.grep({{ cwd: {}, pattern: 'DENIED_SECRET' }}); const info = await tools.info({{}}); text(JSON.stringify({{ text: ok.text, dErr, glob: gl.matches.map(m => m.path), grepCount: gr.matches.length, pathMode: info.path_mode, deniedCount: (info.denied_paths || []).length }}));",
                serde_json::to_string(&sibling_file).unwrap(),
                serde_json::to_string(&denied_file).unwrap(),
                serde_json::to_string(&sibling).unwrap(),
                serde_json::to_string(&sibling).unwrap(),
            )
        }),
    )
    .await;
    let dtxt = deny_check["result"]["content"][0]["text"].as_str().unwrap();
    assert!(dtxt.contains("SIBLING_OK"), "{dtxt}");
    assert!(dtxt.contains("\"dErr\":\"permission_denied\""), "{dtxt}");
    assert!(!dtxt.contains("blocked.txt"), "{dtxt}");
    assert!(dtxt.contains("\"grepCount\":0"), "{dtxt}");
    assert!(dtxt.contains("\"pathMode\":\"deny\""), "{dtxt}");
    assert!(dtxt.contains("\"deniedCount\":1"), "{dtxt}");

    // 3. Filesystem root deletion under PathMode::All is refused.
    let fs_root = workspace.ancestors().last().expect("fs root").to_path_buf();
    let root_del = tool(
        &f,
        &tok_all,
        "Exec",
        json!({
            "code": format!(
                "try {{ await tools.delete({{ path: {}, empty_dir: true }}); text('UNEXPECTED_OK'); }} catch (e) {{ text(e.code + ':' + e.message); }}",
                serde_json::to_string(&fs_root).unwrap()
            )
        }),
    )
    .await;
    let rtxt = root_del["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        (rtxt.contains("permission_denied") || rtxt.contains("invalid_arguments"))
            && !rtxt.contains("UNEXPECTED_OK"),
        "{rtxt}"
    );
}

#[tokio::test]
async fn http_cleaned_path_uri_tilde_whitespace_still_enforces_policy() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("workspace");
    let outside = outer.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let allowed_file = workspace.join("allowed.txt");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&allowed_file, "INSIDE_OK\n").unwrap();
    std::fs::write(&outside_file, "OUTSIDE_SECRET\n").unwrap();

    let auth = outer.path().join("credentials.json");
    let mut store = Store::default();
    let (allow_id, tok_allow) = store
        .issue("scoped", "Scoped", vec!["*".into()], Some(600))
        .unwrap();
    {
        let c = store.credentials.get_mut(&allow_id).unwrap();
        c.path_mode = Some(crate::auth::PathMode::Allow);
        c.roots = vec![workspace.clone()];
    }
    store.save(&auth).unwrap();

    let config = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: workspace.clone(),
        shell: Default::default(),
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (outer.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: auth.clone(),
        state_dir: outer.path().join("state"),
        tickets_file: (outer.path().join("state")).join("login-tickets.json"),
    };
    let hand = Hand::open(config).unwrap();
    let f = Fixture {
        app: crate::http::router(hand, CancellationToken::new()),
        root: outer,
        a: tok_allow.clone(),
        b: tok_allow.clone(),
        read: tok_allow.clone(),
        auth,
    };

    let to_file_url = |p: &std::path::Path| {
        let canon = crate::policy::clean_path(&std::fs::canonicalize(p).unwrap());
        let s = canon
            .to_string_lossy()
            .replace('\\', "/")
            .replace(' ', "%20");
        if s.starts_with('/') {
            format!("file://{s}")
        } else {
            format!("file:///{s}")
        }
    };
    let allowed_uri = format!("  {}  ", to_file_url(&allowed_file));
    let outside_uri = format!("  {}  ", to_file_url(&outside_file));

    // 1. Read probes via Explore: valid workspace file:// URI succeeds; escaped file:///etc/passwd,
    //    outside workspace file:// URI, and ~/... are 100% rejected by Policy.
    let probe = tool(
        &f,
        &tok_allow,
        "Explore",
        json!({
            "code": format!(
                r#"
                const ok = await tools.read({{ path: {allowed_uri} }});
                let etcErr = "", outErr = "", tildeErr = "";
                try {{ await tools.read({{ path: "  file:///etc/passwd  " }}); }} catch (e) {{ etcErr = e.code; }}
                try {{ await tools.read({{ path: {outside_uri} }}); }} catch (e) {{ outErr = e.code; }}
                try {{ await tools.read({{ path: "  ~/reach_outside_probe.txt  " }}); }} catch (e) {{ tildeErr = e.code; }}
                text(JSON.stringify({{ text: ok.text, etcErr, outErr, tildeErr }}));
                "#,
                allowed_uri = serde_json::to_string(&allowed_uri).unwrap(),
                outside_uri = serde_json::to_string(&outside_uri).unwrap(),
            )
        }),
    )
    .await;
    assert_eq!(probe["result"]["isError"], false, "{probe}");
    let v = cell_json(&probe);
    assert!(v["text"].as_str().unwrap().contains("INSIDE_OK"), "{v}");
    assert_eq!(v["etcErr"], "permission_denied", "{v}");
    assert_eq!(v["outErr"], "permission_denied", "{v}");
    assert_eq!(v["tildeErr"], "permission_denied", "{v}");

    // 2. Mutation probe via Exec using alias `file_path` + cleaned outside URI is also rejected by Policy.
    let write_probe = tool(
        &f,
        &tok_allow,
        "Exec",
        json!({
            "code": format!(
                r#"
                let writeErr = "";
                try {{
                    await tools.write({{ file_path: {outside_uri}, text: "pwned\n" }});
                }} catch (e) {{
                    writeErr = e.code;
                }}
                text(JSON.stringify({{ writeErr }}));
                "#,
                outside_uri = serde_json::to_string(&outside_uri).unwrap(),
            )
        }),
    )
    .await;
    assert_eq!(write_probe["result"]["isError"], false, "{write_probe}");
    let wv = cell_json(&write_probe);
    assert_eq!(wv["writeErr"], "permission_denied", "{wv}");
    assert_eq!(
        std::fs::read_to_string(&outside_file).unwrap(),
        "OUTSIDE_SECRET\n"
    );
}

#[tokio::test]
async fn http_implicit_occ_cross_principal_strict_isolation() {
    let f = fixture(240);
    let shared = f.root.path().join("shared.txt");
    std::fs::write(&shared, "v1\ncommon\n").unwrap();

    // 1. Principal A reads shared.txt; Principal B has NOT read it and MUST NOT piggyback on A's cache.
    let a_read = tool(
        &f,
        &f.a,
        "Explore",
        json!({ "code": r#"const r = await tools.read("shared.txt"); text(JSON.stringify({ ok: r.text.includes("v1") }));"# }),
    )
    .await;
    assert_eq!(cell_json(&a_read)["ok"], true, "{a_read}");

    let b_no_read_edit = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.edit({ path: "shared.txt", old_string: "v1", new_string: "from_b" });
                    text(JSON.stringify({ ok: true }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, code: e.code, msg: e.message }));
                }
            "#
        }),
    )
    .await;
    let b_no_read = cell_json(&b_no_read_edit);
    assert_eq!(b_no_read["ok"], false, "{b_no_read}");
    assert_eq!(b_no_read["code"], "invalid_arguments", "{b_no_read}");
    assert!(
        b_no_read["msg"]
            .as_str()
            .unwrap_or("")
            .contains("Read the file first in this session (then omit expected_sha256 to use the cached SHA-256; writes/edits auto-cache it too), or pass expected_sha256 explicitly."),
        "{b_no_read}"
    );
    assert_eq!(std::fs::read_to_string(&shared).unwrap(), "v1\ncommon\n");

    // 2. Principal B reads v1; Principal A then edits v1 -> v2 without SHA (updates A's cache only).
    let b_read = tool(
        &f,
        &f.b,
        "Explore",
        json!({ "code": r#"const r = await tools.read("shared.txt"); text(JSON.stringify({ ok: r.text.includes("v1") }));"# }),
    )
    .await;
    assert_eq!(cell_json(&b_read)["ok"], true, "{b_read}");

    let a_edit1 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const res = await tools.edit({ path: "shared.txt", old_string: "v1", new_string: "v2_by_a" });
                text(JSON.stringify({ status: res.status }));
            "#
        }),
    )
    .await;
    assert_eq!(cell_json(&a_edit1)["status"], "completed", "{a_edit1}");
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v2_by_a\ncommon\n"
    );

    // 3. Principal B's cache still holds v1 (NOT synced by A's write), so B's SHA-less Edit detects Conflict + diff.
    let b_stale_edit = tool(
        &f,
        &f.b,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.edit({ path: "shared.txt", old_string: "v2_by_a", new_string: "v3_by_b" });
                    text(JSON.stringify({ ok: true }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, code: e.code, recovery: e.recovery || "" }));
                }
            "#
        }),
    )
    .await;
    let b_stale = cell_json(&b_stale_edit);
    assert_eq!(b_stale["ok"], false, "{b_stale}");
    assert_eq!(b_stale["code"], "conflict", "{b_stale}");
    assert!(
        b_stale["recovery"]
            .as_str()
            .unwrap_or("")
            .contains("+v2_by_a"),
        "expected conflict diff for B: {b_stale}"
    );
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v2_by_a\ncommon\n"
    );

    // 4. Principal A's own cache WAS synced to v2, so A's consecutive SHA-less Edit succeeds.
    let a_edit2 = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"
                const res = await tools.edit({ path: "shared.txt", old_string: "v2_by_a", new_string: "v3_by_a" });
                text(JSON.stringify({ status: res.status }));
            "#
        }),
    )
    .await;
    assert_eq!(cell_json(&a_edit2)["status"], "completed", "{a_edit2}");
    assert_eq!(
        std::fs::read_to_string(&shared).unwrap(),
        "v3_by_a\ncommon\n"
    );
}

#[tokio::test]
async fn p0_tool_responses_omit_structured_content_across_all_outer_tools() {
    let f = fixture(240);

    let assert_no_sc = |label: &str, resp: &Value, expected_error: bool| -> String {
        assert!(
            resp["result"].get("structuredContent").is_none(),
            "{label}: wire response must omit structuredContent: {resp}"
        );
        assert_eq!(
            resp["result"]["isError"], expected_error,
            "{label}: unexpected isError: {resp}"
        );
        result_text(resp).to_string()
    };

    // 1. Explore: success + runtime error + invalid_arguments
    let explore_ok = tool(
        &f,
        &f.a,
        "Explore",
        json!({"code": "text('p0-explore-ok');"}),
    )
    .await;
    let txt = assert_no_sc("Explore ok", &explore_ok, false);
    assert!(
        txt.starts_with("Script succeeded\n") && txt.contains("p0-explore-ok"),
        "{txt}"
    );

    let explore_err = tool(
        &f,
        &f.a,
        "Explore",
        json!({"code": "throw new Error('boom-explore');"}),
    )
    .await;
    let txt = assert_no_sc("Explore runtime err", &explore_err, true);
    assert!(
        txt.starts_with("Script failed\n") && txt.contains("boom-explore"),
        "{txt}"
    );

    let explore_bad = tool(&f, &f.a, "Explore", json!({})).await;
    let txt = assert_no_sc("Explore invalid args", &explore_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 2. Exec: completed + yielded + invalid_arguments
    let exec_ok = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": r#"const r = await tools.write({ path: "p0.txt", content: "ok" }); text(JSON.stringify({ id: r.id }));"#
        }),
    )
    .await;
    let txt = assert_no_sc("Exec ok", &exec_ok, false);
    assert!(txt.starts_with("Script succeeded\n"), "{txt}");
    let _write_tid = cell_json(&exec_ok)["id"].as_str().unwrap().to_string();

    let exec_yield = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": "text('p0-yielded'); yield_control(); await new Promise(r => setTimeout(r, 15000));",
            "yield_ms": 5000
        }),
    )
    .await;
    let txt = assert_no_sc("Exec yielded", &exec_yield, false);
    assert!(
        txt.contains("Script running with id ")
            && txt.contains("Call Wait({ id:")
            && txt.contains("p0-yielded"),
        "{txt}"
    );
    let cell_id = yielded_cell_id(&exec_yield);

    let exec_bad = tool(&f, &f.a, "Exec", json!({"unknown_field": 1})).await;
    let txt = assert_no_sc("Exec invalid args", &exec_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 3. Wait: list (no id) + wait cell + wait proc + error (not_found + invalid_arguments)
    let wait_list = tool(&f, &f.a, "Wait", json!({})).await;
    let txt = assert_no_sc("Wait list", &wait_list, false);
    assert!(txt.contains(&cell_id), "{txt}");

    let wait_ok = tool(&f, &f.a, "Wait", json!({"id": cell_id, "wait_ms": 50})).await;
    let txt = assert_no_sc("Wait ok", &wait_ok, false);
    assert!(
        txt.contains(&format!("Script running with id {cell_id}")),
        "{txt}"
    );

    let wait_missing = tool(&f, &f.a, "Wait", json!({"id": "c_deadbeef0000"})).await;
    let txt = assert_no_sc("Wait not_found", &wait_missing, true);
    assert!(
        txt.contains("[Error: not_found]") && txt.contains("Hint:"),
        "{txt}"
    );

    let wait_bad = tool(&f, &f.a, "Wait", json!({"bogus": 1})).await;
    let txt = assert_no_sc("Wait invalid args", &wait_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    // 4. Persistent proc_open -> Wait(p_*) + Cancel(p_*)
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 30";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";
    let proc_bg = tool(
        &f,
        &f.a,
        "Exec",
        json!({
            "code": format!(
                "const r = await tools.proc_open({{ command: {}, pty: false }}); text(JSON.stringify({{ id: r.id }}));",
                serde_json::to_string(sleep_cmd).unwrap()
            )
        }),
    )
    .await;
    assert_no_sc("Exec spawn proc", &proc_bg, false);
    let proc_id = cell_json(&proc_bg)["id"].as_str().unwrap().to_string();

    let wait_proc = tool(&f, &f.a, "Wait", json!({"id": proc_id, "wait_ms": 50})).await;
    let txt = assert_no_sc("Wait proc", &wait_proc, false);
    assert!(txt.contains(&proc_id), "{txt}");

    // 5. Cancel: error (invalid_arguments, not_found, permission_denied) + success (cell & proc)
    let cancel_bad = tool(&f, &f.a, "Cancel", json!({})).await;
    let txt = assert_no_sc("Cancel invalid args", &cancel_bad, true);
    assert!(
        txt.contains("[Error: invalid_arguments]") && txt.contains("Hint: Signature:"),
        "{txt}"
    );

    let cancel_ro = tool(&f, &f.read, "Cancel", json!({"id": proc_id})).await;
    let txt = assert_no_sc("Cancel permission_denied", &cancel_ro, true);
    assert!(
        txt.contains("[Error: permission_denied]") && txt.contains("Hint:"),
        "{txt}"
    );

    let cancel_missing = tool(&f, &f.b, "Cancel", json!({"id": cell_id})).await;
    let txt = assert_no_sc("Cancel not_found", &cancel_missing, true);
    assert!(
        txt.contains("[Error: not_found]") && txt.contains("Hint:"),
        "{txt}"
    );

    let cancel_cell = tool(&f, &f.a, "Cancel", json!({"id": cell_id})).await;
    let txt = assert_no_sc("Cancel cell ok", &cancel_cell, false);
    assert!(txt.starts_with("Script terminated\n"), "{txt}");

    let cancel_proc = tool(&f, &f.a, "Cancel", json!({"id": proc_id})).await;
    let txt = assert_no_sc("Cancel proc ok", &cancel_proc, false);
    assert!(txt.contains(&proc_id), "{txt}");
}

#[tokio::test]
async fn write_only_existing_file_conflict_is_scrubbed_over_http() {
    let f = fixture(240);
    let mut store = Store::load(&f.auth).unwrap();
    let (_, writer) = store
        .issue("wo-conflict", "WriteOnly", vec!["write".into()], Some(600))
        .unwrap();
    store.save(&f.auth).unwrap();

    std::fs::write(f.root.path().join("existing.txt"), "line1\nline2\n").unwrap();

    let res = tool(
        &f,
        &writer,
        "Exec",
        json!({
            "code": r#"
                try {
                    await tools.write({ path: "existing.txt", content: "overwrite\n" });
                    text(JSON.stringify({ ok: true }));
                } catch (e) {
                    text(JSON.stringify({ ok: false, code: e.code, msg: e.message, recovery: e.recovery || "" }));
                }
            "#
        }),
    )
    .await;
    let payload = cell_json(&res);
    assert_eq!(payload["ok"], false, "{payload}");
    assert_eq!(payload["code"], "conflict", "{payload}");
    let msg = payload["msg"].as_str().unwrap_or("");
    assert!(msg.starts_with("[Write failed]\n"), "{payload}");
    assert!(!msg.contains("task="), "{payload}");
    assert!(msg.contains("Target file already exists"), "{payload}");
    let serialized = payload.to_string();
    assert!(!serialized.contains("current v="), "{serialized}");
    assert!(!serialized.contains("lines"), "{serialized}");
    assert!(!serialized.contains("auto-cache"), "{serialized}");
}
