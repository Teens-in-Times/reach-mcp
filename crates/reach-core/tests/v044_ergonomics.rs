use reach_core::{
    Config,
    auth::{PathMode, Principal},
    code_mode::{CellStatus, CodeMode, ExecArgs},
    engine::Hand,
};
use serde_json::json;
use std::{fs, path::Path, sync::Arc};

fn setup_env(dir: &Path) -> (Hand, Principal, Principal, Principal) {
    let auth_path = dir.join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, tok_a) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .unwrap();
    let (_, tok_b) = store
        .issue("bob", "Bob", vec!["*".into()], Some(600))
        .unwrap();
    let (_, tok_wo) = store
        .issue("wo", "WriteOnly", vec!["write".into()], Some(600))
        .unwrap();
    for c in store.credentials.values_mut() {
        c.path_mode = Some(PathMode::Allow);
        c.roots = vec![dir.to_path_buf()];
        c.default_cwd = Some(dir.to_path_buf());
    }
    store.save(&auth_path).unwrap();
    let alice = store.authenticate(&tok_a).unwrap();
    let bob = store.authenticate(&tok_b).unwrap();
    let wo = store.authenticate(&tok_wo).unwrap();

    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": dir}))
            .expect("config via serde");
    cfg.auth_file = auth_path;
    cfg.state_dir = dir.join(".reach-data");
    cfg.default_cwd = dir.to_path_buf();
    let mut hand = Hand::open(cfg).expect("open Hand");
    hand.code_mode = Arc::new(CodeMode::with_worker_exe(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_reach"
    ))));
    (hand, alice, bob, wo)
}

fn expect_fail<T: serde::Serialize>(
    res: reach_core::error::Result<T>,
    ctx: &str,
) -> reach_core::error::Failure {
    match res {
        Err(e) => e,
        Ok(r) => panic!(
            "{ctx}: expected failure, got Ok({})",
            serde_json::to_string(&r).unwrap_or_default()
        ),
    }
}

fn cell_text(items: &[reach_core::code_mode::OutputItem]) -> String {
    items
        .iter()
        .filter_map(|i| match i {
            reach_core::code_mode::OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

#[tokio::test]
async fn v044_ws1_short_ids_draft_autobind_and_cross_tenant_proc_isolation() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("draft.txt"), "one\ntwo\nthree\n").unwrap();
    let (hand, alice, bob, _) = setup_env(dir.path());

    // 1. cell_id is c_<6hex>
    let cell = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: "1 + 1".into(),
                yield_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cell.status, CellStatus::Completed, "{cell:?}");
    assert_eq!(cell.cell_id.len(), 8, "expected c_<6hex>: {}", cell.cell_id);
    assert!(cell.cell_id.starts_with("c_"));

    // 2. draft_id is ed_<6hex> + auto-bind when draft_id is omitted or "last"
    let _ = hand
        .execute_for(&alice, "Read", json!({"path": "draft.txt"}))
        .await
        .unwrap();
    let stage = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "draft.txt",
                "edits": [
                    {"old_string": "one", "new_string": "ONE"},
                    {"old_string": "MISSING_HUNK", "new_string": "TWO"}
                ]
            }),
        )
        .await;
    let stage_reply = stage.expect("partial multi-hunk edit returns failed MutationReply");
    assert!(stage_reply.execution_failed());
    let stage_v = serde_json::to_value(&stage_reply).unwrap();
    let stage_recovery = stage_v["error"]["recovery"].as_str().unwrap_or("");
    let draft_marker = stage_recovery
        .split("draft_id: \"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("expected draft_id in recovery");
    assert_eq!(
        draft_marker.len(),
        9,
        "expected ed_<6hex>, got {draft_marker}"
    );
    assert!(draft_marker.starts_with("ed_"));

    // Resume WITHOUT draft_id (auto-binds sole active draft for alice)
    let resumed = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "patch": {"1": {"oldString": "two", "newString": "TWO"}}
            }),
        )
        .await
        .expect("omitted draft_id should auto-bind sole active draft");
    assert!(!resumed.execution_failed());
    assert_eq!(
        fs::read_to_string(dir.path().join("draft.txt")).unwrap(),
        "ONE\nTWO\nthree\n"
    );

    // 3. proc_id is p_<6hex>, prefix matching works for owner, cross-tenant gets NotFound
    #[cfg(windows)]
    let cmd = "echo READY_WS1; Start-Sleep -Seconds 20";
    #[cfg(not(windows))]
    let cmd = "echo READY_WS1; sleep 20";
    let opened = hand
        .execute_for(&alice, "ProcOpen", json!({"command": cmd, "pty": false}))
        .await
        .unwrap();
    let open_v = serde_json::to_value(&opened).unwrap();
    let pid = open_v["id"].as_str().unwrap().to_owned();
    assert_eq!(pid.len(), 8, "expected p_<6hex>, got {pid}");
    assert!(pid.starts_with("p_"));

    // 4-hex prefix works for owner (alice)
    let short_prefix = &pid[..6]; // "p_" + 4 hex
    let read_ok = hand
        .execute_for(
            &alice,
            "ProcRead",
            json!({"id": short_prefix, "wait_for": "READY_WS1", "wait_ms": 5_000}),
        )
        .await
        .expect("4-hex prefix should resolve owned proc");
    let read_v = serde_json::to_value(&read_ok).unwrap();
    assert!(
        serde_json::to_string(&read_v)
            .unwrap()
            .contains("READY_WS1")
    );

    // Cross-tenant (bob) gets uniform NotFound without ambiguity leak
    let bob_err = expect_fail(
        hand.execute_for(&bob, "ProcRead", json!({"id": short_prefix, "wait_ms": 50}))
            .await,
        "cross-tenant proc prefix must fail",
    );
    assert_eq!(bob_err.code, reach_core::error::Code::NotFound);

    // Close via short prefix
    let _ = hand
        .execute_for(
            &alice,
            "ProcSend",
            json!({"id": short_prefix, "close": true}),
        )
        .await
        .unwrap();

    // 4. recover({ id: "<6hex>" }) resolves owned task by 6-hex prefix
    let mut_v = serde_json::to_value(&resumed).unwrap();
    let task_id = mut_v["id"].as_str().unwrap();
    let hex6: String = task_id.chars().filter(|c| *c != '-').take(6).collect();
    let inspected = hand
        .execute_for(&alice, "Recover", json!({"id": hex6}))
        .await
        .expect("6-hex task prefix should resolve owned task");
    assert!(!inspected.execution_failed());

    let bob_rec = expect_fail(
        hand.execute_for(&bob, "Recover", json!({"id": hex6})).await,
        "cross-tenant recover prefix must return NotFound",
    );
    assert_eq!(bob_rec.code, reach_core::error::Code::NotFound);
}

#[tokio::test]
async fn v044_ws2_multi_statement_tail_return_and_syntax_error_line() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("greet.txt"), "hello tail return\n").unwrap();
    let (hand, alice, _, _) = setup_env(dir.path());

    // Multi-statement script with tail expression (no explicit `return`)
    let out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: "const p = \"greet.txt\";\nawait tools.read(p);".into(),
                yield_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let txt = cell_text(&out.items);
    assert!(
        txt.contains("hello tail return"),
        "expected implicit tail return output, got: {txt}"
    );

    // Trailing declaration produces no implicit return value
    let decl = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: "const a = 1;\nconst b = a + 2;".into(),
                yield_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(decl.status, CellStatus::Completed, "{decl:?}");
    assert!(cell_text(&decl.items).trim().is_empty());

    // Syntax error line number remains exact (line 3)
    let bad = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice,
            false,
            ExecArgs {
                code: "const a = 1;\nconst b = 2;\nconst c = (1 + ;".into(),
                yield_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bad.status, CellStatus::Failed);
    let err = bad.error.as_deref().unwrap_or("");
    assert!(
        err.contains("line 3"),
        "expected syntax error to preserve line 3, got: {err}"
    );
}

#[tokio::test]
async fn v044_ws3_transparent_aliases_non_enum_getters_and_stdlib() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("data.json"), "{\"k\":42}\n").unwrap();
    let (hand, alice, _, _) = setup_env(dir.path());

    let code = r#"
        const f = await tools.read_file("data.json");
        const g = await tools.rg("42");
        const s = await tools.bash("echo '{\"ok\":true}'");
        await sleep(5);
        const u = new URL("https://example.com/a/b?x=1&y=two");
        const sp = new URLSearchParams("a=1&b=2");
        let reqErr = "";
        try { require("fs"); } catch (e) { reqErr = String(e.message); };
        cd("sub");
        const cwdAfterCd = process.cwd();
        const relResolved = path.resolve("item.txt");
        const absResolved = path.resolve("/foo/bar", "../baz/qux/");
        cd("..");
        ({
            content: f.content.trim(),
            lines: f.lines.length,
            parsedRead: f.json().k,
            enumHasContent: Object.keys(f).includes("content"),
            grepCount: g.matches.length,
            shOk: s.ok,
            shExitCode: s.exitCode,
            shCode: s.code,
            shJson: s.json().ok,
            enumHasExitCode: Object.keys(s).includes("exitCode"),
            joined: path.join("a", "b", "../c.txt"),
            cwdAfterCd,
            relResolved,
            absResolved,
            base: path.basename("/foo/bar/baz.rs"),
            dir: path.dirname("/foo/bar/baz.rs"),
            ext: path.extname("baz.rs"),
            urlHost: u.hostname,
            urlX: u.searchParams.get("x"),
            spB: sp.get("b"),
            platform: typeof process.platform,
            reqTip: reqErr.includes("tools.read"),
        })
    "#;
    let out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice,
            false,
            ExecArgs {
                code: code.into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let v: serde_json::Value = serde_json::from_str(cell_text(&out.items).trim()).unwrap();
    assert_eq!(v["content"], "{\"k\":42}");
    assert_eq!(v["lines"], 1);
    assert_eq!(v["parsedRead"], 42);
    assert_eq!(v["enumHasContent"], false);
    assert_eq!(v["grepCount"], 1);
    assert_eq!(v["shOk"], true);
    assert_eq!(v["shExitCode"], 0);
    assert_eq!(v["shCode"], 0);
    assert_eq!(v["shJson"], true);
    assert_eq!(v["enumHasExitCode"], false);
    assert_eq!(v["joined"], "a/c.txt");
    assert_eq!(v["cwdAfterCd"], "sub");
    assert_eq!(v["relResolved"], "sub/item.txt");
    assert_eq!(v["absResolved"], "/foo/baz/qux");
    assert_eq!(v["base"], "baz.rs");
    assert_eq!(v["dir"], "/foo/bar");
    assert_eq!(v["ext"], ".rs");
    assert_eq!(v["urlHost"], "example.com");
    assert_eq!(v["urlX"], "1");
    assert_eq!(v["spB"], "2");
    assert_eq!(v["platform"], "string");
    assert_eq!(v["reqTip"], true);
}

#[tokio::test]
async fn v044_ws4_camel_case_glob_dir_grep_type_and_edit_aliases() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn HelloWorld() {}\n").unwrap();
    fs::write(dir.path().join("src/notes.txt"), "HelloWorld in txt\n").unwrap();
    let (hand, alice, _, _) = setup_env(dir.path());

    // Glob with `dir`
    let g = hand
        .execute_for(&alice, "Glob", json!({"dir": "src", "pattern": "*.rs"}))
        .await
        .unwrap();
    let gv = serde_json::to_value(&g).unwrap();
    assert_eq!(gv["matches"].as_array().unwrap().len(), 1, "{gv}");

    // Grep with `ignoreCase`, `contextLines`, `type: "rust"`
    let gr = hand
        .execute_for(
            &alice,
            "Grep",
            json!({
                "pattern": "helloworld",
                "ignoreCase": true,
                "contextLines": 1,
                "type": "rust"
            }),
        )
        .await
        .unwrap();
    let grv = serde_json::to_value(&gr).unwrap();
    let matches = grv["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "type: rust should filter out notes.txt");
    assert!(matches[0]["path"].as_str().unwrap().ends_with("lib.rs"));

    // Read with `numLines` + Edit with `target`/`replacement`
    let _ = hand
        .execute_for(&alice, "Read", json!({"path": "src/lib.rs", "numLines": 5}))
        .await
        .unwrap();
    let ed = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "src/lib.rs",
                "target": "HelloWorld",
                "replacement": "HelloReach"
            }),
        )
        .await
        .unwrap();
    assert!(!ed.execution_failed());
    assert!(
        fs::read_to_string(dir.path().join("src/lib.rs"))
            .unwrap()
            .contains("HelloReach")
    );
}

#[tokio::test]
async fn v044_ws5_shell_json_passthrough_pure_stdout_spill_and_occ_seeding() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/broken.rs"),
        "fn main() {\n    let x = bad_ident;\n}\n",
    )
    .unwrap();
    let (hand, alice, _, _) = setup_env(dir.path());

    // 1. Valid JSON stdout > 64 KiB passes through inline up to 512 KiB
    let json_cmd = if cfg!(windows) {
        "python -c \"import json; print(json.dumps({'items': ['x'*100 for _ in range(900)]}))\""
    } else {
        "python3 -c \"import json; print(json.dumps({'items': ['x'*100 for _ in range(900)]}))\""
    };
    let jr = hand
        .execute_for(&alice, "Sh", json!({"command": json_cmd}))
        .await
        .unwrap();
    let jv = serde_json::to_value(&jr).unwrap();
    let stdout_str = jv["stdout"].as_str().unwrap_or("");
    assert!(
        stdout_str.len() > 80_000,
        "expected >80KB JSON passthrough, got {} bytes",
        stdout_str.len()
    );
    assert!(jv.get("spill_key").is_none());
    let parsed: serde_json::Value = serde_json::from_str(stdout_str).expect("valid JSON");
    assert_eq!(parsed["items"].as_array().unwrap().len(), 900);

    // 2. Non-JSON stdout > 64 KiB with small stderr spills ONLY stdout (stderr intact)
    let big_cmd = if cfg!(windows) {
        "python -c \"import sys; sys.stdout.write('A'*90000); sys.stderr.write('STDERR_KEPT')\""
    } else {
        "python3 -c \"import sys; sys.stdout.write('A'*90000); sys.stderr.write('STDERR_KEPT')\""
    };
    let br = hand
        .execute_for(&alice, "Sh", json!({"command": big_cmd}))
        .await
        .unwrap();
    let bv = serde_json::to_value(&br).unwrap();
    assert_eq!(bv["stderr"].as_str(), Some("STDERR_KEPT"));
    assert!(bv["truncated"].as_bool() == Some(true));

    // 3. Failed shell command emitting `src/broken.rs:2:5` auto-seeds OCC for immediate Edit
    let err_cmd = if cfg!(windows) {
        "Write-Error 'src/broken.rs:2:5: cannot find value bad_ident'; exit 1"
    } else {
        "echo 'src/broken.rs:2:5: cannot find value bad_ident' >&2; exit 1"
    };
    let er = hand
        .execute_for(&alice, "Sh", json!({"command": err_cmd}))
        .await
        .unwrap();
    let ev = serde_json::to_value(&er).unwrap();
    assert!(
        ev["error_context"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected error_context snippet: {ev}"
    );
    // Edit WITHOUT any prior Read must succeed via auto-seeded OCC!
    let immediate_edit = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "src/broken.rs",
                "old_string": "bad_ident",
                "new_string": "42"
            }),
        )
        .await
        .expect("OCC seeded from error_context should allow immediate Edit");
    assert!(!immediate_edit.execution_failed());
    assert!(
        fs::read_to_string(dir.path().join("src/broken.rs"))
            .unwrap()
            .contains("let x = 42;")
    );
}

#[tokio::test]
async fn v044_ws6_line_number_self_heal_write_only_scrub_and_grep_def() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("heal.txt"), "alpha\nbeta\ngamma\n").unwrap();
    // Create a >400 line Rust file with many functions + calls
    let mut big_rs = String::new();
    for i in 1..=30 {
        let body = if i <= 8 { "target_fn();" } else { "let _ = 1;" };
        big_rs.push_str(&format!(
            "fn call_site_{i}() {{ {body} }}\n{}\n",
            "// filler\n".repeat(14)
        ));
    }
    big_rs.push_str("pub fn target_fn() -> i32 { 42 }\n");
    fs::write(dir.path().join("big.rs"), &big_rs).unwrap();

    let (hand, alice, _, write_only) = setup_env(dir.path());

    // 1. Line-number prefix self-heal with full scopes
    let _ = hand
        .execute_for(&alice, "Read", json!({"path": "heal.txt"}))
        .await
        .unwrap();
    let healed = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "heal.txt",
                "old_string": "1: alpha\n2: beta",
                "new_string": "ALPHA\nBETA"
            }),
        )
        .await
        .unwrap();
    let hv = serde_json::to_value(&healed).unwrap();
    assert_eq!(
        hv["files"][0]["matched_by"].as_str(),
        Some("line_number_stripped"),
        "{hv}"
    );

    // 2. Write-only (!can_read) scrubs matched_by and source lines on receipt
    let sha = {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(fs::read(dir.path().join("heal.txt")).unwrap())
        )
    };
    let wo_res = hand
        .execute_for(
            &write_only,
            "Edit",
            json!({
                "path": "heal.txt",
                "old_string": "1: ALPHA\n2: BETA",
                "new_string": "A1\nB2",
                "expected_sha256": &sha[..16]
            }),
        )
        .await
        .unwrap();
    let wov = serde_json::to_value(&wo_res).unwrap();
    assert!(
        wov["files"][0].get("matched_by").is_none(),
        "write-only receipt must scrub matched_by: {wov}"
    );
    assert!(
        wov.get("diff").is_none(),
        "write-only receipt must scrub diff: {wov}"
    );

    // 3. >400-line Rust file Read emits next_symbols bounded <= 800 bytes
    let read_big = hand
        .execute_for(&alice, "Read", json!({"path": "big.rs", "offset": 1}))
        .await
        .unwrap();
    let rbv = serde_json::to_value(&read_big).unwrap();
    let syms = rbv["next_symbols"]
        .as_array()
        .expect("expected next_symbols");
    assert!(
        syms.len() > 8,
        "expected >8 upcoming symbols on >400-line file"
    );
    let total_bytes: usize = syms
        .iter()
        .map(|s| s.as_str().unwrap_or("").len() + 2)
        .sum();
    assert!(
        total_bytes <= 800,
        "next_symbols exceeded 800B cap: {total_bytes}"
    );

    // 4. Grep hoists `def ` symbol definitions ahead of call sites
    let grep_res = hand
        .execute_for(&alice, "Grep", json!({"pattern": "target_fn"}))
        .await
        .unwrap();
    let grv = serde_json::to_value(&grep_res).unwrap();
    let first = &grv["matches"].as_array().unwrap()[0];
    assert!(
        first["enclosing_symbol"]
            .as_str()
            .is_some_and(|s| s.starts_with("def ")),
        "expected def match hoisted first, got: {first}"
    );
}

#[tokio::test]
async fn v044_ws8_cell_grouped_journal_rollback_and_drift_rejection() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "orig_a\n").unwrap();
    fs::write(dir.path().join("b.txt"), "orig_b\n").unwrap();
    let (hand, alice, _, _) = setup_env(dir.path());

    // Single cell mutates BOTH a.txt and b.txt
    let cell = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: r#"
                    await tools.read("a.txt");
                    await tools.read("b.txt");
                    await tools.edit({ path: "a.txt", old_string: "orig_a", new_string: "mod_a" });
                    await tools.edit({ path: "b.txt", old_string: "orig_b", new_string: "mod_b" });
                "#
                .into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cell.status, CellStatus::Completed, "{cell:?}");
    assert_eq!(
        fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "mod_a\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("b.txt")).unwrap(),
        "mod_b\n"
    );

    // Cell-grouped recover({ last: true, restore: true }) rolls back BOTH files!
    let restored = hand
        .execute_for(&alice, "Recover", json!({"last": true, "restore": true}))
        .await
        .expect("cell-grouped rollback should succeed");
    assert!(!restored.execution_failed());
    assert_eq!(
        fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "orig_a\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("b.txt")).unwrap(),
        "orig_b\n"
    );

    // Mutate again in a new cell, then introduce external drift on b.txt -> rollback must reject with Conflict
    let cell2 = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: r#"
                    await tools.read("a.txt");
                    await tools.read("b.txt");
                    await tools.edit({ path: "a.txt", old_string: "orig_a", new_string: "mod2_a" });
                    await tools.edit({ path: "b.txt", old_string: "orig_b", new_string: "mod2_b" });
                "#
                .into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(cell2.status, CellStatus::Completed, "{cell2:?}");
    fs::write(dir.path().join("b.txt"), "external_drift\n").unwrap();

    let drift_reply = hand
        .execute_for(&alice, "Recover", json!({"last": true, "restore": true}))
        .await
        .expect("drift rejection returns failed MutationReply");
    assert!(drift_reply.execution_failed());
    let drift_v = serde_json::to_value(&drift_reply).unwrap();
    assert_eq!(
        drift_v["error"]["code"].as_str(),
        Some("conflict"),
        "{drift_v}"
    );
    // Neither file should have been partially rolled back
    assert_eq!(
        fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "mod2_a\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("b.txt")).unwrap(),
        "external_drift\n"
    );
}
