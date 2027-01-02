use crate::common;

use common::{
    HandFixture, PrincipalSpec, PythonProcBuilder, TestWorkspaceBuilder, cell_text, sha256_hex,
};
use reach_core::{
    auth::Principal,
    code_mode::{CellStatus, ExecArgs},
};
use serde_json::json;

fn setup_v044(ws: TestWorkspaceBuilder) -> (HandFixture, Principal, Principal, Principal) {
    let fx = HandFixture::with_workspace(ws.build());
    let mut issued = fx.issue_persisted(&[
        PrincipalSpec::alice(),
        PrincipalSpec::bob(),
        PrincipalSpec::custom("wo", &["write"]),
    ]);
    let (wo, _) = issued.pop().expect("wo");
    let (bob, _) = issued.pop().expect("bob");
    let (alice, _) = issued.pop().expect("alice");
    (fx, alice, bob, wo)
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

#[tokio::test]
async fn v044_ws1_short_ids_draft_autobind_and_cross_tenant_proc_isolation() {
    let (fx, alice, bob, _) =
        setup_v044(TestWorkspaceBuilder::new().file_utf8("draft.txt", "one\ntwo\nthree\n"));

    // 1. cell_id is c_<6hex>
    let cell = fx
        .run_cell_raw(
            &alice,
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
    let _ = fx
        .exec_ok(&alice, "Read", json!({"path": "draft.txt"}))
        .await;
    let stage_err = fx
        .exec_err(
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
    let draft_marker = stage_err
        .recovery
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
    let mut_v = fx
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "patch": {"1": {"oldString": "two", "newString": "TWO"}}
            }),
        )
        .await;
    assert_eq!(fx.workspace.read_utf8("draft.txt"), "ONE\nTWO\nthree\n");

    // 3. proc_id is p_<6hex>, prefix matching works for owner, cross-tenant gets NotFound
    // Zero-sleep child: emits READY_WS1 and parks on stdin EOF until closed via ProcSend.
    let proc_args = PythonProcBuilder::new()
        .emit_ready("READY_WS1")
        .park_until_stdin_eof()
        .into_json_args(false);
    let open_v = fx.exec_ok(&alice, "ProcOpen", proc_args).await;
    let pid = open_v["id"].as_str().unwrap().to_owned();
    assert_eq!(pid.len(), 8, "expected p_<6hex>, got {pid}");
    assert!(pid.starts_with("p_"));

    // 4-hex prefix works for owner (alice)
    let short_prefix = &pid[..6]; // "p_" + 4 hex
    let read_v = fx
        .exec_ok(
            &alice,
            "ProcRead",
            json!({"id": short_prefix, "wait_for": "READY_WS1", "wait_ms": 5_000}),
        )
        .await;
    assert!(
        serde_json::to_string(&read_v)
            .unwrap()
            .contains("READY_WS1")
    );

    // Cross-tenant (bob) gets uniform NotFound without ambiguity leak
    let bob_err = expect_fail(
        fx.hand
            .execute_for(&bob, "ProcRead", json!({"id": short_prefix, "wait_ms": 50}))
            .await,
        "cross-tenant proc prefix must fail",
    );
    assert_eq!(bob_err.code, reach_core::error::Code::NotFound);

    // Close via short prefix
    let _ = fx
        .exec_ok(
            &alice,
            "ProcSend",
            json!({"id": short_prefix, "close": true}),
        )
        .await;

    // 4. recover({ id: "<6hex>" }) resolves owned task by 6-hex prefix
    let task_id = mut_v["id"].as_str().unwrap();
    let hex6: String = task_id.chars().filter(|c| *c != '-').take(6).collect();
    let _ = fx.exec_ok(&alice, "Recover", json!({"id": hex6})).await;

    let bob_rec = expect_fail(
        fx.hand
            .execute_for(&bob, "Recover", json!({"id": hex6}))
            .await,
        "cross-tenant recover prefix must return NotFound",
    );
    assert_eq!(bob_rec.code, reach_core::error::Code::NotFound);
}

#[tokio::test]
async fn v044_ws2_multi_statement_tail_return_and_syntax_error_line() {
    let (fx, alice, _, _) =
        setup_v044(TestWorkspaceBuilder::new().file_utf8("greet.txt", "hello tail return\n"));

    // Multi-statement script with tail expression (no explicit `return`)
    let (status, txt) = fx
        .run_cell(
            &alice,
            "const p = \"greet.txt\";\nawait tools.read(p);",
            None,
        )
        .await;
    assert_eq!(status, CellStatus::Completed);
    assert!(
        txt.contains("hello tail return"),
        "expected implicit tail return output, got: {txt}"
    );

    // Trailing declaration produces no implicit return value
    let (decl_status, decl_txt) = fx
        .run_cell(&alice, "const a = 1;\nconst b = a + 2;", None)
        .await;
    assert_eq!(decl_status, CellStatus::Completed);
    assert!(decl_txt.trim().is_empty());

    // Syntax error line number remains exact (line 3)
    let bad = fx
        .run_cell_raw(
            &alice,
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
    let (fx, alice, _, _) =
        setup_v044(TestWorkspaceBuilder::new().file_utf8("data.json", "{\"k\":42}\n"));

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
    let out = fx
        .run_cell_raw(
            &alice,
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
    let (fx, alice, _, _) = setup_v044(
        TestWorkspaceBuilder::new()
            .file_utf8("src/lib.rs", "pub fn HelloWorld() {}\n")
            .file_utf8("src/notes.txt", "HelloWorld in txt\n"),
    );

    // Glob with `dir`
    let gv = fx
        .exec_ok(&alice, "Glob", json!({"dir": "src", "pattern": "*.rs"}))
        .await;
    assert_eq!(gv["matches"].as_array().unwrap().len(), 1, "{gv}");

    // Grep with `ignoreCase`, `contextLines`, `type: "rust"`
    let grv = fx
        .exec_ok(
            &alice,
            "Grep",
            json!({
                "pattern": "helloworld",
                "ignoreCase": true,
                "contextLines": 1,
                "type": "rust"
            }),
        )
        .await;
    let matches = grv["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "type: rust should filter out notes.txt");
    assert!(matches[0]["path"].as_str().unwrap().ends_with("lib.rs"));

    // Read with `numLines` + Edit with `target`/`replacement`
    let _ = fx
        .exec_ok(&alice, "Read", json!({"path": "src/lib.rs", "numLines": 5}))
        .await;
    let _ = fx
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "path": "src/lib.rs",
                "target": "HelloWorld",
                "replacement": "HelloReach"
            }),
        )
        .await;
    assert!(fx.workspace.read_utf8("src/lib.rs").contains("HelloReach"));
}

#[tokio::test]
async fn v044_ws5_shell_json_passthrough_pure_stdout_spill_and_occ_seeding() {
    let (fx, alice, _, _) = setup_v044(
        TestWorkspaceBuilder::new()
            .file_utf8("src/broken.rs", "fn main() {\n    let x = bad_ident;\n}\n"),
    );

    // 1. Valid JSON stdout > 64 KiB passes through inline up to 512 KiB
    let json_cmd = format!(
        "{} -c \"import json; print(json.dumps({{'items': ['x'*100 for _ in range(900)]}}))\"",
        common::python_bin()
    );
    let jv = fx.exec_ok(&alice, "Sh", json!({"command": json_cmd})).await;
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
    let big_cmd = format!(
        "{} -c \"import sys; sys.stdout.write('A'*90000); sys.stderr.write('STDERR_KEPT')\"",
        common::python_bin()
    );
    let bv = fx.exec_ok(&alice, "Sh", json!({"command": big_cmd})).await;
    assert_eq!(bv["stderr"].as_str(), Some("STDERR_KEPT"));
    assert!(bv["truncated"].as_bool() == Some(true));

    // 3. Failed shell command emitting `src/broken.rs:2:5` auto-seeds OCC for immediate Edit
    let err_cmd = if cfg!(windows) {
        "Write-Error 'src/broken.rs:2:5: cannot find value bad_ident'; exit 1"
    } else {
        "echo 'src/broken.rs:2:5: cannot find value bad_ident' >&2; exit 1"
    };
    let ev = fx.exec_ok(&alice, "Sh", json!({"command": err_cmd})).await;
    assert!(
        ev["error_context"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected error_context snippet: {ev}"
    );
    // Edit WITHOUT any prior Read must succeed via auto-seeded OCC!
    let _ = fx
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "path": "src/broken.rs",
                "old_string": "bad_ident",
                "new_string": "42"
            }),
        )
        .await;
    assert!(
        fx.workspace
            .read_utf8("src/broken.rs")
            .contains("let x = 42;")
    );
}

#[tokio::test]
async fn v044_ws6_line_number_self_heal_write_only_scrub_and_grep_def() {
    let mut big_rs = String::new();
    for i in 1..=30 {
        let body = if i <= 8 { "target_fn();" } else { "let _ = 1;" };
        big_rs.push_str(&format!(
            "fn call_site_{i}() {{ {body} }}\n{}\n",
            "// filler\n".repeat(14)
        ));
    }
    big_rs.push_str("pub fn target_fn() -> i32 { 42 }\n");

    let (fx, alice, _, write_only) = setup_v044(
        TestWorkspaceBuilder::new()
            .file_utf8("heal.txt", "alpha\nbeta\ngamma\n")
            .file_utf8("big.rs", &big_rs),
    );

    // 1. Line-number prefix self-heal with full scopes
    let _ = fx
        .exec_ok(&alice, "Read", json!({"path": "heal.txt"}))
        .await;
    let hv = fx
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "path": "heal.txt",
                "old_string": "1: alpha\n2: beta",
                "new_string": "ALPHA\nBETA"
            }),
        )
        .await;
    assert_eq!(
        hv["files"][0]["matched_by"].as_str(),
        Some("line_number_stripped"),
        "{hv}"
    );

    // 2. Write-only (!can_read) scrubs matched_by and source lines on receipt
    let sha = sha256_hex(&fx.workspace.read_bytes("heal.txt"));
    let wov = fx
        .exec_ok(
            &write_only,
            "Edit",
            json!({
                "path": "heal.txt",
                "old_string": "1: ALPHA\n2: BETA",
                "new_string": "A1\nB2",
                "expected_sha256": &sha[..16]
            }),
        )
        .await;
    assert!(
        wov["files"][0].get("matched_by").is_none(),
        "write-only receipt must scrub matched_by: {wov}"
    );
    assert!(
        wov.get("diff").is_none(),
        "write-only receipt must scrub diff: {wov}"
    );

    // 3. >400-line Rust file Read emits next_symbols bounded <= 800 bytes
    let rbv = fx
        .exec_ok(&alice, "Read", json!({"path": "big.rs", "offset": 1}))
        .await;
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
    let grv = fx
        .exec_ok(&alice, "Grep", json!({"pattern": "target_fn"}))
        .await;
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
    let (fx, alice, _, _) = setup_v044(
        TestWorkspaceBuilder::new()
            .file_utf8("a.txt", "orig_a\n")
            .file_utf8("b.txt", "orig_b\n"),
    );

    // Single cell mutates BOTH a.txt and b.txt
    let (st1, _) = fx
        .run_cell(
            &alice,
            r#"
                await tools.read("a.txt");
                await tools.read("b.txt");
                await tools.edit({ path: "a.txt", old_string: "orig_a", new_string: "mod_a" });
                await tools.edit({ path: "b.txt", old_string: "orig_b", new_string: "mod_b" });
            "#,
            None,
        )
        .await;
    assert_eq!(st1, CellStatus::Completed);
    assert_eq!(fx.workspace.read_utf8("a.txt"), "mod_a\n");
    assert_eq!(fx.workspace.read_utf8("b.txt"), "mod_b\n");

    // Cell-grouped recover({ last: true, restore: true }) rolls back BOTH files!
    let _ = fx
        .exec_ok(&alice, "Recover", json!({"last": true, "restore": true}))
        .await;
    assert_eq!(fx.workspace.read_utf8("a.txt"), "orig_a\n");
    assert_eq!(fx.workspace.read_utf8("b.txt"), "orig_b\n");

    // Mutate again in a new cell, then introduce external drift on b.txt -> rollback must reject with Conflict
    let (st2, _) = fx
        .run_cell(
            &alice,
            r#"
                await tools.read("a.txt");
                await tools.read("b.txt");
                await tools.edit({ path: "a.txt", old_string: "orig_a", new_string: "mod2_a" });
                await tools.edit({ path: "b.txt", old_string: "orig_b", new_string: "mod2_b" });
            "#,
            None,
        )
        .await;
    assert_eq!(st2, CellStatus::Completed);
    fx.workspace.write_utf8("b.txt", "external_drift\n");

    let drift_err = fx
        .exec_err(&alice, "Recover", json!({"last": true, "restore": true}))
        .await;
    assert_eq!(drift_err.code, "conflict", "{:?}", drift_err.raw);
    // Neither file should have been partially rolled back
    assert_eq!(fx.workspace.read_utf8("a.txt"), "mod2_a\n");
    assert_eq!(fx.workspace.read_utf8("b.txt"), "external_drift\n");
}
