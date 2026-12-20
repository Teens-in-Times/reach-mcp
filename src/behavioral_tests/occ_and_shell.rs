use super::*;

#[tokio::test]
async fn wave2_d_implicit_occ_same_principal_external_conflict_and_preview() {
    let h = Harness::new();
    let alice = h.issue("alice-occ", &["*"], vec![]);

    // 1. Same principal: Read -> consecutive Edits without expected_sha256 both succeed.
    let target = h.root.join("doc.txt");
    std::fs::write(&target, "v1\nline2\n").unwrap();
    h.hand
        .execute_for(&alice, "Read", json!({ "path": "doc.txt" }))
        .await
        .unwrap();

    let e1 = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({ "path": "doc.txt", "old_string": "v1", "new_string": "v2" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(e1["status"], "completed", "{e1}");

    let e2 = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({ "path": "doc.txt", "old_string": "v2", "new_string": "v3" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(e2["status"], "completed", "{e2}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "v3\nline2\n");

    // 2. preview: true must NOT pollute snapshot cache.
    let prev_edit = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({ "path": "doc.txt", "old_string": "v3", "new_string": "v_preview", "preview": true }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(prev_edit["status"], "preview", "{prev_edit}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "v3\nline2\n");

    let prev_write = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Write",
                json!({ "path": "doc.txt", "mode": "replace", "content": "preview_body\n", "preview": true }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(prev_write["status"], "preview", "{prev_write}");

    // Real Edit after previews still matches v3 without conflict.
    let after_prev = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Edit",
                json!({ "path": "doc.txt", "old_string": "v3", "new_string": "v4" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(after_prev["status"], "completed", "{after_prev}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "v4\nline2\n");

    // 3. Same principal: Write(replace), Rename, Delete without expected_sha256 after Read.
    let w_rep = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Write",
                json!({ "path": "doc.txt", "mode": "replace", "content": "replaced_ok\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(w_rep["status"], "completed", "{w_rep}");

    let ren = reply_json(
        &h.hand
            .execute_for(
                &alice,
                "Rename",
                json!({ "from": "doc.txt", "to": "doc2.txt" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(ren["status"], "completed", "{ren}");
    assert!(h.root.join("doc2.txt").exists());

    h.hand
        .execute_for(&alice, "Read", json!({ "path": "doc2.txt" }))
        .await
        .unwrap();
    let del = reply_json(
        &h.hand
            .execute_for(&alice, "Delete", json!({ "path": "doc2.txt" }))
            .await
            .unwrap(),
    );
    assert_eq!(del["status"], "completed", "{del}");
    assert!(!h.root.join("doc2.txt").exists());

    // 4. External modification after Read triggers Conflict (with conflict diff on Edit) across Edit/Write/Delete/Rename.
    let raced = h.root.join("raced.txt");
    std::fs::write(&raced, "orig_line\nkeep_line\n").unwrap();
    h.hand
        .execute_for(&alice, "Read", json!({ "path": "raced.txt" }))
        .await
        .unwrap();
    std::fs::write(&raced, "external_change\nkeep_line\n").unwrap();

    let edit_conflict = h
        .call_err(
            &alice,
            "Edit",
            json!({ "path": "raced.txt", "old_string": "orig_line", "new_string": "mine" }),
        )
        .await;
    assert_eq!(edit_conflict.code, Code::Conflict, "{edit_conflict:?}");
    assert!(
        edit_conflict
            .recovery
            .contains("Changes since your expected version")
            && edit_conflict.recovery.contains("-orig_line")
            && edit_conflict.recovery.contains("+external_change"),
        "expected unified conflict diff in recovery: {}",
        edit_conflict.recovery
    );

    let write_conflict = h
        .call_err(
            &alice,
            "Write",
            json!({ "path": "raced.txt", "mode": "replace", "content": "overwrite\n" }),
        )
        .await;
    assert_eq!(write_conflict.code, Code::Conflict, "{write_conflict:?}");

    let del_conflict = h
        .call_err(&alice, "Delete", json!({ "path": "raced.txt" }))
        .await;
    assert_eq!(del_conflict.code, Code::Conflict, "{del_conflict:?}");

    let ren_conflict = h
        .call_err(
            &alice,
            "Rename",
            json!({ "from": "raced.txt", "to": "raced_moved.txt" }),
        )
        .await;
    assert_eq!(ren_conflict.code, Code::Conflict, "{ren_conflict:?}");
}

#[tokio::test]
async fn wave2_e_shell_diagnostics_hint_and_extended_error_context() {
    let h = Harness::new();
    let scoped = h.issue("wave2-e", &["*"], vec![h.root.clone()]);

    std::fs::create_dir_all(h.root.join("src")).unwrap();
    std::fs::create_dir_all(h.root.join("pkg")).unwrap();
    std::fs::create_dir_all(h.root.join("tests")).unwrap();
    std::fs::write(
        h.root.join("src/app.ts"),
        "const ok = 1;\nconst bad: number = 'oops';\nexport { ok, bad };\n",
    )
    .unwrap();
    std::fs::write(
        h.root.join("src/run.mjs"),
        "export function go() {\n  throw new Error('node_boom');\n}\n",
    )
    .unwrap();
    std::fs::write(
        h.root.join("pkg/main.go"),
        "package pkg\nfunc Run() {\n\tpanic(\"go_boom\")\n}\n",
    )
    .unwrap();
    std::fs::write(
        h.root.join("tests/test_sample.py"),
        "def test_fail():\n    assert 1 == 2\n",
    )
    .unwrap();

    // Outside-root secret file that MUST NEVER leak into error_context.
    let outside_dir = tempfile::tempdir().unwrap();
    let secret_file = outside_dir.path().join("secret.mjs");
    std::fs::write(&secret_file, "const TOP_SECRET_LEAK = 'forbidden';\n").unwrap();

    let to_file_url = |p: &Path| {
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
    let run_url = to_file_url(&h.root.join("src/run.mjs"));
    let secret_url = to_file_url(&secret_file);

    // 1. TypeScript + Node.js file:/// URLs + outside-root leak guard through real Shell execution.
    #[cfg(windows)]
    let ts_node_cmd = format!(
        "[Console]::Error.WriteLine(\"src/app.ts(2,7): error TS2322: bad\"); [Console]::Error.WriteLine(\"    at go ({run_url}:2:3)\"); [Console]::Error.WriteLine(\"    at leak ({secret_url}:1:1)\"); exit 1"
    );
    #[cfg(not(windows))]
    let ts_node_cmd = format!(
        "printf '%s\\n' \"src/app.ts(2,7): error TS2322: bad\" \"    at go ({run_url}:2:3)\" \"    at leak ({secret_url}:1:1)\" >&2; exit 1"
    );
    let ts_node_reply = h
        .hand
        .execute_for(
            &scoped,
            "Shell",
            json!({ "command": ts_node_cmd, "wait_seconds": 10 }),
        )
        .await
        .unwrap();
    let ts_node_json = reply_json(&ts_node_reply);
    let snips1 = ts_node_json["error_context"]
        .as_array()
        .expect("error_context array");
    assert_eq!(
        snips1.len(),
        2,
        "expected TS + Node snippets only (outside blocked): {snips1:?}"
    );
    let joined1 = serde_json::to_string(snips1).unwrap();
    assert!(joined1.contains("const bad: number = 'oops';"), "{joined1}");
    assert!(
        joined1.contains("throw new Error('node_boom');"),
        "{joined1}"
    );
    assert!(
        !joined1.contains("TOP_SECRET_LEAK") && !joined1.contains("secret.mjs"),
        "outside-root file leaked into error_context: {joined1}"
    );

    // 2. Go panic + pytest stack traces through real Shell execution.
    #[cfg(windows)]
    let go_py_cmd = "[Console]::Error.WriteLine(\"\tpkg/main.go:3 +0x1a\"); [Console]::Error.WriteLine(\"tests/test_sample.py:2: AssertionError\"); exit 1";
    #[cfg(not(windows))]
    let go_py_cmd = "printf '%s\\n' '\tpkg/main.go:3 +0x1a' 'tests/test_sample.py:2: AssertionError' >&2; exit 1";
    let go_py_reply = h
        .hand
        .execute_for(
            &scoped,
            "Shell",
            json!({ "command": go_py_cmd, "wait_seconds": 10 }),
        )
        .await
        .unwrap();
    let go_py_json = reply_json(&go_py_reply);
    let snips2 = go_py_json["error_context"]
        .as_array()
        .expect("error_context array");
    assert_eq!(snips2.len(), 2, "{snips2:?}");
    let joined2 = serde_json::to_string(snips2).unwrap();
    assert!(joined2.contains("go_boom"), "{joined2}");
    assert!(joined2.contains("assert 1 == 2"), "{joined2}");

    // 3. Diagnostic `hint` rendered on non-zero exit and omitted on exit 0.
    #[cfg(windows)]
    let hint_fail_cmd = "[Console]::Error.WriteLine(\"The token '&&' is not a valid statement separator in this version.\"); exit 1";
    #[cfg(not(windows))]
    let hint_fail_cmd = "printf '%s\\n' \"The token '&&' is not a valid statement separator in this version.\" >&2; exit 1";
    let hint_fail_reply = h
        .hand
        .execute_for(
            &scoped,
            "Shell",
            json!({ "command": hint_fail_cmd, "wait_seconds": 10 }),
        )
        .await
        .unwrap();
    let hint_fail_json = reply_json(&hint_fail_reply);
    assert!(
        hint_fail_json["hint"]
            .as_str()
            .is_some_and(|s| s.contains("PowerShell 5.1 does not support '&&'")),
        "expected hint on non-zero exit: {hint_fail_json}"
    );
    let rendered_fail = format::reply(&hint_fail_reply);
    assert!(
        rendered_fail.contains("hint: PowerShell 5.1 does not support '&&'"),
        "expected rendered hint line: {rendered_fail}"
    );

    #[cfg(windows)]
    let hint_ok_cmd = "[Console]::Error.WriteLine(\"The token '&&' is not a valid statement separator in this version.\"); exit 0";
    #[cfg(not(windows))]
    let hint_ok_cmd = "printf '%s\\n' \"The token '&&' is not a valid statement separator in this version.\" >&2; exit 0";
    let hint_ok_reply = h
        .hand
        .execute_for(
            &scoped,
            "Shell",
            json!({ "command": hint_ok_cmd, "wait_seconds": 10 }),
        )
        .await
        .unwrap();
    let hint_ok_json = reply_json(&hint_ok_reply);
    assert!(
        hint_ok_json.get("hint").is_none(),
        "hint must be omitted on exit 0: {hint_ok_json}"
    );
    let rendered_ok = format::reply(&hint_ok_reply);
    assert!(
        !rendered_ok.contains("hint:"),
        "rendered reply must omit hint on exit 0: {rendered_ok}"
    );

    // 4. Direct diagnostic coverage for POSIX env prefix, `<` redirection, missing POSIX tool, and non-match.
    assert!(
        crate::context::diagnose_shell_error(
            Some(ShellKind::Pwsh),
            Some("FOO=1 cargo test"),
            Some(1),
            "The term 'FOO=1' is not recognized as the name of a cmdlet.",
        )
        .is_some_and(|h| h.contains("env:"))
    );
    assert!(
        crate::context::diagnose_shell_error(
            Some(ShellKind::Powershell),
            Some("cat < in.txt"),
            Some(1),
            "The '<' operator is reserved for future use.",
        )
        .is_some_and(|h| h.contains("stdin:"))
    );
    assert!(
        crate::context::diagnose_shell_error(
            Some(ShellKind::Bash),
            Some("rg foo src/"),
            Some(127),
            "bash: line 1: rg: command not found",
        )
        .is_some_and(|h| h.contains("'rg'") && h.contains("tools.grep"))
    );
    assert!(
        crate::context::diagnose_shell_error(
            Some(ShellKind::Bash),
            Some("rg foo src/"),
            Some(0),
            "bash: line 1: rg: command not found",
        )
        .is_none()
    );
}

#[tokio::test]
async fn v102_write_omitted_mode_implicit_occ_mut_outcome_and_info_cleanliness() {
    let h = Harness::new();
    let full = h.issue("v102-occ", &["*"], vec![]);

    // (a) Unread existing file on disk + Write with omitted mode must still refuse (zero security regression).
    std::fs::write(h.root.join("preexisting.txt"), "original\n").unwrap();
    let unread_res = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "preexisting.txt", "content": "blind overwrite\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(unread_res["status"], "failed", "{unread_res}");
    assert_eq!(unread_res["error"]["code"], "conflict", "{unread_res}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("preexisting.txt")).unwrap(),
        "original\n"
    );

    // (b) Create a file via Write(omitted mode), then rewrite via Write(omitted mode) without sha256 -> succeeds via implicit OCC.
    let created = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "owned.txt", "content": "v1\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(created["outcome"], "applied", "{created}");
    assert!(created["sha256"].is_string(), "{created}");

    let rewritten = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "owned.txt", "content": "v2\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(rewritten["outcome"], "applied", "{rewritten}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("owned.txt")).unwrap(),
        "v2\n"
    );

    // (c) External modification after session write -> omitted-mode Write must fail with Conflict.
    std::fs::write(h.root.join("owned.txt"), "external_edit\n").unwrap();
    let conflict_res = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "owned.txt", "content": "stale_rewrite\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(conflict_res["status"], "failed", "{conflict_res}");
    assert_eq!(conflict_res["error"]["code"], "conflict", "{conflict_res}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("owned.txt")).unwrap(),
        "external_edit\n"
    );

    // (d) Create via Write, then mode:"append" without expected_sha256 -> auto-succeeds via implicit OCC.
    let app_created = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "log.txt", "content": "line1\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(app_created["outcome"], "applied", "{app_created}");
    let appended = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "log.txt", "mode": "append", "content": "line2\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(appended["outcome"], "applied", "{appended}");
    assert_eq!(
        std::fs::read_to_string(h.root.join("log.txt")).unwrap(),
        "line1\nline2\n"
    );

    // (e) Explicit mode:"create" on already-read existing file must still fail with Conflict.
    let _read_pre = h
        .hand
        .execute_for(&full, "Read", json!({ "path": "preexisting.txt" }))
        .await
        .unwrap();
    let explicit_create_res = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "preexisting.txt", "mode": "create", "content": "nope\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        explicit_create_res["status"], "failed",
        "{explicit_create_res}"
    );
    assert_eq!(
        explicit_create_res["error"]["code"], "conflict",
        "{explicit_create_res}"
    );

    // (f) mode:"replace" on unread file without expected_sha256 gives self-healing recovery hint.
    std::fs::write(h.root.join("unread2.txt"), "hello\n").unwrap();
    let replace_res = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "unread2.txt", "mode": "replace", "content": "x\n" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(replace_res["status"], "failed", "{replace_res}");
    assert_eq!(
        replace_res["error"]["code"], "invalid_arguments",
        "{replace_res}"
    );
    assert!(
        replace_res["error"]["recovery"].as_str().unwrap().contains(
            "Omit mode to auto-create/replace files already read or written in this session"
        ),
        "unexpected replace recovery: {replace_res}"
    );

    // (g) Single-file Edit / Delete hoist outcome:"applied"; multi-file Rename / ApplyPatch omit top-level outcome.
    let edited = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Edit",
                json!({ "path": "log.txt", "old_string": "line2", "new_string": "line2_edited" }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(edited["outcome"], "applied", "{edited}");

    let renamed = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Rename",
                json!({ "from": "log.txt", "to": "log2.txt" }),
            )
            .await
            .unwrap(),
    );
    // Rename touches 2 FileReceipt entries (destination + source), so top-level outcome is omitted.
    assert!(renamed.get("outcome").is_none(), "{renamed}");

    let deleted = reply_json(
        &h.hand
            .execute_for(&full, "Delete", json!({ "path": "log2.txt" }))
            .await
            .unwrap(),
    );
    assert_eq!(deleted["outcome"], "applied", "{deleted}");

    let patched = reply_json(
        &h.hand
            .execute_for(
                &full,
                "ApplyPatch",
                json!({
                    "patch": "*** Begin Patch\n*** Add File: p1.txt\n+one\n*** Add File: p2.txt\n+two\n*** End Patch\n"
                }),
            )
            .await
            .unwrap(),
    );
    assert!(
        patched.get("outcome").is_none(),
        "multi-file ApplyPatch must not hoist outcome: {patched}"
    );
    assert_eq!(patched["files"][0]["outcome"], "applied");
    assert_eq!(patched["files"][1]["outcome"], "applied");

    // (h) tools.info() omits terminal_backend.error when healthy.
    let info = reply_json(&h.hand.execute_for(&full, "Info", json!({})).await.unwrap());
    assert!(
        info["terminal_backend"].get("error").is_none(),
        "healthy Info must omit terminal_backend.error: {info}"
    );
}

#[tokio::test]
async fn v103_read_and_read_many_end_line_normalization() {
    let h = Harness::new();
    let full = h.issue("v103-end-line", &["*"], vec![]);

    let body_30 = (1..=30)
        .map(|i| format!("line_{i:02}"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let body_other = (1..=12)
        .map(|i| format!("other_{i:02}"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(h.root.join("a.txt"), &body_30).unwrap();
    std::fs::write(h.root.join("b.txt"), &body_other).unwrap();

    // Read: start_line=10, end_line=25 -> lines 10..=25 (limit=16)
    let r1 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Read",
                json!({ "path": "a.txt", "start_line": 10, "end_line": 25 }),
            )
            .await
            .unwrap(),
    );
    let t1 = r1["text"].as_str().unwrap();
    assert!(t1.contains("10: line_10"), "{t1}");
    assert!(t1.contains("25: line_25"), "{t1}");
    assert!(!t1.contains("9: line_09"), "{t1}");
    assert!(!t1.contains("26: line_26"), "{t1}");

    // Read: end_line=20 without offset -> lines 1..=20
    let r2 = reply_json(
        &h.hand
            .execute_for(&full, "Read", json!({ "path": "a.txt", "end_line": 20 }))
            .await
            .unwrap(),
    );
    let t2 = r2["text"].as_str().unwrap();
    assert!(t2.contains("1: line_01"), "{t2}");
    assert!(t2.contains("20: line_20"), "{t2}");
    assert!(!t2.contains("21: line_21"), "{t2}");

    // Read: offset=5, end_line=5 -> single line 5 (limit=1)
    let r3 = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Read",
                json!({ "path": "a.txt", "offset": 5, "end_line": 5 }),
            )
            .await
            .unwrap(),
    );
    let t3 = r3["text"].as_str().unwrap();
    assert!(t3.contains("5: line_05"), "{t3}");
    assert!(!t3.contains("4: line_04"), "{t3}");
    assert!(!t3.contains("6: line_06"), "{t3}");

    // ReadMany: offset=3, end_line=6 -> lines 3..=6 across both files
    let rm = reply_json(
        &h.hand
            .execute_for(
                &full,
                "ReadMany",
                json!({ "paths": ["a.txt", "b.txt"], "offset": 3, "end_line": 6 }),
            )
            .await
            .unwrap(),
    );
    let a_text = rm["files"][0]["text"].as_str().unwrap();
    let b_text = rm["files"][1]["text"].as_str().unwrap();
    assert!(
        a_text.contains("3: line_03") && a_text.contains("6: line_06"),
        "{a_text}"
    );
    assert!(
        !a_text.contains("2: line_02") && !a_text.contains("7: line_07"),
        "{a_text}"
    );
    assert!(
        b_text.contains("3: other_03") && b_text.contains("6: other_06"),
        "{b_text}"
    );
    assert!(
        !b_text.contains("2: other_02") && !b_text.contains("7: other_07"),
        "{b_text}"
    );

    // Errors: conflict, end_line < start_line, end_line <= 0
    let conflict = h
        .call_err(
            &full,
            "Read",
            json!({ "path": "a.txt", "max_lines": 5, "end_line": 10 }),
        )
        .await;
    assert_eq!(conflict.code, Code::InvalidArguments);
    assert!(conflict.message.contains("either limit or end_line"));

    let range_err = h
        .call_err(
            &full,
            "ReadMany",
            json!({ "paths": ["a.txt"], "start_line": 10, "end_line": 5 }),
        )
        .await;
    assert_eq!(range_err.code, Code::InvalidArguments);
    assert!(range_err.message.contains("must be >= offset/start_line"));

    let zero_err = h
        .call_err(&full, "Read", json!({ "path": "a.txt", "end_line": 0 }))
        .await;
    assert_eq!(zero_err.code, Code::InvalidArguments);
}

#[tokio::test]
async fn v130_write_only_edit_symbol_redacts_symbol_names_on_errors() {
    let h = Harness::new();
    let full = h.issue("full-sym", &["read", "write"], vec![h.root.clone()]);
    let write_only = h.issue("wo-sym", &["write"], vec![h.root.clone()]);

    let src = "\
pub fn secret_fn_alpha() -> i32 {
    1
}

pub fn secret_fn_beta() -> i32 {
    2
}

pub struct VaultA;
impl VaultA {
    pub fn hidden_dup(&self) {}
}

pub struct VaultB;
impl VaultB {
    pub fn hidden_dup(&self) {}
}
";
    std::fs::write(h.root.join("secret.rs"), src).unwrap();
    let sha = crate::files::hash(src.as_bytes());

    // Sanity check: a principal WITH read scope receives the detailed diagnostic.
    let full_missing = h
        .call_err(
            &full,
            "Edit",
            json!({
                "path": "secret.rs",
                "expected_sha256": sha,
                "symbol": "nonexistent_probe",
                "new_string": "fn x() {}"
            }),
        )
        .await;
    assert_eq!(full_missing.code, Code::NotFound);
    assert!(
        full_missing.message.contains("symbols indexed"),
        "expected full diagnostic for reader: {}",
        full_missing.message
    );

    let full_ambig = h
        .call_err(
            &full,
            "Edit",
            json!({
                "path": "secret.rs",
                "expected_sha256": sha,
                "symbol": "hidden_dup",
                "new_string": "fn hidden_dup(&self) {}"
            }),
        )
        .await;
    assert_eq!(full_ambig.code, Code::AmbiguousMatch);

    let forbidden = [
        "secret_fn_alpha",
        "secret_fn_beta",
        "VaultA",
        "VaultB",
        "hidden_dup",
        "symbols indexed",
        "Available symbols",
        "Matches:",
    ];

    // Write-only principal: NotFound must not leak any real symbol names.
    let wo_missing = h
        .call_err(
            &write_only,
            "Edit",
            json!({
                "path": "secret.rs",
                "expected_sha256": sha,
                "symbol": "nonexistent_probe",
                "new_string": "fn x() {}"
            }),
        )
        .await;
    assert_eq!(wo_missing.code, Code::NotFound);
    for needle in forbidden {
        assert!(
            !wo_missing.message.contains(needle) && !wo_missing.recovery.contains(needle),
            "write-only NotFound leaked `{needle}`: msg={:?} rec={:?}",
            wo_missing.message,
            wo_missing.recovery
        );
    }

    // Write-only principal: AmbiguousMatch must not leak any real symbol names.
    let wo_ambig = h
        .call_err(
            &write_only,
            "Edit",
            json!({
                "path": "secret.rs",
                "expected_sha256": sha,
                "symbol": "hidden_dup",
                "new_string": "fn hidden_dup(&self) {}"
            }),
        )
        .await;
    assert_eq!(wo_ambig.code, Code::AmbiguousMatch);
    for needle in forbidden {
        assert!(
            !wo_ambig.message.contains(needle) && !wo_ambig.recovery.contains(needle),
            "write-only AmbiguousMatch leaked `{needle}`: msg={:?} rec={:?}",
            wo_ambig.message,
            wo_ambig.recovery
        );
    }

    // Write-only principal: overlapping symbol edits must not leak exact line ranges.
    let wo_overlap = h
        .call_err(
            &write_only,
            "Edit",
            json!({
                "path": "secret.rs",
                "expected_sha256": sha,
                "edits": [
                    { "symbol": "impl:VaultA", "new_string": "impl VaultA {}" },
                    { "symbol": "VaultA::hidden_dup", "new_string": "fn hidden_dup(&self) {}" }
                ]
            }),
        )
        .await;
    assert_eq!(wo_overlap.code, Code::InvalidArguments);
    assert!(
        !wo_overlap.message.contains("..=") && !wo_overlap.recovery.contains("..="),
        "write-only overlapping symbol edit leaked line numbers: msg={:?} rec={:?}",
        wo_overlap.message,
        wo_overlap.recovery
    );
}
