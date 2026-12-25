use super::*;

#[tokio::test]
async fn code_mode_cwd_isolation_inputs_proxy_and_tasks_limit_contracts() {
    let h = Harness::new();
    let dir_a = h.root.join("a");
    let dir_b = h.root.join("b");
    let dir_keep = h.root.join("keep_root_longer");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&dir_keep).unwrap();
    std::fs::write(dir_a.join("who.txt"), "from-a\n").unwrap();
    std::fs::write(dir_b.join("who.txt"), "from-b\n").unwrap();

    let p = h.issue("coder", &["read", "tasks"], vec![h.root.clone()]);

    // 1. Concurrent Exec cells with different cwds stay isolated; per-call cwd override works.
    let (res_a, res_b) = tokio::join!(
        h.exec_json(
            &p,
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("a")),
                code: r#"
                    await new Promise(r => setTimeout(r, 30));
                    const own = await tools.read({ path: "who.txt", raw: true });
                    const over = await tools.read({ cwd: "../b", path: "who.txt", raw: true });
                    text(JSON.stringify({ own: own.text.trim(), over: over.text.trim() }));
                "#
                .into(),
                ..Default::default()
            }
        ),
        h.exec_json(
            &p,
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("b")),
                code: r#"
                    const own = await tools.read({ path: "who.txt", raw: true });
                    text(JSON.stringify({ own: own.text.trim() }));
                "#
                .into(),
                ..Default::default()
            }
        ),
    );
    assert_eq!(res_a["own"], "from-a");
    assert_eq!(res_a["over"], "from-b");
    assert_eq!(res_b["own"], "from-b");

    // 2. Nonexistent cwd fails upfront without leaking active_count().
    let bad_cwd = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                cwd: Some(PathBuf::from("missing-dir")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_cwd.code, Code::InvalidArguments);
    assert_eq!(h.hand.code_mode.active_count(), 0);

    // 3. Live principal.roots revocation blocks subsequent nested calls inside cell cwd.
    let p_live = h.issue("live", &["read"], vec![dir_a.clone(), dir_keep.clone()]);
    let keep_json = serde_json::to_string(dir_keep.to_str().unwrap()).unwrap();
    let yielded = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            p_live.clone(),
            true,
            ExecArgs {
                cwd: Some(dir_a.clone()),
                code: format!(
                    r#"
                    const keep = {keep_json};
                    const before = await tools.read({{ path: "who.txt", raw: true }});
                    yield_control();
                    let flagSeen = false;
                    for (let i = 0; i < 300; i++) {{
                        try {{
                            await tools.read({{ cwd: keep, path: "go.flag", raw: true }});
                            flagSeen = true; break;
                        }} catch (_) {{}}
                        await new Promise(r => setTimeout(r, 20));
                    }}
                    let afterReadCode = null;
                    let afterReadHasText = false;
                    try {{
                        const after = await tools.read({{ path: "who.txt", raw: true }});
                        afterReadCode = after.error && after.error.code;
                        afterReadHasText = after.text !== undefined;
                    }} catch (e) {{
                        afterReadCode = (e && e.code) ? e.code : ("threw:" + String(e));
                    }}
                    let afterGlobErr = null;
                    try {{
                        await tools.glob({{ pattern: "*.txt" }});
                    }} catch (e) {{
                        afterGlobErr = String(e);
                    }}
                    text(JSON.stringify({{ before: before.text.trim(), flagSeen, afterReadCode, afterReadHasText, afterGlobErr }}));
                    "#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, CellStatus::Yielded, "{yielded:?}");
    // Revoke dir_a (also changes auth.json byte length so CachedStore immediately reloads).
    h.set_roots(&p_live.credential_id, vec![dir_keep.clone()]);
    std::fs::write(dir_keep.join("go.flag"), "1").unwrap();
    let waited = h
        .hand
        .code_mode
        .wait(
            &p_live,
            WaitArgs {
                id: Some(yielded.cell_id),
                wait_ms: Some(5000),
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(waited.status, CellStatus::Completed, "{waited:?}");
    let live_text = match &waited.items[0] {
        OutputItem::Text { text } => text.as_str(),
        other => panic!("unexpected item: {other:?}"),
    };
    let live_val: Value = serde_json::from_str(live_text).unwrap();
    assert_eq!(live_val["before"], "from-a");
    assert_eq!(
        live_val["flagSeen"], true,
        "timed out waiting for go.flag: {live_val}"
    );
    assert_eq!(live_val["afterReadCode"], "permission_denied", "{live_val}");
    assert_eq!(live_val["afterReadHasText"], false, "{live_val}");
    assert!(
        live_val["afterGlobErr"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected glob after root revocation to fail: {live_val}"
    );

    // 4. inputs array keys, null-prototype Proxy handler, ReferenceError, JSON.stringify, await.
    let entries: Vec<InputEntry> = vec![
        (".env.local", "K=V"),
        ("v1.compat.js", "export default 1;"),
        ("src/app.py", "print('hi')"),
        ("guides/01-快速开始.md", "# 你好"),
        ("__proto__", "safe-proto"),
        ("then", "not-a-thenable"),
    ]
    .into_iter()
    .map(|(k, v)| InputEntry {
        key: k.into(),
        value: v.into(),
    })
    .collect();
    let proxy_res = h
        .exec_json(
            &p,
            true,
            ExecArgs {
                inputs: entries.into(),
                code: r#"
                    const origHas = Object.prototype.has;
                    Object.prototype.has = () => true;
                    try {
                        const spoofed = "nonexistent_key" in INPUTS;
                        const hasEnv = ".env.local" in INPUTS;
                        let missMsg = "";
                        try { void INPUTS["does_not_exist"]; } catch (e) { missMsg = `${e.name}: ${e.message}`; }
                        const awaited = await Promise.resolve(INPUTS);
                        const jsonRoundtrip = JSON.parse(JSON.stringify(INPUTS));
                        text(JSON.stringify({
                            spoofed,
                            hasEnv,
                            proto: INPUTS["__proto__"],
                            zh: INPUTS["guides/01-快速开始.md"],
                            thenVal: INPUTS["then"],
                            awaitedSame: awaited === INPUTS,
                            jsonKeys: Object.keys(jsonRoundtrip).sort(),
                            missMsg,
                        }));
                    } finally {
                        if (origHas === undefined) delete Object.prototype.has;
                        else Object.prototype.has = origHas;
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(proxy_res["spoofed"], false, "{proxy_res}");
    assert_eq!(proxy_res["hasEnv"], true);
    assert_eq!(proxy_res["proto"], "safe-proto");
    assert_eq!(proxy_res["zh"], "# 你好");
    assert_eq!(proxy_res["thenVal"], "not-a-thenable");
    assert_eq!(proxy_res["awaitedSame"], true);
    let miss_msg = proxy_res["missMsg"].as_str().unwrap();
    assert!(miss_msg.starts_with("ReferenceError:"), "{miss_msg}");
    assert!(miss_msg.contains(".env.local"), "{miss_msg}");
    assert!(miss_msg.contains("src/app.py"), "{miss_msg}");
    assert_eq!(proxy_res["jsonKeys"].as_array().unwrap().len(), 6);

    // Empty inputs missing key lists `(none)`.
    let empty_miss = h
        .exec_json(
            &p,
            true,
            ExecArgs {
                code: r#"
                    try { void INPUTS.nope; } catch (e) { text(JSON.stringify({ msg: `${e.name}: ${e.message}` })); }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        empty_miss["msg"].as_str().unwrap().contains("(none)"),
        "{empty_miss}"
    );

    // Duplicate input keys rejected upfront with InvalidArguments.
    let dup = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                inputs: crate::code_mode::InputsArg::from(vec![
                    InputEntry {
                        key: "a.txt".into(),
                        value: "1".into(),
                    },
                    InputEntry {
                        key: "a.txt".into(),
                        value: "2".into(),
                    },
                ]),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, Code::InvalidArguments);

    // 5. Inner Tasks op removed in v2.0 (replaced by outer Wait() with no id).
}

#[tokio::test]
async fn authorization_roots_and_recovery_ownership_contracts() {
    let h = Harness::new();
    let secret = h.dir.path().join("secret.txt");
    std::fs::write(&secret, "top-secret\n").unwrap();
    let outside_dir = h.dir.path().join("outside_empty");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(h.root.join("inside.txt"), "hello\n").unwrap();

    let ro = h.issue("ro", &["read"], vec![h.root.clone()]);
    let alice = h.issue("alice", &["read", "write", "tasks"], vec![h.root.clone()]);
    let bob = h.issue("bob", &["read", "write", "tasks"], vec![h.root.clone()]);

    // 1. Read-only principal denied on all mutating/exec operations.
    let denied_calls = [
        ("Write", json!({ "path": "x.txt", "content": "x" })),
        (
            "Edit",
            json!({ "path": "inside.txt", "old_string": "hello", "new_string": "bye", "expected_sha256": "000000000000" }),
        ),
        (
            "ApplyPatch",
            json!({ "patch": "*** Begin Patch\n*** End Patch\n" }),
        ),
        ("Delete", json!({ "path": "inside.txt" })),
        ("Delete", json!({ "path": "sub", "empty_dir": true })),
        ("Rename", json!({ "from": "inside.txt", "to": "other.txt" })),
        (
            "Recover",
            json!({ "source_task_id": "00000000-0000-0000-0000-000000000000" }),
        ),
        ("Sh", json!({ "command": "echo hi" })),
    ];
    for (op, args) in denied_calls {
        let err = h.call_err(&ro, op, args).await;
        assert_eq!(err.code, Code::PermissionDenied, "{op}: {err:?}");
    }

    // 2. Principal A cannot inspect or restore Principal B's Write/Delete task.
    let bob_write = reply_json(
        &h.hand
            .execute_for(
                &bob,
                "Write",
                json!({ "path": "bob.txt", "content": "bob\n" }),
            )
            .await
            .unwrap(),
    );
    let bob_w_id = bob_write["id"].as_str().unwrap().to_owned();
    let bob_del = reply_json(
        &h.hand
            .execute_for(&bob, "Delete", json!({ "path": "bob.txt" }))
            .await
            .unwrap(),
    );
    let bob_d_id = bob_del["id"].as_str().unwrap().to_owned();

    for tid in [&bob_w_id, &bob_d_id] {
        assert_eq!(
            h.call_err(&alice, "Recover", json!({ "source_task_id": tid }))
                .await
                .code,
            Code::NotFound
        );
        assert_eq!(
            h.call_err(
                &alice,
                "Recover",
                json!({
                    "id": tid,
                    "restore": true
                }),
            )
            .await
            .code,
            Code::NotFound
        );
    }

    // 3. Traversal outside granted root denied across Read, Write, Delete, Delete(empty_dir), Rename, Glob, Grep.
    let read_sec = h
        .call_err(&alice, "Read", json!({ "path": "../secret.txt" }))
        .await;
    assert_eq!(read_sec.code, Code::PermissionDenied);

    for (op, args) in [
        ("Write", json!({ "path": "../escape.txt", "content": "x" })),
        ("Delete", json!({ "path": "../secret.txt" })),
        (
            "Delete",
            json!({ "path": "../outside_empty", "empty_dir": true }),
        ),
        (
            "Rename",
            json!({ "from": "../secret.txt", "to": "stolen.txt" }),
        ),
        (
            "Rename",
            json!({ "from": "inside.txt", "to": "../escaped.txt" }),
        ),
        ("Glob", json!({ "cwd": "..", "pattern": "*.txt" })),
        ("Grep", json!({ "cwd": "..", "pattern": "top-secret" })),
    ] {
        let err = h.call_err(&alice, op, args).await;
        assert_eq!(err.code, Code::PermissionDenied, "{op}: {err:?}");
    }
    assert!(secret.exists());
    assert!(outside_dir.exists());
    assert!(h.root.join("inside.txt").exists());
}

#[tokio::test]
async fn schema_and_chained_sha_invariants() {
    let h = Harness::new();
    let full = h.issue(
        "full",
        &["read", "write", "exec", "tasks"],
        vec![h.root.clone()],
    );

    // 1. All primitive operations have typed (non-Promise<any>) TS return signatures.
    let specs = schema::build_specs(&catalog::tools());
    assert!(!specs.is_empty());
    for s in &specs {
        assert!(
            !s.ts_signature.contains("Promise<any>"),
            "op {} regressed to Promise<any>: {}",
            s.op_name,
            s.ts_signature
        );
    }
    let read_spec = specs.iter().find(|s| s.op_name == "Read").unwrap();
    assert!(
        read_spec.ts_signature.contains("ReadOpts")
            && read_spec.ts_signature.contains("Promise<FileEntry>"),
        "{}",
        read_spec.ts_signature
    );
    assert!(
        read_spec.full_ts_signature.contains("depth?:number"),
        "{}",
        read_spec.full_ts_signature
    );
    assert!(
        !read_spec.ts_signature.contains("rel_path"),
        "{}",
        read_spec.ts_signature
    );

    // 2. Exposed Exec & Explore tool schemas/descriptions.
    let exposed = catalog::exposed(&full);
    let exec_tool = exposed.iter().find(|t| t.name == "Exec").unwrap();
    let explore_tool = exposed.iter().find(|t| t.name == "Explore").unwrap();

    let props = exec_tool
        .input_schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap();
    let inputs_schema = props.get("inputs").unwrap();
    assert_eq!(inputs_schema["type"], "array", "{inputs_schema}");
    assert!(inputs_schema.get("additionalProperties").is_none());
    let cwd_desc = props.get("cwd").unwrap()["description"].as_str().unwrap();
    assert!(cwd_desc.contains("existing"), "{cwd_desc}");

    let exec_desc = exec_tool.description.as_deref().unwrap();
    assert!(exec_desc.contains("exit_code"), "{exec_desc}");
    assert!(exec_desc.contains("sha256"), "{exec_desc}");
    assert!(exec_desc.contains("type EditOp"), "{exec_desc}");
    assert!(exec_desc.contains("type ShellRes"), "{exec_desc}");
    assert!(exec_desc.contains("type MutRes"), "{exec_desc}");

    let explore_desc = explore_tool.description.as_deref().unwrap();
    assert!(
        explore_desc.contains("tail?:boolean|number"),
        "{explore_desc}"
    );
    assert!(explore_desc.contains("type FileEntry"), "{explore_desc}");
    assert!(!explore_desc.contains("rel_path"));
    assert!(!explore_desc.contains("type MutRes"));
    assert!(!explore_desc.contains("type ShRes"));
    assert!(!explore_desc.contains("delete("));
    assert!(!explore_desc.contains("rename("));

    // 3. Chained 16-hex sha256: Write(create) -> Edit -> Rename -> Delete -> Recover, zero Reads.
    let w = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Write",
                json!({ "path": "chain.txt", "content": "v1\r\n" }),
            )
            .await
            .unwrap(),
    );
    let sha1 = w["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha1.len(), 16);

    let e = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Edit",
                json!({
                    "path": "chain.txt",
                    "old_string": "v1",
                    "new_string": "v2",
                    "expected_sha256": sha1
                }),
            )
            .await
            .unwrap(),
    );
    let sha2 = e["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha2.len(), 16);
    assert_ne!(sha1, sha2);

    let r = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Rename",
                json!({ "from": "chain.txt", "to": "chain-moved.txt", "expected_sha256": sha2 }),
            )
            .await
            .unwrap(),
    );
    let sha3 = r["files"][0]["sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha2, sha3);

    let d = reply_json(
        &h.hand
            .execute_for(
                &full,
                "Delete",
                json!({ "path": "chain-moved.txt", "expected_sha256": sha3 }),
            )
            .await
            .unwrap(),
    );
    let del_id = d["id"].as_str().unwrap().to_owned();
    assert!(!h.root.join("chain-moved.txt").exists());

    let insp = reply_json(
        &h.hand
            .execute_for(&full, "Recover", json!({ "source_task_id": del_id }))
            .await
            .unwrap(),
    );
    let _abs_moved = insp["files"][0]["path"].as_str().unwrap().to_owned();
    h.hand
        .execute_for(
            &full,
            "Recover",
            json!({
                "id": del_id,
                "restore": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(h.root.join("chain-moved.txt")).unwrap(),
        b"v2\r\n"
    );
}

#[tokio::test]
async fn deferred_virtual_exec_cwd_scaffolds_without_blind_mkdir() {
    let h = Harness::new();
    let outside = tempfile::tempdir().unwrap();
    let full = h.issue(
        "dev-full",
        &["read", "write", "exec", "tasks"],
        vec![h.root.clone()],
    );
    let rw_only = h.issue("dev-rw", &["read", "write", "tasks"], vec![h.root.clone()]);
    let ro = h.issue("dev-ro", &["read", "tasks"], vec![h.root.clone()]);

    // 1. Exact L95 scaffolding flow: nonexistent absolute Exec.cwd + write + immediate read & shell.
    let app_dir = h.root.join("trace-lens");
    assert!(!app_dir.exists());
    let scaffold = h
        .exec_json(
            &full,
            false,
            ExecArgs {
                cwd: Some(app_dir.clone()),
                code: r#"
                    const w = await tools.write({ path: "src/hello.txt", content: "hi-v221\n" });
                    const rd = await tools.read({ path: "src/hello.txt", raw: true });
                    const sh = await tools.shell({ command: "echo scaffold-ok" });
                    text(JSON.stringify({
                        outcome: w.outcome,
                        read: rd.text.trim(),
                        exit: sh.exit_code,
                        out: sh.stdout.trim()
                    }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(scaffold["outcome"], "applied");
    assert_eq!(scaffold["read"], "hi-v221");
    assert_eq!(scaffold["exit"], 0);
    assert!(scaffold["out"].as_str().unwrap().contains("scaffold-ok"));
    assert!(app_dir.join("src").join("hello.txt").is_file());

    // 1b. Exact L95 absolute-path variant: nonexistent Exec.cwd + absolute path in tools.write + shell.
    let abs_app = h.root.join("trace-lens-abs");
    assert!(!abs_app.exists());
    let abs_file_json = serde_json::to_string(&abs_app.join("src").join("gen.txt")).unwrap();
    let abs_scaffold = h
        .exec_json(
            &full,
            false,
            ExecArgs {
                cwd: Some(abs_app.clone()),
                code: format!(
                    r#"
                    const w = await tools.write({{ path: {abs_file_json}, content: "abs-ok\n" }});
                    const sh = await tools.shell({{ command: "echo abs-shell-ok" }});
                    text(JSON.stringify({{ outcome: w.outcome, exit: sh.exit_code, out: sh.stdout.trim() }}));
                "#
                ),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(abs_scaffold["outcome"], "applied");
    assert_eq!(abs_scaffold["exit"], 0);
    assert!(
        abs_scaffold["out"]
            .as_str()
            .unwrap()
            .contains("abs-shell-ok")
    );
    assert!(abs_app.join("src").join("gen.txt").is_file());

    // 2. Relative nonexistent Exec.cwd works too, and write preview never creates directories.
    let preview_dir = h.root.join("preview-only");
    let prev = h
        .exec_json(
            &rw_only,
            false,
            ExecArgs {
                cwd: Some(PathBuf::from("preview-only")),
                code: r#"
                    const p = await tools.write({ path: "src/a.txt", content: "x\n", preview: true });
                    text(JSON.stringify({ outcome: p.outcome, sha256: p.sha256 }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(prev["outcome"], "planned");
    assert_eq!(prev["sha256"].as_str().unwrap().len(), 16);
    assert!(!preview_dir.exists(), "preview must not create missing cwd");

    let rel_app = h.root.join("rel-app");
    let rel_res = h
        .exec_json(
            &rw_only,
            false,
            ExecArgs {
                cwd: Some(PathBuf::from("rel-app")),
                code: r#"
                    await tools.write({ path: "nested/a.txt", content: "ok\n" });
                    const rd = await tools.read({ path: "nested/a.txt", raw: true });
                    text(JSON.stringify({ text: rd.text.trim() }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(rel_res["text"], "ok");
    assert!(rel_app.join("nested").join("a.txt").is_file());

    // 3. Typo protection: read/shell under nonexistent Exec.cwd fail cleanly WITHOUT creating dirs.
    let typo_dir = h.root.join("typo-dir");
    let typo = h
        .exec_json(
            &full,
            false,
            ExecArgs {
                cwd: Some(typo_dir.clone()),
                code: r#"
                    let readErr = "", shellErr = "";
                    try { await tools.read({ path: "a.txt" }); } catch (e) { readErr = String(e.message || e); }
                    try { await tools.shell({ command: "echo nope" }); } catch (e) { shellErr = String(e.message || e); }
                    text(JSON.stringify({ readErr, shellErr }));
                "#
                .into(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        typo["readErr"]
            .as_str()
            .unwrap()
            .contains("cwd must be an existing directory"),
        "{typo}"
    );
    assert!(
        typo["shellErr"]
            .as_str()
            .unwrap()
            .contains("cwd must be an existing directory"),
        "{typo}"
    );
    assert!(
        !typo_dir.exists(),
        "typo cwd must never create junk directories on disk"
    );

    // 4. Fail-closed boundaries: Explore (read_only), read-only principal, file-as-cwd,
    //    child-under-file, `..` in missing suffix, out-of-roots, and non-Write mutations.
    let explore_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            full.clone(),
            true,
            ExecArgs {
                cwd: Some(h.root.join("explore-missing")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(explore_err.code, Code::InvalidArguments);

    let ro_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            ro.clone(),
            false,
            ExecArgs {
                cwd: Some(h.root.join("ro-missing")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(ro_err.code, Code::InvalidArguments);

    let plain_file = h.root.join("plain.txt");
    std::fs::write(&plain_file, "file\n").unwrap();
    let file_cwd_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            full.clone(),
            false,
            ExecArgs {
                cwd: Some(plain_file.clone()),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(file_cwd_err.code, Code::InvalidArguments);

    let under_file_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            full.clone(),
            false,
            ExecArgs {
                cwd: Some(plain_file.join("child")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        under_file_err.code,
        Code::InvalidArguments | Code::Io
    ));

    let dotdot_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            full.clone(),
            false,
            ExecArgs {
                cwd: Some(h.root.join("missing").join("..").join("other")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(dotdot_err.code, Code::InvalidArguments);

    let outside_err = h
        .hand
        .code_mode
        .execute(
            std::sync::Arc::new(h.hand.clone()),
            rw_only.clone(),
            false,
            ExecArgs {
                cwd: Some(outside.path().join("nope")),
                code: "text(1);".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(outside_err.code, Code::PermissionDenied);

    let edit_missing = match h
        .hand
        .execute_for(
            &rw_only,
            "Edit",
            json!({
                "cwd": h.root.join("edit-missing"),
                "path": "a.txt",
                "old_string": "a",
                "new_string": "b"
            }),
        )
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("Edit with missing cwd must fail"),
    };
    assert_eq!(edit_missing.code, Code::InvalidArguments);
    assert_eq!(h.hand.code_mode.active_count(), 0);
}
