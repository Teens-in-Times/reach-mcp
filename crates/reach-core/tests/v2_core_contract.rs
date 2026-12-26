use reach_core::{
    Config, PromptMode, ShellKind, ToolSurface,
    auth::{PathMode, Principal},
    catalog,
    code_mode::{ExecArgs, InputsArg},
    engine::Hand,
    types::{is_cell_id, parse_proc_or_uuid},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn test_principal(dir: &Path) -> Principal {
    Principal {
        credential_id: "cred-alice".into(),
        id: "alice".into(),
        scopes: vec!["*".into()],
        path_mode: PathMode::default(),
        roots: vec![dir.to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(dir.to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    }
}

fn test_hand(dir: &Path) -> Hand {
    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": dir}))
            .expect("config via serde");
    cfg.auth_file = dir.join(".reach-data/auth.json");
    cfg.state_dir = dir.join(".reach-data");
    cfg.default_cwd = dir.to_path_buf();
    let mut hand = Hand::open(cfg).expect("open Hand");
    hand.code_mode = std::sync::Arc::new(reach_core::code_mode::CodeMode::with_worker_exe(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_reach")),
    ));
    hand
}

async fn exec_json(hand: &Hand, p: &Principal, name: &str, args: Value) -> Result<Value, String> {
    match hand.execute_for(p, name, args).await {
        Ok(reply) => {
            let v = serde_json::to_value(&reply).unwrap();
            if reply.execution_failed() {
                let code = v["error"]["code"].as_str().unwrap_or("unknown").to_owned();
                Err(code)
            } else {
                Ok(v)
            }
        }
        Err(e) => Err(serde_json::to_value(e.code)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()),
    }
}

#[test]
fn v2_static_prompt_byte_budgets_and_outer_surface() {
    let p = test_principal(Path::new("/workspace"));
    let cwd = Path::new("/workspace");

    let unified = catalog::exposed_with_env_mode_and_surface(
        &p,
        Some(cwd),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Unified,
    );
    let split = catalog::exposed_with_env_mode_and_surface(
        &p,
        Some(cwd),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Split,
    );

    let unified_names: Vec<&str> = unified.iter().map(|t| t.name.as_ref()).collect();
    let split_names: Vec<&str> = split.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(unified_names, vec!["Exec", "Wait", "Cancel"]);
    assert_eq!(split_names, vec!["Explore", "Exec", "Wait", "Cancel"]);

    let unified_bytes = serde_json::to_string(&unified).unwrap().len();
    let split_bytes = serde_json::to_string(&split).unwrap().len();
    println!("UNIFIED_STATIC_PROMPT_BYTES={unified_bytes}");
    println!("SPLIT_STATIC_PROMPT_BYTES={split_bytes}");
    let unified_guide = catalog::guide_with_mode_and_surface(
        &p,
        cwd,
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Unified,
    );
    let split_guide = catalog::guide_with_mode_and_surface(
        &p,
        cwd,
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Split,
    );
    let unified_total = unified_guide.len() + unified_bytes;
    let split_total = split_guide.len() + split_bytes;
    println!("UNIFIED_TOTAL_BYTES={unified_total}");
    println!("SPLIT_TOTAL_BYTES={split_total}");
    assert!(
        unified_total <= 6800,
        "Unified static prompt {unified_total} B exceeds 6800 B budget"
    );
    assert!(
        split_total <= 7800,
        "Split static prompt {split_total} B exceeds 7800 B budget"
    );

    // Anti-mistake prompt anchors & zero `any` on proc_* declarations.
    let exec_desc = unified[0].description.as_deref().unwrap();
    for anchor in [
        "Buffer/TextEncoder; no fs/import; process.env/exit unavailable",
        "tools.* return typed objects",
        "top-level await/return",
        "Promise.all",
        "outline",
        "diff:true",
        "shell(",
        "proc_open(",
        "inputs->INPUTS[k]",
        ".raw_text",
        r#"load("_out_N""#,
        "pty:false",
        "pty:true",
        "ProcScreen",
        "ProcStream",
    ] {
        assert!(
            exec_desc.contains(anchor),
            "missing anchor {anchor:?} in Exec prompt:\n{exec_desc}"
        );
    }

    let wait_tool = unified.iter().find(|t| t.name.as_ref() == "Wait").unwrap();
    let cancel_tool = unified
        .iter()
        .find(|t| t.name.as_ref() == "Cancel")
        .unwrap();
    assert_eq!(
        wait_tool
            .annotations
            .as_ref()
            .and_then(|a| a.read_only_hint),
        Some(true)
    );
    assert_eq!(
        cancel_tool
            .annotations
            .as_ref()
            .and_then(|a| a.read_only_hint),
        Some(false)
    );
}

#[test]
fn v2_id_validation_and_dual_format_inputs() {
    assert!(is_cell_id("c_deadbeef"));
    assert!(!is_cell_id("c_"));
    assert!(!is_cell_id("c_nothex"));
    assert!(!is_cell_id("p_deadbeef"));

    let u = uuid::Uuid::new_v4();
    assert_eq!(parse_proc_or_uuid(&format!("p_{u}")), Some(u));
    assert_eq!(parse_proc_or_uuid(&u.to_string()), Some(u));
    assert_eq!(parse_proc_or_uuid("p_invalid"), None);

    let arr: ExecArgs = serde_json::from_value(json!({
        "code": "1+1",
        "inputs": [{"key": "a", "value": "1"}],
        "yield_ms": 500
    }))
    .unwrap();
    assert!(!arr.inputs.from_object);
    assert_eq!(arr.inputs.entries.len(), 1);
    assert_eq!(arr.yield_ms, Some(500));

    let obj: ExecArgs = serde_json::from_value(json!({
        "code": "1+1",
        "inputs": {"a": "1", "b": "2"},
        "yield_time_ms": 250
    }))
    .unwrap();
    assert!(obj.inputs.from_object);
    assert_eq!(obj.inputs.entries.len(), 2);
    assert_eq!(obj.yield_ms, Some(250));

    // Empty object {} must NOT count as alias rewrite
    let empty_obj: InputsArg = serde_json::from_value(json!({})).unwrap();
    assert!(!empty_obj.from_object);
    assert!(empty_obj.entries.is_empty());
}

#[tokio::test]
async fn v2_write_occ_edit_dedent_multifile_and_hardlink() {
    let dir = tempfile::tempdir().unwrap();
    let hand = test_hand(dir.path());
    let p = test_principal(dir.path());

    // 1. Write auto-creates absent target
    let w1 = exec_json(
        &hand,
        &p,
        "Write",
        json!({"path": "a.txt", "content": "hello\n"}),
    )
    .await
    .unwrap();
    assert_eq!(w1["success"], true);

    // 2. Write blind overwrite on unread existing file MUST fail with Conflict
    fs::write(dir.path().join("ext.txt"), "original\n").unwrap();
    let err = exec_json(
        &hand,
        &p,
        "Write",
        json!({"path": "ext.txt", "content": "clobbered\n"}),
    )
    .await
    .unwrap_err();
    assert_eq!(err, "conflict");

    // 3. Read populates SnapshotCache -> Write(append: true) works with implicit OCC
    let r = exec_json(&hand, &p, "Read", json!({"path": "ext.txt"}))
        .await
        .unwrap();
    assert!(r["text"].as_str().unwrap().contains("original"));
    let w2 = exec_json(
        &hand,
        &p,
        "Write",
        json!({"path": "ext.txt", "content": "appended\n", "append": true}),
    )
    .await
    .unwrap();
    assert_eq!(w2["success"], true);
    assert_eq!(
        fs::read_to_string(dir.path().join("ext.txt")).unwrap(),
        "original\nappended\n"
    );

    // 4. Tier-3 Dedent Match on brace language (.rs) with trailing-newline alignment
    let rs = dir.path().join("demo.rs");
    fs::write(
        &rs,
        "fn main() {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n}\n",
    )
    .unwrap();
    let _ = exec_json(&hand, &p, "Read", json!({"path": "demo.rs"}))
        .await
        .unwrap();
    let ed = exec_json(
        &hand,
        &p,
        "Edit",
        json!({
            "path": "demo.rs",
            "old_string": "let a = 1;\nlet b = 2;\n",
            "new_string": "let a = 10;\nlet b = 20;"
        }),
    )
    .await
    .unwrap();
    assert_eq!(ed["success"], true);
    assert_eq!(ed["files"][0]["matched_by"], "dedent");
    assert_eq!(
        fs::read_to_string(&rs).unwrap(),
        "fn main() {\n    let a = 10;\n    let b = 20;\n    let c = 3;\n}\n"
    );

    // 5. Tier-3 Dedent Match STRICTLY FORBIDDEN on indentation-sensitive & unknown extensions
    for name in ["script.py", "cfg.yaml", "Makefile", "noext"] {
        fs::write(dir.path().join(name), "def f():\n    x = 1\n    y = 2\n").unwrap();
        let _ = exec_json(&hand, &p, "Read", json!({"path": name}))
            .await
            .unwrap();
        let err = exec_json(
            &hand,
            &p,
            "Edit",
            json!({
                "path": name,
                "old_string": "x = 1\ny = 2",
                "new_string": "x = 10\ny = 20"
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err, "conflict",
            "Dedent match must be strictly forbidden for {name}"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join(name)).unwrap(),
            "def f():\n    x = 1\n    y = 2\n"
        );
    }

    // 6. Multi-file atomic Edit + rollback + hard-link alias rejection
    fs::write(dir.path().join("f1.rs"), "const A: i32 = 1;\n").unwrap();
    fs::write(dir.path().join("f2.rs"), "const B: i32 = 2;\n").unwrap();
    let _ = exec_json(&hand, &p, "Read", json!({"path": "f1.rs"}))
        .await
        .unwrap();
    let _ = exec_json(&hand, &p, "Read", json!({"path": "f2.rs"}))
        .await
        .unwrap();

    // Failing file #2 leaves file #1 untouched
    let bad = exec_json(
        &hand,
        &p,
        "Edit",
        json!({
            "files": [
                {"path": "f1.rs", "old_string": "= 1;", "new_string": "= 10;"},
                {"path": "f2.rs", "old_string": "NONEXISTENT", "new_string": "20"}
            ]
        }),
    )
    .await;
    assert!(bad.is_err());
    assert_eq!(
        fs::read_to_string(dir.path().join("f1.rs")).unwrap(),
        "const A: i32 = 1;\n"
    );

    // Atomic success
    let ok = exec_json(
        &hand,
        &p,
        "Edit",
        json!({
            "files": [
                {"path": "f1.rs", "old_string": "= 1;", "new_string": "= 10;"},
                {"path": "f2.rs", "old_string": "= 2;", "new_string": "= 20;"}
            ]
        }),
    )
    .await
    .unwrap();
    assert_eq!(ok["success"], true);
    assert_eq!(ok["files"].as_array().unwrap().len(), 2);

    #[cfg(any(unix, windows))]
    {
        fs::hard_link(dir.path().join("f1.rs"), dir.path().join("f1_hl.rs")).unwrap();
        let _ = exec_json(&hand, &p, "Read", json!({"path": "f1_hl.rs"}))
            .await
            .unwrap();
        let hl_err = exec_json(
            &hand,
            &p,
            "Edit",
            json!({
                "files": [
                    {"path": "f1.rs", "old_string": "= 10;", "new_string": "= 11;"},
                    {"path": "f1_hl.rs", "old_string": "= 10;", "new_string": "= 12;"}
                ]
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(hl_err, "invalid_arguments");
    }
}

#[tokio::test]
async fn v2_read_diff_dir_outline_16k_cap_and_sh_proc() {
    let dir = tempfile::tempdir().unwrap();
    let hand = test_hand(dir.path());
    let p = test_principal(dir.path());

    // 1. read(diff: true)
    let f = dir.path().join("note.rs");
    let mut lines: Vec<String> = (1..=30)
        .map(|i| format!("fn f{i}() {{ let v = {i}; }}"))
        .collect();
    fs::write(&f, lines.join("\n") + "\n").unwrap();
    let _ = exec_json(&hand, &p, "Read", json!({"path": "note.rs"}))
        .await
        .unwrap();
    let unchanged = exec_json(&hand, &p, "Read", json!({"path": "note.rs", "diff": true}))
        .await
        .unwrap();
    assert_eq!(unchanged["unchanged"], true);

    lines[15] = "fn f16() { println!(\"hi\"); }".to_owned();
    fs::write(&f, lines.join("\n") + "\n").unwrap();
    let diff = exec_json(&hand, &p, "Read", json!({"path": "note.rs", "diff": true}))
        .await
        .unwrap();
    let diff_txt = diff["diff"]
        .as_str()
        .or_else(|| diff["text"].as_str())
        .unwrap_or("");
    assert!(
        diff_txt.contains("println!") && diff_txt.contains("@@"),
        "unexpected diff: {diff}"
    );

    // 2. read(dir, outline: true) strictly <= 16 KiB even with 250 files
    let sub = dir.path().join("many");
    fs::create_dir(&sub).unwrap();
    for i in 0..250 {
        fs::write(
            sub.join(format!("mod_{i:03}_long_filename_for_budget_test.rs")),
            format!("pub fn func_{i}_one() {{}}\npub fn func_{i}_two() {{}}\n"),
        )
        .unwrap();
    }
    let outline = exec_json(&hand, &p, "Read", json!({"path": "many", "outline": true}))
        .await
        .unwrap();
    let raw_bytes = serde_json::to_vec(&outline).unwrap().len();
    println!("DIR_OUTLINE_250_FILES_JSON_BYTES={raw_bytes}");
    #[cfg(feature = "ast")]
    assert_eq!(outline["truncated"], true);
    assert!(
        raw_bytes <= 16 * 1024,
        "DirOutline JSON {raw_bytes} B exceeded 16 KiB cap"
    );

    // 3. Shell execution: ANSI/CR cleaning & quiet spill (cross-platform)
    #[cfg(windows)]
    let ansi_cmd = "[Console]::Write(\"step1`rstep2`n$([char]27)[32mgreen$([char]27)[0m`n\")";
    #[cfg(not(windows))]
    let ansi_cmd = "printf 'step1\\rstep2\\n\\033[32mgreen\\033[0m\\n'";
    let sh_res = exec_json(&hand, &p, "Shell", json!({ "command": ansi_cmd }))
        .await
        .unwrap();
    assert_eq!(sh_res["exit_code"], 0);
    let out = sh_res["stdout"].as_str().unwrap();
    assert!(
        out.contains("step2") && !out.contains("step1") && !out.contains("\x1b[32m"),
        "unexpected cleaned stdout: {out:?}"
    );

    #[cfg(windows)]
    let seq_cmd = "1..20";
    #[cfg(not(windows))]
    let seq_cmd = "seq 1 20";
    let quiet_res = exec_json(
        &hand,
        &p,
        "Shell",
        json!({ "command": seq_cmd, "quiet": true }),
    )
    .await
    .unwrap();
    assert_eq!(quiet_res["exit_code"], 0);
    assert!(
        quiet_res["spill_key"]
            .as_str()
            .unwrap()
            .starts_with("_out_")
    );
    assert_eq!(quiet_res["stdout"].as_str().unwrap().lines().count(), 5);

    // 4. proc_open(pty: false) + proc_send(wait_ms) default plaintext text + explicit base64
    #[cfg(windows)]
    let echo_stdin_args = json!({
        "argv": ["powershell.exe", "-NoLogo", "-NoProfile", "-Command", "[Console]::Out.Write([Console]::In.ReadToEnd())"],
        "pty": false
    });
    #[cfg(not(windows))]
    let echo_stdin_args = json!({"command": "cat", "pty": false});
    let opened = exec_json(&hand, &p, "ProcOpen", echo_stdin_args)
        .await
        .unwrap();
    let pid = opened["id"].as_str().unwrap().to_owned();
    assert!(pid.starts_with("p_"));

    let sent = exec_json(
        &hand,
        &p,
        "ProcSend",
        json!({"id": pid, "text": "hello v2\n", "eof": true, "wait_ms": 5000}),
    )
    .await
    .unwrap();
    assert_eq!(sent["eof_sent"], true);
    let plain = sent["stream"]["text"].as_str().unwrap_or("");
    assert!(
        plain.contains("hello v2"),
        "expected plaintext stream.text: {sent}"
    );
    assert!(
        sent["stream"].get("data_base64").is_none(),
        "default must omit data_base64: {sent}"
    );

    // Explicit encoding: "base64" returns data_base64 and omits text.
    let b64_read = exec_json(
        &hand,
        &p,
        "ProcRead",
        json!({"id": pid, "cursor": 0, "encoding": "base64"}),
    )
    .await
    .unwrap();
    assert!(b64_read["stream"]["data_base64"].is_string(), "{b64_read}");
    assert!(b64_read["stream"].get("text").is_none(), "{b64_read}");
}

#[tokio::test]
async fn v2_shell_primary_sh_alias_same_cell_spill_metadata_and_write_recreate() {
    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, tok) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .unwrap();
    store.save(&auth_path).unwrap();
    let mut p = store.authenticate(&tok).unwrap();
    p.roots = vec![dir.path().to_path_buf()];
    p.default_cwd = Some(dir.path().to_path_buf());
    let hand = std::sync::Arc::new(test_hand(dir.path()));
    fs::write(dir.path().join("meta.txt"), "line1\nline2\n").unwrap();

    #[cfg(windows)]
    let seq_cmd = "1..20";
    #[cfg(not(windows))]
    let seq_cmd = "seq 1 20";

    // 1. tools.shell primary + tools.sh transparent alias + same-cell load(r.spill_key)
    //    + read({ metadata_only: true }) + help("read") & help("sh")
    let code = format!(
        r#"
        const s1 = await tools.shell({{ command: {seq_cmd:?}, quiet: true }});
        const spilled = load(s1.spill_key);
        const s2 = await tools.sh("echo ALIAS_OK");
        const m = await tools.read({{ path: "meta.txt", metadata_only: true }});
        const hRead = help("read");
        const hSh = help("sh");
        const hProcRead = help("proc_read");
        const hProcSend = help("proc_send");
        return JSON.stringify({{
            spillKey: s1.spill_key,
            spilledHas1: typeof spilled === "string" && spilled.includes("1") && spilled.includes("20"),
            aliasOk: s2.exit_code === 0 && s2.stdout.includes("ALIAS_OK"),
            metaOnly: m.metadata_only === true && m.total_lines === 2 && !m.text && typeof m.sha256 === "string",
            helpReadHasMeta: hRead.includes("metadata_only"),
            helpShShowsShell: hSh.includes("tools.shell("),
            helpProcReadHasSettleAndWaitFor: hProcRead.includes("settle_ms") && hProcRead.includes("wait_for"),
            helpProcSendHasSettleAndWaitFor: hProcSend.includes("settle_ms") && hProcSend.includes("wait_for"),
        }});
        "#
    );
    let out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code,
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let rendered = out.render().0;
    let body = rendered
        .split_once("Output:\n")
        .map(|(_, b)| b)
        .unwrap_or(&rendered);
    let v: Value =
        serde_json::from_str(body.trim()).unwrap_or_else(|e| panic!("bad json {e}: {rendered}"));
    assert_eq!(v["spilledHas1"], true, "{v}");
    assert_eq!(v["aliasOk"], true, "{v}");
    assert_eq!(v["metaOnly"], true, "{v}");
    assert_eq!(v["helpReadHasMeta"], true, "{v}");
    assert_eq!(v["helpShShowsShell"], true, "{v}");
    assert_eq!(v["helpProcReadHasSettleAndWaitFor"], true, "{v}");
    assert_eq!(v["helpProcSendHasSettleAndWaitFor"], true, "{v}");

    // 2. Write OCC: reading a file caches sha256; if externally deleted, write must cleanly recreate it.
    let target = dir.path().join("recreate.txt");
    fs::write(&target, "v1\n").unwrap();
    let _ = exec_json(&hand, &p, "Read", json!({"path": "recreate.txt"}))
        .await
        .unwrap();
    fs::remove_file(&target).unwrap();
    let recreated = exec_json(
        &hand,
        &p,
        "Write",
        json!({"path": "recreate.txt", "content": "v2\n"}),
    )
    .await
    .unwrap();
    assert_eq!(recreated["status"], "completed", "{recreated}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "v2\n");
}

#[tokio::test]
async fn v2_read_diff_after_edit_uses_prev_sha256_and_isolates_principals() {
    let dir = tempfile::tempdir().unwrap();
    let hand = test_hand(dir.path());
    let alice = test_principal(dir.path());
    let bob = Principal {
        credential_id: "cred-bob".into(),
        id: "bob".into(),
        scopes: vec!["*".into()],
        path_mode: PathMode::default(),
        roots: vec![dir.path().to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(dir.path().to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    };

    let target = dir.path().join("history.txt");
    fs::write(&target, "line1 v1\nline2\n").unwrap();

    // 1. alice read v1 -> edit to v2 -> immediate read(diff: true) returns v1->v2 diff.
    let r1 = exec_json(&hand, &alice, "Read", json!({"path": "history.txt"}))
        .await
        .unwrap();
    let v1_sha = r1["sha256"].as_str().unwrap().to_owned();
    let _ = exec_json(
        &hand,
        &alice,
        "Edit",
        json!({"path": "history.txt", "old_string": "line1 v1", "new_string": "line1 v2"}),
    )
    .await
    .unwrap();
    let d12 = exec_json(
        &hand,
        &alice,
        "Read",
        json!({"path": "history.txt", "diff": true}),
    )
    .await
    .unwrap();
    assert_ne!(
        d12.get("unchanged").and_then(Value::as_bool),
        Some(true),
        "{d12}"
    );
    let d12_txt = d12["diff"].as_str().unwrap_or("");
    assert!(d12_txt.contains("@@"), "expected unified diff hunk: {d12}");
    assert!(
        d12_txt.contains("-line1 v1") && d12_txt.contains("+line1 v2"),
        "expected v1->v2 diff: {d12}"
    );
    let from_sha = d12["from_sha256"].as_str().unwrap_or("");
    assert!(
        !from_sha.is_empty() && (v1_sha.starts_with(from_sha) || from_sha.starts_with(&v1_sha)),
        "expected non-empty from_sha256 matching v1 sha ({v1_sha}), got {from_sha:?}: {d12}"
    );

    // 2. alice write v3 -> write v4 -> read(diff: true) returns v3->v4 diff.
    let _ = exec_json(
        &hand,
        &alice,
        "Write",
        json!({"path": "history.txt", "content": "line1 v3\nline2\n"}),
    )
    .await
    .unwrap();
    let _ = exec_json(
        &hand,
        &alice,
        "Write",
        json!({"path": "history.txt", "content": "line1 v4\nline2\n"}),
    )
    .await
    .unwrap();
    let d34 = exec_json(
        &hand,
        &alice,
        "Read",
        json!({"path": "history.txt", "diff": true}),
    )
    .await
    .unwrap();
    let d34_txt = d34["diff"].as_str().unwrap_or("");
    assert!(
        d34_txt.contains("@@") && d34_txt.contains("-line1 v3") && d34_txt.contains("+line1 v4"),
        "expected v3->v4 diff: {d34}"
    );

    // 3. Explicit since_sha256 matching current v4 strictly returns unchanged: true.
    let r4 = exec_json(&hand, &alice, "Read", json!({"path": "history.txt"}))
        .await
        .unwrap();
    let v4_sha = r4["sha256"].as_str().unwrap().to_owned();
    let unchanged_alice = exec_json(
        &hand,
        &alice,
        "Read",
        json!({"path": "history.txt", "since_sha256": v4_sha}),
    )
    .await
    .unwrap();
    assert_eq!(unchanged_alice["unchanged"], true, "{unchanged_alice}");

    // 4. Another principal (bob) reads v4 then read(diff: true): must NOT see alice's history diff.
    let _ = exec_json(&hand, &bob, "Read", json!({"path": "history.txt"}))
        .await
        .unwrap();
    let unchanged_bob = exec_json(
        &hand,
        &bob,
        "Read",
        json!({"path": "history.txt", "diff": true}),
    )
    .await
    .unwrap();
    assert_eq!(unchanged_bob["unchanged"], true, "{unchanged_bob}");
}

#[tokio::test]
async fn v211_same_path_files_edit_implicit_occ_and_help_examples_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, tok) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .unwrap();
    store.save(&auth_path).unwrap();
    let mut p = store.authenticate(&tok).unwrap();
    p.roots = vec![dir.path().to_path_buf()];
    p.default_cwd = Some(dir.path().to_path_buf());
    let hand = std::sync::Arc::new(test_hand(dir.path()));
    fs::write(dir.path().join("a.rs"), "let x = 1;\nlet y = 2;\n").unwrap();
    fs::write(dir.path().join("b.rs"), "let z = 3;\n").unwrap();

    let code = r#"
        await Promise.all([tools.read("a.rs"), tools.read("b.rs")]);
        const res = await tools.edit({
            files: [
                { path: "./a.rs", old_string: "let x = 1;", new_string: "let x = 10;" },
                { path: "b.rs", old_string: "let z = 3;", new_string: "let z = 30;" },
                { path: "a.rs", old_string: "let y = 2;", new_string: "let y = 20;" },
            ],
        });
        let mkdirErr = "";
        try {
            tools.mkdir("sub");
        } catch (e) {
            mkdirErr = String(e.message || e);
        }
        const hProcSend = help("proc_send");
        const hWrite = help("write");
        return JSON.stringify({
            status: res.status,
            fileCount: Array.isArray(res.files) ? res.files.length : -1,
            mkdirHasWriteAndShell: mkdirErr.includes("tools.write") && mkdirErr.includes("tools.shell"),
            helpProcSendHasExample: hProcSend.includes("Example: await tools.proc_send("),
            helpWriteHasAutoMkdir: hWrite.includes("Example: await tools.write(") && hWrite.includes("auto-creates parent dirs"),
        });
    "#
    .to_owned();

    let out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code,
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let rendered = out.render().0;
    let body = rendered
        .split_once("Output:\n")
        .map(|(_, b)| b)
        .unwrap_or(&rendered);
    let v: Value =
        serde_json::from_str(body.trim()).unwrap_or_else(|e| panic!("bad json {e}: {rendered}"));
    assert_eq!(v["status"], "completed", "{v}");
    assert_eq!(v["fileCount"], 2, "{v}");
    assert_eq!(v["mkdirHasWriteAndShell"], true, "{v}");
    assert_eq!(v["helpProcSendHasExample"], true, "{v}");
    assert_eq!(v["helpWriteHasAutoMkdir"], true, "{v}");
    assert_eq!(
        fs::read_to_string(dir.path().join("a.rs")).unwrap(),
        "let x = 10;\nlet y = 20;\n"
    );
    assert_eq!(
        fs::read_to_string(dir.path().join("b.rs")).unwrap(),
        "let z = 30;\n"
    );
}

#[tokio::test]
async fn v212_auto_images_media_early_check_read_eof_tail_occ_and_proc_close_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, tok) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .unwrap();
    store.save(&auth_path).unwrap();
    let mut p = store.authenticate(&tok).unwrap();
    p.roots = vec![dir.path().to_path_buf()];
    p.default_cwd = Some(dir.path().to_path_buf());
    let hand = std::sync::Arc::new(test_hand(dir.path()));

    // Create two tiny valid PNGs
    for name in ["a.png", "b.png"] {
        let img = image::RgbaImage::from_pixel(2, 2, image::Rgba([255, 0, 0, 255]));
        img.save_with_format(dir.path().join(name), image::ImageFormat::Png)
            .unwrap();
    }

    // Create a >16 MiB sparse file with MP4 ftyp header
    {
        use std::io::Write;
        let mp4 = dir.path().join("big.mp4");
        let mut f = fs::File::create(&mp4).unwrap();
        f.write_all(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2")
            .unwrap();
        f.set_len(17 * 1024 * 1024).unwrap();
    }

    // Create a 3-line text file
    fs::write(dir.path().join("lines.txt"), "l1\nl2\nl3\n").unwrap();

    // 1. Default yield_ms is 15_000
    assert_eq!(reach_core::code_mode::schema::DEFAULT_YIELD_TIME_MS, 15_000);

    // 2. Top-level return of single image & Promise.all batch auto-emits native image items
    let single_out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"return await tools.read("a.png");"#.to_owned(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (single_text, single_imgs) = single_out.render();
    assert_eq!(
        single_imgs.len(),
        1,
        "expected 1 auto-emitted image: {single_text}"
    );
    assert_eq!(single_imgs[0].1, "image/png");
    assert!(single_text.contains("a.png"), "{single_text}");

    let batch_out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"return await Promise.all([tools.read("a.png"), tools.read("b.png")]);"#
                    .to_owned(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (batch_text, batch_imgs) = batch_out.render();
    assert_eq!(
        batch_imgs.len(),
        2,
        "expected 2 auto-emitted images: {batch_text}"
    );
    assert!(
        batch_text.contains("a.png") && batch_text.contains("b.png"),
        "{batch_text}"
    );

    // 3. >16 MiB MP4 early unsupported media error + read eof + path:-N + OCC hints + proc_send close
    #[cfg(windows)]
    let sleep_cmd = "Start-Sleep -Seconds 60";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 60";

    let code = format!(
        r#"
        const mp4Meta = await tools.read("big.mp4");

        const eofRead = await tools.read({{ path: "lines.txt", offset: 99 }});
        const tailRead = await tools.read("lines.txt:-2");

        // OCC missing hash hint on unread file
        await tools.write({{ path: "unread_occ.txt", content: "v1\n" }});
        let conflictErr = "";
        try {{
            await tools.edit({{ path: "unread_occ.txt", old_string: "v1", new_string: "v2", expected_sha256: "00000000" }});
        }} catch (e) {{
            conflictErr = String(e.message || e);
        }}

        // proc_send({{ id, close: true }}) terminates process tree inside the same Cell
        const opened = await tools.proc_open({{ command: {sleep_cmd:?}, pty: false }});
        let mutexErr = "";
        try {{
            await tools.proc_send({{ id: opened.id, close: true, text: "hi" }});
        }} catch (e) {{
            mutexErr = String(e.message || e);
        }}
        const closed = await tools.proc_send({{ id: opened.id, close: true }});

        return JSON.stringify({{
            mp4MetaOk: mp4Meta.kind === "video" && mp4Meta.mime_type === "video/mp4" && mp4Meta.total_bytes > 16 * 1024 * 1024 && typeof mp4Meta.hint === "string" && mp4Meta.hint.includes("transfer"),
            eofOk: eofRead.eof === true && eofRead.text === "" && eofRead.total_lines === 3,
            tailOk: tailRead.text.includes("l2") && tailRead.text.includes("l3") && !tailRead.text.includes("l1"),
            conflictHintOk: conflictErr.includes("omit expected_sha256"),
            mutexRejected: mutexErr.length > 0,
            closedState: closed.state,
        }});
        "#
    );

    let out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code,
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let rendered = out.render().0;
    let body = rendered
        .split_once("Output:\n")
        .map(|(_, b)| b)
        .unwrap_or(&rendered);
    let v: Value =
        serde_json::from_str(body.trim()).unwrap_or_else(|e| panic!("bad json {e}: {rendered}"));
    assert_eq!(v["mp4MetaOk"], true, "{v}");
    assert_eq!(v["eofOk"], true, "{v}");
    assert_eq!(v["tailOk"], true, "{v}");
    assert_eq!(v["conflictHintOk"], true, "{v}");
    assert_eq!(v["mutexRejected"], true, "{v}");
    assert_eq!(v["closedState"], "closed", "{v}");
}

#[tokio::test]
async fn v213_finished_yielded_cell_survives_delayed_wait_and_frees_slot() {
    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
    let mut store = reach_core::auth::Store::default();
    let (_, tok) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .unwrap();
    store.save(&auth_path).unwrap();
    let mut p = store.authenticate(&tok).unwrap();
    p.roots = vec![dir.path().to_path_buf()];
    p.default_cwd = Some(dir.path().to_path_buf());
    let hand = std::sync::Arc::new(test_hand(dir.path()));

    let yielded = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    yield_control();
                    await new Promise(r => setTimeout(r, 60));
                    return "v213_cached_final_result";
                "#
                .into(),
                yield_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(yielded.status, reach_core::code_mode::CellStatus::Yielded);
    let cid = yielded.cell_id.clone();

    // Active cell slot & JS runtime/V8 worker must be released as soon as the cell completes.
    let mut freed = false;
    for _ in 0..80 {
        if hand.code_mode.active_count() == 0 {
            freed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(freed, "finished yielded cell must release active_count");

    // Delayed Wait still retrieves the full final output cleanly.
    let done = hand
        .code_mode
        .wait_cell(&p, &cid, Some(2_000), None)
        .await
        .unwrap();
    assert_eq!(done.status, reach_core::code_mode::CellStatus::Completed);
    let rendered = done.render().0;
    assert!(rendered.contains("v213_cached_final_result"), "{rendered}");
}
