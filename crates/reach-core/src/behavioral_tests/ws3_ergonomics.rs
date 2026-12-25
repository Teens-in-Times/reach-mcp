use super::*;
use std::time::Duration;

#[tokio::test]
async fn exec_cwd_and_flat_cell_local_cd_rebase_paths_and_isolate_cells() {
    let h = Harness::new();
    let alice = h.issue("alice", &["*"], vec![h.root.clone()]);
    std::fs::create_dir_all(h.root.join("pkg/sub")).unwrap();
    std::fs::write(h.root.join("pkg/a.txt"), "from_pkg\n").unwrap();
    std::fs::write(h.root.join("pkg/sub/b.txt"), "from_sub\n").unwrap();
    std::fs::write(h.root.join("root.txt"), "from_root\n").unwrap();

    // 1. Flat cell-local cd() inside Exec
    let v1 = h
        .exec_json(
            &alice,
            false,
            ExecArgs {
                code: r#"
                    cd("pkg");
                    const a = await tools.read("a.txt");
                    cd("sub");
                    const b = await tools.read("b.txt");
                    return { a: a.text.trim(), b: b.text.trim() };
                "#
                .into(),
                cwd: None,
                yield_ms: None,
                max_output_tokens: None,
                inputs: Default::default(),
            },
        )
        .await;
    assert!(v1["a"].as_str().unwrap().contains("from_pkg"), "{v1}");
    assert!(v1["b"].as_str().unwrap().contains("from_sub"), "{v1}");

    // 2. Next cell MUST NOT inherit cell1's cd()!
    let v2 = h
        .exec_json(
            &alice,
            false,
            ExecArgs {
                code: r#"const r = await tools.read("root.txt"); return { r: r.text.trim() };"#
                    .into(),
                cwd: None,
                yield_ms: None,
                max_output_tokens: None,
                inputs: Default::default(),
            },
        )
        .await;
    assert!(v2["r"].as_str().unwrap().contains("from_root"), "{v2}");

    // 3. Outer Exec({ cwd: "pkg/sub" }) rebases relative paths directly
    let v3 = h
        .exec_json(
            &alice,
            false,
            ExecArgs {
                code: r#"const b = await tools.read("b.txt"); return { b: b.text.trim() };"#.into(),
                cwd: Some("pkg/sub".into()),
                yield_ms: None,
                max_output_tokens: None,
                inputs: Default::default(),
            },
        )
        .await;
    assert!(v3["b"].as_str().unwrap().contains("from_sub"), "{v3}");
}

#[tokio::test]
async fn glob_sorts_newest_first_and_renders_size_and_timestamps_with_pure_paths() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read"], vec![h.root.clone()]);
    let older = h.root.join("z_older.txt");
    let newer = h.root.join("a_newer.txt");
    std::fs::write(&older, "hello").unwrap();
    // Ensure distinct mtime by sleeping 1.1s or setting file times via write order.
    std::thread::sleep(Duration::from_millis(1100));
    std::fs::write(&newer, "hello world!").unwrap();

    let reply = h
        .hand
        .execute_for(&alice, "Glob", json!({ "pattern": "*.txt" }))
        .await
        .unwrap();
    let v = reply_json(&reply);
    let matches = v["matches"].as_array().expect("matches array");
    assert_eq!(matches.len(), 2);
    // Newest first!
    assert_eq!(
        matches[0]["path"], "a_newer.txt",
        "expected newest first: {v}"
    );
    assert_eq!(
        matches[1]["path"], "z_older.txt",
        "expected older second: {v}"
    );
    assert_eq!(matches[0]["bytes"], 12);
    assert!(matches[0]["mtime_unix"].as_u64().is_some());

    let rendered = format::reply(&reply);
    assert!(
        rendered.contains("a_newer.txt  (12B, ") && rendered.contains("Z / "),
        "expected size + dual timestamps in glob render:\n{rendered}"
    );
}

#[tokio::test]
async fn grep_literal_fallback_on_invalid_regex_and_passive_ast_roadmaps() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read"], vec![h.root.clone()]);
    let src = h.root.join("demo.rs");
    std::fs::write(
        &src,
        "pub fn alpha() {\n    let expr = \"foo(bar[baz\";\n    println!(\"{expr}\");\n}\n\npub fn beta() -> i32 {\n    42\n}\n\npub struct Gamma {\n    pub x: i32,\n}\n",
    )
    .unwrap();

    // 1. Invalid regex syntax `foo(bar[baz` automatically falls back to literal match with notice!
    let grep_reply = h
        .hand
        .execute_for(&alice, "Grep", json!({ "pattern": "foo(bar[baz" }))
        .await
        .expect("grep should auto-fallback to literal");
    let gv = reply_json(&grep_reply);
    assert_eq!(
        gv["notice"], "[grep: invalid regex syntax, auto-matched as literal]",
        "{gv}"
    );
    let gmatches = gv["matches"].as_array().unwrap();
    assert_eq!(gmatches.len(), 1, "{gv}");
    #[cfg(feature = "ast")]
    {
        let sym = gmatches[0]["enclosing_symbol"].as_str().unwrap_or("");
        assert!(
            sym.contains("alpha") && sym.contains("L1-4"),
            "expected passive enclosing_symbol with span, got: {sym:?}"
        );
    }

    // 2. Partial read (eof == false) attaches passive next_symbols roadmap when ast feature enabled!
    let read_reply = h
        .hand
        .execute_for(
            &alice,
            "Read",
            json!({ "path": "demo.rs", "offset": 1, "limit": 3 }),
        )
        .await
        .unwrap();
    let rv = reply_json(&read_reply);
    assert_eq!(rv["truncated"], true);
    #[cfg(feature = "ast")]
    {
        let syms = rv["next_symbols"].as_array().expect("next_symbols present");
        let joined = syms
            .iter()
            .filter_map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            joined.contains("beta") && joined.contains("Gamma"),
            "expected upcoming symbols beta & Gamma, got: {joined}"
        );
    }
}

#[tokio::test]
async fn read_raw_full_budget_and_forgiving_numeric_tail() {
    let h = Harness::new();
    let alice = h.issue("alice", &["read"], vec![h.root.clone()]);
    let big = h.root.join("many_lines.txt");
    // 2500 short lines (~17.5 KiB, well under 512 KiB RAW_OUTPUT_BUDGET, > 2000 old raw cap).
    let mut content = String::new();
    for i in 1..=2500 {
        content.push_str(&format!("L{i}\n"));
    }
    std::fs::write(&big, &content).unwrap();

    // 1. read({ raw: true }) without limit must return all 2500 lines (not clamped to 2000)!
    let raw_reply = h
        .hand
        .execute_for(
            &alice,
            "Read",
            json!({ "path": "many_lines.txt", "raw": true }),
        )
        .await
        .unwrap();
    let rv = reply_json(&raw_reply);
    assert!(
        rv["truncated"].is_null(),
        "raw read of 17.5KiB file must not truncate: {rv}"
    );
    assert!(
        rv["text"].as_str().unwrap().contains("L2500"),
        "raw read must include line 2500"
    );

    // 2. Forgiving numeric tail: 5 -> tail: true, limit: 5
    let tail_reply = h
        .hand
        .execute_for(
            &alice,
            "Read",
            json!({ "path": "many_lines.txt", "tail": 5 }),
        )
        .await
        .unwrap();
    let tv = reply_json(&tail_reply);
    let t_text = tv["text"].as_str().unwrap();
    assert!(
        t_text.contains("2496: L2496") && t_text.contains("2500: L2500"),
        "{t_text}"
    );
    assert!(!t_text.contains("2495: L2495"), "{t_text}");
}
