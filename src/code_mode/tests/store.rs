use super::super::*;
use super::harness::TestEnv;
use crate::ShellKind;
use crate::catalog;
use base64::Engine;
use serde_json::Value as JsonValue;
use std::collections::VecDeque;

#[tokio::test]
async fn text_console_store_load_and_principal_isolation() {
    let env = TestEnv::new();
    let alice = env.issue("alice", &["*"]);
    let alice_ro = env.issue("alice", &["read"]);
    let bob = env.issue("bob", &["*"]);

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice.clone(),
            true,
            ExecArgs {
                code: r#"
                    text("hello");
                    console.log("count", 3, { ok: true });
                    store("answer", { v: 42 });
                    text(load("answer").v);
                "#
                .into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    assert!(rendered.contains("hello"), "{rendered}");
    assert!(rendered.contains("count 3 {\"ok\":true}"), "{rendered}");
    assert!(rendered.contains("42"), "{rendered}");

    // Same read-write credential shares store between Explore and Exec.
    let out2 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice.clone(),
            false,
            ExecArgs {
                code: r#"text(JSON.stringify(load("answer")));"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out2.render().0.contains("{\"v\":42}"));

    // Separate read-only token sharing principal `alice` is isolated from read-write store.
    let out_ro = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice_ro,
            true,
            ExecArgs {
                code: r#"store("answer", "poison"); text("ro=" + String(load("missing")));"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_ro.status, CellStatus::Completed);
    let check_rw = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            alice,
            true,
            ExecArgs {
                code: r#"text(JSON.stringify(load("answer")));"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(check_rw.render().0.contains("{\"v\":42}"));

    // Bob cannot see Alice's stored key.
    let out3 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            bob,
            true,
            ExecArgs {
                code: r#"text(String(load("answer")));"#.into(),
                yield_ms: None,
                max_output_tokens: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(out3.render().0.contains("undefined"));
}

#[tokio::test]
async fn inputs_global_is_frozen_null_proto_validated_and_guides_match_scope() {
    let env = TestEnv::new();
    let p = env.issue("dev", &["read", "write"]);

    let tricky = "C:\\Users\\app\\config\r\n`backticks` ${not_interp} \"quotes\" 'single' 中文";
    let inputs = vec![
        InputEntry {
            key: "src/tricky.js".to_string(),
            value: tricky.to_string(),
        },
        InputEntry {
            key: "__proto__".to_string(),
            value: "polluted?".to_string(),
        },
        InputEntry {
            key: "pyproject.toml".to_string(),
            value: "[project]\nname = \"demo\"\n".to_string(),
        },
    ];

    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            false,
            ExecArgs {
                code: r#"
                    const awaitedInputs = await Promise.resolve(INPUTS);
                    const res = {
                        nullProto: Object.getPrototypeOf(INPUTS) === null,
                        frozen: Object.isFrozen(INPUTS),
                        rawDeleted: !("__REACH_RAW_INPUTS__" in globalThis),
                        protoOwn: INPUTS["__proto__"],
                        dotted: INPUTS["pyproject.toml"],
                        plainClean: ({}).polluted === undefined && Object.prototype.toString.call({}) === "[object Object]",
                        keys: Object.keys(INPUTS).sort(),
                        exact: INPUTS["src/tricky.js"],
                        inMissing: (() => { Object.prototype.has = () => true; try { return "no_such_key" in INPUTS; } finally { delete Object.prototype.has; } })(),
                        notThenable: awaitedInputs === INPUTS,
                        jsonOk: JSON.parse(JSON.stringify(INPUTS))["pyproject.toml"].includes("demo"),
                        missingErr: (() => { try { return INPUTS.no_such_key; } catch (e) { return `${e.name}:${e.message}`; } })(),
                        mutateErr: (() => { try { INPUTS.x = "1"; return false; } catch (e) { return e instanceof TypeError; } })(),
                        reassignErr: (() => { try { globalThis.INPUTS = {}; return false; } catch (e) { return e instanceof TypeError; } })(),
                    };
                    for (const [path, content] of Object.entries(INPUTS)) {
                        if (path.endsWith(".js")) {
                            await tools.write({ cwd: ".", path, content });
                        }
                    }
                    text(JSON.stringify(res));
                "#
                .into(),
                inputs: inputs.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let txt = match &out.items[0] {
        OutputItem::Text { text } => text,
        other => panic!("expected text, got {other:?}"),
    };
    let parsed: JsonValue = serde_json::from_str(txt).unwrap();
    assert_eq!(parsed["nullProto"], true);
    assert_eq!(parsed["frozen"], true);
    assert_eq!(parsed["rawDeleted"], true);
    assert_eq!(parsed["protoOwn"], "polluted?");
    assert_eq!(parsed["dotted"], "[project]\nname = \"demo\"\n");
    assert_eq!(parsed["plainClean"], true);
    assert_eq!(parsed["exact"], tricky);
    assert_eq!(parsed["inMissing"], false);
    assert_eq!(parsed["notThenable"], true);
    assert_eq!(parsed["jsonOk"], true);
    let missing_err = parsed["missingErr"].as_str().unwrap();
    assert!(missing_err.starts_with("ReferenceError:"), "{missing_err}");
    assert!(missing_err.contains("no_such_key"), "{missing_err}");
    assert!(missing_err.contains("src/tricky.js"), "{missing_err}");
    assert_eq!(parsed["mutateErr"], true);
    assert_eq!(parsed["reassignErr"], true);
    assert_eq!(
        std::fs::read_to_string(env.dir.path().join("src/tricky.js")).unwrap(),
        tricky
    );

    // Omitted `inputs` still exposes an empty frozen `INPUTS`, and `;BASE64` data URI works.
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"pngbytes");
    let empty_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: format!(
                    r#"image("DATA:image/png;BASE64,{b64}"); text(Object.keys(INPUTS).length + ":" + Object.isFrozen(INPUTS));"#
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(empty_out.status, CellStatus::Completed, "{empty_out:?}");
    assert!(empty_out.render().0.contains("0:true"));
    assert_eq!(empty_out.render().1.len(), 1);

    // Explicit protocol-named key (`then`) is preserved as an own property.
    let then_out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text(INPUTS.then);"#.into(),
                inputs: vec![InputEntry {
                    key: "then".into(),
                    value: "literal-then".into(),
                }]
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(then_out.status, CellStatus::Completed, "{then_out:?}");
    assert!(then_out.render().0.contains("literal-then"));

    // Validation caps: duplicate key, >64 keys, >256B key, >8 MiB total, >8 MiB code.
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: vec![
                        InputEntry {
                            key: "dup".into(),
                            value: "a".into(),
                        },
                        InputEntry {
                            key: "dup".into(),
                            value: "b".into(),
                        },
                    ]
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let too_many: Vec<InputEntry> = (0..=common::MAX_INPUT_KEYS)
        .map(|i| InputEntry {
            key: format!("k{i}"),
            value: "v".into(),
        })
        .collect();
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: too_many.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let long_key = vec![InputEntry {
        key: "k".repeat(common::MAX_INPUT_KEY_BYTES + 1),
        value: "v".into(),
    }];
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: long_key.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    let huge_val = vec![InputEntry {
        key: "big".into(),
        value: "x".repeat(common::MAX_INPUT_TOTAL_BYTES + 1),
    }];
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: "text(1)".into(),
                    inputs: huge_val.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );
    assert_eq!(
        env.hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: " ".repeat(common::MAX_INPUT_TOTAL_BYTES + 1),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .code,
        Code::InvalidArguments
    );

    // Guide & tool descriptions reflect actual scope and INPUTS / parent-dir behavior.
    let no_term_guide = catalog::guide(&p, env.dir.path(), ShellKind::Auto);
    assert!(no_term_guide.contains("sh awaits exit") || no_term_guide.contains("Exec"));
    assert!(!no_term_guide.contains("sandboxed V8 isolate"));
    assert!(!no_term_guide.contains("`Tasks`"), "{no_term_guide}");
    let with_term = env.issue("term", &["read", "exec", "terminal"]);
    assert!(
        catalog::guide(&with_term, env.dir.path(), ShellKind::Auto).contains("proc_open persists")
    );
    let exec_desc =
        render_tool_description("Exec", &env.hand.code_mode.enabled_specs(&p, false), false);
    assert!(exec_desc.contains("INPUTS"));
    assert!(exec_desc.contains("type MutRes="));
    assert!(exec_desc.contains("type EditOp="));
    assert!(exec_desc.contains("sha256"));
    assert!(exec_desc.contains("delete(") && exec_desc.contains("rename("));
    assert!(!exec_desc.contains("type ShRes="));
    assert!(!exec_desc.contains("sandboxed V8 isolate"));

    let explore_desc =
        render_tool_description("Explore", &env.hand.code_mode.enabled_specs(&p, true), true);
    assert!(explore_desc.contains("type Err="));
    assert!(explore_desc.contains("INPUTS"));
    assert!(!explore_desc.contains("type MutRes="));
    assert!(!explore_desc.contains("delete("));

    // Every registered operation must declare an explicit non-`any` TS return type.
    for spec in schema::build_specs(&crate::operation::Operation::definitions()) {
        assert!(
            !spec.ts_signature.ends_with("Promise<any>"),
            "missing TS return type for {}: {}",
            spec.op_name,
            spec.ts_signature
        );
    }
    let full = env.issue("full", &["read", "write", "exec", "tasks"]);
    let full_desc = render_tool_description(
        "Exec",
        &env.hand.code_mode.enabled_specs(&full, false),
        false,
    );
    assert!(full_desc.contains("type ShellRes="));
    assert!(full_desc.contains("shell("));
}

#[test]
fn merge_store_ignores_noop_deletes_and_invalid_writes_before_eviction() {
    let stores = Arc::new(Mutex::new(StoreRegistry::default()));
    let val = || -> common::SharedRawJson {
        Arc::from(serde_json::value::RawValue::from_string("1".to_string()).unwrap())
    };

    // Fill registry to MAX_STORE_BUCKETS_GLOBAL.
    for i in 0..MAX_STORE_BUCKETS_GLOBAL {
        merge_store(
            &stores,
            &format!("b{i}"),
            vec![("k".to_string(), Some((val(), 1)))],
        );
    }
    assert_eq!(
        stores.lock().unwrap().buckets.len(),
        MAX_STORE_BUCKETS_GLOBAL
    );

    // Pure delete on a non-existent bucket must neither create a bucket nor evict b0.
    merge_store(&stores, "ghost", vec![("missing".to_string(), None)]);
    {
        let reg = stores.lock().unwrap();
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
        assert!(!reg.buckets.contains_key("ghost"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Invalid oversized key on a non-existent bucket must neither create nor evict.
    let huge_key = "x".repeat(common::MAX_STORE_KEY_BYTES + 1);
    merge_store(&stores, "ghost2", vec![(huge_key, Some((val(), 1)))]);
    {
        let reg = stores.lock().unwrap();
        assert!(!reg.buckets.contains_key("ghost2"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Valid delete on an existing bucket removes the entry without evicting other buckets.
    merge_store(&stores, "b0", vec![("k".to_string(), None)]);
    {
        let reg = stores.lock().unwrap();
        assert!(reg.buckets.get("b0").unwrap().entries.is_empty());
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
    }

    // Valid upsert on a new bucket evicts the oldest untouched bucket (b1, since b0 was just touched).
    merge_store(
        &stores,
        "new_bucket",
        vec![("k".to_string(), Some((val(), 1)))],
    );
    {
        let reg = stores.lock().unwrap();
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
        assert!(reg.buckets.contains_key("new_bucket"));
        assert!(!reg.buckets.contains_key("b1"));
    }
}

#[test]
fn p1_14_drain_budgeted_implicit_newlines_and_blank_lines() {
    // 1. 10,000 empty text("") calls must not bypass 512 B budget or falsely set truncated.
    let mut buf = VecDeque::new();
    for _ in 0..10_000 {
        buf.push_back(OutputItem::Text {
            text: String::new(),
        });
    }
    let (items, truncated) = drain_budgeted(&mut buf, 128, false, None);
    assert!(
        !truncated,
        "trailing-only blank lines should not falsely set truncated"
    );
    assert!(
        items.is_empty(),
        "expected empty items, got {}",
        items.len()
    );
    let out = CellOutput {
        cell_id: "c1".into(),
        status: CellStatus::Completed,
        items,
        truncated,
        wall_time_ms: 1,
        error: None,
        live_tail: None,
    };
    let (rendered_empty, _) = out.render();
    assert!(
        rendered_empty.contains("[no output;") && rendered_empty.len() <= 512,
        "{rendered_empty}"
    );

    // 2. 10,000 empty text("") calls followed by non-empty tail must truncate within 512 B.
    let mut buf2 = VecDeque::new();
    for _ in 0..10_000 {
        buf2.push_back(OutputItem::Text {
            text: String::new(),
        });
    }
    buf2.push_back(OutputItem::Text {
        text: "TAIL_END".into(),
    });
    let (items2, truncated2) = drain_budgeted(&mut buf2, 128, false, None);
    assert!(
        truncated2,
        "expected truncation when total rendered text > 512 B"
    );
    assert_eq!(items2.len(), 1);
    let OutputItem::Text { text } = &items2[0] else {
        panic!("expected text item");
    };
    assert!(text.len() <= 512, "len={} > 512", text.len());
    assert!(text.contains("TAIL_END"), "{text}");

    // 3. Over-budget join preserves internal blank lines from text("") matching render().
    let mut buf3 = VecDeque::new();
    buf3.push_back(OutputItem::Text {
        text: "alpha".into(),
    });
    buf3.push_back(OutputItem::Text {
        text: String::new(),
    });
    buf3.push_back(OutputItem::Text {
        text: "beta".into(),
    });
    buf3.push_back(OutputItem::Text {
        text: "x".repeat(2000),
    });
    let (items3, truncated3) = drain_budgeted(&mut buf3, 128, false, None);
    assert!(truncated3);
    let OutputItem::Text { text: joined } = &items3[0] else {
        panic!("expected text item");
    };
    assert!(
        joined.starts_with("alpha\n\nbeta\n"),
        "expected preserved blank line in over-budget join, got: {joined:?}"
    );

    // 4. render() accounts for implicit '\n' on items not ending with '\n'.
    let meta_out = CellOutput {
        cell_id: "c2".into(),
        status: CellStatus::Completed,
        items: vec![
            OutputItem::Text { text: "abc".into() },
            OutputItem::Text {
                text: String::new(),
            },
            OutputItem::Text { text: "z\n".into() },
        ],
        truncated: false,
        wall_time_ms: 1,
        error: None,
        live_tail: None,
    };
    let (rendered_meta, _) = meta_out.render();
    assert!(
        rendered_meta.ends_with("Output:\nabc\n\nz"),
        "expected implicit newlines in rendered output, got: {rendered_meta:?}"
    );
}
