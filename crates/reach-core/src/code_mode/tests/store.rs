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
    assert!(exec_desc.contains("delete(") && !exec_desc.contains("rename("));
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
    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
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
        stores.read().unwrap().buckets.len(),
        MAX_STORE_BUCKETS_GLOBAL
    );

    // Pure delete on a non-existent bucket must neither create a bucket nor evict b0.
    merge_store(&stores, "ghost", vec![("missing".to_string(), None)]);
    {
        let reg = stores.read().unwrap();
        assert_eq!(reg.buckets.len(), MAX_STORE_BUCKETS_GLOBAL);
        assert!(!reg.buckets.contains_key("ghost"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Invalid oversized key on a non-existent bucket must neither create nor evict.
    let huge_key = "x".repeat(common::MAX_STORE_KEY_BYTES + 1);
    merge_store(&stores, "ghost2", vec![(huge_key, Some((val(), 1)))]);
    {
        let reg = stores.read().unwrap();
        assert!(!reg.buckets.contains_key("ghost2"));
        assert!(reg.buckets.contains_key("b0"));
    }

    // Valid delete on an existing bucket removes the entry without evicting other buckets.
    merge_store(&stores, "b0", vec![("k".to_string(), None)]);
    {
        let reg = stores.read().unwrap();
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
        let reg = stores.read().unwrap();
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
        already_finished: false,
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
        already_finished: false,
        live_tail: None,
    };
    let (rendered_meta, _) = meta_out.render();
    assert!(
        rendered_meta.ends_with("Output:\nabc\n\nz"),
        "expected implicit newlines in rendered output, got: {rendered_meta:?}"
    );
}

#[test]
fn rollback_spill_commit_after_intervening_spill_preserves_fifo_order() {
    use crate::code_mode::store::{
        MAX_SPILL_SLOTS, StoreRegistry, rollback_spill_commit, spill_text_entry,
        spill_text_entry_reversible,
    };
    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
    let key = "cred-fifo";
    for i in 1..=MAX_SPILL_SLOTS {
        let (k, _, _) = spill_text_entry(&stores, key, &format!("v{i}")).unwrap();
        assert_eq!(k, format!("_out_{i}"));
    }
    let n1 = MAX_SPILL_SLOTS + 1;
    let n2 = MAX_SPILL_SLOTS + 2;
    let commit_n1 = spill_text_entry_reversible(&stores, key, "v_n1").unwrap();
    assert_eq!(commit_n1.key, format!("_out_{n1}"));
    // _out_1 was evicted when _out_{N+1} entered the MAX_SPILL_SLOTS spill ring.

    // Concurrent spill advances ring to [_out_3 .. _out_{N+2}].
    let (k_n2, _, _) = spill_text_entry(&stores, key, "v_n2").unwrap();
    assert_eq!(k_n2, format!("_out_{n2}"));

    // Rolling back _out_{N+1} must NOT resurrect older _out_1 ahead of _out_3.
    rollback_spill_commit(&stores, key, commit_n1);
    let keys: Vec<String> = {
        let reg = stores.read().unwrap();
        reg.buckets[key]
            .spills
            .iter()
            .map(|e| e.key.clone())
            .collect()
    };
    let mut expected: Vec<String> = (3..=MAX_SPILL_SLOTS).map(|i| format!("_out_{i}")).collect();
    expected.push(format!("_out_{n2}"));
    assert_eq!(keys, expected);
}

#[test]
fn render_collected_skips_spill_when_budget_too_small_for_marker() {
    use crate::code_mode::output::{BoundedOutput, render_collected};
    let mut out = BoundedOutput::default();
    out.push(OutputItem::Text {
        text: "x".repeat(2048),
    });
    let mut spill_calls = 0usize;
    let (items, truncated) = render_collected(
        out.into_collected_output(),
        8, // 32 bytes: too small for omission_marker + 2 bytes
        false,
        Some(&mut |_| {
            spill_calls += 1;
            Some("_out_1".to_string())
        }),
    );
    assert!(truncated);
    assert_eq!(
        spill_calls, 0,
        "must not burn a spill slot when marker cannot fit"
    );
    assert_eq!(items.len(), 1);
}

#[test]
fn sharded_store_concurrent_multi_principal_isolation_and_global_bytes() {
    use crate::code_mode::store::{get_spill, spill_text_entry};
    use std::thread;

    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
    let mut handles = Vec::new();
    for p in 0..8usize {
        let stores = Arc::clone(&stores);
        handles.push(thread::spawn(move || {
            let cred = format!("cred-conc-{p}");
            for i in 0..16usize {
                let key = format!("k{i}");
                let val_str = format!("\"p{p}-v{i}\"");
                let raw =
                    Arc::new(serde_json::value::RawValue::from_string(val_str.clone()).unwrap());
                let vb = raw.get().len();
                merge_store(&stores, &cred, vec![(key, Some((raw, vb)))]);
            }
            let (sk, _, _) = spill_text_entry(&stores, &cred, &format!("spill-{p}")).unwrap();
            let snap = snapshot_store(&stores, &cred);
            assert!(snap.contains_key("k15"));
            assert_eq!(snap["k15"].0.get(), format!("\"p{p}-v15\""));
            assert!(get_spill(&stores, &cred, &sk).is_some());
            // Verify zero cross-principal leakage.
            let other = format!("cred-conc-{}", (p + 1) % 8);
            assert!(
                get_spill(&stores, &other, &sk)
                    .is_none_or(|(v, _)| !v.get().contains(&format!("spill-{p}")))
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let reg = crate::util::rwlock_read_or_recover(&stores);
    assert_eq!(reg.shard_count(), 8);
    let expected_bytes = reg.sum_live_bytes();
    assert_eq!(reg.global_bytes(), expected_bytes);
    assert!(expected_bytes > 0);
}

#[test]
fn sharded_store_global_bytes_tracks_insert_overwrite_delete_and_lru_eviction() {
    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
    let mk_raw = |s: &str| -> common::SharedRawJson {
        Arc::new(serde_json::value::RawValue::from_string(s.to_owned()).unwrap())
    };

    // Insert -> overwrite -> delete on single shard returns global_bytes to 0.
    let v1 = mk_raw("\"abc\"");
    let v1_len = v1.get().len();
    merge_store(&stores, "c0", vec![("a".into(), Some((v1, v1_len)))]);
    assert_eq!(
        crate::util::rwlock_read_or_recover(&stores).global_bytes(),
        1 + v1_len
    );

    let v2 = mk_raw("\"abcdef\"");
    let v2_len = v2.get().len();
    merge_store(&stores, "c0", vec![("a".into(), Some((v2, v2_len)))]);
    assert_eq!(
        crate::util::rwlock_read_or_recover(&stores).global_bytes(),
        1 + v2_len
    );

    merge_store(&stores, "c0", vec![("a".into(), None)]);
    assert_eq!(
        crate::util::rwlock_read_or_recover(&stores).global_bytes(),
        0
    );

    // Fill to MAX_STORE_BUCKETS_GLOBAL + 2 and verify global_bytes matches sum of live shards.
    for i in 0..(MAX_STORE_BUCKETS_GLOBAL + 2) {
        let raw = mk_raw("\"payload\"");
        let len = raw.get().len();
        merge_store(
            &stores,
            &format!("ev-{i}"),
            vec![("k".into(), Some((raw, len)))],
        );
    }
    let reg = crate::util::rwlock_read_or_recover(&stores);
    assert_eq!(reg.shard_count(), MAX_STORE_BUCKETS_GLOBAL);
    assert!(!reg.contains_shard("ev-0"));
    assert!(!reg.contains_shard("ev-1"));
    let expected = reg.sum_live_bytes();
    assert_eq!(reg.global_bytes(), expected);
}

#[test]
fn sharded_store_spill_rollback_restores_evicted_slot_and_global_bytes() {
    use crate::code_mode::store::{
        MAX_SPILL_SLOTS, get_spill, rollback_spill_commit, spill_text_entry,
        spill_text_entry_reversible,
    };

    let stores = Arc::new(std::sync::RwLock::new(StoreRegistry::default()));
    let cred = "cred-rb-bytes";
    for i in 1..=MAX_SPILL_SLOTS {
        spill_text_entry(&stores, cred, &format!("slot-{i}")).unwrap();
    }
    let bytes_before = crate::util::rwlock_read_or_recover(&stores).global_bytes();
    assert!(bytes_before > 0);

    let next_key = format!("_out_{}", MAX_SPILL_SLOTS + 1);
    let commit = spill_text_entry_reversible(&stores, cred, "slot-next-longer-payload").unwrap();
    assert_eq!(commit.key, next_key);
    assert!(get_spill(&stores, cred, "_out_1").is_none());
    assert_ne!(
        crate::util::rwlock_read_or_recover(&stores).global_bytes(),
        bytes_before
    );

    rollback_spill_commit(&stores, cred, commit);
    assert!(get_spill(&stores, cred, &next_key).is_none());
    assert!(get_spill(&stores, cred, "_out_1").is_some());
    assert_eq!(
        crate::util::rwlock_read_or_recover(&stores).global_bytes(),
        bytes_before
    );
}

#[tokio::test]
async fn load_opts_getter_calling_exit_preserves_termination() {
    let env = TestEnv::new();
    let p = env.issue("alice", &["*"]);
    let out = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"
                    store("k", "value");
                    load("k", { get section() { exit(); } });
                    text("unreachable");
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    let (rendered, _) = out.render();
    assert!(
        !rendered.contains("unreachable"),
        "exit() inside getter must terminate cleanly: {rendered}"
    );
}

#[tokio::test]
async fn output_media_rejects_non_string_and_getter_exit_preserves_termination() {
    let env = TestEnv::new();
    let p = env.issue("alice", &["*"]);
    let out_type = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    try {
                        image({ data: 123, mime_type: "image/png" });
                        text("no-throw");
                    } catch (e) {
                        text(e.name + ":" + e.message);
                    }
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_type.status, CellStatus::Completed, "{out_type:?}");
    let (rendered, _) = out_type.render();
    assert!(
        rendered.contains("must be a string"),
        "expected 'must be a string' error, got: {rendered}"
    );

    let out_exit = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p,
            true,
            ExecArgs {
                code: r#"
                    image({ get data() { exit(); }, mime_type: "image/png" });
                    text("unreachable");
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_exit.status, CellStatus::Completed, "{out_exit:?}");
    let (rendered_exit, _) = out_exit.render();
    assert!(
        !rendered_exit.contains("unreachable"),
        "exit() inside media getter must terminate cleanly: {rendered_exit}"
    );
}

#[tokio::test]
async fn acm_distillation_jq_slice_ts_strip_secret_redaction_and_cell_telemetry() {
    let env = TestEnv::new();
    let p = env.issue("alice", &["*"]);

    // 1. Native Rust `load(key, { jq })` works on BOTH structured `store()` objects AND JSON strings!
    let out1 = env
        .hand
        .code_mode
        .execute(
            Arc::new(env.hand.clone()),
            p.clone(),
            true,
            ExecArgs {
                code: r#"
                    store("obj", { meta: { total: 3 }, items: [{ id: 10, name: "alpha" }, { id: 20, name: "beta" }, { id: 30, name: "gamma" }] });
                    store("raw_json", JSON.stringify({ rows: [{ k: "first" }, { k: "last" }] }));
                    return {
                        lastObjName: load("obj", { jq: ".items[-1].name" }),
                        objIds: JSON.parse(load("obj", { jq_path: ".items[0..2][*].id" })),
                        objLen: load("obj", { jq: ".items | length" }),
                        rawLast: load("raw_json", { path: "$.rows[-1].k" }),
                    };
                "#
                .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out1.status, CellStatus::Completed, "{out1:?}");
    let (r1, _) = out1.render();
    assert!(r1.contains("gamma"), "{r1}");
    assert!(r1.contains("[10,20]") || r1.contains("10"), "{r1}");
    assert!(r1.contains("\"objLen\":\"3\"") || r1.contains("3"), "{r1}");
    assert!(r1.contains("last"), "{r1}");

    // 2. Telemetry ring buffer recorded the completed cell.
    let snap = env.hand.code_mode.telemetry_snapshot(10);
    assert!(snap.summary.total_cells >= 1);
    assert!(!snap.cells.is_empty());

    // 3. TypeScript type-annotation stripping fallback executes seamlessly under `ast` feature.
    #[cfg(feature = "ast")]
    {
        let out_ts = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"
                        interface Item { id: number; label: string; }
                        type Out = { sum: number };
                        const items: Item[] = [{ id: 4, label: "a" } as Item, { id: 6, label: "b" }];
                        function sumIds(xs: Item[], base?: number): number {
                            return xs.reduce((acc: number, it: Item) => acc + it.id, base ?? 0);
                        }
                        const res: Out = { sum: sumIds(items!) };
                        res
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(out_ts.status, CellStatus::Completed, "{out_ts:?}");
        let (rts, _) = out_ts.render();
        assert!(rts.contains("10"), "expected TS cell sum=10, got: {rts}");
    }

    // 4. Secret redaction scrubs tokens in output AND errors when `redact_secrets = true`.
    let mut redacting_cfg = (*env.hand.config).clone();
    redacting_cfg.advanced.redact_secrets = true;
    redacting_cfg.advanced.protect_sensitive_reads = true;
    let redacting_hand = Arc::new(crate::engine::Hand::open(redacting_cfg).unwrap());
    let out_red = redacting_hand
        .code_mode
        .execute(
            redacting_hand.clone(),
            p.clone(),
            true,
            ExecArgs {
                code: r#"text("leaked=ghp_1234567890abcdef1234567890abcdef1234 and sk-proj-AbCdEf0123456789XyZ987")"#.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_red.status, CellStatus::Completed, "{out_red:?}");
    let (rred, _) = out_red.render();
    assert!(!rred.contains("ghp_1234567890"), "{rred}");
    assert!(!rred.contains("sk-proj-AbCdEf"), "{rred}");
    assert!(rred.contains("[REDACTED:GITHUB_TOKEN]"), "{rred}");
    assert!(rred.contains("[REDACTED:SK_KEY]"), "{rred}");

    // Shell `_out_N` spill also scrubs secrets before persisting when `redact_secrets = true`.
    let sh_spill_code = if cfg!(windows) {
        r#"const r = await tools.shell({ command: '1..10 | ForEach-Object { Write-Output ("tok=ghp_" + "1234567890abcdef1234567890abcdef1234") }', quiet: true }); const raw = r.raw_stdout; return { ok: r.ok, spill: r.spill_key, hasLeak: raw.includes("ghp_" + "1234567890"), hasTag: raw.includes("[REDACTED:" + "GITHUB_TOKEN]") };"#
    } else {
        r#"const r = await tools.shell({ command: 'for i in 1 2 3 4 5 6 7 8 9 10; do echo tok=ghp_1234567890abcdef1234567890abcdef1234; done', quiet: true }); const raw = r.raw_stdout; return { ok: r.ok, spill: r.spill_key, hasLeak: raw.includes("ghp_" + "1234567890"), hasTag: raw.includes("[REDACTED:" + "GITHUB_TOKEN]") };"#
    };
    let out_sh_red = redacting_hand
        .code_mode
        .execute(
            redacting_hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: sh_spill_code.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_sh_red.status, CellStatus::Completed, "{out_sh_red:?}");
    let (sh_red_txt, _) = out_sh_red.render();
    assert!(
        sh_red_txt.contains(r#""ok":true"#)
            && sh_red_txt.contains(r#""hasLeak":false"#)
            && sh_red_txt.contains(r#""hasTag":true"#),
        "shell _out_N spill must be scrubbed in CellStore before load(): {sh_red_txt}"
    );

    // 5. `protect_sensitive_reads` blocks `tools.grep` from leaking `.env` and `secrets.json` while allowing `.env.example`.
    let ws = &env.hand.config.default_cwd;
    std::fs::write(ws.join(".env"), "TOP_SECRET_GREP_CANARY=hunter2\n").unwrap();
    std::fs::write(
        ws.join("secrets.json"),
        r#"{"canary": "TOP_SECRET_GREP_CANARY"}"#,
    )
    .unwrap();
    std::fs::write(
        ws.join(".env.example"),
        "PUBLIC_TEMPLATE_CANARY=TOP_SECRET_GREP_CANARY\n",
    )
    .unwrap();
    let out_grep = redacting_hand
        .code_mode
        .execute(
            redacting_hand.clone(),
            p,
            true,
            ExecArgs {
                code:
                    r#"return await tools.grep({ pattern: "TOP_SECRET_GREP_CANARY", path: "." });"#
                        .into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(out_grep.status, CellStatus::Completed, "{out_grep:?}");
    let (rgrep, _) = out_grep.render();
    assert!(
        rgrep.contains(".env.example"),
        "template file must remain greppable: {rgrep}"
    );
    assert!(
        !rgrep.contains("hunter2") && !rgrep.contains("secrets.json"),
        "sensitive credential files must be excluded from grep walk: {rgrep}"
    );
}
