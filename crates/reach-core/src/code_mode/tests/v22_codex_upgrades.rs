//! Regression and chaos tests for v2.2 V8 unification and Codex-adapted engineering upgrades:
//! rolling HeadTail output buffering, >4 OutputGap auto-merge, oversized error pre-truncation,
//! V8 re-entrant exit() guards, legacy config.json backward compatibility, and schema bounds.
use super::harness::TestEnv;
use crate::{
    code_mode::{
        actor::payload::prepare_delivery_snapshot,
        common::OutputItem,
        output::{
            CollectedOutput, MAX_OUTPUT_BYTES, MAX_SERVER_DIAGNOSTIC_BYTES, OutputBoundary,
            OutputBuffer, OutputOmission, bound_error_text, render_collected,
        },
        schema::format_signature_for_test,
        store::{StoreRegistry, get_spill, rollback_spill_commit},
        types::{BYTES_PER_TOKEN, CellStatus, ExecArgs},
    },
    config::Config,
    types::JsEngine,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[test]
fn rolling_head_tail_50mib_spam_keeps_head_tail_images_and_supports_spill_rollback() {
    let mut buf = OutputBuffer::default();
    buf.push(OutputItem::Text {
        text: "HEAD_SENTINEL_000\n".to_string(),
    });
    buf.push(OutputItem::Image {
        mime_type: "image/png".to_string(),
        data: "AAA=".to_string(),
        bytes: 3,
    });

    // Push ~50 MiB of streaming text in 100 KiB chunks.
    let chunk = "x".repeat(100 * 1024);
    for i in 0..500usize {
        buf.push(OutputItem::Text {
            text: format!("chunk_{i:04}:{chunk}\n"),
        });
    }
    buf.push(OutputItem::Image {
        mime_type: "image/png".to_string(),
        data: "BBB=".to_string(),
        bytes: 3,
    });
    buf.push(OutputItem::Text {
        text: "TAIL_SENTINEL_FINAL_ERROR: 42\n".to_string(),
    });

    let raw = buf.drain_raw();
    assert!(
        !raw.collected.gaps.is_empty(),
        "50 MiB spam must record collector gaps"
    );
    let total_omitted: u64 = raw
        .collected
        .gaps
        .iter()
        .map(|g| g.omitted.text_bytes)
        .sum();
    assert!(
        total_omitted > 47 * 1024 * 1024,
        "expected >47 MiB omitted, got {total_omitted}"
    );
    let retained_text_bytes: usize = raw
        .collected
        .items
        .iter()
        .map(|it| match it {
            OutputItem::Text { text } => text.len(),
            OutputItem::Image { .. }
            | OutputItem::Audio { .. }
            | OutputItem::ResourceBlob { .. } => 0,
        })
        .sum();
    assert!(
        retained_text_bytes <= MAX_OUTPUT_BYTES,
        "retained text {retained_text_bytes} > {MAX_OUTPUT_BYTES}"
    );
    let all_text: String = raw
        .collected
        .items
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(all_text.contains("HEAD_SENTINEL_000"), "head marker lost");
    assert!(
        all_text.contains("TAIL_SENTINEL_FINAL_ERROR: 42"),
        "tail marker lost"
    );
    let img_count = raw
        .collected
        .items
        .iter()
        .filter(|it| matches!(it, OutputItem::Image { .. }))
        .count();
    assert_eq!(img_count, 2, "both images must survive rolling text spam");

    // Prepare budgeted delivery with Spill-to-Store, then roll back and verify lossless restore.
    let stores = Arc::new(Mutex::new(StoreRegistry::default()));
    let max_tokens = 256;
    let (items, truncated, pending, rollback) =
        prepare_delivery_snapshot(&stores, "cred-50m", raw, max_tokens);
    assert!(truncated);
    let pending = pending.expect("expected _out_1 spill");
    assert_eq!(pending.key, "_out_1");
    assert!(get_spill(&stores, "cred-50m", "_out_1").is_some());

    let rendered_text: String = items
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(rendered_text.contains("HEAD_SENTINEL_000"));
    assert!(rendered_text.contains("TAIL_SENTINEL_FINAL_ERROR: 42"));
    assert!(rendered_text.contains("saved in load(\"_out_1\")"));
    assert!(rendered_text.contains("Code Mode session output limit reached"));

    rollback_spill_commit(&stores, "cred-50m", pending);
    assert!(get_spill(&stores, "cred-50m", "_out_1").is_none());
    buf.restore_front(rollback.expect("expected rollback snapshot"));
    let restored = buf.drain_raw();
    assert_eq!(restored.collected.gaps.len(), 1);
    assert!(
        restored
            .collected
            .items
            .iter()
            .filter(|it| matches!(it, OutputItem::Image { .. }))
            .count()
            == 2
    );
}

#[test]
fn output_gap_auto_merges_over_four_positions_and_respects_utf8_boundaries() {
    let mut collected = CollectedOutput::default();
    for i in 0..6usize {
        collected.items.push(OutputItem::Text {
            text: format!("段落{i}🚀内容"),
        });
        collected.push_gap(
            OutputBoundary {
                item_index: i,
                text_offset: 5, // deliberately mid-UTF-8 char boundary
            },
            OutputOmission {
                text_bytes: 100,
                text_items: 1,
                image_items: usize::from(i == 0) as u64,
            },
        );
    }

    let (rendered, truncated) = render_collected(collected, 100_000, false, None);
    assert!(truncated);
    let notices: Vec<&str> = rendered
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text }
                if text.contains("Code Mode session output limit reached") =>
            {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        notices.len(),
        1,
        ">4 distinct gaps must auto-merge into 1 summary notice: {notices:?}"
    );
    assert!(notices[0].contains("across this observation, omitted 600 text bytes"));
    assert!(notices[0].contains("discarded 6 text segments, 1 images"));
    let non_notice: String = rendered
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text }
                if !text.contains("Code Mode session output limit reached") =>
            {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect();
    for i in 0..6usize {
        assert!(
            non_notice.contains(&format!("段落{i}🚀内容")),
            "missing segment {i}: {non_notice}"
        );
    }
}

#[test]
fn bound_error_text_prevents_oom_and_preserves_head_and_tail_utf8() {
    let huge = format!(
        "TypeError: 开头报错🚀\n{}\nTAIL_STACK_FRAME_FINAL🔥",
        "中间堆栈帧信息_0123456789\n".repeat(100_000)
    );
    assert!(huge.len() > 2 * 1024 * 1024);
    let bounded = bound_error_text(&huge);
    assert!(
        bounded.len() <= MAX_SERVER_DIAGNOSTIC_BYTES,
        "len={} > {MAX_SERVER_DIAGNOSTIC_BYTES}",
        bounded.len()
    );
    assert!(bounded.contains("TypeError: 开头报错🚀"));
    assert!(bounded.contains("TAIL_STACK_FRAME_FINAL🔥"));
}

#[test]
fn legacy_quickjs_config_deserializes_smoothly_to_v8() {
    for raw_val in ["quickjs", "quick-js", "quick_js", "v8"] {
        let cfg: Config = serde_json::from_value(json!({ "listen": "127.0.0.1:42373", "auth_file": "auth.json", "default_cwd": ".", "state_dir": "state", "js_engine": raw_val }))
            .unwrap_or_else(|e| panic!("failed to deserialize js_engine={raw_val}: {e}"));
        assert_eq!(cfg.js_engine, JsEngine::V8);
        assert_eq!(serde_json::to_value(cfg.js_engine).unwrap(), json!("v8"));
    }
}

#[test]
fn schema_ts_renderer_handles_cycles_diamonds_budgets_empty_enum_tuples_and_numeric_bounds() {
    // 1. Cyclic + root `#` + percent-encoded $ref
    let cyclic = json!({
        "type": "object",
        "$defs": {
            "My Node": {
                "type": "object",
                "properties": {
                    "self": { "$ref": "#/$defs/My%20Node" },
                    "root": { "$ref": "#" }
                }
            }
        },
        "properties": {
            "node": { "$ref": "#/$defs/My%20Node" }
        }
    });
    let sig = format_signature_for_test("cyc", &cyclic, false);
    assert!(sig.contains("self?:any"), "{sig}");
    assert!(sig.contains("root?:{node?:any}"), "{sig}");

    // 2. Diamond $ref explosion is bounded cleanly by MAX_REF_EXPANSIONS (32)
    let mut defs = serde_json::Map::new();
    defs.insert("n0".into(), json!({ "type": "string" }));
    for i in 1..=12 {
        let prev = format!("#/$defs/n{}", i - 1);
        defs.insert(
            format!("n{i}"),
            json!({ "type": "object", "properties": { "a": { "$ref": prev }, "b": { "$ref": prev } } }),
        );
    }
    let diamond = json!({
        "type": "object",
        "$defs": defs,
        "properties": { "top": { "$ref": "#/$defs/n12" } }
    });
    let diamond_sig = format_signature_for_test("dia", &diamond, false);
    assert!(
        diamond_sig.len() < 80_000,
        "diamond exploded: {}",
        diamond_sig.len()
    );

    // 3. Empty enum -> never, boolean schemas, prefixItems, allOf, empty property name, numeric bounds
    let rich = json!({
        "type": "object",
        "properties": {
            "empty_e": { "enum": [] },
            "allow_all": true,
            "deny_all": false,
            "pair": { "type": "array", "prefixItems": [{ "type": "string" }, { "type": "integer" }] },
            "inter": { "allOf": [{ "type": "object", "properties": { "a": { "type": "string" } } }, { "type": "object", "properties": { "b": { "type": "number" } } }] },
            "bounded": { "type": "integer", "minimum": 1, "maximum": 100 },
            "": { "type": "string" },
            "huge_const": { "const": "A".repeat(100_000) }
        }
    });
    let full_sig = format_signature_for_test("rich", &rich, false);
    assert!(full_sig.contains("empty_e?:never"), "{full_sig}");
    assert!(full_sig.contains("allow_all?:any"), "{full_sig}");
    assert!(full_sig.contains("deny_all?:never"), "{full_sig}");
    assert!(full_sig.contains("pair?:[string,number]"), "{full_sig}");
    assert!(
        full_sig.contains("inter?:{a?:string}&{b?:number}"),
        "{full_sig}"
    );
    assert!(full_sig.contains("bounded?:number/*1..100*/"), "{full_sig}");
    assert!(full_sig.contains("\"\"?:string"), "{full_sig}");
    assert!(full_sig.contains("huge_const?:any"), "{full_sig}");

    // Static outer signature (hoist_common = true) must NOT emit numeric bound comments
    let compact_sig = format_signature_for_test("rich", &rich, true);
    assert!(!compact_sig.contains("/*1..100*/"), "{compact_sig}");
}

#[tokio::test]
async fn v8_runtime_reentrant_exit_guards_null_proto_iterator_and_streaming_head_tail() {
    let env = TestEnv::new();
    let cm = &env.hand.code_mode;
    let principal = env.issue("u1", &["read"]);

    // 1. Malicious getters & toJSON re-entering exit() must complete cleanly without error.
    for code in [
        r#"content({ get type() { exit(); return "text"; }, text: "NEVER" });"#,
        r#"content({ type: "text", get text() { exit(); return "NEVER"; } });"#,
        r#"text({ toJSON() { exit(); return "NEVER"; } });"#,
        r#"clearTimeout({ valueOf() { exit(); return 1; } });"#,
    ] {
        let out = cm
            .execute(
                Arc::new(env.hand.clone()),
                principal.clone(),
                false,
                ExecArgs {
                    code: code.to_string(),
                    yield_ms: Some(5_000),
                    max_output_tokens: None,
                    cwd: None,
                    inputs: Default::default(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            out.status,
            CellStatus::Completed,
            "code={code} err={:?}",
            out.error
        );
        assert!(out.error.is_none(), "code={code} err={:?}", out.error);
        let (rendered, _) = out.render();
        assert!(
            !rendered.contains("NEVER"),
            "code={code} leaked: {rendered}"
        );
    }

    // 2. Stateful iterable in content() works cleanly even under Object.prototype pollution.
    let iter_out = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
                    Object.prototype.poisoned = 123;
                    function* gen() {
                        yield { type: "text", text: "GEN_A" };
                        yield { type: "text", text: "GEN_B" };
                    }
                    content(gen());
                "#
                .to_string(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(iter_out.status, CellStatus::Completed);
    let (iter_txt, _) = iter_out.render();
    assert!(
        iter_txt.contains("GEN_A") && iter_txt.contains("GEN_B"),
        "{iter_txt}"
    );

    // 3. Streaming >2 MiB loop in V8 preserves BOTH head and tail via rolling HeadTail.
    let loop_out = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
                    text("LOOP_HEAD_START");
                    const chunk = "z".repeat(32 * 1024);
                    for (let i = 0; i < 80; i++) text(i + ":" + chunk);
                    text("LOOP_TAIL_END_999");
                "#
                .to_string(),
                yield_ms: Some(10_000),
                max_output_tokens: Some(500),
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(loop_out.status, CellStatus::Completed);
    assert!(loop_out.truncated);
    let (loop_txt, _) = loop_out.render();
    assert!(
        loop_txt.contains("LOOP_HEAD_START"),
        "head lost: {loop_txt}"
    );
    assert!(
        loop_txt.contains("LOOP_TAIL_END_999"),
        "tail lost: {loop_txt}"
    );
    assert!(
        loop_txt.len() <= 500 * BYTES_PER_TOKEN + 512,
        "budget exceeded: {}",
        loop_txt.len()
    );

    cm.shutdown();
}

#[test]
fn ts_renderer_control_char_const_respects_6x_escape_budget() {
    let ctrl = "\u{0001}".repeat(12_000);
    let schema = json!({
        "type": "object",
        "properties": {
            "big_ctrl": { "const": ctrl }
        }
    });
    let rendered = format_signature_for_test("ctrl_test", &schema, false);
    assert!(
        rendered.contains("big_ctrl?:any"),
        "control-char const exceeding 6x budget must degrade to any: {rendered}"
    );
}

#[tokio::test]
async fn v8_content_text_non_string_throws_catchable_type_error() {
    let env = TestEnv::new();
    let cm = &env.hand.code_mode;
    let principal = env.issue("u1", &["read"]);
    let res = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal,
            false,
            ExecArgs {
                code: r#"
                    let caught = "none";
                    try {
                        content({ type: "text", text: 123 });
                    } catch (e) {
                        caught = String(e);
                    }
                    return caught;
                "#
                .to_string(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(res.status, CellStatus::Completed);
    let (out, _) = res.render();
    assert!(
        out.contains("text ContentBlock requires string"),
        "expected catchable TypeError from content({{type:'text', text:123}}), got: {out}"
    );
    cm.shutdown();
}
