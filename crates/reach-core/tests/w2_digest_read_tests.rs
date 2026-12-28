//! Wave 2 · W2-C end-to-end contract & regression tests:
//! - P1-3: 7-class `DocKind` Spill semantic distillation + pure-Rust identifier/CJK BM25 `load(key, { query })`
//! - P1-5: Multi-range `read` (`path:1-20,80-120`) with single-pass `SnapshotCache` OCC seeding + directory AST `outline` with `match`

use reach_core::{
    Config, PromptMode, ShellKind, ToolSurface,
    auth::{PathMode, Principal, Store},
    catalog,
    code_mode::{CellStatus, CodeMode, ExecArgs, OutputItem},
    engine::Hand,
};
use serde_json::{Value, json};
use std::{fs, path::Path, sync::Arc};

fn setup_hand(dir: &Path) -> (Hand, Principal, Principal) {
    let auth_path = dir.join(".reach-data/auth.json");
    fs::create_dir_all(auth_path.parent().expect("parent")).expect("mkdir");
    let mut store = Store::default();
    let (_, tok_rw) = store
        .issue("alice", "Alice", vec!["*".into()], Some(3600))
        .expect("issue rw");
    let (_, tok_wo) = store
        .issue("writer", "WriteOnly", vec!["write".into()], Some(3600))
        .expect("issue wo");
    for cred in store.credentials.values_mut() {
        cred.path_mode = Some(PathMode::Allow);
        cred.roots = vec![dir.to_path_buf()];
        cred.default_cwd = Some(dir.to_path_buf());
    }
    store.save(&auth_path).expect("save auth");
    let alice = store.authenticate(&tok_rw).expect("auth rw");
    let write_only = store.authenticate(&tok_wo).expect("auth wo");

    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": dir}))
            .expect("config");
    cfg.auth_file = auth_path;
    cfg.state_dir = dir.join(".reach-data");
    cfg.default_cwd = dir.to_path_buf();
    let mut hand = Hand::open(cfg).expect("open Hand");
    hand.code_mode = Arc::new(CodeMode::with_worker_exe(std::path::PathBuf::from(env!(
        "CARGO_BIN_EXE_reach"
    ))));
    (hand, alice, write_only)
}

async fn run_cell(
    hand: &Hand,
    principal: &Principal,
    code: &str,
    max_output_tokens: Option<usize>,
) -> (CellStatus, String) {
    let reply = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            principal.clone(),
            false,
            ExecArgs {
                code: code.to_owned(),
                yield_ms: Some(15_000),
                max_output_tokens,
                ..Default::default()
            },
        )
        .await
        .expect("execute cell");
    let status = reply.status;
    let rendered = reply
        .items
        .iter()
        .filter_map(|item| match item {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    (status, rendered)
}

fn extract_spill_key(rendered: &str) -> String {
    let marker = "saved in load(\"";
    let start = rendered
        .find(marker)
        .unwrap_or_else(|| panic!("expected spill marker in:\n{rendered}"))
        + marker.len();
    let end = rendered[start..]
        .find("\")")
        .expect("closing quote in spill marker");
    rendered[start..start + end].to_owned()
}

fn assert_commonmark_fences_closed(s: &str) {
    let mut open: Option<(u8, usize)> = None;
    for line in s.lines() {
        let trimmed_start = line.trim_start_matches(' ');
        let indent = line.len() - trimmed_start.len();
        if indent > 3 {
            continue;
        }
        let bytes = trimmed_start.as_bytes();
        let Some(&ch) = bytes.first() else {
            continue;
        };
        if ch != b'`' && ch != b'~' {
            continue;
        }
        let count = bytes.iter().take_while(|&&b| b == ch).count();
        if count < 3 {
            continue;
        }
        let rest = &trimmed_start[count..];
        match open {
            None => {
                if ch == b'`' && rest.as_bytes().contains(&b'`') {
                    continue;
                }
                open = Some((ch, count));
            }
            Some((och, ocount)) => {
                if ch == och && count >= ocount && rest.trim_matches([' ', '\t', '\r']).is_empty() {
                    open = None;
                }
            }
        }
    }
    assert!(
        open.is_none(),
        "CommonMark fence left unclosed ({open:?}) in output:\n{s}"
    );
}

#[tokio::test]
async fn w2c_seven_dockinds_spill_distillation_and_sectioned_preservation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    // 1. Json (pretty object + NDJSON + truncated single-line JSON)
    let (_, json_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const obj = {
            service: "reach-mcp",
            version: 2,
            endpoints: Array.from({ length: 120 }, (_, i) => ({
                id: i,
                route: `/api/v2/resource/${i}`,
                healthy: true
            }))
        };
        text(JSON.stringify(obj, null, 2));
        "####,
        Some(350),
    )
    .await;
    assert!(
        json_spill.contains("[digest: json"),
        "expected json digest:\n{json_spill}"
    );
    assert!(json_spill.contains("\"endpoints\""));
    let _ = extract_spill_key(&json_spill);

    let (_, ndjson_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const rows = Array.from({ length: 180 }, (_, i) =>
            JSON.stringify({ seq: i + 1, event: "heartbeat", latency_ms: i * 2 })
        ).join("\n");
        text(rows);
        "####,
        Some(350),
    )
    .await;
    assert!(
        ndjson_spill.contains("[digest: json (ndjson"),
        "expected ndjson digest:\n{ndjson_spill}"
    );

    // 2. Table (Markdown pipe table)
    let (_, table_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const lines = ["| Shard | Region | P99 |", "| --- | --- | --- |"];
        for (let i = 1; i <= 150; i++) {
            lines.push(`| shard_${i} | ap-east-${i % 3} | ${i}.4ms |`);
        }
        text(lines.join("\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(
        table_spill.contains("[digest: table"),
        "expected table digest:\n{table_spill}"
    );
    assert!(table_spill.contains("| Shard | Region | P99 |"));
    assert!(table_spill.contains("rows omitted"));
    assert!(table_spill.contains("| shard_150 |"));

    // 3. BuildLog vs Source Code with `// error:` comments (comment guard!)
    let (_, log_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const log = [];
        for (let i = 0; i < 60; i++) {
            log.push(`   Compiling dep_crate_${i} v0.1.${i}`);
        }
        log.push("error[E0597]: ` borrowed_buf` does not live long enough");
        log.push("  --> crates/reach-core/src/lib.rs:88:13");
        log.push("   |");
        log.push("88 |     consume(&borrowed_buf);");
        log.push("   |             ^^^^^^^^^^^^^ borrowed value does not live long enough");
        for (let i = 60; i < 120; i++) {
            log.push(`   Checking extra_crate_${i} v0.2.0`);
        }
        text(log.join("\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(
        log_spill.contains("[digest: build_log"),
        "expected build_log digest:\n{log_spill}"
    );
    assert!(
        log_spill.contains("error[E0597]"),
        "diagnostic block must survive build_log distillation:\n{log_spill}"
    );

    let (_, commented_code_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const src = [
            "// error: simulated diagnostic comment in source header",
            "// error[E0382]: do not misclassify source comments as build logs",
            "/* error: block comment */",
        ];
        for (let i = 0; i < 90; i++) {
            src.push(`pub fn compute_kernel_${i}(x: usize) -> usize {\n    // error: inline note ${i}\n    x + ${i}\n}\n`);
        }
        text(src.join("\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(
        commented_code_spill.contains("[digest: code"),
        "source comments must NOT trigger build_log:\n{commented_code_spill}"
    );

    // 4. Markdown with boilerplate suppression
    let (_, md_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const md = [
            "# Distributed Engine Guide",
            "Core overview of the runtime architecture.",
            "## Execution Pipeline",
            " isolate scheduling and snapshot verification. ".repeat(30),
            "## Memory Safety",
            " zero-copy buffer management details. ".repeat(30),
            "## Trait Implementations",
            "### impl Clone for EngineHandle",
            "boilerplate clone details ".repeat(40),
            "## See Also",
            "- [External Spec](https://example.com) ".repeat(30),
        ];
        text(md.join("\n\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(
        md_spill.contains("[digest: markdown"),
        "expected markdown digest:\n{md_spill}"
    );
    assert!(md_spill.contains("Execution Pipeline"));
    assert!(
        md_spill.contains("boilerplate sections suppressed"),
        "expected boilerplate suppression summary:\n{md_spill}"
    );

    // 5. Diff
    let (_, diff_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const d = [];
        for (let f = 1; f <= 20; f++) {
            d.push(`diff --git a/src/mod_${f}.rs b/src/mod_${f}.rs`);
            d.push(`--- a/src/mod_${f}.rs`);
            d.push(`+++ b/src/mod_${f}.rs`);
            d.push(`@@ -10,6 +10,8 @@ pub fn handler_${f}() {`);
            d.push("     let existing = true;");
            d.push("+    let added_flag = 42;");
            d.push("+    verify_state(added_flag);");
        }
        text(d.join("\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(
        diff_spill.contains("[digest: diff"),
        "expected diff digest:\n{diff_spill}"
    );
    assert!(diff_spill.contains("src/mod_1.rs"));

    // 6. Flat preserves head/tail bookends
    let (_, flat_spill) = run_cell(
        &hand,
        &alice,
        r####"
        const lines = ["HEAD_SENTINEL_FIRST_LINE"];
        for (let i = 0; i < 200; i++) {
            lines.push(`ordinary prose sentence without headings or tables number ${i}`);
        }
        lines.push("TAIL_SENTINEL_LAST_LINE");
        text(lines.join("\n"));
        "####,
        Some(350),
    )
    .await;
    assert!(flat_spill.starts_with("HEAD_SENTINEL_FIRST_LINE"));
    assert!(flat_spill.contains("TAIL_SENTINEL_LAST_LINE"));

    // 7. Existing `=== section ===` multi-section spill behavior remains intact
    let (_, sec_spill) = run_cell(
        &hand,
        &alice,
        r####"
        text("=== stdout ===\n" + "alpha line\n".repeat(300) + "\n=== stderr ===\nerror: section boom\n");
        "####,
        Some(350),
    )
    .await;
    assert!(sec_spill.contains("=== stdout ==="));
    assert!(sec_spill.contains("=== stderr ==="));
    assert!(sec_spill.contains("error: section boom"));
}

#[tokio::test]
async fn w2c_bm25_load_query_identifiers_cjk_fence_balance_and_section_composition() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    // Spill a rich multi-section Markdown technical manual with camelCase, HTTPServer, CJK,
    // a 140-line fenced Rust block, and a Trait Implementations boilerplate trap.
    let (status, spilled) = run_cell(
        &hand,
        &alice,
        r####"
        const parts = ["# Reach Technical Architecture\nIntroductory overview.\n"];
        for (let i = 1; i <= 18; i++) {
            parts.push(`## Subsystem ${i}\nGeneral background notes for module ${i}.\n` + "filler text ".repeat(25));
        }
        parts.push(
            "## Gateway Routing\n" +
            "The primary ingress uses `parseHTTPServerV2Config` and `reconcile_snapshot_sha256` to validate requests.\n"
        );
        parts.push(
            "## 分布式语义蒸馏引擎\n" +
            "通过纯 Rust 稀疏索引与中文双字切分实现零拷贝高精度段落检索，彻底避免多字节 UTF-8 截断崩溃。\n"
        );
        const longFence = ["## Fenced Kernel Implementation", "```rust"];
        for (let i = 0; i < 140; i++) {
            if (i === 70) {
                longFence.push("pub fn critical_fence_needle_v2() -> &'static str { \"EXACT_FENCE_HIT\" }");
            } else {
                longFence.push(`fn helper_padding_${i}(v: usize) -> usize { v.wrapping_mul(${i + 3}) }`);
            }
        }
        longFence.push("```");
        parts.push(longFence.join("\n"));
        parts.push(
            "## Trait Implementations\n### impl Clone for HTTPServerV2Config\n" +
            "Boilerplate clone implementation mentioning parseHTTPServerV2Config.\n"
        );
        text(parts.join("\n\n"));
        "####,
        Some(350),
    )
    .await;
    assert_eq!(status, CellStatus::Completed);
    let key = extract_spill_key(&spilled);

    // 1. Identifier split query (`HTTP server v2 config`) ranks primary Gateway Routing first
    let (st1, hit_ident) = run_cell(
        &hand,
        &alice,
        &format!(r####"text(load({key:?}, {{ query: "HTTP server v2 config", limit: 2 }}));"####),
        None,
    )
    .await;
    assert_eq!(st1, CellStatus::Completed);
    assert!(
        hit_ident.contains("Gateway Routing"),
        "expected Gateway Routing in:\n{hit_ident}"
    );
    assert!(hit_ident.contains("parseHTTPServerV2Config"));
    assert_commonmark_fences_closed(&hit_ident);

    // 2. CJK query (`语义蒸馏 稀疏索引`) retrieves Chinese section without UTF-8 panic
    let (st2, hit_cjk) = run_cell(
        &hand,
        &alice,
        &format!(r####"text(load({key:?}, {{ query: "语义蒸馏 稀疏索引", limit: 1 }}));"####),
        None,
    )
    .await;
    assert_eq!(st2, CellStatus::Completed);
    assert!(
        hit_cjk.contains("零拷贝高精度段落检索"),
        "expected CJK body in:\n{hit_cjk}"
    );
    assert_commonmark_fences_closed(&hit_cjk);

    // 3. Hit inside 140-line fenced Rust block maintains balanced ``` fences
    let (st3, hit_fence) = run_cell(
        &hand,
        &alice,
        &format!(
            r####"text(load({key:?}, {{ query: "critical_fence_needle_v2", limit: 1 }}));"####
        ),
        None,
    )
    .await;
    assert_eq!(st3, CellStatus::Completed);
    assert!(
        hit_fence.contains("EXACT_FENCE_HIT"),
        "expected mid-fence hit in:\n{hit_fence}"
    );
    assert_commonmark_fences_closed(&hit_fence);

    // 4. Giant single-line minified JSON (> 24 KB) supports mid-line BM25 retrieval + section composition + mutual exclusion check
    let (st4, check_out) = run_cell(
        &hand,
        &alice,
        r####"
        const bigSingle = "{\"head\":\"" + "x".repeat(12000) + "\",\"deepTargetToken\":\"单行命中载荷_99\",\"tail\":\"" + "y".repeat(12000) + "\"}";
        store("single_json", bigSingle);
        const singleHit = load("single_json", { query: "deepTargetToken 单行命中" });

        store("sec_doc", "=== alpha ===\nunrelated\n\n=== beta ===\n# Auth\nUses oauthRefreshTokenV2 flow.\n");
        const secHit = load("sec_doc", { section: "beta", query: "oauth refresh v2" });

        let mutexErr = "";
        try {
            load("sec_doc", { query: "oauth", grep: "oauth" });
        } catch (e) {
            mutexErr = String(e);
        }
        text(JSON.stringify({ singleHit, secHit, mutexErr }));
        "####,
        None,
    )
    .await;
    assert_eq!(st4, CellStatus::Completed);
    let parsed: Value = serde_json::from_str(&check_out).expect("valid json result");
    assert!(
        parsed["singleHit"]
            .as_str()
            .unwrap_or("")
            .contains("单行命中载荷_99"),
        "{parsed}"
    );
    assert!(
        parsed["secHit"]
            .as_str()
            .unwrap_or("")
            .contains("oauthRefreshTokenV2"),
        "{parsed}"
    );
    assert!(
        parsed["mutexErr"]
            .as_str()
            .unwrap_or("")
            .contains("mutually exclusive"),
        "{parsed}"
    );
}

#[tokio::test]
async fn w2c_multi_range_read_merging_occ_edit_large_file_and_write_only_scrub() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, write_only) = setup_hand(dir.path());

    // 1. Create a 100-line Rust file and read unsorted + overlapping + single-line ranges
    let content = (1..=100)
        .map(|i| format!("pub const VAL_{i}: usize = {i};"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(dir.path().join("sample.rs"), &content).expect("write sample.rs");

    let read_reply = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "sample.rs:15-18,2-4,17-20,40"}),
        )
        .await
        .expect("multi-range read");
    assert!(!read_reply.execution_failed());
    let rv = serde_json::to_value(&read_reply).expect("to_value");
    let text = rv["text"].as_str().expect("text field");
    assert!(text.contains("2: pub const VAL_2: usize = 2;"), "{text}");
    assert!(text.contains("4: pub const VAL_4: usize = 4;"), "{text}");
    assert!(!text.contains("5: pub const VAL_5"), "{text}");
    assert!(
        text.contains("--- L15-L20 ---"),
        "overlapping 15-18 and 17-20 must merge into 15-20:\n{text}"
    );
    assert!(text.contains("15: pub const VAL_15: usize = 15;"), "{text}");
    assert!(text.contains("20: pub const VAL_20: usize = 20;"), "{text}");
    assert!(text.contains("--- L40 ---"), "{text}");
    assert!(text.contains("40: pub const VAL_40: usize = 40;"), "{text}");
    assert!(!rv["eof"].as_bool().unwrap_or(false));
    let oob_reply = hand
        .execute_for(&alice, "Read", json!({"path": "sample.rs:105-110"}))
        .await
        .expect("oob multi-range");
    let oob_v = serde_json::to_value(&oob_reply).expect("oob json");
    assert_eq!(oob_v["eof"], json!(true));

    // 2. Immediate `Edit` on line 90 (outside the read ranges!) succeeds via OCC cache seeded during single read!
    let edit_ok = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "sample.rs",
                "old_string": "pub const VAL_90: usize = 90;",
                "new_string": "pub const VAL_90: usize = 9000;"
            }),
        )
        .await
        .expect("OCC edit after multi-range read");
    assert!(
        !edit_ok.execution_failed(),
        "{}",
        serde_json::to_string(&edit_ok).unwrap_or_default()
    );
    assert!(
        fs::read_to_string(dir.path().join("sample.rs"))
            .expect("read disk")
            .contains("VAL_90: usize = 9000;")
    );

    // External modification behind Hand's back must trigger OCC conflict!
    let tampered = fs::read_to_string(dir.path().join("sample.rs"))
        .expect("read")
        .replace("VAL_91: usize = 91;", "VAL_91: usize = 9999;");
    fs::write(dir.path().join("sample.rs"), tampered).expect("tamper");
    let edit_conflict = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "sample.rs",
                "old_string": "pub const VAL_92: usize = 92;",
                "new_string": "pub const VAL_92: usize = 0;"
            }),
        )
        .await;
    let is_conflict = match edit_conflict {
        Err(e) => format!("{:?}", e.code).to_lowercase().contains("conflict"),
        Ok(rep) => rep.execution_failed(),
    };
    assert!(is_conflict, "external tamper must fail OCC check");

    // 3. Large file (> 1 MiB) streamed multi-range read also records observed SHA-256 for OCC Edit!
    let large_lines = (1..=22_000)
        .map(|i| format!("line_{i:05}_{}", "x".repeat(50)))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(large_lines.len() > 1024 * 1024);
    fs::write(dir.path().join("large.txt"), &large_lines).expect("write large.txt");

    let large_read = hand
        .execute_for(&alice, "Read", json!({"path": "large.txt:1-3,1000-1002"}))
        .await
        .expect("large multi-range read");
    assert!(!large_read.execution_failed());
    let lrv = serde_json::to_value(&large_read).expect("json");
    let ltext = lrv["text"].as_str().expect("large text");
    assert!(ltext.contains("1: line_00001_"), "{ltext}");
    assert!(ltext.contains("--- L1000-L1002 ---"), "{ltext}");
    assert!(ltext.contains("1000: line_01000_"), "{ltext}");

    let large_edit = hand
        .execute_for(
            &alice,
            "Edit",
            json!({
                "path": "large.txt",
                "old_string": format!("line_05000_{}", "x".repeat(50)),
                "new_string": "line_05000_UPDATED"
            }),
        )
        .await
        .expect("OCC edit on >1MiB file after multi-range read");
    assert!(
        !large_edit.execution_failed(),
        "{}",
        serde_json::to_string(&large_edit).unwrap_or_default()
    );

    // 4. Comma-in-filename (`a,b.txt:2-3`) works, while malformed trailing/empty comma or reversed range errors cleanly
    fs::write(dir.path().join("a,b.txt"), "one\ntwo\nthree\nfour\n").expect("write a,b.txt");
    let comma_file = hand
        .execute_for(&alice, "Read", json!({"path": "a,b.txt:2-3"}))
        .await
        .expect("comma filename read");
    let cf_v = serde_json::to_value(&comma_file).expect("json");
    assert!(cf_v["text"].as_str().unwrap_or("").contains("2: two"));

    for bad_spec in [
        "sample.rs:1-5,",
        "sample.rs:1-5,,9",
        "sample.rs:0-5",
        "sample.rs:9-4",
    ] {
        let bad = hand
            .execute_for(&alice, "Read", json!({"path": bad_spec}))
            .await;
        assert!(
            bad.is_err(),
            "malformed spec {bad_spec:?} should fail cleanly with InvalidArguments"
        );
    }

    // 5. Write-only principal (`!can_read`) cannot call Read and Edit response stays scrubbed
    let wo_read = hand
        .execute_for(&write_only, "Read", json!({"path": "a,b.txt:1-2"}))
        .await;
    assert!(wo_read.is_err(), "write-only principal must be denied Read");
    let wo_write = hand
        .execute_for(
            &write_only,
            "Write",
            json!({"path": "secret_wo.txt", "content": "SENSITIVE_TOKEN_123\n"}),
        )
        .await
        .expect("write-only write");
    let wo_json = serde_json::to_string(&wo_write).expect("serialize");
    assert!(
        !wo_json.contains("SENSITIVE_TOKEN_123"),
        "write-only reply must never leak file content: {wo_json}"
    );
}

#[tokio::test]
async fn w2c_directory_ast_outline_markdown_suppression_match_filter_and_symlink_safety() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    let src_dir = dir.path().join("src");
    let docs_dir = dir.path().join("docs");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    fs::create_dir_all(&docs_dir).expect("mkdir docs");

    fs::write(
        src_dir.join("lib.rs"),
        "pub struct TaskSupervisor {\n    workers: usize,\n}\n\npub fn run_supervisor() {}\npub fn helper_internal() {}\n",
    )
    .expect("write lib.rs");
    fs::write(
        src_dir.join("worker.py"),
        "class PythonWorker:\n    pass\n\ndef run_python_job():\n    return True\n",
    )
    .expect("write worker.py");
    fs::write(
        src_dir.join("README.md"),
        "# Noisy Readme Title\n\n## Installation Steps\nShould be suppressed in mixed code dir.\n",
    )
    .expect("write src/README.md");

    fs::write(
        docs_dir.join("guide.md"),
        "# Operator Guide\n\n## Deployment Checklist\nPure doc dir keeps headings.\n",
    )
    .expect("write docs/guide.md");

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().expect("outside tempdir");
        let secret_rs = outside.path().join("leaked.rs");
        fs::write(&secret_rs, "pub fn leaked_outside_secret() {}\n").expect("write outside");
        std::os::unix::fs::symlink(&secret_rs, src_dir.join("escape_link.rs"))
            .expect("create escaping symlink");
        // Keep `outside` alive through the assertions below by storing path check inside block:
        let mixed_reply = hand
            .execute_for(&alice, "Read", json!({"path": "src", "outline": true}))
            .await
            .expect("mixed dir outline");
        let mv = serde_json::to_value(&mixed_reply).expect("json");
        let m_str = serde_json::to_string(&mv).expect("str");
        assert!(
            !m_str.contains("leaked_outside_secret"),
            "escaping symlink must never leak symbols: {m_str}"
        );
    }

    // 1. Mixed code + README directory suppresses Markdown files
    let mixed = hand
        .execute_for(&alice, "Read", json!({"path": "src", "outline": true}))
        .await
        .expect("src outline");
    let mv = serde_json::to_value(&mixed).expect("json");
    assert_eq!(mv["path"], json!("src"), "{mv}");
    let files = mv["files"].as_array().expect("files array");
    let file_paths: Vec<&str> = files.iter().filter_map(|f| f["path"].as_str()).collect();
    assert!(
        file_paths.iter().any(|p| p.ends_with("lib.rs")),
        "{file_paths:?}"
    );
    assert!(
        file_paths.iter().any(|p| p.ends_with("worker.py")),
        "{file_paths:?}"
    );
    assert!(
        !file_paths.iter().any(|p| p.ends_with("README.md")),
        "Markdown file must be suppressed in code directory: {file_paths:?}"
    );

    // 2. `match` regex filters symbols across directory and single-file outlines
    let filtered = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "src", "outline": true, "match": "run_"}),
        )
        .await
        .expect("filtered dir outline");
    let fv = serde_json::to_value(&filtered).expect("json");
    let f_str = serde_json::to_string(&fv).expect("str");
    assert!(f_str.contains("run_supervisor"), "{f_str}");
    assert!(f_str.contains("run_python_job"), "{f_str}");
    assert!(!f_str.contains("helper_internal"), "{f_str}");
    assert!(!f_str.contains("TaskSupervisor"), "{f_str}");

    // Invalid regex in `match` returns InvalidArguments error cleanly
    let bad_re = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "src", "outline": true, "match": "[unclosed"}),
        )
        .await;
    assert!(bad_re.is_err(), "invalid match regex must return Err");

    // 3. Pure documentation directory (`docs/`) preserves Markdown headings
    let pure_docs = hand
        .execute_for(&alice, "Read", json!({"path": "docs", "outline": true}))
        .await
        .expect("pure docs outline");
    let dv = serde_json::to_value(&pure_docs).expect("json");
    let d_str = serde_json::to_string(&dv).expect("str");
    assert!(
        d_str.contains("Operator Guide") && d_str.contains("Deployment Checklist"),
        "pure docs dir must keep Markdown headings: {d_str}"
    );

    // 4. Explicit single `.md` file (`src/README.md`) preserves Markdown headings
    let explicit_md = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "src/README.md", "outline": true}),
        )
        .await
        .expect("explicit md outline");
    let ev = serde_json::to_value(&explicit_md).expect("json");
    let e_str = serde_json::to_string(&ev).expect("str");
    assert!(
        e_str.contains("Noisy Readme Title"),
        "explicit .md file must keep Markdown headings: {e_str}"
    );

    // 5. Verify V8 Code Mode `tools.read("src", { outline: true, match: "run_" })` works end-to-end
    let (st, v8_out) = run_cell(
        &hand,
        &alice,
        r####"
        const out = await tools.read("src", { outline: true, match: "run_" });
        text(out);
        "####,
        None,
    )
    .await;
    assert_eq!(st, CellStatus::Completed);
    assert!(v8_out.contains("run_supervisor"), "{v8_out}");
    assert!(!v8_out.contains("helper_internal"), "{v8_out}");
}

#[test]
fn w2c_outer_prompt_byte_budgets_and_ts_contract_guard() {
    let p = Principal {
        credential_id: "cred-budget".into(),
        id: "alice".into(),
        scopes: vec!["*".into()],
        path_mode: PathMode::default(),
        roots: vec![Path::new("/workspace").to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(Path::new("/workspace").to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    };
    let cwd = Path::new("/workspace");

    let unified_tools = catalog::exposed_with_env_mode_and_surface(
        &p,
        Some(cwd),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Unified,
    );
    let split_tools = catalog::exposed_with_env_mode_and_surface(
        &p,
        Some(cwd),
        ShellKind::Bash,
        PromptMode::Code,
        None,
        ToolSurface::Split,
    );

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

    let unified_total =
        unified_guide.len() + serde_json::to_string(&unified_tools).expect("json").len();
    let split_total = split_guide.len() + serde_json::to_string(&split_tools).expect("json").len();

    assert!(
        unified_total <= 6800,
        "Unified (*) total bytes {unified_total} B exceeds 6800 B cap"
    );
    assert!(
        split_total <= 7800,
        "Split (*) total bytes {split_total} B exceeds 7800 B cap"
    );
    assert!(
        {
            let s = serde_json::to_string(&unified_tools).expect("tools");
            s.contains("query?:") || s.contains("{query")
        },
        "outer surface should expose BM25 query option"
    );
    assert!(
        serde_json::to_string(&unified_tools)
            .expect("tools")
            .contains("match?:string"),
        "ReadOpts should surface match?:string"
    );
}

#[tokio::test]
async fn w2c_load_opts_strict_validation_non_string_and_aliases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    let (st, out) = run_cell(
        &hand,
        &alice,
        r####"
        store("non_str", { nested: 123 });
        store("str_doc", "=== sec ===\nOAuthTokenCheck line\n");

        const errs = {};
        for (const [label, fn] of [
            ["nonString", () => load("non_str", { query: "nested" })],
            ["blankQuery", () => load("str_doc", { query: "   " })],
            ["unknownKey", () => load("str_doc", { queries: "oauth" })],
            ["queryFixedConflict", () => load("str_doc", { query: "oauth", fixed_strings: true })],
        ]) {
            try {
                fn();
                errs[label] = "NO_ERR";
            } catch (e) {
                errs[label] = String(e);
            }
        }

        const camelGrep = load("str_doc", {
            section: "sec",
            grep: "oauthtokencheck",
            caseInsensitive: true,
            fixedStrings: true,
        });
        text(JSON.stringify({ errs, camelGrep }));
        "####,
        None,
    )
    .await;
    assert_eq!(st, CellStatus::Completed);
    let v: Value = serde_json::from_str(&out).expect("json");
    assert!(
        v["errs"]["nonString"]
            .as_str()
            .unwrap_or("")
            .contains("string"),
        "{v}"
    );
    assert!(
        v["errs"]["blankQuery"]
            .as_str()
            .unwrap_or("")
            .contains("non-empty string"),
        "{v}"
    );
    assert!(
        v["errs"]["unknownKey"]
            .as_str()
            .unwrap_or("")
            .contains("unknown option `queries`"),
        "{v}"
    );
    assert!(
        v["errs"]["queryFixedConflict"]
            .as_str()
            .unwrap_or("")
            .contains("fixed_strings"),
        "{v}"
    );
    assert!(
        v["camelGrep"]
            .as_str()
            .unwrap_or("")
            .contains("OAuthTokenCheck"),
        "{v}"
    );
}

#[tokio::test]
async fn w2c_multi_range_edge_cases_open_end_dangling_sep_raw_bom_crlf_and_read_many() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    // 50-line file
    let f50 = (1..=50)
        .map(|i| format!("line_{i}"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(dir.path().join("f50.txt"), &f50).expect("write f50");

    // 1. Partial in-bounds + trailing OOB (`1-3,80-90`) -> no dangling separator, eof=false, next_offset=4
    let partial_oob = hand
        .execute_for(&alice, "Read", json!({"path": "f50.txt:1-3,80-90"}))
        .await
        .expect("partial oob");
    let pv = serde_json::to_value(&partial_oob).expect("json");
    let ptxt = pv["text"].as_str().expect("text");
    assert!(
        ptxt.contains("1: line_1") && ptxt.contains("3: line_3"),
        "{ptxt}"
    );
    assert!(
        !ptxt.contains("--- L80"),
        "must not emit OOB separator:\n{ptxt}"
    );
    assert!(!pv["eof"].as_bool().unwrap_or(false));
    assert_eq!(pv["truncated"], json!(true));
    assert_eq!(pv["next_offset"], json!(4));

    // 2. Exact `limit: 3` at first segment boundary (`1-3,10-12` with `limit: 3`) -> zero dangling separator!
    let exact_lim = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "f50.txt:1-3,10-12", "limit": 3}),
        )
        .await
        .expect("exact limit");
    let elv = serde_json::to_value(&exact_lim).expect("json");
    let eltxt = elv["text"].as_str().expect("text");
    assert!(
        !eltxt.contains("--- L10"),
        "must not emit dangling separator when limit reached:\n{eltxt}"
    );

    // 3. Open-ended multi-range on small file (`f50.txt:1-2,49-`) AND >1 MiB file (`big.txt:1-2,21999-` & `big.txt:1-2,21999-99999`)
    let open_small = hand
        .execute_for(&alice, "Read", json!({"path": "f50.txt:1-2,49-"}))
        .await
        .expect("open small");
    let osv = serde_json::to_value(&open_small).expect("json");
    let ostxt = osv["text"].as_str().expect("text");
    assert!(ostxt.contains("--- L49-L50 ---"), "{ostxt}");
    assert!(ostxt.contains("50: line_50"), "{ostxt}");
    assert!(osv["next_offset"].is_null(), "{osv}");

    let big_content = (1..=22_000)
        .map(|i| format!("row_{i:05}_{}", "z".repeat(50)))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(big_content.len() > 1024 * 1024);
    fs::write(dir.path().join("big.txt"), &big_content).expect("write big");

    for spec in ["big.txt:1-2,21999-", "big.txt:1-2,21999-99999"] {
        let open_big = hand
            .execute_for(&alice, "Read", json!({"path": spec}))
            .await
            .expect("open big");
        let obv = serde_json::to_value(&open_big).expect("json");
        let obtxt = obv["text"].as_str().expect("text");
        assert!(
            obtxt.contains("--- L21999-L22000 ---"),
            "expected exact clamped separator for {spec}:\n{obtxt}"
        );
        assert!(obtxt.contains("22000: row_22000_"), "{obtxt}");
        assert!(obv["next_offset"].is_null(), "{obv}");
    }

    // 4. `raw: true` multi-range on leading-blank-line file preserves leading blank line
    fs::write(
        dir.path().join("blank_head.txt"),
        "\nsecond\nthird\nfourth\nfifth\n",
    )
    .expect("write blank_head");
    let raw_multi = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "blank_head.txt:1-2,4-5", "raw": true}),
        )
        .await
        .expect("raw multi");
    let rmv = serde_json::to_value(&raw_multi).expect("json");
    assert_eq!(
        rmv["text"].as_str().expect("raw text"),
        "\nsecond\n--- L4-L5 ---\nfourth\nfifth"
    );

    // 5. UTF-8 BOM + CRLF file multi-range Read -> Edit preserves BOM and CRLF
    fs::write(
        dir.path().join("bom_crlf.txt"),
        "\u{feff}alpha\r\nbeta\r\ngamma\r\ndelta\r\n",
    )
    .expect("write bom_crlf");
    let bom_read = hand
        .execute_for(&alice, "Read", json!({"path": "bom_crlf.txt:1-2,4"}))
        .await
        .expect("bom read");
    let brv = serde_json::to_value(&bom_read).expect("json");
    assert_eq!(brv["encoding"], json!("utf8_bom"));
    assert_eq!(brv["line_endings"], json!("crlf"));
    assert!(brv["text"].as_str().unwrap_or("").starts_with("1: alpha\n"));

    let bom_edit = hand
        .execute_for(
            &alice,
            "Edit",
            json!({"path": "bom_crlf.txt", "old_string": "gamma", "new_string": "GAMMA"}),
        )
        .await
        .expect("bom edit");
    assert!(!bom_edit.execution_failed());
    assert_eq!(
        fs::read_to_string(dir.path().join("bom_crlf.txt")).expect("read bom"),
        "\u{feff}alpha\r\nbeta\r\nGAMMA\r\ndelta\r\n"
    );

    // 6. `ReadMany` batch with multi-range specs + malformed alphanumeric tail `f50.txt:1-5,abc`
    let (bst, bstr) = run_cell(
        &hand,
        &alice,
        r####"
        const res = await Promise.all(["f50.txt:1-2,10-11", "blank_head.txt:2,4"].map((p) => tools.read(p)));
        text(JSON.stringify(res));
        "####,
        None,
    )
    .await;
    assert_eq!(bst, CellStatus::Completed);
    assert!(
        bstr.contains("10: line_10") && bstr.contains("4: fourth"),
        "{bstr}"
    );

    let Err(bad_alpha) = hand
        .execute_for(&alice, "Read", json!({"path": "f50.txt:1-5,abc"}))
        .await
    else {
        panic!("1-5,abc must fail with InvalidArguments");
    };
    assert_eq!(
        serde_json::to_value(bad_alpha.code).expect("code"),
        json!("invalid_arguments")
    );
}

#[tokio::test]
async fn w2c_dir_outline_deep_nested_16k_cap_multilang_empty_and_nul_safety() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    // 1. Empty directory
    let empty_dir = dir.path().join("empty_dir");
    fs::create_dir_all(&empty_dir).expect("mkdir empty");
    let empty_res = hand
        .execute_for(
            &alice,
            "Read",
            json!({"path": "empty_dir", "outline": true}),
        )
        .await
        .expect("empty outline");
    let ev = serde_json::to_value(&empty_res).expect("json");
    assert_eq!(ev["files"], json!([]));
    assert!(!ev["truncated"].as_bool().unwrap_or(false));

    // 2. Top-level README.md + deep nested code file (`nested_proj/a/b/core.rs`) + binary NUL file (`corrupt.rs`)
    let nested_proj = dir.path().join("nested_proj");
    fs::create_dir_all(nested_proj.join("a/b")).expect("mkdir nested");
    fs::write(
        nested_proj.join("README.md"),
        "# Top Readme\n\n## Overview\nText.\n",
    )
    .expect("write readme");
    fs::write(
        nested_proj.join("a/b/core.rs"),
        "pub fn run_deep_core() {}\n",
    )
    .expect("write core.rs");
    fs::write(nested_proj.join("a/corrupt.rs"), b"pub fn bad() {}\0\xff").expect("write nul");

    // depth=3 sees `a/b/core.rs` -> suppresses top-level README.md and skips corrupt.rs
    let d3 = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "nested_proj", "outline": true, "depth": 3}),
        )
        .await
        .expect("depth 3"),
    )
    .expect("json");
    let d3_str = serde_json::to_string(&d3).expect("str");
    assert!(d3_str.contains("run_deep_core"), "{d3_str}");
    assert!(!d3_str.contains("README.md"), "{d3_str}");
    assert!(!d3_str.contains("corrupt.rs"), "{d3_str}");

    // depth=1 only inspects top-level -> no code file seen at depth 1 -> keeps README.md
    let d1 = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "nested_proj", "outline": true, "depth": 1}),
        )
        .await
        .expect("depth 1"),
    )
    .expect("json");
    let d1_str = serde_json::to_string(&d1).expect("str");
    assert!(d1_str.contains("Top Readme"), "{d1_str}");

    // 3. Multi-language C / Go / Java / Rust / Python directory + `match: "run_"` (works with and without `ast`)
    let poly = dir.path().join("poly");
    fs::create_dir_all(&poly).expect("mkdir poly");
    fs::write(
        poly.join("kernel.c"),
        "// C source\nint run_c_kernel(int x) {\n    return x;\n}\nint skip_c(void) {\n    return 0;\n}\n",
    )
    .expect("c");
    fs::write(
        poly.join("srv.go"),
        "package main\ntype Server struct {}\nfunc (s *Server) run_go_loop() {}\nfunc helper_go() {}\n",
    )
    .expect("go");
    fs::write(
        poly.join("App.java"),
        "public class App {\n    public static void run_java_entry() {}\n}\n",
    )
    .expect("java");

    let poly_res = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "poly", "outline": true, "match": "run_"}),
        )
        .await
        .expect("poly outline"),
    )
    .expect("json");
    let poly_str = serde_json::to_string(&poly_res).expect("str");
    assert!(poly_str.contains("run_c_kernel"), "{poly_str}");
    assert!(poly_str.contains("run_go_loop"), "{poly_str}");
    assert!(poly_str.contains("run_java_entry"), "{poly_str}");

    let mut utf16_rs = vec![0xFFu8, 0xFEu8];
    for u in "pub fn run_utf16_outline_fn() -> i32 { 7 }\n".encode_utf16() {
        utf16_rs.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(poly.join("utf16_mod.rs"), &utf16_rs).expect("utf16_mod.rs");
    let poly_u16 = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "poly", "outline": true, "match": "run_utf16_"}),
        )
        .await
        .expect("poly utf16 outline"),
    )
    .expect("json");
    assert!(
        serde_json::to_string(&poly_u16)
            .expect("str")
            .contains("run_utf16_outline_fn"),
        "dir outline should decode lossless UTF-16 source files: {poly_u16}"
    );
    assert!(
        !poly_str.contains("skip_c") && !poly_str.contains("helper_go"),
        "{poly_str}"
    );

    // 4. >16 KiB directory outline budget enforcement + `match` nested method retention
    let big_dir = dir.path().join("big_crate");
    fs::create_dir_all(&big_dir).expect("mkdir big_crate");
    for f in 0..45 {
        let mut src = format!(
            "pub struct ServiceNode_{f:02} {{\n    pub id: usize,\n}}\n\nimpl ServiceNode_{f:02} {{\n"
        );
        for m in 0..14 {
            src.push_str(&format!(
                "    pub fn verbose_operation_handler_{f:02}_{m:02}(&self, payload_identifier: &str) -> bool {{ true }}\n"
            ));
        }
        if f == 20 {
            src.push_str("    pub fn match_target_needle_method(&self) -> usize { 42 }\n");
        }
        src.push_str("}\n");
        fs::write(big_dir.join(format!("mod_{f:02}.rs")), src).expect("write mod");
    }

    let unfiltered_big = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "big_crate", "outline": true}),
        )
        .await
        .expect("big dir outline"),
    )
    .expect("json");
    let uf_bytes = serde_json::to_string(&unfiltered_big).expect("str");
    assert!(
        uf_bytes.len() <= 16 * 1024,
        "DirOutline exceeded 16 KiB cap: {} B",
        uf_bytes.len()
    );
    assert_eq!(unfiltered_big["truncated"], json!(true));

    let matched_big = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "big_crate", "outline": true, "match": "match_target_needle"}),
        )
        .await
        .expect("matched big dir outline"),
    )
    .expect("json");
    let mb_str = serde_json::to_string(&matched_big).expect("str");
    assert!(
        mb_str.contains("match_target_needle_method"),
        "nested matched method must survive in big dir:\n{mb_str}"
    );

    // 5. >2,000 alphabetical `.md` files preceding `z_src/lib.rs` must suppress `.md` noise
    // AND keep `truncated == false` when all code candidates fit cleanly.
    let doc_heavy = dir.path().join("doc_heavy_repo");
    fs::create_dir_all(doc_heavy.join("a_docs")).expect("mkdir a_docs");
    fs::create_dir_all(doc_heavy.join("z_src")).expect("mkdir z_src");
    for i in 0..2100 {
        fs::write(
            doc_heavy.join(format!("a_docs/note_{i:04}.md")),
            format!("# Doc Heading {i}\n"),
        )
        .expect("write md");
    }
    fs::write(
        doc_heavy.join("z_src/lib.rs"),
        "pub fn surviving_code_entrypoint() {}\n",
    )
    .expect("write z_src/lib.rs");

    let dh_outline = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "doc_heavy_repo", "outline": true}),
        )
        .await
        .expect("doc_heavy_repo outline"),
    )
    .expect("json");
    let dh_str = serde_json::to_string(&dh_outline).expect("str");
    assert!(dh_str.contains("surviving_code_entrypoint"), "{dh_str}");
    assert!(!dh_str.contains("Doc Heading"), "{dh_str}");
    assert!(
        !dh_outline
            .get("truncated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        "evicted .md overflow must not taint code directory truncated flag: {dh_str}"
    );
}

#[tokio::test]
async fn w2c_large_non_utf8_multi_range_occ_single_cjk_bm25_and_build_log_diag_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, alice, _) = setup_hand(dir.path());

    // 1. >1 MiB UTF-16LE BOM file read via multi-range (`:1-2,16000-16001`) + lossless OCC edit.
    let utf16_path = dir.path().join("large_utf16le.log");
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for i in 1..=16_500usize {
        let line =
            format!("utf16_entry_{i:05} payload_padding_alpha_beta_gamma_delta_0123456789\n");
        for u in line.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
    }
    assert!(
        utf16_bytes.len() > 1024 * 1024,
        "expected >1 MiB UTF-16LE file, got {} B",
        utf16_bytes.len()
    );
    fs::write(&utf16_path, &utf16_bytes).expect("write large_utf16le.log");

    let r_utf16 = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "large_utf16le.log:1-2,16000-16001"}),
        )
        .await
        .expect("multi-range read >1 MiB UTF-16LE"),
    )
    .expect("json");
    assert_eq!(r_utf16["encoding"], json!("utf16_le_bom"));
    assert_eq!(r_utf16["total_lines"], json!(16_500));
    let u16_text = r_utf16["text"].as_str().expect("text field");
    assert!(u16_text.contains("1: utf16_entry_00001"), "{u16_text}");
    assert!(u16_text.contains("--- L16000-L16001 ---"), "{u16_text}");
    assert!(u16_text.contains("16001: utf16_entry_16001"), "{u16_text}");

    // OCC must be seeded on raw bytes so immediate Edit without explicit sha succeeds & preserves UTF-16LE BOM.
    hand.execute_for(
        &alice,
        "Edit",
        json!({
            "path": "large_utf16le.log",
            "edits": [{
                "old": "utf16_entry_16000 payload_padding_alpha_beta_gamma_delta_0123456789",
                "new": "utf16_entry_16000_UPDATED payload_padding_alpha_beta_gamma_delta_0123456789"
            }]
        }),
    )
    .await
    .expect("OCC edit after >1 MiB UTF-16LE multi-range read");
    let updated_raw = fs::read(&utf16_path).expect("read updated utf16");
    assert!(updated_raw.starts_with(b"\xFF\xFE"));

    // 2. >1 MiB legacy non-UTF-8 file whose first >64 KiB is pure ASCII and line 15000 has `0xA1 0xA4`
    // (valid lossless pair in both CP1252 `¡¤` and GBK/CP936 `·`, ensuring locale-independent test stability).
    let mid_non_utf8_path = dir.path().join("large_mid_legacy.log");
    let mut legacy_bytes = Vec::with_capacity(1_200_000);
    for i in 1..=20_000usize {
        if i == 15_000 {
            legacy_bytes
                .extend_from_slice(b"legacy_marker_15000_\xA1\xA4_tail_padding_0123456789\n");
        } else {
            legacy_bytes.extend_from_slice(
                format!("ascii_line_{i:05}_padding_abcdefghijklmnopqrstuvwxyz_0123456789\n")
                    .as_bytes(),
            );
        }
    }
    assert!(legacy_bytes.len() > 1024 * 1024);
    fs::write(&mid_non_utf8_path, &legacy_bytes).expect("write large_mid_legacy.log");

    let r_legacy = serde_json::to_value(
        hand.execute_for(
            &alice,
            "Read",
            json!({"path": "large_mid_legacy.log:1-2,14999-15001"}),
        )
        .await
        .expect("multi-range read >1 MiB mid-file non-UTF-8"),
    )
    .expect("json");
    let leg_text = r_legacy["text"].as_str().expect("legacy text");
    assert!(leg_text.contains("1: ascii_line_00001"), "{leg_text}");
    assert!(
        leg_text.contains("15000: legacy_marker_15000_"),
        "{leg_text}"
    );

    // 3. Single-character CJK BM25 `load(key, { query: "锁" })` + `build_log` exact diagnostic block count.
    let (_, spill_out) = run_cell(
        &hand,
        &alice,
        r####"
        const lines = ["   Compiling reach-core v0.4.6"];
        lines.push("error[E0599]: dead_code in shard alpha");
        lines.push("  --> src/alpha.rs:10:5");
        for (let i = 0; i < 60; i++) {
            lines.push(`   Checking FillerModule_${i} v0.1.0 (ok_${i})`);
        }
        lines.push("   Note: 仅此一行包含单字中文关键字：锁 状态正常");
        for (let i = 60; i < 120; i++) {
            lines.push(`   Checking FillerModule_${i} v0.1.0 (ok_${i})`);
        }
        lines.push("Finished dev profile [unoptimized + debuginfo] target(s)");
        text(lines.join("\n"));
        "####,
        Some(260),
    )
    .await;
    assert!(
        spill_out.contains("1 errors, 0 warnings, 1 diagnostic blocks)"),
        "trailing summary context must not inflate diagnostic block count:\n{spill_out}"
    );
    let key = extract_spill_key(&spill_out);
    let (_, cjk_hit) = run_cell(
        &hand,
        &alice,
        &format!(r#"text(await load("{key}", {{ query: "锁", limit: 2 }}));"#),
        Some(800),
    )
    .await;
    assert!(
        cjk_hit.contains("仅此一行包含单字中文关键字：锁"),
        "single-char CJK BM25 query must match 1-gram token:\n{cjk_hit}"
    );
}
