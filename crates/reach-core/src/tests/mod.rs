//! Crate-internal unit/characterization test infrastructure (`src/tests/`).
//!
//! Placed under `src/tests/` (never `src/test_support/`) so `arch_fitness.rs`'s
//! `is_excluded_from_dag_scan` (`dir == "tests"`) exempts test-only helpers cleanly.

pub(crate) mod support;

use serde_json::json;
use support::{
    InternalTestEnv, PrincipalBuilder, SecretCanary, assert_write_only_failure_scrubbed,
    assert_write_only_receipt_scrubbed, set_file_age, test_policy,
};

#[tokio::test]
async fn internal_testkit_canary_and_mtime_smoke() {
    let env = InternalTestEnv::new();
    let rw = env.issue("alice", &["*"], vec![env.root.clone()]);
    let wo = PrincipalBuilder::write_only("blind", &env.root).build();

    assert_eq!(SecretCanary::new("x", "a\n\nb\n").line_count(), 3);
    assert_eq!(SecretCanary::new("x", "\n").line_count(), 1);
    assert_eq!(SecretCanary::new("x", "").line_count(), 0);

    let canary = SecretCanary::new(
        "CANARY_TOP_SECRET_99481",
        "alpha = 1\n\nCANARY_TOP_SECRET_99481\nbeta = 2\n",
    );
    assert_eq!(canary.line_count(), 4);
    let target = env.root.join("vault.txt");
    std::fs::write(&target, canary.file_bytes()).expect("write vault.txt");
    set_file_age(&target, -10);

    let (_, pol) = test_policy(&env.root);
    assert!(pol.check(&target).is_ok());

    // RW read succeeds; write-only conflict error and write-only edit receipt are 100% scrubbed.
    let _ = env
        .hand
        .execute_for(&rw, "Read", json!({ "path": "vault.txt" }))
        .await
        .expect("rw read");

    let bad_write = env
        .hand
        .execute_for(
            &wo,
            "Write",
            json!({
                "path": "vault.txt",
                "content": "overwritten\n",
                "expected_sha256": "00000000"
            }),
        )
        .await;
    assert_write_only_failure_scrubbed(&bad_write, &[&canary]);

    let ok_edit = env
        .hand
        .execute_for(
            &wo,
            "Edit",
            json!({
                "path": "vault.txt",
                "old_string": "alpha = 1",
                "new_string": "alpha = 42",
                "expected_sha256": canary.sha8()
            }),
        )
        .await
        .expect("wo edit with explicit sha8");
    assert_write_only_receipt_scrubbed(&ok_edit, &[&canary]);
}

#[test]
fn perf_p2_output_and_compact_hotpaths() {
    use crate::code_mode::{
        common::OutputItem,
        output::{
            CollectedOutput, SpillDecodedCache, SpillQueryOpts, json_escaped_len,
            query_stored_cached, query_stored_raw, render_collected,
        },
    };
    use crate::process::compact_shell_stream;
    use std::time::Instant;

    // 1. 40-section ~160 KiB Markdown+Code with heavy JSON-escaping characters under 2,000-token (9,200 B wire) cap.
    let body_pad =
        "const PATH_SAMPLE: &str = \"C:\\\\Project\\\\src\\\\deep\\\\nested\\\\module.rs\";\n"
            .repeat(52);
    let mut md = String::with_capacity(170_000);
    for i in 0..40usize {
        md.push_str(&format!(
            "## Section {i}: Path \"C:\\Project\\src\\module_{i}.rs\"\n```rust\n{body_pad}pub fn compute_value_{i}() -> &'static str {{ \"a\\\\b\\\\c\\\\d_{i}\" }}\n```\n"
        ));
    }
    let t_render = Instant::now();
    for _ in 0..25 {
        let collected = CollectedOutput {
            items: vec![OutputItem::Text { text: md.clone() }],
            gaps: Vec::new(),
        };
        let mut spill_cb = |_: &str| Some("_out_1".to_owned());
        let (items, trunc) = render_collected(collected, 2_000, false, Some(&mut spill_cb));
        assert!(trunc);
        let OutputItem::Text { text } = &items[0] else {
            panic!("expected text");
        };
        assert!(json_escaped_len(text) <= 9_200);
    }
    eprintln!(
        "[PR-B bench] render_25 (25x 160KiB render_collected under 9200B wire cap): {:.2} ms",
        t_render.elapsed().as_secs_f64() * 1000.0
    );

    // 2. 80-section ~320 KiB spilled JSON string: BM25 (raw + SpillDecodedCache) and Regex grep.
    let shard_pad =
        "let metric_line = \"latency_us=42 throughput_ops=9000 status=ok\";\n".repeat(58);
    let mut big_doc = String::with_capacity(330_000);
    for i in 0..80usize {
        big_doc.push_str(&format!(
            "## Handler {i}\nProcesses tokenBucketRefillV{i} and error_code_{i} in workerShard{i}.\n```rust\n{shard_pad}pub fn run_shard_{i}() {{ println!(\"ERROR: timeout on shard {i}\"); }}\n```\n"
        ));
    }
    let raw_json = serde_json::to_string(&big_doc).expect("serialize big_doc");
    let bm25_opts = SpillQueryOpts {
        query: Some("tokenBucketRefillV50 workerShard50".into()),
        limit: Some(4),
        ..Default::default()
    };
    let t_bm25_raw = Instant::now();
    for _ in 0..25 {
        let out = query_stored_raw(&raw_json, &bm25_opts).expect("bm25 raw");
        assert!(out.contains("Handler 50"));
    }
    eprintln!(
        "[PR-B bench] bm25_25_raw (25x uncached query_stored_raw 320KiB): {:.2} ms",
        t_bm25_raw.elapsed().as_secs_f64() * 1000.0
    );

    let slot_cache = SpillDecodedCache::default();
    let t_bm25_cached = Instant::now();
    for _ in 0..25 {
        let out =
            query_stored_cached(&raw_json, Some(&slot_cache), &bm25_opts).expect("bm25 cached");
        assert!(out.contains("Handler 50"));
    }
    eprintln!(
        "[PR-B bench] bm25_25_cached (25x SpillDecodedCache query_stored_cached 320KiB): {:.2} ms",
        t_bm25_cached.elapsed().as_secs_f64() * 1000.0
    );

    let grep_opts = SpillQueryOpts {
        grep: Some("error: timeout on shard [1-7]".into()),
        case_insensitive: true,
        limit: Some(5),
        ..Default::default()
    };
    let t_grep = Instant::now();
    for _ in 0..25 {
        let out = query_stored_raw(&raw_json, &grep_opts).expect("grep raw");
        assert!(out.contains("truncated; shown L1-L5"));
    }
    eprintln!(
        "[PR-B bench] spill_grep_25_raw (25x regex grep 320KiB): {:.2} ms",
        t_grep.elapsed().as_secs_f64() * 1000.0
    );
    let t_grep_cached = Instant::now();
    for _ in 0..25 {
        let out =
            query_stored_cached(&raw_json, Some(&slot_cache), &grep_opts).expect("grep cached");
        assert!(out.contains("truncated; shown L1-L5"));
    }
    eprintln!(
        "[PR-B bench] spill_grep_25_cached (25x SpillDecodedCache regex grep 320KiB): {:.2} ms",
        t_grep_cached.elapsed().as_secs_f64() * 1000.0
    );

    // 3. 50x compact_shell_stream over 4,000-line Cargo build+test output.
    let mut cargo_out = String::with_capacity(220_000);
    for i in 0..3_990usize {
        cargo_out.push_str(&format!(
            "   Compiling dep_crate_{i:04} v0.2.1 (G:\\Project\\deps\\crate_{i})\n"
        ));
    }
    cargo_out.push_str("    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.80s\n");
    for i in 0..9usize {
        cargo_out.push_str(&format!("test suite::case_{i} ... ok\n"));
    }
    cargo_out
        .push_str("test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n");
    let t_compact = Instant::now();
    for _ in 0..50 {
        let c = compact_shell_stream("cargo test", &cargo_out, Some(0), false);
        assert!(c.text.contains("Finished `dev` profile"));
    }
    eprintln!(
        "[PR-B bench] compact_50 (50x 4000-line compact_shell_stream): {:.2} ms",
        t_compact.elapsed().as_secs_f64() * 1000.0
    );
}
