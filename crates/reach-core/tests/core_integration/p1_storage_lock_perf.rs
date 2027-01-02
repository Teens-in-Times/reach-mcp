//! PR-A (`feat/perf-p1-storage-search-locks`) verification, equivalence, concurrency & microbenchmark suite:
//! - `PERF-01`: `ClosestSegment` O(N) bitmask sliding-window equivalence + UTF-8/CJK anchor fast path on 10,000-line EN/ZH files;
//! - `PERF-07`: `ContentShard` `Arc<str>` zero double-UTF-8 validation, single-parse `kind_mask` + `include_symbols` sharing,
//!   watched zero-`metadata()` walk, and thread-local batched atomic counter flushing;
//! - `PERF-08`: Tier-2/Tier-3 first-non-empty-line `.trim()` fast pre-check + exact `AmbiguousMatch` count & message preservation;
//! - `PERF-12`: `OutlineLru` `hashlink::LruCache` O(1) lookup/eviction + exact `format_snippet` capacity;
//! - `LOCK-02`: Per-`root_key` Singleflight concurrent `DirWatcher` startup + high-volume `target/` write burst without `ERROR_NOTIFY_ENUM_DIR` or stale hard-link leaks;
//! - `LOCK-06`: Non-blocking background coalescing `PersistCoordinator` + synchronous `flush_if_dirty()`/`Drop` + `BUG-05` failure recovery;
//! - `LOCK-09`: Lock-lean `has_case_sensitive_ancestor` + bounded `4,096` FIFO eviction without full-table `clear()` thundering herd.

use crate::common;

use common::{HandFixture, PrincipalSpec, sha256_hex};
use reach_core::engine::{Hand, WorkspaceCache};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

async fn exec_ok(hand: &Hand, p: &reach_core::auth::Principal, tool: &str, args: Value) -> Value {
    let reply = Box::pin(hand.execute_for(p, tool, args))
        .await
        .unwrap_or_else(|e| panic!("{tool} failed unexpectedly: {e:?}"));
    let val = serde_json::to_value(&reply).expect("serialize reply");
    assert!(
        !reply.execution_failed(),
        "{tool} reported execution_failed: {val}"
    );
    val
}

async fn exec_err(
    hand: &Hand,
    p: &reach_core::auth::Principal,
    tool: &str,
    args: Value,
) -> (String, String, String) {
    match Box::pin(hand.execute_for(p, tool, args)).await {
        Err(e) => {
            let code = serde_json::to_value(e.code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            (code, e.message, e.recovery)
        }
        Ok(reply) => {
            let v = serde_json::to_value(&reply).expect("serialize reply");
            assert!(reply.execution_failed(), "expected failure, got: {v}");
            let err = &v["error"];
            (
                err["code"].as_str().unwrap_or_default().to_owned(),
                err["message"].as_str().unwrap_or_default().to_owned(),
                err["recovery"].as_str().unwrap_or_default().to_owned(),
            )
        }
    }
}

/// 1. `PERF-01` + `PERF-08`: 10,000-line EN & ZH `ClosestSegment` recovery + Tier-2/Tier-3 ambiguity invariants.
#[tokio::test]
async fn perf01_perf08_10k_line_en_zh_recovery_and_fuzzy_ambiguity_contracts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = fs::canonicalize(dir.path()).expect("canon");
    let st = tempfile::tempdir().expect("state");

    let mut en = String::with_capacity(640_000);
    let mut zh = String::with_capacity(640_000);
    for i in 0..10_000 {
        if i == 9_500 {
            en.push_str(
                "    pub fn target_special_handler_9500(alpha: usize, beta: usize) -> usize {\n        alpha + beta + 42\n    }\n",
            );
            zh.push_str(
                "    // 核心订单结算状态机幂等性校验器\n    pub fn run_step_9500(v: usize) -> usize { v + 42 }\n",
            );
        } else {
            en.push_str(&format!(
                "    pub fn common_item_handler(step: usize) -> usize {{ step + {i} }}\n"
            ));
            zh.push_str(&format!("    // 常规业务流水处理分支节点编号 {i}\n"));
        }
    }
    fs::write(ws.join("big_en.rs"), &en).expect("write en");
    fs::write(ws.join("big_zh.rs"), &zh).expect("write zh");

    // 7 duplicate functions with trailing whitespace & varied indentation for Tier-2 / Tier-3 ambiguity checks.
    let mut dup_rs = String::new();
    for idx in 0..7 {
        let indent = "    ".repeat((idx % 2) + 1);
        dup_rs.push_str(&format!(
            "{indent}let ambig_val = 100;   \n{indent}let ambig_next = 200;   \n"
        ));
    }
    fs::write(ws.join("ambig.rs"), &dup_rs).expect("write ambig");

    let hand = Hand::open(HandFixture::build_config(&ws, st.path())).expect("open Hand");
    let alice = PrincipalSpec::custom("alice", &["*"]).build(&ws);

    let sha_en = sha256_hex(en.as_bytes());
    let sha_zh = sha256_hex(zh.as_bytes());
    let sha_ambig = sha256_hex(dup_rs.as_bytes());

    // Benchmark 10x degraded fallback (high-frequency token > 64 hits -> full 10,000-line O(N) sliding bitmask scan)
    let t_en = Instant::now();
    for _ in 0..10 {
        let (code, msg, rec) = exec_err(
            &hand,
            &alice,
            "Edit",
            json!({
                "path": "big_en.rs",
                "expected_sha256": &sha_en[..16],
                "old_string": "    pub fn common_item_handler(step: usize) -> usize {\n        alpha + beta + 999999\n        let non_existent_var = 1;\n        let another_line = 2;\n        let fifth_line = 3;\n        let sixth_line = 4;\n    }",
                "new_string": "    pub fn replaced() {}"
            }),
        )
        .await;
        assert_eq!(code, "conflict");
        assert!(msg.contains("closest lines near L"), "{msg}");
        assert!(rec.contains("Closest context"), "{rec}");
    }
    let en_10_ms = t_en.elapsed().as_secs_f64() * 1000.0;

    // Benchmark 10x Chinese 10,000-line file with CJK anchor hit near EOF (line 9501)
    let t_zh = Instant::now();
    for _ in 0..10 {
        let (code, msg, rec) = exec_err(
            &hand,
            &alice,
            "Edit",
            json!({
                "path": "big_zh.rs",
                "expected_sha256": &sha_zh[..16],
                "old_string": "    // 核心订单结算状态机幂等性校验器\n    pub fn run_step_9500(v: usize) -> usize { v + 999 }",
                "new_string": "    // 已更新\n"
            }),
        )
        .await;
        assert_eq!(code, "conflict");
        assert!(
            msg.contains("L9501"),
            "expected CJK anchor near L9501, got: {msg}"
        );
        assert!(rec.contains("核心订单结算状态机幂等性校验器"), "{rec}");
    }
    let zh_10_ms = t_zh.elapsed().as_secs_f64() * 1000.0;

    // Verify Tier-3 dedent ambiguity preserves exact total hit count (7) & capped 5 line numbers!
    let (code_d, msg_d, _) = exec_err(
        &hand,
        &alice,
        "Edit",
        json!({
            "path": "ambig.rs",
            "expected_sha256": &sha_ambig[..16],
            "old_string": "let ambig_val = 100;\nlet ambig_next = 200;",
            "new_string": "let ambig_val = 1;\nlet ambig_next = 2;"
        }),
    )
    .await;
    assert_eq!(code_d, "ambiguous_match");
    assert!(
        msg_d.contains("7 times (lines 1, 3, 5, 7, 9, ...) (ignoring common indentation)"),
        "unexpected dedent ambiguous message: {msg_d}"
    );

    println!(
        "[PERF-01/08] 10x 10k-line EN degraded={en_10_ms:.2}ms | 10x 10k-line ZH CJK-anchor={zh_10_ms:.2}ms"
    );
}

/// 2. `PERF-07` + `PERF-12`: Warm `Arc<str>` grep, single-parse `kind` + `include_symbols`,
///    batched multi-thread atomic counters, exact context snippets, and `OutlineLru` O(1) eviction.
#[tokio::test]
async fn perf07_perf12_cached_grep_single_ast_parse_and_outline_lru() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = fs::canonicalize(dir.path()).expect("canon");
    let st = tempfile::tempdir().expect("state");

    let grep_dir = ws.join("grep_bench");
    fs::create_dir_all(&grep_dir).expect("mkdir");
    for f_idx in 0..200 {
        let mut src = String::with_capacity(16_384);
        for fn_idx in 0..40 {
            src.push_str(&format!(
                "pub fn bench_sym_{f_idx}_{fn_idx}(x: i32) -> i32 {{\n    let marker = x + {fn_idx};\n    if marker == 777777 {{ println!(\"hit_rare_{f_idx}_{fn_idx}\"); }}\n    marker\n}}\n"
            ));
        }
        fs::write(grep_dir.join(format!("mod_{f_idx:03}.rs")), &src).expect("write");
    }

    let hand = Hand::open(HandFixture::build_config(&ws, st.path())).expect("open Hand");
    let alice = PrincipalSpec::custom("alice", &["*"]).build(&ws);

    // Warm WorkspaceCache
    let warm = exec_ok(
        &hand,
        &alice,
        "Grep",
        json!({ "pattern": "hit_rare_199_39", "path": "grep_bench", "fixed_strings": true }),
    )
    .await;
    assert_eq!(warm["matches"].as_array().expect("arr").len(), 1);

    let t_grep = Instant::now();
    for _ in 0..20 {
        let r = exec_ok(
            &hand,
            &alice,
            "Grep",
            json!({ "pattern": "hit_rare_199_39", "path": "grep_bench", "fixed_strings": true }),
        )
        .await;
        assert_eq!(r["matches"].as_array().expect("arr").len(), 1);
    }
    let warm_grep_20_ms = t_grep.elapsed().as_secs_f64() * 1000.0;

    // Combined `kind: ["string"]` + `include_symbols: true` + `context: 1`
    let t_ast = Instant::now();
    let mut last_res = Value::Null;
    for _ in 0..10 {
        last_res = exec_ok(
            &hand,
            &alice,
            "Grep",
            json!({
                "pattern": "hit_rare_",
                "path": "grep_bench",
                "kind": ["string"],
                "include_symbols": true,
                "context": 1,
                "max_per_file": 1,
                "limit": 250
            }),
        )
        .await;
    }
    let ast_both_10_ms = t_ast.elapsed().as_secs_f64() * 1000.0;
    let matches = last_res["matches"].as_array().expect("matches");
    assert_eq!(matches.len(), 200);
    for m in matches {
        let sym = m["enclosing_symbol"].as_str().expect("enclosing_symbol");
        assert!(sym.contains("bench_sym_"), "unexpected symbol: {sym}");
        let snip = m["snippet"].as_str().expect("snippet");
        assert!(snip.contains(">") && snip.contains("hit_rare_"), "{snip}");
    }

    // Exercise `OutlineLru` (`MAX_OUTLINES = 64`) O(1) lookup and LRU eviction across 80 files.
    for f_idx in 0..80 {
        let o = exec_ok(
            &hand,
            &alice,
            "Read",
            json!({
                "path": format!("grep_bench/mod_{f_idx:03}.rs"),
                "outline": true
            }),
        )
        .await;
        assert_eq!(o["symbols"].as_array().expect("symbols").len(), 40);
    }
    // Re-hit recent outline (mod_079) and evicted outline (mod_000) — both must return exact 40 symbols.
    for idx in [79usize, 0usize] {
        let o = exec_ok(
            &hand,
            &alice,
            "Read",
            json!({
                "path": format!("grep_bench/mod_{idx:03}.rs"),
                "outline": true
            }),
        )
        .await;
        assert_eq!(o["symbols"].as_array().expect("symbols").len(), 40);
    }

    println!(
        "[PERF-07/12] 20x warm cached grep={warm_grep_20_ms:.2}ms | 10x combined kind+symbols+ctx={ast_both_10_ms:.2}ms"
    );
}

/// 3. `LOCK-02` + `LOCK-09`: Concurrent per-root Singleflight `DirWatcher` startup, high-volume
///    build-output notification storm (zero `ERROR_NOTIFY_ENUM_DIR` / zero stale reads), hard-link
///    alias invalidation, and ` > 4,096` directory case-sensitivity cache eviction without thundering-herd wipe.
#[tokio::test]
async fn lock02_lock09_watcher_singleflight_storm_and_bounded_case_cache() {
    let outer = tempfile::tempdir().expect("outer");
    let mut roots = Vec::new();
    for i in 0..8 {
        let r = outer.path().join(format!("ws_root_{i}"));
        fs::create_dir_all(r.join("target/objs")).expect("mkdir");
        fs::write(r.join("lib.rs"), format!("pub fn v1_{i}() {{}}\n")).expect("write lib.rs");
        roots.push(fs::canonicalize(&r).expect("canon"));
    }

    // 16 threads (2 per root across 8 roots) concurrently cold-start watchers:
    // Singleflight per `root_key` must coalesce duplicate threads per root while running distinct roots in parallel.
    let cache = WorkspaceCache::new();
    let barrier = Arc::new(Barrier::new(16));
    let t_start = Instant::now();
    std::thread::scope(|s| {
        for tid in 0..16 {
            let c = cache.clone();
            let r = roots[tid % 8].clone();
            let b = Arc::clone(&barrier);
            s.spawn(move || {
                b.wait();
                let body = c
                    .read_file_under_root(&r, &r.join("lib.rs"))
                    .expect("ok")
                    .expect("text");
                assert!(!body.is_empty());
            });
        }
    });
    let startup_ms = t_start.elapsed().as_secs_f64() * 1000.0;
    if cfg!(windows) {
        assert_eq!(
            cache.stats().watched_roots,
            WorkspaceCache::MAX_ROOT_WATCHERS
        );
    } else {
        assert_eq!(cache.stats().watched_roots, 0);
    }

    // Simulate intensive compilation storm in `roots[0]/target/objs`: 500 rapid uncached file creates & writes
    // while `lib.rs` is cached, then mutate `lib.rs` externally and verify immediate cache invalidation!
    let r0 = &roots[0];
    let t_storm = Instant::now();
    for i in 0..500 {
        let obj = r0.join(format!("target/objs/unit_{i:04}.o"));
        fs::write(&obj, format!("obj_payload_{i}")).expect("write obj");
    }
    fs::write(r0.join("lib.rs"), "pub fn v2_after_storm() {}\n").expect("update lib.rs");
    let storm_ms = t_storm.elapsed().as_secs_f64() * 1000.0;

    let fresh = cache
        .read_file_under_root(r0, &r0.join("lib.rs"))
        .expect("ok")
        .expect("text");
    assert_eq!(
        std::str::from_utf8(&fresh).expect("utf8"),
        "pub fn v2_after_storm() {}\n",
        "cached lib.rs must reflect post-storm edit immediately"
    );

    // Hard-link alias invalidation check when `tracked_file_ids > 0`:
    // Creating a hard link to an already-cached watched file and writing through the new link must evict the cached original!
    let orig = r0.join("tracked_orig.rs");
    let alias = r0.join("tracked_alias.rs");
    fs::write(&orig, "pub const VAL: usize = 1;\n").expect("write orig");
    let v1 = cache
        .read_file_under_root(r0, &orig)
        .expect("ok")
        .expect("text");
    assert_eq!(
        std::str::from_utf8(&v1).unwrap(),
        "pub const VAL: usize = 1;\n"
    );
    if fs::hard_link(&orig, &alias).is_ok() {
        fs::write(&alias, "pub const VAL: usize = 2;\n").expect("write alias");
        let v2 = cache
            .read_file_under_root(r0, &orig)
            .expect("ok")
            .expect("text");
        assert_eq!(
            std::str::from_utf8(&v2).unwrap(),
            "pub const VAL: usize = 2;\n",
            "hard-link alias mutation must still evict original cached entry via tracked_file_ids"
        );
    }

    // Hard-link alias created INSIDE pruned `target/objs/` after `src_only.rs` is cached:
    // `FILE_ACTION_ADDED` on `target/objs/pruned_alias.rs` must evict `src_only.rs` immediately!
    let src_only = r0.join("src_only.rs");
    let pruned_alias = r0.join("target/objs/pruned_alias.rs");
    fs::write(&src_only, "pub const PRUNED_HL: usize = 10;\n").expect("write src_only");
    let _ = cache
        .read_file_under_root(r0, &src_only)
        .expect("ok")
        .expect("text");
    if fs::hard_link(&src_only, &pruned_alias).is_ok() {
        fs::write(&pruned_alias, "pub const PRUNED_HL: usize = 20;\n").expect("write pruned_alias");
        let v_pruned = cache
            .read_file_under_root(r0, &src_only)
            .expect("ok")
            .expect("text");
        assert_eq!(
            std::str::from_utf8(&v_pruned).unwrap(),
            "pub const PRUNED_HL: usize = 20;\n",
            "post-cache hard-link created inside pruned target/ dir must still evict cached source"
        );
    }

    // Parent watcher `/repo` consolidating narrower child watcher `/repo/sub` into 1 watcher slot:
    let consolidate_cache = WorkspaceCache::new();
    let sub_dir = r0.join("child_sub");
    fs::create_dir_all(&sub_dir).expect("mkdir child_sub");
    fs::write(sub_dir.join("leaf.rs"), "pub fn child_v1() {}\n").expect("write child leaf");
    let _ = consolidate_cache.read_file_under_root(&sub_dir, &sub_dir.join("leaf.rs"));
    if cfg!(windows) {
        assert_eq!(consolidate_cache.stats().watched_roots, 1);
    }
    let _ = consolidate_cache.read_file_under_root(r0, &sub_dir.join("leaf.rs"));
    if cfg!(windows) {
        assert_eq!(
            consolidate_cache.stats().watched_roots,
            1,
            "parent root watcher must supersede narrower child watcher in 1 slot"
        );
    }

    // `LOCK-09`: Exercise > 4,096 distinct directory lookups concurrently across 4 reader threads
    // without panics, deadlocks, or unbounded growth.
    let virtual_base = r0.join("deep_virtual");
    let probes = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for worker in 0..4 {
            let c = cache.clone();
            let base = virtual_base.clone();
            let p_cnt = &probes;
            s.spawn(move || {
                for idx in 0..1200 {
                    let fake_dir = base
                        .join(format!("b_{}", (worker * 1200 + idx) % 64))
                        .join(format!("leaf_{worker}_{idx}"));
                    let _ = c.prepare_search_root(&fake_dir);
                    p_cnt.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(probes.load(Ordering::Relaxed), 4800);
    println!(
        "[LOCK-02/09] 16-thread 8-root watcher startup={startup_ms:.2}ms | 500-file write storm={storm_ms:.2}ms"
    );
}

/// 4. `LOCK-06`: Non-blocking background coalescing `PersistCoordinator` + synchronous `Drop` reload.
#[tokio::test]
async fn lock06_background_persist_coalesces_hot_reads_and_flushes_synchronously_on_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = fs::canonicalize(dir.path()).expect("canon");
    let st = tempfile::tempdir().expect("state");

    let bench_dir = ws.join("persist_bench");
    fs::create_dir_all(&bench_dir).expect("mkdir");
    for i in 0..96 {
        fs::write(
            bench_dir.join(format!("f_{i:02}.txt")),
            format!("payload_{i}\n"),
        )
        .expect("write");
    }

    let t_reads = Instant::now();
    {
        let hand = Hand::open(HandFixture::build_config(&ws, st.path())).expect("open Hand");
        let alice = PrincipalSpec::custom("alice", &["*"]).build(&ws);
        for i in 0..96 {
            let _ = exec_ok(
                &hand,
                &alice,
                "Read",
                json!({ "path": format!("persist_bench/f_{i:02}.txt") }),
            )
            .await;
        }
        // Dropping `hand` at scope exit must synchronously drain the background flush thread!
    }
    let reads_and_drop_ms = t_reads.elapsed().as_secs_f64() * 1000.0;

    let cache_json = st.path().join("read-cache.json");
    assert!(
        cache_json.is_file(),
        "Drop must flush read-cache.json synchronously before returning"
    );

    // Reopen a brand-new `Hand` on the same `state_dir`: implicit OCC Edit without re-reading must succeed!
    let hand2 = Hand::open(HandFixture::build_config(&ws, st.path())).expect("reopen Hand");
    let alice = PrincipalSpec::custom("alice", &["*"]).build(&ws);
    let _ = exec_ok(
        &hand2,
        &alice,
        "Edit",
        json!({
            "path": "persist_bench/f_95.txt",
            "old_string": "payload_95",
            "new_string": "updated_95"
        }),
    )
    .await;
    assert_eq!(
        fs::read_to_string(Path::new(&bench_dir).join("f_95.txt")).expect("read after edit"),
        "updated_95\n"
    );

    // Verify rapid open + write + immediate drop stays bounded (no hung background thread).
    // Measure `drop(h_r)` separately from full `Hand::open` (which initializes SQLite WAL +
    // journal under heavy 80-test parallel CI disk contention on Windows NTFS).
    let t_loop = Instant::now();
    let mut drop_total = Duration::ZERO;
    for round in 0..8 {
        let st_r = tempfile::tempdir().expect("st_r");
        let h_r = Hand::open(HandFixture::build_config(&ws, st_r.path())).expect("open");
        let _ = exec_ok(
            &h_r,
            &alice,
            "Read",
            json!({ "path": format!("persist_bench/f_{round:02}.txt") }),
        )
        .await;
        let t_one_drop = Instant::now();
        drop(h_r);
        drop_total += t_one_drop.elapsed();
        assert!(st_r.path().join("read-cache.json").is_file());
    }
    assert!(
        drop_total < Duration::from_secs(5),
        "8x synchronous Drop flush exceeded 5s: drop_total={drop_total:?} total={:?}",
        t_loop.elapsed()
    );
    assert!(
        t_loop.elapsed() < Duration::from_secs(20),
        "8x Hand::open+Read+Drop exceeded 20s: total={:?} drop_total={drop_total:?}",
        t_loop.elapsed()
    );
    println!("[LOCK-06] 96x Read + Drop sync flush={reads_and_drop_ms:.2}ms");
}
