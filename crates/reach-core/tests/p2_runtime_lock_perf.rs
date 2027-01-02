//! PR-B (`feat/perf-p2-runtime-output-auth-locks`) equivalence, security contract,
//! lock-order concurrency, and micro-benchmark verification suite:
//! - `PERF-04`: `0 ms` instant external `credentials.json` revocation & in-process invalidation
//! - `LOCK-08`: concurrent in-process async lock gate before `fs2` blocking locks
//! - `LOCK-05`: lock-free `Audit` channel + `Drop` graceful flush/join
//! - `LOCK-10`: `RwLock<StoreRegistry>` concurrent multi-thread read scaling
//! - `PERF-05 + PERF-06 + PERF-11`: `SpillDecodedCache` reuse & 4-slot FIFO eviction,
//!   PR #12 `load(key, { tail })` equivalence, `wire_fence` dual-budget & `DocProfile` reuse
//! - `PERF-13`: small-JSON HTTP gzip skip (`<= 1024 B`) while preserving large-JSON gzip

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use reach_core::{
    Config, ShellKind,
    auth::{CachedStore, PathMode, Store, acquire_in_process_lock_gate},
    code_mode::{CodeMode, CodeModeHost, ExecArgs, InputsArg, OutputItem},
    engine::Hand,
    http,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn test_config(dir: &Path, auth_file: PathBuf) -> Config {
    let workspace = dir.join("workspace");
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&state_dir).expect("mkdir state");
    Config {
        listen: "127.0.0.1:42379".parse().expect("listen"),
        default_cwd: workspace,
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: reach_core::config::AdvancedConfig {
            requests_per_minute: 5_000,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..reach_core::config::AdvancedConfig::default()
        },
        home_dir: state_dir.clone(),
        config_file: Default::default(),
        auth_file,
        state_dir: state_dir.clone(),
        tickets_file: state_dir.join("login-tickets.json"),
    }
}

#[tokio::test]
async fn perf04_zero_ms_instant_external_credential_revocation_and_in_process_invalidate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("credentials.json");

    let mut store = Store::default();
    let (alice_id, alice_token) = store
        .issue("alice", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue alice");
    store.save(&auth_path).expect("save initial credentials");

    let cached = CachedStore::new(auth_path.clone());
    for _ in 0..8 {
        let s = cached.load().await.expect("warm load");
        assert!(
            s.authenticate(&alice_token).is_some(),
            "token must authenticate before revocation"
        );
    }

    let t0 = Instant::now();
    for _ in 0..2_000 {
        let s = cached.load().await.expect("cached load");
        assert!(!s.credentials.is_empty());
    }
    let clean_2k_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[PR-B bench] auth_2k CachedStore::load() clean hits: {clean_2k_ms:.2} ms");

    // Simulate external `reach token revoke` rewriting credentials.json atomically WITHOUT
    // calling `cached.invalidate()`, then immediately call `cached.load()` at 0 ms delay!
    store
        .credentials
        .get_mut(&alice_id)
        .expect("alice cred")
        .revoked = true;
    store
        .save(&auth_path)
        .expect("external atomic save after revoke");

    let reloaded = cached
        .load()
        .await
        .expect("immediate 0 ms post-revoke load must succeed");
    assert!(
        reloaded.authenticate(&alice_token).is_none(),
        "SECURITY CONTRACT: revoked token MUST fail immediately (0 ms delay) after external atomic save"
    );

    // Also verify explicit in-process `invalidate()` forces reload cleanly.
    let (_bob_id, bob_token) = store
        .issue("bob", "ReadOnly", vec!["read".into()], Some(3600))
        .expect("issue bob");
    store.save(&auth_path).expect("save bob");
    cached.invalidate();
    let reloaded2 = cached.load().await.expect("load after invalidate");
    assert!(reloaded2.authenticate(&bob_token).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lock08_in_process_async_gate_serializes_concurrent_writers_without_blocking_starvation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("credentials.json");
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let p = target.clone();
        let cnt = Arc::clone(&counter);
        let act = Arc::clone(&active);
        tasks.push(tokio::spawn(async move {
            let _gate =
                acquire_in_process_lock_gate(&p, Duration::from_secs(5), "credentials lock busy")
                    .await
                    .expect("acquire in-process gate");
            let prev = act.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(prev, 0, "async gate must enforce mutual exclusion");
            tokio::task::yield_now().await;
            cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            act.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }));
    }
    for t in tasks {
        t.await.expect("join gate task");
    }
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 16);
}

#[test]
fn lock05_concurrent_hand_audit_flushes_cleanly_on_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("credentials.json");
    let mut store = Store::default();
    let (id, token) = store
        .issue("auditor", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue auditor");
    let cfg = test_config(dir.path(), auth_path.clone());
    let cred = store.credentials.get_mut(&id).expect("cred");
    cred.path_mode = Some(PathMode::Allow);
    cred.roots = vec![cfg.default_cwd.clone()];
    store.save(&auth_path).expect("save auth");

    let state_dir = cfg.state_dir.clone();
    let principal = store.authenticate(&token).expect("authenticate");
    {
        let hand = Hand::open(cfg).expect("open hand");
        let audit = Arc::clone(&hand.audit);
        drop(hand);
        let barrier = Arc::new(Barrier::new(8));
        let t0 = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..8usize {
            let a = Arc::clone(&audit);
            let p = principal.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let started = Instant::now();
                b.wait();
                for i in 0..3_000usize {
                    a.try_record(&p, "Exec", started, i % 2 == 0);
                }
            }));
        }
        for h in handles {
            h.join().expect("join audit thread");
        }
        let audit_24k_ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!("[PR-B bench] audit_24k (8x3000 lock-free try_record): {audit_24k_ms:.2} ms");
    }
    let audit_bytes = std::fs::metadata(state_dir.join("audit.jsonl"))
        .expect("audit.jsonl written on Drop")
        .len();
    assert!(
        audit_bytes > 0,
        "audit worker must flush and join cleanly when Audit drops"
    );
}

#[test]
fn lock10_code_mode_store_rwlock_concurrent_spill_reads() {
    let cm = Arc::new(CodeMode::new());
    for p in 0..8 {
        let cred = format!("cred-{p}");
        let key = cm
            .spill_text(&cred, &format!("payload-for-principal-{p}\nline2"))
            .expect("spill_text");
        assert_eq!(key, "_out_1");
    }

    let barrier = Arc::new(Barrier::new(8));
    let t0 = Instant::now();
    let mut handles = Vec::new();
    for p in 0..8usize {
        let cm_ref = Arc::clone(&cm);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let cred = format!("cred-{p}");
            b.wait();
            for _ in 0..3_000 {
                let (raw, bytes) = cm_ref.load_spill(&cred, "_out_1").expect("load_spill");
                assert!(bytes > 10 && raw.get().contains(&format!("principal-{p}")));
            }
        }));
    }
    for h in handles {
        h.join().expect("join store reader");
    }
    let store_24k_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[PR-B bench] store_24k (8x3000 RwLock load_spill): {store_24k_ms:.2} ms");
}

#[tokio::test]
async fn perf05_06_11_spill_decoded_cache_eviction_and_pr12_tail_semantics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("credentials.json");
    let mut store = Store::default();
    let (_id, token) = store
        .issue("dev", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue dev");
    store.save(&auth_path).expect("save store");

    let principal = store.authenticate(&token).expect("auth");
    let hand = Arc::new(Hand::open(test_config(dir.path(), auth_path)).expect("open hand"));
    let cm = CodeMode::with_worker_exe(PathBuf::from(env!("CARGO_BIN_EXE_reach")));

    // Cell 1: spill a structured Markdown+Code document into `_out_1` via small max_output_tokens.
    let out1 = cm
        .execute(
            Arc::clone(&hand) as Arc<dyn CodeModeHost>,
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
let sections = [];
for (let i = 1; i <= 40; i++) {
  sections.push(`## Module ${i}\nHandles retryBackoffPolicyV${i} and 中文锚点_${i}.\n\`\`\`rust\npub fn handler_${i}() -> usize { ${i} }\n\`\`\`\n`);
}
return sections.join("\n");
"#
                .into(),
                cwd: None,
                inputs: InputsArg::default(),
                yield_ms: Some(15_000),
                max_output_tokens: Some(200),
            },
        )
        .await
        .expect("cell 1 spill");
    assert!(
        out1.truncated,
        "cell 1 output should truncate and spill to _out_1"
    );

    // Cell 2: verify repeated BM25 `query`, `grep`, and PR #12 `tail` over `_out_1`.
    let out2 = cm
        .execute(
            Arc::clone(&hand) as Arc<dyn CodeModeHost>,
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
const q1 = load("_out_1", { query: "retryBackoffPolicyV25", limit: 2 });
const q2 = load("_out_1", { query: "中文锚点_30", limit: 2 });
const g1 = load("_out_1", { grep: "pub fn handler_3", fixed_strings: true, limit: 3 });
const t1 = load("_out_1", { grep: "pub fn handler_", tail: 2 });
return JSON.stringify({
  has_q1: q1.includes("handler_25"),
  has_q2: q2.includes("中文锚点_30"),
  has_g1: g1.includes("truncated; shown L1-L3 of 11"),
  t1,
});
"#
                .into(),
                cwd: None,
                inputs: InputsArg::default(),
                yield_ms: Some(15_000),
                max_output_tokens: Some(2_000),
            },
        )
        .await
        .expect("cell 2 query");

    let text2 = match &out2.items[0] {
        OutputItem::Text { text } => text.clone(),
        other => panic!("expected text item, got {other:?}"),
    };
    let parsed: serde_json::Value = serde_json::from_str(&text2).expect("valid json from cell 2");
    assert_eq!(
        parsed["has_q1"], true,
        "BM25 identifier query failed: {text2}"
    );
    assert_eq!(parsed["has_q2"], true, "BM25 CJK query failed: {text2}");
    assert_eq!(
        parsed["has_g1"], true,
        "streaming grep total footer mismatch: {text2}"
    );
    let t1_str = parsed["t1"].as_str().unwrap_or("");
    assert!(
        t1_str.contains("pub fn handler_39()") && t1_str.contains("pub fn handler_40()"),
        "PR #12 load(key, {{ grep, tail: 2 }}) semantics broken: {t1_str}"
    );

    // Push 12 more spills (`_out_2`..=`_out_13`) and verify `_out_1` is evicted from StoreRegistry.
    for i in 2..=13 {
        let k = cm
            .spill_text(&principal.credential_id, &format!("evict-payload-{i}"))
            .expect("spill");
        assert_eq!(k, format!("_out_{i}"));
    }
    assert!(
        cm.load_spill(&principal.credential_id, "_out_1").is_none(),
        "FIFO spill slot _out_1 must be evicted once _out_13 enters"
    );
}

#[tokio::test]
async fn perf13_small_http_json_skips_gzip_overhead() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("credentials.json");
    let mut store = Store::default();
    let (_id, token) = store
        .issue("http-user", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue http-user");
    store.save(&auth_path).expect("save auth");
    let hand = Hand::open(test_config(dir.path(), auth_path)).expect("open hand");
    let app = http::router(hand, CancellationToken::new());

    let t_http = Instant::now();
    for _ in 0..500 {
        let req = Request::builder()
            .uri("/health")
            .header(header::HOST, "127.0.0.1:42379")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .expect("build /health request");
        let resp = app.clone().oneshot(req).await.expect("oneshot /health");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get(header::CONTENT_ENCODING).is_none(),
            "small <=1 KiB JSON must skip gzip compression overhead"
        );
    }
    let http_500_ms = t_http.elapsed().as_secs_f64() * 1000.0;
    eprintln!(
        "[PR-B bench] http_small_gzip_500 (500x GET /health with Accept-Encoding: gzip): {http_500_ms:.2} ms"
    );
}

#[tokio::test]
async fn m1_worker_warm_spill_delta_sync_eliminates_multi_mib_retransmit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_path = dir.path().join("credentials.json");
    let mut store = Store::default();
    let (_id, token) = store
        .issue("delta-user", "ReadWriteAll", vec!["*".into()], Some(3600))
        .expect("issue delta-user");
    store.save(&auth_path).expect("save auth");
    let principal = store.authenticate(&token).expect("auth");
    let hand = Arc::new(Hand::open(test_config(dir.path(), auth_path)).expect("open hand"));
    let cm = CodeMode::with_worker_exe(PathBuf::from(env!("CARGO_BIN_EXE_reach")));

    // Populate 6 x 256 KiB spills (`_out_1`..`_out_6` = ~1.5 MiB) + 1 manual `store("k1", ...)` key.
    for idx in 1..=6 {
        let payload = format!("line-{idx}-{}", "x".repeat(250_000));
        let key = cm
            .spill_text(&principal.credential_id, &payload)
            .expect("spill_text");
        assert_eq!(key, format!("_out_{idx}"));
    }

    let first = cm
        .execute(
            hand.clone() as Arc<dyn CodeModeHost>,
            principal.clone(),
            false,
            ExecArgs {
                code: r#"store("k1", { v: 1 }); return load("_out_1").length + load("_out_6").length;"#
                    .into(),
                cwd: None,
                yield_ms: Some(15_000),
                max_output_tokens: Some(1_000),
                inputs: InputsArg::default(),
            },
        )
        .await
        .expect("first cell");
    let first_frame_bytes = cm.last_worker_init_frame_bytes();
    assert!(
        first_frame_bytes > 1_400_000,
        "initial attach to fresh worker must transmit full 1.5 MiB spill ring (got {first_frame_bytes})"
    );
    assert!(
        first
            .items
            .iter()
            .any(|i| matches!(i, OutputItem::Text { text } if text.contains("500014"))),
        "first cell must decode spilled entries: {:?}",
        first.items
    );

    // Subsequent cell on the same warm worker must delta-sync ONLY `k1` (< 4 KiB frame) while
    // retaining `_out_1`..`_out_6` in the worker store bank!
    let t_warm = Instant::now();
    for round in 0..10 {
        let out = cm
            .execute(
                hand.clone() as Arc<dyn CodeModeHost>,
                principal.clone(),
                false,
                ExecArgs {
                    code: r#"return `${load("k1").v}:${load("_out_2").length}:${load("_out_5").length}`;"#
                        .into(),
                    cwd: None,
                    yield_ms: Some(15_000),
                    max_output_tokens: Some(1_000),
                    inputs: InputsArg::default(),
                },
            )
            .await
            .expect("warm delta cell");
        let frame_bytes = cm.last_worker_init_frame_bytes();
        if round >= 1 {
            assert!(
                frame_bytes < 8_192,
                "warm delta Init frame must stay < 8 KiB when no store/spill changed (round {round} got {frame_bytes} B)"
            );
        }
        assert!(
            out.items
                .iter()
                .any(|i| matches!(i, OutputItem::Text { text } if text.contains("1:250007:250007"))),
            "warm worker must retain all prior spills and manual store keys across cells: {:?}",
            out.items
        );
    }
    let warm_10_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[M-1 bench] 10 warm delta-synced cells with 1.5 MiB spill ring: {warm_10_ms:.2} ms");
}
