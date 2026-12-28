// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Wave 2 (W2-A / `P1-1`) integration and adversarial regression suite for `WorkspaceCache`.

mod common;

use common::{
    HandFixture, PrincipalSpec, TestWorkspaceBuilder, poll_until_bool, set_file_age, sha256_hex,
};
use reach_core::engine::{Hand, WorkspaceCache};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

fn sha8(bytes: &[u8]) -> String {
    sha256_hex(bytes)[..8].to_owned()
}

async fn exec_ok_hand(
    hand: &Hand,
    p: &reach_core::auth::Principal,
    tool: &str,
    args: Value,
) -> Value {
    let reply = Box::pin(hand.execute_for(p, tool, args))
        .await
        .unwrap_or_else(|e| panic!("{tool} unexpectedly failed: {e:?}"));
    let val = serde_json::to_value(&reply).expect("serialize reply");
    assert!(
        !reply.execution_failed(),
        "{tool} reported execution_failed: {val}"
    );
    val
}

fn match_paths(val: &Value) -> Vec<String> {
    val["matches"]
        .as_array()
        .expect("matches array")
        .iter()
        .map(|m| m["path"].as_str().expect("match path").replace('\\', "/"))
        .collect()
}

fn sorted_match_paths(val: &Value) -> Vec<String> {
    let mut v = match_paths(val);
    v.sort();
    v
}

/// FNV-1a mixed hash matching `WorkspaceCache` shard routing (including stripping Windows
/// `\\?\` / `\\?\UNC\` verbatim prefixes) so tests distribute evenly across all 16 shards
/// regardless of random `tempdir()` prefixes.
fn test_shard_of(path: &Path) -> usize {
    let key = if cfg!(windows) {
        let raw = path.to_string_lossy().replace('/', "\\");
        let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else if let Some(s) = raw.strip_prefix(r"\\?\") {
            s.to_owned()
        } else {
            raw
        };
        stripped.to_lowercase()
    } else {
        path.to_string_lossy().into_owned()
    };
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 31;
    (h as usize) & (WorkspaceCache::SHARD_COUNT - 1)
}

/// 1. Saturating-CLOCK scan resistance & eventual decay across all 16 shards (100% deterministic).
#[test]
fn saturating_clock_survives_2x_cold_scan_and_eventually_decays() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");

    // 16 shards * 16 KiB = 256 KiB total budget (8 x 2 KiB slots per shard).
    let per_shard_slots = 8usize;
    let file_size = 2048usize;
    let total_budget = WorkspaceCache::SHARD_COUNT * per_shard_slots * file_size;
    let cache = WorkspaceCache::with_max_bytes(total_budget);

    // Place exactly 1 hot file (2 KiB) in each of the 16 shards and touch 4 times (ref_count = 3).
    let mut hot_paths = Vec::with_capacity(WorkspaceCache::SHARD_COUNT);
    let mut seq = 0usize;
    for target_shard in 0..WorkspaceCache::SHARD_COUNT {
        loop {
            let candidate = root.join(format!("hot_cand_{seq}.rs"));
            seq += 1;
            if test_shard_of(&candidate) == target_shard {
                let mut body = format!("// hot_{target_shard}\n").into_bytes();
                body.resize(file_size, b'a');
                fs::write(&candidate, &body).expect("write hot");
                hot_paths.push(candidate);
                break;
            }
        }
    }

    for _ in 0..4 {
        for hp in &hot_paths {
            let body = cache
                .read_file_under_root(&root, hp)
                .expect("readable")
                .expect("text");
            assert_eq!(body.len(), file_size);
        }
    }
    assert_eq!(cache.stats().content_hits, 48);

    // Pour exact 2x shard capacity (16 cold files * 2 KiB = 32 KiB per shard = 512 KiB total)
    // into EVERY shard so no shard escapes 2x pressure and no shard gets random Poisson spikes.
    let mut cold_counts = [0usize; WorkspaceCache::SHARD_COUNT];
    let mut remaining_shards = WorkspaceCache::SHARD_COUNT;
    while remaining_shards > 0 {
        let cp = root.join(format!("cold_w1_{seq}.rs"));
        seq += 1;
        let sh = test_shard_of(&cp);
        if cold_counts[sh] < per_shard_slots * 2 {
            let mut body = format!("// cold1_{seq}\n").into_bytes();
            body.resize(file_size, b'c');
            fs::write(&cp, &body).expect("write cold1");
            let _ = cache.read_file_under_root(&root, &cp);
            cold_counts[sh] += 1;
            if cold_counts[sh] == per_shard_slots * 2 {
                remaining_shards -= 1;
            }
        }
    }

    let mid_stats = cache.stats();
    assert!(
        mid_stats.content_budget_bytes <= total_budget,
        "budget exceeded ceiling: {} > {}",
        mid_stats.content_budget_bytes,
        total_budget
    );

    // All 16 hot files across all 16 shards MUST survive 2x cold scan!
    let hits_before = cache.stats().content_hits;
    for hp in &hot_paths {
        let _ = cache.read_file_under_root(&root, hp);
    }
    assert_eq!(
        cache.stats().content_hits - hits_before,
        16,
        "all 16 hot files must survive 2x cold scan"
    );

    // Pour 5x shard capacity (40 cold files * 2 KiB per shard) WITHOUT touching hot files,
    // verifying ref_count decays 3 -> 2 -> 1 -> 0 and all 16 hot files are cleanly evicted.
    let mut cold2_counts = [0usize; WorkspaceCache::SHARD_COUNT];
    let mut rem2 = WorkspaceCache::SHARD_COUNT;
    while rem2 > 0 {
        let cp = root.join(format!("cold_w2_{seq}.rs"));
        seq += 1;
        let sh = test_shard_of(&cp);
        if cold2_counts[sh] < per_shard_slots * 5 {
            let mut body = format!("// cold2_{seq}\n").into_bytes();
            body.resize(file_size, b'z');
            fs::write(&cp, &body).expect("write cold2");
            let _ = cache.read_file_under_root(&root, &cp);
            cold2_counts[sh] += 1;
            if cold2_counts[sh] == per_shard_slots * 5 {
                rem2 -= 1;
            }
        }
    }
    assert!(cache.stats().content_budget_bytes <= total_budget);
    let misses_before = cache.stats().content_misses;
    for hp in &hot_paths {
        let _ = cache.read_file_under_root(&root, hp);
    }
    assert_eq!(
        cache.stats().content_misses - misses_before,
        16,
        "all 16 untouched hot files must decay to 0 and evict after 5x cold wave"
    );
}

/// Case 2: Binary 256 B sentinel, UTF-16LE/BE BOM exclusion, NUL after 8 KiB, and >512 KiB growth eviction.
#[tokio::test]
async fn binary_sentinel_256b_utf16_boms_nul_after_8k_and_512k_growth_eviction() {
    let small_body = "fn needle_small_v1() {}\n";

    // 40 KiB binary file with NUL inside first 8 KiB -> 0 body bytes, 256 B sentinel budget.
    let mut bin_payload = vec![0x41u8; 40 * 1024];
    bin_payload[128] = 0x00;

    // 20 KiB file whose first 8 KiB is pure ASCII, with a NUL byte at offset 12 KiB -> also 256 B sentinel!
    let mut late_payload = vec![b'x'; 20 * 1024];
    late_payload[12 * 1024] = 0x00;

    // UTF-32LE BOM, NUL-free C0 control-byte binary, and late (>8 KiB) invalid-UTF-8 + control-byte binary.
    let mut ctrl_bin = vec![
        0x89, b'B', b'I', b'N', b'\r', b'\n', 0x1A, b'\n', 0x01, 0xFF,
    ];
    ctrl_bin.resize(4096, 0x41);
    let mut late_ctrl_bin = vec![b'y'; 16 * 1024];
    late_ctrl_bin[10 * 1024] = 0xFF;
    late_ctrl_bin[10 * 1024 + 1] = 0x02;

    // 600 KiB (> 512 KiB) valid UTF-8 text file -> must NOT be stored in cache, yet grep MUST match it!
    let mut large_text = "a".repeat(580 * 1024);
    large_text.push_str("\nfn needle_in_large_file() {}\n");
    assert!(large_text.len() > WorkspaceCache::MAX_SINGLE_FILE_BYTES);

    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf8("small.rs", small_body)
            .file_bytes("asset.bin", bin_payload.clone())
            .file_bytes("late_nul.dat", late_payload)
            .file_bytes(
                "utf32_le.bin",
                b"\xFF\xFE\x00\x00h\x00\x00\x00i\x00\x00\x00".to_vec(),
            )
            .file_bytes("ctrl_no_nul.bin", ctrl_bin)
            .file_bytes("late_ctrl.bin", late_ctrl_bin)
            .file_utf16le_bom("utf16_le.txt", "hi")
            .file_utf16be_bom("utf16_be.txt", "hi")
            .file_utf8("large.rs", &large_text)
            .build(),
    );
    let alice = fx.alice();

    let g1 = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "needle_" }))
        .await;
    assert_eq!(
        sorted_match_paths(&g1),
        vec!["large.rs".to_owned(), "small.rs".to_owned()]
    );

    let st1 = fx.hand.workspace_cache.stats();
    assert_eq!(
        st1.binary_sentinels, 5,
        "expected 5 binary sentinels (asset.bin, late_nul.dat, utf32_le.bin, ctrl_no_nul.bin, late_ctrl.bin; UTF-16LE/BE excluded): {st1:?}"
    );
    assert_eq!(
        st1.content_entries, 6,
        "expected small.rs + 5 binary sentinels (large.rs >512 KiB skipped): {st1:?}"
    );
    assert_eq!(st1.content_body_bytes, small_body.len());
    assert_eq!(
        st1.content_budget_bytes,
        small_body.len() + 5 * WorkspaceCache::BINARY_SENTINEL_BYTES
    );

    // Second grep hits `small.rs` text entry and all 5 binary sentinels.
    let g2 = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "needle_" }))
        .await;
    assert_eq!(sorted_match_paths(&g2), sorted_match_paths(&g1));
    let st2 = fx.hand.workspace_cache.stats();
    assert!(st2.content_hits >= st1.content_hits + 6);

    // Grow cached `small.rs` externally from 24 B -> 560 KiB (> 512 KiB):
    // stale 24 B entry MUST be evicted (`content_body_bytes == 0`), old needle gone, new needle matched!
    let mut grown = "// ".to_owned() + &"p".repeat(550 * 1024);
    grown.push_str("\nfn needle_grown_over_512k() {}\n");
    fx.workspace.write_utf8("small.rs", &grown);

    let g_old_small = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "needle_small_v1" }))
        .await;
    assert!(
        match_paths(&g_old_small).is_empty(),
        "stale cached small.rs body must be evicted once file exceeds 512 KiB"
    );
    let g_new_grown = fx
        .exec_ok(
            &alice,
            "Grep",
            json!({ "pattern": "needle_grown_over_512k" }),
        )
        .await;
    assert_eq!(match_paths(&g_new_grown), vec!["small.rs".to_owned()]);
    assert_eq!(
        fx.hand.workspace_cache.stats().content_body_bytes,
        0,
        "evicted >512 KiB file must leave 0 cached text body bytes"
    );

    // Overwrite binary file into UTF-8 text via `Delete` + `Write` -> sentinel replaced by text.
    fx.exec_ok(
        &alice,
        "Delete",
        json!({
            "path": "asset.bin",
            "expected_sha256": sha8(&bin_payload),
        }),
    )
    .await;
    fx.exec_ok(
        &alice,
        "Write",
        json!({
            "path": "asset.bin",
            "content": "fn needle_from_former_binary() {}\n",
        }),
    )
    .await;
    let g3 = fx
        .exec_ok(
            &alice,
            "Grep",
            json!({ "pattern": "needle_from_former_binary" }),
        )
        .await;
    assert_eq!(match_paths(&g3), vec!["asset.bin".to_owned()]);
}

/// Case 3: Singleflight 24-thread coalescing, leader panic recovery, Clone drop safety, and nested subdir freshness.
/// Synchronized deterministically via 2-party `Barrier`s + `singleflight_waits` counter checks (zero `sleep`).
#[test]
fn singleflight_coalesces_24_threads_recovers_panic_and_preserves_clones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    fs::create_dir_all(root.join("nested")).expect("mkdir nested");
    fs::write(root.join("a.rs"), "pub fn a() {}\n").expect("write a");
    fs::write(root.join("nested/b.rs"), "pub fn b() {}\n").expect("write b");

    // Fail-fast bounded barrier so an unexpected worker panic never hangs the test binary forever.
    struct TimedBarrier {
        parties: usize,
        state: std::sync::Mutex<(usize, usize)>,
        cv: std::sync::Condvar,
    }
    impl TimedBarrier {
        fn new(parties: usize) -> Self {
            Self {
                parties,
                state: std::sync::Mutex::new((0, 0)),
                cv: std::sync::Condvar::new(),
            }
        }
        #[track_caller]
        fn wait(&self) {
            let caller = std::panic::Location::caller();
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = g.1;
            g.0 += 1;
            if g.0 == self.parties {
                g.0 = 0;
                g.1 = epoch.wrapping_add(1);
                self.cv.notify_all();
                return;
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while g.1 == epoch {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(
                    !rem.is_zero(),
                    "TimedBarrier({} parties) timed out after 10s at {caller}",
                    self.parties
                );
                let (next_g, _) = self
                    .cv
                    .wait_timeout(g, rem)
                    .unwrap_or_else(|e| e.into_inner());
                g = next_g;
            }
        }
    }

    // Part A: 24 concurrent callers -> strictly 1 cold walk executed, all 23 followers wait on singleflight.
    let cache = Arc::new(WorkspaceCache::new());
    let start_barrier = Arc::new(TimedBarrier::new(24));
    let leader_entered = Arc::new(TimedBarrier::new(2));
    let leader_release = Arc::new(TimedBarrier::new(2));
    let walk_calls = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..24 {
        let c = Arc::clone(&cache);
        let sb = Arc::clone(&start_barrier);
        let le = Arc::clone(&leader_entered);
        let lr = Arc::clone(&leader_release);
        let wc = Arc::clone(&walk_calls);
        let r = root.clone();
        handles.push(thread::spawn(move || {
            sb.wait();
            c.singleflight_tree_entries(&r, false, None, || {
                wc.fetch_add(1, Ordering::SeqCst);
                le.wait();
                lr.wait();
                vec![
                    WorkspaceCache::make_file_entry(&r, "a.rs"),
                    WorkspaceCache::make_file_entry(&r, "nested/b.rs"),
                ]
            })
        }));
    }
    leader_entered.wait();
    poll_until_bool(
        Duration::from_secs(5),
        || cache.stats().singleflight_waits == 23,
        "all 23 follower threads must park on singleflight before leader completes",
    );
    leader_release.wait();

    for h in handles {
        let entries = h.join().expect("thread join");
        assert_eq!(entries.len(), 2);
    }
    assert_eq!(
        walk_calls.load(Ordering::SeqCst),
        1,
        "24 concurrent cold walks must coalesce into strictly 1 traversal"
    );
    assert_eq!(cache.stats().singleflight_waits, 23);

    // Part B: Regression for `WorkspaceCache::clone()` drop safety:
    // cloning and dropping a handle MUST NOT shut down watchers or clear cached state!
    let _ = cache.read_file_under_root(&root, &root.join("a.rs"));
    let before_clone_drop = cache.stats();
    assert!(before_clone_drop.cached_trees >= 1);
    assert!(before_clone_drop.content_entries >= 1);
    {
        let temp_clone: WorkspaceCache = (*cache).clone();
        assert_eq!(
            temp_clone.stats().cached_trees,
            before_clone_drop.cached_trees
        );
    } // `temp_clone` drops here!
    let after_clone_drop = cache.stats();
    assert_eq!(
        after_clone_drop.cached_trees, before_clone_drop.cached_trees,
        "dropping a cloned WorkspaceCache must not clear cached trees"
    );
    assert_eq!(
        after_clone_drop.content_entries, before_clone_drop.content_entries,
        "dropping a cloned WorkspaceCache must not clear cached content"
    );
    assert_eq!(
        after_clone_drop.watched_roots, before_clone_drop.watched_roots,
        "dropping a cloned WorkspaceCache must not kill active DirWatchers"
    );

    // Part C: External file creation inside a nested subdirectory (`root/nested/c.rs`)
    // MUST invalidate the tree committed by `singleflight_tree_entries` on both Windows & Unix!
    fs::write(root.join("nested/c.rs"), "pub fn c() {}\n").expect("write nested/c.rs");
    let rebuilt_calls = AtomicUsize::new(0);
    let updated_entries = cache.singleflight_tree_entries(&root, false, None, || {
        rebuilt_calls.fetch_add(1, Ordering::SeqCst);
        vec![
            WorkspaceCache::make_file_entry(&root, "a.rs"),
            WorkspaceCache::make_file_entry(&root, "nested/b.rs"),
            WorkspaceCache::make_file_entry(&root, "nested/c.rs"),
        ]
    });
    assert_eq!(
        rebuilt_calls.load(Ordering::SeqCst),
        1,
        "nested subdirectory modification must invalidate stale TreeRecord"
    );
    assert_eq!(updated_entries.len(), 3);

    // Part D: Leader panics mid-walk -> all 7 parked followers wake immediately (no deadlock!) and recover.
    let cache_panic = Arc::new(WorkspaceCache::new());
    let barrier_p = Arc::new(TimedBarrier::new(8));
    let panic_entered = Arc::new(TimedBarrier::new(2));
    let panic_release = Arc::new(TimedBarrier::new(2));
    let attempts = Arc::new(AtomicUsize::new(0));
    let mut panic_handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&cache_panic);
        let b = Arc::clone(&barrier_p);
        let pe = Arc::clone(&panic_entered);
        let pr = Arc::clone(&panic_release);
        let att = Arc::clone(&attempts);
        let r = root.clone();
        panic_handles.push(thread::spawn(move || {
            b.wait();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c.singleflight_tree_entries(&r, false, None, || {
                    let turn = att.fetch_add(1, Ordering::SeqCst);
                    if turn == 0 {
                        pe.wait();
                        pr.wait();
                        panic!("simulated cold-walk leader panic");
                    }
                    vec![WorkspaceCache::make_file_entry(&r, "a.rs")]
                })
            }))
        }));
    }
    panic_entered.wait();
    poll_until_bool(
        Duration::from_secs(5),
        || cache_panic.stats().singleflight_waits == 7,
        "all 7 followers must be waiting on singleflight Condvar before leader panics",
    );
    panic_release.wait();

    let mut panics = 0usize;
    let mut successes = 0usize;
    for h in panic_handles {
        match h.join().expect("join thread wrapper") {
            Ok(entries) => {
                assert_eq!(entries.len(), 1);
                successes += 1;
            }
            Err(_) => panics += 1,
        }
    }
    assert_eq!(panics, 1);
    assert_eq!(successes, 7);

    // Part E: Pre-cancelled abort_flag bypasses immediately without caching.
    let aborted = AtomicBool::new(true);
    let cache_abort = WorkspaceCache::new();
    let bypassed = cache_abort.singleflight_tree_entries(&root, false, Some(&aborted), || {
        vec![WorkspaceCache::make_file_entry(&root, "a.rs")]
    });
    assert_eq!(bypassed.len(), 1);
    assert_eq!(cache_abort.stats().cached_trees, 0);
}

/// 4. Epoch anti-backfill race: `begin_watched_walk` followed by `invalidate_tree` rejects `put_tree`.
#[test]
fn epoch_guard_rejects_stale_in_flight_tree_commit_after_invalidation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    fs::write(root.join("stale.rs"), "fn stale() {}\n").expect("write");

    let cache = WorkspaceCache::new();
    let token = cache.begin_watched_walk(&root);
    cache.invalidate_tree(&root);

    let entries = Arc::new(vec![WorkspaceCache::make_file_entry(&root, "stale.rs")]);
    let accepted = cache.commit_walk_entries(&root, false, token, entries, 0);
    assert!(!accepted);
    assert_eq!(cache.stats().cached_trees, 0);
}

/// Case 5: Pre-existing and post-cache hard-link (`nlink > 1`) eviction.
#[tokio::test]
async fn hardlink_guard_skips_and_evicts_post_cache_hardlinked_file() {
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf8("single.txt", "token_initial\n")
            .build(),
    );
    let alice = fx.alice();
    let single = fx.workspace.join("single.txt");

    // Step 1: `single.txt` has `nlink == 1` -> enters ContentShard normally.
    let g0 = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "token_initial" }))
        .await;
    assert_eq!(match_paths(&g0), vec!["single.txt".to_owned()]);
    assert_eq!(fx.hand.workspace_cache.stats().content_entries, 1);

    // Step 2: Externally create a hard link `alias.txt` -> `single.txt` now has `nlink == 2`!
    // Overwrite via `alias.txt` with exact same byte length ("token_mutated\n").
    let alias = fx.workspace.join("alias.txt");
    fs::hard_link(&single, &alias).expect("create hard link after cache warm");
    let open_f = fs::File::open(&single).expect("open single");
    assert_eq!(WorkspaceCache::file_link_count(&open_f), 2);
    drop(open_f);
    fs::write(&alias, "token_mutated\n").expect("equal-length overwrite via alias");

    // Step 3: Next `Grep` MUST evict the previously cached `single.txt` entry and see 0 stale hits!
    let g_stale = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "token_initial" }))
        .await;
    assert!(
        match_paths(&g_stale).is_empty(),
        "previously cached file that became hard-linked must be evicted, not served stale"
    );
    let g_fresh = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "token_mutated" }))
        .await;
    assert_eq!(
        sorted_match_paths(&g_fresh),
        vec!["alias.txt".to_owned(), "single.txt".to_owned()]
    );
    assert_eq!(
        fx.hand.workspace_cache.stats().content_entries,
        0,
        "hard-linked files must be evicted from ContentShard"
    );
}

/// Case 6: `REACH_NO_WORKSPACE_CACHE=1` equivalence, multi-Hand isolation, and single-file root search.
/// Uses `File::set_modified` (`file_with_age` / `set_file_age`) for zero-`sleep` newest-first `Glob` ordering.
#[tokio::test]
async fn reach_no_workspace_cache_equivalence_multi_hand_isolation_and_single_file_root() {
    if std::env::var("REACH_W2A_ENV_SUBTEST").as_deref() == Ok("1") {
        let fx = HandFixture::with_workspace(
            TestWorkspaceBuilder::new()
                .file_utf8("hello.rs", "pub fn env_disabled_probe() {}\n")
                .build(),
        );
        assert!(!fx.hand.workspace_cache.is_enabled());
        let alice = fx.alice();
        let g = fx
            .exec_ok(&alice, "Grep", json!({ "pattern": "env_disabled_probe" }))
            .await;
        assert_eq!(match_paths(&g), vec!["hello.rs".to_owned()]);
        assert_eq!(fx.hand.workspace_cache.stats().content_entries, 0);
        assert_eq!(fx.hand.workspace_cache.stats().cached_trees, 0);
        assert_eq!(fx.hand.workspace_cache.stats().watched_roots, 0);
        return;
    }

    let current_exe = std::env::current_exe().expect("current test binary");
    let status = Command::new(current_exe)
        .arg("--exact")
        .arg("reach_no_workspace_cache_equivalence_multi_hand_isolation_and_single_file_root")
        .arg("--nocapture")
        .env("REACH_NO_WORKSPACE_CACHE", "1")
        .env("REACH_W2A_ENV_SUBTEST", "1")
        .status()
        .expect("spawn subprocess with REACH_NO_WORKSPACE_CACHE=1");
    assert!(status.success());

    // Multi-Hand isolation & enabled-vs-disabled full equivalence on the exact same workspace!
    // Initial `.rs` files are aged `-10s` via `File::set_modified` so `z_newest.rs` (`0s`) sorts
    // strictly newest-first with zero `thread::sleep`.
    let fx_on = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .gitignore(".", "*.ignored.rs\n")
            .file_with_age("src/ignored.ignored.rs", "pub fn eq_probe() {}\n", -10)
            .file_with_age(
                "src/main.rs",
                "// line 1\npub fn eq_probe() {\n    println!(\"hi\");\n}\n",
                -10,
            )
            .file_with_age("src/helper.rs", "pub fn eq_probe() {}\n", -10)
            .build(),
    );
    let (_state_off, hand_off) = fx_on.open_sibling_hand();
    hand_off.workspace_cache.set_enabled(false);
    let alice = fx_on.alice();

    // Warm `fx_on` first, then compare warm `fx_on` results against passthrough `hand_off`!
    for _ in 0..2 {
        for query in [
            ("Glob", json!({ "pattern": "**/*.rs" })),
            (
                "Glob",
                json!({ "pattern": "**/*.rs", "include_ignored": true }),
            ),
            ("Grep", json!({ "pattern": "eq_probe" })),
            ("Grep", json!({ "pattern": "eq_probe", "files_only": true })),
            ("Grep", json!({ "pattern": "eq_probe", "context": 1 })),
            (
                "Grep",
                json!({ "pattern": "eq_probe", "path": "src/main.rs" }),
            ),
        ] {
            let r_on = fx_on.exec_ok(&alice, query.0, query.1.clone()).await;
            let r_off = exec_ok_hand(&hand_off, &alice, query.0, query.1.clone()).await;
            assert_eq!(
                sorted_match_paths(&r_on),
                sorted_match_paths(&r_off),
                "mismatch for {:?}",
                query
            );
            assert_eq!(r_on["truncated"], r_off["truncated"]);
        }
    }

    // Disabling/invalidating `hand_off` (or a third `hand_extra` dropped immediately) MUST NOT
    // disturb `fx_on`'s independent instance state!
    {
        let (_state_extra, hand_extra) = fx_on.open_sibling_hand();
        let _ = exec_ok_hand(
            &hand_extra,
            &alice,
            "Grep",
            json!({ "pattern": "eq_probe" }),
        )
        .await;
        hand_extra.workspace_cache.invalidate_all();
    }
    assert!(fx_on.hand.workspace_cache.stats().cached_trees >= 1);
    assert!(fx_on.hand.workspace_cache.stats().content_entries >= 2);

    // Cached vs uncached `Glob` with `limit: 1` MUST sort newest-first BEFORE truncating to `limit`,
    // returning `src/z_newest.rs` (not alphabetical `src/helper.rs`) with `truncated == true`!
    let newest = fx_on
        .workspace
        .write_with_age("src/z_newest.rs", "pub fn newest_sym() {}\n", 0);
    set_file_age(&newest, 0);
    fx_on
        .hand
        .workspace_cache
        .invalidate_tree(&fx_on.workspace.join("src"));
    for _ in 0..2 {
        let g_lim_on = fx_on
            .exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs", "limit": 1 }))
            .await;
        let g_lim_off = exec_ok_hand(
            &hand_off,
            &alice,
            "Glob",
            json!({ "pattern": "**/*.rs", "limit": 1 }),
        )
        .await;
        assert_eq!(match_paths(&g_lim_on), vec!["src/z_newest.rs".to_owned()]);
        assert_eq!(match_paths(&g_lim_off), vec!["src/z_newest.rs".to_owned()]);
        assert_eq!(g_lim_on["truncated"], json!(true));
        assert_eq!(g_lim_off["truncated"], json!(true));
    }

    // Single-file root search (`path: "src/main.rs"`) after `Edit` must never return stale lines!
    fx_on
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "path": "src/main.rs",
                "old_string": "eq_probe",
                "new_string": "eq_single_edited",
            }),
        )
        .await;
    let sf_old = fx_on
        .exec_ok(
            &alice,
            "Grep",
            json!({ "pattern": "eq_probe", "path": "src/main.rs" }),
        )
        .await;
    assert!(match_paths(&sf_old).is_empty());
    let sf_new = fx_on
        .exec_ok(
            &alice,
            "Grep",
            json!({ "pattern": "eq_single_edited", "path": "src/main.rs" }),
        )
        .await;
    assert_eq!(match_paths(&sf_new), vec!["src/main.rs".to_owned()]);
}

/// Case 7: Full T3 Hand mutation, Recover rollback matrix, and external directory rename.
#[tokio::test]
async fn t3_hand_mutations_dir_rename_and_all_recover_kinds_invalidate_immediately() {
    let fx = HandFixture::with_workspace(
        TestWorkspaceBuilder::new()
            .file_utf8("src/lib.rs", "pub fn initial_sym() -> i32 {\n    1\n}\n")
            .file_utf8("src/pkg/mod_a.rs", "pub fn pkg_alpha() {}\n")
            .file_utf8("src/pkg/mod_b.rs", "pub fn pkg_beta() {}\n")
            .build(),
    );
    let alice = fx.alice();
    let root = fx.root();

    // Warm TreeStore + ContentShard across all initial files.
    let glob0 = fx
        .exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
        .await;
    assert_eq!(
        sorted_match_paths(&glob0),
        vec![
            "src/lib.rs".to_owned(),
            "src/pkg/mod_a.rs".to_owned(),
            "src/pkg/mod_b.rs".to_owned(),
        ]
    );
    let _ = fx
        .exec_ok(&alice, "Grep", json!({ "pattern": "pub fn" }))
        .await;

    // A1. `Write` creating a brand-new file + `Recover` rollback!
    let w_new = fx
        .exec_ok(
            &alice,
            "Write",
            json!({
                "path": "src/sub/added.rs",
                "content": "pub fn newly_written_sym() {}\n",
            }),
        )
        .await;
    let w_new_id = w_new["id"].as_str().expect("write new id").to_owned();
    assert!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        )
        .contains(&"src/sub/added.rs".to_owned())
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "newly_written_sym" }))
                .await
        ),
        vec!["src/sub/added.rs".to_owned()]
    );
    fx.exec_ok(
        &alice,
        "Recover",
        json!({ "id": w_new_id, "restore": true }),
    )
    .await;
    assert!(
        !sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        )
        .contains(&"src/sub/added.rs".to_owned())
    );
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "newly_written_sym" }))
                .await
        )
        .is_empty()
    );

    // A2. `Write` overwriting an already-cached file (`src/lib.rs`) + `Recover` rollback!
    let lib_orig_sha = sha8(&fx.workspace.read_bytes("src/lib.rs"));
    let w_over = fx
        .exec_ok(
            &alice,
            "Write",
            json!({
                "path": "src/lib.rs",
                "content": "pub fn overwritten_sym() -> i32 {\n    42\n}\n",
                "expected_sha256": lib_orig_sha,
            }),
        )
        .await;
    let w_over_id = w_over["id"]
        .as_str()
        .expect("write overwrite id")
        .to_owned();
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "initial_sym" }))
                .await
        )
        .is_empty()
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "overwritten_sym" }))
                .await
        ),
        vec!["src/lib.rs".to_owned()]
    );
    fx.exec_ok(
        &alice,
        "Recover",
        json!({ "id": w_over_id, "restore": true }),
    )
    .await;
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "initial_sym" }))
                .await
        ),
        vec!["src/lib.rs".to_owned()]
    );

    // B. `Edit` modifying cached file + `Recover` rollback!
    let ed = fx
        .exec_ok(
            &alice,
            "Edit",
            json!({
                "path": "src/lib.rs",
                "old_string": "initial_sym",
                "new_string": "edited_sym",
            }),
        )
        .await;
    let ed_id = ed["id"].as_str().expect("edit id").to_owned();
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "edited_sym" }))
                .await
        ),
        vec!["src/lib.rs".to_owned()]
    );
    fx.exec_ok(&alice, "Recover", json!({ "id": ed_id, "restore": true }))
        .await;
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "initial_sym" }))
                .await
        ),
        vec!["src/lib.rs".to_owned()]
    );

    // C1. Cross-directory file `Rename` (`src/pkg/mod_a.rs` -> `src/moved/mod_a.rs`) + `Recover` rollback!
    let ren_file = fx
        .exec_ok(
            &alice,
            "Rename",
            json!({ "from": "src/pkg/mod_a.rs", "to": "src/moved/mod_a.rs" }),
        )
        .await;
    let ren_file_id = ren_file["id"].as_str().expect("rename file id").to_owned();
    assert_eq!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        ),
        vec![
            "src/lib.rs".to_owned(),
            "src/moved/mod_a.rs".to_owned(),
            "src/pkg/mod_b.rs".to_owned(),
        ]
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_alpha" }))
                .await
        ),
        vec!["src/moved/mod_a.rs".to_owned()]
    );
    fx.exec_ok(
        &alice,
        "Recover",
        json!({ "id": ren_file_id, "restore": true }),
    )
    .await;
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_alpha" }))
                .await
        ),
        vec!["src/pkg/mod_a.rs".to_owned()]
    );

    // C2. Entire populated subdirectory rename on disk (`src/pkg` -> `src/pkg_v2`) + rename back!
    fs::rename(root.join("src/pkg"), root.join("src/pkg_v2")).expect("rename populated subdir");
    assert_eq!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        ),
        vec![
            "src/lib.rs".to_owned(),
            "src/pkg_v2/mod_a.rs".to_owned(),
            "src/pkg_v2/mod_b.rs".to_owned(),
        ]
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_alpha" }))
                .await
        ),
        vec!["src/pkg_v2/mod_a.rs".to_owned()]
    );
    fs::rename(root.join("src/pkg_v2"), root.join("src/pkg")).expect("restore populated subdir");
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_alpha" }))
                .await
        ),
        vec!["src/pkg/mod_a.rs".to_owned()]
    );

    // D. `ApplyPatch` covering `Update File`, `Add File`, `Move to:`, and `Delete File` + `Recover`!
    let lib_sha = sha8(&fx.workspace.read_bytes("src/lib.rs"));
    let mod_a_sha = sha8(&fx.workspace.read_bytes("src/pkg/mod_a.rs"));
    let mod_b_sha = sha8(&fx.workspace.read_bytes("src/pkg/mod_b.rs"));
    let patch_text = format!(
        concat!(
            "*** Begin Patch\n",
            "*** Update File: src/lib.rs @{lib_sha}\n",
            "@@\n",
            "-pub fn initial_sym() -> i32 {{\n",
            "+pub fn patched_lib_sym() -> i32 {{\n",
            "     1\n",
            " }}\n",
            "*** Add File: src/patched.rs\n",
            "+pub fn brand_new_patch_sym() {{}}\n",
            "*** Update File: src/pkg/mod_a.rs @{mod_a_sha}\n",
            "*** Move to: src/pkg/mod_a_moved.rs\n",
            "@@\n",
            "-pub fn pkg_alpha() {{}}\n",
            "+pub fn pkg_alpha_moved() {{}}\n",
            "*** Delete File: src/pkg/mod_b.rs @{mod_b_sha}\n",
            "*** End Patch\n",
        ),
        lib_sha = lib_sha,
        mod_a_sha = mod_a_sha,
        mod_b_sha = mod_b_sha
    );
    let patch_reply = fx
        .exec_ok(&alice, "ApplyPatch", json!({ "patch": patch_text }))
        .await;
    let patch_id = patch_reply["id"].as_str().expect("patch id").to_owned();

    assert_eq!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        ),
        vec![
            "src/lib.rs".to_owned(),
            "src/patched.rs".to_owned(),
            "src/pkg/mod_a_moved.rs".to_owned(),
        ]
    );
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_beta" }))
                .await
        )
        .is_empty()
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_alpha_moved" }))
                .await
        ),
        vec!["src/pkg/mod_a_moved.rs".to_owned()]
    );

    fx.exec_ok(
        &alice,
        "Recover",
        json!({ "id": patch_id, "restore": true }),
    )
    .await;
    assert_eq!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        ),
        vec![
            "src/lib.rs".to_owned(),
            "src/pkg/mod_a.rs".to_owned(),
            "src/pkg/mod_b.rs".to_owned(),
        ]
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_beta" }))
                .await
        ),
        vec!["src/pkg/mod_b.rs".to_owned()]
    );

    // E. `Delete` file (checking both Glob AND Grep!) + `Recover`, then delete empty dir!
    let del_b = fx
        .exec_ok(&alice, "Delete", json!({ "path": "src/pkg/mod_b.rs" }))
        .await;
    let del_b_id = del_b["id"].as_str().expect("delete id").to_owned();
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_beta" }))
                .await
        )
        .is_empty()
    );
    fx.exec_ok(
        &alice,
        "Recover",
        json!({ "id": del_b_id, "restore": true }),
    )
    .await;
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "pkg_beta" }))
                .await
        ),
        vec!["src/pkg/mod_b.rs".to_owned()]
    );

    fs::create_dir_all(root.join("src/empty_sub")).expect("mkdir empty_sub");
    fx.exec_ok(
        &alice,
        "Delete",
        json!({ "path": "src/empty_sub", "empty_dir": true }),
    )
    .await;
    assert!(!root.join("src/empty_sub").exists());

    // F. Direct external `std::fs` create, overwrite, rename, and delete (bypassing `Hand`).
    fx.workspace
        .write_utf8("src/ext.rs", "pub fn ext_v1() {}\n");
    assert!(
        sorted_match_paths(
            &fx.exec_ok(&alice, "Glob", json!({ "pattern": "**/*.rs" }))
                .await
        )
        .contains(&"src/ext.rs".to_owned())
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "ext_v1" }))
                .await
        ),
        vec!["src/ext.rs".to_owned()]
    );
    // Same-length external overwrite ("pub fn ext_v1() {}\n" -> "pub fn ext_v2() {}\n")!
    fx.workspace
        .write_utf8("src/ext.rs", "pub fn ext_v2() {}\n");
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "ext_v1" }))
                .await
        )
        .is_empty()
    );
    assert_eq!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "ext_v2" }))
                .await
        ),
        vec!["src/ext.rs".to_owned()]
    );
    fs::remove_file(root.join("src/ext.rs")).expect("ext remove");
    assert!(
        match_paths(
            &fx.exec_ok(&alice, "Grep", json!({ "pattern": "ext_v2" }))
                .await
        )
        .is_empty()
    );
}

/// Case 8: Multi-principal denied_paths, internal/nested/parent ignore rules, and prefix boundaries.
#[tokio::test]
async fn policy_denied_paths_internal_and_nested_ignore_rules_and_prefix_boundaries() {
    let outer = tempfile::tempdir().expect("outer");
    let state = tempfile::tempdir().expect("state");
    fs::create_dir_all(outer.path().join(".git/info")).expect("mkdir .git");
    let app = outer.path().join("app");
    TestWorkspaceBuilder::new()
        .dir("nested_repo/.git/info")
        .file_utf8("secret/key.rs", "pub fn shared_marker() {}\n")
        .file_utf8("foo/a.rs", "pub fn shared_marker() {}\n")
        .file_utf8("foobar/b.rs", "pub fn shared_marker() {}\n")
        .file_utf8("gen.log", "shared_marker log line\n")
        .file_utf8("local.tmp", "shared_marker tmp\n")
        .file_utf8("nested_repo/sub.gen", "shared_marker nested gen\n")
        .materialize_into(&app);

    let hand = Hand::open(HandFixture::build_config(&app, state.path())).expect("open Hand");
    let alice = PrincipalSpec::alice().build(&app);
    let bob = PrincipalSpec::bob()
        .with_denied_paths(vec![app.join("secret")])
        .build(&app);

    // Restricted Bob cold walk -> does not poison Alice's shared full tree.
    let bob_cold = exec_ok_hand(&hand, &bob, "Glob", json!({ "pattern": "**/*.rs" })).await;
    assert!(!match_paths(&bob_cold).iter().any(|p| p.contains("secret")));
    let alice_full = exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*.rs" })).await;
    assert!(match_paths(&alice_full).contains(&"secret/key.rs".to_owned()));
    let bob_warm = exec_ok_hand(&hand, &bob, "Grep", json!({ "pattern": "shared_marker" })).await;
    assert!(!match_paths(&bob_warm).iter().any(|p| p.contains("secret")));

    // Prefix boundary check: invalidating `app/foo` must NOT evict `app/foobar/b.rs`!
    let _ = exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "shared_marker" })).await;
    let entries_before = hand.workspace_cache.stats().content_entries;
    hand.workspace_cache.invalidate_tree(&app.join("foo"));
    assert_eq!(
        hand.workspace_cache.stats().content_entries + 1,
        entries_before
    );

    // A. Workspace-INTERNAL `.gitignore` written via `Hand::Write` + `include_ignored` isolation!
    assert!(
        match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*" })).await)
            .contains(&"local.tmp".to_owned())
    );
    exec_ok_hand(
        &hand,
        &alice,
        "Write",
        json!({ "path": ".gitignore", "content": "*.tmp\n" }),
    )
    .await;
    assert!(
        !match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*" })).await)
            .contains(&"local.tmp".to_owned()),
        "internal .gitignore write must invalidate cached tree"
    );
    assert!(
        match_paths(
            &exec_ok_hand(
                &hand,
                &alice,
                "Glob",
                json!({ "pattern": "**/*", "include_ignored": true })
            )
            .await
        )
        .contains(&"local.tmp".to_owned()),
        "include_ignored=true must maintain a distinct TreeRecord from include_ignored=false"
    );

    // B. Nested `nested_repo/.git/info/exclude` created and updated externally!
    assert!(
        match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*" })).await)
            .contains(&"nested_repo/sub.gen".to_owned())
    );
    fs::write(app.join("nested_repo/.git/info/exclude"), "*.gen\n").expect("write nested exclude");
    assert!(
        !match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*" })).await)
            .contains(&"nested_repo/sub.gen".to_owned()),
        "nested .git/info/exclude creation must invalidate cached tree"
    );

    // C. Outside ancestor `.gitignore` above `app` updated externally!
    fs::write(outer.path().join(".gitignore"), "*.log\n").expect("write parent .gitignore");
    assert!(
        !match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*" })).await)
            .contains(&"gen.log".to_owned())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_symlink_swap_of_directory_and_external_file_symlink_never_serves_stale_cache() {
    let outer = tempfile::tempdir().expect("outer");
    let state = tempfile::tempdir().expect("state");
    let outside = outer.path().join("outside");
    let ws = outer.path().join("ws");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::create_dir_all(ws.join("sub")).expect("mkdir ws/sub");
    fs::write(outside.join("secret.rs"), "pub fn escaped_secret() {}\n").expect("write secret");
    fs::write(outside.join("target.rs"), "pub fn ext_target_v1() {}\n").expect("write target");
    fs::write(ws.join("sub/legit.rs"), "pub fn legit_inside() {}\n").expect("write legit");
    std::os::unix::fs::symlink(outside.join("target.rs"), ws.join("link_file.rs"))
        .expect("file symlink");

    let hand = Hand::open(HandFixture::build_config(&ws, state.path())).expect("open Hand");
    let alice = PrincipalSpec::alice().build(&ws);

    let g1 = exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "legit_inside" })).await;
    assert_eq!(match_paths(&g1), vec!["sub/legit.rs".to_owned()]);
    fs::write(outside.join("target.rs"), "pub fn ext_target_v2() {}\n").expect("update target");
    let g_ext = exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "ext_target_" })).await;
    assert!(match_paths(&g_ext).is_empty());

    // Swap `ws/sub` directory with a symlink pointing to `outside`!
    fs::remove_dir_all(ws.join("sub")).expect("rm ws/sub");
    std::os::unix::fs::symlink(&outside, ws.join("sub")).expect("symlink sub -> outside");

    assert!(WorkspaceCache::probe_directory_id(&ws.join("sub")).is_none());
    assert!(
        match_paths(
            &exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "legit_inside" })).await
        )
        .is_empty()
    );
    assert!(
        match_paths(
            &exec_ok_hand(
                &hand,
                &alice,
                "Grep",
                json!({ "pattern": "escaped_secret" })
            )
            .await
        )
        .is_empty()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn windows_watcher_live_dir_id_swap_max_roots_fifo_and_tokio_drop_loop() {
    let outer = tempfile::tempdir().expect("outer");
    let state = tempfile::tempdir().expect("state");
    let ws = outer.path().join("ws");
    fs::create_dir_all(ws.join("nested")).expect("mkdir");
    fs::write(ws.join("nested/live.rs"), "pub fn win_v1() {}\n").expect("write v1");

    let id_before = WorkspaceCache::probe_directory_id(&ws).expect("win DirectoryId");
    let hand = Hand::open(HandFixture::build_config(&ws, state.path())).expect("open Hand");
    let alice = PrincipalSpec::alice().build(&ws);

    let g1 = exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_v1" })).await;
    assert_eq!(match_paths(&g1), vec!["nested/live.rs".to_owned()]);
    assert!(hand.workspace_cache.stats().watched_roots >= 1);

    // 1. External OS write -> Ping barrier observes ReadDirectoryChangesW immediately; old symbol gone!
    fs::write(ws.join("nested/live.rs"), "pub fn win_v2() {}\n").expect("external write v2");
    assert!(
        match_paths(&exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_v1" })).await)
            .is_empty()
    );
    assert_eq!(
        match_paths(&exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_v2" })).await),
        vec!["nested/live.rs".to_owned()]
    );

    // 2. External file create & delete verified via BOTH Glob and Grep!
    fs::write(ws.join("nested/extra.rs"), "pub fn win_extra() {}\n").expect("write extra");
    assert_eq!(
        match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*.rs" })).await)
            .len(),
        2
    );
    assert_eq!(
        match_paths(&exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_extra" })).await),
        vec!["nested/extra.rs".to_owned()]
    );
    fs::remove_file(ws.join("nested/extra.rs")).expect("rm extra");
    assert_eq!(
        match_paths(&exec_ok_hand(&hand, &alice, "Glob", json!({ "pattern": "**/*.rs" })).await)
            .len(),
        1
    );
    assert!(
        match_paths(&exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_extra" })).await)
            .is_empty()
    );

    // 3. LIVE `DirectoryId` swap while `hand` is STILL ALIVE (`FILE_SHARE_DELETE` permits rename)
    let moved = outer.path().join("ws_moved");
    fs::rename(&ws, &moved).expect("live rename watched root");
    fs::create_dir_all(ws.join("nested")).expect("recreate ws");
    fs::write(
        ws.join("nested/replaced.rs"),
        "pub fn win_replaced_root() {}\n",
    )
    .expect("write replaced");
    let id_after = WorkspaceCache::probe_directory_id(&ws).expect("new DirectoryId");
    assert_ne!(id_before, id_after);
    assert!(
        match_paths(&exec_ok_hand(&hand, &alice, "Grep", json!({ "pattern": "win_v2" })).await)
            .is_empty(),
        "live DirectoryId swap must purge cached content from old directory"
    );
    assert_eq!(
        match_paths(
            &exec_ok_hand(
                &hand,
                &alice,
                "Grep",
                json!({ "pattern": "win_replaced_root" })
            )
            .await
        ),
        vec!["nested/replaced.rs".to_owned()]
    );
    drop(hand);

    // 4. `MAX_WATCHED_ROOTS = 8` FIFO eviction across 10 distinct roots + repeated tokio drop loop!
    let multi_cache = WorkspaceCache::new();
    let mut ten_roots = Vec::new();
    for i in 0..10 {
        let r = outer.path().join(format!("root_{i}"));
        fs::create_dir_all(&r).expect("mkdir root_i");
        fs::write(r.join("f.rs"), format!("pub fn r_{i}() {{}}\n")).expect("write f.rs");
        let canon = fs::canonicalize(&r).expect("canon");
        let _ = multi_cache.read_file_under_root(&canon, &canon.join("f.rs"));
        assert!(multi_cache.stats().watched_roots <= WorkspaceCache::MAX_ROOT_WATCHERS);
        ten_roots.push(canon);
    }
    assert_eq!(
        multi_cache.stats().watched_roots,
        WorkspaceCache::MAX_ROOT_WATCHERS
    );
    assert!(
        multi_cache
            .read_file_under_root(&ten_roots[0], &ten_roots[0].join("f.rs"))
            .expect("ok")
            .is_some()
    );
    drop(multi_cache);

    // 5. Repeated `Hand` create/warm/drop cycle inside `#[tokio::test]` verifying clean thread join.
    for round in 0..6 {
        let st_r = tempfile::tempdir().expect("st_r");
        let h_r = Hand::open(HandFixture::build_config(&ws, st_r.path())).expect("open Hand");
        let p_r = PrincipalSpec::custom("loop", &["*"]).build(&ws);
        fs::write(
            ws.join("nested/replaced.rs"),
            format!("pub fn round_{round}() {{}}\n"),
        )
        .expect("write round");
        let res = exec_ok_hand(
            &h_r,
            &p_r,
            "Grep",
            json!({ "pattern": format!("round_{round}") }),
        )
        .await;
        assert_eq!(match_paths(&res), vec!["nested/replaced.rs".to_owned()]);
        drop(h_r);
    }
}
