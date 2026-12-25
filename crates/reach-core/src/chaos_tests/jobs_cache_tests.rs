//! Deterministic chaos and property-based tests for State Machine 5:
//! `SnapshotCache` concurrency/eviction invariants and durable `Jobs` ledger invariants.

use super::prng_tests::Rng;
use crate::{
    changes::Receipt,
    error::Code,
    files::{CachedSnapshot, SnapshotCache},
    jobs::{Completion, Jobs, Limits, Phase, State, Task, TaskOutput},
    operation::Kind,
    types::Durability,
    util::hash,
};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

const SNAPSHOT_MAX_ENTRIES: usize = 64;
const SNAPSHOT_MAX_LATEST_PER_OWNER: usize = 512;
const DEFAULT_GLOBAL_ACTIVE_CAP: usize = 32;
const DEFAULT_PER_OWNER_ACTIVE_CAP: usize = 8;

fn file_completion() -> Completion {
    Completion::Completed {
        result: TaskOutput::Files(Receipt {
            preview: false,
            success: true,
            crash_atomic: false,
            files: Vec::new(),
            error: None,
            not_found: false,
            cwd: None,
        }),
    }
}

fn failed_completion() -> Completion {
    Completion::Failed {
        error: crate::error::Failure::new(
            Code::ExecutionFailed,
            "simulated chaos failure",
            "Inspect logs before retrying.",
        ),
        result: None,
    }
}

fn cancelled_completion(not_started: bool) -> Completion {
    Completion::Cancelled {
        result: None,
        not_started,
    }
}

fn make_snapshot_bytes(
    seed: u64,
    owner: &str,
    path_idx: usize,
    version: usize,
) -> (Vec<u8>, String) {
    let body = format!("seed={seed:x};owner={owner};path={path_idx};ver={version}\n").into_bytes();
    let sha = hash(&body);
    (body, sha)
}

#[test]
fn snapshot_cache_latest_survives_full_bytes_lru_eviction() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let seeds = [
        0x1111_2222_3333_4444u64,
        0x5555_6666_7777_8888,
        0x9999_aaaa_bbbb_cccc,
    ];

    for &seed in &seeds {
        let mut rng = Rng::new(seed);
        let cache = SnapshotCache::default();
        let owner_a = "principal_a";
        let owner_b = "principal_b";

        let protected_count = 12usize;
        let mut protected: Vec<(PathBuf, String, Vec<u8>)> = Vec::with_capacity(protected_count);
        for iter in 0..protected_count {
            let path = dir.path().join(format!("protected_{seed:x}_{iter}.rs"));
            let (bytes, sha) = make_snapshot_bytes(seed, owner_a, iter, 0);
            if rng.gen_bool(1, 2) {
                cache.record_written_canonical(owner_a, &path, &sha, bytes.clone());
            } else {
                cache.insert_canonical(owner_a, &path, &sha, bytes.clone());
            }
            protected.push((path, sha, bytes));
        }

        // Flood well past the 64-slot full-bytes LRU to force eviction of `protected`.
        let flood_count = SNAPSHOT_MAX_ENTRIES + 48;
        for iter in 0..flood_count {
            let path = dir.path().join(format!("flood_{seed:x}_{iter}.rs"));
            let (bytes, sha) = make_snapshot_bytes(seed, owner_a, protected_count + iter, 1);
            cache.insert_canonical(owner_a, &path, &sha, bytes);
        }

        for (iter, (path, expected_sha, _bytes)) in protected.iter().enumerate() {
            assert!(
                cache
                    .get_prefix_canonical(owner_a, path, &expected_sha[..16])
                    .is_none(),
                "seed={seed:#x} iter={iter}: full bytes should have been evicted from {SNAPSHOT_MAX_ENTRIES}-slot LRU"
            );
            assert_eq!(
                cache.latest_sha256_canonical(owner_a, path).as_deref(),
                Some(expected_sha.as_str()),
                "seed={seed:#x} iter={iter}: latest OCC SHA must survive full-bytes LRU eviction"
            );
            // Cross-principal isolation.
            assert!(
                cache.latest_sha256_canonical(owner_b, path).is_none(),
                "seed={seed:#x} iter={iter}: owner_b must never see owner_a's latest SHA"
            );
            assert!(
                cache
                    .get_prefix_canonical(owner_b, path, &expected_sha[..16])
                    .is_none(),
                "seed={seed:#x} iter={iter}: owner_b must never read owner_a's snapshot bytes"
            );
        }

        // Short/invalid prefixes must fail closed.
        assert!(
            !SnapshotCache::is_valid_prefix("abc123"),
            "seed={seed:#x} iter=0: short prefix must be rejected"
        );
        assert!(
            !SnapshotCache::is_valid_prefix("zzzzzzzz"),
            "seed={seed:#x} iter=0: non-hex prefix must be rejected"
        );
    }
}

#[test]
fn snapshot_cache_latest_per_owner_cap_and_isolation_property() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let dir_canon = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let seed = 0x2026_1220_0005_0001u64;
    let mut rng = Rng::new(seed);
    let cache = SnapshotCache::default();
    let owner_a = "owner_alpha";
    let owner_b = "owner_beta";

    // Seed owner_b with a small baseline that must remain untouched by owner_a's flood.
    let mut owner_b_entries = Vec::new();
    for iter in 0..16usize {
        let path = dir_canon.join(format!("beta_{iter}.txt"));
        let (_, sha) = make_snapshot_bytes(seed, owner_b, iter, 0);
        cache.record_read_sha256_canonical(owner_b, &path, &sha);
        owner_b_entries.push((path, sha));
    }

    // Seed a few active full-bytes entries for owner_a.
    let active_count = 8usize;
    let mut active_paths = Vec::new();
    for iter in 0..active_count {
        let path = dir_canon.join(format!("active_a_{iter}.txt"));
        let (bytes, sha) = make_snapshot_bytes(seed, owner_a, iter, 0);
        cache.insert_canonical(owner_a, &path, &sha, bytes);
        active_paths.push((path, sha));
    }

    // Insert > 512 distinct OCC-only paths for owner_a.
    let total_alpha = SNAPSHOT_MAX_LATEST_PER_OWNER + 128;
    let mut all_alpha = active_paths.clone();
    for iter in active_count..total_alpha {
        let path = dir_canon.join(format!("alpha_occ_{iter}.txt"));
        let (_, sha) = make_snapshot_bytes(seed, owner_a, iter, 0);
        if rng.gen_bool(1, 2) {
            cache.record_read_sha256_canonical(owner_a, &path, &sha);
        } else {
            cache.record_written_sha256(owner_a, &path, &sha);
        }
        all_alpha.push((path, sha));
    }

    let mut surviving_alpha = 0usize;
    for (iter, (path, sha)) in all_alpha.iter().enumerate() {
        if let Some(got) = cache.latest_sha256_canonical(owner_a, path) {
            assert_eq!(
                &got, sha,
                "seed={seed:#x} iter={iter}: latest SHA mismatch for owner_a"
            );
            surviving_alpha += 1;
        }
    }
    assert!(
        surviving_alpha <= SNAPSHOT_MAX_LATEST_PER_OWNER,
        "seed={seed:#x} iter={total_alpha}: owner_a latest count {surviving_alpha} exceeded cap {SNAPSHOT_MAX_LATEST_PER_OWNER}"
    );
    assert_eq!(
        surviving_alpha, SNAPSHOT_MAX_LATEST_PER_OWNER,
        "seed={seed:#x} iter={total_alpha}: expected exactly {SNAPSHOT_MAX_LATEST_PER_OWNER} surviving latest entries, got {surviving_alpha}"
    );

    // Active full-bytes entries should survive gentle eviction of inactive OCC entries.
    for (iter, (path, sha)) in active_paths.iter().enumerate() {
        assert_eq!(
            cache.latest_sha256_canonical(owner_a, path).as_deref(),
            Some(sha.as_str()),
            "seed={seed:#x} iter={iter}: active full-bytes entry should survive gentle latest eviction"
        );
    }

    // Owner B's entries must remain completely intact.
    for (iter, (path, sha)) in owner_b_entries.iter().enumerate() {
        assert_eq!(
            cache.latest_sha256_canonical(owner_b, path).as_deref(),
            Some(sha.as_str()),
            "seed={seed:#x} iter={iter}: owner_b entry was disturbed by owner_a eviction"
        );
    }

    // Invalidating owner_a's path must not affect owner_b's latest SHA for the same path.
    let shared_path = dir_canon.join("shared_occ.txt");
    let sha_a = hash(b"owner_a_content");
    let sha_b = hash(b"owner_b_content");
    cache.record_read_sha256_canonical(owner_a, &shared_path, &sha_a);
    cache.record_read_sha256_canonical(owner_b, &shared_path, &sha_b);
    cache.invalidate_owner_path(owner_a, &shared_path);
    assert!(
        cache
            .latest_sha256_canonical(owner_a, &shared_path)
            .is_none(),
        "seed={seed:#x} iter=0: owner_a latest should be cleared after invalidate_owner_path"
    );
    assert_eq!(
        cache
            .latest_sha256_canonical(owner_b, &shared_path)
            .as_deref(),
        Some(sha_b.as_str()),
        "seed={seed:#x} iter=0: owner_b latest must survive owner_a invalidation"
    );
}

#[test]
fn snapshot_cache_concurrent_interleavings_preserve_monotonicity_and_caps() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let dir_canon = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let base_seed = 0xcafe_babe_0005_0002u64;
    let cache = Arc::new(SnapshotCache::default());
    let owners = ["alice", "bob", "carol"];
    let path_count = 96usize;
    let paths: Arc<Vec<PathBuf>> = Arc::new(
        (0..path_count)
            .map(|i| dir_canon.join(format!("conc_{i}.rs")))
            .collect(),
    );

    // Track valid SHAs per (owner, path_idx) so readers can prove zero corruption or cross-owner leaks.
    let known_shas: Arc<Vec<Vec<Mutex<HashSet<String>>>>> = Arc::new(
        (0..owners.len())
            .map(|_| {
                (0..path_count)
                    .map(|_| Mutex::new(HashSet::new()))
                    .collect()
            })
            .collect(),
    );

    // Dedicated monotonic single-writer path per owner.
    let mono_owner = "monotonic_writer";
    let mono_path = Arc::new(dir_canon.join("monotonic.txt"));
    let mono_shas: Arc<Vec<String>> = Arc::new(
        (0..200usize)
            .map(|v| hash(format!("mono_v={v}").as_bytes()))
            .collect(),
    );
    let mono_index: Arc<HashMap<String, usize>> = Arc::new(
        mono_shas
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i))
            .collect(),
    );

    let thread_count = 6usize;
    let ops_per_thread = 300usize;
    let barrier = Arc::new(Barrier::new(thread_count + 1));

    std::thread::scope(|scope| {
        // 1 monotonic writer thread + 5 chaos worker threads + 1 monotonic reader thread.
        let writer_cache = Arc::clone(&cache);
        let writer_path = Arc::clone(&mono_path);
        let writer_shas = Arc::clone(&mono_shas);
        let writer_barrier = Arc::clone(&barrier);
        scope.spawn(move || {
            writer_barrier.wait();
            for (ver, sha) in writer_shas.iter().enumerate() {
                let bytes = format!("mono_v={ver}").into_bytes();
                let snap = Arc::new(
                    CachedSnapshot::from_utf8_bytes(bytes, Some(sha.clone()), None)
                        .expect("utf8 snapshot"),
                );
                writer_cache.insert_snapshot_canonical(mono_owner, &writer_path, snap);
            }
        });

        let reader_cache = Arc::clone(&cache);
        let reader_path = Arc::clone(&mono_path);
        let reader_index = Arc::clone(&mono_index);
        let reader_barrier = Arc::clone(&barrier);
        let reader_seed = base_seed ^ 0xdead_beef;
        scope.spawn(move || {
            reader_barrier.wait();
            let mut last_seen: Option<usize> = None;
            for iter in 0..800usize {
                if let Some(sha) = reader_cache.latest_sha256_canonical(mono_owner, &reader_path) {
                    let ver = *reader_index.get(&sha).unwrap_or_else(|| {
                        panic!(
                            "seed={reader_seed:#x} iter={iter}: unknown SHA observed on monotonic path: {sha}"
                        )
                    });
                    if let Some(prev) = last_seen {
                        assert!(
                            ver >= prev,
                            "seed={reader_seed:#x} iter={iter}: monotonic regression {prev} -> {ver}"
                        );
                    }
                    last_seen = Some(ver);
                }
            }
        });

        for tid in 0..(thread_count - 1) {
            let t_cache = Arc::clone(&cache);
            let t_paths = Arc::clone(&paths);
            let t_known = Arc::clone(&known_shas);
            let t_barrier = Arc::clone(&barrier);
            let t_seed = base_seed.wrapping_add((tid as u64 + 1).wrapping_mul(0x9e37_79b9));
            scope.spawn(move || {
                let mut rng = Rng::new(t_seed);
                t_barrier.wait();
                for iter in 0..ops_per_thread {
                    let owner_idx = rng.next_usize(owners.len());
                    let owner = owners[owner_idx];
                    let path_idx = rng.next_usize(path_count);
                    let path = &t_paths[path_idx];
                    match rng.next_usize(6) {
                        0 | 1 => {
                            let (bytes, sha) =
                                make_snapshot_bytes(t_seed, owner, path_idx, iter);
                            t_known[owner_idx][path_idx]
                                .lock()
                                .expect("known_shas lock")
                                .insert(sha.clone());
                            if rng.gen_bool(1, 2) {
                                t_cache.insert_canonical(owner, path, &sha, bytes);
                            } else {
                                t_cache.record_written_canonical(owner, path, &sha, bytes);
                            }
                        }
                        2 => {
                            let (_, sha) = make_snapshot_bytes(t_seed, owner, path_idx, iter);
                            t_known[owner_idx][path_idx]
                                .lock()
                                .expect("known_shas lock")
                                .insert(sha.clone());
                            t_cache.record_read_sha256_canonical(owner, path, &sha);
                        }
                        3 => {
                            if let Some(got) = t_cache.latest_sha256_canonical(owner, path) {
                                let valid = t_known[owner_idx][path_idx]
                                    .lock()
                                    .expect("known_shas lock")
                                    .contains(&got);
                                assert!(
                                    valid,
                                    "seed={t_seed:#x} iter={iter}: corrupted or leaked latest SHA for owner={owner} path={path_idx}: {got}"
                                );
                            }
                        }
                        4 => {
                            let maybe_prefix = t_known[owner_idx][path_idx]
                                .lock()
                                .expect("known_shas lock")
                                .iter()
                                .next()
                                .map(|s| s[..16].to_owned());
                            if let Some(prefix) = maybe_prefix
                                && let Some((full_sha, bytes)) =
                                    t_cache.get_prefix_canonical(owner, path, &prefix)
                            {
                                assert!(
                                    full_sha.starts_with(&prefix),
                                    "seed={t_seed:#x} iter={iter}: returned SHA {full_sha} does not match prefix {prefix}"
                                );
                                assert_eq!(
                                    hash(&bytes),
                                    full_sha,
                                    "seed={t_seed:#x} iter={iter}: cached bytes hash mismatch for owner={owner} path={path_idx}"
                                );
                            }
                        }
                        _ => {
                            if rng.gen_bool(1, 2) {
                                t_cache.invalidate_owner_path(owner, path);
                            } else {
                                t_cache.invalidate_fresh(owner, path);
                            }
                        }
                    }
                }
            });
        }
    });

    // Post-race cap assertions across all owners and probed entries.
    let mut total_full_entries = 0usize;
    for (owner_idx, owner) in owners.iter().enumerate() {
        let mut owner_latest = 0usize;
        for (path_idx, path) in paths.iter().enumerate() {
            if cache.latest_sha256_canonical(owner, path).is_some() {
                owner_latest += 1;
            }
            let shas: Vec<String> = known_shas[owner_idx][path_idx]
                .lock()
                .expect("known_shas lock")
                .iter()
                .cloned()
                .collect();
            for sha in shas {
                if cache
                    .get_prefix_canonical(owner, path, &sha[..16])
                    .is_some()
                {
                    total_full_entries += 1;
                }
            }
        }
        assert!(
            owner_latest <= SNAPSHOT_MAX_LATEST_PER_OWNER,
            "seed={base_seed:#x} iter={owner_idx}: owner={owner} exceeded latest cap ({owner_latest} > {SNAPSHOT_MAX_LATEST_PER_OWNER})"
        );
    }
    assert!(
        total_full_entries <= SNAPSHOT_MAX_ENTRIES,
        "seed={base_seed:#x} iter=0: full-bytes entries {total_full_entries} exceeded cap {SNAPSHOT_MAX_ENTRIES}"
    );
}

#[test]
fn jobs_idempotent_replay_and_cross_principal_isolation() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let jobs = Jobs::open(dir.path()).expect("jobs open failed");
    let seed = 0xfeed_face_0005_0003u64;
    let mut rng = Rng::new(seed);
    let owners = ["alice", "bob", "carol", "dave"];
    let tools = [Kind::Write, Kind::Edit, Kind::Shell];

    let iterations = 100usize;
    for iter in 0..iterations {
        let owner_idx = rng.next_usize(owners.len());
        let owner = owners[owner_idx];
        let other_owner = owners[(owner_idx + 1 + rng.next_usize(owners.len() - 1)) % owners.len()];
        let tool = *rng.choose(&tools);
        let op_id = rng.next_uuid();
        let args_a = ("op", iter, rng.next_u32());
        let args_b = ("op", iter, args_a.2.wrapping_add(1));

        let (task, created) = jobs
            .start_owned(owner, tool, dir.path(), &args_a, Some(op_id))
            .unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter}: initial start_owned failed: {e}")
            });
        assert!(
            created,
            "seed={seed:#x} iter={iter}: fresh operation_id must report created=true"
        );

        // Matching idempotent replay returns existing task with created=false.
        let (replayed, replay_created) = jobs
            .start_owned(owner, tool, dir.path(), &args_a, Some(op_id))
            .unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter}: idempotent replay failed: {e}")
            });
        assert!(
            !replay_created,
            "seed={seed:#x} iter={iter}: idempotent replay must report created=false"
        );
        let replayed_id = replayed.record.lock().expect("record lock").task_id;
        let task_id = task.record.lock().expect("record lock").task_id;
        assert_eq!(
            replayed_id, task_id,
            "seed={seed:#x} iter={iter}: replay returned different task_id"
        );

        // Conflicting fingerprint under same owner fails closed with Conflict.
        let conflict_err = jobs
            .start_owned(owner, tool, dir.path(), &args_b, Some(op_id))
            .err()
            .unwrap_or_else(|| {
                panic!("seed={seed:#x} iter={iter}: conflicting fingerprint must fail closed")
            });
        assert_eq!(
            conflict_err.code,
            Code::Conflict,
            "seed={seed:#x} iter={iter}: expected Conflict for mismatched fingerprint"
        );

        // Cross-principal replay with identical operation_id and args fails closed with NotFound.
        let iso_err = jobs
            .start_owned(other_owner, tool, dir.path(), &args_a, Some(op_id))
            .err()
            .unwrap_or_else(|| {
                panic!("seed={seed:#x} iter={iter}: cross-principal operation_id must fail closed")
            });
        assert_eq!(
            iso_err.code,
            Code::NotFound,
            "seed={seed:#x} iter={iter}: expected NotFound for cross-principal collision"
        );
        assert_eq!(
            jobs.get_owned(other_owner, op_id).err().map(|e| e.code),
            Some(Code::NotFound),
            "seed={seed:#x} iter={iter}: other_owner must not get_owned owner's task"
        );
        assert_eq!(
            jobs.owned_tool(other_owner, op_id),
            None,
            "seed={seed:#x} iter={iter}: other_owner must not observe owned_tool"
        );
        assert_eq!(
            jobs.owned_tool(owner, op_id),
            Some(tool),
            "seed={seed:#x} iter={iter}: owner must observe its own tool"
        );

        jobs.finish(&task, file_completion());
    }
    assert_eq!(
        jobs.active_count(),
        0,
        "seed={seed:#x} iter={iterations}: active_count should return to 0"
    );
}

#[test]
fn jobs_per_owner_and_global_concurrency_caps_under_burst() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let seed = 0xaaaa_5555_0005_0004u64;
    let defaults = Limits::default();
    assert_eq!(
        defaults.active, DEFAULT_GLOBAL_ACTIVE_CAP,
        "seed={seed:#x} iter=0: unexpected default global active cap"
    );
    assert_eq!(
        defaults.per_owner, DEFAULT_PER_OWNER_ACTIVE_CAP,
        "seed={seed:#x} iter=0: unexpected default per-owner active cap"
    );

    let jobs = Arc::new(Jobs::open(dir.path()).expect("jobs open failed"));

    // Phase 1: Exact cap verification under a 5-owner simultaneous burst (5 * 10 = 50 attempts).
    // At most 8 succeed per owner and at most 32 succeed globally.
    let owners = ["p0", "p1", "p2", "p3", "p4"];
    let barrier = Arc::new(Barrier::new(owners.len()));
    let accepted_tasks: Arc<Mutex<Vec<Arc<Task>>>> = Arc::new(Mutex::new(Vec::new()));
    let global_accepted = Arc::new(AtomicUsize::new(0));
    let global_rejected = Arc::new(AtomicUsize::new(0));

    std::thread::scope(|scope| {
        for (oi, &owner) in owners.iter().enumerate() {
            let t_jobs = Arc::clone(&jobs);
            let t_barrier = Arc::clone(&barrier);
            let t_tasks = Arc::clone(&accepted_tasks);
            let t_acc = Arc::clone(&global_accepted);
            let t_rej = Arc::clone(&global_rejected);
            let cwd = dir.path().to_path_buf();
            scope.spawn(move || {
                let mut local_ok = 0usize;
                t_barrier.wait();
                for iter in 0..10usize {
                    match t_jobs.start_owned(owner, Kind::Shell, &cwd, &(oi, iter), None) {
                        Ok((task, created)) => {
                            assert!(
                                created,
                                "seed={seed:#x} iter={iter}: ephemeral burst task must be new"
                            );
                            local_ok += 1;
                            assert!(
                                local_ok <= DEFAULT_PER_OWNER_ACTIVE_CAP,
                                "seed={seed:#x} iter={iter}: owner {owner} exceeded per-owner cap ({local_ok} > {DEFAULT_PER_OWNER_ACTIVE_CAP})"
                            );
                            let active = t_jobs.active_count();
                            assert!(
                                active <= DEFAULT_GLOBAL_ACTIVE_CAP,
                                "seed={seed:#x} iter={iter}: global active_count {active} exceeded cap {DEFAULT_GLOBAL_ACTIVE_CAP}"
                            );
                            t_tasks.lock().expect("accepted_tasks lock").push(task);
                            t_acc.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(err) => {
                            assert_eq!(
                                err.code,
                                Code::CapacityExceeded,
                                "seed={seed:#x} iter={iter}: burst rejection must return CapacityExceeded"
                            );
                            t_rej.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    assert_eq!(
        global_accepted.load(Ordering::Acquire),
        DEFAULT_GLOBAL_ACTIVE_CAP,
        "seed={seed:#x} iter=0: expected exactly {DEFAULT_GLOBAL_ACTIVE_CAP} globally accepted tasks"
    );
    assert_eq!(
        global_rejected.load(Ordering::Acquire),
        50 - DEFAULT_GLOBAL_ACTIVE_CAP,
        "seed={seed:#x} iter=0: unexpected rejection count"
    );
    assert_eq!(
        jobs.active_count(),
        DEFAULT_GLOBAL_ACTIVE_CAP,
        "seed={seed:#x} iter=0: active_count must equal global cap while all accepted tasks are live"
    );

    // Release all accepted tasks.
    for task in accepted_tasks
        .lock()
        .expect("accepted_tasks lock")
        .drain(..)
    {
        jobs.finish(&task, file_completion());
    }
    assert_eq!(
        jobs.active_count(),
        0,
        "seed={seed:#x} iter=0: active_count must drop to 0 after finishing burst tasks"
    );

    // Phase 2: Randomized interleaved submit/finish churn across 6 threads.
    let churn_threads = 6usize;
    let churn_barrier = Arc::new(Barrier::new(churn_threads));
    std::thread::scope(|scope| {
        for tid in 0..churn_threads {
            let t_jobs = Arc::clone(&jobs);
            let t_barrier = Arc::clone(&churn_barrier);
            let cwd = dir.path().to_path_buf();
            let t_seed = seed.wrapping_add((tid as u64 + 1).wrapping_mul(0x517c_c1b7));
            let owner = owners[tid % owners.len()];
            scope.spawn(move || {
                let mut rng = Rng::new(t_seed);
                let mut live: Vec<Arc<Task>> = Vec::new();
                t_barrier.wait();
                for iter in 0..80usize {
                    if live.is_empty() || rng.gen_bool(3, 5) {
                        match t_jobs.start_owned(owner, Kind::Write, &cwd, &(tid, iter), None) {
                            Ok((task, _)) => live.push(task),
                            Err(err) => assert_eq!(
                                err.code,
                                Code::CapacityExceeded,
                                "seed={t_seed:#x} iter={iter}: expected CapacityExceeded under churn"
                            ),
                        }
                    } else {
                        let idx = rng.next_usize(live.len());
                        let task = live.swap_remove(idx);
                        t_jobs.finish(&task, file_completion());
                    }
                    let active = t_jobs.active_count();
                    assert!(
                        active <= DEFAULT_GLOBAL_ACTIVE_CAP,
                        "seed={t_seed:#x} iter={iter}: global active_count {active} exceeded cap {DEFAULT_GLOBAL_ACTIVE_CAP}"
                    );
                }
                for task in live {
                    t_jobs.finish(&task, file_completion());
                }
            });
        }
    });
    assert_eq!(
        jobs.active_count(),
        0,
        "seed={seed:#x} iter=0: active_count must be 0 after churn phase"
    );
}

#[test]
fn jobs_cancellation_races_never_panic_or_corrupt_state() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let seed = 0x1357_2468_0005_0005u64;
    let jobs = Arc::new(Jobs::open(dir.path()).expect("jobs open failed"));
    let mut rng = Rng::new(seed);

    let task_count = 24usize;
    let owners = ["alice", "bob", "carol", "dave"];
    let mut tasks = Vec::with_capacity(task_count);
    for iter in 0..task_count {
        let tool = if rng.gen_bool(1, 2) {
            Kind::Shell
        } else {
            Kind::Write
        };
        let owner = owners[iter % owners.len()];
        let (task, created) = jobs
            .start_owned(owner, tool, dir.path(), &("cancel_race", iter), None)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: start_owned failed: {e}"));
        assert!(created, "seed={seed:#x} iter={iter}: expected new task");
        tasks.push(task);
    }

    let tasks = Arc::new(tasks);
    let racers = 4usize;
    let barrier = Arc::new(Barrier::new(racers));
    std::thread::scope(|scope| {
        for tid in 0..racers {
            let t_jobs = Arc::clone(&jobs);
            let t_tasks = Arc::clone(&tasks);
            let t_barrier = Arc::clone(&barrier);
            let t_seed = seed.wrapping_add((tid as u64 + 1).wrapping_mul(0x27d4_eb2f));
            scope.spawn(move || {
                let mut local_rng = Rng::new(t_seed);
                t_barrier.wait();
                for iter in 0..120usize {
                    let task = &t_tasks[local_rng.next_usize(t_tasks.len())];
                    match local_rng.next_usize(4) {
                        0 => {
                            let res = t_jobs.cancel(task);
                            if let Err(err) = res {
                                assert_eq!(
                                    err.code,
                                    Code::InvalidState,
                                    "seed={t_seed:#x} iter={iter}: cancel error must be InvalidState"
                                );
                            }
                        }
                        1 => {
                            let _ = t_jobs.running(task);
                        }
                        2 => {
                            let completion = match local_rng.next_usize(4) {
                                0 => cancelled_completion(true),
                                1 => cancelled_completion(false),
                                2 => failed_completion(),
                                _ => file_completion(),
                            };
                            t_jobs.finish(task, completion);
                        }
                        _ => {
                            let r = task.record.lock().expect("record lock");
                            let status = r.phase.status();
                            assert!(
                                !matches!(
                                    status,
                                    State::Unknown | State::Expired | State::Interrupted
                                ),
                                "seed={t_seed:#x} iter={iter}: impossible in-memory race state {status:?}"
                            );
                        }
                    }
                }
            });
        }
    });

    // Finish any still-active tasks and verify clean terminal state.
    for (iter, task) in tasks.iter().enumerate() {
        let is_term = task.record.lock().expect("record lock").phase.is_terminal();
        if !is_term {
            jobs.finish(task, cancelled_completion(false));
        }
        assert!(
            task.record.lock().expect("record lock").phase.is_terminal(),
            "seed={seed:#x} iter={iter}: task failed to reach terminal phase"
        );
    }
    assert_eq!(
        jobs.active_count(),
        0,
        "seed={seed:#x} iter=0: active_count must be 0 after cancellation races"
    );
}

#[tokio::test]
async fn jobs_startup_recovery_marks_unfinished_interrupted_preserves_terminal() {
    let dir = tempfile::tempdir().expect("tempdir creation failed");
    let seed = 0x2468_ace0_0005_0006u64;
    let mut rng = Rng::new(seed);
    let jobs =
        Jobs::open_with_durability(dir.path(), Durability::Balanced).expect("jobs open failed");

    let owners = ["alice", "bob", "carol"];
    let mut expected: Vec<(Uuid, String, Kind, State, bool)> = Vec::new();
    let mut unfinished_by_owner: HashMap<&str, usize> = HashMap::new();

    // Persist 28 records while keeping unfinished count per owner strictly below per_owner=8
    // (leaving headroom for the torn-tail record added for "alice").
    let total = 28usize;
    for iter in 0..total {
        let owner = owners[iter % owners.len()];
        let tool = match rng.next_usize(3) {
            0 => Kind::Write,
            1 => Kind::Edit,
            _ => Kind::Shell,
        };
        let op_id = rng.next_uuid();
        let (task, created) = jobs
            .start_owned(owner, tool, dir.path(), &("recover", iter), Some(op_id))
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: start_owned failed: {e}"));
        assert!(created, "seed={seed:#x} iter={iter}: expected new task");

        let owner_unfinished = *unfinished_by_owner.get(owner).unwrap_or(&0);
        let roll = if owner_unfinished >= DEFAULT_PER_OWNER_ACTIVE_CAP - 2 {
            2 + rng.next_usize(3)
        } else {
            rng.next_usize(5)
        };
        let target_state = match roll {
            0 => {
                // Queued (unfinished)
                *unfinished_by_owner.entry(owner).or_insert(0) += 1;
                State::Queued
            }
            1 => {
                // Running (unfinished)
                let started = jobs
                    .running(&task)
                    .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: running failed: {e}"));
                assert!(
                    started,
                    "seed={seed:#x} iter={iter}: task should transition to Running"
                );
                *unfinished_by_owner.entry(owner).or_insert(0) += 1;
                State::Running
            }
            2 => {
                jobs.running(&task).expect("running failed");
                jobs.finish(&task, file_completion());
                State::Completed
            }
            3 => {
                jobs.finish(&task, failed_completion());
                State::Failed
            }
            _ => {
                let not_started = rng.gen_bool(1, 2);
                jobs.finish(&task, cancelled_completion(not_started));
                State::Cancelled
            }
        };
        let is_unfinished = matches!(target_state, State::Queued | State::Running);
        expected.push((op_id, owner.to_owned(), tool, target_state, is_unfinished));
    }

    // Plant a torn-tail NDJSON record for one extra unfinished Running task.
    let torn_id = rng.next_uuid();
    let (torn_task, _) = jobs
        .start_owned(
            "alice",
            Kind::Write,
            dir.path(),
            &("torn", 99),
            Some(torn_id),
        )
        .expect("start_owned for torn task failed");
    jobs.running(&torn_task).expect("running torn task failed");
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir.path().join("tasks").join(format!("{torn_id}.json")))
            .expect("open torn task record failed");
        f.write_all(b"{\"phase\":{\"status\":\"completed\" TRUNCATED")
            .expect("append torn tail failed");
    }
    expected.push((
        torn_id,
        "alice".to_owned(),
        Kind::Write,
        State::Running,
        true,
    ));

    // Also verify a raw persisted Queued JSON record written directly to disk recovers cleanly.
    // Note: OperationKind serializes as PascalCase ("Write").
    let raw_queued_id = rng.next_uuid();
    let raw_path = dir
        .path()
        .join("tasks")
        .join(format!("{raw_queued_id}.json"));
    let raw_record = serde_json::json!({
        "version": 3,
        "owner": "carol",
        "task_id": raw_queued_id,
        "tool": "Write",
        "cwd": dir.path(),
        "status": "queued",
        "submitted_ms": 1_700_000_000_000u64,
        "finished_ms": null,
        "fingerprint": hash(b"raw_queued"),
        "caller_id": true
    });
    fs::write(&raw_path, format!("{raw_record}\n")).expect("write raw queued record failed");

    drop(jobs);

    let recovered =
        Jobs::open_with_durability(dir.path(), Durability::Balanced).expect("jobs recovery failed");
    assert_eq!(
        recovered.active_count(),
        0,
        "seed={seed:#x} iter=0: active_count must be 0 immediately after recovery"
    );

    for (iter, (id, owner, tool, orig_state, is_unfinished)) in expected.iter().enumerate() {
        let task = recovered.get_owned(owner, *id).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: recovered get_owned failed: {e}")
        });
        let report = recovered.report(&task, 0).await;
        assert_eq!(
            report.tool, *tool,
            "seed={seed:#x} iter={iter}: recovered tool mismatch"
        );
        if *is_unfinished {
            assert!(
                matches!(report.phase, Phase::Interrupted { .. }),
                "seed={seed:#x} iter={iter}: unfinished {orig_state:?} task must recover as Interrupted, got {:?}",
                report.phase
            );
            assert!(
                report.finished_ms.is_some(),
                "seed={seed:#x} iter={iter}: recovered Interrupted task must have finished_ms set"
            );
        } else {
            assert_eq!(
                report.phase.status(),
                *orig_state,
                "seed={seed:#x} iter={iter}: terminal task state changed across recovery"
            );
        }
    }

    let raw_task = recovered
        .get_owned("carol", raw_queued_id)
        .expect("raw queued task missing after recovery");
    let raw_report = recovered.report(&raw_task, 0).await;
    assert!(
        matches!(raw_report.phase, Phase::Interrupted { .. }),
        "seed={seed:#x} iter=0: raw Queued record must recover as Interrupted, got {:?}",
        raw_report.phase
    );
}
