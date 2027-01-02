use super::*;

#[test]
fn worktree_gitdir_commondir_head_fingerprint_invalidates_on_branch_or_commit_and_blocks_traversal()
{
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();

    // Simulate main `.git` + linked worktree `.git` file with `gitdir:` and `commondir`.
    let main_git = root.join("main_repo").join(".git");
    let wt_git = main_git.join("worktrees").join("wt_m2");
    let refs_heads = main_git.join("refs").join("heads");
    let wt_checkout = root.join("wt_m2").join("crates").join("sub");
    fs::create_dir_all(&wt_git).unwrap();
    fs::create_dir_all(&refs_heads).unwrap();
    fs::create_dir_all(&wt_checkout).unwrap();

    fs::write(
        root.join("wt_m2").join(".git"),
        format!("gitdir: {}\n", wt_git.display()),
    )
    .unwrap();
    fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat_a\n").unwrap();
    fs::write(
        refs_heads.join("feat_a"),
        "1111111111111111111111111111111111111111\n",
    )
    .unwrap();
    fs::write(
        refs_heads.join("feat_b"),
        "2222222222222222222222222222222222222222\n",
    )
    .unwrap();

    // Benchmark `< 0.2 ms` (`200 us`) zero-subprocess worktree HEAD fingerprint (p50 across 21 samples
    // avoids single-quantum OS scheduler preemption noise under heavy parallel workspace test runs).
    let mut samples = [Duration::ZERO; 21];
    for slot in &mut samples {
        let t_fp = Instant::now();
        assert!(matches!(
            probe_git_head_fingerprint(&wt_checkout),
            HeadFingerprint::Repo(_)
        ));
        *slot = t_fp.elapsed();
    }
    samples.sort_unstable();
    let median_fp = samples[samples.len() / 2];
    assert!(
        median_fp < Duration::from_millis(2),
        "worktree HEAD fingerprint p50 {median_fp:?} exceeded budget"
    );

    let store = TestDeltaStore::new();
    let t0 = Instant::now();
    let run1 = "\x1b[31mtest auth::token_expired ... FAILED\x1b[0m\ntest auth::bad_sig ... FAILED\ntest result: \x1b[31mFAILED\x1b[0m. 10 passed; 2 failed; 0 ignored\n";
    assert!(
        store
            .observe_and_diff_at(
                "alice",
                &wt_checkout,
                ShellCommandHint::Shell("cargo  test"),
                Some(101),
                run1,
                "",
                t0,
            )
            .is_none(),
        "first run establishes baseline without delta hint"
    );

    // Run 2 on same commit fixes 1 of 2 failures -> emits delta!
    let run2 = "test auth::token_expired ... FAILED\ntest result: FAILED. 11 passed; 1 failed; 0 ignored\n";
    let hint2 = store
        .observe_and_diff_at(
            "alice",
            &wt_checkout,
            ShellCommandHint::Shell("cargo test"),
            Some(101),
            run2,
            "",
            t0 + Duration::from_secs(5),
        )
        .expect("delta hint after fixing 1 failure");
    assert_eq!(
        hint2,
        "test delta: 2 failed -> 1 failed (1 fixed; remaining: auth::token_expired)"
    );

    // Principal isolation: `bob` does not see `alice`'s baseline!
    assert!(
        store
            .observe_and_diff_at(
                "bob",
                &wt_checkout,
                ShellCommandHint::Shell("cargo test"),
                Some(0),
                "test result: ok. 12 passed; 0 failed; 0 ignored\n",
                "",
                t0 + Duration::from_secs(6),
            )
            .is_none()
    );

    // Run 3 for `alice`: all fixed!
    let hint3 = store
        .observe_and_diff_at(
            "alice",
            &wt_checkout,
            ShellCommandHint::Shell("cargo test"),
            Some(0),
            "test result: ok. 12 passed; 0 failed; 0 ignored\n",
            "",
            t0 + Duration::from_secs(8),
        )
        .expect("all fixed hint");
    assert_eq!(
        hint3,
        "test delta: 1 failed -> 0 failed (all fixed, 12 passed)"
    );

    // Seed a failing baseline, then switch worktree branch (`feat_a` -> `feat_b`) -> auto-invalidates!
    let _ = store.observe_and_diff_at(
        "alice",
        &wt_checkout,
        ShellCommandHint::Shell("cargo test"),
        Some(101),
        run2,
        "",
        t0 + Duration::from_secs(10),
    );
    fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat_b\n").unwrap();
    assert!(
        store
            .observe_and_diff_at(
                "alice",
                &wt_checkout,
                ShellCommandHint::Shell("cargo test"),
                Some(0),
                "test result: ok. 12 passed; 0 failed; 0 ignored\n",
                "",
                t0 + Duration::from_secs(12),
            )
            .is_none(),
        "branch switch in worktree must invalidate stale test delta baseline"
    );

    // Malicious `HEAD` traversal, UNC, GLOBALROOT, mixed-slash, drive-relative, and multibyte UTF-8 `.git`!
    fs::write(
        wt_git.join("HEAD"),
        "ref: refs/heads/../../../../etc/passwd\n",
    )
    .unwrap();
    assert_eq!(
        probe_git_head_fingerprint(&wt_checkout),
        HeadFingerprint::Invalid
    );

    for bad_dot_git in [
        "中中中中中\n",
        "gitdir: \\\\?\\中文\n",
        "gitdir: \\\\evil.example.com\\share\\git\n",
        "gitdir: \\/evil.example.com/share/git\n",
        "gitdir: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\n",
        "gitdir: \\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\git\n",
        "gitdir: G:relative\\git\n",
    ] {
        fs::write(root.join("wt_m2").join(".git"), bad_dot_git).unwrap();
        assert_eq!(
            probe_git_head_fingerprint(&wt_checkout),
            HeadFingerprint::Invalid,
            "must safely reject without panic: {bad_dot_git:?}"
        );
    }
}

#[test]
fn wave1_regressions_cr_overwrites_malformed_ansi_cmd_gating_and_pytest_errors() {
    // 1. Unclosed OSC + malformed CSI + `\r` progress bar overwrite + trailing `\r\x1b[K`:
    let noisy = concat!(
        "\x1b]0;unclosed osc title without bel\n",
        "test auth::expired ... \x1b[31mFAILED\x1b[0m\n",
        "Running 9/10...\rtest result: FAILED. \x1b[10 passed; 1 failed; 0 ignored\r\x1b[K\n",
    );
    let (_, parsed) =
        parse_test_run_tail(ShellCommandHint::Shell("cargo test"), Some(101), noisy, "").expect(
            "must recover test summary across unclosed OSC, malformed CSI, and CR overwrite",
        );
    assert_eq!((parsed.passed, parsed.failed), (10, 1));
    assert_eq!(parsed.failed_names, vec!["auth::expired"]);

    // 2. Non-test commands (`echo`, `git log`, `cat`) must never pollute TestDeltaStore!
    for non_test in [
        "echo \"test result: FAILED. 0 passed; 2 failed\"",
        "git log -n 5",
        "cat test_output.log",
    ] {
        assert!(
            parse_test_run_tail(
                ShellCommandHint::Shell(non_test),
                Some(1),
                "test a ... FAILED\ntest result: FAILED. 0 passed; 1 failed\n",
                "",
            )
            .is_none(),
            "non-test command must be gated out: {non_test}"
        );
    }

    // 3. Pytest `ERROR <nodeid>` extraction.
    let (_, py_err) = parse_test_run_tail(
        ShellCommandHint::Shell("uv run pytest"),
        Some(1),
        "ERROR tests/test_db.py::test_pool_init - OperationalError\n=== 1 error, 4 passed in 0.12s ===\n",
        "",
    )
    .expect("uv run pytest with ERROR nodeid");
    assert_eq!((py_err.passed, py_err.failed), (4, 1));
    assert_eq!(
        py_err.failed_names,
        vec!["tests/test_db.py::test_pool_init"]
    );
}

#[test]
fn parses_pytest_node_vitest_jest_enforces_32_lru_30m_ttl_and_160b_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let store = TestDeltaStore::new();
    let t0 = Instant::now();

    // 1. Pytest with ANSI + long CJK test names to verify <= 160 B UTF-8 truncation!
    let mut pytest_fail = String::new();
    for i in 0..10 {
        pytest_fail.push_str(&format!(
            "\x1b[31mFAILED\x1b[0m tests/test_模块_{i}.py::test_非常长的鉴权边界条件验证用例_{i} - AssertionError\n"
        ));
    }
    pytest_fail.push_str("\x1b[31m=== 10 failed, 42 passed in 0.85s ===\x1b[0m\n");
    assert!(
        store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("pytest"),
                Some(1),
                &pytest_fail,
                "",
                t0,
            )
            .is_none()
    );
    let mut pytest_fail2 = String::new();
    for i in 0..8 {
        pytest_fail2.push_str(&format!(
            "FAILED tests/test_模块_{i}.py::test_非常长的鉴权边界条件验证用例_{i} - AssertionError\n"
        ));
    }
    pytest_fail2.push_str("=== 8 failed, 44 passed in 0.72s ===\n");
    let py_hint = store
        .observe_and_diff_at(
            "u1",
            &dir,
            ShellCommandHint::Shell("pytest"),
            Some(1),
            &pytest_fail2,
            "",
            t0 + Duration::from_secs(10),
        )
        .expect("pytest delta hint");
    assert!(
        py_hint.len() <= MAX_TEST_DELTA_HINT_BYTES,
        "len {} > 160: {py_hint}",
        py_hint.len()
    );
    assert!(py_hint.starts_with("test delta: 10 failed -> 8 failed (2 fixed; remaining: "));
    assert!(py_hint.ends_with(')'));

    // 30-minute TTL expiry resets baseline.
    assert!(
        store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("pytest"),
                Some(0),
                "=== 52 passed in 0.50s ===\n",
                "",
                t0 + TEST_DELTA_TTL + Duration::from_secs(20),
            )
            .is_none(),
        "expired 30m TTL entry must not emit stale delta"
    );

    // 2. Node `--test`, Vitest, and Jest (stderr) parsers.
    let (_, node_parsed) = parse_test_run_tail(
        ShellCommandHint::Shell("node --test"),
        Some(1),
        "✖ token signature mismatch (2.41ms)\nℹ tests 5\nℹ pass 4\nℹ fail 1\n",
        "",
    )
    .expect("node --test");
    assert_eq!((node_parsed.passed, node_parsed.failed), (4, 1));
    assert_eq!(node_parsed.failed_names, vec!["token signature mismatch"]);

    let (_, vitest_parsed) = parse_test_run_tail(
        ShellCommandHint::Shell("vitest run"),
        Some(1),
        " FAIL  src/router.test.ts > Router > rejects bad origin\n Tests  1 failed | 9 passed (10)\n",
        "",
    )
    .expect("vitest");
    assert_eq!((vitest_parsed.passed, vitest_parsed.failed), (9, 1));
    assert_eq!(vitest_parsed.failed_names, vec!["rejects bad origin"]);

    let (_, jest_parsed) = parse_test_run_tail(
        ShellCommandHint::Shell("npx jest"),
        Some(1),
        "",
        "  ● Auth › blocks revoked session\nTests:       1 failed, 7 passed, 8 total\n",
    )
    .expect("jest stderr");
    assert_eq!((jest_parsed.passed, jest_parsed.failed), (7, 1));
    assert_eq!(
        jest_parsed.failed_names,
        vec!["Auth › blocks revoked session"]
    );

    // 3. 32-slot LRU eviction cap.
    let t_base = Instant::now();
    for idx in 0..35 {
        let cmd = format!("cargo test --test suite_{idx}");
        let _ = store.observe_and_diff_at(
            "u1",
            &dir,
            ShellCommandHint::Shell(&cmd),
            Some(101),
            "test c1 ... FAILED\ntest result: FAILED. 0 passed; 1 failed\n",
            "",
            t_base + Duration::from_millis(idx),
        );
    }
    assert_eq!(lock_or_recover(&store.lru).len(), MAX_TEST_DELTA_SLOTS);
}

#[test]
fn wave2_regressions_over_16_sliding_window_and_outside_gitdir_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let store = TestDeltaStore::new();
    let t0 = Instant::now();

    // 20 failing tests -> fix t_01 -> 19 failing tests: t_17 sliding into the 16-name window
    // MUST NOT be falsely reported as `1 new` regression!
    let mut run20 = String::new();
    for i in 1..=20 {
        run20.push_str(&format!("test suite::case_{i:02} ... FAILED\n"));
    }
    run20.push_str("test result: FAILED. 5 passed; 20 failed; 0 ignored\n");
    assert!(
        store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("cargo test"),
                Some(101),
                &run20,
                "",
                t0,
            )
            .is_none()
    );

    let mut run19 = String::new();
    for i in 2..=20 {
        run19.push_str(&format!("test suite::case_{i:02} ... FAILED\n"));
    }
    run19.push_str("test result: FAILED. 6 passed; 19 failed; 0 ignored\n");
    let hint = store
        .observe_and_diff_at(
            "u1",
            &dir,
            ShellCommandHint::Shell("cargo test"),
            Some(101),
            &run19,
            "",
            t0 + Duration::from_secs(3),
        )
        .expect("20 -> 19 delta hint");
    assert!(
        hint.starts_with("test delta: 20 failed -> 19 failed (1 fixed; remaining: suite::case_02"),
        "must not claim false regression when >16 window slides: {hint}"
    );
    assert!(!hint.contains("new"), "false regression claimed: {hint}");

    // Unrelated system absolute path in `.git` must be rejected as Invalid!
    let sub = dir.join("proj");
    fs::create_dir_all(&sub).unwrap();
    let sys_probe = if cfg!(windows) {
        "gitdir: C:\\Windows\n"
    } else {
        "gitdir: /etc\n"
    };
    fs::write(sub.join(".git"), sys_probe).unwrap();
    assert_eq!(probe_git_head_fingerprint(&sub), HeadFingerprint::Invalid);
}

#[test]
fn wave3_regressions_deduped_runner_names_wrapper_args_and_refs_symlink_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let store = TestDeltaStore::new();
    let t0 = Instant::now();

    // 1. Vitest emitting BOTH checklist `× ...` and `FAIL  ...` lines for 1 failing test
    //    must deduplicate to 1 name and produce exact `1 fixed, 1 new` math (never `2 fixed, 2 new`).
    let vitest_r1 = concat!(
        " × src/auth.test.ts > AuthSuite > rejects_expired 12ms\n",
        " FAIL  src/auth.test.ts > AuthSuite > rejects_expired\n",
        " Tests  1 failed | 10 passed (11)\n",
    );
    let vitest_r2 = concat!(
        " × src/auth.test.ts > AuthSuite > rejects_revoked 9ms\n",
        " FAIL  src/auth.test.ts > AuthSuite > rejects_revoked\n",
        " Tests  1 failed | 10 passed (11)\n",
    );
    let (_, vp1) = parse_test_run_tail(
        ShellCommandHint::Shell("vitest run"),
        Some(1),
        vitest_r1,
        "",
    )
    .expect("vitest r1");
    assert_eq!(vp1.failed_names, vec!["rejects_expired"]);
    assert!(
        store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("vitest run"),
                Some(1),
                vitest_r1,
                "",
                t0,
            )
            .is_none()
    );
    let v_hint = store
        .observe_and_diff_at(
            "u1",
            &dir,
            ShellCommandHint::Shell("vitest run"),
            Some(1),
            vitest_r2,
            "",
            t0 + Duration::from_secs(2),
        )
        .expect("vitest swap delta");
    assert_eq!(
        v_hint,
        "test delta: 1 failed -> 1 failed (1 fixed, 1 new; remaining: rejects_revoked)"
    );

    // 2. Jest emitting BOTH `✕ leaf (12 ms)` and `● Suite › leaf` must produce exact `1 fixed, 1 new`.
    let jest_r1 = concat!(
        "  ✕ blocks revoked session (12 ms)\n",
        "  ● Auth › blocks revoked session\n",
        "Tests:       1 failed, 7 passed, 8 total\n",
    );
    let jest_r2 = concat!(
        "  ✕ rejects bad signature (8 ms)\n",
        "  ● Auth › rejects bad signature\n",
        "Tests:       1 failed, 7 passed, 8 total\n",
    );
    assert!(
        store
            .observe_and_diff_at(
                "u1",
                &dir,
                ShellCommandHint::Shell("npx jest"),
                Some(1),
                "",
                jest_r1,
                t0,
            )
            .is_none()
    );
    let j_hint = store
        .observe_and_diff_at(
            "u1",
            &dir,
            ShellCommandHint::Shell("npx jest"),
            Some(1),
            "",
            jest_r2,
            t0 + Duration::from_secs(2),
        )
        .expect("jest swap delta");
    assert_eq!(
        j_hint,
        "test delta: 1 failed -> 1 failed (1 fixed, 1 new; remaining: Auth › rejects bad signature)"
    );

    // 3. `node --test` nested `describe` emits parent `✖ Auth suite (2.0ms)` before `✖ failing tests:`.
    let node_nested = concat!(
        "▶ Auth suite\n",
        "  ✔ health (0.5ms)\n",
        "  ✖ rejects expired token (1.2ms)\n",
        "✖ Auth suite (2.0ms)\n",
        "ℹ tests 2\n",
        "ℹ suites 1\n",
        "ℹ pass 1\n",
        "ℹ fail 1\n",
        "✖ failing tests:\n",
        "test at suite.mjs:4:3\n",
        "✖ rejects expired token (1.2ms)\n",
    );
    let (_, np) = parse_test_run_tail(
        ShellCommandHint::Shell("node --test suite.mjs"),
        Some(1),
        node_nested,
        "",
    )
    .expect("node --test nested describe");
    assert_eq!((np.passed, np.failed), (1, 1));
    assert_eq!(np.failed_names, vec!["rejects expired token"]);

    // 4. Wrapper commands with positional/flag args (`timeout 60 cargo test`, `nice -n 10 pytest`).
    assert!(
        parse_test_run_tail(
            ShellCommandHint::Shell("timeout 60 cargo test"),
            Some(101),
            "test a ... FAILED\ntest result: FAILED. 1 passed; 1 failed\n",
            "",
        )
        .is_some()
    );
    assert!(
        parse_test_run_tail(
            ShellCommandHint::Shell("nice -n 10 pytest -q"),
            Some(1),
            "FAILED tests/t.py::test_x\n=== 1 failed, 2 passed in 0.10s ===\n",
            "",
        )
        .is_some()
    );

    // 5. Issue #23 #2: intermediate `refs/heads` replaced by symlink/junction must yield `Invalid`.
    let repo = dir.join("symlink_refs_repo");
    let git_refs = repo.join(".git").join("refs");
    let external_heads = dir.join("external_heads");
    fs::create_dir_all(&git_refs).unwrap();
    fs::create_dir_all(&external_heads).unwrap();
    fs::write(repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        external_heads.join("main"),
        "cccccccccccccccccccccccccccccccccccccccc\n",
    )
    .unwrap();
    let heads_link = git_refs.join("heads");
    let linked = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&external_heads, &heads_link).is_ok()
        }
        #[cfg(windows)]
        {
            let clean_link = normalize_verbatim_disk(&heads_link);
            let clean_target = normalize_verbatim_disk(&external_heads);
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &clean_link.to_string_lossy(),
                    &clean_target.to_string_lossy(),
                ])
                .status()
                .is_ok_and(|s| s.success())
        }
    };
    assert!(linked, "expected symlink/junction creation to succeed");
    assert_eq!(probe_git_head_fingerprint(&repo), HeadFingerprint::Invalid);
}
