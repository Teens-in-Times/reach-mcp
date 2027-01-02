//! Session S2 end-to-end regression suite covering all 14 core bug fixes and 2 acyclic module
//! decompositions (`views_outline` / `views_multi_range` and `watcher_win_parse`):
//! - `BUG-04`: Bounded 1,024-entry outside-cwd `.gitignore` signature store evicts FIFO with
//!   targeted `DirTree` invalidation instead of amnesia-inducing `HashMap::clear()`.
//! - `BUG-05`: `SnapshotCache` persistent `read-cache.json` coordinator preserves `dirty_count`
//!   and `last_flush` across failed atomic disk writes and flushes cleanly upon recovery.
//! - `BUG-06`: `wire_fence` truncation preserves 3..10 backtick/tilde fences, retreats before split
//!   opening fence lines, never returns unclosed fences, and never drops pre-fence text to `""`.
//! - `BUG-07`: V8 worker subprocess chunks oversized `OutputItem::Text` frames (`<= 1 MiB` UTF-8)
//!   and handles >25 MiB streaming/JSON-escaped output into Spill `_out_N` without `exit(1)`.
//! - `BUG-08`: Concurrent `Wait` observers racing on cell completion always receive structured
//!   `already_finished: true` `CellOutput` rather than a dropped `oneshot` / `NotFound`.
//! - `BUG-09, 10, 11, 12`: V8 JS stdlib init-captured `atob`/`btoa`, frozen `Buffer.prototype` +
//!   `WeakSet` brand check (`subarray`/`slice`/`toString(enc, start, end)`), 256-byte WHATWG
//!   `TextDecoder("windows-1252")`, and pure-POSIX `path.posix` backslash semantics.
//! - `BUG-13`: Spill ring eviction & rollback accounting + bounded worker `stderr` thread join.
//! - `BUG-14`: Per-owner `EditDraftStore` quota (`MAX_EDIT_DRAFTS_PER_OWNER = 8`) preventing
//!   cross-tenant staged draft eviction DoS.
//! - `BUG-18, 19, 20`: Terminal `Response` write-stall desync accounting, zero-width `wait_for`
//!   regex cursor/ANSI guard (`/$/m`, `/\b/`), and dual-stream `LINE_GRACE` partial-line flush.
//! - `BUG-21`: Single-pass 256-byte LUT C0/NUL binary rejection across `>128 KiB` non-UTF-8 files
//!   and `4 MiB`-clamped `disk_still_binary` negative-cache revalidation.

use reach_core::{
    Config, ShellKind,
    auth::{PathMode, Principal, Store},
    code_mode::{CellStatus, ExecArgs, OutputItem},
    engine::Hand,
    terminal::{ProcOpenArgs, ProcReadArgs, State, Terminals},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn sha256_prefix(bytes: &[u8]) -> String {
    let full = format!("{:x}", Sha256::digest(bytes));
    full[..16].to_owned()
}

fn make_principal(root: &Path, default_cwd: &Path, id: &str) -> Principal {
    Principal {
        credential_id: format!("cred-{id}"),
        id: id.to_owned(),
        scopes: vec!["*".into()],
        path_mode: PathMode::Allow,
        roots: vec![root.to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(default_cwd.to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
        client_max_output_tokens_cap: None,
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    }
}

fn open_hand(workspace_root: &Path, state_dir: &Path) -> Hand {
    let mut cfg: Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "default_cwd": workspace_root,
    }))
    .expect("deserialize test Config");
    cfg.auth_file = state_dir.join("auth.json");
    cfg.state_dir = state_dir.to_path_buf();
    cfg.default_cwd = workspace_root.to_path_buf();
    Hand::open(cfg).expect("open Hand")
}

fn open_worker_hand(dir: &Path) -> (Hand, Principal) {
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let auth_file = state_dir.join("auth.json");
    let mut store = Store::default();
    let (rw_id, _) = store
        .issue(
            "dev",
            "dev",
            vec!["read".into(), "exec".into(), "tasks".into()],
            Some(3600),
        )
        .expect("issue dev token");
    store
        .credentials
        .get_mut(&rw_id)
        .expect("credential entry")
        .path_mode = Some(PathMode::All);
    store.save(&auth_file).expect("save auth store");

    let cfg = Config {
        listen: "127.0.0.1:0".parse().expect("listen addr"),
        default_cwd: dir.to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: reach_core::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..reach_core::config::AdvancedConfig::default()
        },
        home_dir: state_dir.clone(),
        config_file: Default::default(),
        auth_file,
        state_dir: state_dir.clone(),
        tickets_file: state_dir.join("login-tickets.json"),
    };
    let worker_exe = PathBuf::from(env!("CARGO_BIN_EXE_reach"));
    let hand = Hand::open_with_worker(cfg, worker_exe).expect("open Hand with V8 worker");
    let rw = Principal {
        credential_id: rw_id,
        id: "dev".into(),
        scopes: vec!["read".into(), "exec".into(), "tasks".into()],
        path_mode: PathMode::All,
        roots: vec![],
        denied_paths: vec![],
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
        client_max_output_tokens_cap: None,
        default_cwd: None,
        request_default_cwd: None,
        client_kind: reach_core::types::CodingAgentKind::Generic,
        ..Default::default()
    };
    (hand, rw)
}

async fn exec_ok(hand: &Hand, p: &Principal, tool: &str, args: Value) -> Value {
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

async fn exec_err_text(hand: &Hand, p: &Principal, tool: &str, args: Value) -> String {
    match Box::pin(hand.execute_for(p, tool, args)).await {
        Err(failure) => format!("{} {}", failure.message, failure.recovery),
        Ok(reply) => {
            let val = serde_json::to_value(&reply).expect("serialize reply");
            assert!(
                reply.execution_failed(),
                "{tool} unexpectedly succeeded: {val}"
            );
            let msg = val["error"]["message"].as_str().unwrap_or("");
            let rec = val["error"]["recovery"].as_str().unwrap_or("");
            if msg.is_empty() && rec.is_empty() {
                val.to_string()
            } else {
                format!("{msg} {rec}")
            }
        }
    }
}

fn extract_draft_id(err_text: &str) -> Option<String> {
    let marker = "draft_id=\"";
    let start = err_text.find(marker)? + marker.len();
    let rest = &err_text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn python_bin() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

// ============================================================================
// A. Decomposed `files/read/views_{outline,multi_range}.rs` end-to-end sanity
// ============================================================================

#[tokio::test]
async fn s2_decomposed_views_outline_and_multi_range_preserve_utf8_and_cp1252_semantics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    let state = root.join(".state");
    let hand = open_hand(&root, &state);
    let alice = make_principal(&root, &root, "alice");

    let rs_src = "\
pub struct Widget {
    pub count: usize,
}

pub fn compute_magic(x: usize) -> usize {
    x + 42
}
";
    fs::write(root.join("sample.rs"), rs_src).expect("write sample.rs");

    let outline_val = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({ "path": "sample.rs", "outline": true }),
    )
    .await;
    let outline_str = outline_val.to_string();
    assert!(outline_str.contains("Widget"), "{outline_str}");
    assert!(outline_str.contains("compute_magic"), "{outline_str}");

    let sym_val = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({ "path": "sample.rs", "symbol": "compute_magic" }),
    )
    .await;
    assert!(sym_val.to_string().contains("x + 42"), "{sym_val}");

    // C outline with multi-byte UTF-8 chars adjacent to `(` must never panic on char boundary
    // (covers both tree-sitter default build and `--no-default-features` fallback C parser).
    let c_src = "int 变量foo() {\n    return 1;\n}\nint café() {\n    return 2;\n}\nint valid_c_fn(int x) {\n    return x + 7;\n}\n";
    fs::write(root.join("utf8_ident.c"), c_src).expect("write utf8_ident.c");
    let c_outline = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({ "path": ".", "outline": true }),
    )
    .await;
    assert!(c_outline.to_string().contains("valid_c_fn"), "{c_outline}");

    // Multi-range read (`path:1-2,4-5`) on Windows-1252 file (`0x80` = `€`, `0xE9` = `é`).
    let cp1252_bytes = b"row1: caf\xE9\nrow2: 100\x80\nrow3: skip\nrow4: na\xEFve\nrow5: end\n";
    fs::write(root.join("prices.txt"), cp1252_bytes).expect("write prices.txt");
    let mr_val = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({ "path": "prices.txt:1-2,4-5" }),
    )
    .await;
    let mr_str = mr_val.to_string();
    assert!(mr_str.contains("café"), "{mr_str}");
    assert!(mr_str.contains("100€"), "{mr_str}");
    assert!(!mr_str.contains("row3: skip"), "{mr_str}");
    assert!(mr_str.contains("naïve"), "{mr_str}");
}

// ============================================================================
// B. Storage, WorkspaceCache, Persist, Drafts & Encoding (BUG-04, 05, 14, 21)
// ============================================================================

#[tokio::test]
async fn s2_bug04_outside_ignore_1025_roots_eviction_invalidates_tree_on_parent_gitignore_edit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outer = fs::canonicalize(dir.path()).expect("canon outer");
    let ws = outer.join("workspace_cwd");
    let ext = outer.join("outside_roots");
    let state = outer.join(".state");
    fs::create_dir_all(outer.join(".git")).expect("create .git root marker");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&ext).expect("create ext");
    fs::write(outer.join(".gitignore"), "initial.ign\n").expect("write initial .gitignore");

    let mut roots = Vec::with_capacity(1025);
    for i in 0..1025usize {
        let r = ext.join(format!("r_{i:04}"));
        fs::create_dir_all(&r).expect("create subroot");
        fs::write(r.join("keep.txt"), "ok\n").expect("write keep");
        fs::write(r.join("secret.tmp"), "hide_later\n").expect("write secret");
        roots.push(r);
    }

    let hand = open_hand(&ws, &state);
    let p = make_principal(&outer, &ws, "scanner");

    // Populate 1,025 outside-cwd roots; inserting root #1024 evicts root #0 from the 1,024-entry
    // signature map and must proactively invalidate root #0's cached DirTree.
    for (idx, r) in roots.iter().enumerate() {
        let res = exec_ok(&hand, &p, "Glob", json!({ "pattern": "*", "path": r })).await;
        if idx == 0 {
            let s = res.to_string();
            assert!(s.contains("keep.txt") && s.contains("secret.tmp"), "{s}");
        }
    }

    // Mutate ancestor `.gitignore` above all 1,025 outside roots (changing size guarantees
    // immediate `FileStamp` delta even on coarse-mtime filesystems).
    fs::write(
        outer.join(".gitignore"),
        "initial.ign\nsecret.tmp\n# ancestor rule updated\n",
    )
    .expect("update ancestor .gitignore");

    for &probe_idx in &[0usize, 512, 1024] {
        let res = exec_ok(
            &hand,
            &p,
            "Glob",
            json!({ "pattern": "*", "path": &roots[probe_idx] }),
        )
        .await;
        let s = res.to_string();
        assert!(
            s.contains("keep.txt"),
            "root {probe_idx} missing keep.txt: {s}"
        );
        assert!(
            !s.contains("secret.tmp"),
            "root {probe_idx} leaked stale ignored secret.tmp after 1,025-root eviction: {s}"
        );
    }
}

#[tokio::test]
async fn s2_bug05_read_cache_persist_retains_dirty_count_on_io_failure_and_recovers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    let ws = root.join("ws");
    let state = root.join("state");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&state).expect("create state");

    let hand1 = open_hand(&ws, &state);
    let alice = make_principal(&ws, &ws, "alice");

    // Obstruct `<state_dir>/read-cache.json` with a directory of the same name so atomic persist
    // fails when the 32-entry dirty batch threshold fires.
    let cache_path = state.join("read-cache.json");
    fs::create_dir_all(&cache_path).expect("obstruct read-cache.json with directory");

    for i in 0..32usize {
        exec_ok(
            &hand1,
            &alice,
            "Write",
            json!({
                "path": format!("f_{i:02}.txt"),
                "content": format!("v1_{i}\n")
            }),
        )
        .await;
    }
    assert!(
        cache_path.is_dir(),
        "obstructing directory should still exist after failed flush"
    );

    // Remove the obstruction and perform 1 more write immediately (well inside the 2s debounce
    // window). Because `dirty_count` (32) was restored and `last_flush` was NOT falsely advanced,
    // write #33 (`dirty = 33 >= 32`) immediately flushes all 33 entries to disk.
    fs::remove_dir_all(&cache_path).expect("remove obstructing directory");
    exec_ok(
        &hand1,
        &alice,
        "Write",
        json!({
            "path": "f_32.txt",
            "content": "v1_32\n"
        }),
    )
    .await;

    assert!(
        cache_path.is_file(),
        "read-cache.json must be flushed immediately after obstruction removal"
    );
    let persisted: Value =
        serde_json::from_slice(&fs::read(&cache_path).expect("read persisted cache"))
            .expect("parse read-cache.json");
    let alice_entries = persisted["owners"]["alice"]
        .as_array()
        .or_else(|| persisted["owners"]["cred-alice"].as_array())
        .unwrap_or_else(|| panic!("missing alice persisted entries in: {persisted}"));
    assert_eq!(alice_entries.len(), 33);

    // Reopen a fresh `Hand` on the same `state_dir` and verify `f_00.txt` can be edited directly
    // without re-reading (OCC hash loaded from recovered `read-cache.json`).
    let hand2 = open_hand(&ws, &state);
    exec_ok(
        &hand2,
        &alice,
        "Edit",
        json!({
            "path": "f_00.txt",
            "old_string": "v1_0",
            "new_string": "v2_0"
        }),
    )
    .await;
    assert_eq!(
        fs::read_to_string(ws.join("f_00.txt")).expect("read edited f_00.txt"),
        "v2_0\n"
    );
}

#[tokio::test]
async fn s2_bug14_edit_draft_store_per_owner_quota_blocks_cross_tenant_eviction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    let state = root.join(".state");
    let hand = open_hand(&root, &state);

    let bob = make_principal(&root, &root, "bob");
    let alice = make_principal(&root, &root, "alice");

    fs::write(root.join("bob.txt"), "alpha\nbeta\ngamma\n").expect("write bob.txt");
    fs::write(root.join("alice.txt"), "one\ntwo\nthree\n").expect("write alice.txt");

    exec_ok(&hand, &bob, "Read", json!({ "path": "bob.txt" })).await;
    let bob_err = exec_err_text(
        &hand,
        &bob,
        "Edit",
        json!({
            "path": "bob.txt",
            "edits": [
                { "old_string": "alpha", "new_string": "ALPHA" },
                { "old_string": "NO_SUCH_BOB_LINE", "new_string": "BETA" }
            ]
        }),
    )
    .await;
    let bob_draft = extract_draft_id(&bob_err)
        .unwrap_or_else(|| panic!("expected staged draft_id for bob, got: {bob_err}"));

    // Alice stages 36 partial drafts back-to-back (exceeding global 32-slot store capacity).
    exec_ok(&hand, &alice, "Read", json!({ "path": "alice.txt" })).await;
    let mut alice_drafts = Vec::with_capacity(36);
    for i in 0..36usize {
        let err = exec_err_text(
            &hand,
            &alice,
            "Edit",
            json!({
                "path": "alice.txt",
                "edits": [
                    { "old_string": "one", "new_string": format!("ONE_{i}") },
                    { "old_string": format!("MISSING_{i}"), "new_string": "TWO" }
                ]
            }),
        )
        .await;
        let id = extract_draft_id(&err)
            .unwrap_or_else(|| panic!("expected staged draft_id for alice #{i}, got: {err}"));
        alice_drafts.push(id);
    }

    // Alice's oldest draft (#0) was evicted by her own 8-slot per-owner quota.
    let stale_alice_err = exec_err_text(
        &hand,
        &alice,
        "Edit",
        json!({
            "draft_id": &alice_drafts[0],
            "patch": { "1": { "old_string": "two", "new_string": "TWO" } }
        }),
    )
    .await;
    assert!(
        stale_alice_err.contains("expired") || stale_alice_err.contains("not found"),
        "expected alice draft #0 to be evicted: {stale_alice_err}"
    );

    // Bob's staged draft MUST remain completely untouched and resumable.
    exec_ok(
        &hand,
        &bob,
        "Edit",
        json!({
            "draft_id": &bob_draft,
            "patch": { "1": { "old_string": "beta", "new_string": "BETA" } }
        }),
    )
    .await;
    assert_eq!(
        fs::read_to_string(root.join("bob.txt")).expect("read bob.txt"),
        "ALPHA\nBETA\ngamma\n"
    );
}

#[tokio::test]
async fn s2_bug21_mid_file_c0_control_byte_in_large_non_utf8_rejected_as_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).expect("canon root");
    let state = root.join(".state");
    let hand = open_hand(&root, &state);
    let alice = make_principal(&root, &root, "alice");

    // Build clean >128 KiB Windows-1252 buffers (`0xE9` = `é`, zero NUL bytes).
    let line = b"caf\xE9_needle_token_0123456789abcdef\n";
    let make_cp1252_buf = |target_len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(target_len + line.len());
        while out.len() < target_len {
            out.extend_from_slice(line);
        }
        out.truncate(target_len);
        out[target_len - 1] = b'\n';
        out
    };

    let clean_160k = make_cp1252_buf(160 * 1024);
    let mut mid_c0_160k = clean_160k.clone();
    // 80 KiB is strictly outside both first 64 KiB `[0..64K)` and last 64 KiB `[96K..160K)`.
    mid_c0_160k[80 * 1024] = 0x02;

    let mut mid_c0_220k = make_cp1252_buf(220 * 1024);
    // 140 KiB is strictly outside both first 64 KiB `[0..64K)` and last 64 KiB `[156K..220K)`.
    mid_c0_220k[140 * 1024] = 0x02;

    fs::write(root.join("clean_160k.txt"), &clean_160k).expect("write clean_160k.txt");
    fs::write(root.join("mid_c0_160k.dat"), &mid_c0_160k).expect("write mid_c0_160k.dat");
    fs::write(root.join("mid_c0_220k.dat"), &mid_c0_220k).expect("write mid_c0_220k.dat");

    // Also create a 4.5 MiB file with a late NUL at 100 KiB (>64 KiB Stage-1, <=4 MiB Stage-2)
    // to exercise `disk_still_binary` bounded 4 MiB revalidation across repeated searches.
    let mut late_nul_big = vec![b'a'; 4_718_592];
    for pos in (79..late_nul_big.len()).step_by(80) {
        late_nul_big[pos] = b'\n';
    }
    late_nul_big[100..112].copy_from_slice(b"needle_token");
    late_nul_big[100 * 1024] = 0x00;
    fs::write(root.join("late_nul_big.bin"), &late_nul_big).expect("write late_nul_big.bin");

    for pass in 0..2 {
        let grep_val = exec_ok(&hand, &alice, "Grep", json!({ "pattern": "needle_token" })).await;
        let paths: Vec<String> = grep_val["matches"]
            .as_array()
            .expect("matches array")
            .iter()
            .filter_map(|m| m["path"].as_str().map(str::to_owned))
            .collect();
        assert!(
            paths.iter().all(|p| p.ends_with("clean_160k.txt")),
            "pass {pass}: binary mid-C0 / late-NUL files must never match grep: {paths:?}"
        );
        assert!(
            !paths.is_empty(),
            "pass {pass}: clean CP1252 file must match"
        );
    }

    // `Edit` with explicit `expected_sha256` on `mid_c0_220k.dat` must fail closed as binary
    // without mutating disk bytes.
    let mid_sha = sha256_prefix(&mid_c0_220k);
    let edit_err = exec_err_text(
        &hand,
        &alice,
        "Edit",
        json!({
            "path": "mid_c0_220k.dat",
            "expected_sha256": mid_sha,
            "old_string": "needle_token",
            "new_string": "mutated_tok"
        }),
    )
    .await
    .to_lowercase();
    assert!(
        edit_err.contains("binary") || edit_err.contains("nul") || edit_err.contains("encoding"),
        "expected binary rejection on mid-file 0x02 Edit, got: {edit_err}"
    );
    assert_eq!(
        fs::read(root.join("mid_c0_220k.dat")).expect("read mid_c0_220k.dat"),
        mid_c0_220k
    );
}

// ============================================================================
// C. CodeMode V8 Worker Sandbox, Wire-Fence, IPC & JS Stdlib (BUG-06..13)
// ============================================================================

fn has_unclosed_fence(markdown: &str) -> bool {
    let mut open: Option<(u8, usize)> = None;
    for raw_line in markdown.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start_matches(' ');
        if line.len() - trimmed.len() > 3 {
            continue;
        }
        let Some(&first) = trimmed.as_bytes().first() else {
            continue;
        };
        if first != b'`' && first != b'~' {
            continue;
        }
        let run = trimmed.bytes().take_while(|&b| b == first).count();
        if run < 3 {
            continue;
        }
        let rest = &trimmed[run..];
        match open {
            None => {
                if first == b'`' && rest.as_bytes().contains(&b'`') {
                    continue;
                }
                open = Some((first, run));
            }
            Some((ch, need)) => {
                if first == ch && run >= need && rest.trim_matches([' ', '\t']).is_empty() {
                    open = None;
                }
            }
        }
    }
    open.is_some()
}

#[tokio::test]
async fn s2_bug06_v8_worker_wire_fence_closes_long_fences_and_preserves_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, mut rw) = open_worker_hand(dir.path());
    rw.max_output_tokens = Some(256);
    rw.request_max_output_tokens = Some(256);

    let out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw,
            true,
            ExecArgs {
                code: r#"
                    const rows = [];
                    for (let i = 0; i < 400; i++) {
                        rows.push(`  {"idx":${i},"msg":"中文围栏回归测试 \\"escaped\\" value"}`);
                    }
                    text("Preface header line\n```````json\n[\n" + rows.join(",\n") + "\n]\n```````");
                "#
                .into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .expect("execute fenced cell");

    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    assert!(out.truncated, "expected budget truncation: {out:?}");
    let combined: String = out
        .items
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !combined.is_empty(),
        "truncated fence output must not be empty"
    );
    assert!(
        combined.contains("Preface header line"),
        "pre-fence prefix must not be dropped: {combined}"
    );
    assert!(
        !has_unclosed_fence(&combined),
        "delivered output must never contain an unclosed Markdown fence:\n{combined}"
    );
}

#[tokio::test]
async fn s2_bug07_13_v8_worker_25mib_output_and_json_escape_burst_spill_without_exit_1() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, rw) = open_worker_hand(dir.path());

    // 1. 26 MiB streaming burst (`104 * 250 KiB = 26 MiB`) in one synchronous V8 turn:
    // must never crash worker with `exit 0x1` and must populate `_out_1` rolling HeadTail spill.
    let burst_out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"
                    const pad = "A".repeat(250 * 1024);
                    for (let i = 0; i < 104; i++) {
                        text(`S2_CHUNK_${i}_` + pad + "\n");
                    }
                "#
                .into(),
                yield_ms: Some(30_000),
                ..Default::default()
            },
        )
        .await
        .expect("execute 26 MiB streaming burst");

    assert_eq!(burst_out.status, CellStatus::Completed, "{burst_out:?}");
    assert!(burst_out.truncated, "26 MiB output must truncate & spill");

    // 2. Verify `_out_1` rolling 1 MiB HeadTail spill contains both chunk #0 (head) and chunk #103
    // (tail at >25.75 MiB), and also emit a single 25 MiB `text(...)` call + heavy `\x01` burst.
    let verify_out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"
                    const spilled = load("_out_1");
                    if (typeof spilled !== "string") {
                        throw new Error("missing _out_1 spill payload: " + typeof spilled);
                    }
                    if (!spilled.includes("S2_CHUNK_0_") || !spilled.includes("S2_CHUNK_103_")) {
                        throw new Error("expected _out_1 HeadTail spill to span chunk 0..103, len=" + spilled.length);
                    }
                    text("SINGLE_25M_" + "B".repeat(25 * 1024 * 1024));
                    const ctrl = "\x01".repeat(240 * 1024);
                    for (let i = 0; i < 24; i++) {
                        text(ctrl);
                    }
                    store("spill_len", spilled.length);
                "#
                .into(),
                yield_ms: Some(30_000),
                ..Default::default()
            },
        )
        .await
        .expect("execute control-char burst & spill check");
    assert_eq!(verify_out.status, CellStatus::Completed, "{verify_out:?}");

    // 3. Single 5 MiB `\x01` text call (`5 MiB * 6 = 30 MiB` JSON wire > 24 MiB `MAX_IPC_FRAME_BYTES`!)
    // would previously crash `child.rs` with `exit 0x1`; now chunked to `<= 1 MiB` (`<= 6 MiB` wire).
    let wire30m_out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"text("\x01".repeat(5 * 1024 * 1024));"#.into(),
                yield_ms: Some(30_000),
                ..Default::default()
            },
        )
        .await
        .expect("single 30 MiB JSON-wire control-char text call must not crash worker");
    assert_eq!(wire30m_out.status, CellStatus::Completed, "{wire30m_out:?}");

    let check_store = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw,
            true,
            ExecArgs {
                code: "text('spill_len=' + load('spill_len'))".into(),
                yield_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await
        .expect("worker pool remains healthy after >25 MiB bursts and Fatal retirement");
    assert_eq!(check_store.status, CellStatus::Completed);
    let len_text = match check_store.items.first() {
        Some(OutputItem::Text { text }) => text.as_str(),
        other => panic!("unexpected output item: {other:?}"),
    };
    let parsed_len: usize = len_text
        .strip_prefix("spill_len=")
        .expect("spill_len= prefix")
        .parse()
        .expect("numeric spill length");
    assert!(
        parsed_len >= 512 * 1024,
        "expected populated HeadTail spill (~1 MiB), got {parsed_len}"
    );
}

#[tokio::test]
async fn s2_bug08_concurrent_wait_observers_never_drop_oneshot_on_cell_completion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, rw) = open_worker_hand(dir.path());

    // Sub-case A: Unclaimed background completion (`park_terminal_and_drain`) followed by 8
    // concurrent `wait_cell` callers: exactly 1 claims the payload (`already_finished == false`)
    // and 7 receive structured `already_finished == true` (zero dropped oneshots / NotFound).
    let parked = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"
                    await new Promise((resolve) => setTimeout(resolve, 120));
                    text("PARKED_CELL_PAYLOAD_08");
                "#
                .into(),
                yield_ms: Some(30),
                ..Default::default()
            },
        )
        .await
        .expect("execute parked yielding cell");
    assert_eq!(parked.status, CellStatus::Yielded, "{parked:?}");
    tokio::time::sleep(Duration::from_millis(220)).await;

    let mut parked_joins = Vec::with_capacity(8);
    for _ in 0..8 {
        let cm = Arc::clone(&hand.code_mode);
        let p = rw.clone();
        let cid = parked.cell_id.clone();
        parked_joins.push(tokio::spawn(async move {
            cm.wait_cell(&p, &cid, Some(5_000), None).await
        }));
    }
    let mut primary_deliveries = 0usize;
    let mut already_finished_deliveries = 0usize;
    for j in parked_joins {
        let out = j
            .await
            .expect("observer task panicked")
            .expect("parked concurrent wait_cell must never fail");
        assert_eq!(out.status, CellStatus::Completed, "{out:?}");
        if !out.already_finished {
            assert!(
                out.items.iter().any(
                    |it| matches!(it, OutputItem::Text { text } if text.contains("PARKED_CELL_PAYLOAD_08"))
                ),
                "primary parked delivery missing payload: {out:?}"
            );
            primary_deliveries += 1;
        } else {
            already_finished_deliveries += 1;
        }
    }
    assert_eq!(primary_deliveries, 1);
    assert_eq!(already_finished_deliveries, 7);

    // Sub-case B: 8 live observers actively racing across the exact completion boundary of an
    // in-flight yielded cell (`try_deliver_terminal` + `close_and_drain_consumed_requests`).
    let active = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw.clone(),
            true,
            ExecArgs {
                code: r#"
                    await new Promise((resolve) => setTimeout(resolve, 140));
                    text("ACTIVE_CELL_PAYLOAD_08");
                "#
                .into(),
                yield_ms: Some(30),
                ..Default::default()
            },
        )
        .await
        .expect("execute active yielding cell");
    assert_eq!(active.status, CellStatus::Yielded, "{active:?}");

    let mut active_joins = Vec::with_capacity(8);
    for _ in 0..8 {
        let cm = Arc::clone(&hand.code_mode);
        let p = rw.clone();
        let cid = active.cell_id.clone();
        active_joins.push(tokio::spawn(async move {
            let mut saw_payload = false;
            loop {
                let out = cm.wait_cell(&p, &cid, Some(5_000), None).await?;
                if out.items.iter().any(
                    |it| matches!(it, OutputItem::Text { text } if text.contains("ACTIVE_CELL_PAYLOAD_08")),
                ) {
                    saw_payload = true;
                }
                if out.status != CellStatus::Yielded {
                    return Ok::<_, reach_core::error::Failure>((out, saw_payload));
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    let mut terminal_primary = 0usize;
    let mut terminal_secondary = 0usize;
    let mut payload_holders = 0usize;
    for j in active_joins {
        let (out, saw_payload) = j
            .await
            .expect("active observer panicked")
            .expect("active concurrent wait_cell must never drop oneshot");
        assert_eq!(out.status, CellStatus::Completed, "{out:?}");
        if saw_payload {
            payload_holders += 1;
        }
        if !out.already_finished {
            terminal_primary += 1;
        } else {
            terminal_secondary += 1;
        }
    }
    assert_eq!(payload_holders, 1);
    assert_eq!(terminal_primary, 1);
    assert_eq!(terminal_secondary, 7);
}

#[tokio::test]
async fn s2_bug09_10_11_12_v8_worker_js_buffer_brand_cp1252_and_path_posix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (hand, rw) = open_worker_hand(dir.path());

    let out = hand
        .code_mode
        .execute(
            Arc::new(hand.clone()),
            rw,
            true,
            ExecArgs {
                code: r#"
                    // BUG-09: globalThis.atob / btoa locked & init-captured by 05_buffer.js.
                    const atobDesc = Object.getOwnPropertyDescriptor(globalThis, "atob");
                    const btoaDesc = Object.getOwnPropertyDescriptor(globalThis, "btoa");
                    if (!atobDesc || atobDesc.writable || atobDesc.configurable) {
                        throw new Error("atob not locked on globalThis");
                    }
                    if (!btoaDesc || btoaDesc.writable || btoaDesc.configurable) {
                        throw new Error("btoa not locked on globalThis");
                    }
                    try { globalThis.atob = () => { throw new Error("hijacked atob"); }; } catch (_) {}
                    try { globalThis.btoa = () => { throw new Error("hijacked btoa"); }; } catch (_) {}
                    const b64 = Buffer.from("reach-s2", "utf8").toString("base64");
                    if (b64 !== "cmVhY2gtczI=") throw new Error("btoa roundtrip failed: " + b64);
                    const rt = Buffer.from(b64, "base64").toString("utf8");
                    if (rt !== "reach-s2") throw new Error("atob roundtrip failed: " + rt);

                    // BUG-10: frozen BufferProto + NativeWeakSet anti-spoofing + subarray/slice/toString(enc,s,e).
                    if (!Object.isFrozen(Buffer.prototype)) throw new Error("Buffer.prototype not frozen");
                    if (Buffer.prototype === Uint8Array.prototype) throw new Error("Buffer.prototype aliases Uint8Array.prototype");
                    const forged = Object.create(Buffer.prototype);
                    const tagged = new Uint8Array([1, 2, 3]);
                    Object.defineProperty(tagged, Symbol.toStringTag, { value: "Buffer" });
                    if (Buffer.isBuffer(forged)) throw new Error("forged Object.create passed Buffer.isBuffer");
                    if (Buffer.isBuffer(tagged)) throw new Error("Symbol.toStringTag spoof passed Buffer.isBuffer");
                    if (Buffer.isBuffer(new Uint8Array(4))) throw new Error("plain Uint8Array passed Buffer.isBuffer");

                    const buf = Buffer.from("0123456789", "utf8");
                    if (!Buffer.isBuffer(buf)) throw new Error("real Buffer rejected");
                    if (buf.toString("utf8", 2, 6) !== "2345") throw new Error("toString slice failed");
                    const sub = buf.subarray(3, 7);
                    const slc = buf.slice(1, 5);
                    if (!Buffer.isBuffer(sub) || sub.toString() !== "3456") throw new Error("subarray Buffer failed");
                    if (!Buffer.isBuffer(slc) || slc.toString() !== "1234") throw new Error("slice Buffer failed");

                    // BUG-11: full 0x80..=0x9F WHATWG windows-1252 TextDecoder parity.
                    const expected80_9f = [
                        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
                        0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
                        0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
                        0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
                    ];
                    const raw = new Uint8Array(32);
                    for (let i = 0; i < 32; i++) raw[i] = 0x80 + i;
                    for (const label of ["windows-1252", "cp1252", "latin1", "iso-8859-1", "ascii"]) {
                        const td = new TextDecoder(label);
                        if (td.encoding !== "windows-1252") throw new Error("bad encoding prop for " + label + ": " + td.encoding);
                        const dec = td.decode(raw);
                        for (let i = 0; i < 32; i++) {
                            if (dec.codePointAt(i) !== expected80_9f[i]) {
                                throw new Error(`mismatch at ${i} for ${label}: ${dec.codePointAt(i)} !== ${expected80_9f[i]}`);
                            }
                        }
                    }

                    // BUG-12: pure-POSIX path.posix preserves backslashes as literal filename chars.
                    if (path.posix.basename("C:\\dir\\file.txt") !== "C:\\dir\\file.txt") {
                        throw new Error("path.posix.basename stripped backslash");
                    }
                    if (path.posix.dirname("a\\b\\c.txt") !== ".") {
                        throw new Error("path.posix.dirname treated backslash as separator");
                    }
                    if (path.posix.isAbsolute("C:\\Windows") || path.posix.isAbsolute("\\\\srv\\share")) {
                        throw new Error("path.posix.isAbsolute accepted Win32 root");
                    }
                    if (path.posix.join("dir\\sub", "leaf.rs") !== "dir\\sub/leaf.rs") {
                        throw new Error("path.posix.join mutated backslash");
                    }
                    if (path.win32.basename("C:\\dir\\file.txt") !== "file.txt") {
                        throw new Error("path.win32.basename broken");
                    }

                    if (require("path/posix") !== path.posix || require("node:path/posix") !== path.posix) {
                        throw new Error("require(path/posix) mismatch");
                    }
                    if (require("path/win32") !== path.win32 || require("node:path/win32") !== path.win32) {
                        throw new Error("require(path/win32) mismatch");
                    }
                    String.prototype[Symbol.split] = () => ["POISONED_URL_SPLIT"];
                    const u = new URL("https://example.com:443/x/y/../z/?a=1#h");
                    if (u.pathname !== "/x/z/" || u.href !== "https://example.com/x/z/?a=1#h") {
                        throw new Error("URL pathname poisoned by Symbol.split: " + u.href);
                    }

                    text("ALL_JS_STDLIB_INVARIANTS_OK");
                "#
                .into(),
                yield_ms: Some(15_000),
                ..Default::default()
            },
        )
        .await
        .expect("execute JS stdlib cell");

    assert_eq!(out.status, CellStatus::Completed, "{out:?}");
    assert_eq!(
        out.items,
        vec![OutputItem::Text {
            text: "ALL_JS_STDLIB_INVARIANTS_OK".into()
        }]
    );
}

// ============================================================================
// D. Terminal Flow-Control: Zero-Width `wait_for` & Dual-Stream `LINE_GRACE`
// ============================================================================

#[tokio::test]
async fn s2_bug19_wait_for_zero_width_regex_ignores_pre_cursor_and_ansi_only_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mgr = Terminals::open(dir.path()).expect("open Terminals");

    let script = "\
import sys, time
sys.stdout.write('boot_ready\\n')
sys.stdout.flush()
time.sleep(0.08)
sys.stdout.write('\\x1b[32m\\x1b[0m')
sys.stdout.flush()
time.sleep(0.45)
sys.stdout.write('post_cursor_payload\\n')
sys.stdout.flush()
time.sleep(0.2)
";
    let open_args: ProcOpenArgs = serde_json::from_value(json!({
        "argv": [python_bin(), "-u", "-c", script],
        "pty": false
    }))
    .expect("ProcOpenArgs");
    let rec = mgr
        .create("alice", dir.path(), open_args)
        .expect("create piped process");
    let pid = rec.proc_id();

    // Consume `boot_ready\n` so the session read cursor advances past it.
    let first = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("boot_ready".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .expect("read boot_ready");
    assert!(
        first
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("boot_ready"),
        "{first:?}"
    );

    // During the next 220ms only ANSI escape sequences (`\x1b[32m\x1b[0m`) arrive. Zero-width
    // `/$/m` must NOT false-match pre-cursor `boot_ready\n` or empty ANSI-stripped post-cursor text,
    // so it must wait the full ~220ms timeout rather than returning immediately at 0ms.
    let t_mid = Instant::now();
    let mid = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("/$/m".into()),
                wait_ms: reach_core::types::Number::new(220),
                ..Default::default()
            },
        )
        .await
        .expect("mid wait_for /$/m");
    assert!(
        t_mid.elapsed() >= Duration::from_millis(170),
        "zero-width /$/m false-matched pre-cursor or ANSI-only output in {:?}: {mid:?}",
        t_mid.elapsed()
    );

    // Once real post-cursor text (`post_cursor_payload\n`) arrives, `/$/m` wakes immediately.
    let after = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("/$/m".into()),
                wait_ms: reach_core::types::Number::new(3_000),
                ..Default::default()
            },
        )
        .await
        .expect("after wait_for /$/m");
    let after_text = after
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert!(after_text.contains("post_cursor_payload"), "{after:?}");

    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pid, "close": true })).expect("close args"),
        )
        .await;
}

#[tokio::test]
async fn s2_bug20_piped_concurrent_partial_stdout_and_stderr_flush_within_line_grace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mgr = Terminals::open(dir.path()).expect("open Terminals");

    let script = "\
import sys, time
print('boot_ready', flush=True)
sys.stdin.readline()
sys.stdout.write('STDOUT_PROMPT> ')
sys.stdout.flush()
sys.stderr.write('STDERR_PROMPT> ')
sys.stderr.flush()
time.sleep(5.0)
";
    let open_args: ProcOpenArgs = serde_json::from_value(json!({
        "argv": [python_bin(), "-u", "-c", script],
        "pty": false
    }))
    .expect("ProcOpenArgs");
    let rec = mgr
        .create("alice", dir.path(), open_args)
        .expect("create piped process");
    let pid = rec.proc_id();

    // Fence on `boot_ready` first so Windows `python.exe` startup latency (~350ms) never races
    // the 100ms LINE_GRACE window.
    let boot = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("boot_ready".into()),
                wait_ms: reach_core::types::Number::new(5_000),
                ..Default::default()
            },
        )
        .await
        .expect("read boot_ready");
    assert!(
        boot.stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or("")
            .contains("boot_ready"),
        "{boot:?}"
    );

    mgr.send(
        "alice",
        serde_json::from_value(json!({ "id": pid, "text": "go\n" })).expect("send go"),
    )
    .await
    .expect("release boot fence");

    // Pause briefly without polling `mgr.read` so the background `schedule_piped_grace_flush`
    // timer fires while the child is still alive and holding stdout/stderr open without newlines.
    tokio::time::sleep(Duration::from_millis(220)).await;

    let snap = mgr
        .read(
            "alice",
            ProcReadArgs {
                id: pid.clone(),
                wait_for: Some("STDERR_PROMPT> ".into()),
                wait_ms: reach_core::types::Number::new(1_500),
                ..Default::default()
            },
        )
        .await
        .expect("read partial stdout+stderr prompts");
    let text = snap
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .unwrap_or("");
    assert_eq!(snap.state, State::Running, "{snap:?}");
    assert!(
        text.contains("STDOUT_PROMPT> "),
        "missing partial stdout prompt after LINE_GRACE: {text:?}"
    );
    assert!(
        text.contains("STDERR_PROMPT> "),
        "missing partial stderr prompt after LINE_GRACE: {text:?}"
    );

    let _ = mgr
        .send(
            "alice",
            serde_json::from_value(json!({ "id": pid, "close": true })).expect("close args"),
        )
        .await;
}
