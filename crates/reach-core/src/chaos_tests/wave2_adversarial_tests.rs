//! Adversarial and chaos regression tests for Reach v2.2.0 Wave 2 (WP-1 ~ WP-5).

use crate::{
    Config, ShellKind,
    auth::{PathMode, Principal, Store},
    code_mode::{
        ExecArgs,
        common::OutputItem,
        output::{CollectedOutput, render_collected, truncate_head_tail},
    },
    engine::Hand,
    error::Code,
    files::{Search, search},
    image::{DEFAULT_MAX_DIM, Image, Options as ImageOptions, load_bytes_with_options},
    operation::{GrepArgs, PatchArgs},
    patch,
    policy::Policy,
    results::CellStatus,
};
#[cfg(unix)]
use crate::{files::read_one, operation::ReadArgs, types::ProcOpenArgs};
const BYTES_PER_TOKEN: usize = 4;
#[cfg(unix)]
use std::time::{Duration, Instant};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

fn test_policy(root: &Path) -> (tempfile::TempDir, Policy) {
    let state = tempfile::tempdir().unwrap();
    let auth = state.path().join("credentials.json");
    fs::write(&auth, "{}").unwrap();
    let cfg = Config {
        listen: "127.0.0.1:1".parse().unwrap(),
        default_cwd: root.to_path_buf(),
        shell: ShellKind::Auto,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
        allowed_hosts: vec![],
        protected_paths: vec![],
        admin_listen: None,
        advanced: crate::config::AdvancedConfig {
            requests_per_minute: 240,
            durability: Default::default(),
            protect_sensitive_paths: true,
            ..crate::config::AdvancedConfig::default()
        },
        home_dir: (state.path().to_path_buf()).clone(),
        config_file: Default::default(),
        auth_file: auth,
        state_dir: state.path().to_path_buf(),
        tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
    };
    let mut p = Principal::full("wave2-tester");
    p.path_mode = PathMode::Allow;
    p.roots = vec![root.to_path_buf()];
    let policy = Policy::new(&cfg, &p).unwrap();
    (state, policy)
}

struct V8Env {
    _dir: tempfile::TempDir,
    hand: Hand,
    auth_file: PathBuf,
}

impl V8Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("auth.json");
        Store::default().save(&auth_file).unwrap();
        let cfg = Config {
            listen: "127.0.0.1:42399".parse().unwrap(),
            default_cwd: dir.path().to_path_buf(),
            shell: ShellKind::Auto,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (dir.path().join("state")).clone(),
            config_file: Default::default(),
            auth_file: auth_file.clone(),
            state_dir: dir.path().join("state"),
            tickets_file: (dir.path().join("state")).join("login-tickets.json"),
        };
        let hand = Hand::open(cfg).unwrap();
        Self {
            _dir: dir,
            hand,
            auth_file,
        }
    }

    fn issue(&self, id: &str, scopes: &[&str]) -> Principal {
        let mut store = Store::load(&self.auth_file).unwrap();
        let (cred_id, _) = store
            .issue(
                id,
                id,
                scopes.iter().map(|s| (*s).into()).collect(),
                Some(3600),
            )
            .unwrap();
        store.credentials.get_mut(&cred_id).unwrap().path_mode = Some(PathMode::All);
        store.save(&self.auth_file).unwrap();
        Principal {
            credential_id: cred_id,
            id: id.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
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
            default_cwd: None,
            request_default_cwd: None,
        }
    }
}

#[cfg(unix)]
#[test]
fn wave2_01_unix_fifo_files_read_and_grep_do_not_hang() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let fifo = root.join("trap.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed");
    fs::write(root.join("real.txt"), "hello needle world\n").unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    let worker_root = root.clone();
    std::thread::spawn(move || {
        let (_state, policy) = test_policy(&worker_root);
        let read_args: ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": "trap.fifo" })).unwrap();
        let read_res = read_one(&worker_root, &read_args, &policy);
        let grep_args: GrepArgs =
            serde_json::from_value(serde_json::json!({ "pattern": "needle" })).unwrap();
        let grep_res = search(&worker_root, Search::Grep(&grep_args), &policy);
        let _ = tx.send((read_res.is_err(), grep_res));
    });

    let (read_rejected, grep_res) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("files::read or grep hung on Unix FIFO");
    assert!(read_rejected, "files::read must reject FIFO");
    let grep_out = grep_res.expect("grep must succeed while skipping FIFO");
    assert!(
        grep_out
            .matches
            .iter()
            .any(|m| m.path.ends_with("real.txt")),
        "grep should still find real.txt: {:?}",
        grep_out.matches
    );
    assert!(
        !grep_out
            .matches
            .iter()
            .any(|m| m.path.ends_with("trap.fifo")),
        "grep must not emit FIFO match: {:?}",
        grep_out.matches
    );
}

#[test]
fn wave2_02_image_malformed_all_formats_and_debug_redaction() {
    let cases: &[(&str, &[u8])] = &[
        ("trunc.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00"),
        ("zero.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x00\x00\x00\x00\x00\x08\x02\x00\x00\x00\x00\x00\x00\x00"),
        ("trunc.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF"),
        ("trunc.gif", b"GIF89a\x01\x00"),
        ("corrupt.gif", b"GIF89a\x00\x00\x00\x00\x00\x00\x00"),
        ("trunc.webp", b"RIFF\x10\x00\x00\x00WEBPVP8 "),
        ("bad_vp8x.webp", b"RIFF\x18\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    ];
    for (name, bytes) in cases {
        let err = load_bytes_with_options(
            PathBuf::from(name),
            bytes.to_vec(),
            ImageOptions {
                max_dim: DEFAULT_MAX_DIM,
                original: false,
            },
        )
        .unwrap_err();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "expected InvalidArguments for {name}, got {err:?}"
        );
    }

    let secret = "A".repeat(64);
    let img = Image {
        path: PathBuf::from("secret.png"),
        mime_type: "image/png".to_owned(),
        bytes: 48,
        sha256: "deadbeef".to_owned(),
        width: Some(2),
        height: Some(2),
        original_width: None,
        original_height: None,
        resized: false,
        download_path: None,
        data: secret.clone(),
    };
    let dbg = format!("{img:?}");
    assert!(dbg.contains("<64 b64 bytes>"), "unexpected Debug: {dbg}");
    assert!(!dbg.contains(&secret), "Debug leaked base64 data: {dbg}");
}

#[test]
fn wave2_05_render_interleaved_text_image_9_byte_boundary() {
    let mk_img = || OutputItem::Image {
        data: "iVBORw0KGgo=".to_owned(),
        mime_type: "image/png".to_owned(),
        bytes: 8,
    };

    // Direct 1-byte boundary: "aaaa\nbbbb" is exactly 9 bytes.
    assert_eq!(truncate_head_tail("aaaa\nbbbb", 9, None), "aaaa\nbbbb");
    assert_eq!(truncate_head_tail("aaaa\nbbbb", 8, None).len(), 8);

    // [Text("aaa"), Image, Text("bbbb")] -> combined "aaa\nbbbb" = 8 bytes == 2 * BYTES_PER_TOKEN.
    // Must stay on the fast path: interleaved order preserved, truncated == false.
    let exact_fit = CollectedOutput {
        items: vec![
            OutputItem::Text {
                text: "aaa".to_owned(),
            },
            mk_img(),
            OutputItem::Text {
                text: "bbbb".to_owned(),
            },
        ],
        gaps: Vec::new(),
    };
    let (items, truncated) = render_collected(exact_fit, 2, false, None);
    assert!(!truncated, "8 bytes must fit in max_tokens=2 (8 bytes)");
    assert_eq!(items.len(), 3);
    assert!(matches!(&items[0], OutputItem::Text { text } if text == "aaa"));
    assert!(matches!(&items[1], OutputItem::Image { .. }));
    assert!(matches!(&items[2], OutputItem::Text { text } if text == "bbbb"));

    // [Text("aaaa"), Image, Text("bbbb")] -> combined "aaaa\nbbbb" = 9 bytes:
    // At max_tokens=3 (12 bytes >= 9) fast path preserves exact interleaved order and no truncation.
    let nine_fit = CollectedOutput {
        items: vec![
            OutputItem::Text {
                text: "aaaa".to_owned(),
            },
            mk_img(),
            OutputItem::Text {
                text: "bbbb".to_owned(),
            },
        ],
        gaps: Vec::new(),
    };
    let (items_fit, trunc_fit) = render_collected(nine_fit, 3, false, None);
    assert!(!trunc_fit, "9 bytes must fit in max_tokens=3 (12 bytes)");
    assert_eq!(items_fit.len(), 3);
    assert!(matches!(&items_fit[0], OutputItem::Text { text } if text == "aaaa"));
    assert!(matches!(&items_fit[1], OutputItem::Image { .. }));
    assert!(matches!(&items_fit[2], OutputItem::Text { text } if text == "bbbb"));

    // At max_tokens=2 (8 bytes < 9 bytes), text truncates cleanly while image is preserved.
    let nine_over = CollectedOutput {
        items: vec![
            OutputItem::Text {
                text: "aaaa".to_owned(),
            },
            mk_img(),
            OutputItem::Text {
                text: "bbbb".to_owned(),
            },
        ],
        gaps: Vec::new(),
    };
    let (items_over, trunc_over) = render_collected(nine_over, 2, false, None);
    assert!(
        trunc_over,
        "9 bytes must truncate at max_tokens=2 (8 bytes)"
    );
    assert!(
        items_over
            .iter()
            .any(|it| matches!(it, OutputItem::Image { .. })),
        "image must be preserved on over-budget path"
    );
    let total_text_len: usize = items_over
        .iter()
        .filter_map(|it| match it {
            OutputItem::Text { text } => Some(text.len()),
            OutputItem::Image { .. }
            | OutputItem::Audio { .. }
            | OutputItem::ResourceBlob { .. } => None,
        })
        .sum();
    assert!(
        total_text_len <= 2 * BYTES_PER_TOKEN,
        "text length {total_text_len} exceeded budget {}",
        2 * BYTES_PER_TOKEN
    );
}

#[test]
fn wave2_05_render_truncation_marker_has_meta_and_spill_key() {
    let lines: Vec<String> = (1..=80)
        .map(|i| format!("line-{i:03}: payload_chunk_abcdefghij"))
        .collect();
    let big = lines.join("\n");
    let collected = CollectedOutput {
        items: vec![OutputItem::Text { text: big }],
        gaps: Vec::new(),
    };
    let mut spilled = false;
    let mut spill = |_full: &str| -> Option<String> {
        spilled = true;
        Some("_out_1".to_owned())
    };
    let (items, truncated) = render_collected(collected, 128, false, Some(&mut spill));
    assert!(truncated);
    assert!(spilled);
    let text = match &items[0] {
        OutputItem::Text { text } => text,
        OutputItem::Image { .. } | OutputItem::Audio { .. } | OutputItem::ResourceBlob { .. } => {
            panic!("expected text")
        }
    };
    assert!(text.contains("tokens"), "missing tokens meta: {text}");
    assert!(text.contains("lines"), "missing lines meta: {text}");
    assert!(
        text.contains("saved in load(\"_out_1\")"),
        "missing spill key marker: {text}"
    );
    assert!(
        text.len() <= 128 * BYTES_PER_TOKEN,
        "rendered len {} exceeded budget {}",
        text.len(),
        128 * BYTES_PER_TOKEN
    );
}

#[tokio::test]
async fn wave2_06_v8_error_cause_circular_and_throwing_stack_getter() {
    let env = V8Env::new();
    let cm = &env.hand.code_mode;
    let principal = env.issue("wave2-u6", &["read"]);

    // 1. Circular Error.cause chain: e1.cause = e2; e2.cause = e1
    let circ = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
                    const e1 = new Error("root_boom");
                    const e2 = new Error("inner_boom", { cause: e1 });
                    e1.cause = e2;
                    throw e1;
                "#
                .to_owned(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(circ.status, CellStatus::Failed);
    let circ_err = circ.error.as_deref().unwrap_or("");
    assert!(circ_err.contains("root_boom"), "got: {circ_err}");
    assert!(circ_err.contains("inner_boom"), "got: {circ_err}");
    assert!(circ_err.contains("[cause: circular]"), "got: {circ_err}");

    // 2. Hostile stack getter that throws must recover cleanly.
    let stack_throw = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal.clone(),
            false,
            ExecArgs {
                code: r#"
                    const err = new Error("stackless_boom");
                    Object.defineProperty(err, "stack", {
                        get() { throw new Error("getter_exploded"); }
                    });
                    throw err;
                "#
                .to_owned(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(stack_throw.status, CellStatus::Failed);
    let st_err = stack_throw.error.as_deref().unwrap_or("");
    assert!(
        st_err.contains("stackless_boom"),
        "expected fallback Error.toString(), got: {st_err}"
    );

    // 3. Subsequent cell executes normally.
    let healthy = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal,
            false,
            ExecArgs {
                code: "return 42;".to_owned(),
                yield_ms: Some(5_000),
                max_output_tokens: None,
                cwd: None,
                inputs: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        healthy.status,
        CellStatus::Completed,
        "err={:?}",
        healthy.error
    );
    let (rendered, _) = healthy.render();
    assert!(rendered.contains("42"), "got: {rendered}");
}

#[tokio::test]
async fn wave2_07_v8_guards_circular_bigint_uint8array_and_proto_pollution() {
    let env = V8Env::new();
    let cm = &env.hand.code_mode;
    let principal = env.issue("wave2-u7", &["read"]);

    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "const a = { n: 1 }; a.self = a; text(a);",
            &["[Circular]", "n: 1"],
            &[],
        ),
        ("text({ nested: { big: 42n } });", &["42n", "nested"], &[]),
        (
            "const u = new Uint8Array(100 * 1024); u[0] = 7; u[1] = 8; text(u);",
            &["Uint8Array(102400)", "7, 8", "..."],
            &[],
        ),
        (
            r#"
                Object.prototype.toString = () => "PWNED";
                Array.prototype.join = () => "PWNED";
                Set.prototype.has = () => true;
                Set.prototype.add = () => { throw new Error("PWNED"); };
                text({ k: 99n });
            "#,
            &["99n"],
            &["PWNED"],
        ),
    ];

    for (code, must_contain, must_not_contain) in cases {
        let out = cm
            .execute(
                Arc::new(env.hand.clone()),
                principal.clone(),
                false,
                ExecArgs {
                    code: (*code).to_owned(),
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
        let (rendered, _) = out.render();
        assert!(
            rendered.len() < 4096,
            "output unexpectedly large ({} bytes) for {code}",
            rendered.len()
        );
        for needle in *must_contain {
            assert!(
                rendered.contains(needle),
                "missing {needle:?} for code={code}; got: {rendered}"
            );
        }
        for forbidden in *must_not_contain {
            assert!(
                !rendered.contains(forbidden),
                "unexpected {forbidden:?} for code={code}; got: {rendered}"
            );
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn wave2_08_outer_wait_zero_instant_vs_one_ms_floor_250ms() {
    let env = V8Env::new();
    let owner = "wave2-wait-owner";
    let rec = env
        .hand
        .terminals
        .create(
            owner,
            env._dir.path(),
            ProcOpenArgs {
                command: Some("sleep 10".to_owned()),
                pty: false,
                ..Default::default()
            },
        )
        .unwrap();
    let proc_id = rec.proc_id();

    let t0 = Instant::now();
    let _ = env
        .hand
        .terminals
        .wait_proc_cancellable(owner, &proc_id, Some(0), None, None)
        .await
        .unwrap();
    let elapsed_zero = t0.elapsed();
    assert!(
        elapsed_zero < Duration::from_millis(180),
        "wait_ms=0 should return immediately as a snapshot, took {elapsed_zero:?}"
    );

    let t1 = Instant::now();
    let _ = env
        .hand
        .terminals
        .wait_proc_cancellable(owner, &proc_id, Some(1), None, None)
        .await
        .unwrap();
    let elapsed_one = t1.elapsed();
    assert!(
        elapsed_one >= Duration::from_millis(220),
        "wait_ms=1 should clamp up to 250ms floor, took {elapsed_one:?}"
    );

    let _ = env.hand.terminals.close(owner, rec.terminal_id);
}

#[test]
fn wave2_09_non_git_grep_ignores_ancestor_gitignore_but_respects_local() {
    let outer = tempfile::tempdir().unwrap();
    let inner = outer.path().join("project");
    fs::create_dir_all(&inner).unwrap();
    fs::write(outer.path().join(".gitignore"), "*.log\n").unwrap();
    fs::write(inner.join(".gitignore"), "*.tmp\n").unwrap();
    fs::write(inner.join("app.log"), "MATCH_TOKEN\n").unwrap();
    fs::write(inner.join("cache.tmp"), "MATCH_TOKEN\n").unwrap();
    fs::write(inner.join("main.rs"), "MATCH_TOKEN\n").unwrap();

    let (_state, policy) = test_policy(&inner);
    let args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "MATCH_TOKEN",
        "limit": 50
    }))
    .unwrap();
    let res = search(&inner, Search::Grep(&args), &policy).unwrap();
    let paths: Vec<String> = res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(
        paths.iter().any(|p| p.ends_with("app.log")),
        "non-git grep must ignore ancestor .gitignore: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.ends_with("cache.tmp")),
        "non-git grep must respect local .gitignore: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with("main.rs")),
        "non-git grep must include main.rs: {paths:?}"
    );
}

fn test_sha256(bytes: &[u8]) -> String {
    crate::util::hash(bytes)
}

#[test]
fn wave2_10_patch_fuzzy_preserves_original_context_bytes_and_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let (_state, policy) = test_policy(dir.path());

    // 1. Fuzzy match (curly quotes, em-dash, trailing whitespace) preserves unmodified context bytes verbatim.
    let target = dir.path().join("doc.rs");
    let orig =
        "fn demo() {  \t\n    let s = \u{201C}hi\u{201D}; // a\u{2014}b\n    let x = 1;\n}\n";
    fs::write(&target, orig).unwrap();
    let patch_fuzzy = [
        "*** Begin Patch",
        "*** Update File: doc.rs",
        "@@",
        " fn demo() {",
        "     let s = \"hi\"; // a-b",
        "-    let x = 1;",
        "+    let x = 2;",
        " }",
        "*** End Patch",
    ]
    .join("\n");
    let p_fuzzy: PatchArgs =
        serde_json::from_value(serde_json::json!({ "patch": patch_fuzzy, "expected_sha256": { "doc.rs": test_sha256(orig.as_bytes()) } })).unwrap();
    let changes = patch::plan(dir.path(), &p_fuzzy, &policy).unwrap();
    assert_eq!(changes.len(), 1);
    let after = String::from_utf8(changes[0].after.clone().unwrap()).unwrap();
    assert_eq!(
        after,
        "fn demo() {  \t\n    let s = \u{201C}hi\u{201D}; // a\u{2014}b\n    let x = 2;\n}\n",
        "unmodified fuzzy-matched context lines must preserve exact original bytes"
    );

    // 2. Python indentation mismatch rejected with Conflict.
    let py = dir.path().join("a.py");
    fs::write(&py, "def f():\n    return 1\n").unwrap();
    let patch_indent = [
        "*** Begin Patch",
        "*** Update File: a.py",
        "@@",
        "-  return 1",
        "+  return 2",
        "*** End Patch",
    ]
    .join("\n");
    let p_indent: PatchArgs =
        serde_json::from_value(serde_json::json!({ "patch": patch_indent, "expected_sha256": { "a.py": test_sha256(b"def f():\n    return 1\n") } })).unwrap();
    let err_indent = match patch::plan(dir.path(), &p_indent, &policy) {
        Err(e) => e,
        Ok(_) => panic!("expected Conflict for Python indent mismatch"),
    };
    assert_eq!(err_indent.code, Code::Conflict);

    // 3. Ambiguous match rejected with AmbiguousMatch.
    let dup = dir.path().join("dup.py");
    fs::write(&dup, "x = 1\ny = 2\nx = 1\n").unwrap();
    let patch_amb = [
        "*** Begin Patch",
        "*** Update File: dup.py",
        "@@",
        "-x = 1",
        "+x = 9",
        "*** End Patch",
    ]
    .join("\n");
    let p_amb: PatchArgs =
        serde_json::from_value(serde_json::json!({ "patch": patch_amb, "expected_sha256": { "dup.py": test_sha256(b"x = 1\ny = 2\nx = 1\n") } })).unwrap();
    let err_amb = match patch::plan(dir.path(), &p_amb, &policy) {
        Err(e) => e,
        Ok(_) => panic!("expected AmbiguousMatch for duplicate context"),
    };
    assert_eq!(err_amb.code, Code::AmbiguousMatch);

    // 4. Pure EOF append works cleanly.
    let tail = dir.path().join("tail.txt");
    fs::write(&tail, "a\nb\n").unwrap();
    let patch_eof = [
        "*** Begin Patch",
        "*** Update File: tail.txt",
        "@@",
        "+c",
        "*** End of File",
        "*** End Patch",
    ]
    .join("\n");
    let p_eof: PatchArgs =
        serde_json::from_value(serde_json::json!({ "patch": patch_eof, "expected_sha256": { "tail.txt": test_sha256(b"a\nb\n") } })).unwrap();
    let eof_changes = patch::plan(dir.path(), &p_eof, &policy).unwrap();
    assert_eq!(
        String::from_utf8(eof_changes[0].after.clone().unwrap()).unwrap(),
        "a\nb\nc\n"
    );
}

#[test]
fn wave2_r2_render_blank_lines_consistent_between_fast_and_over_budget_paths() {
    let make_collected = || CollectedOutput {
        items: vec![
            OutputItem::Text {
                text: "a".to_string(),
            },
            OutputItem::Text {
                text: String::new(),
            },
            OutputItem::Text {
                text: "b".to_string(),
            },
        ],
        gaps: vec![],
    };
    // Fast path (budget >= 4 bytes for "a\n\nb") preserves internal blank-line Text("") matching CellOutput::render().
    let (fast_items, fast_truncated) = render_collected(make_collected(), 2, false, None);
    assert!(!fast_truncated);
    let fast_texts: Vec<&str> = fast_items
        .iter()
        .filter_map(|i| match i {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(fast_texts, vec!["a", "", "b"]);
}

#[tokio::test]
async fn wave2_r1_guards_survive_throwing_to_string_tag_and_array_getter() {
    let env = V8Env::new();
    let cm = &env.hand.code_mode;
    let principal = env.issue("wave2-r1-guards", &["read"]);
    let code = r#"
        const ta = new Uint8Array([1, 2, 3]);
        Object.defineProperty(ta, Symbol.toStringTag, {
            get() { throw new Error("boom-tag"); }
        });
        text(ta);
        const arr = [];
        Object.defineProperty(arr, 0, {
            enumerable: true,
            get() { throw new Error("boom-elem"); }
        });
        arr.length = 2;
        arr[1] = 42n;
        text(arr);
    "#;
    let out = cm
        .execute(
            Arc::new(env.hand.clone()),
            principal,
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
        .expect("Exec must not crash on throwing toStringTag or array getter");
    assert_eq!(out.status, CellStatus::Completed, "err={:?}", out.error);
    let joined = out
        .items
        .iter()
        .filter_map(|i| match i {
            OutputItem::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("TypedArray(3) [1, 2, 3]"), "got: {joined}");
    assert!(
        joined.contains("[Throws]") && joined.contains("42n"),
        "got: {joined}"
    );
}

#[test]
fn reply_proc_read_execution_failed_on_error_or_interrupted() {
    let make_receipt = |state, error| crate::terminal::ReadReceipt {
        id: "p_test".into(),
        pty: false,
        state,
        exit_code: Some(1),
        screen: None,
        stream: None,
        idle_ms: 0,
        dropped_bytes: 0,
        end_cursor: 0,
        error,
        terminal: crate::terminal::Record {
            terminal_id: uuid::Uuid::nil(),
            pty: false,
            owner: "o".into(),
            cwd: std::path::PathBuf::from("."),
            program: "sh".into(),
            pid: None,
            state,
            rows: 24,
            cols: 80,
            created_ms: 0,
            last_client_ms: 0,
            ended_ms: None,
            exit_code: Some(1),
            output_closed: true,
            output_expired: false,
            error: None,
            fingerprint: String::new(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        },
    };
    assert!(
        !crate::results::Reply::ProcRead(Box::new(make_receipt(
            crate::terminal::State::Exited,
            None,
        )))
        .execution_failed()
    );
    assert!(
        crate::results::Reply::ProcRead(Box::new(make_receipt(
            crate::terminal::State::Interrupted,
            None,
        )))
        .execution_failed()
    );
    assert!(
        crate::results::Reply::ProcRead(Box::new(make_receipt(
            crate::terminal::State::Running,
            Some(crate::error::Failure::new(
                crate::error::Code::Internal,
                "boom",
                "retry",
            )),
        )))
        .execution_failed()
    );
}

#[tokio::test]
async fn wait_proc_cancellable_paginates_without_losing_output_under_max_stream_bytes() {
    let d = tempfile::tempdir().unwrap();
    let terms = crate::terminal::Terminals::open(d.path()).unwrap();
    #[cfg(unix)]
    let open_args: crate::types::ProcOpenArgs = serde_json::from_value(serde_json::json!({
        "argv": ["sh", "-c", "sleep 0.2; i=0; while [ $i -lt 40 ]; do printf 'LINE%02d_XXXXXXXXXX\\n' $i; i=$((i+1)); done"],
        "pty": false
    }))
    .unwrap();
    #[cfg(windows)]
    let open_args: crate::types::ProcOpenArgs = serde_json::from_value(serde_json::json!({
        "argv": [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            "Start-Sleep -Milliseconds 200; [Console]::Out.Write(((0..39 | ForEach-Object { 'LINE{0:D2}_XXXXXXXXXX' -f $_ }) -join \"`r`n\") + \"`r`n\")"
        ],
        "pty": false
    }))
    .unwrap();
    let opened = terms.create("owner1", d.path(), open_args).unwrap();
    let pid = opened.proc_id();

    let mut collected = String::new();
    let mut pages = 0usize;
    for _ in 0..128 {
        let page = terms
            .wait_proc_cancellable("owner1", &pid, Some(2000), Some(128), None)
            .await
            .unwrap();
        pages += 1;
        if let Some(st) = page.stream.as_ref()
            && let Some(txt) = st.text.as_deref()
        {
            collected.push_str(txt);
        }
        if page.state == crate::terminal::State::Exited
            && page
                .stream
                .as_ref()
                .is_none_or(|st| st.next_cursor >= page.end_cursor)
        {
            break;
        }
    }
    assert!(pages >= 2, "expected multiple paginated reads, got {pages}");
    assert!(
        collected.contains("LINE00_XXXXXXXXXX"),
        "missing first line: {collected}"
    );
    assert!(
        collected.contains("LINE39_XXXXXXXXXX"),
        "missing last line: {collected}"
    );
}
