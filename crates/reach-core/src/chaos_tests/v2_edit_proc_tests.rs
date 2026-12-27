//! Deterministic chaos and property-based tests for Reach MCP v2.0.0:
//! 2. Tier-3 Dedent self-healing & multi-file atomic `Edit` rollback (`files::edit`)
//! 5. Directory AST outline 16 KiB hard cap & `Read(diff: true)` state machine (`files::read`)
//! 6. Persistent process `proc_*` + `Wait` / `Cancel` state machine (`terminal` + `engine`)

use super::prng_tests::Rng;
use crate::{
    Config,
    auth::{PathMode, Principal, Store},
    engine::Hand,
};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create tempdir");
    let canon = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    (dir, crate::policy::clean_path(&canon))
}

fn make_principal(dir: &Path) -> Principal {
    Principal {
        credential_id: "cred-v2-chaos".into(),
        id: "chaos-user".into(),
        scopes: vec!["*".into()],
        path_mode: PathMode::default(),
        roots: vec![dir.to_path_buf()],
        denied_paths: Vec::new(),
        default_cwd: Some(dir.to_path_buf()),
        request_default_cwd: None,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
        max_output_tokens: None,
        request_max_output_tokens: None,
        client_default_max_output_tokens: None,
    }
}

fn make_hand(dir: &Path) -> Hand {
    let home = crate::ReachHome::new(dir.join(".reach-data"));
    let mut cfg: Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "default_cwd": dir
    }))
    .expect("deserialize Config");
    cfg.bind_home(&home);
    cfg.default_cwd = dir.to_path_buf();
    Hand::open(cfg).expect("open Hand")
}

async fn exec_json(hand: &Hand, p: &Principal, name: &str, args: Value) -> Result<Value, String> {
    match hand.execute_for(p, name, args).await {
        Ok(reply) => {
            let v = serde_json::to_value(&reply).expect("serialize Reply");
            if reply.execution_failed() {
                let code = v["error"]["code"].as_str().unwrap_or("unknown").to_owned();
                Err(code)
            } else {
                Ok(v)
            }
        }
        Err(e) => Err(e.code.as_str().to_owned()),
    }
}

// ---------------------------------------------------------------------------
// 2A. Tier-3 Dedent self-healing on brace allowlist & ambiguity rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_tier3_dedent_brace_allowlist_and_ambiguity() {
    let seed = 0xdeed_0002_0000_0001_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal(&dir);

    const ALLOWED_EXTS: &[&str] = &["rs", "ts", "js", "go", "java", "cpp", "css", "json", "toml"];
    const BASE_INDENTS: &[&str] = &["  ", "    ", "      ", "\t", "\t  ", "        "];
    const QUERY_INDENTS: &[&str] = &["", " ", "   ", "\t\t"];

    // 1. Unique dedent hit across all 9 allowlisted extensions with randomized indent, EOL, trailing NL.
    for iter in 0..36 {
        let ext = ALLOWED_EXTS[iter % ALLOWED_EXTS.len()];
        let crlf = rng.gen_bool(1, 2);
        let trailing_nl = rng.gen_bool(1, 2);
        let old_ends_nl = rng.gen_bool(1, 2);
        let eol = if crlf { "\r\n" } else { "\n" };
        let base_indent = *rng.choose(BASE_INDENTS);
        let mut query_indent = *rng.choose(QUERY_INDENTS);
        if query_indent == base_indent {
            query_indent = "";
        }

        let tag = format!("v{iter}_{}", rng.ascii_ident(3, 7));
        let line_a = format!("alpha_{tag} = 1;");
        let line_b = format!("  beta_{tag} = 2;");
        let line_c = format!("gamma_{tag} = 3;");
        let new_a = format!("alpha_{tag} = 100;");
        let new_b = format!("  beta_{tag} = 200;");

        let mut content = format!(
            "header_{iter} {{{eol}{base_indent}{line_a}{eol}{base_indent}{line_b}{eol}{base_indent}{line_c}{eol}}}"
        );
        if trailing_nl {
            content.push_str(eol);
        }

        let fname = format!("dedent_{iter}.{ext}");
        let fpath = dir.join(&fname);
        fs::write(&fpath, &content).expect("write fixture");
        exec_json(&hand, &p, "Read", json!({"path": fname}))
            .await
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] Read {fname} failed: {e}"));

        // Query uses LF and different indentation; when `old_ends_nl` is true, ensure target has EOL.
        let mut old_string = format!("{query_indent}{line_a}\n{query_indent}{line_b}");
        let new_string = format!("{query_indent}{new_a}\n{query_indent}{new_b}");
        if old_ends_nl {
            old_string.push('\n');
        }

        let hits_before = hand.audit.telemetry().snapshot().dedent_edit_hits;
        let res = exec_json(
            &hand,
            &p,
            "Edit",
            json!({
                "path": fname,
                "old_string": old_string,
                "new_string": new_string
            }),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("[seed=0x{seed:x}, iter={iter}] dedent Edit failed on {fname}: {e}")
        });

        assert_eq!(
            res["success"], true,
            "[seed=0x{seed:x}, iter={iter}] Edit did not succeed on {fname}: {res}"
        );
        assert_eq!(
            res["files"][0]["matched_by"], "dedent",
            "[seed=0x{seed:x}, iter={iter}] expected matched_by=dedent on {fname}: {res}"
        );

        let hits_after = hand.audit.telemetry().snapshot().dedent_edit_hits;
        assert_eq!(
            hits_after,
            hits_before + 1,
            "[seed=0x{seed:x}, iter={iter}] dedent_edit_hits did not increment on {fname}"
        );

        let mut expected = format!(
            "header_{iter} {{{eol}{base_indent}{new_a}{eol}{base_indent}{new_b}{eol}{base_indent}{line_c}{eol}}}"
        );
        if trailing_nl {
            expected.push_str(eol);
        }
        let actual = fs::read_to_string(&fpath).expect("read edited file");
        assert_eq!(
            actual, expected,
            "[seed=0x{seed:x}, iter={iter}] dedent result mismatch on {fname} (crlf={crlf}, trailing_nl={trailing_nl}, old_ends_nl={old_ends_nl})"
        );
    }

    // 2. Ambiguous dedent (>= 2 matches at different depths) MUST fail and leave disk untouched.
    for iter in 0..18 {
        let ext = ALLOWED_EXTS[iter % ALLOWED_EXTS.len()];
        let crlf = rng.gen_bool(1, 2);
        let eol = if crlf { "\r\n" } else { "\n" };
        let dup_count = rng.gen_range(2, 5);
        let tag = format!("amb_{iter}_{}", rng.ascii_ident(3, 6));

        let mut content = format!("root_{iter} {{{eol}");
        for d in 0..dup_count {
            let indent = "  ".repeat(d + 1);
            content.push_str(&format!(
                "{indent}x_{tag} = 1;{eol}{indent}y_{tag} = 2;{eol}"
            ));
        }
        content.push_str(&format!("}}{eol}"));

        let fname = format!("ambig_{iter}.{ext}");
        let fpath = dir.join(&fname);
        fs::write(&fpath, &content).expect("write ambiguous fixture");
        exec_json(&hand, &p, "Read", json!({"path": fname}))
            .await
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] Read {fname} failed: {e}"));

        let hits_before = hand.audit.telemetry().snapshot().dedent_edit_hits;
        let replace_all = iter % 2 == 1;
        let err = exec_json(
            &hand,
            &p,
            "Edit",
            json!({
                "path": fname,
                "old_string": format!("x_{tag} = 1;\ny_{tag} = 2;"),
                "new_string": format!("x_{tag} = 9;\ny_{tag} = 9;"),
                "replace_all": replace_all
            }),
        )
        .await
        .expect_err(&format!(
            "[seed=0x{seed:x}, iter={iter}] ambiguous dedent on {fname} (replace_all={replace_all}) unexpectedly succeeded"
        ));

        assert_eq!(
            err, "ambiguous_match",
            "[seed=0x{seed:x}, iter={iter}] ambiguous dedent on {fname} (replace_all={replace_all}) must return ambiguous_match, got {err}"
        );
        assert_eq!(
            hand.audit.telemetry().snapshot().dedent_edit_hits,
            hits_before,
            "[seed=0x{seed:x}, iter={iter}] ambiguous dedent must not increment dedent_edit_hits"
        );
        assert_eq!(
            fs::read(&fpath).expect("read disk bytes"),
            content.as_bytes(),
            "[seed=0x{seed:x}, iter={iter}] ambiguous dedent modified disk bytes for {fname}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2B. Tier-3 Dedent 100% forbidden on indentation-sensitive & unknown extensions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_tier3_dedent_strictly_forbidden_on_indent_sensitive_and_unknown_exts() {
    let seed = 0xdeed_0002_0000_0002_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal(&dir);

    const FORBIDDEN_NAMES: &[&str] = &[
        "mod.py",
        "stub.pyi",
        "cfg.yaml",
        "cfg.yml",
        "Makefile",
        "rules.mk",
        "notes.txt",
        "README.md",
        "noextfile",
    ];

    let hits_before = hand.audit.telemetry().snapshot().dedent_edit_hits;

    for iter in 0..27 {
        let base_name = FORBIDDEN_NAMES[iter % FORBIDDEN_NAMES.len()];
        let fname = if base_name == "Makefile" {
            // Keep exact `Makefile` name inside a unique subdirectory.
            let sub = format!("mk_{iter}");
            fs::create_dir_all(dir.join(&sub)).expect("mkdir");
            format!("{sub}/Makefile")
        } else if let Some((stem, ext)) = base_name.split_once('.') {
            format!("{stem}_{iter}.{ext}")
        } else {
            format!("{base_name}_{iter}")
        };

        let crlf = rng.gen_bool(1, 2);
        let eol = if crlf { "\r\n" } else { "\n" };
        let indent = *rng.choose(&["  ", "    ", "\t", "      "]);
        let tag = format!("f{iter}_{}", rng.ascii_ident(3, 6));
        let original = format!(
            "block_{iter}:{eol}{indent}a_{tag} = 1{eol}{indent}b_{tag} = 2{eol}{indent}c_{tag} = 3{eol}"
        );

        let fpath = dir.join(&fname);
        fs::write(&fpath, &original).expect("write forbidden ext fixture");
        exec_json(&hand, &p, "Read", json!({"path": fname}))
            .await
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] Read {fname} failed: {e}"));

        let err = exec_json(
            &hand,
            &p,
            "Edit",
            json!({
                "path": fname,
                "old_string": format!("a_{tag} = 1\nb_{tag} = 2"),
                "new_string": format!("a_{tag} = 99\nb_{tag} = 99")
            }),
        )
        .await
        .expect_err(&format!(
            "[seed=0x{seed:x}, iter={iter}] forbidden dedent on {fname} unexpectedly succeeded"
        ));

        assert_eq!(
            err, "conflict",
            "[seed=0x{seed:x}, iter={iter}] dedent must be strictly forbidden on {fname}, got {err}"
        );
        assert_eq!(
            fs::read(&fpath).expect("read original bytes"),
            original.as_bytes(),
            "[seed=0x{seed:x}, iter={iter}] forbidden dedent altered bytes on disk for {fname}"
        );
        assert_eq!(
            hand.audit.telemetry().snapshot().dedent_edit_hits,
            hits_before,
            "[seed=0x{seed:x}, iter={iter}] forbidden extension {fname} must never increment dedent_edit_hits"
        );
    }
}

// ---------------------------------------------------------------------------
// 2C. Multi-file atomic Edit({ files: [...] }) rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_multifile_atomic_edit_rollback() {
    let seed = 0xdeed_0002_0000_0003_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal(&dir);

    for iter in 0..24 {
        let count = rng.gen_range(2, 13); // 2..=12 files
        let fail_idx = rng.next_usize(count);
        let failure_mode = rng.next_usize(4); // 0=missing old_string, 1=duplicate path, 2=unread OCC conflict, 3=missing file

        let batch_dir = dir.join(format!("batch_{iter}"));
        fs::create_dir_all(&batch_dir).expect("mkdir batch");

        let mut originals: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(count);
        let mut edits: Vec<Value> = Vec::with_capacity(count);

        for i in 0..count {
            let rel = format!("batch_{iter}/file_{i:02}.rs");
            let full = dir.join(&rel);
            let content = format!(
                "pub const VAL_{i}: i32 = {};\n// {}\n",
                iter * 100 + i,
                rng.utf8_text(4, 18).replace(['\r', '\n'], "_")
            );
            fs::write(&full, &content).expect("write batch file");
            originals.push((full, content.into_bytes()));

            // Skip Read on `fail_idx` only in failure_mode == 2 (unread OCC conflict).
            if !(failure_mode == 2 && i == fail_idx) {
                exec_json(&hand, &p, "Read", json!({"path": rel}))
                    .await
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] Read {rel} failed: {e}")
                    });
            }

            let entry = if i == fail_idx {
                match failure_mode {
                    0 => json!({
                        "path": rel,
                        "old_string": "DEFINITELY_NOT_IN_FILE",
                        "new_string": "BOOM"
                    }),
                    1 => {
                        let dup_target = if i == 0 {
                            format!("batch_{iter}/file_01.rs")
                        } else {
                            format!("batch_{iter}/file_00.rs")
                        };
                        // Same-path sequential merges are supported since v2.1.1; pass a
                        // conflicting expected_sha256 to verify atomic rollback on OCC mismatch.
                        json!({
                            "path": dup_target,
                            "old_string": "pub const",
                            "new_string": "const",
                            "expected_sha256": "deadbeefdeadbeef"
                        })
                    }
                    2 => json!({
                        "path": rel,
                        "old_string": format!("VAL_{i}"),
                        "new_string": format!("MOD_{i}")
                    }),
                    _ => json!({
                        "path": format!("batch_{iter}/does_not_exist_{i}.rs"),
                        "old_string": "ANY",
                        "new_string": "NONE"
                    }),
                }
            } else {
                json!({
                    "path": rel,
                    "old_string": format!("VAL_{i}"),
                    "new_string": format!("MOD_{i}")
                })
            };
            edits.push(entry);
        }

        let err = exec_json(&hand, &p, "Edit", json!({ "files": edits }))
            .await
            .expect_err(&format!(
                "[seed=0x{seed:x}, iter={iter}] expected batch failure (count={count}, fail_idx={fail_idx}, mode={failure_mode})"
            ));
        let expected_ok = match failure_mode {
            0 => err == "conflict",
            1 => err == "invalid_arguments" || err == "conflict",
            2 => err == "invalid_arguments" || err == "conflict",
            _ => err == "not_found" || err == "conflict",
        };
        assert!(
            expected_ok,
            "[seed=0x{seed:x}, iter={iter}] unexpected error code {err:?} for mode={failure_mode}"
        );

        // Every single file on disk must be 100% byte-for-byte unchanged.
        for (i, (path, orig_bytes)) in originals.iter().enumerate() {
            let disk_bytes = fs::read(path).expect("read after rollback");
            assert_eq!(
                &disk_bytes, orig_bytes,
                "[seed=0x{seed:x}, iter={iter}] atomic rollback violated on file index {i} (fail_idx={fail_idx}, mode={failure_mode})"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 5A. Directory AST outline 16 KiB hard cap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_dir_outline_16k_hard_cap() {
    let seed = 0x0005_a570_0000_0001_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal(&dir);

    const UNICODE_TAGS: &[&str] = &["模块", "函数", "テスト", "모듈", "café", "🚀core"];

    for (iter, &file_count) in [55usize, 140, 260].iter().enumerate() {
        let sub_name = format!("outline_tree_{iter}");
        let sub = dir.join(&sub_name);
        fs::create_dir_all(&sub).expect("mkdir outline tree");

        for i in 0..file_count {
            let nested = if i % 5 == 0 {
                let d = sub.join(format!("pkg_{}", i % 7));
                fs::create_dir_all(&d).expect("mkdir nested");
                d
            } else {
                sub.clone()
            };
            let utag = *rng.choose(UNICODE_TAGS);
            match i % 4 {
                0 => {
                    let n_fns = rng.gen_range(2, 5);
                    let (src, _) = rng.rust_fixture(n_fns);
                    let name = format!("rs_{i:03}_{utag}_long_module_name.rs");
                    fs::write(nested.join(name), src).expect("write rs");
                }
                1 => {
                    let n_fns = rng.gen_range(2, 5);
                    let (src, _) = rng.js_fixture(n_fns);
                    let name = format!("js_{i:03}_{utag}_long_module_name.js");
                    fs::write(nested.join(name), src).expect("write js");
                }
                2 => {
                    let n_fns = rng.gen_range(2, 5);
                    let (src, _) = rng.python_fixture(n_fns);
                    let name = format!("py_{i:03}_{utag}_long_module_name.py");
                    fs::write(nested.join(name), src).expect("write py");
                }
                _ => {
                    let name = format!("ts_{i:03}_{utag}_long_module_name.ts");
                    fs::write(
                        nested.join(name),
                        format!(
                            "export interface Item_{i} {{ id: number; label: string; }}\nexport function compute_{i}(x: number): number {{ return x + {i}; }}\n"
                        ),
                    )
                    .expect("write ts");
                }
            }
        }

        let outline = exec_json(
            &hand,
            &p,
            "Read",
            json!({ "path": sub_name, "outline": true, "depth": 3 }),
        )
        .await
        .unwrap_or_else(|e| {
            panic!("[seed=0x{seed:x}, iter={iter}] Read(outline: true) failed: {e}")
        });

        let json_bytes = serde_json::to_vec(&outline)
            .expect("serialize DirOutline")
            .len();
        assert!(
            json_bytes <= 16 * 1024,
            "[seed=0x{seed:x}, iter={iter}] DirOutline JSON {json_bytes} B exceeded 16 KiB cap (files={file_count})"
        );

        #[cfg(feature = "ast")]
        {
            if file_count >= 140 {
                assert_eq!(
                    outline["truncated"], true,
                    "[seed=0x{seed:x}, iter={iter}] expected truncated=true for {file_count} source files"
                );
                assert!(
                    json_bytes >= 1024,
                    "[seed=0x{seed:x}, iter={iter}] truncated DirOutline unexpectedly tiny ({json_bytes} B)"
                );
            }
            let files = outline["files"].as_array().unwrap_or_else(|| {
                panic!(
                    "[seed=0x{seed:x}, iter={iter}] missing files array in DirOutline: {outline}"
                )
            });
            assert!(
                !files.is_empty(),
                "[seed=0x{seed:x}, iter={iter}] expected non-empty AST files in DirOutline"
            );
            let has_symbols = files
                .iter()
                .any(|f| f["symbols"].as_array().is_some_and(|s| !s.is_empty()));
            assert!(
                has_symbols,
                "[seed=0x{seed:x}, iter={iter}] expected extracted AST symbols in DirOutline"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 5B. Read(diff: true) state machine
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_read_diff_state_machine() {
    let seed = 0x0005_d1ff_0000_0002_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal(&dir);

    for iter in 0..16 {
        let crlf = rng.gen_bool(1, 2);
        let sep = if crlf { "\r\n" } else { "\n" };
        let line_count = rng.gen_range(12, 35);
        let mut lines: Vec<String> = (0..line_count)
            .map(|i| format!("fn item_{i:02}() {{ /* {} */ }}", rng.ascii_ident(4, 10)))
            .collect();

        let fname = format!("diff_target_{iter}.rs");
        let fpath = dir.join(&fname);
        fs::write(&fpath, format!("{}{sep}", lines.join(sep))).expect("write initial");

        // Initial Read seeds SnapshotCache.
        exec_json(&hand, &p, "Read", json!({ "path": fname }))
            .await
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] initial Read failed: {e}"));

        // Unchanged -> `unchanged: true`
        let u0 = exec_json(&hand, &p, "Read", json!({ "path": fname, "diff": true }))
            .await
            .unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] initial Read(diff:true) failed: {e}")
            });
        assert_eq!(
            u0["unchanged"], true,
            "[seed=0x{seed:x}, iter={iter}] initial Read(diff:true) should be unchanged: {u0}"
        );

        // Apply 3 randomized mutation steps in sequence.
        for step in 0..3 {
            let idx = rng.next_usize(lines.len());
            let marker = format!("PATCHED_{iter}_{step}_{}", rng.ascii_ident(4, 8));
            match rng.next_usize(3) {
                0 => lines[idx] = format!("fn item_{idx:02}() {{ println!(\"{marker}\"); }}"),
                1 => lines.insert(idx, format!("// inserted {marker}")),
                _ => {
                    lines[idx] = format!("// 中文🚀 {marker}");
                }
            }
            fs::write(&fpath, format!("{}{sep}", lines.join(sep))).expect("write mutated");

            let d = exec_json(&hand, &p, "Read", json!({ "path": fname, "diff": true }))
                .await
                .unwrap_or_else(|e| {
                    panic!("[seed=0x{seed:x}, iter={iter}] step={step} Read(diff:true) failed: {e}")
                });
            assert_ne!(
                d["unchanged"], true,
                "[seed=0x{seed:x}, iter={iter}] step={step} mutated file must not return unchanged=true: {d}"
            );
            let diff_text = d["diff"].as_str().unwrap_or_else(|| {
                panic!(
                    "[seed=0x{seed:x}, iter={iter}] step={step} expected ReadEntry::Diff with string `diff`, got: {d}"
                )
            });
            assert!(
                diff_text.contains("@@") && diff_text.contains(&marker),
                "[seed=0x{seed:x}, iter={iter}] step={step} expected unified diff with {marker}, got: {d}"
            );

            // Consecutive second Read(diff: true) hits the refreshed snapshot -> `unchanged: true`.
            let u1 = exec_json(&hand, &p, "Read", json!({ "path": fname, "diff": true }))
                .await
                .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] step={step} second Read(diff:true) failed: {e}"));
            assert_eq!(
                u1["unchanged"], true,
                "[seed=0x{seed:x}, iter={iter}] step={step} second consecutive Read(diff:true) must be unchanged: {u1}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Persistent process `proc_*` + `Wait` / `Cancel` state machine
// ---------------------------------------------------------------------------

async fn mcp_call(
    app: &Router,
    token: &str,
    name: &str,
    arguments: Value,
    seed: u64,
    iter: usize,
) -> Value {
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            })
            .to_string(),
        ))
        .expect("build mcp request");
    let resp = app.clone().oneshot(req).await.expect("oneshot mcp");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "[seed=0x{seed:x}, iter={iter}] MCP HTTP status must be 200 for {name}"
    );
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("parse json-rpc response")
}

fn mcp_result_text(resp: &Value) -> String {
    resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

#[tokio::test]
async fn fuzz_proc_lifecycle_wait_cancel_and_encodings() {
    let seed = 0x0006_940c_0000_0001_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();

    // Provision an authenticated token + Router backed by Hand so we test real Wait/Cancel MCP routing.
    let auth_path = dir.join(".reach-data/credentials.json");
    fs::create_dir_all(auth_path.parent().expect("parent")).expect("mkdir auth");
    let mut store = Store::default();
    let (_, token) = store
        .issue("proc-user", "Proc User", vec!["*".into()], Some(600))
        .expect("issue token");
    store.save(&auth_path).expect("save auth");
    let mut p = store.authenticate(&token).expect("authenticate");
    p.roots = vec![dir.clone()];
    p.default_cwd = Some(dir.clone());

    let hand = make_hand(&dir);
    let app = crate::http::router(hand.clone(), CancellationToken::new());

    for iter in 0..4 {
        #[cfg(windows)]
        let open_args = json!({
            "argv": [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-Command",
                "while ($null -ne ($line = [Console]::In.ReadLine())) { [Console]::Out.WriteLine($line); [Console]::Out.Flush() }"
            ],
            "pty": false
        });
        #[cfg(not(windows))]
        let open_args = json!({
            "command": "cat",
            "pty": false
        });

        let opened = exec_json(&hand, &p, "ProcOpen", open_args)
            .await
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] ProcOpen failed: {e}"));
        let pid = opened["id"]
            .as_str()
            .unwrap_or_else(|| panic!("[seed=0x{seed:x}, iter={iter}] missing proc id: {opened}"))
            .to_owned();
        assert!(
            pid.starts_with("p_"),
            "[seed=0x{seed:x}, iter={iter}] proc id must start with p_: {pid}"
        );
        let orig_rows = opened.get("rows").cloned();
        let orig_cols = opened.get("cols").cloned();

        // Active proc must appear in default Wait({}).
        let wait_active = mcp_call(&app, &token, "Wait", json!({}), seed, iter).await;
        assert_eq!(
            wait_active["result"]["isError"], false,
            "[seed=0x{seed:x}, iter={iter}] Wait({{}}) failed: {wait_active}"
        );
        assert!(
            mcp_result_text(&wait_active).contains(&pid),
            "[seed=0x{seed:x}, iter={iter}] active proc {pid} missing from Wait({{}}): {wait_active}"
        );

        let mut cursor: u64 = 0;
        let mut expected_tokens: Vec<String> = Vec::new();
        let mut plain_accum = String::new();
        let send_wait_ms: u64 = if cfg!(windows) { 10_000 } else { 5_000 };

        // Multi-step randomized proc_send(wait_ms) + proc_read(cursor, encoding) + Wait({ id })
        for step in 0..3 {
            let msg = format!("msg_{iter}_{step}_{}", rng.ascii_ident(4, 8));
            expected_tokens.push(msg.clone());

            let sent = exec_json(
                &hand,
                &p,
                "ProcSend",
                json!({
                    "id": pid,
                    "text": format!("{msg}\n"),
                    "wait_ms": send_wait_ms
                }),
            )
            .await
            .unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] step={step} ProcSend failed: {e}")
            });

            // Default encoding is plaintext: `stream.text` present, `data_base64` omitted.
            let stream = &sent["stream"];
            assert!(
                stream.get("data_base64").is_none(),
                "[seed=0x{seed:x}, iter={iter}] step={step} default ProcSend must omit data_base64: {sent}"
            );
            let sent_txt = stream["text"].as_str().unwrap_or_else(|| {
                panic!(
                    "[seed=0x{seed:x}, iter={iter}] step={step} default ProcSend must return stream.text: {sent}"
                )
            });
            plain_accum.push_str(sent_txt);

            // Read incrementally in default plaintext mode and verify monotonic cursor & read-only dims.
            let read_plain = exec_json(
                &hand,
                &p,
                "ProcRead",
                json!({ "id": pid, "cursor": cursor, "wait_ms": 500 }),
            )
            .await
            .unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] step={step} ProcRead(text) failed: {e}")
            });
            assert!(
                read_plain["stream"].get("data_base64").is_none(),
                "[seed=0x{seed:x}, iter={iter}] step={step} default ProcRead must omit data_base64: {read_plain}"
            );
            let read_txt = read_plain["stream"]["text"].as_str().unwrap_or_else(|| {
                panic!(
                    "[seed=0x{seed:x}, iter={iter}] step={step} default ProcRead must include text: {read_plain}"
                )
            });
            plain_accum.push_str(read_txt);
            assert_eq!(
                read_plain.get("rows"),
                orig_rows.as_ref(),
                "[seed=0x{seed:x}, iter={iter}] step={step} ProcRead mutated rows"
            );
            assert_eq!(
                read_plain.get("cols"),
                orig_cols.as_ref(),
                "[seed=0x{seed:x}, iter={iter}] step={step} ProcRead mutated cols"
            );
            let next_c = read_plain["stream"]["next_cursor"]
                .as_u64()
                .unwrap_or_else(|| {
                    panic!("[seed=0x{seed:x}, iter={iter}] step={step} missing next_cursor: {read_plain}")
                });
            assert!(
                next_c >= cursor,
                "[seed=0x{seed:x}, iter={iter}] step={step} cursor regressed: {next_c} < {cursor}"
            );
            cursor = next_c;

            // Explicit `encoding: "base64"` from cursor 0 returns `data_base64` and omits `text`.
            // Poll briefly in case slow Windows PowerShell stdout is still flushing.
            let mut last_decoded = String::new();
            let mut found_msg = false;
            for attempt in 0..10 {
                let read_b64 = exec_json(
                    &hand,
                    &p,
                    "ProcRead",
                    json!({ "id": pid, "cursor": 0, "encoding": "base64" }),
                )
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "[seed=0x{seed:x}, iter={iter}] step={step} ProcRead(base64) failed: {e}"
                    )
                });
                assert!(
                    read_b64["stream"].get("text").is_none(),
                    "[seed=0x{seed:x}, iter={iter}] step={step} base64 ProcRead must omit text: {read_b64}"
                );
                let b64 = read_b64["stream"]["data_base64"]
                    .as_str()
                    .unwrap_or_else(|| {
                        panic!(
                            "[seed=0x{seed:x}, iter={iter}] step={step} missing data_base64: {read_b64}"
                        )
                    });
                let decoded_bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] step={step} invalid base64: {e}")
                    });
                last_decoded = String::from_utf8_lossy(&decoded_bytes).into_owned();
                if last_decoded.contains(&msg) {
                    found_msg = true;
                    break;
                }
                if attempt + 1 < 10 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
            assert!(
                found_msg,
                "[seed=0x{seed:x}, iter={iter}] step={step} decoded base64 stream missing {msg:?}: {last_decoded:?}"
            );
            for tok in &expected_tokens {
                assert!(
                    last_decoded.contains(tok),
                    "[seed=0x{seed:x}, iter={iter}] step={step} cumulative base64 stream missing {tok:?}: {last_decoded:?}"
                );
            }
            if !plain_accum.contains(&msg) {
                let catchup = exec_json(
                    &hand,
                    &p,
                    "ProcRead",
                    json!({ "id": pid, "cursor": cursor, "wait_ms": 500 }),
                )
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "[seed=0x{seed:x}, iter={iter}] step={step} catchup ProcRead(text) failed: {e}"
                    )
                });
                if let Some(txt) = catchup["stream"]["text"].as_str() {
                    plain_accum.push_str(txt);
                }
                if let Some(next_c) = catchup["stream"]["next_cursor"].as_u64() {
                    cursor = cursor.max(next_c);
                }
            }
            assert!(
                plain_accum.contains(&msg),
                "[seed=0x{seed:x}, iter={iter}] step={step} plaintext stream missing echoed {msg:?}: {plain_accum:?}"
            );
        }

        // Outer `Wait({ id: "p_*", wait_ms: 100 })` works on active proc.
        let wait_by_id = mcp_call(
            &app,
            &token,
            "Wait",
            json!({ "id": pid, "wait_ms": 100 }),
            seed,
            iter,
        )
        .await;
        assert_eq!(
            wait_by_id["result"]["isError"], false,
            "[seed=0x{seed:x}, iter={iter}] Wait({{ id: {pid} }}) failed: {wait_by_id}"
        );
        assert!(
            mcp_result_text(&wait_by_id).contains(&pid),
            "[seed=0x{seed:x}, iter={iter}] Wait({{ id }}) output missing {pid}: {wait_by_id}"
        );

        // Cancel({ id: "p_*" }) terminates the process.
        let cancel_res = mcp_call(&app, &token, "Cancel", json!({ "id": pid }), seed, iter).await;
        assert_eq!(
            cancel_res["result"]["isError"], false,
            "[seed=0x{seed:x}, iter={iter}] Cancel({{ id: {pid} }}) failed: {cancel_res}"
        );
        // Poll up to 5s for process exit state to settle (avoids Windows CI runner timing flakes).
        let mut settled = false;
        let mut last_wait_after_txt = String::new();
        for _ in 0..100 {
            let wait_after = mcp_call(&app, &token, "Wait", json!({}), seed, iter).await;
            last_wait_after_txt = mcp_result_text(&wait_after);
            if !last_wait_after_txt.contains(&pid) {
                settled = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            settled,
            "[seed=0x{seed:x}, iter={iter}] closed proc {pid} leaked into default Wait({{}}):\n{last_wait_after_txt}"
        );
        let wait_closed = mcp_call(
            &app,
            &token,
            "Wait",
            json!({ "include_closed": true }),
            seed,
            iter,
        )
        .await;
        assert_eq!(
            wait_closed["result"]["isError"], false,
            "[seed=0x{seed:x}, iter={iter}] Wait({{ include_closed: true }}) failed: {wait_closed}"
        );
        let wait_closed_txt = mcp_result_text(&wait_closed);
        assert!(
            wait_closed_txt.contains(&pid),
            "[seed=0x{seed:x}, iter={iter}] closed proc {pid} missing from Wait({{ include_closed: true }}):\n{wait_closed_txt}"
        );
    }
}
