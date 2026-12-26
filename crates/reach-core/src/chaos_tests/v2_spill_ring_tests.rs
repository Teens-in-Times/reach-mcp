//! Deterministic chaos and property-based tests for Reach MCP v2.0.0:
//! 1. Spill-to-Store `_out_N` isolated FIFO ring, Head+Tail truncation, and same-cell `InjectSpill`
//! 3. Shell terminal noise cleaning (`jobs::clean_terminal_noise`)
//! 4. Unified ID space (`c_*` / `p_*` / UUID) and dual-format `InputsArg` / `ExecArgs`

use super::prng_tests::Rng;
use crate::{
    Config,
    auth::{PathMode, Principal},
    code_mode::{
        ExecArgs, OutputItem,
        output::{OutputBuffer, truncate_head_tail},
        store::{MAX_SPILL_BYTES, MAX_SPILL_SLOTS, StoreRegistry, get_spill, spill_text_entry},
    },
    engine::Hand,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::{
    collections::{HashMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("create tempdir");
    let canon = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    (dir, crate::policy::clean_path(&canon))
}

fn issue_principals(dir: &Path, users: &[(&str, &str)]) -> Vec<Principal> {
    let auth_path = dir.join(".reach-data/credentials.json");
    fs::create_dir_all(auth_path.parent().expect("auth parent")).expect("mkdir auth");
    let mut store = crate::auth::Store::default();
    let mut tokens = Vec::with_capacity(users.len());
    for &(uid, label) in users {
        let (_, tok) = store
            .issue(uid, label, vec!["*".into()], Some(600))
            .expect("issue token");
        tokens.push(tok);
    }
    store.save(&auth_path).expect("save auth");
    tokens
        .into_iter()
        .map(|tok| {
            let mut p = store.authenticate(&tok).expect("auth token");
            p.roots = vec![dir.to_path_buf()];
            p.default_cwd = Some(dir.to_path_buf());
            p
        })
        .collect()
}

fn make_principal(cred_id: &str, user_id: &str, dir: &Path) -> Principal {
    Principal {
        credential_id: cred_id.to_owned(),
        id: user_id.to_owned(),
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

fn make_hand(dir: &Path) -> Arc<Hand> {
    let home = crate::ReachHome::new(dir.join(".reach-data"));
    let mut cfg: Config = serde_json::from_value(json!({
        "listen": "127.0.0.1:0",
        "default_cwd": dir
    }))
    .expect("deserialize test Config");
    cfg.bind_home(&home);
    cfg.default_cwd = dir.to_path_buf();
    Arc::new(Hand::open(cfg).expect("open Hand"))
}

fn extract_cell_body(rendered: &str) -> &str {
    rendered
        .split_once("Output:\n")
        .map(|(_, body)| body)
        .unwrap_or(rendered)
}

// ---------------------------------------------------------------------------
// 1A. Spill-to-Store `_out_N` 4-slot FIFO ring, 1 MiB UTF-8 cap, cross-cred isolation
// ---------------------------------------------------------------------------

#[test]
fn fuzz_spill_ring_fifo_cap_utf8_boundary_and_credential_isolation() {
    let seed = 0x5911_0001_0002_0001_u64;
    let mut rng = Rng::new(seed);

    let stores = Arc::new(Mutex::new(StoreRegistry::default()));
    let creds = ["cred-alpha", "cred-beta", "cred-gamma"];
    let mut expected_rings: HashMap<&str, VecDeque<(String, String)>> = HashMap::new();
    let mut seq_by_cred: HashMap<&str, u64> = HashMap::new();

    for iter in 0..120 {
        let cred = *rng.choose(&creds);
        let other = *creds
            .iter()
            .find(|&&c| c != cred)
            .expect("at least two creds");

        // Build either a normal UTF-8 payload or an oversized > 1 MiB multi-byte UTF-8 payload.
        let payload = if iter % 15 == 0 {
            // Craft payload just above 1 MiB with 3-byte CJK and 4-byte emoji straddling the boundary.
            let prefix_len = MAX_SPILL_BYTES.saturating_sub(rng.gen_range(1, 20));
            let mut s = "a".repeat(prefix_len);
            let tail_unit = *rng.choose(&["中文测试", "🚀🦀🧪🔥", "éüñß"]);
            for _ in 0..16 {
                s.push_str(tail_unit);
            }
            s
        } else {
            rng.utf8_text(1, 256)
        };

        let (key, raw, bytes) = spill_text_entry(&stores, cred, &payload).unwrap_or_else(|| {
            panic!("[seed=0x{seed:x}, iter={iter}] spill_text_entry returned None")
        });

        let seq = seq_by_cred.entry(cred).or_insert(0);
        *seq += 1;
        let expected_key = format!("_out_{}", *seq);
        assert_eq!(
            key, expected_key,
            "[seed=0x{seed:x}, iter={iter}] unexpected spill key sequence for {cred}"
        );
        assert_eq!(
            bytes,
            raw.get().len(),
            "[seed=0x{seed:x}, iter={iter}] reported bytes mismatch"
        );

        assert!(
            bytes <= MAX_SPILL_BYTES,
            "[seed=0x{seed:x}, iter={iter}] serialized spill JSON len {bytes} exceeded MAX_SPILL_BYTES {MAX_SPILL_BYTES}"
        );
        let decoded: String = serde_json::from_str(raw.get()).unwrap_or_else(|e| {
            panic!("[seed=0x{seed:x}, iter={iter}] spilled raw json invalid: {e}")
        });
        assert!(
            decoded.len() <= MAX_SPILL_BYTES,
            "[seed=0x{seed:x}, iter={iter}] spilled UTF-8 len {} exceeded MAX_SPILL_BYTES {MAX_SPILL_BYTES}",
            decoded.len()
        );
        assert!(
            payload.starts_with(&decoded),
            "[seed=0x{seed:x}, iter={iter}] truncated spill is not a valid prefix of input"
        );
        if payload.len() <= MAX_SPILL_BYTES {
            assert_eq!(
                decoded, payload,
                "[seed=0x{seed:x}, iter={iter}] non-oversized spill altered payload"
            );
        } else {
            // Truncation must be maximal up to the nearest UTF-8 char boundary (within 3 bytes).
            assert!(
                MAX_SPILL_BYTES - bytes < 4,
                "[seed=0x{seed:x}, iter={iter}] UTF-8 boundary truncation left {} unused serialized bytes",
                MAX_SPILL_BYTES - bytes
            );
        }

        let ring = expected_rings.entry(cred).or_default();
        if ring.len() >= MAX_SPILL_SLOTS {
            let (evicted_key, _) = ring.pop_front().expect("ring non-empty");
            assert!(
                get_spill(&stores, cred, &evicted_key).is_none(),
                "[seed=0x{seed:x}, iter={iter}] evicted slot {evicted_key} still readable for {cred}"
            );
        }
        ring.push_back((key.clone(), decoded));

        // Verify all retained slots in `cred` match exact decoded payloads.
        for (rk, rv) in ring.iter() {
            let (got_raw, _) = get_spill(&stores, cred, rk).unwrap_or_else(|| {
                panic!("[seed=0x{seed:x}, iter={iter}] retained spill {rk} missing for {cred}")
            });
            let got_str: String = serde_json::from_str(got_raw.get()).expect("valid json");
            assert_eq!(
                &got_str, rv,
                "[seed=0x{seed:x}, iter={iter}] retained spill {rk} payload mismatch for {cred}"
            );
        }

        // Cross-credential isolation: if `other` has not yet reached this `_out_N` seq, it must not read it;
        // and if `other` has a slot with the same name, its value must be `other`'s own payload.
        let other_expected = expected_rings
            .get(other)
            .and_then(|r| r.iter().find(|(k, _)| k == &key).map(|(_, v)| v.clone()));
        let other_got = get_spill(&stores, other, &key)
            .map(|(r, _)| serde_json::from_str::<String>(r.get()).expect("valid json"));
        assert_eq!(
            other_got, other_expected,
            "[seed=0x{seed:x}, iter={iter}] cross-credential spill leak between {cred} and {other} on {key}"
        );
    }

    // Dense JSON-escape payload (NUL + quotes -> up to 6x JSON expansion) must stay <= MAX_SPILL_BYTES serialized.
    let dense_escape = "\x00\"".repeat(MAX_SPILL_BYTES / 2 + 128);
    let (_, raw_esc, esc_bytes) = spill_text_entry(&stores, "cred-escape", &dense_escape)
        .unwrap_or_else(|| {
            panic!("[seed=0x{seed:x}, iter=999] spill_text_entry returned None on dense escape")
        });
    assert!(
        esc_bytes <= MAX_SPILL_BYTES,
        "[seed=0x{seed:x}, iter=999] dense-escape serialized spill {esc_bytes} B exceeded MAX_SPILL_BYTES {MAX_SPILL_BYTES}"
    );
    let esc_decoded: String = serde_json::from_str(raw_esc.get())
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=999] dense-escape json invalid: {e}"));
    assert!(
        dense_escape.starts_with(&esc_decoded) && !esc_decoded.is_empty(),
        "[seed=0x{seed:x}, iter=999] dense-escape decoded string is not a valid non-empty prefix"
    );
}

#[tokio::test]
async fn fuzz_spill_ring_interleaved_with_user_store_and_manual_out_key() {
    let seed = 0x5911_0001_0002_0002_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let mut principals = issue_principals(&dir, &[("alice", "Alice"), ("bob", "Bob")]);
    let p_b = principals.pop().expect("bob");
    let p_a = principals.pop().expect("alice");
    let hand = make_hand(&dir);

    let mut user_model_a: BTreeMap<String, String> = BTreeMap::new();
    let mut user_model_b: BTreeMap<String, String> = BTreeMap::new();
    let mut spill_ring_a: VecDeque<(String, String)> = VecDeque::new();
    let mut spill_ring_b: VecDeque<(String, String)> = VecDeque::new();

    for iter in 0..24 {
        let is_a = rng.gen_bool(1, 2);
        let (p, other_p, user_model, ring, other_ring) = if is_a {
            (
                &p_a,
                &p_b,
                &mut user_model_a,
                &mut spill_ring_a,
                &spill_ring_b,
            )
        } else {
            (
                &p_b,
                &p_a,
                &mut user_model_b,
                &mut spill_ring_b,
                &spill_ring_a,
            )
        };

        let op = rng.next_usize(4);
        match op {
            0 => {
                // User store() via V8 cell
                let k = format!("ukey_{}", rng.next_usize(6));
                let v = format!("val_{iter}_{}", rng.ascii_ident(3, 8));
                let code = format!(
                    "store({}, {}); return load({});",
                    serde_json::to_string(&k).expect("serialize json"),
                    serde_json::to_string(&v).expect("serialize json"),
                    serde_json::to_string(&k).expect("serialize json")
                );
                let out = hand
                    .code_mode
                    .execute(
                        hand.clone(),
                        p.clone(),
                        false,
                        ExecArgs {
                            code,
                            yield_ms: Some(10_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] store cell failed: {e}")
                    });
                let rendered = out.render().0;
                let body = extract_cell_body(&rendered).trim();
                assert_eq!(
                    body, v,
                    "[seed=0x{seed:x}, iter={iter}] store/load mismatch: {rendered}"
                );
                user_model.insert(k, v);
            }
            1 | 2 => {
                // Spill into this credential's `_out_N` ring (never evicts user store keys)
                let payload = format!(
                    "spill_{}_{}_{}",
                    p.credential_id,
                    iter,
                    rng.utf8_text(4, 32)
                );
                let spill_key = hand
                    .code_mode
                    .spill_text(&p.credential_id, &payload)
                    .unwrap_or_else(|| {
                        panic!("[seed=0x{seed:x}, iter={iter}] spill_text returned None")
                    });
                let evicted_key = if ring.len() >= MAX_SPILL_SLOTS {
                    ring.pop_front().map(|(k, _)| k)
                } else {
                    None
                };
                ring.push_back((spill_key.clone(), payload));

                // Verify user keys, live spills, and evicted slot absence in a V8 cell,
                // and other credential cannot read this credential's spill unless it has its own.
                let mut checks = Vec::new();
                if let Some(evk) = evicted_key {
                    checks.push(format!(
                        "if (load({k}) !== undefined) throw new Error('evicted spill still visible: ' + {k});",
                        k = serde_json::to_string(&evk).expect("serialize json")
                    ));
                }
                for (uk, uv) in user_model.iter() {
                    checks.push(format!(
                        "if (load({k}) !== {v}) throw new Error('user key lost: ' + {k});",
                        k = serde_json::to_string(uk).expect("serialize json"),
                        v = serde_json::to_string(uv).expect("serialize json")
                    ));
                }
                for (sk, sv) in ring.iter() {
                    checks.push(format!(
                        "if (load({k}) !== {v}) throw new Error('spill mismatch: ' + {k});",
                        k = serde_json::to_string(sk).expect("serialize json"),
                        v = serde_json::to_string(sv).expect("serialize json")
                    ));
                }
                checks.push("return 'OK';".to_owned());
                let out = hand
                    .code_mode
                    .execute(
                        hand.clone(),
                        p.clone(),
                        false,
                        ExecArgs {
                            code: checks.join("\n"),
                            yield_ms: Some(10_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] verify cell failed: {e}")
                    });
                let rendered = out.render().0;
                assert!(
                    !out.is_error() && extract_cell_body(&rendered).trim() == "OK",
                    "[seed=0x{seed:x}, iter={iter}] store/spill invariant failed: {rendered}"
                );

                // Cross-credential check in V8 for `other_p`
                let other_expected = other_ring
                    .iter()
                    .find(|(k, _)| k == &spill_key)
                    .map(|(_, v)| v.clone());
                let check_other = format!(
                    "const v = load({}); return JSON.stringify(v === undefined ? null : v);",
                    serde_json::to_string(&spill_key).expect("serialize json")
                );
                let other_out = hand
                    .code_mode
                    .execute(
                        hand.clone(),
                        other_p.clone(),
                        false,
                        ExecArgs {
                            code: check_other,
                            yield_ms: Some(10_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] other cell failed: {e}")
                    });
                let other_rendered = other_out.render().0;
                let got_val: Value =
                    serde_json::from_str(extract_cell_body(&other_rendered).trim()).unwrap_or_else(
                        |e| panic!("[seed=0x{seed:x}, iter={iter}] bad json {e}: {other_rendered}"),
                    );
                assert_eq!(
                    got_val.as_str().map(str::to_owned),
                    other_expected,
                    "[seed=0x{seed:x}, iter={iter}] cross-cred V8 leak on {spill_key}"
                );
            }
            _ => {
                // Attempt manual `store("_out_1", "poison")` and verify it never corrupts the spill ring.
                let attempt = hand
                    .code_mode
                    .execute(
                        hand.clone(),
                        p.clone(),
                        false,
                        ExecArgs {
                            code: "store('_out_1', 'POISON_USER_OVERWRITE'); return 'STORED';"
                                .to_owned(),
                            yield_ms: Some(10_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] manual _out_1 cell failed: {e}")
                    });
                assert!(
                    attempt.is_error()
                        && attempt
                            .error
                            .as_deref()
                            .is_some_and(|e| e.contains("_out_") && e.contains("reserved")),
                    "[seed=0x{seed:x}, iter={iter}] manual store('_out_1') must be rejected as reserved, got: {:?}",
                    attempt.error
                );

                // In a fresh cell, `_out_1` must either be the genuine spill entry or undefined — never POISON.
                let expected_out1 = ring
                    .iter()
                    .find(|(k, _)| k == "_out_1")
                    .map(|(_, v)| v.clone());
                let verify = hand
                    .code_mode
                    .execute(
                        hand.clone(),
                        p.clone(),
                        false,
                        ExecArgs {
                            code: "const v = load('_out_1'); return JSON.stringify(v === undefined ? null : v);"
                                .to_owned(),
                            yield_ms: Some(10_000),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] verify _out_1 failed: {e}"));
                let v_rendered = verify.render().0;
                let got_val: Value = serde_json::from_str(extract_cell_body(&v_rendered).trim())
                    .unwrap_or_else(|e| {
                        panic!("[seed=0x{seed:x}, iter={iter}] bad json {e}: {v_rendered}")
                    });
                assert_ne!(
                    got_val.as_str(),
                    Some("POISON_USER_OVERWRITE"),
                    "[seed=0x{seed:x}, iter={iter}] manual store('_out_1') poisoned spill ring!"
                );
                assert_eq!(
                    got_val.as_str().map(str::to_owned),
                    expected_out1,
                    "[seed=0x{seed:x}, iter={iter}] _out_1 ring entry altered after manual store"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1B. OutputBuffer + Head+Tail truncation under randomized UTF-8 & budgets
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fuzz_output_buffer_head_tail_truncation_and_spill_hint() {
    let seed = 0x5911_0001_0002_0003_u64;
    let mut rng = Rng::new(seed);
    let (_tmp, dir) = canonical_tempdir();
    let hand = make_hand(&dir);
    let p = make_principal("cred-trunc", "alice", &dir);

    // Budgets from tiny (clamped to MIN_MAX_OUTPUT_TOKENS=128 => 512 B) up to 1250 tokens (5000 B).
    let budgets = [0usize, 1, 16, 128, 160, 256, 400, 800, 1250];

    for (iter, &req_tokens) in budgets.iter().enumerate() {
        let effective_tokens = req_tokens.clamp(
            crate::types::MIN_MAX_OUTPUT_TOKENS,
            crate::types::MAX_MAX_OUTPUT_TOKENS,
        );
        let max_bytes = effective_tokens * 4;

        // Mix giant no-newline single lines, CRLF lines, CJK, and 4-byte emoji.
        let payload = match iter % 4 {
            0 => format!(
                "HEAD_SINGLE_{}_{}_TAIL_SINGLE",
                "🚀中文ab".repeat(max_bytes / 6 + 60),
                iter
            ),
            1 => {
                let mut s = format!("HEAD_CRLF_{iter}\r\n");
                for j in 0..((max_bytes / 24) + 30) {
                    s.push_str(&format!("row_{j:04}_测试🔥_payload_data\r\n"));
                }
                s.push_str(&format!("TAIL_CRLF_{iter}"));
                s
            }
            2 => {
                let mut s = String::from("开头🚀\n");
                for _ in 0..((max_bytes / 30) + 25) {
                    s.push_str(&rng.utf8_text(20, 40));
                    s.push('\n');
                }
                s.push_str("结尾🧪");
                s
            }
            _ => "🦀".repeat(max_bytes / 2 + 80),
        };

        let code = format!(
            "text({});",
            serde_json::to_string(&payload).expect("serialize json")
        );
        let out = hand
            .code_mode
            .execute(
                hand.clone(),
                p.clone(),
                false,
                ExecArgs {
                    code,
                    yield_ms: Some(10_000),
                    max_output_tokens: Some(req_tokens),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] execute failed for budget={req_tokens}: {e}")
            });

        assert!(
            !out.is_error(),
            "[seed=0x{seed:x}, iter={iter}] unexpected cell error: {:?}",
            out.error
        );
        assert!(
            out.truncated,
            "[seed=0x{seed:x}, iter={iter}] payload len={} should truncate under cap={max_bytes}",
            payload.len()
        );

        let text_bytes: usize = out
            .items
            .iter()
            .map(|it| match it {
                crate::code_mode::OutputItem::Text { text } => text.len(),
                _ => 0,
            })
            .sum();
        assert!(
            text_bytes <= max_bytes,
            "[seed=0x{seed:x}, iter={iter}] output text bytes {text_bytes} exceeded max_bytes {max_bytes}"
        );

        let joined: String = out
            .items
            .iter()
            .filter_map(|it| match it {
                crate::code_mode::OutputItem::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect();

        // Extract the exact `load("_out_N")` hint and verify recovery from spill store.
        let marker_prefix = "saved in load(\"";
        let start = joined.find(marker_prefix).unwrap_or_else(|| {
            panic!(
                "[seed=0x{seed:x}, iter={iter}] missing spill hint in truncated output: {joined:?}"
            )
        }) + marker_prefix.len();
        let end = joined[start..].find('"').unwrap_or_else(|| {
            panic!("[seed=0x{seed:x}, iter={iter}] unterminated spill key in hint: {joined:?}")
        }) + start;
        let spill_key = &joined[start..end];
        assert!(
            spill_key.starts_with("_out_"),
            "[seed=0x{seed:x}, iter={iter}] invalid spill key {spill_key:?}"
        );

        let (raw, _) = hand
            .code_mode
            .load_spill(&p.credential_id, spill_key)
            .unwrap_or_else(|| {
                panic!("[seed=0x{seed:x}, iter={iter}] load_spill({spill_key}) returned None")
            });
        let recovered: String = serde_json::from_str(raw.get())
            .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter={iter}] invalid spill json: {e}"));
        let expected_trimmed = payload.trim_end_matches('\n');
        assert_eq!(
            recovered, expected_trimmed,
            "[seed=0x{seed:x}, iter={iter}] spilled payload mismatch for {spill_key}"
        );
        // Verify Head+Tail preservation (not head-only) when markers fit inside budget.
        match iter % 4 {
            0 => assert!(
                joined.starts_with("HEAD_SINGLE_") && joined.ends_with("_TAIL_SINGLE"),
                "[seed=0x{seed:x}, iter={iter}] head+tail markers missing: {joined:?}"
            ),
            1 => assert!(
                joined.starts_with(&format!("HEAD_CRLF_{iter}"))
                    && joined.ends_with(&format!("TAIL_CRLF_{iter}")),
                "[seed=0x{seed:x}, iter={iter}] CRLF head+tail markers missing: {joined:?}"
            ),
            2 => assert!(
                joined.starts_with("开头🚀") && joined.ends_with("结尾🧪"),
                "[seed=0x{seed:x}, iter={iter}] UTF-8 head+tail markers missing: {joined:?}"
            ),
            _ => {}
        }
    }

    // Exact-fit non-truncated payload must NOT truncate or emit an omission marker.
    let small_payload = "short_ok_中文🚀_line1\nline2";
    let small_out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code: format!(
                    "text({});",
                    serde_json::to_string(small_payload).expect("serialize json")
                ),
                yield_ms: Some(10_000),
                max_output_tokens: Some(128),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=99] small payload execute failed: {e}"));
    assert!(
        !small_out.truncated,
        "[seed=0x{seed:x}, iter=99] small payload unexpectedly truncated"
    );
    assert_eq!(
        extract_cell_body(&small_out.render().0).trim(),
        small_payload,
        "[seed=0x{seed:x}, iter=99] small payload altered"
    );
}

#[test]
fn fuzz_output_buffer_direct_drain_with_and_without_spill_callback() {
    let seed = 0x5911_0001_0002_0009_u64;
    let mut rng = Rng::new(seed);

    // Direct `truncate_head_tail` across tiny-to-5000 B budgets (including 0, 1..=4, marker boundary).
    let direct_budgets = [
        0usize, 1, 2, 3, 4, 8, 16, 32, 63, 64, 80, 120, 200, 512, 1024, 2500, 5000,
    ];
    for (iter, &max_bytes) in direct_budgets.iter().enumerate() {
        let mut raw = String::from("HEAD_🚀中文_");
        while raw.len() <= max_bytes + 400 {
            raw.push_str(&rng.utf8_text(10, 30));
            if rng.gen_bool(1, 3) {
                raw.push_str("\r\n");
            }
        }
        raw.push_str("_TAIL_🧪结束");

        for with_spill in [false, true] {
            let key = with_spill.then_some("_out_7");
            let out = truncate_head_tail(&raw, max_bytes, key);
            assert!(
                out.len() <= max_bytes,
                "[seed=0x{seed:x}, iter={iter}] truncate_head_tail(spill={with_spill}) len {} > {max_bytes}",
                out.len()
            );
            if max_bytes >= 160 {
                if with_spill {
                    assert!(
                        out.contains("saved in load(\"_out_7\")"),
                        "[seed=0x{seed:x}, iter={iter}] missing spill hint for max_bytes={max_bytes}: {out:?}"
                    );
                } else {
                    assert!(
                        out.contains("bytes omitted to fit output token budget")
                            && !out.contains("saved in load("),
                        "[seed=0x{seed:x}, iter={iter}] unexpected non-spill marker for max_bytes={max_bytes}: {out:?}"
                    );
                }
            }
        }
    }

    // Direct `OutputBuffer::drain` with multi-item text + interleaved images, both with and without SpillCallback.
    for iter in 0..80 {
        let mut buf = OutputBuffer::default();
        let text_items = rng.gen_range(1, 6);
        for t in 0..text_items {
            buf.push(OutputItem::Text {
                text: format!("part_{t}_{}_🚀中文", rng.utf8_text(40, 180)),
            });
            if rng.gen_bool(1, 3) {
                buf.push(OutputItem::Image {
                    data: "AAAA".to_owned(),
                    mime_type: "image/png".to_owned(),
                    bytes: 3,
                });
            }
        }
        let max_tokens = rng.gen_range(0, 1250);
        let max_bytes = max_tokens * 4;
        let use_spill = iter % 2 == 0;
        let mut spilled_calls = 0usize;
        let (items, truncated) = if use_spill {
            let mut cb = |_full: &str| -> Option<String> {
                spilled_calls += 1;
                Some(format!("_out_{spilled_calls}"))
            };
            buf.drain(max_tokens, Some(&mut cb))
        } else {
            buf.drain(max_tokens, None)
        };

        let text_bytes: usize = items
            .iter()
            .map(|it| match it {
                OutputItem::Text { text } => text.len(),
                _ => 0,
            })
            .sum();
        assert!(
            text_bytes <= max_bytes,
            "[seed=0x{seed:x}, iter={iter}] OutputBuffer::drain text_bytes {text_bytes} > max_bytes {max_bytes}"
        );
        if !use_spill {
            for it in &items {
                if let OutputItem::Text { text } = it {
                    assert!(
                        !text.contains("saved in load(\"_out_"),
                        "[seed=0x{seed:x}, iter={iter}] spill hint leaked when SpillCallback=None: {text:?}"
                    );
                }
            }
        } else if truncated && max_bytes >= 160 {
            let has_hint = items.iter().any(|it| match it {
                OutputItem::Text { text } => text.contains("saved in load(\"_out_1\")"),
                _ => false,
            });
            assert!(
                has_hint && spilled_calls == 1,
                "[seed=0x{seed:x}, iter={iter}] expected spill hint & 1 callback call, calls={spilled_calls}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 1C. Same-Cell InjectSpill end-to-end + Telemetry counters
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_same_cell_inject_spill_and_telemetry_counters() {
    let seed = 0x5911_0001_0002_0004_u64;
    let (_tmp, dir) = canonical_tempdir();
    let p = issue_principals(&dir, &[("alice", "Alice")])
        .pop()
        .expect("alice");
    let hand = make_hand(&dir);

    let before = hand.audit.telemetry().snapshot();

    #[cfg(windows)]
    let cmd_a = "1..25 | ForEach-Object { \"alpha_$_\" }";
    #[cfg(not(windows))]
    let cmd_a = "for i in $(seq 1 25); do echo alpha_$i; done";

    #[cfg(windows)]
    let cmd_b = "1..25 | ForEach-Object { \"beta_$_\" }";
    #[cfg(not(windows))]
    let cmd_b = "for i in $(seq 1 25); do echo beta_$i; done";

    let code = format!(
        r#"
        const r1 = await tools.shell({{ command: {cmd_a:?}, quiet: true }});
        const full1 = load(r1.spill_key);
        const r2 = await tools.shell({{ command: {cmd_b:?}, quiet: true }});
        const full2 = load(r2.spill_key);
        // Re-read r1.spill_key inside the same cell to verify both slots remain live
        const full1Again = load(r1.spill_key);
        return JSON.stringify({{
            k1: r1.spill_key,
            k2: r2.spill_key,
            ok1: typeof full1 === "string" && full1.includes("alpha_1") && full1.includes("alpha_25"),
            ok2: typeof full2 === "string" && full2.includes("beta_1") && full2.includes("beta_25"),
            ok1Again: full1 === full1Again,
        }});
        "#
    );

    let out = hand
        .code_mode
        .execute(
            hand.clone(),
            p.clone(),
            false,
            ExecArgs {
                code,
                yield_ms: Some(30_000),
                ..Default::default()
            },
        )
        .await
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=0] same-cell inject spill failed: {e}"));

    let rendered = out.render().0;
    assert!(
        !out.is_error(),
        "[seed=0x{seed:x}, iter=0] cell errored: {rendered}"
    );
    let v: Value = serde_json::from_str(extract_cell_body(&rendered).trim())
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=0] invalid json {e}: {rendered}"));

    assert_ne!(
        v["k1"], v["k2"],
        "[seed=0x{seed:x}, iter=0] distinct spills must get distinct _out_N keys: {v}"
    );
    assert_eq!(
        v["ok1"], true,
        "[seed=0x{seed:x}, iter=0] first spill read failed: {v}"
    );
    assert_eq!(
        v["ok2"], true,
        "[seed=0x{seed:x}, iter=0] second spill read failed: {v}"
    );
    assert_eq!(
        v["ok1Again"], true,
        "[seed=0x{seed:x}, iter=0] re-reading first spill failed: {v}"
    );

    let after = hand.audit.telemetry().snapshot();
    assert_eq!(
        after.spill_to_store_count,
        before.spill_to_store_count + 2,
        "[seed=0x{seed:x}, iter=0] spill_to_store_count must increment by exactly 2: before={} after={}",
        before.spill_to_store_count,
        after.spill_to_store_count
    );
    assert_eq!(
        after.spill_reads_count,
        before.spill_reads_count + 3,
        "[seed=0x{seed:x}, iter=0] spill_reads_count must increment by exactly 3: before={} after={}",
        before.spill_reads_count,
        after.spill_reads_count
    );
}

// ---------------------------------------------------------------------------
// 3. Shell terminal noise cleaning (`jobs::clean_terminal_noise`)
// ---------------------------------------------------------------------------
