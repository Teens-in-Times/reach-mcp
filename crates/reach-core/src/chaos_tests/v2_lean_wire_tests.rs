//! Deterministic chaos and property-based tests for Reach MCP v2.0.0:
//! 3. Shell terminal noise cleaning (`jobs::clean_terminal_noise`)
//! 4. Unified ID space (`c_*` / `p_*` / UUID) and dual-format `InputsArg` / `ExecArgs`

use super::prng_tests::Rng;
use crate::{
    code_mode::{ExecArgs, InputEntry, InputsArg},
    jobs::clean_terminal_noise,
    types::{format_proc_id, is_cell_id, parse_proc_id, parse_proc_or_uuid},
};
use serde_json::{Value, json};
use std::collections::HashMap;

#[test]
fn fuzz_clean_terminal_noise_idempotency_and_malformed_escape_safety() {
    let seed = 0x0c1e_a000_0000_0003_u64;
    let mut rng = Rng::new(seed);

    const TOKENS: &[&str] = &[
        "\x1b[31m",
        "\x1b[0m",
        "\x1b[1;32;44m",
        "\x1b[?25l",
        "\x1b[2K",
        "\x1b[999;12H",
        "\x1b[12",
        "\x1b[",
        "\x1b]0;window title\x07",
        "\x1b]2;st title\x1b\\",
        "\x1b]0;unterminated",
        "\x1b]",
        "\x1b(B",
        "\x1b)0",
        "\x1b*A",
        "\x1b+B",
        "\x1b(",
        "\x1bM",
        "\x1b",
        "\r",
        "\r\n",
        "\n",
        "\x00",
        "progress 10%",
        "progress 50%",
        "DONE",
        "hello world",
        "中文内容",
        "🚀🦀🧪",
        "e\u{0301}",
    ];

    // 1. 1200 randomized corpora: zero panic, valid UTF-8, strict idempotency, no residual ESC.
    for iter in 0..1200 {
        let mut s = String::new();
        if iter % 40 == 0 {
            // Unterminated OSC exceeding 1024-byte cap followed by a real newline + body.
            let osc_len = rng.gen_range(1030, 1400);
            s.push_str("\x1b]");
            for _ in 0..osc_len {
                s.push('x');
            }
            s.push_str("\nKEEP_AFTER_LONG_OSC");
        } else {
            let parts = rng.gen_range(1, 24);
            for _ in 0..parts {
                if rng.gen_bool(1, 6) {
                    s.push_str(&rng.utf8_text(1, 12));
                } else {
                    s.push_str(rng.choose(TOKENS));
                }
            }
        }

        let once = clean_terminal_noise(&s);
        let twice = clean_terminal_noise(&once);
        assert_eq!(
            once, twice,
            "[seed=0x{seed:x}, iter={iter}] clean_terminal_noise is not idempotent for input={s:?}\nonce={once:?}\ntwice={twice:?}"
        );
        assert!(
            !once.contains('\x1b'),
            "[seed=0x{seed:x}, iter={iter}] residual ESC byte remained in cleaned output: {once:?}"
        );
        if iter % 40 == 0 {
            assert!(
                once.contains("\nKEEP_AFTER_LONG_OSC"),
                "[seed=0x{seed:x}, iter={iter}] oversized unterminated OSC swallowed subsequent line: {once:?}"
            );
        }
    }

    // 2. Targeted structural invariants across 200 randomized cases:
    //    - Malformed CSI / unterminated OSC never swallow trailing newline & body
    //    - Normal CRLF lines (without bare CR) preserve exact `\r\n` line structure
    //    - Bare CR progress overwrites keep only the final non-empty segment
    for iter in 0..200 {
        let body = format!("BODY_{iter}_{}", rng.ascii_ident(4, 10));
        let malformed_csi = format!("\x1b[12;34\n{body}");
        let cleaned_csi = clean_terminal_noise(&malformed_csi);
        assert_eq!(
            cleaned_csi,
            format!("\n{body}"),
            "[seed=0x{seed:x}, iter={iter}] malformed CSI swallowed newline/body"
        );

        let unterminated_osc = format!("\x1b]0;partial_{iter}\n{body}");
        let cleaned_osc = clean_terminal_noise(&unterminated_osc);
        assert!(
            cleaned_osc.ends_with(&format!("\n{body}")),
            "[seed=0x{seed:x}, iter={iter}] unterminated OSC swallowed newline/body: {cleaned_osc:?}"
        );

        let crlf_doc = format!("line1_{iter}\r\n\x1b[32mline2_{iter}\x1b[0m\r\n{body}\r\n");
        let cleaned_crlf = clean_terminal_noise(&crlf_doc);
        assert_eq!(
            cleaned_crlf,
            format!("line1_{iter}\r\nline2_{iter}\r\n{body}\r\n"),
            "[seed=0x{seed:x}, iter={iter}] normal CRLF structure altered"
        );

        let progress = format!("step_1\rstep_2\r{body}\n");
        let cleaned_prog = clean_terminal_noise(&progress);
        assert_eq!(
            cleaned_prog,
            format!("{body}\n"),
            "[seed=0x{seed:x}, iter={iter}] bare CR progress overwrite failed"
        );

        let with_nul = format!("\x1b[33mpre\x00{body}\x1b[0m\n");
        let cleaned_nul = clean_terminal_noise(&with_nul);
        assert_eq!(
            cleaned_nul,
            format!("pre\x00{body}\n"),
            "[seed=0x{seed:x}, iter={iter}] NUL byte handling corrupted adjacent text"
        );

        // Unterminated charset escapes (`ESC (`, `ESC )`) must NEVER swallow `\n`, `\r`, or `\x00`.
        assert_eq!(
            clean_terminal_noise(&format!("\x1b(\n{body}")),
            format!("\n{body}"),
            "[seed=0x{seed:x}, iter={iter}] unterminated ESC( swallowed LF"
        );
        assert_eq!(
            clean_terminal_noise(&format!("\x1b(\r\n{body}")),
            format!("\r\n{body}"),
            "[seed=0x{seed:x}, iter={iter}] unterminated ESC( swallowed CRLF"
        );
        assert_eq!(
            clean_terminal_noise(&format!("\x1b)\x00{body}")),
            format!("\x00{body}"),
            "[seed=0x{seed:x}, iter={iter}] unterminated ESC) swallowed NUL"
        );

        // Valid BEL- and ST-terminated OSC sequences are stripped cleanly without leaking title text.
        assert_eq!(
            clean_terminal_noise(&format!("\x1b]0;title_{iter}\x07{body}")),
            body,
            "[seed=0x{seed:x}, iter={iter}] BEL-terminated OSC leaked title"
        );
        assert_eq!(
            clean_terminal_noise(&format!("\x1b]2;st_title_{iter}\x1b\\{body}")),
            body,
            "[seed=0x{seed:x}, iter={iter}] ST-terminated OSC leaked title"
        );

        // Bare CR + CRLF hybrid and EOF bare CR semantics.
        assert_eq!(
            clean_terminal_noise(&format!("step_1\rstep_2\r{body}\r\n")),
            format!("{body}\r\n"),
            "[seed=0x{seed:x}, iter={iter}] bare CR + CRLF hybrid failed"
        );
        assert_eq!(
            clean_terminal_noise(&format!("old\r{body}")),
            body,
            "[seed=0x{seed:x}, iter={iter}] EOF bare CR overwrite failed"
        );
        assert_eq!(
            clean_terminal_noise(&format!("{body}\r")),
            body,
            "[seed=0x{seed:x}, iter={iter}] trailing bare CR should preserve last non-empty segment"
        );
    }

    // 3. Exact 1023 / 1024 / 1025-byte OSC cap boundary.
    for (idx, len) in [1023usize, 1024, 1025].iter().enumerate() {
        let payload = "x".repeat(*len);
        let unterminated = format!("\x1b]{payload}\nAFTER_{len}");
        let cleaned = clean_terminal_noise(&unterminated);
        assert!(
            cleaned.ends_with(&format!("\nAFTER_{len}")) && !cleaned.contains('\x1b'),
            "[seed=0x{seed:x}, iter={idx}] OSC boundary len={len} corrupted trailing line: {cleaned:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Unified ID space (`c_*` / `p_*` / UUID) & dual-format `InputsArg` / `ExecArgs`
// ---------------------------------------------------------------------------

#[test]
fn fuzz_unified_id_space_bijection_and_fail_closed() {
    let seed = 0x1d59_0000_0000_0004_u64;
    let mut rng = Rng::new(seed);
    const HEX_CHARS: &[u8] = b"0123456789abcdefABCDEF";

    for iter in 0..400 {
        // Valid UUID -> `p_<6hex>` short wire ID + full `p_<uuid>` / bare UUID compatibility
        let u = rng.next_uuid();
        let pid = format_proc_id(u);
        let full_pid = format!("p_{u}");
        let expected_prefix = u.simple().to_string()[..6].to_string();
        assert_eq!(
            pid,
            format!("p_{expected_prefix}"),
            "[seed=0x{seed:x}, iter={iter}] format_proc_id should emit p_<6hex>: {pid}"
        );
        assert_eq!(
            crate::types::parse_proc_prefix(&pid),
            Some(expected_prefix),
            "[seed=0x{seed:x}, iter={iter}] parse_proc_prefix failed on {pid}"
        );
        assert_eq!(
            parse_proc_id(&full_pid),
            Some(u),
            "[seed=0x{seed:x}, iter={iter}] parse_proc_id failed on {full_pid}"
        );
        assert_eq!(
            parse_proc_or_uuid(&full_pid),
            Some(u),
            "[seed=0x{seed:x}, iter={iter}] parse_proc_or_uuid failed on {full_pid}"
        );
        assert_eq!(
            parse_proc_or_uuid(&u.to_string()),
            Some(u),
            "[seed=0x{seed:x}, iter={iter}] parse_proc_or_uuid failed on bare uuid {u}"
        );
        assert_eq!(
            parse_proc_or_uuid(&format!("  {full_pid}\t\n")),
            Some(u),
            "[seed=0x{seed:x}, iter={iter}] parse_proc_or_uuid should trim whitespace"
        );
        // Strict disjointness: `p_*` and bare UUID are never `c_*` cell IDs
        assert!(
            !is_cell_id(&pid),
            "[seed=0x{seed:x}, iter={iter}] proc ID {pid} falsely matched is_cell_id"
        );
        assert!(
            !is_cell_id(&u.to_string()),
            "[seed=0x{seed:x}, iter={iter}] bare UUID {u} falsely matched is_cell_id"
        );

        // Valid `c_<hex>`
        let hex_len = rng.gen_range(1, 40);
        let mut cid = String::with_capacity(2 + hex_len);
        cid.push_str("c_");
        for _ in 0..hex_len {
            cid.push(*rng.choose(HEX_CHARS) as char);
        }
        assert!(
            is_cell_id(&cid),
            "[seed=0x{seed:x}, iter={iter}] valid cell ID rejected: {cid}"
        );
        assert!(
            is_cell_id(&format!(" {cid} ")),
            "[seed=0x{seed:x}, iter={iter}] whitespace-padded cell ID rejected: {cid}"
        );
        assert_eq!(
            parse_proc_or_uuid(&cid),
            None,
            "[seed=0x{seed:x}, iter={iter}] cell ID {cid} falsely parsed as proc/uuid"
        );
    }

    // Fail-closed malformed IDs (boundary lengths, wrong case prefix, non-hex, control chars, Unicode)
    const BAD_IDS: &[&str] = &[
        "",
        "   ",
        "c_",
        "C_deadbeef",
        "c_deadbeefg",
        "c_dead beef",
        "c_dead\nbeef",
        "c_dead\x00beef",
        "c_中文",
        "c_🚀",
        "c_-1",
        "p_",
        "P_00000000-0000-0000-0000-000000000000",
        "p_deadbeef",
        "p_00000000-0000-0000-0000-00000000000g",
        "p_00000000-0000-0000-0000-0000000000000",
        "00000000-0000-0000-0000-00000000000",
        "x_00000000-0000-0000-0000-000000000000",
        "c_00000000-0000-0000-0000-000000000000",
    ];
    for (idx, &bad) in BAD_IDS.iter().enumerate() {
        assert!(
            !is_cell_id(bad),
            "[seed=0x{seed:x}, iter={idx}] malformed ID {bad:?} passed is_cell_id"
        );
        assert_eq!(
            parse_proc_id(bad),
            None,
            "[seed=0x{seed:x}, iter={idx}] malformed ID {bad:?} passed parse_proc_id"
        );
        assert_eq!(
            parse_proc_or_uuid(bad),
            None,
            "[seed=0x{seed:x}, iter={idx}] malformed ID {bad:?} passed parse_proc_or_uuid"
        );
    }

    // Random UTF-8 fuzz strings must never panic and must maintain disjointness
    for iter in 0..300 {
        let fuzz = rng.utf8_text(0, 48);
        let is_c = is_cell_id(&fuzz);
        let is_p = parse_proc_or_uuid(&fuzz).is_some();
        assert!(
            !(is_c && is_p),
            "[seed=0x{seed:x}, iter={iter}] ID {fuzz:?} matched both cell and proc"
        );
    }
}

#[test]
fn fuzz_dual_format_inputs_arg_and_exec_args() {
    let seed = 0x1a90_0000_0000_0005_u64;
    let mut rng = Rng::new(seed);

    // 1. Empty object `{}` must NEVER count as `from_object` alias rewrite.
    let empty_obj: InputsArg = serde_json::from_value(json!({})).expect("empty object");
    assert!(
        !empty_obj.from_object && empty_obj.entries.is_empty(),
        "[seed=0x{seed:x}, iter=0] empty object set from_object=true"
    );
    let empty_arr: InputsArg = serde_json::from_value(json!([])).expect("empty array");
    assert!(
        !empty_arr.from_object && empty_arr.entries.is_empty(),
        "[seed=0x{seed:x}, iter=0] empty array unexpected state"
    );

    // 2. 200 randomized array & object forms + yield_ms / yield_time_ms alias
    for iter in 0..200 {
        let count = rng.gen_range(0, 12);
        let use_object = rng.gen_bool(1, 2);
        let use_yield_alias = rng.gen_bool(1, 2);
        let yield_val = rng.next_u64() % 300_000;

        if use_object {
            let mut map = serde_json::Map::new();
            let mut expected = HashMap::new();
            for j in 0..count {
                let k = if j == 0 && rng.gen_bool(1, 4) {
                    "中文_key".to_owned()
                } else {
                    format!("k_{}_{}", rng.next_usize(5), j)
                };
                let (jval, expected_str) = match rng.next_usize(5) {
                    0 => {
                        let s = rng.utf8_text(0, 20);
                        (Value::String(s.clone()), s)
                    }
                    1 => {
                        let n = rng.next_u32();
                        (json!(n), n.to_string())
                    }
                    2 => {
                        let b = rng.gen_bool(1, 2);
                        (json!(b), b.to_string())
                    }
                    3 => (Value::Null, "null".to_owned()),
                    _ => {
                        let arr = json!([1, "a"]);
                        let s = arr.to_string();
                        (arr, s)
                    }
                };
                map.insert(k.clone(), jval);
                expected.insert(k, expected_str);
            }

            let mut payload = json!({
                "code": "return 1;",
                "inputs": Value::Object(map),
            });
            if use_yield_alias {
                payload["yield_time_ms"] = json!(yield_val);
            } else {
                payload["yield_ms"] = json!(yield_val);
            }

            let args: ExecArgs = serde_json::from_value(payload).unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] object ExecArgs failed: {e}")
            });
            assert_eq!(
                args.inputs.from_object,
                !expected.is_empty(),
                "[seed=0x{seed:x}, iter={iter}] from_object mismatch for len={}",
                expected.len()
            );
            assert_eq!(
                args.yield_ms,
                Some(yield_val),
                "[seed=0x{seed:x}, iter={iter}] yield_ms mismatch"
            );
            assert_eq!(
                args.inputs.entries.len(),
                expected.len(),
                "[seed=0x{seed:x}, iter={iter}] entry count mismatch"
            );
            for entry in &args.inputs.entries {
                assert_eq!(
                    expected.get(&entry.key),
                    Some(&entry.value),
                    "[seed=0x{seed:x}, iter={iter}] value mismatch for key {:?}",
                    entry.key
                );
            }
        } else {
            // Array form (intentionally allows duplicate keys, preserves order)
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let k = format!("dup_{}", rng.next_usize(3));
                let v = rng.utf8_text(0, 16);
                entries.push(InputEntry { key: k, value: v });
            }
            let raw_entries = serde_json::to_value(&entries).expect("serialize entries");
            let mut payload = json!({
                "code": "return 1;",
                "inputs": raw_entries,
            });
            if use_yield_alias {
                payload["yield_time_ms"] = json!(yield_val);
            } else {
                payload["yield_ms"] = json!(yield_val);
            }

            let args: ExecArgs = serde_json::from_value(payload).unwrap_or_else(|e| {
                panic!("[seed=0x{seed:x}, iter={iter}] array ExecArgs failed: {e}")
            });
            assert!(
                !args.inputs.from_object,
                "[seed=0x{seed:x}, iter={iter}] array form must never set from_object"
            );
            assert_eq!(
                args.inputs.entries, entries,
                "[seed=0x{seed:x}, iter={iter}] array entries altered"
            );
            assert_eq!(
                args.yield_ms,
                Some(yield_val),
                "[seed=0x{seed:x}, iter={iter}] yield_ms mismatch"
            );
        }
    }

    // 3. Invalid inputs shapes & unknown ExecArgs fields must fail closed.
    let bad_inputs = [
        json!(123),
        json!(true),
        json!("not-an-object"),
        json!(null),
        json!([{"key": "only_key"}]),
        json!([{"value": "only_val"}]),
        json!([{"key": "a", "value": "b", "extra": 1}]),
        json!([{"key": "a", "value": 42}]),
    ];
    for (idx, bad) in bad_inputs.iter().enumerate() {
        let res = serde_json::from_value::<InputsArg>(bad.clone());
        assert!(
            res.is_err(),
            "[seed=0x{seed:x}, iter={idx}] invalid InputsArg unexpectedly accepted: {bad}"
        );
    }

    // Also verify bad_inputs fail closed when nested inside ExecArgs.
    for (idx, bad) in bad_inputs.iter().enumerate() {
        let res = serde_json::from_value::<ExecArgs>(json!({
            "code": "return 1;",
            "inputs": bad
        }));
        assert!(
            res.is_err(),
            "[seed=0x{seed:x}, iter={idx}] ExecArgs accepted invalid inputs: {bad}"
        );
    }

    // Raw JSON duplicate object keys: `visit_map` preserves both entries and sets `from_object=true`.
    let dup_raw: InputsArg = serde_json::from_str(r#"{"a":"1","a":"2"}"#)
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=0] raw duplicate-key JSON failed: {e}"));
    assert!(
        dup_raw.from_object && dup_raw.entries.len() == 2,
        "[seed=0x{seed:x}, iter=0] raw duplicate-key InputsArg unexpected: {:?}",
        dup_raw.entries
    );

    // Nested object, negative integer, and float values inside object-form InputsArg stringify cleanly.
    let nested_raw: InputsArg = serde_json::from_value(
        json!({"obj": {"k": 1}, "neg": -7, "flt": 1.5}),
    )
    .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=0] nested object InputsArg failed: {e}"));
    assert!(
        nested_raw.from_object && nested_raw.entries.len() == 3,
        "[seed=0x{seed:x}, iter=0] nested object InputsArg count mismatch"
    );

    // Both `yield_ms` and `yield_time_ms` simultaneously must fail (duplicate field).
    assert!(
        serde_json::from_value::<ExecArgs>(json!({
            "code": "1",
            "yield_ms": 100,
            "yield_time_ms": 200
        }))
        .is_err(),
        "[seed=0x{seed:x}, iter=0] ExecArgs accepted both yield_ms and yield_time_ms"
    );
    // Negative / string yield_ms must fail closed; 0 succeeds.
    assert!(
        serde_json::from_value::<ExecArgs>(json!({"code": "1", "yield_ms": -1})).is_err(),
        "[seed=0x{seed:x}, iter=0] ExecArgs accepted negative yield_ms"
    );
    assert!(
        serde_json::from_value::<ExecArgs>(json!({"code": "1", "yield_ms": "1000"})).is_err(),
        "[seed=0x{seed:x}, iter=0] ExecArgs accepted string yield_ms"
    );
    let zero_y: ExecArgs = serde_json::from_value(json!({"code": "1", "yield_ms": 0}))
        .unwrap_or_else(|e| panic!("[seed=0x{seed:x}, iter=0] yield_ms=0 failed: {e}"));
    assert_eq!(
        zero_y.yield_ms,
        Some(0),
        "[seed=0x{seed:x}, iter=0] yield_ms=0 mismatch"
    );

    let unknown_field = serde_json::from_value::<ExecArgs>(json!({
        "code": "1",
        "unknown_v1_param": true
    }));
    assert!(
        unknown_field.is_err(),
        "[seed=0x{seed:x}, iter=0] ExecArgs accepted unknown field"
    );
}

// ---------------------------------------------------------------------------
// 5. W1-A (P0-1 + P0-6): wire cap, fence balance, failure-priority sections
// ---------------------------------------------------------------------------

#[test]
fn fuzz_json_escaped_len_matches_serde_json() {
    use crate::code_mode::output::json_escaped_len;

    let seed = 0x51a0_0000_0000_0001_u64;
    let mut rng = Rng::new(seed);
    const FRAGS: &[&str] = &[
        "\\",
        "\"",
        "\n",
        "\r",
        "\t",
        "\x08",
        "\x0c",
        "\x00",
        "\x01",
        "\x07",
        "\x0b",
        "\x1b",
        "\x1f",
        "C:\\Users\\dev\\reach-mcp\\src\\main.rs",
        "hello \"world\"",
        "中文测试🚀",
        "日本語エラー：接続失敗",
        "plain_ascii_12345",
        "/",
        "'single'",
    ];

    for iter in 0..500 {
        let count = rng.gen_range(0, 32);
        let mut s = String::new();
        for _ in 0..count {
            if rng.gen_bool(1, 5) {
                s.push_str(&rng.utf8_text(0, 12));
            } else if rng.gen_bool(1, 10) {
                let ctrl = (rng.next_usize(0x20) as u8) as char;
                s.push(ctrl);
            } else {
                s.push_str(rng.choose(FRAGS));
            }
        }
        let expected = serde_json::to_string(&s).expect("serialize string").len() - 2;
        let actual = json_escaped_len(&s);
        assert_eq!(
            actual, expected,
            "[seed=0x{seed:x}, iter={iter}] json_escaped_len mismatch for {s:?}"
        );
    }
}

#[test]
fn wire_cap_converges_escaped_heavy_output_with_single_spill() {
    use crate::code_mode::{
        common::OutputItem,
        output::{
            ANTIGRAVITY_CONSERVATIVE_RAW_BYTES, ANTIGRAVITY_MAX_WIRE_BYTES, CollectedOutput,
            json_escaped_len, render_collected,
        },
    };
    const BYTES_PER_TOKEN: usize = 4;

    let mut raw = String::with_capacity(ANTIGRAVITY_CONSERVATIVE_RAW_BYTES);
    while raw.len() + 2 <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES {
        raw.push_str("\\\n");
    }
    assert_eq!(raw.len(), ANTIGRAVITY_CONSERVATIVE_RAW_BYTES);
    assert!(
        json_escaped_len(&raw) > 13_000,
        "expected escaped len > 13000, got {}",
        json_escaped_len(&raw)
    );

    let max_tokens = ANTIGRAVITY_CONSERVATIVE_RAW_BYTES / BYTES_PER_TOKEN;
    let mut spill_calls = 0usize;
    let mut spill_cb = |_s: &str| {
        spill_calls += 1;
        Some(format!("_out_{spill_calls}"))
    };
    let collected = CollectedOutput {
        items: vec![OutputItem::Text { text: raw }],
        gaps: Vec::new(),
    };
    let (items, truncated) = render_collected(collected, max_tokens, false, Some(&mut spill_cb));
    assert!(truncated, "expected truncated=true");
    assert_eq!(
        spill_calls, 1,
        "expected spill callback to be called exactly once, got {spill_calls}"
    );
    let OutputItem::Text { text } = &items[0] else {
        panic!("expected text output");
    };
    let wire_len = json_escaped_len(text);
    assert!(
        wire_len <= ANTIGRAVITY_MAX_WIRE_BYTES,
        "wire_len={wire_len} exceeded {ANTIGRAVITY_MAX_WIRE_BYTES}"
    );
    assert_eq!(
        wire_len,
        serde_json::to_string(text).expect("json").len() - 2
    );
}

#[test]
fn fuzz_fence_balanced_head_tail_truncation() {
    use crate::code_mode::output::{FenceTracker, truncate_head_tail};

    let seed = 0x51a0_0000_0000_0002_u64;
    let mut rng = Rng::new(seed);
    let cases = [
        ("```rust", "```"),
        ("````rust", "````"),
        ("~~~toml", "~~~"),
        ("~~~~", "~~~~"),
    ];

    for (ci, &(open, close)) in cases.iter().enumerate() {
        let mut body = format!("intro line\n{open}\n");
        for i in 0..80 {
            body.push_str(&format!("let var_{i:03} = \"payload_{}_中文\";\n", i * 7));
        }
        body.push_str(close);
        body.push_str("\noutro line\n");

        for iter in 0..20 {
            let max_bytes = rng.gen_range(160, body.len().saturating_sub(40).max(161));
            let truncated = truncate_head_tail(&body, max_bytes, Some("_out_f"));
            assert!(
                truncated.len() <= max_bytes,
                "[seed=0x{seed:x}, case={ci}, iter={iter}] len={} > {max_bytes}",
                truncated.len()
            );
            let mut tracker = FenceTracker::default();
            for line in truncated.lines() {
                tracker.feed_line(line);
            }
            assert!(
                !tracker.is_open(),
                "[seed=0x{seed:x}, case={ci}, iter={iter}] unbalanced fence in:\n{truncated}"
            );
        }
    }
}

#[test]
fn fuzz_sections_failure_priority_and_dedup_combo() {
    use crate::code_mode::output::{
        SpillQueryOpts, budget_sections, query_stored_raw, section_has_error_signal,
    };

    let dup_pass = format!(
        "status: 0 errors; 0 failed\n0个错误\nエラーなし\n{}",
        "repeated green log line with payload data\n".repeat(25)
    );
    assert!(!section_has_error_signal(&dup_pass));

    let fail_a = format!(
        "错误: 构建失败\nexit_code: 1\n{}",
        (0..70)
            .map(|i| format!("stack_frame_{i:03}: module::fn_call at src/a.rs:{i}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let fail_b = fail_a.clone();
    assert!(section_has_error_signal(&fail_a));

    let combined = format!(
        "=== ok_1 ===\n{dup_pass}\n\n=== ok_2 ===\n{dup_pass}\n\n=== ok_3 ===\n{dup_pass}\n\n=== fail_1 ===\n{fail_a}\n\n=== fail_2 ===\n{fail_b}"
    );
    let max_bytes = 4_000;
    let out = budget_sections(&combined, max_bytes, Some("_out_7")).expect("sectioned");
    assert!(out.len() <= max_bytes, "len={} > {max_bytes}", out.len());
    // Passing duplicates fold to `[same as ok_1]`.
    assert!(out.contains("=== ok_2 ===\n[same as ok_1]"), "{out}");
    assert!(out.contains("=== ok_3 ===\n[same as ok_1]"), "{out}");
    // Failing sections must never be folded even when identical.
    assert!(
        !out.contains("[same as fail_1]"),
        "failing section was unexpectedly deduped:\n{out}"
    );
    assert!(out.contains("fail_1 (") && out.contains(", err)"));
    assert!(out.contains("fail_2 (") && out.contains(", err)"));
    // Pre-dedup spill still yields full original body for folded keys.
    let raw_ok2 = query_stored_raw(
        &serde_json::to_string(&combined).expect("json"),
        &SpillQueryOpts {
            section: Some("ok_2".to_owned()),
            limit: Some(100),
            ..SpillQueryOpts::default()
        },
    )
    .expect("query ok_2");
    assert!(raw_ok2.contains("repeated green log line"));
}
