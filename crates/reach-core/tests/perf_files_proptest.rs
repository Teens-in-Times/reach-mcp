//! Deterministic property and concurrency stress suite for file read, edit, and snapshot cache
//! invariants exposed through `reach_core`'s public integration API (`engine::Hand`).
//!
//! Note: `reach_core::files` and `reach_core::operation` are `pub(crate)` in `src/lib.rs`, so this
//! external integration test exercises `read_one_with_cache`, `plan_edit`, `SnapshotCache`,
//! persistent `read-cache.json` reload, and cross-principal isolation end-to-end via
//! `Hand::execute_for` without modifying any crate visibility.
//!
//! Uses a pure-`std` deterministic PRNG (`Xorshift64`) and prints the hex seed (`0x{seed:016x}`) on
//! any assertion failure.

use reach_core::{
    Config,
    auth::{PathMode, Principal},
    engine::Hand,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, sync::Arc};

const READ_SEED: u64 = 0x51F1_E001_CAFE_BABE;
const EDIT_SEED: u64 = 0xED17_0002_DEAD_BEEF;
const CONC_SEED: u64 = 0xC0CC_0003_FEED_FACE;

const MAX_LINE_CHARS: usize = 2000;
const MAX_RECOVERY_SNIPPET_BYTES: usize = 2400;
const SHORT_HASH_LEN: usize = 8;
const WIRE_HASH_LEN: usize = 16;

/// Minimal deterministic pure-`std` PRNG for reproducible property tests.
#[derive(Clone, Copy)]
struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        debug_assert!(bound > 0);
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self, num: usize, den: usize) -> bool {
        self.next_usize(den) < num
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next_usize(items.len())]
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn test_principal(dir: &Path, id: &str, cred_id: &str) -> Principal {
    Principal {
        credential_id: cred_id.to_owned(),
        id: id.to_owned(),
        scopes: vec!["*".into()],
        path_mode: PathMode::Allow,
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

fn test_hand(root: &Path, state_dir: &Path) -> Hand {
    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": root}))
            .expect("config via serde");
    cfg.auth_file = state_dir.join("auth.json");
    cfg.state_dir = state_dir.to_path_buf();
    cfg.default_cwd = root.to_path_buf();
    Hand::open(cfg).expect("open Hand")
}

async fn exec_ok(hand: &Hand, p: &Principal, tool: &str, args: Value, ctx: &str) -> Value {
    match hand.execute_for(p, tool, args).await {
        Ok(reply) => {
            let v = serde_json::to_value(&reply).expect("serialize reply");
            assert!(
                !reply.execution_failed(),
                "{ctx}: expected success for {tool}, got failure: {v}"
            );
            v
        }
        Err(e) => panic!("{ctx}: expected success for {tool}, got error: {e:?}"),
    }
}

async fn exec_err(
    hand: &Hand,
    p: &Principal,
    tool: &str,
    args: Value,
    ctx: &str,
) -> (String, String, String) {
    match hand.execute_for(p, tool, args).await {
        Err(e) => {
            let code = serde_json::to_value(e.code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "unknown".to_owned());
            (code, e.message, e.recovery)
        }
        Ok(reply) => {
            let v = serde_json::to_value(&reply).expect("serialize reply");
            assert!(
                reply.execution_failed(),
                "{ctx}: expected failure for {tool}, got success: {v}"
            );
            let err = &v["error"];
            (
                err["code"].as_str().unwrap_or("unknown").to_owned(),
                err["message"].as_str().unwrap_or_default().to_owned(),
                err["recovery"].as_str().unwrap_or_default().to_owned(),
            )
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RefRead {
    encoding: Option<&'static str>,
    line_endings: Option<&'static str>,
    total_lines: usize,
    text: String,
    next_offset: Option<usize>,
    long_lines_truncated: bool,
    truncated: bool,
    eof: bool,
}

fn ref_truncate_chars(line: &str, max_chars: usize) -> (String, bool) {
    if line.len() <= max_chars {
        return (line.to_owned(), false);
    }
    match line.char_indices().nth(max_chars) {
        Some((idx, _)) => (line[..idx].to_owned(), true),
        None => (line.to_owned(), false),
    }
}

fn ref_detect_line_endings(body: &str) -> Option<&'static str> {
    let bytes = body.as_bytes();
    let mut lf = false;
    let mut crlf = false;
    let mut lone_cr = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    crlf = true;
                    i += 2;
                } else {
                    lone_cr = true;
                    i += 1;
                }
            }
            b'\n' => {
                lf = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    match (lf, crlf, lone_cr) {
        (false, true, false) => Some("crlf"),
        (false, false, true) => Some("lone_cr"),
        (true, true, _) | (true, false, true) | (false, true, true) => Some("mixed"),
        (true, false, false) | (false, false, false) => None,
    }
}

fn ref_format_line(lineno: usize, shown: String, raw: bool) -> String {
    if raw {
        shown
    } else {
        format!("{lineno}: {shown}")
    }
}

/// Independent reference formatter matching `stream.rs` line slicing, BOM, CRLF, and UTF-8 rules.
fn ref_format_read(
    bytes: &[u8],
    offset: Option<usize>,
    limit: Option<usize>,
    tail: bool,
    raw: bool,
) -> RefRead {
    let full_text = std::str::from_utf8(bytes).expect("valid utf-8 fixture");
    let (encoding, body_text) = match full_text.strip_prefix('\u{feff}') {
        Some(stripped) => (Some("utf8_bom"), stripped),
        None => (None, full_text),
    };
    let line_endings = ref_detect_line_endings(body_text);
    let raw_lines: Vec<&str> = if bytes.is_empty() {
        Vec::new()
    } else if body_text.is_empty() {
        vec![""]
    } else {
        body_text.split_inclusive('\n').collect()
    };
    let total_lines = raw_lines.len();
    let eff_offset = offset.unwrap_or(1);
    let eff_limit = limit.unwrap_or(if raw { usize::MAX } else { 200 });
    let eff_limit = if limit.is_none()
        && offset.is_none()
        && !tail
        && !raw
        && total_lines <= 400
        && bytes.len() <= 16_384
    {
        eff_limit.max(total_lines)
    } else {
        eff_limit
    };
    let eff_tail = tail && offset.is_none();

    let mut out_lines = Vec::new();
    let mut long_lines_truncated = false;
    let mut eof = false;
    let next: usize;

    if eff_tail {
        if total_lines > 0 && eff_limit > 0 {
            let start = total_lines.saturating_sub(eff_limit);
            for (idx, line) in raw_lines.iter().enumerate().skip(start) {
                let stripped = line
                    .strip_suffix("\r\n")
                    .or_else(|| line.strip_suffix('\n'))
                    .unwrap_or(line);
                let (shown, was_trunc) = ref_truncate_chars(stripped, MAX_LINE_CHARS);
                long_lines_truncated |= was_trunc;
                out_lines.push(ref_format_line(idx + 1, shown, raw));
            }
        }
        next = total_lines + 1;
    } else if eff_offset > total_lines.max(1) {
        next = total_lines + 1;
        eof = true;
    } else if total_lines > 0 && eff_limit > 0 {
        let start = eff_offset - 1;
        let mut cur = eff_offset;
        for line in raw_lines.iter().skip(start).take(eff_limit) {
            let stripped = line
                .strip_suffix("\r\n")
                .or_else(|| line.strip_suffix('\n'))
                .unwrap_or(line);
            let (shown, was_trunc) = ref_truncate_chars(stripped, MAX_LINE_CHARS);
            long_lines_truncated |= was_trunc;
            out_lines.push(ref_format_line(cur, shown, raw));
            cur += 1;
        }
        next = cur;
    } else {
        next = eff_offset;
    }

    let next_offset = (!eff_tail && next <= total_lines).then_some(next);
    let truncated = !eff_tail && next <= total_lines;

    RefRead {
        encoding,
        line_endings,
        total_lines,
        text: out_lines.join("\n"),
        next_offset,
        long_lines_truncated,
        truncated,
        eof,
    }
}

fn gen_read_fixture(rng: &mut Xorshift64, idx: usize) -> (String, Vec<u8>) {
    let name = format!("fixture_{idx:02}.txt");
    match idx {
        0 => return (name, Vec::new()),
        1 => return (name, "\u{feff}".as_bytes().to_vec()),
        2 => return (name, "\u{feff}only one line no eol".as_bytes().to_vec()),
        3 => {
            return (
                name,
                "🦀🚀🔥 日本語テスト café naïve\r\nsecond\r\n"
                    .as_bytes()
                    .to_vec(),
            );
        }
        4 => {
            let long_ascii = "a".repeat(MAX_LINE_CHARS + 123);
            let s = format!("{long_ascii}\nshort\n");
            return (name, s.into_bytes());
        }
        5 => {
            let long_utf8 = "漢".repeat(MAX_LINE_CHARS + 37);
            let s = format!("\u{feff}head\r\n{long_utf8}\r\n🦀tail\r\n");
            return (name, s.into_bytes());
        }
        _ => {}
    }

    let has_bom = rng.next_bool(1, 3);
    let mode = rng.next_usize(3); // 0=LF, 1=CRLF, 2=mixed
    let line_count = 1 + rng.next_usize(45);
    let trailing_eol = rng.next_bool(3, 4);
    let mut s = String::new();
    if has_bom {
        s.push('\u{feff}');
    }
    let vocab = [
        "alpha",
        "beta",
        "gamma_δ",
        "日本語ライン",
        "emoji_🦀_🚀",
        "  indented  ",
        "",
        "café",
    ];
    for line_idx in 0..line_count {
        if line_idx == 2 && rng.next_bool(1, 8) {
            let unit = if rng.next_bool(1, 2) { "x" } else { "é" };
            s.push_str(&unit.repeat(MAX_LINE_CHARS + 5 + rng.next_usize(40)));
        } else {
            s.push_str(rng.choose(&vocab));
            if !rng.next_bool(1, 6) {
                s.push_str(&format!("_{line_idx}"));
            }
        }
        if line_idx + 1 < line_count || trailing_eol {
            match mode {
                0 => s.push('\n'),
                1 => s.push_str("\r\n"),
                _ => {
                    if rng.next_bool(1, 2) {
                        s.push_str("\r\n");
                    } else {
                        s.push('\n');
                    }
                }
            }
        }
    }
    (name, s.into_bytes())
}

#[tokio::test]
async fn perf_read_1000_randomized_slice_tail_offset_bom_crlf_utf8() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = tempfile::tempdir().expect("state tempdir");
    let hand = test_hand(dir.path(), state.path());
    let alice = test_principal(dir.path(), "alice", "cred-alice");
    let mut rng = Xorshift64::new(READ_SEED);

    let mut fixtures = Vec::with_capacity(48);
    for i in 0..48 {
        let (name, bytes) = gen_read_fixture(&mut rng, i);
        fs::write(dir.path().join(&name), &bytes).expect("write fixture");
        let sha = sha256_hex(&bytes);
        fixtures.push((name, bytes, sha));
    }

    for case_idx in 0..1_000usize {
        let (name, bytes, full_sha) = rng.choose(&fixtures);
        let ctx = format!("seed=0x{READ_SEED:016x} case={case_idx} file={name}");

        let tail = rng.next_bool(1, 4);
        let raw = rng.next_bool(1, 4);
        let offset = if tail || rng.next_bool(1, 3) {
            None
        } else {
            Some(1 + rng.next_usize(60))
        };
        let limit = if rng.next_bool(1, 4) {
            None
        } else {
            Some(1 + rng.next_usize(50))
        };

        let mut args = json!({ "path": name });
        let map = args.as_object_mut().expect("object");
        if let Some(off) = offset {
            map.insert("offset".into(), json!(off));
        }
        if let Some(lim) = limit {
            map.insert("limit".into(), json!(lim));
        }
        if tail {
            map.insert("tail".into(), json!(true));
        }
        if raw {
            map.insert("raw".into(), json!(true));
        }

        // Exercise conditional `since_sha256` on a subset of warm-cache reads.
        let send_matching_sha = case_idx >= 48 && rng.next_bool(1, 10);
        if send_matching_sha {
            map.insert("since_sha256".into(), json!(&full_sha[..SHORT_HASH_LEN]));
            let v = exec_ok(&hand, &alice, "Read", args, &ctx).await;
            assert_eq!(
                v["unchanged"],
                json!(true),
                "{ctx}: expected unchanged=true: {v}"
            );
            assert_eq!(
                v["sha256"].as_str(),
                Some(&full_sha[..WIRE_HASH_LEN]),
                "{ctx}: sha256 mismatch"
            );
            continue;
        }
        if rng.next_bool(1, 20) {
            map.insert("since_sha256".into(), json!("00000000"));
        }

        let expected = ref_format_read(bytes, offset, limit, tail, raw);
        let v = exec_ok(&hand, &alice, "Read", args, &ctx).await;

        assert_eq!(
            v["sha256"].as_str(),
            Some(&full_sha[..WIRE_HASH_LEN]),
            "{ctx}: sha256 mismatch"
        );
        assert_eq!(
            v["encoding"].as_str(),
            expected.encoding,
            "{ctx}: encoding mismatch"
        );
        assert_eq!(
            v["line_endings"].as_str(),
            expected.line_endings,
            "{ctx}: line_endings mismatch"
        );
        assert_eq!(
            v["total_lines"].as_u64(),
            Some(expected.total_lines as u64),
            "{ctx}: total_lines mismatch"
        );
        assert_eq!(
            v["text"].as_str(),
            Some(expected.text.as_str()),
            "{ctx}: text mismatch (offset={offset:?} limit={limit:?} tail={tail} raw={raw})"
        );
        assert_eq!(
            v["next_offset"].as_u64(),
            expected.next_offset.map(|n| n as u64),
            "{ctx}: next_offset mismatch"
        );
        assert_eq!(
            v["long_lines_truncated"].as_bool().unwrap_or(false),
            expected.long_lines_truncated,
            "{ctx}: long_lines_truncated mismatch"
        );
        assert_eq!(
            v["truncated"].as_bool().unwrap_or(false),
            expected.truncated,
            "{ctx}: truncated mismatch"
        );
        assert_eq!(
            v["eof"].as_bool().unwrap_or(false),
            expected.eof,
            "{ctx}: eof mismatch"
        );
    }

    // Exercise `since_sha256` diff path against a cached prior snapshot after a mutation.
    let diff_name = "diff_probe.rs";
    let v1 = "fn a() {\n    let x = 1;\n    println!(\"{x}\");\n}\n".to_owned();
    let v2 = "fn a() {\n    let x = 2;\n    println!(\"{x}\");\n}\n".to_owned();
    fs::write(dir.path().join(diff_name), &v1).expect("write v1");
    let r1 = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({"path": diff_name}),
        "diff probe v1",
    )
    .await;
    let sha1 = r1["sha256"].as_str().expect("sha1").to_owned();
    exec_ok(
        &hand,
        &alice,
        "Edit",
        json!({
            "path": diff_name,
            "old_string": "let x = 1;",
            "new_string": "let x = 2;",
            "expected_sha256": sha1,
        }),
        "diff probe edit",
    )
    .await;
    assert_eq!(
        fs::read_to_string(dir.path().join(diff_name)).expect("read v2"),
        v2
    );
    let r2 = exec_ok(
        &hand,
        &alice,
        "Read",
        json!({"path": diff_name, "since_sha256": sha1}),
        "diff probe since_sha256",
    )
    .await;
    assert!(
        r2["diff"]
            .as_str()
            .is_some_and(|d| d.contains("-    let x = 1;") && d.contains("+    let x = 2;"))
            || r2["text"]
                .as_str()
                .is_some_and(|t| t.contains("let x = 2;")),
        "expected diff or updated text on since_sha256 read: {r2}"
    );
}

#[tokio::test]
async fn perf_edit_1000_randomized_tiers_line_endings_and_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = tempfile::tempdir().expect("state tempdir");
    let hand = test_hand(dir.path(), state.path());
    let alice = test_principal(dir.path(), "alice", "cred-alice");
    let mut rng = Xorshift64::new(EDIT_SEED);

    let brace_exts = ["rs", "ts", "js", "go"];
    let indent_exts = ["py", "yaml", "yml"];

    for case_idx in 0..1_000usize {
        let crlf = rng.next_bool(1, 2);
        let eol = if crlf { "\r\n" } else { "\n" };
        let tier = case_idx % 6;
        let ctx = format!("seed=0x{EDIT_SEED:016x} case={case_idx} tier={tier} crlf={crlf}");

        match tier {
            // Tier 1: exact single-hunk match (LF/CRLF).
            0 => {
                let name = format!("t1_{case_idx}.rs");
                let token = format!("val_{case_idx}_{}", rng.next_usize(999));
                let body = format!(
                    "fn f_{case_idx}() {{{eol}    let x = \"{token}\";{eol}    println!(\"{{x}}\");{eol}}}{eol}"
                );
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write t1");

                let commit = case_idx % 30 == 0;
                let res = exec_ok(
                    &hand,
                    &alice,
                    "Edit",
                    json!({
                        "path": name,
                        "old_string": format!("let x = \"{token}\";\n    println!(\"{{x}}\");"),
                        "new_string": format!("let x = \"NEW_{token}\";\n    println!(\"{{x}}\");"),
                        "expected_sha256": &sha[..SHORT_HASH_LEN],
                        "preview": !commit,
                    }),
                    &ctx,
                )
                .await;
                let file_res = &res["files"][0];
                let preview_or_diff = if commit {
                    file_res["seam_preview"].as_str()
                } else {
                    file_res["diff"].as_str()
                };
                assert!(
                    preview_or_diff.is_some_and(|d| d.contains("NEW_")),
                    "{ctx}: expected diff/seam_preview with NEW_: {res}"
                );
                if commit {
                    let after = fs::read_to_string(dir.path().join(&name)).expect("read t1 after");
                    assert!(
                        after.contains(&format!("NEW_{token}")),
                        "{ctx}: missing edit"
                    );
                    if crlf {
                        assert!(after.contains("\r\n"), "{ctx}: CRLF lost on commit");
                    }
                }
            }
            // Multi-hunk `edits` (Tier 1 exact across disjoint hunks).
            1 => {
                let name = format!("mh_{case_idx}.rs");
                let a = format!("ALPHA_{case_idx}");
                let b = format!("BETA_{case_idx}");
                let body = format!(
                    "const A: &str = \"{a}\";{eol}const MID: usize = 0;{eol}const B: &str = \"{b}\";{eol}"
                );
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write mh");

                let res = exec_ok(
                    &hand,
                    &alice,
                    "Edit",
                    json!({
                        "path": name,
                        "edits": [
                            { "old_string": a, "new_string": format!("A2_{case_idx}") },
                            { "old_string": b, "new_string": format!("B2_{case_idx}") },
                        ],
                        "expected_sha256": &sha[..SHORT_HASH_LEN],
                        "preview": true,
                    }),
                    &ctx,
                )
                .await;
                let diff = res["files"][0]["diff"].as_str().unwrap_or("");
                assert!(
                    diff.contains(&format!("A2_{case_idx}"))
                        && diff.contains(&format!("B2_{case_idx}")),
                    "{ctx}: expected both hunks in preview diff: {res}"
                );
            }
            // Tier 2: line-trimmed trailing whitespace match.
            2 => {
                let name = format!("t2_{case_idx}.rs");
                let trail = if rng.next_bool(1, 2) { "   " } else { "\t " };
                let body = format!("fn trim_{case_idx}() {{{eol}    let a = 1;{trail}{eol}}}{eol}");
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write t2");

                let res = exec_ok(
                    &hand,
                    &alice,
                    "Edit",
                    json!({
                        "path": name,
                        "old_string": "    let a = 1;",
                        "new_string": "    let a = 42;",
                        "expected_sha256": &sha[..SHORT_HASH_LEN],
                        "preview": true,
                    }),
                    &ctx,
                )
                .await;
                assert!(
                    res["files"][0]["diff"]
                        .as_str()
                        .is_some_and(|d| d.contains("let a = 42;")),
                    "{ctx}: expected Tier-2 trimmed match: {res}"
                );
            }
            // Tier 3: dedent match allowed on brace languages, rejected on indent-sensitive languages.
            3 => {
                let allow_dedent = rng.next_bool(1, 2);
                let ext = if allow_dedent {
                    *rng.choose(&brace_exts)
                } else {
                    *rng.choose(&indent_exts)
                };
                let name = format!("t3_{case_idx}.{ext}");
                let base_indent = "    ".repeat(1 + rng.next_usize(3));
                let l1 = format!("line_one_{case_idx}");
                let l2 = format!("line_two_{case_idx}");
                let body = if allow_dedent {
                    format!(
                        "fn wrapper() {{{eol}{base_indent}{l1};{eol}{base_indent}    {l2};{eol}}}{eol}"
                    )
                } else {
                    format!("def wrapper():{eol}{base_indent}{l1}{eol}{base_indent}    {l2}{eol}")
                };
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write t3");

                let old_dedented = if allow_dedent {
                    format!("{l1};\n    {l2};")
                } else {
                    format!("{l1}\n    {l2}")
                };
                let new_dedented = if allow_dedent {
                    format!("{l1}_ok;\n    {l2}_ok;")
                } else {
                    format!("{l1}_ok\n    {l2}_ok")
                };

                let args = json!({
                    "path": name,
                    "old_string": old_dedented,
                    "new_string": new_dedented,
                    "expected_sha256": &sha[..SHORT_HASH_LEN],
                    "preview": true,
                });
                if allow_dedent {
                    let res = exec_ok(&hand, &alice, "Edit", args, &ctx).await;
                    assert_eq!(
                        res["files"][0]["matched_by"].as_str(),
                        Some("dedent"),
                        "{ctx}: expected matched_by=dedent on .{ext}: {res}"
                    );
                } else {
                    let (code, _msg, _rec) = exec_err(&hand, &alice, "Edit", args, &ctx).await;
                    assert_eq!(
                        code, "conflict",
                        "{ctx}: expected conflict rejecting dedent on .{ext}"
                    );
                }
            }
            // Line-number prefix self-heal (`12: foo`).
            4 => {
                let name = format!("ln_{case_idx}.rs");
                let pad_lines = 1 + rng.next_usize(12);
                let mut body = String::new();
                for p in 0..pad_lines {
                    body.push_str(&format!("// pad {p}{eol}"));
                }
                let start_ln = pad_lines + 1;
                body.push_str(&format!(
                    "let ln_a = {case_idx};{eol}let ln_b = {case_idx} + 1;{eol}"
                ));
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write ln");

                let old_prefixed = format!(
                    "{start_ln}: let ln_a = {case_idx};\n{}: let ln_b = {case_idx} + 1;",
                    start_ln + 1
                );
                let res = exec_ok(
                    &hand,
                    &alice,
                    "Edit",
                    json!({
                        "path": name,
                        "old_string": old_prefixed,
                        "new_string": format!("let ln_a = {};\nlet ln_b = {};", case_idx + 10, case_idx + 11),
                        "expected_sha256": &sha[..SHORT_HASH_LEN],
                        "preview": true,
                    }),
                    &ctx,
                )
                .await;
                assert_eq!(
                    res["files"][0]["matched_by"].as_str(),
                    Some("line_number_stripped"),
                    "{ctx}: expected line_number_stripped self-heal: {res}"
                );
            }
            // Mismatch `ClosestSegment` recovery bounds (<= 2,400 bytes, valid UTF-8).
            _ => {
                let name = format!("miss_{case_idx}.rs");
                let mut body = String::new();
                for ln in 0..25 {
                    let filler = if ln == 12 && rng.next_bool(1, 2) {
                        "🦀".repeat(400)
                    } else {
                        "segment_token".to_owned()
                    };
                    body.push_str(&format!("// line {ln}: {filler}_{case_idx}{eol}"));
                }
                let sha = sha256_hex(body.as_bytes());
                fs::write(dir.path().join(&name), body.as_bytes()).expect("write miss");

                let (code, _msg, recovery) = exec_err(
                    &hand,
                    &alice,
                    "Edit",
                    json!({
                        "path": name,
                        "old_string": format!("// line 12: COMPLETELY_WRONG_NEEDLE_{case_idx}"),
                        "new_string": "replacement",
                        "expected_sha256": &sha[..SHORT_HASH_LEN],
                        "preview": true,
                    }),
                    &ctx,
                )
                .await;
                assert_eq!(code, "conflict", "{ctx}: expected conflict on mismatch");
                assert!(
                    recovery.len() <= MAX_RECOVERY_SNIPPET_BYTES,
                    "{ctx}: recovery exceeded {MAX_RECOVERY_SNIPPET_BYTES} bytes (got {})",
                    recovery.len()
                );
                assert!(
                    std::str::from_utf8(recovery.as_bytes()).is_ok(),
                    "{ctx}: recovery was not valid UTF-8"
                );
            }
        }
    }
}

#[test]
fn perf_snapshot_cache_16_thread_concurrent_isolation_and_persist() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = tempfile::tempdir().expect("state tempdir");
    let shared_path = dir.path().join("shared.rs");
    let alice_path = dir.path().join("alice_only.rs");
    let bob_path = dir.path().join("bob_only.rs");
    let multi_path = dir.path().join("multi.ts");

    fs::write(&shared_path, "pub fn shared() -> i32 { 1 }\n").expect("write shared");
    fs::write(&alice_path, "pub fn alice_fn() -> i32 { 10 }\n").expect("write alice");
    fs::write(&bob_path, "pub fn bob_fn() -> i32 { 20 }\n").expect("write bob");
    fs::write(
        &multi_path,
        "export function multi(x: number): number { return x + 1; }\n",
    )
    .expect("write multi");

    let alice = test_principal(dir.path(), "alice", "cred-alice");
    let bob = test_principal(dir.path(), "bob", "cred-bob");
    let hand = Arc::new(test_hand(dir.path(), state.path()));
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("build tokio runtime"),
    );

    // Seed Alice's and Bob's isolated reads before thrashing.
    rt.block_on(async {
        let a_read = exec_ok(
            &hand,
            &alice,
            "Read",
            json!({"path": "alice_only.rs"}),
            "seed alice read",
        )
        .await;
        assert!(a_read["sha256"].as_str().is_some());

        let b_read = exec_ok(
            &hand,
            &bob,
            "Read",
            json!({"path": "bob_only.rs"}),
            "seed bob read",
        )
        .await;
        assert!(b_read["sha256"].as_str().is_some());

        // Cross-principal isolation: Bob cannot edit `alice_only.rs` by omitting expected_sha256.
        let (code, _msg, _rec) = exec_err(
            &hand,
            &bob,
            "Edit",
            json!({
                "path": "alice_only.rs",
                "old_string": "10",
                "new_string": "99",
                "preview": true,
            }),
            "bob cannot inherit alice occ hash",
        )
        .await;
        assert_eq!(code, "invalid_arguments");

        // Cross-principal isolation: Alice cannot edit `bob_only.rs` by omitting expected_sha256.
        let (code, _msg, _rec) = exec_err(
            &hand,
            &alice,
            "Edit",
            json!({
                "path": "bob_only.rs",
                "old_string": "20",
                "new_string": "99",
                "preview": true,
            }),
            "alice cannot inherit bob occ hash",
        )
        .await;
        assert_eq!(code, "invalid_arguments");
    });

    // Spawn 16 OS threads hammering Read, Outline, since_sha256, and preview Edit in parallel.
    let mut handles = Vec::with_capacity(16);
    for tid in 0..16usize {
        let hand = Arc::clone(&hand);
        let rt = Arc::clone(&rt);
        let is_alice = tid % 2 == 0;
        let principal = if is_alice { alice.clone() } else { bob.clone() };
        let own_file = if is_alice {
            "alice_only.rs"
        } else {
            "bob_only.rs"
        };
        let other_file = if is_alice {
            "bob_only.rs"
        } else {
            "alice_only.rs"
        };
        handles.push(std::thread::spawn(move || {
            let mut rng =
                Xorshift64::new(CONC_SEED ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            rt.block_on(async {
                for iter in 0..40usize {
                    let ctx = format!("seed=0x{CONC_SEED:016x} tid={tid} iter={iter}");
                    match rng.next_usize(5) {
                        0 => {
                            let r = exec_ok(
                                &hand,
                                &principal,
                                "Read",
                                json!({"path": "shared.rs"}),
                                &ctx,
                            )
                            .await;
                            assert_eq!(r["total_lines"], json!(1), "{ctx}");
                        }
                        1 => {
                            let r =
                                exec_ok(&hand, &principal, "Read", json!({"path": own_file}), &ctx)
                                    .await;
                            let sha = r["sha256"].as_str().expect("sha256");
                            let r2 = exec_ok(
                                &hand,
                                &principal,
                                "Read",
                                json!({"path": own_file, "since_sha256": sha}),
                                &ctx,
                            )
                            .await;
                            assert_eq!(r2["unchanged"], json!(true), "{ctx}");
                        }
                        2 => {
                            let r = exec_ok(
                                &hand,
                                &principal,
                                "Read",
                                json!({"path": "multi.ts", "outline": true}),
                                &ctx,
                            )
                            .await;
                            assert!(
                                r["symbols"].is_array(),
                                "{ctx}: outline symbols missing: {r}"
                            );
                        }
                        3 => {
                            let old_lit = if is_alice { "10" } else { "20" };
                            let r = exec_ok(
                                &hand,
                                &principal,
                                "Edit",
                                json!({
                                    "path": own_file,
                                    "old_string": old_lit,
                                    "new_string": "77",
                                    "preview": true,
                                }),
                                &ctx,
                            )
                            .await;
                            assert!(
                                r["files"][0]["diff"]
                                    .as_str()
                                    .is_some_and(|d| d.contains("77")),
                                "{ctx}: expected implicit OCC preview edit to succeed: {r}"
                            );
                        }
                        _ => {
                            let (code, _msg, _rec) = exec_err(
                                &hand,
                                &principal,
                                "Edit",
                                json!({
                                    "path": other_file,
                                    "old_string": "10",
                                    "new_string": "88",
                                    "preview": true,
                                }),
                                &ctx,
                            )
                            .await;
                            assert_eq!(
                                code, "invalid_arguments",
                                "{ctx}: cross-principal OCC isolation violated!"
                            );
                        }
                    }
                }
            });
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // Drop `Hand` so `SnapshotCache::drop` flushes `read-cache.json`, then reopen and re-verify.
    drop(hand);
    let reopened = test_hand(dir.path(), state.path());
    rt.block_on(async {
        // Alice's persisted OCC baseline on `alice_only.rs` survives reload.
        let r = exec_ok(
            &reopened,
            &alice,
            "Edit",
            json!({
                "path": "alice_only.rs",
                "old_string": "10",
                "new_string": "42",
                "preview": true,
            }),
            "alice persisted occ after reload",
        )
        .await;
        assert!(
            r["files"][0]["diff"]
                .as_str()
                .is_some_and(|d| d.contains("42")),
            "expected alice persisted OCC preview edit to succeed: {r}"
        );

        // Bob STILL does not inherit Alice's persisted OCC baseline after reload.
        let (code, _msg, _rec) = exec_err(
            &reopened,
            &bob,
            "Edit",
            json!({
                "path": "alice_only.rs",
                "old_string": "10",
                "new_string": "42",
                "preview": true,
            }),
            "bob isolation after reload",
        )
        .await;
        assert_eq!(code, "invalid_arguments");
    });
}
