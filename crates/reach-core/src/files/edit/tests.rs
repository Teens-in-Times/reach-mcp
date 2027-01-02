use super::{
    matching::{
        adapt_crlf, apply_single_edit, is_dedent_allowed_path, try_dedent_unique_edit,
        try_trimmed_line_edit,
    },
    recovery::{MAX_RECOVERY_SNIPPET_BYTES, has_line_number_prefix},
};
use crate::error::Code;
use std::borrow::Cow;
use std::path::Path;

#[test]
fn avoids_indented_yaml_false_positives_and_catches_read_prefixes() {
    assert!(!has_line_number_prefix("  80: http"));
    assert!(!has_line_number_prefix("  80: http\n  443: https"));
    assert!(!has_line_number_prefix("80: http\n443: https"));
    assert!(!has_line_number_prefix("let x = 1;"));

    assert!(has_line_number_prefix("1: let x = 1;"));
    assert!(has_line_number_prefix("10: fn foo() {\n11:     bar();"));
    assert!(has_line_number_prefix("  10: fn foo() {\n  11:     bar();"));
    assert!(has_line_number_prefix("10: let x = 1;\n11:"));
}

#[test]
fn dedent_allowlist_forbids_indentation_sensitive_and_unknown_files() {
    for ok in [
        "a.rs", "a.ts", "a.tsx", "a.go", "a.java", "a.cpp", "a.json", "a.toml", "a.css",
    ] {
        assert!(
            is_dedent_allowed_path(Path::new(ok)),
            "expected allowed: {ok}"
        );
    }
    for bad in [
        "a.py", "a.pyi", "a.yaml", "a.yml", "Makefile", "a.mk", "a.haml", "a.pug", "a.sass",
        "a.nim", "a.hs", "README", "a.txt",
    ] {
        assert!(
            !is_dedent_allowed_path(Path::new(bad)),
            "expected forbidden: {bad}"
        );
    }
}

#[test]
fn dedent_unique_match_reindents_brace_language_and_skips_python() {
    let rs = "fn outer() {\n    if ok {\n        let a = 1;\n        let b = 2;\n    }\n}\n";
    let old = "let a = 1;\nlet b = 2;\n";
    let new = "let a = 10;\nlet b = 20;\n";
    let (out, mb) =
        apply_single_edit(Path::new("lib.rs"), rs, old, new, false, rs.as_bytes()).unwrap();
    assert_eq!(mb, Some("dedent"));
    assert!(
        out.contains("        let a = 10;\n        let b = 20;\n"),
        "{out}"
    );

    // Strictly forbidden on .py!
    let py = "def outer():\n    if ok:\n        a = 1\n        b = 2\n";
    assert!(
        try_dedent_unique_edit(
            Path::new("app.py"),
            py,
            "a = 1\nb = 2\n",
            "a = 10\nb = 20\n",
            false
        )
        .is_none()
    );
}

#[test]
fn trimmed_line_edit_rejects_multiple_hits_even_with_replace_all_and_caps_at_five_lines() {
    let body = (1..=7)
        .map(|_| "    let dup = 1;   ")
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    for replace_all in [false, true] {
        let err = try_trimmed_line_edit(&body, "    let dup = 1;", "    let dup = 2;", replace_all)
            .expect("should match via trailing-whitespace normalization")
            .unwrap_err();
        assert_eq!(err.code, Code::AmbiguousMatch);
        assert!(
            err.message.contains("7 times (lines 1, 2, 3, 4, 5, ...)"),
            "{}",
            err.message
        );
    }
}

#[test]
fn not_found_recovery_includes_bounded_snippet_and_wire_sha256() {
    let long_line = format!("fn target_fn() {{ let msg = \"{}\"; }}", "中".repeat(120));
    let mut content = String::new();
    for i in 1..=25 {
        if i == 15 {
            content.push_str(&long_line);
        } else {
            content.push_str(&format!("fn filler_{i:02}() {{ let v = {i}; }}"));
        }
        content.push('\n');
    }
    let err = apply_single_edit(
        Path::new("target.rs"),
        &content,
        "fn target_fn() { let msg = \"wrong\"; }",
        "fn target_fn() {}",
        false,
        content.as_bytes(),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::Conflict);
    let full_hash = crate::files::hash(content.as_bytes());
    let expected_sha = crate::changes::wire_hash(&full_hash);
    assert!(
        err.recovery.contains(&format!("sha256: {expected_sha}")),
        "{}",
        err.recovery
    );
    assert!(
        err.recovery.contains("lines 7-") && err.recovery.contains("15: fn target_fn"),
        "{}",
        err.recovery
    );
    assert!(
        err.recovery.len() <= MAX_RECOVERY_SNIPPET_BYTES,
        "recovery exceeded {MAX_RECOVERY_SNIPPET_BYTES} bytes: {}",
        err.recovery.len()
    );
}

#[cfg(feature = "ast")]
#[test]
fn mixed_batch_edits_re_resolves_symbol_after_line_insertion() {
    let src = "fn alpha() {\n    let x = 1;\n}\n\nfn beta() -> i32 {\n    1\n}\n\nfn gamma() -> i32 {\n    2\n}\n";
    let edits = vec![
        crate::operation::EditOp {
            old_string: Some("    let x = 1;\n".to_owned()),
            start_line: None,
            end_line: None,
            symbol: None,
            new_string: "    let x = 1;\n    let y = 2;\n    let z = 3;\n    let _ = (x, y, z);\n"
                .to_owned(),
            replace_all: false,
        },
        crate::operation::EditOp {
            old_string: None,
            start_line: None,
            end_line: None,
            symbol: Some("beta".to_owned()),
            new_string: "fn beta() -> i32 {\n    42\n}\n".to_owned(),
            replace_all: false,
        },
    ];
    let mut diags = Vec::new();
    let (out, _) = super::apply_batch_mixed_edits(
        Path::new("lib.rs"),
        src,
        &edits,
        false,
        "lib.rs",
        src.as_bytes(),
        &mut diags,
    )
    .expect("mixed batch edit should succeed")
    .expect("mixed batch edit should produce updated text");
    let expected = "fn alpha() {\n    let x = 1;\n    let y = 2;\n    let z = 3;\n    let _ = (x, y, z);\n}\n\nfn beta() -> i32 {\n    42\n}\n\nfn gamma() -> i32 {\n    2\n}\n";
    assert_eq!(out, expected);
}

#[test]
fn plan_edit_files_merges_same_path_sequentially_and_handles_cross_file_atomicity() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.rs");
    let b = dir.path().join("b.rs");
    std::fs::write(&a, "\u{feff}fn a() {\n    let x = 1;\n    let y = 2;\n}\n").unwrap();
    std::fs::write(&b, "fn b() { let z = 3; }\n").unwrap();

    let sha_a = crate::files::hash(&std::fs::read(&a).unwrap());
    let sha_b = crate::files::hash(&std::fs::read(&b).unwrap());
    let policy = crate::policy::Policy::unrestricted_for_test(dir.path());

    // Multiple edits to same path (including `./a.rs` vs `a.rs`), one depending on previous,
    // plus a second file `b.rs`, plus dedent fallback on one step.
    let args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "files": [
            { "path": "./a.rs", "old_string": "let x = 1;", "new_string": "let x = 10;", "expected_sha256": sha_a },
            { "path": "b.rs", "old_string": "let z = 3;", "new_string": "let z = 30;", "expected_sha256": sha_b },
            { "path": "a.rs", "old_string": "let x = 10;\nlet y = 2;\n", "new_string": "let x = 100;\nlet y = 200;\n", "expected_sha256": sha_a }
        ]
    }))
    .unwrap();

    let planned = super::plan_edit(dir.path(), &args, &policy).expect("merged plan should succeed");
    assert_eq!(
        planned.len(),
        2,
        "must produce exactly 1 Change per unique path"
    );
    assert_eq!(planned[0].matched_by.as_deref(), Some("dedent"));

    // Verify changes::validate accepts the merged change set and execute commits cleanly.
    crate::changes::validate(&planned).expect("merged changes must pass changes::validate");
    let receipt = crate::changes::execute(&planned, false).expect("execute should succeed");
    assert!(receipt.success);

    let final_a = std::fs::read(&a).unwrap();
    assert!(
        final_a.starts_with(b"\xEF\xBB\xBF"),
        "UTF-8 BOM must be preserved"
    );
    let final_a_str = std::str::from_utf8(&final_a[3..]).unwrap();
    assert_eq!(
        final_a_str,
        "fn a() {\n    let x = 100;\n    let y = 200;\n}\n"
    );
    assert_eq!(
        std::fs::read_to_string(&b).unwrap(),
        "fn b() { let z = 30; }\n"
    );
}

#[test]
fn plan_edit_files_same_path_error_is_atomic_and_rejects_wrong_expected_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.rs");
    let b = dir.path().join("b.rs");
    let orig_a = "let a = 1;\nlet b = 2;\n";
    let orig_b = "let c = 3;\n";
    std::fs::write(&a, orig_a).unwrap();
    std::fs::write(&b, orig_b).unwrap();

    let sha_a = crate::files::hash(orig_a.as_bytes());
    let sha_b = crate::files::hash(orig_b.as_bytes());
    let policy = crate::policy::Policy::unrestricted_for_test(dir.path());

    // Second edit to a.rs fails -> entire batch fails with file path and files[2] index, 0 disk writes.
    let bad_match: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "files": [
            { "path": "b.rs", "old_string": "let c = 3;", "new_string": "let c = 33;", "expected_sha256": sha_b },
            { "path": "a.rs", "old_string": "let a = 1;", "new_string": "let a = 11;", "expected_sha256": sha_a },
            { "path": "a.rs", "old_string": "does_not_exist", "new_string": "nope" }
        ]
    }))
    .unwrap();
    let err = super::plan_edit(dir.path(), &bad_match, &policy)
        .err()
        .expect("should fail on missing old_string");
    assert_eq!(err.code, Code::Conflict);
    assert!(
        err.message.contains("a.rs") && err.message.contains("files[2]"),
        "expected path and files[2] index in error: {}",
        err.message
    );
    assert_eq!(std::fs::read_to_string(&a).unwrap(), orig_a);
    assert_eq!(std::fs::read_to_string(&b).unwrap(), orig_b);

    // Subsequent entry with an explicitly wrong expected_sha256 must fail with Conflict.
    let wrong_sha: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "files": [
            { "path": "a.rs", "old_string": "let a = 1;", "new_string": "let a = 11;", "expected_sha256": sha_a },
            { "path": "a.rs", "old_string": "let b = 2;", "new_string": "let b = 22;", "expected_sha256": "deadbeefdeadbeef" }
        ]
    }))
    .unwrap();
    let err2 = super::plan_edit(dir.path(), &wrong_sha, &policy)
        .err()
        .expect("wrong sha256 on second entry must fail");
    assert_eq!(err2.code, Code::Conflict);
    assert!(
        err2.message.contains("files[1]"),
        "expected files[1] in error: {}",
        err2.message
    );
}

#[test]
fn plan_edit_non_utf8_preserves_utf16_bom_and_cp1252_and_fails_closed_on_unmappable_or_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let policy = crate::policy::Policy::unrestricted_for_test(dir.path());

    // 1. UTF-16LE with BOM (`FF FE`) including CJK with zero NUL bytes
    let utf16_path = dir.path().join("legacy_utf16.txt");
    let orig_utf16_text = "漢字 = 1\r\nvalue = 42\r\n";
    let mut orig_utf16_bytes = vec![0xFF, 0xFE];
    for u in orig_utf16_text.encode_utf16() {
        orig_utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(&utf16_path, &orig_utf16_bytes).unwrap();
    let sha_utf16 = crate::files::hash(&orig_utf16_bytes);

    let edit_utf16: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "legacy_utf16.txt",
        "old_string": "value = 42",
        "new_string": "value = 99",
        "expected_sha256": sha_utf16
    }))
    .unwrap();
    let planned = super::plan_edit(dir.path(), &edit_utf16, &policy).unwrap();
    crate::changes::validate(&planned).unwrap();
    let receipt = crate::changes::execute(&planned, false).unwrap();
    assert!(receipt.success);

    let mut expected_utf16_bytes = vec![0xFF, 0xFE];
    for u in "漢字 = 1\r\nvalue = 99\r\n".encode_utf16() {
        expected_utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(std::fs::read(&utf16_path).unwrap(), expected_utf16_bytes);

    // 2. Windows-1252 (`CP1252`) lossless edit + fail-closed rejection on unmappable emoji.
    // Bind explicit CP1252 policy on this thread so non-Western Windows hosts (e.g. zh-CN CP936)
    // exercise the exact Windows-1252 path without mutating process-wide env vars.
    let cp1252_policy = crate::util::encoding::FallbackEncodingPolicy::Explicit(
        crate::util::encoding::SourceEncoding::Codepage(
            crate::util::encoding::CodePageId::WINDOWS_1252,
        ),
    );
    crate::util::encoding::with_test_fallback_encoding_policy(cp1252_policy, || {
        let cp1252_path = dir.path().join("price_cp1252.txt");
        let orig_cp1252 = b"Item: \x93caf\xe9\x94 \x97 \x8012\r\n";
        std::fs::write(&cp1252_path, orig_cp1252).unwrap();
        let sha_cp1252 = crate::files::hash(orig_cp1252);

        let bad_unmappable: crate::operation::EditArgs =
            serde_json::from_value(serde_json::json!({
                "path": "price_cp1252.txt",
                "old_string": "€12",
                "new_string": "€15 🚀",
                "expected_sha256": sha_cp1252
            }))
            .unwrap();
        let err = super::plan_edit(dir.path(), &bad_unmappable, &policy)
            .err()
            .expect("unmappable char in CP1252 must fail closed");
        assert_eq!(err.code, Code::UnsupportedEncoding);
        assert!(
            !err.message.contains("café") && !err.recovery.contains("café"),
            "error must be content-free: {err:?}"
        );
        assert_eq!(std::fs::read(&cp1252_path).unwrap(), orig_cp1252);

        let ok_cp1252: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": "price_cp1252.txt",
            "old_string": "€12",
            "new_string": "€25",
            "expected_sha256": sha_cp1252
        }))
        .unwrap();
        let planned_cp = super::plan_edit(dir.path(), &ok_cp1252, &policy).unwrap();
        let receipt_cp = crate::changes::execute(&planned_cp, false).unwrap();
        assert!(receipt_cp.success);
        assert_eq!(
            std::fs::read(&cp1252_path).unwrap(),
            b"Item: \x93caf\xe9\x94 \x97 \x8025\r\n"
        );
    });

    // 3. Corrupted mixed UTF-8 + undefined byte must fail closed without leaking file contents
    let corrupt_path = dir.path().join("secret_corrupt.txt");
    let corrupt_bytes = b"TOP_SECRET_TOKEN_XYZ \xe4\xb8\xad \x81\n";
    std::fs::write(&corrupt_path, corrupt_bytes).unwrap();
    let sha_corrupt = crate::files::hash(corrupt_bytes);
    let edit_corrupt: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "secret_corrupt.txt",
        "old_string": "foo",
        "new_string": "bar",
        "expected_sha256": sha_corrupt
    }))
    .unwrap();
    let err_corrupt = super::plan_edit(dir.path(), &edit_corrupt, &policy)
        .err()
        .expect("corrupt mixed bytes must fail closed");
    assert_eq!(err_corrupt.code, Code::UnsupportedEncoding);
    assert!(
        !err_corrupt.message.contains("TOP_SECRET_TOKEN_XYZ")
            && !err_corrupt.recovery.contains("TOP_SECRET_TOKEN_XYZ"),
        "error must never leak file contents: {err_corrupt:?}"
    );
    assert_eq!(std::fs::read(&corrupt_path).unwrap(), corrupt_bytes);
}

#[test]
fn normalizes_mixed_line_endings_without_doubling_cr() {
    assert_eq!(
        adapt_crlf("a\r\nb\nc\r\n", true).as_ref(),
        "a\r\nb\r\nc\r\n"
    );
    assert_eq!(adapt_crlf("\na\r\n", true).as_ref(), "\r\na\r\n");
    assert!(matches!(
        adapt_crlf("a\r\nb\r\n", true),
        Cow::Borrowed("a\r\nb\r\n")
    ));
    assert!(matches!(
        adapt_crlf("a\nb\n", false),
        Cow::Borrowed("a\nb\n")
    ));
}
