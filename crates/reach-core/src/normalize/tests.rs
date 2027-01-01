use super::*;
use crate::error::Code;
use crate::operation::Operation;
use serde_json::json;

#[test]
fn read_and_sh_aliases_and_clamps() {
    let op = Operation::decode(
        "Read",
        json!({ "file_path": "  src/lib.rs:10-20  ", "start_line": 5, "max_lines": 9999, "depth": 9 }),
    )
    .unwrap();
    let Operation::Read(a) = op else {
        panic!("expected Read");
    };
    assert_eq!(a.path, "src/lib.rs:10-20");
    assert_eq!(a.offset.unwrap().get(), 5);
    assert_eq!(a.limit.unwrap().get(), 2000);
    assert_eq!(a.depth.unwrap().get(), 4);

    let (sh_op, stats) =
        Operation::decode_with_stats("Sh", json!({ "cmd": "echo hi", "timeout_seconds": 120 }))
            .unwrap();
    let Operation::Shell(s) = sh_op else {
        panic!("expected Sh");
    };
    assert_eq!(s.command.as_deref(), Some("echo hi"));
    assert_eq!(s.timeout_ms.unwrap().get(), 120_000);
    assert_eq!(stats.alias_rewrites, 2);

    let err = Operation::decode("Sh", json!({ "command": "x", "timeout_s": 90000 })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    let err_alias =
        Operation::decode("Sh", json!({ "command": "x", "timeout_seconds": 90000 })).unwrap_err();
    assert_eq!(err_alias.code, Code::InvalidArguments);
    assert!(
        err_alias.message.contains("timeout_seconds"),
        "{}",
        err_alias.message
    );

    // Explicit JSON `null` for timeout_ms / timeout_s decodes cleanly as None.
    let Operation::Shell(s_null_ms) =
        Operation::decode("Shell", json!({ "command": "x", "timeout_ms": null })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert!(s_null_ms.timeout_ms.is_none());
    let Operation::Shell(s_null_s) =
        Operation::decode("Shell", json!({ "command": "x", "timeout_s": null })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert!(s_null_s.timeout_ms.is_none());

    // Shell `compact`: boolean canonical + legacy `"auto"`/`"off"` aliases
    let (sh_auto, cstats) =
        Operation::decode_with_stats("Shell", json!({ "command": "x", "compact": "auto" }))
            .unwrap();
    let Operation::Shell(sa) = sh_auto else {
        panic!("expected Shell");
    };
    assert_eq!(sa.compact, Some(true));
    assert_eq!(cstats.alias_rewrites, 1);

    let Operation::Shell(so) =
        Operation::decode("Shell", json!({ "command": "x", "compact": "off" })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(so.compact, Some(false));

    let Operation::Shell(sb) =
        Operation::decode("Shell", json!({ "command": "x", "compact": false })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(sb.compact, Some(false));

    assert!(Operation::decode("Shell", json!({ "command": "x", "compact": "bogus" })).is_err());
}

#[test]
fn edit_multi_file_aliases_and_path_cleaning() {
    let op = Operation::decode(
        "Edit",
        json!({
            "files": [
                { "file_path": "  src/a.rs  ", "old_text": "foo", "new_text": "bar" }
            ]
        }),
    )
    .unwrap();
    let Operation::Edit(e) = op else {
        panic!("expected Edit");
    };
    let files = e.files.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "src/a.rs");
    assert_eq!(files[0].old_string.as_deref(), Some("foo"));
    assert_eq!(files[0].new_string.as_deref(), Some("bar"));
}

#[test]
fn camel_case_glob_dir_grep_type_and_edit_aliases() {
    let (glob_op, stats) =
        Operation::decode_with_stats("Glob", json!({ "pattern": "*.rs", "dir": "src" })).unwrap();
    let Operation::Glob(g) = glob_op else {
        panic!("expected Glob");
    };
    assert_eq!(g.path.as_deref(), Some("src"));
    assert!(g.cwd.is_none());
    assert_eq!(stats.alias_rewrites, 1);

    let (grep_op, gstats) = Operation::decode_with_stats(
        "Grep",
        json!({ "pattern": "fn main", "ignoreCase": true, "contextLines": 3, "type": "rust" }),
    )
    .unwrap();
    let Operation::Grep(gr) = grep_op else {
        panic!("expected Grep");
    };
    assert!(gr.case_insensitive);
    assert_eq!(gr.context.unwrap().get(), 3);
    assert_eq!(gr.glob.as_deref(), Some("*.rs"));
    assert_eq!(gstats.alias_rewrites, 3);

    let (_, ic_stats) =
        Operation::decode_with_stats("Grep", json!({ "pattern": "x", "ignoreCase": true }))
            .unwrap();
    assert_eq!(ic_stats.alias_rewrites, 1);

    // Conflict between glob and type
    let err = Operation::decode(
        "Grep",
        json!({ "pattern": "x", "glob": "*.rs", "type": "rust" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Unknown grep type
    let err = Operation::decode("Grep", json!({ "pattern": "x", "type": "cobol99" })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Conflict between camelCase and snake_case
    let err = Operation::decode(
        "Edit",
        json!({ "path": "a.rs", "oldString": "a", "old_string": "b", "new_string": "c" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Conflict between two distinct camelCase variants normalizing to the same snake_case key
    let err = Operation::decode(
        "Edit",
        json!({ "path": "a.rs", "oldString": "a", "OldString": "b", "new_string": "c" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(err.message.contains("oldString"), "{}", err.message);
    assert!(err.message.contains("OldString"), "{}", err.message);

    // Edit camelCase + target/replacement aliases
    let op = Operation::decode(
        "Edit",
        json!({
            "filePath": "a.rs",
            "edits": [{ "target": "a", "replacement": "b", "replaceAll": true }]
        }),
    )
    .unwrap();
    let Operation::Edit(e) = op else {
        panic!("expected Edit");
    };
    assert_eq!(e.path.as_deref(), Some("a.rs"));
    let edits = e.edits.unwrap();
    assert_eq!(edits[0].old_string.as_deref(), Some("a"));
    assert_eq!(edits[0].new_string, "b");
    assert!(edits[0].replace_all);

    // Read numLines -> limit
    let (op, rstats) =
        Operation::decode_with_stats("Read", json!({ "filePath": "a.rs", "numLines": 42 }))
            .unwrap();
    let Operation::Read(r) = op else {
        panic!("expected Read");
    };
    assert_eq!(r.limit.unwrap().get(), 42);
    assert_eq!(rstats.alias_rewrites, 2);

    // Read numeric tail + numLines conflict names tail cleanly
    let err = Operation::decode(
        "Read",
        json!({ "path": "a.rs", "tail": 10, "numLines": 20 }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(err.message.contains("tail"), "{}", err.message);
}

#[test]
fn clean_path_handles_file_uris_and_percent_encoding() {
    assert_eq!(
        clean_path(" file:///tmp/hello%20world.rs "),
        "/tmp/hello world.rs"
    );
    assert_eq!(clean_path("file:///C:/Users/dev/a.rs"), "C:/Users/dev/a.rs");
}

#[test]
fn enrich_decode_failure_lists_expected_fields_when_distance_gt_2() {
    let err = Operation::decode("Read", json!({ "completely_wrong_field": true })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(
        err.recovery.contains("Expected fields:"),
        "unexpected recovery hint: {}",
        err.recovery
    );
}

#[test]
fn cross_tool_dialect_aliases_for_read_proc_send_and_write_overwrite() {
    // Read outline canonical `pattern` + legacy `match` / `symbol_match` aliases
    let (op, stats) = Operation::decode_with_stats(
        "Read",
        json!({ "path": "src", "outline": true, "pattern": "fn run_" }),
    )
    .unwrap();
    let Operation::Read(r) = op else {
        panic!("expected Read");
    };
    assert_eq!(r.symbol_match.as_deref(), Some("fn run_"));
    assert_eq!(stats.alias_rewrites, 0);

    let (op_m, stats_m) = Operation::decode_with_stats(
        "Read",
        json!({ "path": "src", "outline": true, "match": "fn run_" }),
    )
    .unwrap();
    let Operation::Read(rm) = op_m else {
        panic!("expected Read");
    };
    assert_eq!(rm.symbol_match.as_deref(), Some("fn run_"));
    assert_eq!(stats_m.alias_rewrites, 1);

    // Conflict between `match` and `pattern`
    let m_conflict = Operation::decode(
        "Read",
        json!({ "path": "src", "outline": true, "match": "a", "pattern": "b" }),
    )
    .unwrap_err();
    assert_eq!(m_conflict.code, Code::InvalidArguments);

    // Edit camelCase + snake_case aliases & falsy-value conflict detection (Rust SSOT)
    let Operation::Edit(ed) = Operation::decode(
        "Edit",
        json!({
            "files": [
                { "path": "d.rs", "edits": [{ "old_text": "p", "new_text": "q", "endLine": 5, "replaceAll": true }] },
                { "path": "e.rs", "oldText": "m", "newText": "n", "replaceAll": false }
            ]
        }),
    )
    .unwrap() else {
        panic!("expected Edit");
    };
    let ed_files = ed.files.unwrap();
    assert_eq!(
        ed_files[0].edits.as_ref().unwrap()[0].old_string.as_deref(),
        Some("p")
    );
    assert_eq!(
        ed_files[0].edits.as_ref().unwrap()[0]
            .end_line
            .unwrap()
            .get(),
        5
    );
    assert!(ed_files[0].edits.as_ref().unwrap()[0].replace_all);
    assert_eq!(ed_files[1].old_string.as_deref(), Some("m"));
    assert!(!ed_files[1].replace_all);
    assert!(
        Operation::decode(
            "Edit",
            json!({ "path": "a.rs", "replace_all": false, "replaceAll": true, "old_string": "a", "new_string": "b" })
        )
        .is_err()
    );
    assert!(
        Operation::decode(
            "Edit",
            json!({ "path": "a.rs", "old_string": "", "old_text": "x", "new_string": "y" })
        )
        .is_err()
    );

    // ProcSend `input` / `content` -> `text`
    let (ps_op, ps_stats) =
        Operation::decode_with_stats("ProcSend", json!({ "id": "p_123456", "input": "hello\n" }))
            .unwrap();
    let Operation::ProcSend(ps) = ps_op else {
        panic!("expected ProcSend");
    };
    assert_eq!(ps.text.as_deref(), Some("hello\n"));
    assert_eq!(ps_stats.alias_rewrites, 1);

    let ps_conflict = Operation::decode(
        "ProcSend",
        json!({ "id": "p_123456", "text": "a", "content": "b" }),
    )
    .unwrap_err();
    assert_eq!(ps_conflict.code, Code::InvalidArguments);

    // Write `overwrite: true` and `Overwrite: true` strip cleanly; `overwrite: false` fails closed
    let (w_op, w_stats) = Operation::decode_with_stats(
        "Write",
        json!({ "path": "a.txt", "content": "ok", "Overwrite": true }),
    )
    .unwrap();
    assert!(matches!(w_op, Operation::Write(_)));
    assert_eq!(w_stats.alias_rewrites, 1);

    let w_false = Operation::decode(
        "Write",
        json!({ "path": "a.txt", "content": "ok", "overwrite": false }),
    )
    .unwrap_err();
    assert_eq!(w_false.code, Code::InvalidArguments);
}
