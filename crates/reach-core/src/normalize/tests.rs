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
    assert_eq!(s.timeout_s.unwrap().get(), 120);
    assert_eq!(stats.alias_rewrites, 2);

    let err = Operation::decode("Sh", json!({ "command": "x", "timeout_s": 90000 })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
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
