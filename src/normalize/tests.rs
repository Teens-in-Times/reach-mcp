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
