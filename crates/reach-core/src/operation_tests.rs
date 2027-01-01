use super::*;
use serde_json::json;

#[test]
fn v32_operation_registry_has_13_ops_10_hot_3_cold() {
    assert_eq!(OperationKind::ALL.len(), 13);
    let cold: Vec<&str> = OperationKind::ALL
        .iter()
        .filter(|k| k.is_cold())
        .map(|k| k.js_name())
        .collect();
    assert_eq!(cold, vec!["recover", "info", "transfer"]);
    assert!(OperationKind::ProcRead.is_read_only());
    assert!(!OperationKind::Shell.is_read_only());
    assert_eq!(OperationKind::from_name("Sh"), Some(OperationKind::Shell));
    assert_eq!(OperationKind::from_name("sh"), Some(OperationKind::Shell));
}

#[test]
fn decode_and_decode_str_include_serde_field_path_on_error() {
    let err_val = Operation::decode("Edit", json!({ "files": [{ "path": 123 }] })).unwrap_err();
    assert!(
        err_val.message.contains("files[0].path"),
        "expected nested field path in decode error, got: {}",
        err_val.message
    );

    let err_str =
        Operation::decode_str("Read", r#"{"path": "a.txt", "limit": "not_a_number"}"#).unwrap_err();
    assert!(
        err_str.message.contains("limit"),
        "expected field path in decode_str error, got: {}",
        err_str.message
    );
}

#[test]
fn typed_tool_and_outer_typed_tool_preserve_wire_schema_annotations_and_meta() {
    let inner = typed_tool::<ReadArgs>("Read", "Read file contents", true, false);
    let inner_json = serde_json::to_value(&inner).expect("serialize inner tool");
    assert_eq!(inner_json["name"], "Read");
    assert_eq!(inner_json["description"], "Read file contents");
    assert!(inner_json["inputSchema"].get("$schema").is_none());
    assert_eq!(
        inner_json["inputSchema"]["properties"]["limit"]["type"],
        "integer"
    );
    assert_eq!(
        inner_json["inputSchema"]["properties"]["limit"]["minimum"],
        1
    );
    assert_eq!(
        inner_json["inputSchema"]["properties"]["limit"]["maximum"],
        2000
    );
    assert_eq!(
        inner_json["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "openWorldHint": false
        })
    );
    assert!(inner_json.get("_meta").is_none());
    let inner_keys: Vec<&str> = inner_json
        .as_object()
        .expect("inner tool object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        inner_keys,
        vec!["annotations", "description", "inputSchema", "name"]
    );

    let outer = outer_typed_tool::<ShellArgs>("Exec", "Execute shell", false, true);
    let outer_json = serde_json::to_value(&outer).expect("serialize outer tool");
    assert_eq!(outer_json["name"], "Exec");
    assert_eq!(outer_json["description"], "Execute shell");
    assert!(outer_json["inputSchema"].get("$schema").is_none());
    assert!(outer_json["inputSchema"].get("$defs").is_none());
    assert_eq!(
        outer_json["annotations"],
        json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "openWorldHint": true
        })
    );
    assert_eq!(outer_json["_meta"], json!({ "anthropic/alwaysLoad": true }));
    let outer_keys: Vec<&str> = outer_json
        .as_object()
        .expect("outer tool object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        outer_keys,
        vec!["_meta", "annotations", "description", "inputSchema", "name"]
    );
}
