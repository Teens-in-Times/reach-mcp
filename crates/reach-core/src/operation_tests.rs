use super::*;

#[test]
fn v32_operation_registry_has_16_ops_11_hot_5_cold() {
    assert_eq!(OperationKind::ALL.len(), 16);
    let cold: Vec<&str> = OperationKind::ALL
        .iter()
        .filter(|k| k.is_cold())
        .map(|k| k.js_name())
        .collect();
    assert_eq!(
        cold,
        vec!["recover", "info", "transfer", "git", "apply_patch"]
    );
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
