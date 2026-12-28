//! Crate-internal unit/characterization test infrastructure (`src/tests/`).
//!
//! Placed under `src/tests/` (never `src/test_support/`) so `arch_fitness.rs`'s
//! `is_excluded_from_dag_scan` (`dir == "tests"`) exempts test-only helpers cleanly.

pub(crate) mod support;

use serde_json::json;
use support::{
    InternalTestEnv, PrincipalBuilder, SecretCanary, assert_write_only_failure_scrubbed,
    assert_write_only_receipt_scrubbed, set_file_age, test_policy,
};

#[tokio::test]
async fn internal_testkit_canary_and_mtime_smoke() {
    let env = InternalTestEnv::new();
    let rw = env.issue("alice", &["*"], vec![env.root.clone()]);
    let wo = PrincipalBuilder::write_only("blind", &env.root).build();

    assert_eq!(SecretCanary::new("x", "a\n\nb\n").line_count(), 3);
    assert_eq!(SecretCanary::new("x", "\n").line_count(), 1);
    assert_eq!(SecretCanary::new("x", "").line_count(), 0);

    let canary = SecretCanary::new(
        "CANARY_TOP_SECRET_99481",
        "alpha = 1\n\nCANARY_TOP_SECRET_99481\nbeta = 2\n",
    );
    assert_eq!(canary.line_count(), 4);
    let target = env.root.join("vault.txt");
    std::fs::write(&target, canary.file_bytes()).expect("write vault.txt");
    set_file_age(&target, -10);

    let (_, pol) = test_policy(&env.root);
    assert!(pol.check(&target).is_ok());

    // RW read succeeds; write-only conflict error and write-only edit receipt are 100% scrubbed.
    let _ = env
        .hand
        .execute_for(&rw, "Read", json!({ "path": "vault.txt" }))
        .await
        .expect("rw read");

    let bad_write = env
        .hand
        .execute_for(
            &wo,
            "Write",
            json!({
                "path": "vault.txt",
                "content": "overwritten\n",
                "expected_sha256": "00000000"
            }),
        )
        .await;
    assert_write_only_failure_scrubbed(&bad_write, &[&canary]);

    let ok_edit = env
        .hand
        .execute_for(
            &wo,
            "Edit",
            json!({
                "path": "vault.txt",
                "old_string": "alpha = 1",
                "new_string": "alpha = 42",
                "expected_sha256": canary.sha8()
            }),
        )
        .await
        .expect("wo edit with explicit sha8");
    assert_write_only_receipt_scrubbed(&ok_edit, &[&canary]);
}
