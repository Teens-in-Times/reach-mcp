use super::{
    parse::{key, normalize_hash_key},
    plan,
    unified::unescape_git_path,
};
use crate::{changes, error::Code, operation::PatchArgs, policy::Policy};
use serde_json::{Value, json};
use std::{fs, path::Path};

fn apply(cwd: &Path, v: &Value) -> anyhow::Result<crate::changes::Receipt> {
    let mut v = v.clone();
    if v.get("expected_sha256").is_none() {
        let hashes = fs::read_dir(cwd)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    json!(crate::files::hash(&fs::read(e.path()).unwrap())),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        v["expected_sha256"] = Value::Object(hashes);
    }
    let args = serde_json::from_value(v)?;
    let policy = Policy::unrestricted_for_test(cwd);
    Ok(changes::execute(&plan(cwd, &args, &policy)?, args.preview)?)
}

#[test]
fn validates_every_file_before_writing_and_preserves_crlf() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a"), "one\r\ntwo\r\n").unwrap();
    let bad = json!({"patch":"*** Begin Patch\n*** Add File: new\n+hello\n*** Update File: a\n@@\n-missing\n+bad\n*** End Patch"});
    assert!(apply(d.path(), &bad).is_err());
    assert!(!d.path().join("new").exists());
    let good = json!({"patch":"*** Begin Patch\n*** Update File: a\n@@\n one\n-two\n+three\n*** Add File: new\n+hello\n*** End Patch"});
    apply(d.path(), &good).unwrap();
    assert_eq!(fs::read(d.path().join("a")).unwrap(), b"one\r\nthree\r\n");
    assert_eq!(fs::read(d.path().join("new")).unwrap(), b"hello\n");
    assert!(
        apply(
            d.path(),
            &json!({"patch":"*** Begin Patch\n*** Delete File: ../outside\n*** End Patch"})
        )
        .is_err()
    );
}

#[test]
fn unique_context_hash_move_and_delete() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a"), "x\nx\n").unwrap();
    assert!(
        apply(
            d.path(),
            &json!({"patch":"*** Begin Patch\n*** Update File: a\n@@\n-x\n+y\n*** End Patch"})
        )
        .is_err()
    );
    let p = "*** Begin Patch\n*** Update File: a\n*** Move to: b\n@@\n x\n-x\n+y\n*** End Patch";
    assert!(
        apply(
            d.path(),
            &json!({"patch":p,"expected_sha256":{"a":"stale"}})
        )
        .is_err()
    );
    apply(d.path(), &json!({"patch":p})).unwrap();
    assert!(!d.path().join("a").exists());
    assert_eq!(fs::read_to_string(d.path().join("b")).unwrap(), "x\ny\n");
    apply(
        d.path(),
        &json!({"patch":"*** Begin Patch\n*** Delete File: b\n*** End Patch"}),
    )
    .unwrap();
    assert!(!d.path().join("b").exists());
}

#[test]
fn mixed_line_endings_bom_and_missing_final_newline_survive_contextual_edits() {
    let d = tempfile::tempdir().unwrap();
    let original = "\u{feff}one\r\ntwo\nthree\r\nlast";
    fs::write(d.path().join("a"), original).unwrap();
    let patch = "*** Begin Patch\n*** Update File: a\n@@\n one\n-two\n+TWO\n three\n*** End Patch";
    let preview = apply(d.path(), &json!({"patch":patch,"preview":true})).unwrap();
    assert!(preview.preview);
    assert_eq!(fs::read_to_string(d.path().join("a")).unwrap(), original);
    apply(d.path(), &json!({"patch":patch})).unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("a")).unwrap(),
        "\u{feff}one\r\nTWO\nthree\r\nlast"
    );
}

#[test]
fn anchor_disambiguates_hunks_and_windows_hash_keys_normalize() {
    let d = tempfile::tempdir().unwrap();
    let sub = d.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let original = "impl A {\n    fn run() {\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        work();\n    }\n}\n";
    fs::write(sub.join("code.rs"), original).unwrap();
    let sha = crate::files::hash(original.as_bytes());
    // Leading/trailing blank lines, backslash key vs forward-slash header, and @@ anchor.
    let patch = "\n*** Begin Patch\n*** Update File: sub/code.rs\n@@ impl B\n-        work();\n+        work_b();\n*** End Patch\n\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": patch,
        "expected_sha256": { "sub\\code.rs": sha }
    }))
    .unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    changes::execute(&plan(d.path(), &args, &policy).unwrap(), false).unwrap();
    let updated = fs::read_to_string(sub.join("code.rs")).unwrap();
    assert!(updated.contains("impl A {\n    fn run() {\n        work();"));
    assert!(updated.contains("impl B {\n    fn run() {\n        work_b();"));
    // Inline short @hash on header works without expected_sha256 map
    let short = &crate::files::hash(updated.as_bytes())[..12];
    let inline_patch = format!(
        "*** Begin Patch\n*** Update File: sub/code.rs @{short}\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch"
    );
    let inline_args: PatchArgs = serde_json::from_value(json!({"patch": inline_patch})).unwrap();
    changes::execute(&plan(d.path(), &inline_args, &policy).unwrap(), false).unwrap();
    assert!(
        fs::read_to_string(sub.join("code.rs"))
            .unwrap()
            .contains("work_a();")
    );
}

#[test]
fn unified_diff_format_and_quoted_expected_sha256_keys_work() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("chapters")).unwrap();
    let orig = "line1\nline2\nline3\n";
    fs::write(d.path().join("chapters/a.py"), orig).unwrap();
    fs::write(d.path().join("chapters/old.py"), "bye\n").unwrap();
    let sha_a = &crate::files::hash(orig.as_bytes())[..12];
    let sha_old = &crate::files::hash(b"bye\n")[..12];

    // Standard git/unified diff + accidental quoted JSON keys (observed in real agent logs)
    let udiff = "\
diff --git a/chapters/a.py b/chapters/a.py
index 1111111..2222222 100644
--- a/chapters/a.py
+++ b/chapters/a.py
@@ -1,3 +1,3 @@
 line1
-line2
+line2_updated
 line3
--- /dev/null
+++ b/chapters/added.py
@@ -0,0 +1,2 @@
+hello
+world
--- a/chapters/old.py
+++ /dev/null
@@ -1 +0,0 @@
-bye
";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": udiff,
        "expected_sha256": {
            "\"chapters/a.py\"": sha_a,
            "'chapters/old.py'": sha_old
        }
    }))
    .unwrap();
    let planned = plan(d.path(), &args, &policy).unwrap();
    let receipt = changes::execute(&planned, false).unwrap();
    assert!(receipt.success, "{receipt:?}");
    assert_eq!(
        fs::read_to_string(d.path().join("chapters/a.py")).unwrap(),
        "line1\nline2_updated\nline3\n"
    );
    assert_eq!(
        fs::read_to_string(d.path().join("chapters/added.py")).unwrap(),
        "hello\nworld\n"
    );
    assert!(!d.path().join("chapters/old.py").exists());
}

#[test]
fn unified_diff_deleting_double_dash_line_does_not_end_hunk() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let initial = "SELECT 1;\n-- old comment\nSELECT 2;\n";
    fs::write(d.path().join("query.sql"), initial).unwrap();
    let sha = &crate::files::hash(initial.as_bytes())[..12];
    let udiff = "\
--- a/query.sql
+++ b/query.sql
@@ -1,3 +1,2 @@
 SELECT 1;
--- old comment
 SELECT 2;
";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": udiff,
        "expected_sha256": { "query.sql": sha }
    }))
    .unwrap();
    let planned = plan(d.path(), &args, &policy).unwrap();
    let receipt = changes::execute(&planned, false).unwrap();
    assert!(receipt.success, "{receipt:?}");
    assert_eq!(
        fs::read_to_string(d.path().join("query.sql")).unwrap(),
        "SELECT 1;\nSELECT 2;\n"
    );
}

#[test]
fn unified_diff_paired_prefixes_counted_hunks_blank_lines_and_anchor_fallback() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("a")).unwrap();
    let initial = "first\n-- old\nlast\n";
    fs::write(d.path().join("a/file.sql"), initial).unwrap();
    let sha = &crate::files::hash(initial.as_bytes())[..12];

    let udiff = "\
--- a/file.sql
+++ a/file.sql
@@ -1,3 +1,3 @@
 first
--- old
+++ new
 last

--- /dev/null
+++ b/added.txt
@@ -0,0 +1,1 @@
+ok
";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": udiff,
        "expected_sha256": { "a/file.sql": sha }
    }))
    .unwrap();
    let planned = plan(d.path(), &args, &policy).unwrap();
    let receipt = changes::execute(&planned, false).unwrap();
    assert!(receipt.success, "{receipt:?}");
    assert_eq!(
        fs::read_to_string(d.path().join("a/file.sql")).unwrap(),
        "first\n++ new\nlast\n"
    );
    assert_eq!(
        fs::read_to_string(d.path().join("added.txt")).unwrap(),
        "ok\n"
    );

    let anchor_file = "target_line\nother\nANCHOR_BELOW\n";
    fs::write(d.path().join("fb.txt"), anchor_file).unwrap();
    let sha_fb = &crate::files::hash(anchor_file.as_bytes())[..12];
    let fb_patch = "*** Begin Patch\n*** Update File: fb.txt\n@@ ANCHOR_BELOW\n-target_line\n+TARGET_LINE\n*** End Patch";
    let fb_args: PatchArgs = serde_json::from_value(json!({
        "patch": fb_patch,
        "expected_sha256": { "fb.txt": sha_fb }
    }))
    .unwrap();
    let planned = plan(d.path(), &fb_args, &policy).unwrap();
    changes::execute(&planned, false).unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("fb.txt")).unwrap(),
        "TARGET_LINE\nother\nANCHOR_BELOW\n"
    );
}

#[test]
fn p1_7_git_pure_renames_c_quoted_paths_and_header_only_fail_closed() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    fs::write(d.path().join("old_name.txt"), "pure rename body\n").unwrap();
    fs::write(d.path().join("edit_me.txt"), "v1\n").unwrap();
    fs::write(d.path().join("partial_old.txt"), "line1\nline2\n").unwrap();
    fs::write(d.path().join("empty_del.txt"), "").unwrap();

    let sha_old = crate::files::hash(b"pure rename body\n");
    let sha_edit = crate::files::hash(b"v1\n");
    let sha_partial = crate::files::hash(b"line1\nline2\n");
    let sha_empty_del = crate::files::hash(b"");

    let diff = "\
diff --git a/old_name.txt b/new_name.txt
similarity index 100%
rename from old_name.txt
rename to new_name.txt
diff --git a/partial_old.txt b/partial_new.txt
similarity index 75%
rename from partial_old.txt
rename to partial_new.txt
--- a/partial_old.txt
+++ b/partial_new.txt
@@ -1,2 +1,2 @@
 line1
-line2
+line2_mod
diff --git a/empty_new.txt b/empty_new.txt
new file mode 100644
index 0000000..e69de29
diff --git a/empty_del.txt b/empty_del.txt
deleted file mode 100644
index e69de29..0000000
diff --git a/edit_me.txt b/edit_me.txt
index 1111111..2222222 100644
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v1
+v2
";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": diff,
        "expected_sha256": {
            "old_name.txt": sha_old,
            "edit_me.txt": sha_edit,
            "partial_old.txt": sha_partial,
            "empty_del.txt": sha_empty_del,
        }
    }))
    .unwrap();
    let planned = plan(d.path(), &args, &policy).unwrap();
    changes::execute(&planned, false).unwrap();

    assert!(!d.path().join("old_name.txt").exists());
    assert_eq!(
        fs::read_to_string(d.path().join("new_name.txt")).unwrap(),
        "pure rename body\n"
    );
    assert!(!d.path().join("partial_old.txt").exists());
    assert_eq!(
        fs::read_to_string(d.path().join("partial_new.txt")).unwrap(),
        "line1\nline2_mod\n"
    );
    assert_eq!(fs::read(d.path().join("empty_new.txt")).unwrap(), b"");
    assert!(!d.path().join("empty_del.txt").exists());
    assert_eq!(
        fs::read_to_string(d.path().join("edit_me.txt")).unwrap(),
        "v2\n"
    );

    fs::create_dir_all(d.path().join("a")).unwrap();
    fs::create_dir_all(d.path().join("b")).unwrap();
    fs::write(d.path().join("a/keep_prefix.rs"), "fn f() {}\n").unwrap();
    let sha_keep = crate::files::hash(b"fn f() {}\n");
    let prefix_diff = "\
diff --git a/a/keep_prefix.rs b/b/keep_prefix.rs
similarity index 100%
rename from a/keep_prefix.rs
rename to b/keep_prefix.rs
";
    let args_prefix: PatchArgs = serde_json::from_value(json!({
        "patch": prefix_diff,
        "expected_sha256": { "a/keep_prefix.rs": sha_keep }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_prefix, &policy).unwrap(), false).unwrap();
    assert!(!d.path().join("a/keep_prefix.rs").exists());
    assert_eq!(
        fs::read_to_string(d.path().join("b/keep_prefix.rs")).unwrap(),
        "fn f() {}\n"
    );

    #[cfg(unix)]
    {
        fs::create_dir_all(d.path().join("dir")).unwrap();
        let quoted_src = "dir/with \"quote\".rs";
        let quoted_dst = "dir/renamed \"quote\".rs";
        fs::write(d.path().join(quoted_src), "quoted\n").unwrap();
        let sha_q = crate::files::hash(b"quoted\n");
        let qdiff = "\
diff --git \"a/dir/with \\\"quote\\\".rs\" \"b/dir/renamed \\\"quote\\\".rs\"
similarity index 100%
rename from \"dir/with \\\"quote\\\".rs\"
rename to \"dir/renamed \\\"quote\\\".rs\"
";
        let args_q: PatchArgs = serde_json::from_value(json!({
            "patch": qdiff,
            "expected_sha256": { (quoted_src): sha_q }
        }))
        .unwrap();
        changes::execute(&plan(d.path(), &args_q, &policy).unwrap(), false).unwrap();
        assert!(!d.path().join(quoted_src).exists());
        assert_eq!(
            fs::read_to_string(d.path().join(quoted_dst)).unwrap(),
            "quoted\n"
        );
    }

    let sha_edit2 = crate::files::hash(b"v2\n");
    let chmod_diff = "\
diff --git a/edit_me.txt b/edit_me.txt
old mode 100644
new mode 100755
diff --git a/edit_me.txt b/edit_me.txt
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v2
+v3
";
    let args_chmod: PatchArgs = serde_json::from_value(json!({
        "patch": chmod_diff,
        "expected_sha256": { "edit_me.txt": sha_edit2 }
    }))
    .unwrap();
    let err_chmod = plan(d.path(), &args_chmod, &policy)
        .err()
        .expect("expected error");
    assert!(
        err_chmod.message.contains("chmod") || err_chmod.message.contains("mode"),
        "{err_chmod:?}"
    );

    let bin_diff = "\
diff --git a/img.png b/img.png
index 1111111..2222222 100644
Binary files a/img.png and b/img.png differ
diff --git a/edit_me.txt b/edit_me.txt
--- a/edit_me.txt
+++ b/edit_me.txt
@@ -1 +1 @@
-v2
+v3
";
    let args_bin: PatchArgs = serde_json::from_value(json!({
        "patch": bin_diff,
        "expected_sha256": { "edit_me.txt": sha_edit2 }
    }))
    .unwrap();
    let err_bin = plan(d.path(), &args_bin, &policy)
        .err()
        .expect("expected error");
    assert!(err_bin.message.contains("Binary"), "{err_bin:?}");
}

#[test]
fn p1_12_unified_old_start_disambiguation_and_anchor_scoping() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    let dup_src = "top\nfoo\nmid\nfoo\nend\n";
    fs::write(d.path().join("dup.txt"), dup_src).unwrap();
    let sha_dup = crate::files::hash(dup_src.as_bytes());
    let udiff = "\
--- a/dup.txt
+++ b/dup.txt
@@ -1,2 +1,4 @@
 top
+extra1
+extra2
 foo
@@ -4,1 +6,1 @@
-foo
+FOO_SECOND
";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": udiff,
        "expected_sha256": { "dup.txt": sha_dup }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("dup.txt")).unwrap(),
        "top\nextra1\nextra2\nfoo\nmid\nFOO_SECOND\nend\n"
    );

    let drift_src = "a\nb\nunique_line\nd\n";
    fs::write(d.path().join("drift.txt"), drift_src).unwrap();
    let sha_drift = crate::files::hash(drift_src.as_bytes());
    let drifted_ok = "\
--- a/drift.txt
+++ b/drift.txt
@@ -99,1 +99,1 @@
-unique_line
+UNIQUE_LINE
";
    let args_drift: PatchArgs = serde_json::from_value(json!({
        "patch": drifted_ok,
        "expected_sha256": { "drift.txt": sha_drift }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_drift, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read_to_string(d.path().join("drift.txt")).unwrap(),
        "a\nb\nUNIQUE_LINE\nd\n"
    );

    let amb_src = "dup\nx\ndup\n";
    fs::write(d.path().join("amb.txt"), amb_src).unwrap();
    let sha_amb = crate::files::hash(amb_src.as_bytes());
    let drifted_amb = "\
--- a/amb.txt
+++ b/amb.txt
@@ -2,1 +2,1 @@
-dup
+DUP
";
    let args_amb: PatchArgs = serde_json::from_value(json!({
        "patch": drifted_amb,
        "expected_sha256": { "amb.txt": sha_amb }
    }))
    .unwrap();
    let err_amb = plan(d.path(), &args_amb, &policy)
        .err()
        .expect("expected error");
    assert_eq!(err_amb.code, Code::AmbiguousMatch, "{err_amb:?}");

    let blocks_src = "impl A {\n    fn run() {\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        work();\n    }\n}\n";
    fs::write(d.path().join("blocks.rs"), blocks_src).unwrap();
    let sha_blocks = crate::files::hash(blocks_src.as_bytes());
    let patch_a = "*** Begin Patch\n*** Update File: blocks.rs\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch";
    let args_a: PatchArgs = serde_json::from_value(json!({
        "patch": patch_a,
        "expected_sha256": { "blocks.rs": sha_blocks }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_a, &policy).unwrap(), false).unwrap();
    let after_a = fs::read_to_string(d.path().join("blocks.rs")).unwrap();
    assert!(after_a.contains("impl A {\n    fn run() {\n        work_a();"));
    assert!(after_a.contains("impl B {\n    fn run() {\n        work();"));

    let same_block_src = "impl A {\n    fn run() {\n        work();\n        work();\n    }\n}\nimpl B {\n    fn run() {\n        other();\n    }\n}\n";
    fs::write(d.path().join("same.rs"), same_block_src).unwrap();
    let sha_same = crate::files::hash(same_block_src.as_bytes());
    let patch_same = "*** Begin Patch\n*** Update File: same.rs\n@@ impl A\n-        work();\n+        work_a();\n*** End Patch";
    let args_same: PatchArgs = serde_json::from_value(json!({
        "patch": patch_same,
        "expected_sha256": { "same.rs": sha_same }
    }))
    .unwrap();
    let err_same = plan(d.path(), &args_same, &policy)
        .err()
        .expect("expected error");
    assert_eq!(err_same.code, Code::AmbiguousMatch, "{err_same:?}");
}

#[test]
fn p1_13_no_newline_at_eof_add_remove_and_crlf_preservation() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    let add_diff = "\
--- /dev/null
+++ b/no_nl.txt
@@ -0,0 +1,2 @@
+first
+second
\\ No newline at end of file
";
    let args_add: PatchArgs = serde_json::from_value(json!({ "patch": add_diff })).unwrap();
    changes::execute(&plan(d.path(), &args_add, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("no_nl.txt")).unwrap(),
        b"first\nsecond"
    );

    fs::write(d.path().join("lf.txt"), "a\nb\n").unwrap();
    let sha_lf = crate::files::hash(b"a\nb\n");
    let rm_nl = "\
--- a/lf.txt
+++ b/lf.txt
@@ -1,2 +1,2 @@
 a
-b
+b
\\ No newline at end of file
";
    let args_rm: PatchArgs = serde_json::from_value(json!({
        "patch": rm_nl,
        "expected_sha256": { "lf.txt": sha_lf }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_rm, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("lf.txt")).unwrap(), b"a\nb");

    fs::write(d.path().join("crlf.txt"), "a\r\nb").unwrap();
    let sha_crlf = crate::files::hash(b"a\r\nb");
    let add_nl = "\
--- a/crlf.txt
+++ b/crlf.txt
@@ -1,2 +1,2 @@
 a
-b
\\ No newline at end of file
+b
";
    let args_crlf: PatchArgs = serde_json::from_value(json!({
        "patch": add_nl,
        "expected_sha256": { "crlf.txt": sha_crlf }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_crlf, &policy).unwrap(), false).unwrap();
    assert_eq!(fs::read(d.path().join("crlf.txt")).unwrap(), b"a\r\nb\r\n");

    fs::write(d.path().join("keep_no_nl.txt"), "a\nold").unwrap();
    let sha_keep = crate::files::hash(b"a\nold");
    let keep_diff = "\
--- a/keep_no_nl.txt
+++ b/keep_no_nl.txt
@@ -1,2 +1,2 @@
 a
-old
\\ No newline at end of file
+new
\\ No newline at end of file
";
    let args_keep: PatchArgs = serde_json::from_value(json!({
        "patch": keep_diff,
        "expected_sha256": { "keep_no_nl.txt": sha_keep }
    }))
    .unwrap();
    changes::execute(&plan(d.path(), &args_keep, &policy).unwrap(), false).unwrap();
    assert_eq!(
        fs::read(d.path().join("keep_no_nl.txt")).unwrap(),
        b"a\nnew"
    );
}

#[test]
fn p2_3_case_folding_key_and_normalize_hash_key() {
    let k1 = key(Path::new("Dir/File.RS"));
    let k2 = key(Path::new("dir/file.rs"));
    let h1 = normalize_hash_key("./Dir\\File.RS");
    let h2 = normalize_hash_key("dir/file.rs");
    if cfg!(any(windows, target_os = "macos")) {
        assert_eq!(k1, k2);
        assert_eq!(h1, h2);
    } else {
        assert_ne!(k1, k2);
        assert_eq!(h1, "Dir/File.RS");
        assert_eq!(h2, "dir/file.rs");
    }
}

#[test]
fn git_copy_with_hunks_fails_closed_instead_of_moving() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("src.txt");
    let dst = d.path().join("dst.txt");
    fs::write(&src, "line1\nline2\n").unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let diff = "diff --git a/src.txt b/dst.txt\nsimilarity index 80%\ncopy from src.txt\ncopy to dst.txt\n--- a/src.txt\n+++ b/dst.txt\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2_mod\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": diff,
        "expected_sha256": { "src.txt": crate::files::hash(b"line1\nline2\n") }
    }))
    .unwrap();
    let err = plan(d.path(), &args, &p).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(src.exists());
    assert!(!dst.exists());
}

#[test]
fn c_quoted_path_rejects_newline_injection_and_malformed_quotes() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("a.txt"), "hello\n").unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let injected = "diff --git a/a.txt \"b/x\\n*** Add File: pwned.txt\\n+owned\"\nsimilarity index 100%\nrename from a.txt\nrename to \"x\\n*** Add File: pwned.txt\\n+owned\"\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": injected,
        "expected_sha256": { "a.txt": crate::files::hash(b"hello\n") }
    }))
    .unwrap();
    let err = plan(d.path(), &args, &p).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(unescape_git_path("\"unclosed").is_none());
    assert!(unescape_git_path("\"inner\"quote\"").is_none());
    assert!(unescape_git_path("\"nul\\000byte\"").is_none());
}

#[test]
fn unified_diff_old_start_overrides_stale_xfuncname_anchor() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("lib.rs");
    let content = "fn first() {\n    do_work();\n}\n\nmacro_block! {\n    do_work();\n}\n";
    fs::write(&f, content).unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let diff = "--- a/lib.rs\n+++ b/lib.rs\n@@ -6,1 +6,1 @@ fn first() {\n-    do_work();\n+    do_other();\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": diff,
        "expected_sha256": { "lib.rs": crate::files::hash(content.as_bytes()) }
    }))
    .unwrap();
    let plan_res = plan(d.path(), &args, &p).unwrap();
    let after = String::from_utf8(plan_res[0].after.clone().unwrap()).unwrap();
    assert_eq!(
        after,
        "fn first() {\n    do_work();\n}\n\nmacro_block! {\n    do_other();\n}\n"
    );
}

#[test]
fn non_eof_hunk_with_no_newline_marker_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("f.txt");
    fs::write(&f, "foo\nbar\n").unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let diff = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-foo\n+FOO\n\\ No newline at end of file\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": diff,
        "expected_sha256": { "f.txt": crate::files::hash(b"foo\nbar\n") }
    }))
    .unwrap();
    let err = plan(d.path(), &args, &p).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments);
}

#[test]
fn convert_unified_delete_rejects_truncated_and_unexpected_lines() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("gone.txt");
    fs::write(&f, "only_one\ntwo\n").unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let sha = crate::files::hash(b"only_one\ntwo\n");

    let truncated = "--- a/gone.txt\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-only_one\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": truncated,
        "expected_sha256": { "gone.txt": sha }
    }))
    .unwrap();
    assert_eq!(
        plan(d.path(), &args, &p).err().unwrap().code,
        Code::InvalidArguments
    );

    let unexpected = "--- a/gone.txt\n+++ /dev/null\ngarbage line before hunk\n";
    let args2: PatchArgs = serde_json::from_value(json!({
        "patch": unexpected,
        "expected_sha256": { "gone.txt": sha }
    }))
    .unwrap();
    assert_eq!(
        plan(d.path(), &args2, &p).err().unwrap().code,
        Code::InvalidArguments
    );
}

#[test]
fn append_to_empty_file_preserves_trailing_newline() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("empty.txt");
    fs::write(&f, "").unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let patch = "*** Begin Patch\n*** Update File: empty.txt\n@@\n+first\n+second\n*** End of File\n*** End Patch\n";
    let args: PatchArgs = serde_json::from_value(json!({
        "patch": patch,
        "expected_sha256": { "empty.txt": crate::files::hash(b"") }
    }))
    .unwrap();
    let plan_res = plan(d.path(), &args, &p).unwrap();
    let after = String::from_utf8(plan_res[0].after.clone().unwrap()).unwrap();
    assert_eq!(after, "first\nsecond\n");
}

#[test]
fn unified_diff_preserves_filename_ending_in_at_hex() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("report @deadbeef");
    fs::write(
        &f,
        "old line
",
    )
    .unwrap();
    let p = Policy::unrestricted_for_test(d.path());
    let patch = "--- a/report @deadbeef
+++ b/report @deadbeef
@@ -1,1 +1,1 @@
-old line
+new line
";
    let sha = crate::files::hash(b"old line\n");
    let args: PatchArgs = serde_json::from_value(
        json!({ "patch": patch, "expected_sha256": { "report @deadbeef": sha } }),
    )
    .unwrap();
    let changes = plan(d.path(), &args, &p).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path.file_name().unwrap(), "report @deadbeef");
    assert_eq!(
        changes[0].after.as_deref(),
        Some(
            b"new line
"
            .as_slice()
        )
    );
}
