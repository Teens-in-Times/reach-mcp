//! Deterministic chaos and property-based tests for State Machine 1:
//! Filesystem mutations, unified patches, OCC SHA-256 monotonicity,
//! multi-file commit atomicity, journal before-image recovery, and AST symbol edits.

use super::prng_tests::Rng;
use crate::{
    changes::{self, Change, Outcome, Point},
    error::Code,
    files, journal,
    operation::{DeleteArgs, EditArgs, PatchArgs, WriteArgs},
    policy::Policy,
    types::Version,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for seg in rel.split('/') {
        path.push(seg);
    }
    path
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .expect("path inside root")
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(rel, fs::read(&path).expect("read snapshot file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn stale_sha(rng: &mut Rng, current_sha: &str) -> String {
    let mut bytes = current_sha.as_bytes().to_vec();
    let idx = rng.next_usize(bytes.len());
    bytes[idx] = if bytes[idx] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).expect("hex sha")
}

fn line_split_keep(text: &str) -> Vec<(String, &'static str)> {
    text.split_inclusive('\n')
        .map(|s| {
            if let Some(body) = s.strip_suffix("\r\n") {
                (body.to_owned(), "\r\n")
            } else if let Some(body) = s.strip_suffix('\n') {
                (body.to_owned(), "\n")
            } else {
                (s.to_owned(), "")
            }
        })
        .collect()
}

fn build_unified_patch(
    rel: &str,
    original: &str,
    target_idx: usize,
    replacement: &str,
) -> (String, Vec<u8>) {
    let orig_lines = line_split_keep(original);
    assert!(!orig_lines.is_empty());
    let idx = target_idx % orig_lines.len();
    let start = idx.saturating_sub(1);
    let end = (idx + 2).min(orig_lines.len());
    let hunk_count = end - start;
    let mut udiff = format!(
        "--- a/{rel}\n+++ b/{rel}\n@@ -{},{} +{},{} @@\n",
        start + 1,
        hunk_count,
        start + 1,
        hunk_count
    );
    let mut expected = String::new();
    for (i, (body, ending)) in orig_lines.iter().enumerate() {
        if i < start || i >= end {
            expected.push_str(body);
            expected.push_str(ending);
        } else if i == idx {
            udiff.push('-');
            udiff.push_str(body);
            udiff.push('\n');
            if ending.is_empty() {
                udiff.push_str("\\ No newline at end of file\n");
            }
            udiff.push('+');
            udiff.push_str(replacement);
            udiff.push('\n');
            if ending.is_empty() {
                udiff.push_str("\\ No newline at end of file\n");
            }
            expected.push_str(replacement);
            expected.push_str(ending);
        } else {
            udiff.push(' ');
            udiff.push_str(body);
            udiff.push('\n');
            if ending.is_empty() {
                udiff.push_str("\\ No newline at end of file\n");
            }
            expected.push_str(body);
            expected.push_str(ending);
        }
    }
    (udiff, expected.into_bytes())
}

fn assert_model_matches_disk(
    root: &Path,
    model: &BTreeMap<String, Vec<u8>>,
    seed: u64,
    iter: usize,
) {
    let actual = snapshot_tree(root);
    assert_eq!(
        actual, *model,
        "disk state diverged from model (seed={seed:#x}, iter={iter})"
    );
}

#[test]
fn randomized_multi_file_mutations_and_occ_monotonicity() {
    const SEEDS: &[u64] = &[
        0x1001_2002_3003_4004,
        0x5555_aaaa_1234_5678,
        0xdead_beef_0001_0002,
        0xcafe_babe_9999_8888,
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x3141_5926_5358_9793,
        0x2718_2818_2845_9045,
    ];
    const FILES: &[&str] = &["alpha.txt", "sub/beta.txt", "gamma.rs", "delta.md"];

    for &seed in SEEDS {
        let mut rng = Rng::new(seed);
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = Policy::unrestricted_for_test(dir.path());
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        for iter in 0..45 {
            let rel = (*rng.choose(FILES)).to_owned();
            let path = join_rel(dir.path(), &rel);
            let existing = model.get(&rel).cloned();

            match existing {
                None => {
                    let crlf = rng.gen_bool(1, 2);
                    let trailing = rng.gen_bool(2, 3);
                    let nlines = rng.gen_range(2, 6);
                    let content = rng.multiline_text(nlines, crlf, trailing);
                    let args = WriteArgs {
                        path: rel.clone(),
                        content: content.clone(),
                        append: false,
                        expected_sha256: None,
                        preview: false,
                        cwd: None,
                        operation_id: None,
                    };
                    let planned =
                        files::plan_write(dir.path(), &args, &policy).unwrap_or_else(|e| {
                            panic!("create plan failed (seed={seed:#x}, iter={iter}): {e}")
                        });
                    let receipt = changes::execute(&planned, false).unwrap_or_else(|e| {
                        panic!("create execute failed (seed={seed:#x}, iter={iter}): {e}")
                    });
                    assert!(
                        receipt.success,
                        "create receipt failed (seed={seed:#x}, iter={iter}): {receipt:?}"
                    );
                    let expected_bytes = content.into_bytes();
                    let expected_sha = files::hash(&expected_bytes);
                    assert_eq!(
                        receipt.files[0].sha256.as_deref(),
                        Some(expected_sha.as_str()),
                        "create sha mismatch (seed={seed:#x}, iter={iter})"
                    );
                    model.insert(rel, expected_bytes);
                }
                Some(cur_bytes) => {
                    let cur_sha = files::hash(&cur_bytes);
                    let cur_text = String::from_utf8(cur_bytes.clone()).expect("utf8 model");

                    // Periodically verify stale SHA is rejected without touching disk.
                    if rng.gen_bool(1, 3) {
                        let bad_sha = stale_sha(&mut rng, &cur_sha);
                        let stale_write = WriteArgs {
                            path: rel.clone(),
                            content: "should_never_land\n".into(),
                            append: false,
                            expected_sha256: Some(bad_sha.clone()),
                            preview: false,
                            cwd: None,
                            operation_id: None,
                        };
                        let err = files::plan_write(dir.path(), &stale_write, &policy)
                            .err()
                            .unwrap_or_else(|| {
                                panic!("seed={seed:#x} iter={iter}: stale write must fail")
                            });
                        assert_eq!(
                            err.code,
                            Code::Conflict,
                            "stale write wrong code (seed={seed:#x}, iter={iter})"
                        );
                        let stale_edit: EditArgs = serde_json::from_value(json!({
                            "path": rel,
                            "old_string": "line_000",
                            "new_string": "bad",
                            "expected_sha256": bad_sha,
                        }))
                        .unwrap();
                        let edit_err = files::plan_edit(dir.path(), &stale_edit, &policy)
                            .err()
                            .unwrap_or_else(|| {
                                panic!("seed={seed:#x} iter={iter}: stale edit must fail")
                            });
                        assert_eq!(
                            edit_err.code,
                            Code::Conflict,
                            "stale edit wrong code (seed={seed:#x}, iter={iter})"
                        );
                        assert_model_matches_disk(dir.path(), &model, seed, iter);
                    }

                    let op = rng.next_usize(6);
                    match op {
                        0 => {
                            // Replace entire file with fresh LF/CRLF/no-trailing-nl UTF-8 text.
                            let crlf = rng.gen_bool(1, 2);
                            let trailing = rng.gen_bool(2, 3);
                            let nlines = rng.gen_range(2, 6);
                            let content = rng.multiline_text(nlines, crlf, trailing);
                            let args = WriteArgs {
                                path: rel.clone(),
                                content: content.clone(),
                                append: false,
                                expected_sha256: Some(cur_sha.clone()),
                                preview: false,
                                cwd: None,
                                operation_id: None,
                            };
                            let planned = files::plan_write(dir.path(), &args, &policy)
                                .unwrap_or_else(|e| {
                                    panic!("replace failed (seed={seed:#x}, iter={iter}): {e}")
                                });
                            let receipt = changes::execute(&planned, false).unwrap_or_else(|e| {
                                panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                            });
                            assert!(
                                receipt.success,
                                "replace receipt failed (seed={seed:#x}, iter={iter})"
                            );
                            let new_bytes = content.into_bytes();
                            assert_eq!(
                                receipt.files[0].before_sha256.as_deref(),
                                Some(cur_sha.as_str()),
                                "replace before_sha mismatch (seed={seed:#x}, iter={iter})"
                            );
                            assert_eq!(
                                receipt.files[0].sha256.as_deref(),
                                Some(files::hash(&new_bytes).as_str()),
                                "replace after_sha mismatch (seed={seed:#x}, iter={iter})"
                            );
                            model.insert(rel, new_bytes);
                        }
                        1 => {
                            // Append Unicode/CJK/emoji fragment.
                            let extra_body = rng.utf8_text(4, 16).replace(['\r', '\n'], " ");
                            let suffix = if rng.gen_bool(1, 2) { "\r\n" } else { "\n" };
                            let append = format!("app_{iter:03}_{extra_body}{suffix}");
                            let args = WriteArgs {
                                path: rel.clone(),
                                content: append.clone(),
                                append: true,
                                expected_sha256: Some(cur_sha.clone()),
                                preview: false,
                                cwd: None,
                                operation_id: None,
                            };
                            let planned = files::plan_write(dir.path(), &args, &policy)
                                .unwrap_or_else(|e| {
                                    panic!("append failed (seed={seed:#x}, iter={iter}): {e}")
                                });
                            let receipt = changes::execute(&planned, false).unwrap_or_else(|e| {
                                panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                            });
                            assert!(
                                receipt.success,
                                "append receipt failed (seed={seed:#x}, iter={iter})"
                            );
                            let mut new_bytes = cur_bytes;
                            new_bytes.extend_from_slice(append.as_bytes());
                            assert_eq!(
                                receipt.files[0].sha256.as_deref(),
                                Some(files::hash(&new_bytes).as_str()),
                                "append sha mismatch (seed={seed:#x}, iter={iter})"
                            );
                            model.insert(rel, new_bytes);
                        }
                        2 => {
                            // Single exact edit targeting a unique line body.
                            let lines = line_split_keep(&cur_text);
                            let pick = rng.next_usize(lines.len());
                            let old_line = lines[pick].0.clone();
                            let new_line = format!(
                                "edit_{iter:03}_{}",
                                rng.utf8_text(3, 12).replace(['\r', '\n'], "_")
                            );
                            if !old_line.is_empty() && cur_text.matches(&old_line).count() == 1 {
                                let args: EditArgs = serde_json::from_value(json!({
                                    "path": rel,
                                    "old_string": old_line,
                                    "new_string": new_line,
                                    "expected_sha256": cur_sha,
                                }))
                                .unwrap();
                                let planned = files::plan_edit(dir.path(), &args, &policy)
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "single edit failed (seed={seed:#x}, iter={iter}): {e}"
                                        )
                                    });
                                let receipt =
                                    changes::execute(&planned, false).unwrap_or_else(|e| {
                                        panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                                    });
                                assert!(
                                    receipt.success,
                                    "single edit receipt failed (seed={seed:#x}, iter={iter})"
                                );
                                let expected =
                                    cur_text.replacen(&old_line, &new_line, 1).into_bytes();
                                assert_eq!(
                                    receipt.files[0].sha256.as_deref(),
                                    Some(files::hash(&expected).as_str()),
                                    "single edit sha mismatch (seed={seed:#x}, iter={iter})"
                                );
                                model.insert(rel, expected);
                            }
                        }
                        3 => {
                            // Batch line-range edit (2 non-overlapping lines).
                            let lines = line_split_keep(&cur_text);
                            if lines.len() >= 2 {
                                let l1 = 1usize;
                                let l2 = lines.len();
                                let r1 = format!(
                                    "batchA_{iter:03}_{}",
                                    rng.utf8_text(2, 8).replace(['\r', '\n'], "_")
                                );
                                let r2 = format!(
                                    "batchB_{iter:03}_{}",
                                    rng.utf8_text(2, 8).replace(['\r', '\n'], "_")
                                );
                                let args: EditArgs = serde_json::from_value(json!({
                                    "path": rel,
                                    "expected_sha256": cur_sha,
                                    "edits": [
                                        {"start_line": l2, "end_line": l2, "new_string": r2},
                                        {"start_line": l1, "end_line": l1, "new_string": r1}
                                    ]
                                }))
                                .unwrap();
                                let planned = files::plan_edit(dir.path(), &args, &policy)
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "batch edit failed (seed={seed:#x}, iter={iter}): {e}"
                                        )
                                    });
                                let receipt =
                                    changes::execute(&planned, false).unwrap_or_else(|e| {
                                        panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                                    });
                                assert!(
                                    receipt.success,
                                    "batch edit receipt failed (seed={seed:#x}, iter={iter})"
                                );
                                let disk = fs::read(&path).unwrap();
                                let disk_sha = files::hash(&disk);
                                assert_eq!(
                                    receipt.files[0].sha256.as_deref(),
                                    Some(disk_sha.as_str()),
                                    "batch edit sha mismatch (seed={seed:#x}, iter={iter})"
                                );
                                assert!(
                                    String::from_utf8_lossy(&disk).contains(&r1)
                                        && String::from_utf8_lossy(&disk).contains(&r2),
                                    "batch edit missing replacements (seed={seed:#x}, iter={iter})"
                                );
                                model.insert(rel, disk);
                            }
                        }
                        4 => {
                            // Unified diff patch with Unicode/CJK/emoji and preserved line endings.
                            let lines = line_split_keep(&cur_text);
                            let idx = rng.next_usize(lines.len());
                            let target_body = &lines[idx].0;
                            let is_unique =
                                lines.iter().filter(|(b, _)| b == target_body).count() == 1;
                            if is_unique {
                                let replacement = format!(
                                    "patch_{iter:03}_{}",
                                    rng.utf8_text(3, 12).replace(['\r', '\n'], "_")
                                );
                                let (udiff, expected) =
                                    build_unified_patch(&rel, &cur_text, idx, &replacement);
                                let mut expected_map = BTreeMap::new();
                                expected_map.insert(rel.clone(), cur_sha[..12].to_owned());
                                let args = PatchArgs {
                                    patch: udiff,
                                    expected_sha256: expected_map,
                                    preview: false,
                                    cwd: None,
                                    operation_id: None,
                                };
                                let planned = patch_plan(dir.path(), &args, &policy)
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "patch plan failed (seed={seed:#x}, iter={iter}): {e}"
                                        )
                                    });
                                let receipt =
                                    changes::execute(&planned, false).unwrap_or_else(|e| {
                                        panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                                    });
                                assert!(
                                    receipt.success,
                                    "patch execute failed (seed={seed:#x}, iter={iter}): {receipt:?}"
                                );
                                assert_eq!(
                                    receipt.files[0].sha256.as_deref(),
                                    Some(files::hash(&expected).as_str()),
                                    "patch sha mismatch (seed={seed:#x}, iter={iter})"
                                );
                                model.insert(rel, expected);
                            }
                        }
                        _ => {
                            // Delete occasionally to exercise re-creation.
                            if rng.gen_bool(1, 3) {
                                let args = DeleteArgs {
                                    path: rel.clone(),
                                    expected_sha256: Some(cur_sha),
                                    empty_dir: false,
                                    if_exists: false,
                                    preview: false,
                                    cwd: None,
                                    operation_id: None,
                                };
                                let planned = files::plan_delete(dir.path(), &args, &policy)
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "delete plan failed (seed={seed:#x}, iter={iter}): {e}"
                                        )
                                    });
                                let receipt =
                                    changes::execute(&planned, false).unwrap_or_else(|e| {
                                        panic!("seed={seed:#x} iter={iter}: execute failed: {e}")
                                    });
                                assert!(
                                    receipt.success,
                                    "delete execute failed (seed={seed:#x}, iter={iter})"
                                );
                                model.remove(&rel);
                            }
                        }
                    }
                }
            }

            assert_model_matches_disk(dir.path(), &model, seed, iter);
        }
    }
}

fn patch_plan(cwd: &Path, args: &PatchArgs, policy: &Policy) -> crate::error::Result<Vec<Change>> {
    crate::patch::plan(cwd, args, policy)
}

#[test]
fn exclusive_multi_file_commit_atomicity_on_validation_and_injection() {
    const SEED: u64 = 0xfeed_face_cafe_0001;
    let mut rng = Rng::new(SEED);

    for iter in 0..200 {
        let dir = tempfile::tempdir().expect("tempdir");
        let num_files = rng.gen_range(2, 6);
        let mut initial: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut plan: Vec<Change> = Vec::with_capacity(num_files);

        for i in 0..num_files {
            let rel = format!("f_{i}.txt");
            let path = dir.path().join(&rel);
            let is_create = i > 0 && rng.gen_bool(1, 3);
            if is_create {
                let after = format!("created_{iter}_{i}\n").into_bytes();
                plan.push(Change {
                    path,
                    before: None,
                    after: Some(after),
                    matched_by: None,
                });
            } else {
                let nlines = rng.gen_range(1, 4);
                let crlf = rng.gen_bool(1, 2);
                let before = rng.multiline_text(nlines, crlf, true).into_bytes();
                fs::write(&path, &before).unwrap();
                initial.insert(rel, before.clone());
                let is_delete = i + 1 < num_files && rng.gen_bool(1, 5);
                let after = if is_delete {
                    None
                } else {
                    Some(format!("updated_{iter}_{i}\n").into_bytes())
                };
                plan.push(Change {
                    path,
                    before: Some(before),
                    after,
                    matched_by: None,
                });
            }
        }

        let fail_idx = rng.gen_range(1, num_files);
        let mode = iter % 3;
        match mode {
            0 => {
                // Validation failure at file #k (invalid UTF-8 or NUL byte).
                if rng.gen_bool(1, 2) {
                    plan[fail_idx].after = Some(vec![0xff, 0xfe, 0x80]);
                } else {
                    plan[fail_idx].after = Some(b"good\0bad".to_vec());
                }
                let err = changes::execute(&plan, false).expect_err("invalid UTF-8/NUL must fail");
                assert_eq!(
                    err.code,
                    Code::UnsupportedEncoding,
                    "unexpected validation error code (seed={SEED:#x}, iter={iter}): {err:?}"
                );
            }
            1 => {
                // External drift on file #k before commit (OCC mismatch during lock/prepare).
                let fail_path = plan[fail_idx].path.clone();
                let drifted = b"external_concurrent_edit\n".to_vec();
                fs::write(&fail_path, &drifted).unwrap();
                let rel = format!("f_{fail_idx}.txt");
                initial.insert(rel, drifted);
                let receipt = changes::execute(&plan, false).expect("execute returns receipt");
                assert!(
                    !receipt.success,
                    "expected OCC conflict failure (seed={SEED:#x}, iter={iter})"
                );
            }
            _ => {
                // Injected mid-commit failure at Point::Apply(fail_idx) or AfterApply(fail_idx).
                let fail_point = if rng.gen_bool(1, 2) {
                    Point::Apply(fail_idx)
                } else {
                    Point::AfterApply(fail_idx)
                };
                let receipt = changes::execute_with(&plan, false, |pt| {
                    if pt == fail_point {
                        Err(crate::error::Failure::new(
                            Code::Io,
                            "injected chaos failure",
                            "none",
                        ))
                    } else {
                        Ok(())
                    }
                })
                .expect("execute_with returns receipt");
                assert!(
                    !receipt.success,
                    "expected injected failure (seed={SEED:#x}, iter={iter})"
                );
                assert!(
                    receipt
                        .files
                        .iter()
                        .all(|f| f.outcome != Outcome::RollbackFailed),
                    "unexpected RollbackFailed (seed={SEED:#x}, iter={iter}): {receipt:?}"
                );
            }
        }

        // Every single file (including #0..#fail_idx-1) MUST be byte-for-byte unchanged.
        assert_model_matches_disk(dir.path(), &initial, SEED, iter);
    }
}

#[test]
fn journal_before_image_round_trip_restores_entire_tree() {
    const SEED: u64 = 0xabcd_ef01_2345_6789;
    let mut rng = Rng::new(SEED);

    for iter in 0..100 {
        let root_tmp = tempfile::tempdir().expect("tempdir");
        let workspace = root_tmp.path().join("workspace");
        let journal_root = root_tmp.path().join("journal");
        fs::create_dir_all(&workspace).unwrap();
        let policy = Policy::unrestricted_for_test(&workspace);

        // Seed initial workspace files.
        let mut current: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let seed_files = rng.gen_range(2, 5);
        for i in 0..seed_files {
            let rel = if i % 2 == 0 {
                format!("doc_{i}.txt")
            } else {
                format!("nested/doc_{i}.txt")
            };
            let path = join_rel(&workspace, &rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            let nlines = rng.gen_range(1, 5);
            let crlf = rng.gen_bool(1, 2);
            let trailing = rng.gen_bool(1, 2);
            let bytes = rng.multiline_text(nlines, crlf, trailing).into_bytes();
            fs::write(&path, &bytes).unwrap();
            current.insert(rel, bytes);
        }

        let initial_tree = current.clone();
        let num_tx = rng.gen_range(2, 5);
        let mut history: Vec<(Uuid, BTreeMap<String, Vec<u8>>)> = Vec::with_capacity(num_tx);

        for tx in 0..num_tx {
            let pre_tx_tree = current.clone();
            let mut tx_changes = Vec::new();
            let mut next_tree = current.clone();

            let ops_count = rng.gen_range(1, 4);
            let mut used_paths = std::collections::BTreeSet::new();

            for op_i in 0..ops_count {
                let roll = rng.next_usize(3);
                let rel = match roll {
                    0 => format!("new_{tx}_{op_i}.txt"),
                    _ => {
                        let keys: Vec<String> = next_tree.keys().cloned().collect();
                        if keys.is_empty() {
                            format!("new_{tx}_{op_i}.txt")
                        } else {
                            rng.choose(&keys).clone()
                        }
                    }
                };
                if !used_paths.insert(rel.clone()) {
                    continue;
                }
                let path = join_rel(&workspace, &rel);
                match next_tree.get(&rel).cloned() {
                    None => {
                        let nlines = rng.gen_range(1, 4);
                        let crlf = rng.gen_bool(1, 2);
                        let after = rng.multiline_text(nlines, crlf, true).into_bytes();
                        tx_changes.push(Change {
                            path,
                            before: None,
                            after: Some(after.clone()),
                            matched_by: None,
                        });
                        next_tree.insert(rel, after);
                    }
                    Some(before) => {
                        if rng.gen_bool(1, 3) {
                            tx_changes.push(Change {
                                path,
                                before: Some(before),
                                after: None,
                                matched_by: None,
                            });
                            next_tree.remove(&rel);
                        } else {
                            let nlines = rng.gen_range(1, 5);
                            let crlf = rng.gen_bool(1, 2);
                            let after = rng.multiline_text(nlines, crlf, false).into_bytes();
                            if after != before {
                                tx_changes.push(Change {
                                    path,
                                    before: Some(before),
                                    after: Some(after.clone()),
                                    matched_by: None,
                                });
                                next_tree.insert(rel, after);
                            }
                        }
                    }
                }
            }

            if tx_changes.is_empty() {
                continue;
            }

            let tx_id = rng.next_uuid();
            let committed = journal::commit(&journal_root, tx_id, "chaos-owner", &tx_changes)
                .unwrap_or_else(|e| {
                    panic!("journal::commit failed (seed={SEED:#x}, iter={iter}, tx={tx}): {e}")
                });
            assert!(
                committed.recording_error.is_none(),
                "recording_error on commit (seed={SEED:#x}, iter={iter}, tx={tx}): {:?}",
                committed.recording_error
            );
            assert!(
                committed.receipt.success,
                "commit receipt failed (seed={SEED:#x}, iter={iter}, tx={tx}): {:?}",
                committed.receipt
            );
            current = next_tree;
            assert_model_matches_disk(&workspace, &current, SEED, iter);
            history.push((tx_id, pre_tx_tree));
        }

        // Roll back every committed transaction in LIFO order and verify exact restoration.
        for (tx_id, expected_pre_tree) in history.into_iter().rev() {
            let inspected = journal::inspect(&journal_root, tx_id, "chaos-owner", &policy)
                .unwrap_or_else(|e| panic!("inspect failed (seed={SEED:#x}, iter={iter}): {e}"));
            let versions: BTreeMap<PathBuf, Version> = inspected
                .files
                .iter()
                .map(|f| (f.path.clone(), f.current.clone()))
                .collect();

            // Verify wrong-owner access is refused.
            assert!(
                journal::inspect(&journal_root, tx_id, "other-owner", &policy).is_err(),
                "wrong owner inspect must fail (seed={SEED:#x}, iter={iter})"
            );

            // Verify stale version guard refuses restore without modifying disk.
            if let Some((first_path, first_ver)) = versions.iter().next() {
                let mut stale_versions = versions.clone();
                let bogus = match first_ver {
                    Version::Absent => Version::Present {
                        sha256: files::hash(b"bogus"),
                    },
                    Version::Present { .. } => Version::Absent,
                };
                stale_versions.insert(first_path.clone(), bogus);
                let err = journal::restore_plan(
                    &journal_root,
                    tx_id,
                    "chaos-owner",
                    &workspace,
                    &stale_versions,
                    &policy,
                )
                .err()
                .unwrap_or_else(|| {
                    panic!("seed={SEED:#x} iter={iter}: stale restore_plan must fail")
                });
                assert_eq!(
                    err.code,
                    Code::Conflict,
                    "stale restore wrong code (seed={SEED:#x}, iter={iter})"
                );
            }

            let restore = journal::restore_plan(
                &journal_root,
                tx_id,
                "chaos-owner",
                &workspace,
                &versions,
                &policy,
            )
            .unwrap_or_else(|e| panic!("restore_plan failed (seed={SEED:#x}, iter={iter}): {e}"));
            let receipt = changes::execute(&restore, false).unwrap_or_else(|e| {
                panic!("restore execute failed (seed={SEED:#x}, iter={iter}): {e}")
            });
            assert!(
                receipt.success,
                "restore receipt failed (seed={SEED:#x}, iter={iter}): {receipt:?}"
            );
            current = expected_pre_tree;
            assert_model_matches_disk(&workspace, &current, SEED, iter);
        }

        assert_model_matches_disk(&workspace, &initial_tree, SEED, iter);
    }
}

#[cfg(feature = "ast")]
mod ast_chaos {
    use super::Rng;
    use crate::{changes, error::Code, files, operation::EditArgs, policy::Policy};
    use serde_json::json;
    use std::fs;

    #[test]
    fn randomized_ast_symbol_edit_rust_js_python() {
        const SEED: u64 = 0x517c_c1b7_2722_0a95;
        let mut rng = Rng::new(SEED);

        for iter in 0..30 {
            let dir = tempfile::tempdir().expect("tempdir");
            let policy = Policy::unrestricted_for_test(dir.path());
            let num_fns = rng.gen_range(3, 6);

            let cases = [
                ("mod.rs", rng.rust_fixture(num_fns), "rs"),
                ("mod.js", rng.js_fixture(num_fns), "js"),
                ("mod.py", rng.python_fixture(num_fns), "py"),
            ];

            for (filename, (src, names), kind) in cases {
                let path = dir.path().join(filename);
                fs::write(&path, &src).unwrap();
                let sha = files::hash(src.as_bytes());
                let target_idx = rng.next_usize(names.len());
                let target_name = &names[target_idx];
                let marker = 9000 + iter;
                let replacement = match kind {
                    "rs" => format!("pub fn {target_name}(x: i64) -> i64 {{\n    x * {marker}\n}}"),
                    "js" => {
                        format!("export function {target_name}(x) {{\n  return x * {marker};\n}}")
                    }
                    _ => format!("def {target_name}(x):\n    return x * {marker}"),
                };

                let args: EditArgs = serde_json::from_value(json!({
                    "path": filename,
                    "symbol": target_name,
                    "new_string": replacement,
                    "expected_sha256": sha,
                }))
                .unwrap();
                let planned = files::plan_edit(dir.path(), &args, &policy).unwrap_or_else(|e| {
                    panic!("AST plan_edit failed ({kind}, seed={SEED:#x}, iter={iter}): {e}")
                });
                let receipt = changes::execute(&planned, false)
                    .unwrap_or_else(|e| panic!("seed={SEED:#x} iter={iter}: execute failed: {e}"));
                assert!(
                    receipt.success,
                    "AST execute failed ({kind}, seed={SEED:#x}, iter={iter}): {receipt:?}"
                );

                let updated = fs::read_to_string(&path).unwrap();
                assert!(
                    updated.contains(&marker.to_string()),
                    "replaced symbol missing marker ({kind}, seed={SEED:#x}, iter={iter})"
                );
                for (i, sibling) in names.iter().enumerate() {
                    if i == target_idx {
                        continue;
                    }
                    assert!(
                        updated.contains(sibling),
                        "sibling symbol {sibling} disappeared ({kind}, seed={SEED:#x}, iter={iter})"
                    );
                }
            }
        }
    }

    #[test]
    fn ast_duplicate_overlapping_and_malformed_edits_fail_closed() {
        const SEED: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rng = Rng::new(SEED);
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = Policy::unrestricted_for_test(dir.path());

        let (src, names) = rng.rust_fixture(3);
        let path = dir.path().join("lib.rs");
        fs::write(&path, &src).unwrap();
        let orig_bytes = src.as_bytes().to_vec();
        let sha = files::hash(&orig_bytes);

        // 1. Overlapping batch edit targeting the same symbol twice.
        let dup_args: EditArgs = serde_json::from_value(json!({
            "path": "lib.rs",
            "expected_sha256": sha,
            "edits": [
                {"symbol": names[0], "new_string": "pub fn a() {}"},
                {"symbol": names[0], "new_string": "pub fn b() {}"}
            ]
        }))
        .unwrap();
        let dup_err = files::plan_edit(dir.path(), &dup_args, &policy)
            .err()
            .expect("duplicate overlapping symbol edits must fail");
        assert_eq!(
            dup_err.code,
            Code::InvalidArguments,
            "seed={SEED:#x}: duplicate symbol edit code"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            orig_bytes,
            "seed={SEED:#x}: disk bytes modified on rejected AST edit"
        );

        // 2. Nonexistent symbol fails closed without modifying disk.
        let missing_args: EditArgs = serde_json::from_value(json!({
            "path": "lib.rs",
            "symbol": "does_not_exist_anywhere",
            "new_string": "pub fn ghost() {}",
            "expected_sha256": sha,
        }))
        .unwrap();
        assert!(files::plan_edit(dir.path(), &missing_args, &policy).is_err());
        assert_eq!(
            fs::read(&path).unwrap(),
            orig_bytes,
            "seed={SEED:#x}: disk bytes modified on rejected AST edit"
        );

        // 3. Malformed syntax referencing a missing/broken symbol fails closed.
        let broken = "pub fn broken( { {{{{ \n  let x = ;\n";
        let broken_path = dir.path().join("broken.rs");
        fs::write(&broken_path, broken).unwrap();
        let broken_sha = files::hash(broken.as_bytes());
        let broken_args: EditArgs = serde_json::from_value(json!({
            "path": "broken.rs",
            "symbol": "nonexistent_in_broken",
            "new_string": "pub fn fixed() {}",
            "expected_sha256": broken_sha,
        }))
        .unwrap();
        assert!(files::plan_edit(dir.path(), &broken_args, &policy).is_err());
        assert_eq!(fs::read_to_string(&broken_path).unwrap(), broken);
    }
}
