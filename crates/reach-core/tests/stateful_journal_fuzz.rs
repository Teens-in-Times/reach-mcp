use reach_core::{
    Config,
    auth::{PathMode, Principal, Store},
    code_mode::{CancellableRawCall, CodeModeHost},
    engine::Hand,
    error::Code,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

const SEEDS: u64 = 500;
const STEPS_PER_SEED: usize = 12;

const TEXT_PATHS: &[&str] = &[
    "alpha.txt",
    "beta.txt",
    "nested/sub/gamma.txt",
    "nested/delta.txt",
];
const BIN_PATHS: &[&str] = &["bin/blob.bin", "assets/img.png"];

#[derive(Clone)]
struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        let s = seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xBF58_476D_1CE4_E5B9);
        Self(if s == 0 { 1 } else { s })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }

    fn hex6(&mut self) -> String {
        format!("{:06x}", self.next_u64() & 0x00FF_FFFF)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn walk_workspace(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let entries = fs::read_dir(dir).expect("read_dir workspace");
        for entry in entries {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let ft = entry.file_type().expect("file_type");
            if ft.is_dir() {
                visit(base, &path, out);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .expect("strip prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).expect("read workspace file");
                out.insert(rel, bytes);
            } else {
                panic!("unexpected non-file/non-dir entry in workspace: {path:?}");
            }
        }
    }
    let mut map = BTreeMap::new();
    if root.exists() {
        visit(root, root, &mut map);
    }
    map
}

fn write_fs_file(ws: &Path, rel: &str, bytes: &[u8]) {
    let full = ws.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, bytes).expect("write external file");
}

fn make_config(ws: &Path, state_dir: &Path, auth_path: &Path) -> Config {
    let mut cfg: Config =
        serde_json::from_value(json!({"listen": "127.0.0.1:0", "default_cwd": ws}))
            .expect("config via serde");
    cfg.auth_file = auth_path.to_path_buf();
    cfg.state_dir = state_dir.to_path_buf();
    cfg.default_cwd = ws.to_path_buf();
    cfg
}

fn setup_env(root: &Path) -> (PathBuf, Config, Hand, Principal, Principal, Principal) {
    let ws = root.join("ws");
    let state_dir = root.join("state");
    let auth_path = state_dir.join("auth.json");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    let mut store = Store::default();
    let (_, tok_a) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .expect("issue alice");
    let (_, tok_b) = store
        .issue("bob", "Bob", vec!["*".into()], Some(600))
        .expect("issue bob");
    let (_, tok_wo) = store
        .issue("wo", "WriteOnly", vec!["write".into()], Some(600))
        .expect("issue wo");
    for c in store.credentials.values_mut() {
        c.path_mode = Some(PathMode::Allow);
        c.roots = vec![ws.clone()];
        c.default_cwd = Some(ws.clone());
    }
    store.save(&auth_path).expect("save auth");
    let alice = store.authenticate(&tok_a).expect("auth alice");
    let bob = store.authenticate(&tok_b).expect("auth bob");
    let wo = store.authenticate(&tok_wo).expect("auth wo");

    let cfg = make_config(&ws, &state_dir, &auth_path);
    let hand = Hand::open(cfg.clone()).expect("open Hand");
    (ws, cfg, hand, alice, bob, wo)
}

type FileDelta = (Option<Vec<u8>>, Option<Vec<u8>>);

#[derive(Debug, Clone)]
struct RecoveryGroupModel {
    cell_id: Option<String>,
    /// rel path -> (earliest_before, latest_proposed)
    changes: BTreeMap<String, FileDelta>,
}

impl RecoveryGroupModel {
    fn record_change(&mut self, path: &str, before: Option<Vec<u8>>, after: Option<Vec<u8>>) {
        if let Some(entry) = self.changes.get_mut(path) {
            entry.1 = after;
        } else {
            self.changes.insert(path.to_owned(), (before, after));
        }
    }
}

fn push_group(
    history: &mut HashMap<String, Vec<RecoveryGroupModel>>,
    owner: &str,
    group: RecoveryGroupModel,
) {
    if !group.changes.is_empty() {
        history.entry(owner.to_owned()).or_default().push(group);
    }
}

fn make_text_content(tag: &str, marker: &str) -> String {
    format!("header:{tag}\nsecret:{marker}\nmiddle:alpha\nfooter:end\n")
}

fn extract_secret_markers(model: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let mut markers = Vec::new();
    for bytes in model.values() {
        if let Ok(text) = std::str::from_utf8(bytes) {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("secret:")
                    && rest.len() >= 10
                {
                    markers.push(rest.to_owned());
                }
            }
        }
    }
    markers
}

fn assert_wo_scrubbed(
    seed: u64,
    step: usize,
    op_label: &str,
    serialized: &str,
    val: Option<&Value>,
    pre_model: &BTreeMap<String, Vec<u8>>,
    pre_markers: &[String],
) {
    for bytes in pre_model.values() {
        let sha = sha256_hex(bytes);
        assert!(
            !serialized.contains(&sha),
            "seed={seed} step={step} ({op_label}): WO leaked full sha256 {sha} in {serialized}"
        );
        let prefix16 = &sha[..16];
        assert!(
            !serialized.contains(prefix16),
            "seed={seed} step={step} ({op_label}): WO leaked sha256 prefix16 {prefix16} in {serialized}"
        );
    }
    for marker in pre_markers {
        assert!(
            !serialized.contains(marker),
            "seed={seed} step={step} ({op_label}): WO leaked secret marker {marker} in {serialized}"
        );
    }
    if let Some(v) = val
        && let Some(files) = v.get("files").and_then(Value::as_array)
    {
        for f in files {
            assert!(
                f.get("sha256").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].sha256: {f}"
            );
            assert!(
                f.get("before_sha256").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].before_sha256: {f}"
            );
            assert!(
                f.get("matched_by").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].matched_by: {f}"
            );
            assert!(
                f.get("total_lines").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].total_lines: {f}"
            );
            assert!(
                f.get("line_delta").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].line_delta: {f}"
            );
            assert!(
                f.get("edit_spans").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].edit_spans: {f}"
            );
            assert!(
                f.get("seam_preview").is_none(),
                "seed={seed} step={step} ({op_label}): WO receipt leaked files[].seam_preview: {f}"
            );
            if let Some(d) = f.get("diff").and_then(Value::as_str) {
                assert!(
                    d.is_empty(),
                    "seed={seed} step={step} ({op_label}): WO receipt leaked non-empty diff: {f}"
                );
            }
        }
    }
}

#[derive(Debug)]
struct OpReply {
    failed: bool,
    json: Value,
}

impl OpReply {
    fn execution_failed(&self) -> bool {
        self.failed
    }
}

async fn call_op(
    hand: &Hand,
    principal: &Principal,
    name: &str,
    args: Value,
    cell_id: Option<&str>,
) -> reach_core::error::Result<OpReply> {
    let args_json = serde_json::to_string(&args).expect("serialize args");
    let reply = hand
        .execute_for_cancellable_raw(CancellableRawCall {
            principal,
            name,
            args_json: &args_json,
            cancel: Arc::new(AtomicBool::new(false)),
            internal_task_id: None,
            default_cwd: None,
            live_tail: None,
            cell_id,
        })
        .await?;
    Ok(OpReply {
        failed: reply.execution_failed(),
        json: serde_json::to_value(&reply).expect("serialize reply"),
    })
}

fn check_wo_result(
    seed: u64,
    step: usize,
    op_label: &str,
    principal: &Principal,
    res: &reach_core::error::Result<OpReply>,
    pre_model: &BTreeMap<String, Vec<u8>>,
    pre_markers: &[String],
) {
    if principal.id != "wo" {
        return;
    }
    match res {
        Ok(reply) => {
            let s = serde_json::to_string(&reply.json).expect("stringify reply");
            assert_wo_scrubbed(
                seed,
                step,
                op_label,
                &s,
                Some(&reply.json),
                pre_model,
                pre_markers,
            );
        }
        Err(err) => {
            let v = serde_json::to_value(err).expect("serialize error");
            let s = serde_json::to_string(&v).expect("stringify error");
            assert_wo_scrubbed(seed, step, op_label, &s, None, pre_model, pre_markers);
        }
    }
}

async fn seed_read_if_rw(
    hand: &Hand,
    principal: &Principal,
    rel: &str,
    model: &BTreeMap<String, Vec<u8>>,
) -> Option<String> {
    if !model.contains_key(rel) {
        return None;
    }
    if principal.id == "wo" {
        let sha = sha256_hex(model.get(rel).expect("exists"));
        Some(sha[..16].to_owned())
    } else {
        let _ = hand
            .execute_for(principal, "Read", json!({"path": rel}))
            .await
            .expect("seed read for RW principal");
        None
    }
}

async fn exec_recover_once(
    seed: u64,
    step: usize,
    hand: &Hand,
    principal: &Principal,
    model: &mut BTreeMap<String, Vec<u8>>,
    history: &mut HashMap<String, Vec<RecoveryGroupModel>>,
) {
    let pre_model = model.clone();
    let pre_markers = extract_secret_markers(&pre_model);
    let top_opt = history.get(&principal.id).and_then(|v| v.last()).cloned();

    let res = call_op(
        hand,
        principal,
        "Recover",
        json!({"last": true, "restore": true}),
        None,
    )
    .await;
    check_wo_result(
        seed,
        step,
        "recover",
        principal,
        &res,
        &pre_model,
        &pre_markers,
    );

    let Some(top) = top_opt else {
        let err = match res {
            Err(e) => e,
            Ok(r) => panic!(
                "seed={seed} step={step} ({}): expected NotFound on empty recovery stack, got {r:?}",
                principal.id
            ),
        };
        assert_eq!(err.code, Code::NotFound);
        return;
    };

    let mut has_conflict = false;
    let mut needs_change = false;
    for (path, (earliest_before, latest_proposed)) in &top.changes {
        let live = model.get(path);
        if live != latest_proposed.as_ref() && live != earliest_before.as_ref() {
            has_conflict = true;
            break;
        }
        if live != earliest_before.as_ref() {
            needs_change = true;
        }
    }

    if has_conflict {
        let reply = res.expect("conflict recover returns failed MutationReply");
        assert!(
            reply.execution_failed(),
            "seed={seed} step={step} ({}): expected conflict failure",
            principal.id
        );
        let v = &reply.json;
        assert_eq!(
            v["error"]["code"].as_str(),
            Some("conflict"),
            "seed={seed} step={step} ({}): expected conflict code, got {v}",
            principal.id
        );
        return;
    }

    if !needs_change {
        let reply = res.expect("noop recover returns failed MutationReply");
        assert!(
            reply.execution_failed(),
            "seed={seed} step={step} ({}): expected InvalidState failure",
            principal.id
        );
        let v = &reply.json;
        assert_eq!(
            v["error"]["code"].as_str(),
            Some("invalid_state"),
            "seed={seed} step={step} ({}): expected invalid_state code, got {v}",
            principal.id
        );
        return;
    }

    let reply = res.expect("recover should succeed");
    assert!(
        !reply.execution_failed(),
        "seed={seed} step={step} ({}): recover unexpectedly failed: {reply:?}",
        principal.id
    );
    for (path, (earliest_before, _)) in &top.changes {
        match earliest_before {
            Some(bytes) => {
                model.insert(path.clone(), bytes.clone());
            }
            None => {
                model.remove(path);
            }
        }
    }
    if let Some(stack) = history.get_mut(&principal.id) {
        let _ = stack.pop();
    }
}

#[tokio::test]
async fn stateful_journal_and_multi_cell_rollback_fuzz() {
    let started = Instant::now();
    let mut stats_writes = 0usize;
    let mut stats_edits = 0usize;
    let mut stats_draft_resumes = 0usize;
    let mut stats_deletes = 0usize;
    let mut stats_renames = 0usize;
    let mut stats_cells = 0usize;
    let mut stats_recovers = 0usize;
    let mut stats_drift_checks = 0usize;
    let mut stats_reopens = 0usize;
    let mut stats_wo_calls = 0usize;

    for seed in 0..SEEDS {
        let mut rng = XorShift64::new(seed);
        let root = tempfile::tempdir().expect("tempdir");
        let (ws, cfg, mut hand, alice, bob, wo) = setup_env(root.path());
        let principals = [alice.clone(), bob.clone(), wo.clone()];
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut history: HashMap<String, Vec<RecoveryGroupModel>> = HashMap::new();
        let mut seq = 0usize;

        for step in 0..STEPS_PER_SEED {
            seq += 1;
            let p_idx = rng.gen_range(principals.len());
            let principal = &principals[p_idx];
            let is_wo = principal.id == "wo";
            let action = rng.gen_range(100);

            if action < 18 {
                // Write (new file, overwrite, or nested mkdir path)
                let rel = (*rng.pick(TEXT_PATHS)).to_owned();
                let before = model.get(&rel).cloned();
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let marker = format!("SEC_{seed}_{seq}_{}", rng.hex6());
                let content = make_text_content(&format!("s{seed}_t{seq}"), &marker);
                let append = before.is_some() && rng.gen_range(4) == 0;
                let expected_sha = if before.is_some() {
                    if is_wo && rng.gen_range(5) == 0 {
                        // Intentional bad OCC guard to verify WO error scrubbing
                        let mut args = json!({
                            "path": rel,
                            "content": content,
                            "expected_sha256": "0000000000000000",
                        });
                        if append {
                            args["append"] = json!(true);
                        }
                        let res = call_op(&hand, principal, "Write", args, None).await;
                        check_wo_result(
                            seed,
                            step,
                            "write_bad_sha",
                            principal,
                            &res,
                            &pre_model,
                            &pre_markers,
                        );
                        stats_wo_calls += 1;
                        assert_eq!(
                            walk_workspace(&ws),
                            model,
                            "seed={seed} step={step}: bad WO write mutated disk"
                        );
                        continue;
                    }
                    seed_read_if_rw(&hand, principal, &rel, &model).await
                } else {
                    None
                };

                let mut args = json!({"path": rel, "content": content});
                if append {
                    args["append"] = json!(true);
                }
                if let Some(sha) = expected_sha {
                    args["expected_sha256"] = json!(sha);
                }
                let res = call_op(&hand, principal, "Write", args, None).await;
                check_wo_result(
                    seed,
                    step,
                    "write",
                    principal,
                    &res,
                    &pre_model,
                    &pre_markers,
                );
                if is_wo {
                    stats_wo_calls += 1;
                }
                let reply = res.expect("write should succeed");
                assert!(
                    !reply.execution_failed(),
                    "seed={seed} step={step}: write failed: {reply:?}"
                );

                let after = if append {
                    let mut buf = before.clone().unwrap_or_default();
                    buf.extend_from_slice(content.as_bytes());
                    buf
                } else {
                    content.into_bytes()
                };
                if before.as_deref() != Some(after.as_slice()) {
                    let mut g = RecoveryGroupModel {
                        cell_id: None,
                        changes: BTreeMap::new(),
                    };
                    g.record_change(&rel, before, Some(after.clone()));
                    push_group(&mut history, &principal.id, g);
                    model.insert(rel, after);
                }
                stats_writes += 1;
            } else if action < 34 {
                // Edit (multi-hunk edits, or draft stage + patch resume)
                let text_keys: Vec<String> = model
                    .keys()
                    .filter(|k| TEXT_PATHS.contains(&k.as_str()))
                    .cloned()
                    .collect();
                let Some(rel) = text_keys
                    .get(rng.gen_range(text_keys.len().max(1)))
                    .cloned()
                else {
                    continue;
                };
                let before = model.get(&rel).cloned().expect("exists");
                let text = String::from_utf8(before.clone()).expect("utf8");
                if text.matches("middle:alpha").count() != 1
                    || text.matches("footer:end").count() != 1
                {
                    continue;
                }
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let expected_sha = seed_read_if_rw(&hand, principal, &rel, &model).await;
                let use_draft_resume = !is_wo && rng.gen_range(2) == 0;
                let mid_new = format!("middle:m_{seed}_{seq}");
                let foot_new = format!("footer:f_{seed}_{seq}");

                if use_draft_resume {
                    let stage = call_op(
                        &hand,
                        principal,
                        "Edit",
                        json!({
                            "path": rel,
                            "edits": [
                                {"old_string": "middle:alpha", "new_string": mid_new},
                                {"old_string": "NONEXISTENT_HUNK", "new_string": foot_new}
                            ]
                        }),
                        None,
                    )
                    .await
                    .expect("staged edit returns failed MutationReply");
                    assert!(stage.execution_failed());
                    let stage_v = &stage.json;
                    let recovery = stage_v["error"]["recovery"].as_str().unwrap_or("");
                    let draft_id = recovery
                        .split("draft_id: \"")
                        .nth(1)
                        .and_then(|s| s.split('"').next())
                        .expect("expected draft_id in recovery")
                        .to_owned();
                    let resume = call_op(
                        &hand,
                        principal,
                        "Edit",
                        json!({
                            "draft_id": draft_id,
                            "patch": {"1": {"old_string": "footer:end", "new_string": foot_new}}
                        }),
                        None,
                    )
                    .await
                    .expect("draft resume edit should succeed");
                    assert!(
                        !resume.execution_failed(),
                        "seed={seed} step={step}: draft resume failed: {resume:?}"
                    );
                    stats_draft_resumes += 1;
                } else {
                    let mut args = json!({
                        "path": rel,
                        "edits": [
                            {"old_string": "middle:alpha", "new_string": mid_new},
                            {"old_string": "footer:end", "new_string": foot_new}
                        ]
                    });
                    if let Some(sha) = expected_sha {
                        args["expected_sha256"] = json!(sha);
                    }
                    let res = call_op(&hand, principal, "Edit", args, None).await;
                    check_wo_result(
                        seed,
                        step,
                        "edit",
                        principal,
                        &res,
                        &pre_model,
                        &pre_markers,
                    );
                    if is_wo {
                        stats_wo_calls += 1;
                    }
                    let reply = res.expect("multi-hunk edit should succeed");
                    assert!(
                        !reply.execution_failed(),
                        "seed={seed} step={step}: edit failed: {reply:?}"
                    );
                }

                let after_str = text
                    .replace("middle:alpha", &mid_new)
                    .replace("footer:end", &foot_new);
                let after = after_str.into_bytes();
                let mut g = RecoveryGroupModel {
                    cell_id: None,
                    changes: BTreeMap::new(),
                };
                g.record_change(&rel, Some(before), Some(after.clone()));
                push_group(&mut history, &principal.id, g);
                model.insert(rel, after);
                stats_edits += 1;
            } else if action < 48 {
                // Delete (text, binary, or if_exists on missing)
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let mode = rng.gen_range(3);
                if mode == 0 {
                    // Delete a binary file (create externally first if absent so binary delete is well-exercised)
                    let bin_rel = (*rng.pick(BIN_PATHS)).to_owned();
                    let bin_bytes: Vec<u8> = vec![
                        0x89,
                        0x50,
                        0x4E,
                        0x47,
                        0x00,
                        0xFF,
                        (seed & 0xFF) as u8,
                        (seq & 0xFF) as u8,
                    ];
                    if !model.contains_key(&bin_rel) {
                        write_fs_file(&ws, &bin_rel, &bin_bytes);
                        model.insert(bin_rel.clone(), bin_bytes.clone());
                    }
                    let before = model.get(&bin_rel).cloned().expect("bin exists");
                    let sha = sha256_hex(&before);
                    let res = call_op(
                        &hand,
                        principal,
                        "Delete",
                        json!({"path": bin_rel, "expected_sha256": &sha[..16]}),
                        None,
                    )
                    .await;
                    check_wo_result(
                        seed,
                        step,
                        "delete_bin",
                        principal,
                        &res,
                        &pre_model,
                        &pre_markers,
                    );
                    if is_wo {
                        stats_wo_calls += 1;
                    }
                    let reply = res.expect("binary delete should succeed");
                    assert!(
                        !reply.execution_failed(),
                        "seed={seed} step={step}: bin delete failed: {reply:?}"
                    );
                    let mut g = RecoveryGroupModel {
                        cell_id: None,
                        changes: BTreeMap::new(),
                    };
                    g.record_change(&bin_rel, Some(before), None);
                    push_group(&mut history, &principal.id, g);
                    model.remove(&bin_rel);
                } else if mode == 1 {
                    // if_exists on a missing file
                    let missing = format!("missing/nope_{seed}_{seq}.txt");
                    let res = call_op(
                        &hand,
                        principal,
                        "Delete",
                        json!({"path": missing, "if_exists": true}),
                        None,
                    )
                    .await;
                    check_wo_result(
                        seed,
                        step,
                        "delete_if_exists",
                        principal,
                        &res,
                        &pre_model,
                        &pre_markers,
                    );
                    if is_wo {
                        stats_wo_calls += 1;
                    }
                    let reply = res.expect("if_exists delete should succeed");
                    assert!(!reply.execution_failed());
                } else {
                    // Delete an existing text file
                    let text_keys: Vec<String> = model
                        .keys()
                        .filter(|k| TEXT_PATHS.contains(&k.as_str()))
                        .cloned()
                        .collect();
                    let Some(rel) = text_keys
                        .get(rng.gen_range(text_keys.len().max(1)))
                        .cloned()
                    else {
                        continue;
                    };
                    let before = model.get(&rel).cloned().expect("exists");
                    let expected_sha = seed_read_if_rw(&hand, principal, &rel, &model).await;
                    let mut args = json!({"path": rel});
                    if let Some(sha) = expected_sha {
                        args["expected_sha256"] = json!(sha);
                    }
                    let res = call_op(&hand, principal, "Delete", args, None).await;
                    check_wo_result(
                        seed,
                        step,
                        "delete_text",
                        principal,
                        &res,
                        &pre_model,
                        &pre_markers,
                    );
                    if is_wo {
                        stats_wo_calls += 1;
                    }
                    let reply = res.expect("text delete should succeed");
                    assert!(
                        !reply.execution_failed(),
                        "seed={seed} step={step}: delete failed: {reply:?}"
                    );
                    let mut g = RecoveryGroupModel {
                        cell_id: None,
                        changes: BTreeMap::new(),
                    };
                    g.record_change(&rel, Some(before), None);
                    push_group(&mut history, &principal.id, g);
                    model.remove(&rel);
                }
                stats_deletes += 1;
            } else if action < 60 {
                // Rename
                let src_keys: Vec<String> = model
                    .keys()
                    .filter(|k| TEXT_PATHS.contains(&k.as_str()))
                    .cloned()
                    .collect();
                let dst_keys: Vec<String> = TEXT_PATHS
                    .iter()
                    .filter(|p| !model.contains_key(**p))
                    .map(|p| (*p).to_owned())
                    .collect();
                if src_keys.is_empty() || dst_keys.is_empty() {
                    continue;
                }
                let from = src_keys[rng.gen_range(src_keys.len())].clone();
                let to = dst_keys[rng.gen_range(dst_keys.len())].clone();
                let before = model.get(&from).cloned().expect("src exists");
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let expected_sha = seed_read_if_rw(&hand, principal, &from, &model).await;
                let mut args = json!({"from": from, "to": to});
                if let Some(sha) = expected_sha {
                    args["expected_sha256"] = json!(sha);
                }
                let res = call_op(&hand, principal, "Rename", args, None).await;
                check_wo_result(
                    seed,
                    step,
                    "rename",
                    principal,
                    &res,
                    &pre_model,
                    &pre_markers,
                );
                if is_wo {
                    stats_wo_calls += 1;
                }
                let reply = res.expect("rename should succeed");
                assert!(
                    !reply.execution_failed(),
                    "seed={seed} step={step}: rename failed: {reply:?}"
                );
                let mut g = RecoveryGroupModel {
                    cell_id: None,
                    changes: BTreeMap::new(),
                };
                g.record_change(&from, Some(before.clone()), None);
                g.record_change(&to, None, Some(before.clone()));
                push_group(&mut history, &principal.id, g);
                model.remove(&from);
                model.insert(to, before);
                stats_renames += 1;
            } else if action < 76 {
                // Multi-mutation cell group touching overlapping files in sequence
                let cell_id = format!("c_{}", rng.hex6());
                let p1 = (*rng.pick(TEXT_PATHS)).to_owned();
                let p2 = (*rng.pick(TEXT_PATHS)).to_owned();
                let mut g = RecoveryGroupModel {
                    cell_id: Some(cell_id.clone()),
                    changes: BTreeMap::new(),
                };

                // Mutation 1 in cell: Write p1
                let b1 = model.get(&p1).cloned();
                let pre_m1 = model.clone();
                let pre_mk1 = extract_secret_markers(&pre_m1);
                let exp1 = if b1.is_some() {
                    seed_read_if_rw(&hand, principal, &p1, &model).await
                } else {
                    None
                };
                let c1 = make_text_content(
                    &format!("cell1_{cell_id}"),
                    &format!("CS1_{seed}_{seq}_{}", rng.hex6()),
                );
                let mut a1 = json!({"path": p1, "content": c1});
                if let Some(sha) = exp1 {
                    a1["expected_sha256"] = json!(sha);
                }
                let r1 = call_op(&hand, principal, "Write", a1, Some(&cell_id)).await;
                check_wo_result(seed, step, "cell_write1", principal, &r1, &pre_m1, &pre_mk1);
                if is_wo {
                    stats_wo_calls += 1;
                }
                let r1 = r1.expect("cell write 1");
                assert!(!r1.execution_failed());
                let after1 = c1.into_bytes();
                g.record_change(&p1, b1, Some(after1.clone()));
                model.insert(p1.clone(), after1.clone());

                // Mutation 2 in cell: Edit p1 (overlapping!)
                let pre_m2 = model.clone();
                let pre_mk2 = extract_secret_markers(&pre_m2);
                let exp2 = seed_read_if_rw(&hand, principal, &p1, &model).await;
                let mid2 = format!("middle:cell_{cell_id}");
                let mut a2 = json!({"path": p1, "old_string": "middle:alpha", "new_string": mid2});
                if let Some(sha) = exp2 {
                    a2["expected_sha256"] = json!(sha);
                }
                let r2 = call_op(&hand, principal, "Edit", a2, Some(&cell_id)).await;
                check_wo_result(
                    seed,
                    step,
                    "cell_edit_overlap",
                    principal,
                    &r2,
                    &pre_m2,
                    &pre_mk2,
                );
                if is_wo {
                    stats_wo_calls += 1;
                }
                let r2 = r2.expect("cell overlapping edit");
                assert!(!r2.execution_failed());
                let after2 = String::from_utf8(after1.clone())
                    .expect("utf8")
                    .replace("middle:alpha", &mid2)
                    .into_bytes();
                g.record_change(&p1, Some(after1), Some(after2.clone()));
                model.insert(p1.clone(), after2);

                // Mutation 3 in cell: Write p2 (may equal p1 for triple overlap!)
                let b3 = model.get(&p2).cloned();
                let pre_m3 = model.clone();
                let pre_mk3 = extract_secret_markers(&pre_m3);
                let exp3 = if b3.is_some() {
                    seed_read_if_rw(&hand, principal, &p2, &model).await
                } else {
                    None
                };
                let c3 = make_text_content(
                    &format!("cell3_{cell_id}"),
                    &format!("CS3_{seed}_{seq}_{}", rng.hex6()),
                );
                let mut a3 = json!({"path": p2, "content": c3});
                if let Some(sha) = exp3 {
                    a3["expected_sha256"] = json!(sha);
                }
                let r3 = call_op(&hand, principal, "Write", a3, Some(&cell_id)).await;
                check_wo_result(seed, step, "cell_write3", principal, &r3, &pre_m3, &pre_mk3);
                if is_wo {
                    stats_wo_calls += 1;
                }
                let r3 = r3.expect("cell write 3");
                assert!(!r3.execution_failed());
                let after3 = c3.into_bytes();
                g.record_change(&p2, b3, Some(after3.clone()));
                model.insert(p2, after3);

                push_group(&mut history, &principal.id, g);
                stats_cells += 1;
            } else if action < 88 {
                // Sequential multi-step Recover (undo N, N-1, N-2)
                let unwind_count = 1 + rng.gen_range(3);
                for _ in 0..unwind_count {
                    exec_recover_once(seed, step, &hand, principal, &mut model, &mut history).await;
                    assert_eq!(
                        walk_workspace(&ws),
                        model,
                        "seed={seed} step={step}: workspace diverged after recover step"
                    );
                    stats_recovers += 1;
                    if history.get(&principal.id).is_none_or(Vec::is_empty) {
                        break;
                    }
                }
            } else if action < 94 {
                // External out-of-band file modification -> Conflict rejection + zero partial rollback
                let Some(top) = history.get(&principal.id).and_then(|v| v.last()).cloned() else {
                    continue;
                };
                let keys: Vec<String> = top.changes.keys().cloned().collect();
                let target = keys[rng.gen_range(keys.len())].clone();
                let drift_bytes = format!("external_drift_{seed}_{seq}\n").into_bytes();
                write_fs_file(&ws, &target, &drift_bytes);
                model.insert(target.clone(), drift_bytes);

                let pre_markers = extract_secret_markers(&model);
                let res = call_op(
                    &hand,
                    principal,
                    "Recover",
                    json!({"last": true, "restore": true}),
                    None,
                )
                .await;
                check_wo_result(
                    seed,
                    step,
                    "recover_drift",
                    principal,
                    &res,
                    &model,
                    &pre_markers,
                );
                if is_wo {
                    stats_wo_calls += 1;
                }
                let reply = res.expect("drift rejection returns failed MutationReply");
                assert!(
                    reply.execution_failed(),
                    "seed={seed} step={step}: expected drift Conflict"
                );
                let v = &reply.json;
                assert_eq!(
                    v["error"]["code"].as_str(),
                    Some("conflict"),
                    "seed={seed} step={step}: expected conflict code, got {v}"
                );
                // Zero partial rollback corruption: workspace matches model (with drift on `target`)
                assert_eq!(
                    walk_workspace(&ws),
                    model,
                    "seed={seed} step={step}: partial rollback corrupted workspace on Conflict"
                );
                stats_drift_checks += 1;
            } else {
                // Hand reopen (Jobs + SnapshotCache disk reload mid-sequence)
                drop(hand);
                hand = Hand::open(cfg.clone()).expect("reopen Hand");
                stats_reopens += 1;
            }

            assert_eq!(
                walk_workspace(&ws),
                model,
                "seed={seed} step={step} (principal={}): workspace diverged from reference model",
                principal.id
            );
        }

        // End-of-seed check: verify .reverted persistence survives reopen and no cell_id lost
        drop(hand);
        let reopened = Hand::open(cfg.clone()).expect("final reopen Hand");
        for p in [&alice, &bob, &wo] {
            let expected_top = history.get(&p.id).and_then(|v| v.last());
            let actual_top = reopened.jobs.latest_recovery_group(&p.id);
            match (expected_top, actual_top) {
                (Some(exp), Some((_, cid, _))) => {
                    assert_eq!(
                        cid.as_deref(),
                        exp.cell_id.as_deref(),
                        "seed={seed} ({}): reopened cell_id mismatch",
                        p.id
                    );
                }
                (None, None) => {}
                (exp, act) => panic!(
                    "seed={seed} ({}): reopened recovery stack mismatch: expected={:?} actual={:?}",
                    p.id,
                    exp.map(|g| &g.cell_id),
                    act.map(|(_, c, _)| c)
                ),
            }
        }
        assert_eq!(
            walk_workspace(&ws),
            model,
            "seed={seed}: final workspace mismatch"
        );
    }

    let elapsed = started.elapsed();
    eprintln!(
        "stateful_journal_fuzz ok: {SEEDS} seeds x {STEPS_PER_SEED} steps in {elapsed:.2?} \
         (writes={stats_writes}, edits={stats_edits}, draft_resumes={stats_draft_resumes}, \
          deletes={stats_deletes}, renames={stats_renames}, cells={stats_cells}, \
          recovers={stats_recovers}, drift_checks={stats_drift_checks}, reopens={stats_reopens}, \
          wo_calls={stats_wo_calls})"
    );
}
