//! Tiered stateful journal rollback fuzz suite + `InMemoryWorkspaceOracle` full-stack
//! differential fuzzer against `Hand`, `SnapshotCache`, and `WorkspaceCache`.
//!
//! Tiering contract:
//! - Default (`cargo test`): runs fast (~2–3s) across curated high-coverage seed schedules and
//!   asserts non-zero coverage of every state transition class.
//! - `REACH_DEEP_FUZZ=1`: unlocks deep long-horizon seed/step schedules (`600 x 20` + `60 x 60`).

mod common;

use common::{HandFixture, PrincipalSpec, set_file_age, sha256_hex};
use reach_core::{
    Config,
    auth::Principal,
    code_mode::{CancellableRawCall, CodeModeHost},
    engine::Hand,
    error::Code,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

const FAST_SEEDS: u64 = 48;
const FAST_STEPS_PER_SEED: usize = 14;
const DEEP_SEEDS: u64 = 600;
const DEEP_STEPS_PER_SEED: usize = 20;

const FAST_ORACLE_SEEDS: u64 = 8;
const FAST_ORACLE_STEPS: usize = 24;
const DEEP_ORACLE_SEEDS: u64 = 60;
const DEEP_ORACLE_STEPS: usize = 60;

const TEXT_PATHS: &[&str] = &[
    "alpha.txt",
    "beta.txt",
    "nested/sub/gamma.txt",
    "nested/delta.txt",
];
const BIN_PATHS: &[&str] = &["bin/blob.bin", "assets/img.png"];

const ORACLE_PATHS: &[&str] = &[
    "src/alpha.rs",
    "src/beta.rs",
    "src/sub/gamma.rs",
    "notes/build.gen",
    "assets/icon.dat",
];

fn is_deep_fuzz() -> bool {
    matches!(
        std::env::var("REACH_DEEP_FUZZ").as_deref(),
        Ok("1" | "true" | "TRUE" | "yes")
    )
}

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

fn setup_env(root: &Path) -> (PathBuf, Config, Hand, Principal, Principal, Principal) {
    let ws = root.join("ws");
    let state_dir = root.join("state");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    let cfg = HandFixture::build_config(&ws, &state_dir);
    let mut store = reach_core::auth::Store::default();
    let specs = [
        PrincipalSpec::alice(),
        PrincipalSpec::bob(),
        PrincipalSpec::custom("wo", &["write"]),
    ];
    let mut tokens = Vec::with_capacity(3);
    for spec in &specs {
        let (cid, tok) = store
            .issue(&spec.id, &spec.id, spec.scopes.clone(), Some(3600))
            .expect("issue cred");
        if let Some(c) = store.credentials.get_mut(&cid) {
            c.path_mode = Some(spec.path_mode);
            c.roots = vec![ws.clone()];
            c.default_cwd = Some(ws.clone());
        }
        tokens.push(tok);
    }
    store.save(&cfg.auth_file).expect("save auth");
    let alice = store.authenticate(&tokens[0]).expect("auth alice");
    let bob = store.authenticate(&tokens[1]).expect("auth bob");
    let wo = store.authenticate(&tokens[2]).expect("auth wo");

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
    let ser_lower = serialized.to_ascii_lowercase();
    for bytes in pre_model.values() {
        let sha = sha256_hex(bytes);
        let prefix8 = &sha[..8];
        assert!(
            !ser_lower.contains(prefix8),
            "seed={seed} step={step} ({op_label}): WO leaked sha256 prefix8 {prefix8} in {serialized}"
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
            for field in [
                "sha256",
                "before_sha256",
                "matched_by",
                "total_lines",
                "line_delta",
                "edit_spans",
                "seam_preview",
            ] {
                assert!(
                    f.get(field).is_none(),
                    "seed={seed} step={step} ({op_label}): WO receipt leaked files[].{field}: {f}"
                );
            }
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
        assert_eq!(
            reply.json["error"]["code"].as_str(),
            Some("conflict"),
            "seed={seed} step={step} ({}): expected conflict code, got {}",
            principal.id,
            reply.json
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
        assert_eq!(
            reply.json["error"]["code"].as_str(),
            Some("invalid_state"),
            "seed={seed} step={step} ({}): expected invalid_state code, got {}",
            principal.id,
            reply.json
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
    let deep = is_deep_fuzz();
    let (seeds, steps_per_seed) = if deep {
        (DEEP_SEEDS, DEEP_STEPS_PER_SEED)
    } else {
        (FAST_SEEDS, FAST_STEPS_PER_SEED)
    };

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

    for seed in 0..seeds {
        let mut rng = XorShift64::new(seed);
        let root = tempfile::tempdir().expect("tempdir");
        let (ws, cfg, mut hand, alice, bob, wo) = setup_env(root.path());
        let principals = [alice.clone(), bob.clone(), wo.clone()];
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut history: HashMap<String, Vec<RecoveryGroupModel>> = HashMap::new();
        let mut seq = 0usize;

        for step in 0..steps_per_seed {
            seq += 1;
            let p_idx = rng.gen_range(principals.len());
            let principal = &principals[p_idx];
            let is_wo = principal.id == "wo";
            let action = rng.gen_range(100);

            if action < 18 {
                let rel = (*rng.pick(TEXT_PATHS)).to_owned();
                let before = model.get(&rel).cloned();
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let marker = format!("SEC_{seed}_{seq}_{}", rng.hex6());
                let content = make_text_content(&format!("s{seed}_t{seq}"), &marker);
                let append = before.is_some() && rng.gen_range(4) == 0;
                let expected_sha = if before.is_some() {
                    if is_wo && rng.gen_range(5) == 0 {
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
                    let recovery = stage.json["error"]["recovery"].as_str().unwrap_or("");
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

                let after = text
                    .replace("middle:alpha", &mid_new)
                    .replace("footer:end", &foot_new)
                    .into_bytes();
                let mut g = RecoveryGroupModel {
                    cell_id: None,
                    changes: BTreeMap::new(),
                };
                g.record_change(&rel, Some(before), Some(after.clone()));
                push_group(&mut history, &principal.id, g);
                model.insert(rel, after);
                stats_edits += 1;
            } else if action < 48 {
                let pre_model = model.clone();
                let pre_markers = extract_secret_markers(&pre_model);
                let mode = rng.gen_range(3);
                if mode == 0 {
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
                        model.insert(bin_rel.clone(), bin_bytes);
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
                    assert!(!reply.execution_failed());
                    let mut g = RecoveryGroupModel {
                        cell_id: None,
                        changes: BTreeMap::new(),
                    };
                    g.record_change(&bin_rel, Some(before), None);
                    push_group(&mut history, &principal.id, g);
                    model.remove(&bin_rel);
                } else if mode == 1 {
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
                    assert!(!reply.execution_failed());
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
                assert!(!reply.execution_failed());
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
                let cell_id = format!("c_{}", rng.hex6());
                let p1 = (*rng.pick(TEXT_PATHS)).to_owned();
                let p2 = (*rng.pick(TEXT_PATHS)).to_owned();
                let mut g = RecoveryGroupModel {
                    cell_id: Some(cell_id.clone()),
                    changes: BTreeMap::new(),
                };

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
                assert!(reply.execution_failed());
                assert_eq!(reply.json["error"]["code"].as_str(), Some("conflict"));
                assert_eq!(
                    walk_workspace(&ws),
                    model,
                    "seed={seed} step={step}: partial rollback corrupted workspace on Conflict"
                );
                stats_drift_checks += 1;
            } else {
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

    // Guarantee every single transition category was exercised even in fast default tier.
    for (name, count) in [
        ("writes", stats_writes),
        ("edits", stats_edits),
        ("draft_resumes", stats_draft_resumes),
        ("deletes", stats_deletes),
        ("renames", stats_renames),
        ("cells", stats_cells),
        ("recovers", stats_recovers),
        ("drift_checks", stats_drift_checks),
        ("reopens", stats_reopens),
        ("wo_calls", stats_wo_calls),
    ] {
        assert!(
            count > 0,
            "default fuzz schedule failed to exercise transition category `{name}`"
        );
    }

    let elapsed = started.elapsed();
    eprintln!(
        "stateful_journal_fuzz (deep={deep}) ok: {seeds} seeds x {steps_per_seed} steps in {elapsed:.2?} \
         (writes={stats_writes}, edits={stats_edits}, draft_resumes={stats_draft_resumes}, \
          deletes={stats_deletes}, renames={stats_renames}, cells={stats_cells}, \
          recovers={stats_recovers}, drift_checks={stats_drift_checks}, reopens={stats_reopens}, \
          wo_calls={stats_wo_calls})"
    );
}

// ============================================================================
// InMemoryWorkspaceOracle: full-stack differential verification of WorkspaceCache
// across interleaved Write / Edit / Delete / Rename / Glob / Grep / RecoverLast /
// external disk mutations (including same-length overwrites & .gitignore edits).
// ============================================================================

#[derive(Clone, Debug)]
struct OracleEntry {
    bytes: Vec<u8>,
    token: Option<String>,
    is_binary: bool,
}

struct InMemoryWorkspaceOracle {
    files: BTreeMap<String, OracleEntry>,
    ignore_gen: bool,
    undo_stack: Vec<BTreeMap<String, Option<OracleEntry>>>,
    seen_tokens: BTreeSet<String>,
}

impl InMemoryWorkspaceOracle {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            ignore_gen: false,
            undo_stack: Vec::new(),
            seen_tokens: BTreeSet::new(),
        }
    }

    fn is_ignored(&self, rel: &str) -> bool {
        self.ignore_gen && rel.ends_with(".gen")
    }

    fn record_mutation(&mut self, delta: BTreeMap<String, Option<OracleEntry>>) {
        if !delta.is_empty() {
            self.undo_stack.push(delta);
        }
    }

    fn set_file(&mut self, rel: &str, entry: OracleEntry, push_undo: bool) {
        let before = self.files.get(rel).cloned();
        if let Some(tok) = &entry.token {
            self.seen_tokens.insert(tok.clone());
        }
        if rel == ".gitignore" {
            self.ignore_gen = entry.bytes == b"*.gen\n";
        }
        self.files.insert(rel.to_owned(), entry);
        if push_undo {
            let mut delta = BTreeMap::new();
            delta.insert(rel.to_owned(), before);
            self.record_mutation(delta);
        }
    }

    fn remove_file(&mut self, rel: &str, push_undo: bool) {
        let before = self.files.remove(rel);

        if rel == ".gitignore" {
            self.ignore_gen = false;
        }
        if push_undo && before.is_some() {
            let mut delta = BTreeMap::new();
            delta.insert(rel.to_owned(), before);
            self.record_mutation(delta);
        }
    }

    fn rename_file(&mut self, from: &str, to: &str) {
        let src = self.files.remove(from).expect("oracle rename src exists");
        let dst_before = self.files.insert(to.to_owned(), src);

        let mut delta = BTreeMap::new();
        delta.insert(
            from.to_owned(),
            Some(self.files.get(to).cloned().expect("moved")),
        );
        delta.insert(to.to_owned(), dst_before);
        self.record_mutation(delta);
    }

    fn rename_dir_external(&mut self, from_dir: &str, to_dir: &str) {
        let prefix = format!("{from_dir}/");
        let matching: Vec<String> = self
            .files
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        assert!(
            !matching.is_empty(),
            "rename_dir_external requires non-empty dir"
        );
        for old_key in matching {
            let suffix = &old_key[prefix.len()..];
            let new_key = format!("{to_dir}/{suffix}");
            let entry = self.files.remove(&old_key).expect("src child exists");
            self.files.insert(new_key, entry);
        }
    }

    /// Attempt to apply top undo entry if zero external drift occurred since that mutation;
    /// returns `None` if stack is empty, `Some(false)` if external drift conflicts, `Some(true)` if restored.
    fn try_recover_last(
        &mut self,
        expected_post_states: &BTreeMap<String, Option<Vec<u8>>>,
    ) -> Option<bool> {
        let top = self.undo_stack.last()?.clone();
        for path in top.keys() {
            let live_bytes = self.files.get(path).map(|e| &e.bytes);
            let expected_live = expected_post_states.get(path).and_then(Option::as_ref);
            let before_bytes = top.get(path).and_then(|o| o.as_ref().map(|e| &e.bytes));
            if live_bytes != expected_live && live_bytes != before_bytes {
                return Some(false);
            }
        }
        let popped = self.undo_stack.pop().expect("non-empty");
        for (path, before_opt) in popped {
            match before_opt {
                Some(entry) => {
                    if let Some(tok) = &entry.token {
                        self.seen_tokens.insert(tok.clone());
                    }
                    if path == ".gitignore" {
                        self.ignore_gen = entry.bytes == b"*.gen\n";
                    }
                    self.files.insert(path, entry);
                }
                None => {
                    if path == ".gitignore" {
                        self.ignore_gen = false;
                    }
                    self.files.remove(&path);
                }
            }
        }
        Some(true)
    }

    fn expected_glob(&self, include_ignored: bool) -> Vec<String> {
        self.files
            .keys()
            .filter(|p| {
                // Standard Glob("**/*") omits dotfiles unless hidden/ignored behavior matches ignore crate:
                // check non-dot files deterministically across platforms.
                !p.starts_with('.') && (include_ignored || !self.is_ignored(p))
            })
            .cloned()
            .collect()
    }

    fn expected_grep_shared(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|(p, e)| !p.starts_with('.') && !self.is_ignored(p) && !e.is_binary)
            .map(|(p, _)| p.clone())
            .collect()
    }

    async fn assert_coherent(&self, fx: &HandFixture, alice: &Principal, ctx: &str) {
        // 1. Raw disk state matches Oracle byte-for-byte.
        let disk = walk_workspace(fx.root());
        let expected_disk: BTreeMap<String, Vec<u8>> = self
            .files
            .iter()
            .map(|(k, v)| (k.clone(), v.bytes.clone()))
            .collect();
        assert_eq!(disk, expected_disk, "{ctx}: disk diverged from Oracle");

        // 2. `Glob` (`include_ignored: false` and `include_ignored: true`) matches Oracle 100%.
        for inc in [false, true] {
            let gv = fx
                .exec_ok_ctx(
                    alice,
                    "Glob",
                    json!({ "pattern": "**/*", "include_ignored": inc }),
                    ctx,
                )
                .await;
            let mut got: Vec<String> = gv["matches"]
                .as_array()
                .expect("glob matches")
                .iter()
                .map(|m| m["path"].as_str().expect("path").replace('\\', "/"))
                .filter(|p| !p.starts_with('.'))
                .collect();
            got.sort();
            assert_eq!(
                got,
                self.expected_glob(inc),
                "{ctx}: Glob(include_ignored={inc}) mismatch against Oracle"
            );
        }

        // 3. `Grep` shared anchor across all live non-ignored text files matches Oracle 100%.
        let gr_shared = fx
            .exec_ok_ctx(
                alice,
                "Grep",
                json!({ "pattern": "ORACLE_SHARED_ANCHOR", "files_only": true }),
                ctx,
            )
            .await;
        let mut got_shared: Vec<String> = gr_shared["matches"]
            .as_array()
            .expect("grep matches")
            .iter()
            .map(|m| m["path"].as_str().expect("path").replace('\\', "/"))
            .collect();
        got_shared.sort();
        assert_eq!(
            got_shared,
            self.expected_grep_shared(),
            "{ctx}: Grep(ORACLE_SHARED_ANCHOR) stale/missing files in WorkspaceCache"
        );

        // 4. Every live unique version token resolves to its exact path (unless gitignored).
        for (path, entry) in &self.files {
            if let Some(tok) = &entry.token {
                let gr = fx
                    .exec_ok_ctx(
                        alice,
                        "Grep",
                        json!({ "pattern": tok, "literal": true }),
                        ctx,
                    )
                    .await;
                let hits: Vec<String> = gr["matches"]
                    .as_array()
                    .expect("matches")
                    .iter()
                    .map(|m| m["path"].as_str().expect("path").replace('\\', "/"))
                    .collect();
                if self.is_ignored(path) {
                    assert!(
                        hits.is_empty(),
                        "{ctx}: ignored file {path} leaked into Grep({tok}): {hits:?}"
                    );
                } else {
                    assert_eq!(
                        hits,
                        vec![path.clone()],
                        "{ctx}: live token {tok} missing or misrouted in WorkspaceCache"
                    );
                }
            }
        }

        // 5. Check ALL retired tokens (from overwritten/edited/deleted/rolled-back versions)
        //    to prove ZERO ghost hits remain in `ContentShard` or trigram indices.
        let live_tokens: BTreeSet<&str> = self
            .files
            .values()
            .filter_map(|e| e.token.as_deref())
            .collect();
        for ghost in self
            .seen_tokens
            .iter()
            .filter(|t| !live_tokens.contains(t.as_str()))
        {
            let gr_ghost = fx
                .exec_ok_ctx(
                    alice,
                    "Grep",
                    json!({ "pattern": ghost, "literal": true }),
                    ctx,
                )
                .await;
            let ghost_hits = gr_ghost["matches"].as_array().expect("matches");
            assert!(
                ghost_hits.is_empty(),
                "{ctx}: stale ghost token {ghost} returned by WorkspaceCache: {ghost_hits:?}"
            );
        }

        // 6. Validate `Read(raw: true)` content & `sha256` prefix on every live non-binary text file
        //    so stale `SnapshotCache` reads are caught immediately alongside `WorkspaceCache`.
        for (path, entry) in &self.files {
            if !entry.is_binary {
                let rv = fx
                    .exec_ok_ctx(alice, "Read", json!({ "path": path, "raw": true }), ctx)
                    .await;
                let raw_utf8 =
                    std::str::from_utf8(&entry.bytes).expect("oracle text entry must be UTF-8");
                let expected_text = raw_utf8.strip_suffix('\n').unwrap_or(raw_utf8);
                let expected_sha = sha256_hex(&entry.bytes);
                assert_eq!(
                    rv["text"].as_str(),
                    Some(expected_text),
                    "{ctx}: Read(raw) text diverged from Oracle for {path}"
                );
                let got_sha = rv["sha256"].as_str().expect("Read sha256 present");
                assert!(
                    expected_sha.starts_with(got_sha) && got_sha.len() >= 8,
                    "{ctx}: Read sha256 {got_sha:?} mismatched expected {expected_sha} for {path}"
                );
            }
        }

        // 7. Verify internal `WorkspaceCache` byte-budget accounting & zero leaked `.reach-tmp-*` files.
        fx.verify_invariants();
    }
}

fn make_oracle_text(seed: u64, seq: usize) -> (String, Vec<u8>) {
    // Fixed-width 8-digit sequence tag so overwrites have identical byte length!
    let tok = format!("OTOK_S{seed:03}_V{seq:08}");
    let body = format!(
        "// ORACLE_SHARED_ANCHOR\npub const MARKER: &str = \"{tok}\";\npub const SLOT: usize = 1;\n"
    );
    (tok, body.into_bytes())
}

#[tokio::test]
async fn stateful_workspace_cache_oracle_differential_fuzz() {
    let deep = is_deep_fuzz();
    let (seeds, steps) = if deep {
        (DEEP_ORACLE_SEEDS, DEEP_ORACLE_STEPS)
    } else {
        (FAST_ORACLE_SEEDS, FAST_ORACLE_STEPS)
    };

    let mut saw_write = false;
    let mut saw_edit = false;
    let mut saw_failed_multifile_edit = false;
    let mut saw_delete = false;
    let mut saw_rename = false;
    let mut saw_dir_rename = false;
    let mut saw_recover_ok = false;
    let mut saw_recover_conflict = false;
    let mut saw_ext_same_len = false;
    let mut saw_ext_inode_swap = false;
    let mut saw_gitignore_flip = false;

    for seed in 0..seeds {
        let mut rng = XorShift64::new(seed ^ 0xA5A5_5A5A_F00D_CAFE);
        let fx = HandFixture::new();
        let alice = fx.alice();
        let mut oracle = InMemoryWorkspaceOracle::new();
        let mut post_stack: Vec<BTreeMap<String, Option<Vec<u8>>>> = Vec::new();
        let mut seq = 0usize;

        let active_oracle_paths = |oracle: &InMemoryWorkspaceOracle| -> Vec<&'static str> {
            let sub_moved = oracle.files.keys().any(|k| k.starts_with("src/sub_moved/"));
            if sub_moved {
                vec![
                    "src/alpha.rs",
                    "src/beta.rs",
                    "src/sub_moved/gamma.rs",
                    "notes/build.gen",
                    "assets/icon.dat",
                ]
            } else {
                ORACLE_PATHS.to_vec()
            }
        };

        for step in 0..steps {
            seq += 1;
            let ctx = format!("oracle seed={seed} step={step}");
            let op = rng.gen_range(100);

            if op < 24 {
                // Write (text or binary, create or overwrite)
                let path_pool = active_oracle_paths(&oracle);
                let rel = *rng.pick(&path_pool);
                let is_bin = rel.ends_with(".dat") && rng.gen_range(3) > 0;
                if oracle.files.contains_key(rel) {
                    let sha = sha256_hex(&oracle.files[rel].bytes);
                    if oracle.files[rel].is_binary {
                        // Direct Write over existing binary file must fail closed with unsupported_encoding
                        // without corrupting disk or WorkspaceCache binary sentinel!
                        let rej = fx
                            .exec_err_ctx(
                                &alice,
                                "Write",
                                json!({
                                    "path": rel,
                                    "content": "cannot_clobber_binary_directly\n",
                                    "expected_sha256": &sha[..16],
                                }),
                                &ctx,
                            )
                            .await;
                        assert_eq!(rej.code, "unsupported_encoding");
                        oracle.assert_coherent(&fx, &alice, &ctx).await;
                        continue;
                    }
                    // Periodically inject an intentional stale OCC write and confirm zero cache/disk corruption.
                    if rng.gen_range(6) == 0 {
                        let bad = fx
                            .exec_err_ctx(
                                &alice,
                                "Write",
                                json!({
                                    "path": rel,
                                    "content": "corrupt",
                                    "expected_sha256": "00000000"
                                }),
                                &ctx,
                            )
                            .await;
                        assert_eq!(bad.code, "conflict");
                        oracle.assert_coherent(&fx, &alice, &ctx).await;
                        continue;
                    }
                    let (tok, body) = make_oracle_text(seed, seq);
                    let _ = fx
                        .exec_ok_ctx(
                            &alice,
                            "Write",
                            json!({
                                "path": rel,
                                "content": String::from_utf8(body.clone()).unwrap(),
                                "expected_sha256": &sha[..16],
                            }),
                            &ctx,
                        )
                        .await;
                    oracle.set_file(
                        rel,
                        OracleEntry {
                            bytes: body.clone(),
                            token: Some(tok),
                            is_binary: false,
                        },
                        true,
                    );
                    post_stack.push(BTreeMap::from([(rel.to_owned(), Some(body))]));
                } else if is_bin {
                    // External binary seed followed by warm Grep so binary sentinel is exercised too.
                    let bin = vec![0x00, 0xFF, 0x89, b'B', (seed as u8), (seq as u8)];
                    fx.workspace.write_bytes(rel, &bin);
                    oracle.set_file(
                        rel,
                        OracleEntry {
                            bytes: bin,
                            token: None,
                            is_binary: true,
                        },
                        false,
                    );
                } else {
                    let (tok, body) = make_oracle_text(seed, seq);
                    let _ = fx
                        .exec_ok_ctx(
                            &alice,
                            "Write",
                            json!({
                                "path": rel,
                                "content": String::from_utf8(body.clone()).unwrap(),
                            }),
                            &ctx,
                        )
                        .await;
                    oracle.set_file(
                        rel,
                        OracleEntry {
                            bytes: body.clone(),
                            token: Some(tok),
                            is_binary: false,
                        },
                        true,
                    );
                    post_stack.push(BTreeMap::from([(rel.to_owned(), Some(body))]));
                }
                saw_write = true;
            } else if op < 44 {
                // Edit (implicit OCC seeded via Read, plus failed 2-file atomic Edit rollback checks)
                let candidates: Vec<String> = oracle
                    .files
                    .iter()
                    .filter(|(p, e)| !p.starts_with('.') && !e.is_binary && e.token.is_some())
                    .map(|(p, _)| p.clone())
                    .collect();
                if candidates.len() >= 2 && rng.gen_range(4) == 0 {
                    // Failed 2-file atomic `Edit`: file 0 hunk matches, file 1 hunk misses ->
                    // entire batch MUST roll back without poisoning `WorkspaceCache` or `SnapshotCache`!
                    let f0 = &candidates[0];
                    let f1 = &candidates[1];
                    let tok0 = oracle.files[f0].token.clone().unwrap();
                    let _ = fx
                        .exec_ok_ctx(&alice, "Read", json!({ "path": f0 }), &ctx)
                        .await;
                    let _ = fx
                        .exec_ok_ctx(&alice, "Read", json!({ "path": f1 }), &ctx)
                        .await;
                    let (poison_tok, _) = make_oracle_text(seed, seq);
                    let _ = fx
                        .exec_err_ctx(
                            &alice,
                            "Edit",
                            json!({
                                "files": [
                                    {
                                        "path": f0,
                                        "old_string": tok0,
                                        "new_string": poison_tok,
                                    },
                                    {
                                        "path": f1,
                                        "old_string": "NONEXISTENT_MULTIFILE_ROLLBACK_ANCHOR",
                                        "new_string": "NEVER_COMMITTED",
                                    }
                                ]
                            }),
                            &ctx,
                        )
                        .await;
                    // Record poison_tok in `seen_tokens` so `assert_coherent` actively verifies
                    // `Grep(poison_tok)` returns ZERO ghost hits!
                    oracle.seen_tokens.insert(poison_tok);
                    saw_failed_multifile_edit = true;
                    oracle.assert_coherent(&fx, &alice, &ctx).await;
                    continue;
                }
                let Some(rel) = candidates
                    .get(rng.gen_range(candidates.len().max(1)))
                    .cloned()
                else {
                    continue;
                };
                let old_tok = oracle.files[&rel].token.clone().unwrap();
                // Seed implicit OCC via `Read` (also works on gitignored files).
                let _ = fx
                    .exec_ok_ctx(&alice, "Read", json!({ "path": rel }), &ctx)
                    .await;
                let (new_tok, _) = make_oracle_text(seed, seq);
                let new_bytes = String::from_utf8(oracle.files[&rel].bytes.clone())
                    .unwrap()
                    .replace(&old_tok, &new_tok)
                    .into_bytes();
                let _ = fx
                    .exec_ok_ctx(
                        &alice,
                        "Edit",
                        json!({
                            "path": rel,
                            "old_string": old_tok,
                            "new_string": new_tok,
                        }),
                        &ctx,
                    )
                    .await;
                oracle.set_file(
                    &rel,
                    OracleEntry {
                        bytes: new_bytes.clone(),
                        token: Some(new_tok),
                        is_binary: false,
                    },
                    true,
                );
                post_stack.push(BTreeMap::from([(rel, Some(new_bytes))]));
                saw_edit = true;
            } else if op < 56 {
                // Delete (text or binary)
                let keys: Vec<String> = oracle
                    .files
                    .keys()
                    .filter(|k| *k != ".gitignore")
                    .cloned()
                    .collect();
                let Some(rel) = keys.get(rng.gen_range(keys.len().max(1))).cloned() else {
                    continue;
                };
                let sha = sha256_hex(&oracle.files[&rel].bytes);
                let _ = fx
                    .exec_ok_ctx(
                        &alice,
                        "Delete",
                        json!({ "path": rel, "expected_sha256": &sha[..16] }),
                        &ctx,
                    )
                    .await;
                oracle.remove_file(&rel, true);
                post_stack.push(BTreeMap::from([(rel, None)]));
                saw_delete = true;
            } else if op < 68 {
                // Periodically exercise directory rename semantics (`src/sub` <-> `src/sub_moved`):
                // 1) `Hand::Rename` on a directory source must fail closed without corrupting caches;
                // 2) Out-of-band `fs::rename` of the directory on disk must cleanly invalidate
                //    `WorkspaceCache` directory/content stamps!
                let has_sub = oracle.files.keys().any(|k| k.starts_with("src/sub/"));
                let has_sub_moved = oracle.files.keys().any(|k| k.starts_with("src/sub_moved/"));
                if (has_sub ^ has_sub_moved) && rng.gen_range(3) == 0 {
                    let (src_dir, dst_dir) = if has_sub {
                        ("src/sub", "src/sub_moved")
                    } else {
                        ("src/sub_moved", "src/sub")
                    };
                    let rej = fx
                        .exec_err_ctx(
                            &alice,
                            "Rename",
                            json!({ "from": src_dir, "to": dst_dir }),
                            &ctx,
                        )
                        .await;
                    assert_eq!(rej.code, "invalid_arguments");
                    let dst_fs = fx.root().join(dst_dir);
                    if dst_fs.exists() {
                        fs::remove_dir(&dst_fs).expect("remove empty previous dst dir");
                    }
                    fs::rename(fx.root().join(src_dir), &dst_fs).expect("external dir rename");
                    oracle.rename_dir_external(src_dir, dst_dir);
                    saw_dir_rename = true;
                    oracle.assert_coherent(&fx, &alice, &ctx).await;
                    continue;
                }
                // Rename regular file across directories
                let existing: Vec<String> = oracle
                    .files
                    .keys()
                    .filter(|k| *k != ".gitignore")
                    .cloned()
                    .collect();
                let path_pool = active_oracle_paths(&oracle);
                let free: Vec<&str> = path_pool
                    .iter()
                    .copied()
                    .filter(|p| !oracle.files.contains_key(*p))
                    .collect();
                if existing.is_empty() || free.is_empty() {
                    continue;
                }
                let from = existing[rng.gen_range(existing.len())].clone();
                let to = free[rng.gen_range(free.len())].to_owned();
                let sha = sha256_hex(&oracle.files[&from].bytes);
                if oracle.files[&from].is_binary {
                    let rej = fx
                        .exec_err_ctx(
                            &alice,
                            "Rename",
                            json!({ "from": from, "to": to, "expected_sha256": &sha[..16] }),
                            &ctx,
                        )
                        .await;
                    assert_eq!(rej.code, "unsupported_encoding");
                    oracle.assert_coherent(&fx, &alice, &ctx).await;
                    continue;
                }
                let moved_bytes = oracle.files[&from].bytes.clone();
                let _ = fx
                    .exec_ok_ctx(
                        &alice,
                        "Rename",
                        json!({ "from": from, "to": to, "expected_sha256": &sha[..16] }),
                        &ctx,
                    )
                    .await;
                oracle.rename_file(&from, &to);
                post_stack.push(BTreeMap::from([(from, None), (to, Some(moved_bytes))]));
                saw_rename = true;
            } else if op < 78 {
                // Toggle `.gitignore` (`*.gen\n`) via `Hand::Write` / `Hand::Delete`
                if oracle.files.contains_key(".gitignore") {
                    let sha = sha256_hex(&oracle.files[".gitignore"].bytes);
                    let _ = fx
                        .exec_ok_ctx(
                            &alice,
                            "Delete",
                            json!({ "path": ".gitignore", "expected_sha256": &sha[..16] }),
                            &ctx,
                        )
                        .await;
                    oracle.remove_file(".gitignore", true);
                    post_stack.push(BTreeMap::from([(".gitignore".to_owned(), None)]));
                } else {
                    let _ = fx
                        .exec_ok_ctx(
                            &alice,
                            "Write",
                            json!({ "path": ".gitignore", "content": "*.gen\n" }),
                            &ctx,
                        )
                        .await;
                    oracle.set_file(
                        ".gitignore",
                        OracleEntry {
                            bytes: b"*.gen\n".to_vec(),
                            token: None,
                            is_binary: false,
                        },
                        true,
                    );
                    post_stack.push(BTreeMap::from([(
                        ".gitignore".to_owned(),
                        Some(b"*.gen\n".to_vec()),
                    )]));
                }
                saw_gitignore_flip = true;
            } else if op < 90 {
                // RecoverLast (`last: true, restore: true`)
                let Some(expected_post) = post_stack.last().cloned() else {
                    continue;
                };
                match oracle.try_recover_last(&expected_post) {
                    Some(true) => {
                        let _ = fx
                            .exec_ok_ctx(
                                &alice,
                                "Recover",
                                json!({ "last": true, "restore": true }),
                                &ctx,
                            )
                            .await;
                        let _ = post_stack.pop();
                        saw_recover_ok = true;
                    }
                    Some(false) => {
                        let err = fx
                            .exec_err_ctx(
                                &alice,
                                "Recover",
                                json!({ "last": true, "restore": true }),
                                &ctx,
                            )
                            .await;
                        assert_eq!(err.code, "conflict", "{ctx}: expected Recover conflict");
                        saw_recover_conflict = true;
                    }
                    None => {}
                }
            } else {
                // External out-of-band disk overwrite with EXACT SAME BYTE LENGTH!
                // Prefer targeting a path in the top undo frame so subsequent `Recover` exercises
                // external-drift `Conflict` rejection and verifies zero partial rollback / cache drift.
                let top_undo_targets: Vec<String> = post_stack
                    .last()
                    .map(|m| {
                        m.keys()
                            .filter(|k| {
                                !k.starts_with('.')
                                    && oracle.files.get(*k).is_none_or(|e| !e.is_binary)
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                let text_targets: Vec<String> = oracle
                    .files
                    .iter()
                    .filter(|(p, e)| !p.starts_with('.') && !e.is_binary)
                    .map(|(p, _)| p.clone())
                    .collect();
                let target = if !top_undo_targets.is_empty() {
                    top_undo_targets[rng.gen_range(top_undo_targets.len())].clone()
                } else if let Some(p) = text_targets
                    .get(rng.gen_range(text_targets.len().max(1)))
                    .cloned()
                {
                    p
                } else {
                    ORACLE_PATHS[0].to_owned()
                };
                let (tok, body) = make_oracle_text(seed, seq);
                if let Some(prev) = oracle.files.get(&target) {
                    assert_eq!(
                        prev.bytes.len(),
                        body.len(),
                        "external overwrite must exercise identical-byte-length stamp invalidation"
                    );
                }
                let p = fx.root().join(&target);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent).expect("mkdir external target parent");
                }
                if rng.gen_range(2) == 0 {
                    // Atomic inode-swap with identical byte length (new inode, same size!).
                    let staging_file = fx.root().join(".inode_swap_staging.tmp");
                    fs::write(&staging_file, &body).expect("write swap payload");
                    fs::rename(&staging_file, &p).expect("atomic inode swap rename");
                    saw_ext_inode_swap = true;
                } else {
                    let p = fx.workspace.write_bytes(&target, &body);
                    set_file_age(&p, -5);
                }
                oracle.set_file(
                    &target,
                    OracleEntry {
                        bytes: body,
                        token: Some(tok),
                        is_binary: false,
                    },
                    false,
                );
                saw_ext_same_len = true;
                // When external drift hits a path in the active top undo group, also verify immediate
                // `Recover(last: true)` rejects with `conflict` and preserves Oracle + WorkspaceCache!
                if post_stack.last().is_some_and(|m| m.contains_key(&target))
                    && rng.gen_range(2) == 0
                {
                    let expected_post = post_stack.last().unwrap().clone();
                    assert_eq!(oracle.try_recover_last(&expected_post), Some(false));
                    let err = fx
                        .exec_err_ctx(
                            &alice,
                            "Recover",
                            json!({ "last": true, "restore": true }),
                            &ctx,
                        )
                        .await;
                    assert_eq!(
                        err.code, "conflict",
                        "{ctx}: expected Recover conflict after external drift"
                    );
                    saw_recover_conflict = true;
                }
            }

            oracle.assert_coherent(&fx, &alice, &ctx).await;
        }
    }

    assert!(saw_write && saw_edit && saw_failed_multifile_edit && saw_delete && saw_rename);
    assert!(saw_dir_rename && saw_ext_inode_swap);
    assert!(saw_recover_ok && saw_recover_conflict && saw_ext_same_len && saw_gitignore_flip);
}
