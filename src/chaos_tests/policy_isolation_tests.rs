//! Deterministic chaos and property-based tests for policy precedence,
//! protected path enforcement, symlink safety, and zero-privacy telemetry.

use super::http_adversarial_tests::{make_http_fixture, send_rpc_with_headers};
use super::prng_tests::Rng;
use crate::auth::Store;
use crate::{
    Config,
    audit::telemetry::{CellOutcome, RECENT_FRICTION_CAP},
    auth::{PathMode, Principal, lock_path_for},
    config::{AdminConfig, ServerMode},
    error::Code,
    policy::{BasePolicy, Policy},
    types::{PromptMode, ToolSurface},
};
use axum::http::StatusCode;
use serde_json::json;
use std::path::{Path, PathBuf};

pub(super) fn make_config(
    listen_port: u16,
    default_cwd: PathBuf,
    state_dir: PathBuf,
    auth_file: PathBuf,
    tickets_file: Option<PathBuf>,
    protected_paths: Vec<PathBuf>,
    requests_per_minute: u32,
) -> Config {
    let admin = tickets_file.map(|tf| AdminConfig {
        listen: format!("127.0.0.1:{}", listen_port.saturating_add(1))
            .parse()
            .expect("valid admin listen addr"),
        tickets_file: tf,
    });
    Config {
        listen: format!("127.0.0.1:{listen_port}")
            .parse()
            .expect("valid listen addr"),
        auth_file,
        default_cwd,
        state_dir,
        ssh: None,
        requests_per_minute,
        admin,
        protected_paths,
        shell: Default::default(),
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        mode: Default::default(),
        tool_surface: Default::default(),
        host_label: None,
    }
}

fn make_principal(
    id: &str,
    path_mode: PathMode,
    roots: Vec<PathBuf>,
    denied_paths: Vec<PathBuf>,
    default_cwd: Option<PathBuf>,
    request_default_cwd: Option<PathBuf>,
) -> Principal {
    Principal {
        credential_id: format!("cred-{id}"),
        id: id.into(),
        scopes: vec!["*".into()],
        path_mode,
        roots,
        denied_paths,
        default_cwd,
        request_default_cwd,
        prompt_mode: None,
        request_prompt_mode: None,
        tool_surface: None,
        request_tool_surface: None,
    }
}

fn assert_protected_paths_denied(
    pol: &Policy,
    protected_paths: &[&Path],
    seed: u64,
    iter: usize,
    label: &str,
) {
    for target in protected_paths {
        let err = pol.check(target).unwrap_err_or_else(|| {
            panic!(
                "seed={seed:#x} iter={iter} [{label}]: expected protected path {} to be denied",
                target.display()
            )
        });
        assert_eq!(
            err.code,
            Code::PermissionDenied,
            "seed={seed:#x} iter={iter} [{label}]: wrong code for protected path {}",
            target.display()
        );
        // Error scrubbing: must never leak the raw denied path string.
        let target_str = target.to_string_lossy();
        if target_str.len() > 4 {
            assert!(
                !err.message.contains(target_str.as_ref()),
                "seed={seed:#x} iter={iter} [{label}]: error message leaked denied path: {}",
                err.message
            );
        }
        if let Ok(canon) = std::fs::canonicalize(target) {
            assert!(
                !pol.allows_walk(&canon),
                "seed={seed:#x} iter={iter} [{label}]: allows_walk leaked protected path {}",
                canon.display()
            );
        }
    }
}

trait UnwrapErrOrElse<T, E> {
    fn unwrap_err_or_else(self, f: impl FnOnce() -> E) -> E;
}

impl<T, E> UnwrapErrOrElse<T, E> for std::result::Result<T, E> {
    fn unwrap_err_or_else(self, f: impl FnOnce() -> E) -> E {
        match self {
            Ok(_) => f(),
            Err(e) => e,
        }
    }
}

#[test]
fn policy_three_tier_precedence_and_mode_matrix() {
    let seed = 0x504F_4C49_4359_0001u64;
    let mut rng = Rng::new(seed);

    let d = tempfile::tempdir().expect("tempdir");
    let cfg_dir = d.path().join("cfg_default");
    let cred_dir = d.path().join("cred_default");
    let req_dir = d.path().join("req_default");
    let root_a = d.path().join("root_a");
    let root_b = d.path().join("root_b");
    let denied_dir = d.path().join("denied_dir");
    let protected_dir = d.path().join("protected_dir");
    let state_dir = d.path().join("state_dir");
    for dir in [
        &cfg_dir,
        &cred_dir,
        &req_dir,
        &root_a,
        &root_b,
        &denied_dir,
        &protected_dir,
        &state_dir,
    ] {
        std::fs::create_dir_all(dir).expect("create dir");
    }
    let regular_file = root_a.join("file.txt");
    std::fs::write(&regular_file, b"payload").expect("write regular file");
    let missing_dir = d.path().join("does_not_exist");
    let auth_file = state_dir.join("credentials.json");
    let tickets_file = state_dir.join("login-tickets.json");
    std::fs::write(&auth_file, b"{}").expect("write auth");
    std::fs::write(&tickets_file, b"{}").expect("write tickets");
    let auth_lock = lock_path_for(&auth_file);
    let tickets_lock = lock_path_for(&tickets_file);
    let protected_list = [
        auth_file.as_path(),
        auth_lock.as_path(),
        tickets_file.as_path(),
        tickets_lock.as_path(),
        state_dir.as_path(),
        protected_dir.as_path(),
    ];

    // 1. Exhaustive 3-tier PromptMode & ToolSurface precedence checks.
    let server_modes = [ServerMode::Auto, ServerMode::Code, ServerMode::Remote];
    let opt_prompt_modes = [None, Some(PromptMode::Code), Some(PromptMode::Remote)];
    let surfaces = [ToolSurface::Split, ToolSurface::Unified];
    let opt_surfaces = [None, Some(ToolSurface::Split), Some(ToolSurface::Unified)];

    let mut cfg = make_config(
        1,
        cfg_dir.clone(),
        state_dir.clone(),
        auth_file.clone(),
        Some(tickets_file.clone()),
        vec![protected_dir.clone()],
        240,
    );

    let mut combo_iter = 0usize;
    for &sm in &server_modes {
        for &has_ssh in &[false, true] {
            cfg.mode = sm;
            cfg.ssh = has_ssh.then(|| crate::config::SshConfig {
                host: "h".into(),
                hostname: "example.invalid".into(),
                host_key_alias: "h-alias".into(),
                remote_port: 2222,
            });
            for &cred_m in &opt_prompt_modes {
                for &req_m in &opt_prompt_modes {
                    let expected = req_m.or(cred_m).unwrap_or_else(|| sm.resolve(has_ssh));
                    let actual = cfg.resolve_prompt_mode(req_m, cred_m);
                    assert_eq!(
                        actual, expected,
                        "seed={seed:#x} iter={combo_iter}: prompt_mode mismatch ({sm:?}, ssh={has_ssh}, cred={cred_m:?}, req={req_m:?})"
                    );
                    combo_iter += 1;
                }
            }
        }
    }
    cfg.ssh = None;

    for &srv_s in &surfaces {
        cfg.tool_surface = srv_s;
        for &cred_s in &opt_surfaces {
            for &req_s in &opt_surfaces {
                let expected = req_s.or(cred_s).unwrap_or(srv_s);
                let actual = cfg.resolve_tool_surface(req_s, cred_s);
                assert_eq!(
                    actual, expected,
                    "seed={seed:#x} iter={combo_iter}: tool_surface mismatch ({srv_s:?}, cred={cred_s:?}, req={req_s:?})"
                );
                combo_iter += 1;
            }
        }
    }

    // 2. Randomized 256-iteration matrix over PathMode x 3-tier default_cwd.
    let base = BasePolicy::new(&cfg).expect("base policy");
    let candidate_cwds: [Option<PathBuf>; 8] = [
        None,
        Some(req_dir.clone()),
        Some(root_a.clone()),
        Some(root_b.clone()),
        Some(denied_dir.clone()),
        Some(protected_dir.clone()),
        Some(missing_dir.clone()),
        Some(regular_file.clone()),
    ];
    let modes = [PathMode::All, PathMode::Allow, PathMode::Deny];

    for iter in 0..256 {
        let mode = *rng.choose(&modes);
        let roots = match mode {
            PathMode::Allow => match rng.next_usize(3) {
                0 => vec![root_a.clone()],
                1 => vec![root_a.clone(), root_b.clone()],
                _ => vec![protected_dir.clone(), missing_dir.clone(), root_b.clone()],
            },
            PathMode::All | PathMode::Deny => vec![],
        };
        let denied = match mode {
            PathMode::Deny => vec![denied_dir.clone()],
            PathMode::All => vec![],
            PathMode::Allow => {
                // Defense-in-depth: malformed Allow credential with denied_paths still fails closed.
                if rng.gen_bool(1, 4) {
                    vec![denied_dir.clone()]
                } else {
                    vec![]
                }
            }
        };
        let cred_cwd = rng.choose(&candidate_cwds).clone();
        let req_cwd = rng.choose(&candidate_cwds).clone();

        let p = make_principal(
            "chaos",
            mode,
            roots.clone(),
            denied.clone(),
            cred_cwd.clone(),
            req_cwd.clone(),
        );
        let pol = Policy::with_base(&base, &cfg, &p).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: Policy::with_base failed unexpectedly: {e}")
        });

        // Protected paths MUST ALWAYS be denied across every PathMode.
        assert_protected_paths_denied(&pol, &protected_list, seed, iter, mode.as_str());

        // Check expected Tier 1 fail-closed contract.
        if let Some(ref req) = req_cwd {
            let check_res = pol.check_canonical(req);
            let res = base.resolve_default_cwd(&cfg, &p);
            let safe = base.effective_default_cwd_if_allowed(&cfg, &p);
            match check_res {
                Err(expected_err) => {
                    let err = res.unwrap_err_or_else(|| {
                        panic!(
                            "seed={seed:#x} iter={iter}: expected rejected req_cwd to fail closed"
                        )
                    });
                    assert_eq!(
                        err.code, expected_err.code,
                        "seed={seed:#x} iter={iter}: wrong error code for rejected req_cwd"
                    );
                    assert!(
                        safe.is_none(),
                        "seed={seed:#x} iter={iter}: effective_default_cwd_if_allowed leaked rejected req_cwd"
                    );
                }
                Ok(canon) if !canon.is_dir() => {
                    let err = res.unwrap_err_or_else(|| {
                        panic!("seed={seed:#x} iter={iter}: non-dir req_cwd must fail closed")
                    });
                    assert_eq!(
                        err.code,
                        Code::InvalidArguments,
                        "seed={seed:#x} iter={iter}: non-dir req_cwd must yield InvalidArguments"
                    );
                    assert!(
                        safe.is_none(),
                        "seed={seed:#x} iter={iter}: effective_default_cwd_if_allowed leaked non-dir req_cwd"
                    );
                }
                Ok(_) => {
                    assert_eq!(
                        res.as_ref().ok(),
                        Some(req),
                        "seed={seed:#x} iter={iter}: permitted dir req_cwd must win Tier 1"
                    );
                    assert_eq!(
                        safe.as_ref(),
                        Some(req),
                        "seed={seed:#x} iter={iter}: safe display must return permitted req_cwd"
                    );
                }
            }
        } else {
            // Tier 2 -> Tier 3 -> Allow roots fallback.
            let is_ok_dir = |path: &Path| pol.check_canonical(path).is_ok_and(|c| c.is_dir());
            let expected = cred_cwd
                .as_deref()
                .filter(|p| is_ok_dir(p))
                .or_else(|| is_ok_dir(&cfg.default_cwd).then_some(cfg.default_cwd.as_path()))
                .or_else(|| {
                    (mode == PathMode::Allow)
                        .then(|| roots.iter().find(|r| is_ok_dir(r)).map(PathBuf::as_path))
                        .flatten()
                });
            match expected {
                Some(exp) => {
                    let got = base.resolve_default_cwd(&cfg, &p).unwrap_or_else(|e| {
                        panic!(
                            "seed={seed:#x} iter={iter}: expected ok fallback {}: {e}",
                            exp.display()
                        )
                    });
                    assert_eq!(
                        got.as_path(),
                        exp,
                        "seed={seed:#x} iter={iter}: wrong fallback cwd"
                    );
                    assert_eq!(
                        base.effective_default_cwd_if_allowed(&cfg, &p).as_deref(),
                        Some(exp),
                        "seed={seed:#x} iter={iter}: wrong safe display fallback cwd"
                    );
                }
                None => {
                    let err = base.resolve_default_cwd(&cfg, &p).unwrap_err_or_else(|| {
                        panic!("seed={seed:#x} iter={iter}: expected PermissionDenied when no cwd is accessible")
                    });
                    assert_eq!(
                        err.code,
                        Code::PermissionDenied,
                        "seed={seed:#x} iter={iter}: wrong error code when no cwd accessible"
                    );
                    assert!(
                        base.effective_default_cwd_if_allowed(&cfg, &p).is_none(),
                        "seed={seed:#x} iter={iter}: safe display must be None when no cwd accessible"
                    );
                }
            }
        }
    }

    // 3. Store::validate fail-closed checks on malformed credentials.
    let mut store = Store::default();
    let (cid, _) = store
        .issue("val", "Val", vec!["read".into()], Some(600))
        .expect("issue val");
    // Relative default_cwd rejected
    store.credentials.get_mut(&cid).expect("cred").default_cwd =
        Some(PathBuf::from("relative/path"));
    assert!(
        store.validate().is_err(),
        "seed={seed:#x}: relative default_cwd must fail"
    );
    // PathMode::All with roots rejected
    let c = store.credentials.get_mut(&cid).expect("cred");
    c.default_cwd = None;
    c.path_mode = Some(PathMode::All);
    c.roots = vec![root_a.clone()];
    c.denied_paths = vec![];
    assert!(
        store.validate().is_err(),
        "seed={seed:#x}: All+roots must fail"
    );
    // PathMode::Deny with empty denied_paths rejected
    let c = store.credentials.get_mut(&cid).expect("cred");
    c.path_mode = Some(PathMode::Deny);
    c.roots = vec![];
    c.denied_paths = vec![];
    assert!(
        store.validate().is_err(),
        "seed={seed:#x}: Deny+empty must fail"
    );
    // PathMode::Allow with non-empty denied_paths rejected
    let c = store.credentials.get_mut(&cid).expect("cred");
    c.path_mode = Some(PathMode::Allow);
    c.roots = vec![root_a];
    c.denied_paths = vec![denied_dir];
    assert!(
        store.validate().is_err(),
        "seed={seed:#x}: Allow+denied_paths must fail"
    );
}

#[test]
fn protected_files_and_parent_traversal_always_blocked() {
    let seed = 0x5359_4D4C_494E_4B01u64;
    let d = tempfile::tempdir().expect("tempdir");
    let workspace = d.path().join("workspace");
    let state_dir = d.path().join("state");
    let protected_dir = d.path().join("protected");
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::create_dir_all(&state_dir).expect("state_dir");
    std::fs::create_dir_all(&protected_dir).expect("protected_dir");
    let auth_file = state_dir.join("credentials.json");
    let tickets_file = state_dir.join("login-tickets.json");
    std::fs::write(&auth_file, b"{}").expect("auth");
    std::fs::write(&tickets_file, b"{}").expect("tickets");
    let auth_lock = lock_path_for(&auth_file);
    let tickets_lock = lock_path_for(&tickets_file);

    let cfg = make_config(
        1,
        workspace.clone(),
        state_dir.clone(),
        auth_file.clone(),
        Some(tickets_file.clone()),
        vec![protected_dir.clone()],
        240,
    );
    let base = BasePolicy::new(&cfg).expect("base policy");
    let protected_targets = [
        auth_file.as_path(),
        auth_lock.as_path(),
        tickets_file.as_path(),
        tickets_lock.as_path(),
        state_dir.as_path(),
        protected_dir.as_path(),
    ];

    for (iter, mode) in [PathMode::All, PathMode::Allow, PathMode::Deny]
        .into_iter()
        .enumerate()
    {
        let roots = if mode == PathMode::Allow {
            vec![workspace.clone()]
        } else {
            vec![]
        };
        let denied = if mode == PathMode::Deny {
            vec![d.path().join("extra_denied")]
        } else {
            vec![]
        };
        let p = make_principal("prot", mode, roots, denied, None, None);
        let pol = Policy::with_base(&base, &cfg, &p).expect("policy");
        assert_protected_paths_denied(&pol, &protected_targets, seed, iter, mode.as_str());

        // Filesystem root must always trigger is_root even under PathMode::All.
        if let Some(fs_root) = workspace.ancestors().last() {
            assert!(
                pol.is_root(fs_root).expect("is_root"),
                "seed={seed:#x} iter={iter}: filesystem root must be guarded"
            );
        }
        // `..` in non-existent suffix must be rejected immediately.
        assert!(
            pol.check(&workspace.join("nonexistent/../escape.txt"))
                .is_err(),
            "seed={seed:#x} iter={iter}: parent dir in missing suffix must be rejected"
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_symlink_escapes_and_leaf_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let seed = 0x5359_4D4C_494E_4B02u64;
    let d = tempfile::tempdir().expect("tempdir");
    let workspace = d.path().join("workspace");
    let outside = d.path().join("outside");
    let outside_sub = outside.join("sub");
    let state_dir = d.path().join("state");
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::create_dir_all(&outside_sub).expect("outside_sub");
    std::fs::create_dir_all(&state_dir).expect("state_dir");
    let auth_file = state_dir.join("credentials.json");
    let tickets_file = state_dir.join("login-tickets.json");
    std::fs::write(&auth_file, b"{}").expect("auth");
    std::fs::write(&tickets_file, b"{}").expect("tickets");
    std::fs::write(outside.join("secret.txt"), b"outside").expect("outside secret");
    let regular = workspace.join("real.txt");
    std::fs::write(&regular, b"inside").expect("regular");

    let cfg = make_config(
        1,
        workspace.clone(),
        state_dir.clone(),
        auth_file.clone(),
        Some(tickets_file.clone()),
        vec![],
        240,
    );
    let base = BasePolicy::new(&cfg).expect("base policy");
    let p_allow = make_principal(
        "sym-allow",
        PathMode::Allow,
        vec![workspace.clone()],
        vec![],
        None,
        None,
    );
    let p_all = make_principal("sym-all", PathMode::All, vec![], vec![], None, None);
    let pol_allow = Policy::with_base(&base, &cfg, &p_allow).expect("pol_allow");
    let pol_all = Policy::with_base(&base, &cfg, &p_all).expect("pol_all");

    let link_outside = workspace.join("escape_sub");
    symlink(&outside_sub, &link_outside).expect("symlink outside_sub");
    let link_auth = workspace.join("link_auth");
    symlink(&auth_file, &link_auth).expect("symlink auth");
    let link_tickets = workspace.join("link_tickets");
    symlink(&tickets_file, &link_tickets).expect("symlink tickets");
    let link_state = workspace.join("link_state");
    symlink(&state_dir, &link_state).expect("symlink state");
    let link_dangling = workspace.join("dangling");
    symlink(outside.join("missing_target"), &link_dangling).expect("symlink dangling");
    let link_leaf_inside = workspace.join("leaf_inside");
    symlink(&regular, &link_leaf_inside).expect("symlink leaf");

    // Allow mode rejects outside symlink + traversal + dangling.
    for (iter, target) in [
        link_outside.clone(),
        link_outside.join("..").join("secret.txt"),
        link_dangling.clone(),
        link_dangling.join("child.txt"),
        link_auth.clone(),
        link_tickets.clone(),
        link_state.clone(),
    ]
    .iter()
    .enumerate()
    {
        let err = pol_allow.check_canonical(target).unwrap_err_or_else(|| {
            panic!(
                "seed={seed:#x} iter={iter}: Allow mode failed to block symlink {}",
                target.display()
            )
        });
        assert_eq!(
            err.code,
            Code::PermissionDenied,
            "seed={seed:#x} iter={iter}: wrong error code for symlink {}",
            target.display()
        );
    }

    // All mode still rejects symlinks pointing to auth/tickets/state/dangling.
    for (iter, target) in [link_auth, link_tickets, link_state, link_dangling]
        .iter()
        .enumerate()
    {
        let err = pol_all.check_canonical(target).unwrap_err_or_else(|| {
            panic!(
                "seed={seed:#x} iter={iter}: All mode failed to block protected symlink {}",
                target.display()
            )
        });
        assert_eq!(
            err.code,
            Code::PermissionDenied,
            "seed={seed:#x} iter={iter}: wrong code for protected symlink {}",
            target.display()
        );
    }

    // check_canonical_no_follow_leaf refuses even an inside leaf symlink.
    let err = pol_allow
        .check_canonical_no_follow_leaf(&link_leaf_inside)
        .unwrap_err_or_else(|| panic!("seed={seed:#x}: leaf symlink must be refused"));
    assert_eq!(
        err.code,
        Code::PermissionDenied,
        "seed={seed:#x}: leaf symlink must return PermissionDenied"
    );
}

#[tokio::test]
async fn zero_privacy_telemetry_sanitization() {
    let seed = 0x5445_4C45_4D45_5452u64;
    let mut rng = Rng::new(seed);
    let f = make_http_fixture(10_000);

    let mut canaries = Vec::new();
    for iter in 0..24 {
        let canary_path = format!("CANARY_PATH_{seed:x}_{iter}_{}", rng.next_u32());
        let canary_token = format!("reach_secret_canary_{seed:x}_{iter}_{}", rng.next_u32());
        let canary_cmd = format!("CMD_CANARY_{seed:x}_{iter}_{}", rng.next_u32());
        canaries.push(canary_path.clone());
        canaries.push(canary_token.clone());
        canaries.push(canary_cmd.clone());

        // Trigger randomized failing HTTP / policy / tool calls referencing the canaries.
        let (tool_name, args) = match rng.next_usize(3) {
            0 => (
                "Explore",
                json!({
                    "code": format!(
                        "await tools.read({{ path: {} }});",
                        serde_json::to_string(
                            &f.root
                                .path()
                                .join("missing")
                                .join(&canary_path)
                                .to_string_lossy()
                        )
                        .expect("json path")
                    )
                }),
            ),
            1 => (
                "Exec",
                json!({
                    "code": format!(
                        "throw new Error('token={} cmd={}');",
                        canary_token, canary_cmd
                    )
                }),
            ),
            _ => (
                "Cancel",
                json!({
                    "cell_id": canary_token
                }),
            ),
        };
        let (status, resp, _) = send_rpc_with_headers(
            &f.app,
            "/mcp",
            Some(&f.token_a),
            &[],
            "tools/call",
            json!({"name": tool_name, "arguments": args}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "seed={seed:#x} iter={iter}: status");
        assert_eq!(
            resp["result"]["isError"], true,
            "seed={seed:#x} iter={iter}: expected failing call"
        );
    }

    // Exercise telemetry ring cap & outcome accounting directly as well.
    let tel = f.hand.audit.telemetry();
    for iter in 0..(RECENT_FRICTION_CAP + 10) {
        tel.record_cell_start();
        tel.record_cell_outcome(CellOutcome::Failed, iter % 2 == 0);
        tel.record_inner_op(
            "alice",
            "Read",
            false,
            iter as u64,
            Some("permission_denied"),
        );
    }

    let snap = tel.snapshot();
    assert!(
        snap.recent_friction.len() <= RECENT_FRICTION_CAP,
        "seed={seed:#x}: recent_friction exceeded cap: {}",
        snap.recent_friction.len()
    );
    let json_snap = serde_json::to_value(&snap).expect("serialize snapshot");
    let raw_json = serde_json::to_string(&json_snap).expect("stringify snapshot");

    // Verify bounded schema on every friction event.
    let events = json_snap["recent_friction"]
        .as_array()
        .expect("recent_friction array");
    for (idx, ev) in events.iter().enumerate() {
        let mut keys: Vec<&str> = ev
            .as_object()
            .expect("friction event object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["code", "duration_ms", "principal", "tool", "ts_ms"],
            "seed={seed:#x} event={idx}: unexpected friction keys"
        );
    }

    // Verify ZERO canaries appear anywhere in telemetry JSON output (the /api/metrics payload).
    for (idx, canary) in canaries.iter().enumerate() {
        assert!(
            !raw_json.contains(canary),
            "seed={seed:#x} canary_idx={idx}: telemetry leaked canary {canary:?}"
        );
    }
    assert!(
        !raw_json.contains(&f.token_a),
        "seed={seed:#x}: telemetry leaked real bearer token"
    );
}
