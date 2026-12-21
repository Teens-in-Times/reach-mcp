//! Deterministic chaos and property-based tests for State Machine 3:
//! Policy, Auth, 3-Tier Precedence, HTTP Layer, Symlink Safety & Telemetry Privacy.

use super::prng_tests::Rng;
use crate::{
    Config,
    audit::telemetry::{CellOutcome, RECENT_FRICTION_CAP},
    auth::{PathMode, Principal, Store, lock_path_for},
    config::{AdminConfig, ServerMode},
    engine::Hand,
    error::Code,
    http::{percent_decode_utf8, router},
    policy::{BasePolicy, Policy},
    types::{PromptMode, ToolSurface},
};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct HttpFixture {
    root: tempfile::TempDir,
    hand: Hand,
    app: Router,
    auth_file: PathBuf,
    token_a: String,
    token_read: String,
}

fn make_config(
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

fn make_http_fixture(requests_per_minute: u32) -> HttpFixture {
    let root = tempfile::tempdir().expect("tempdir");
    let state_dir = root.path().join("state");
    std::fs::create_dir_all(&state_dir).expect("create state_dir");
    let auth_file = state_dir.join("credentials.json");
    let tickets_file = state_dir.join("login-tickets.json");
    std::fs::write(&tickets_file, b"{}").expect("seed tickets_file");

    let mut store = Store::default();
    let (_, token_a) = store
        .issue("alice", "Alice", vec!["*".into()], Some(600))
        .expect("issue alice");
    let (_, token_read) = store
        .issue("reader", "Reader", vec!["read".into()], Some(600))
        .expect("issue reader");
    store.save(&auth_file).expect("save store");

    let cfg = make_config(
        1,
        root.path().to_path_buf(),
        state_dir,
        auth_file.clone(),
        Some(tickets_file),
        vec![],
        requests_per_minute,
    );
    let hand = Hand::open(cfg).expect("open hand");
    let app = router(hand.clone(), CancellationToken::new());
    HttpFixture {
        root,
        hand,
        app,
        auth_file,
        token_a,
        token_read,
    }
}

async fn send_rpc_with_headers(
    app: &Router,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    params: Value,
) -> (StatusCode, Value, HeaderMap) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-11-25");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let body_bytes = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();
    let req = builder.body(Body::from(body_bytes)).expect("build request");
    let resp = app.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let json_body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json_body, headers)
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

#[tokio::test]
async fn http_adversarial_headers_queries_and_percent_decoding() {
    let seed = 0x4854_5450_4655_5A5Au64;
    let mut rng = Rng::new(seed);
    let f = make_http_fixture(10_000);

    // 1. Direct unit fuzz of percent_decode_utf8.
    let bad_escapes = [
        "%ff%fe",
        "%zz",
        "%",
        "%2",
        "%G0",
        "%0G",
        "prefix%c0%afsuffix",
        "bad%f0%90",
    ];
    for (iter, raw) in bad_escapes.iter().enumerate() {
        assert!(
            percent_decode_utf8(raw).is_err(),
            "seed={seed:#x} iter={iter}: expected percent_decode_utf8({raw:?}) to fail"
        );
    }

    // 2. Randomized adversarial header/query matrix against actual axum router.
    let canary_cwd = f.root.path().join("CANARY_FORBIDDEN_DIR_42");
    let overlong = "a".repeat(4096);
    let bad_cwds = [
        "%ff%fe",
        "%zz",
        "%00",
        "%2Fetc%2Fpasswd",
        "%252e%252e%252fsecret",
        "../../escape",
        "",
        "   ",
        overlong.as_str(),
    ];
    let bad_modes = ["", "   ", "bogus", "%ff%fe", overlong.as_str()];
    let bad_surfaces = ["", "   ", "all_tools", "%zz", overlong.as_str()];

    for iter in 0..120 {
        let roll = rng.next_usize(8);
        let (uri, headers): (String, Vec<(&str, &str)>) = match roll {
            0 => {
                let frag = rng
                    .adversarial_path_fragment()
                    .replace(' ', "%20")
                    .replace('\\', "%5C");
                (format!("/mcp?cwd={frag}"), vec![])
            }
            1 => {
                let cwd = *rng.choose(&bad_cwds);
                let enc = cwd.replace(' ', "%20").replace('\\', "%5C");
                (format!("/mcp?cwd={enc}"), vec![])
            }
            2 => {
                let cwd = *rng.choose(&bad_cwds);
                ("/mcp".to_owned(), vec![("x-reach-cwd", cwd)])
            }
            3 => {
                let m = *rng.choose(&bad_modes);
                let enc = m.replace(' ', "%20");
                (format!("/mcp?mode={enc}"), vec![])
            }
            4 => {
                let s = *rng.choose(&bad_surfaces);
                let enc = s.replace(' ', "%20");
                (format!("/mcp?surface={enc}"), vec![])
            }
            5 => {
                // Duplicate headers must fail closed with 400.
                (
                    "/mcp".to_owned(),
                    vec![("x-reach-mode", "code"), ("x-reach-mode", "remote")],
                )
            }
            6 => {
                // Duplicate query params must fail closed with 400.
                ("/mcp?surface=split&surface=unified".to_owned(), vec![])
            }
            _ => {
                // Unknown query params must not panic.
                let frag = rng
                    .adversarial_path_fragment()
                    .replace(' ', "%20")
                    .replace('\\', "%5C");
                (format!("/mcp?unknown_param={frag}&extra=1"), vec![])
            }
        };

        let (status, _, _) = send_rpc_with_headers(
            &f.app,
            &uri,
            Some(&f.token_a),
            &headers,
            "tools/list",
            json!({}),
        )
        .await;
        assert!(
            !status.is_server_error(),
            "seed={seed:#x} iter={iter}: server error {status} for uri={uri:?} headers={headers:?}"
        );
        if matches!(roll, 3..=6) {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "seed={seed:#x} iter={iter}: invalid/duplicate mode/surface/header must fail closed with 400 (uri={uri:?})"
            );
        }
    }

    // 3. Raw non-UTF-8 header bytes for X-Reach-Cwd must return 400 (never 500).
    let non_utf8_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {}", f.token_a))
        .header(
            "x-reach-cwd",
            HeaderValue::from_bytes(b"invalid/\xff\xfe").expect("header bytes"),
        )
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
        ))
        .expect("build request");
    let non_utf8_resp = f.app.clone().oneshot(non_utf8_req).await.expect("oneshot");
    assert_eq!(
        non_utf8_resp.status(),
        StatusCode::BAD_REQUEST,
        "seed={seed:#x}: non-UTF-8 X-Reach-Cwd must return 400"
    );

    // 4. Forged Host / Origin / malformed Bearer token fail closed.
    for (host, origin, expected) in [
        ("evil.example", None, StatusCode::FORBIDDEN),
        ("user@127.0.0.1", None, StatusCode::FORBIDDEN),
        (
            "127.0.0.1",
            Some("https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut req = Request::builder()
            .uri("/health")
            .header("host", host)
            .header("authorization", format!("Bearer {}", f.token_a));
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        let resp = f
            .app
            .clone()
            .oneshot(req.body(Body::empty()).expect("body"))
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            expected,
            "seed={seed:#x}: host={host:?} origin={origin:?}"
        );
    }
    for bad_tok in [
        "",
        "short",
        "reach_nothex.nothex",
        &format!("reach_{}.{}", "0".repeat(32), "g".repeat(64)),
    ] {
        let (status, _, headers) =
            send_rpc_with_headers(&f.app, "/mcp", Some(bad_tok), &[], "tools/list", json!({}))
                .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "seed={seed:#x}: malformed token must return 401"
        );
        assert!(
            headers.contains_key("www-authenticate"),
            "seed={seed:#x}: 401 must include www-authenticate"
        );
    }

    // 5. Rejected X-Reach-Cwd canary path must never leak into initialize instructions.
    let canary_header: String = canary_cwd
        .to_string_lossy()
        .as_bytes()
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() && b != b'%' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let (status, init_body, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&f.token_a),
        &[("x-reach-cwd", canary_header.as_str())],
        "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"chaos","version":"1"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed={seed:#x}: initialize status");
    let instr = init_body["result"]["instructions"].as_str().unwrap_or("");
    assert!(
        !instr.contains("CANARY_FORBIDDEN_DIR_42"),
        "seed={seed:#x}: initialize instructions leaked rejected X-Reach-Cwd: {instr}"
    );
}

#[tokio::test]
async fn http_surface_override_revocation_rotation_and_principal_isolation() {
    let seed = 0x4953_4F4C_4154_4501u64;
    let f = make_http_fixture(10_000);

    // 1. Unified surface hides Explore and keeps Exec/Wait/Tasks/Cancel for full scope.
    let (status, listed, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&f.token_a),
        &[("x-reach-surface", "unified")],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "seed={seed:#x}: unified tools/list");
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["Exec", "Wait", "Cancel"],
        "seed={seed:#x}: unified full scope tool list mismatch"
    );

    // Calling Explore under Unified surface must be rejected (-32602).
    let (status, rej, _) = send_rpc_with_headers(
        &f.app,
        "/mcp?surface=unified",
        Some(&f.token_a),
        &[],
        "tools/call",
        json!({"name": "Explore", "arguments": {"code": "text(1)"}}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "seed={seed:#x}: json-rpc wrapper ok"
    );
    assert_eq!(
        rej["error"]["code"], -32602,
        "seed={seed:#x}: Explore must be rejected under Unified surface: {rej}"
    );

    // Read-only credential under Unified exposes Exec, Wait, Cancel (omits Tasks & Explore).
    let (_, ro_listed, _) = send_rpc_with_headers(
        &f.app,
        "/mcp?surface=unified",
        Some(&f.token_read),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    let ro_names: Vec<&str> = ro_listed["result"]["tools"]
        .as_array()
        .expect("ro tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        ro_names,
        vec!["Exec", "Wait", "Cancel"],
        "seed={seed:#x}: unified read-only tool list mismatch"
    );

    // 2. Principal isolation: Alice writes a file and creates a task; Bob cannot see or cancel it.
    let root_a = f.root.path().join("alice_root");
    let root_b = f.root.path().join("bob_root");
    std::fs::create_dir_all(&root_a).expect("root_a");
    std::fs::create_dir_all(&root_b).expect("root_b");
    let secret_b = root_b.join("bob_secret.txt");
    std::fs::write(&secret_b, b"BOB_ONLY_CANARY_9911").expect("write secret_b");

    let mut store = Store::load(&f.auth_file).expect("load store");
    let (id_a, tok_a_scoped) = store
        .issue("alice2", "Alice2", vec!["*".into()], Some(600))
        .expect("issue alice2");
    let (_, tok_b_scoped) = store
        .issue("bob2", "Bob2", vec!["*".into()], Some(600))
        .expect("issue bob2");
    let ca = store.credentials.get_mut(&id_a).expect("cred alice2");
    ca.path_mode = Some(PathMode::Allow);
    ca.roots = vec![root_a.clone()];
    let cb = store
        .credentials
        .values_mut()
        .find(|c| c.principal == "bob2")
        .expect("cred bob2");
    cb.path_mode = Some(PathMode::Allow);
    cb.roots = vec![root_b.clone()];
    store.save(&f.auth_file).expect("save store");

    let (_, created, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/call",
        json!({
            "name": "Exec",
            "arguments": {
                "code": r#"const r = await tools.write({ path: "a.txt", content: "hi" }); text(JSON.stringify({ task_id: r.id }));"#
            }
        }),
    )
    .await;
    assert_eq!(
        created["result"]["isError"], false,
        "seed={seed:#x}: alice2 write failed: {created}"
    );
    let txt = created["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    let (_, out_part) = txt.split_once("Output:\n").expect("Output section");
    let tid: Value =
        serde_json::from_str(out_part.lines().next().unwrap_or("")).expect("task json");
    let task_id = tid["task_id"].as_str().expect("task_id str");

    // Alice2 cannot read Bob2's secret file, and error does not leak its content.
    let (_, read_cross, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/call",
        json!({
            "name": "Explore",
            "arguments": {
                "code": format!(
                    "await tools.read({{ path: {} }});",
                    serde_json::to_string(&secret_b.to_string_lossy()).expect("json path")
                )
            }
        }),
    )
    .await;
    assert_eq!(
        read_cross["result"]["isError"], true,
        "seed={seed:#x}: cross-root read must fail"
    );
    let cross_txt = read_cross["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        !cross_txt.contains("BOB_ONLY_CANARY_9911"),
        "seed={seed:#x}: cross-root error leaked secret content"
    );

    // Bob2 cannot inspect Alice2's recovery task.
    let (_, b_rec, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_b_scoped),
        &[],
        "tools/call",
        json!({"name": "Exec", "arguments": {"code": format!("await tools.recover({{ id: {:?} }});", task_id)}}),
    )
    .await;
    assert_eq!(
        b_rec["result"]["isError"], true,
        "seed={seed:#x}: cross-principal Recover must fail: {b_rec}"
    );

    // 3. Revocation & rotation take effect immediately via CachedStore.
    let mut store = Store::load(&f.auth_file).expect("reload store");
    let (rot_id, tok_rot) = store
        .issue("alice2", "Alice2-rot", vec!["write".into()], Some(600))
        .expect("issue rotated");
    store.credentials.get_mut(&id_a).expect("old cred").revoked = true;
    store.save(&f.auth_file).expect("save revoked");

    let (status_old, _, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_a_scoped),
        &[],
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(
        status_old,
        StatusCode::UNAUTHORIZED,
        "seed={seed:#x}: revoked token must return 401"
    );

    let (status_rot, rot_task, _) = send_rpc_with_headers(
        &f.app,
        "/mcp",
        Some(&tok_rot),
        &[],
        "tools/call",
        json!({"name": "Exec", "arguments": {"code": format!("const r = await tools.recover({{ id: {:?} }}); text(r.source_task_id);", task_id)}}),
    )
    .await;
    assert_eq!(
        status_rot,
        StatusCode::OK,
        "seed={seed:#x}: rotated token ok"
    );
    assert_eq!(
        rot_task["result"]["isError"], false,
        "seed={seed:#x}: rotated credential should still see same principal's task: {rot_task}"
    );

    // Expire rotated credential -> 401.
    store
        .credentials
        .get_mut(&rot_id)
        .expect("rot cred")
        .expires_at = Some(crate::auth::now());
    store.save(&f.auth_file).expect("save expired");
    let (status_exp, _, _) =
        send_rpc_with_headers(&f.app, "/mcp", Some(&tok_rot), &[], "tools/list", json!({})).await;
    assert_eq!(
        status_exp,
        StatusCode::UNAUTHORIZED,
        "seed={seed:#x}: expired token must return 401"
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
