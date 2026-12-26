//! Deterministic chaos and fuzz tests for Code Mode JS expression wrapping
//! and the V8 sandbox runtime.

use super::prng_tests::Rng;
use crate::code_mode::common::{
    contains_reserved_serde_key, wrap_cell_expression_fn, wrap_cell_statement_fn,
};

const EXPR_PREFIX: &str = "(async () => {\n\"use strict\";\nreturn (\n";
const EXPR_SUFFIX: &str = "\n);\n})";
const STMT_PREFIX: &str = "(async () => {\n\"use strict\";\n";
const STMT_SUFFIX: &str = "\n})";

fn assert_wrapped_expr_invariants(src: &str, wrapped: &str, seed: u64, iter: usize) {
    assert!(
        wrapped.starts_with(EXPR_PREFIX),
        "[seed=0x{seed:x}, iter={iter}] missing expression prefix for {src:?}: {wrapped:?}"
    );
    assert!(
        wrapped.ends_with(EXPR_SUFFIX),
        "[seed=0x{seed:x}, iter={iter}] missing expression suffix for {src:?}: {wrapped:?}"
    );
    let inner = &wrapped[EXPR_PREFIX.len()..wrapped.len() - EXPR_SUFFIX.len()];
    assert!(
        !inner.is_empty(),
        "[seed=0x{seed:x}, iter={iter}] wrapped expression body is empty for {src:?}"
    );
    assert_eq!(
        inner,
        inner.trim(),
        "[seed=0x{seed:x}, iter={iter}] wrapped expression body is not trimmed for {src:?}"
    );
    // Statement wrapper must always preserve the exact source verbatim.
    let stmt = wrap_cell_statement_fn(src);
    assert!(
        stmt.starts_with(STMT_PREFIX) && stmt.ends_with(STMT_SUFFIX),
        "[seed=0x{seed:x}, iter={iter}] statement wrapper structure broken for {src:?}"
    );
    let stmt_inner = &stmt[STMT_PREFIX.len()..stmt.len() - STMT_SUFFIX.len()];
    assert_eq!(
        stmt_inner, src,
        "[seed=0x{seed:x}, iter={iter}] statement wrapper altered source"
    );
}

#[test]
fn fuzz_wrap_cell_expression_and_statement_invariants() {
    let seed = 0xc0de_f00d_0000_0001_u64;
    let mut rng = Rng::new(seed);

    const TOKENS: &[&str] = &[
        "1",
        "42",
        "true",
        "null",
        "foo",
        "bar_baz",
        "変数",
        "λx",
        "🚀",
        "tools.read(\"a.rs\")",
        "await tools.info()",
        "`tpl ${1 + 2};`",
        "`nested ${`inner ${3}`}`",
        "`unclosed ${x",
        "/abc\\/def/gimsu",
        "/[a-z]+/g",
        "\"str // not comment;\"",
        "'single /* not block */'",
        "\"unterminated",
        "'unterminated",
        "// line comment\n",
        "// unicode sep\u{2028}",
        "// para sep\u{2029}",
        "/* block */",
        "/* nested /* comment */",
        "/* unclosed",
        ";",
        ";;",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "+",
        "=>",
        "\\",
        " ",
        "\t",
        "\r\n",
        "\n",
    ];

    // 1. Deterministic fuzz corpus of 600 composed JS fragments
    for iter in 0..600 {
        let count = rng.gen_range(0, 14);
        let mut src = String::with_capacity(count * 12);
        for _ in 0..count {
            src.push_str(rng.choose(TOKENS));
        }

        if let Some(wrapped) = wrap_cell_expression_fn(&src) {
            assert_wrapped_expr_invariants(&src, &wrapped, seed, iter);
        } else {
            let stmt = wrap_cell_statement_fn(&src);
            assert!(
                stmt.starts_with(STMT_PREFIX) && stmt.ends_with(STMT_SUFFIX),
                "[seed=0x{seed:x}, iter={iter}] statement wrapper failed for {src:?}"
            );
        }
    }

    // 2. Arbitrary UTF-8 fuzz strings (no panics, valid wrapper invariants)
    for iter in 0..200 {
        let src = rng.utf8_text(0, 64);
        if let Some(wrapped) = wrap_cell_expression_fn(&src) {
            assert_wrapped_expr_invariants(&src, &wrapped, seed, 1000 + iter);
        }
    }

    // 3. Explicit edge cases: empty, whitespace, comments, unclosed templates, statement keywords
    let must_be_none = [
        "",
        "   ",
        "\t\r\n  ",
        "// only comment",
        "/* only block */",
        "/* unclosed block",
        "`unclosed template",
        "const x = 1;",
        "let y = 2;",
        "var z = 3;",
        "function f() {}",
        "async /* comment */ function g() {}",
        "class C {}",
        "import x from 'y';",
        "export const e = 1;",
        "if (true) { 1 }",
        "for (;;) { break; }",
        "while (false) {}",
        "do {} while (false);",
        "switch (x) {}",
        "try {} catch {}",
        "throw new Error('x');",
        "return 1;",
        "break;",
        "continue;",
        "debugger;",
        "with ({}) {}",
        "  // lead\n/* mid */ ;  ",
    ];
    for (iter, &src) in must_be_none.iter().enumerate() {
        assert!(
            wrap_cell_expression_fn(src).is_none(),
            "[seed=0x{seed:x}, iter={iter}] expected None for {src:?}"
        );
    }

    // 4. Explicit trailing semicolon & nested template cases
    let must_wrap = [
        ("({ a: 1, b: 2 }); // obj", "({ a: 1, b: 2 })"),
        ("`a ${`b ${1};`}`; /* tail */", "`a ${`b ${1};`}`"),
        ("/foo\\/bar/g;", "/foo\\/bar/g"),
        ("変数 + 1;", "変数 + 1"),
        ("async () => 42;", "async () => 42"),
        ("1 + 2;;", "1 + 2;"),
    ];
    for (iter, &(src, expected_inner)) in must_wrap.iter().enumerate() {
        let wrapped = wrap_cell_expression_fn(src)
            .unwrap_or_else(|| panic!("[seed=0x{seed:x}, iter={iter}] expected Some for {src:?}"));
        assert_wrapped_expr_invariants(src, &wrapped, seed, 2000 + iter);
        let inner = &wrapped[EXPR_PREFIX.len()..wrapped.len() - EXPR_SUFFIX.len()];
        assert_eq!(
            inner, expected_inner,
            "[seed=0x{seed:x}, iter={iter}] unexpected inner expr for {src:?}"
        );
    }
}

#[test]
fn fuzz_contains_reserved_serde_key_no_panic() {
    let seed = 0x5e2d_e000_0000_0002_u64;
    let mut rng = Rng::new(seed);
    const FRAGS: &[&str] = &[
        "{",
        "}",
        "\"",
        "\\",
        ":",
        ",",
        " ",
        "\t",
        "\n",
        "$serde_json::private::RawValue",
        "$serde_json::private::Number",
        r"\u0024serde_json::private::RawValue",
        r"\u0024",
        "normal",
        "日本語",
    ];
    for iter in 0..400 {
        let n = rng.gen_range(0, 12);
        let mut s = String::new();
        for _ in 0..n {
            s.push_str(rng.choose(FRAGS));
        }
        // Must never panic on malformed JSON, trailing escapes, or arbitrary UTF-8.
        let _ = contains_reserved_serde_key(&s);
        let raw = format!(r#"{{"{}":{}}}"#, s.replace('"', "\\\""), iter);
        let _ = contains_reserved_serde_key(&raw);
    }
    assert!(contains_reserved_serde_key(
        r#"{"\u0024serde_json::private::RawValue":1}"#
    ));
    assert!(!contains_reserved_serde_key(
        r#"{"safe":"$serde_json::private::RawValue"}"#
    ));
}

mod v8_chaos {
    use super::super::prng_tests::Rng;
    use crate::code_mode::{CellStatus, ExecArgs};
    use crate::{Config, ShellKind, auth::PathMode, auth::Principal, auth::Store, engine::Hand};
    use std::sync::Arc;

    struct V8TestEnv {
        _dir: tempfile::TempDir,
        hand: Hand,
        auth_file: std::path::PathBuf,
    }

    impl V8TestEnv {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let auth_file = dir.path().join("auth.json");
            Store::default().save(&auth_file).expect("save store");
            let cfg = Config {
                listen: "127.0.0.1:42391".parse().expect("addr"),
                default_cwd: dir.path().to_path_buf(),
                shell: ShellKind::Auto,
                mode: Default::default(),
                tool_surface: Default::default(),
                host_label: None,
                allowed_hosts: vec![],
                protected_paths: vec![],
                admin_listen: None,
                advanced: crate::config::AdvancedConfig {
                    requests_per_minute: 240,
                    durability: Default::default(),
                    protect_sensitive_paths: true,
                    ..crate::config::AdvancedConfig::default()
                },
                home_dir: (dir.path().join("state")).clone(),
                config_file: Default::default(),
                auth_file: auth_file.clone(),
                state_dir: dir.path().join("state"),
                tickets_file: (dir.path().join("state")).join("login-tickets.json"),
            };
            let hand = Hand::open(cfg).expect("open hand");
            Self {
                _dir: dir,
                hand,
                auth_file,
            }
        }

        fn issue(&self, id: &str, scopes: &[&str]) -> Principal {
            let mut store = Store::load(&self.auth_file).expect("load store");
            let (cred_id, _) = store
                .issue(
                    id,
                    id,
                    scopes.iter().map(|s| (*s).into()).collect(),
                    Some(3600),
                )
                .expect("issue cred");
            store.credentials.get_mut(&cred_id).expect("cred").path_mode = Some(PathMode::All);
            store.save(&self.auth_file).expect("save store");
            Principal {
                credential_id: cred_id,
                id: id.into(),
                scopes: scopes.iter().map(|s| (*s).into()).collect(),
                path_mode: PathMode::All,
                roots: vec![],
                denied_paths: vec![],
                prompt_mode: None,
                request_prompt_mode: None,
                tool_surface: None,
                request_tool_surface: None,
                max_output_tokens: None,
                request_max_output_tokens: None,
                client_default_max_output_tokens: None,
                default_cwd: None,
                request_default_cwd: None,
            }
        }

        async fn run(
            &self,
            p: &Principal,
            read_only: bool,
            code: impl Into<String>,
        ) -> crate::code_mode::CellOutput {
            self.hand
                .code_mode
                .execute(
                    Arc::new(self.hand.clone()),
                    p.clone(),
                    read_only,
                    ExecArgs {
                        code: code.into(),
                        yield_ms: Some(3000),
                        max_output_tokens: None,
                        ..Default::default()
                    },
                )
                .await
                .expect("execute cell")
        }
    }

    #[tokio::test]
    async fn v8_prototype_pollution_circular_oversized_and_isolation() {
        let seed = 0x91c4_1500_0000_0003_u64;
        let mut rng = Rng::new(seed);
        let env = V8TestEnv::new();
        let ro_principal = env.issue("v8-ro", &["read"]);
        let rw_principal = env.issue("v8-rw", &["read", "write", "exec"]);

        // 1. Aggressive prototype pollution in cell 1 must NOT affect cell 2 or break guards.
        let polluted = env
            .run(
                &ro_principal,
                true,
                r#"
                    Object.prototype.pwn = "LEAKED";
                    Object.prototype.shell = () => "FAKE_SHELL";
                    Array.prototype.push = () => -1;
                    Function.prototype.call = () => "FAKE_CALL";
                    Map.prototype.get = () => "FAKE_MAP";
                    Set.prototype.has = () => false;
                    globalThis.secretFromCell1 = "SHOULD_NOT_LEAK";

                    let blocked = false;
                    try { tools.shell; } catch (e) { blocked = e.name === "TypeError"; }
                    const b64 = btoa("hello");
                    const dec = atob(b64);
                    text(JSON.stringify({ blocked, dec }));
                "#,
            )
            .await;
        assert_eq!(
            polluted.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=0] polluted cell failed: {polluted:?}"
        );
        let p_txt = polluted.render().0;
        assert!(
            p_txt.contains(r#""blocked":true"#) && p_txt.contains(r#""dec":"hello""#),
            "[seed=0x{seed:x}, iter=0] guard or b64 broken under prototype pollution: {p_txt}"
        );

        // 2. Verify complete state & prototype isolation in fresh cell 2.
        let clean = env
            .run(
                &ro_principal,
                true,
                r#"
                    text(JSON.stringify({
                        hasPwn: ({}).pwn !== undefined,
                        hasSecret: typeof globalThis.secretFromCell1 !== "undefined",
                        pushWorks: [1].push(2) === 2,
                    }));
                "#,
            )
            .await;
        assert_eq!(
            clean.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=1] clean cell failed: {clean:?}"
        );
        let c_txt = clean.render().0;
        assert!(
            c_txt.contains(r#""hasPwn":false"#)
                && c_txt.contains(r#""hasSecret":false"#)
                && c_txt.contains(r#""pushWorks":true"#),
            "[seed=0x{seed:x}, iter=1] state leaked across V8 cells: {c_txt}"
        );

        // 3. Circular object output and storage handling.
        let circ = env
            .run(
                &ro_principal,
                true,
                r#"
                    const a = { name: "cycle" };
                    a.self = a;
                    text(a);
                    let storeErr = false;
                    try { store("cyc", a); } catch (e) { storeErr = true; }
                    text("storeErr=" + storeErr);
                "#,
            )
            .await;
        assert_eq!(
            circ.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=2] circular cell failed: {circ:?}"
        );
        assert!(
            circ.render().0.contains("storeErr=true"),
            "[seed=0x{seed:x}, iter=2] circular store should fail cleanly: {circ:?}"
        );

        // 4. Huge nested JSON output should be truncated/handled without panicking.
        let big = env
            .run(
                &ro_principal,
                true,
                r#"
                    let node = { leaf: "x".repeat(64) };
                    for (let i = 0; i < 64; i++) {
                        node = { depth: i, child: node };
                    }
                    text(node);
                    text("big=" + "y".repeat(300_000));
                "#,
            )
            .await;
        assert_eq!(
            big.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=3] huge nested JSON cell failed: {big:?}"
        );
        let big_txt = big.render().0;
        assert!(
            !big_txt.is_empty()
                && big_txt.len() <= crate::code_mode::common::MAX_CELL_TEXT_BYTES + 4096,
            "[seed=0x{seed:x}, iter=3] huge nested JSON output violated bounds (len={})",
            big_txt.len()
        );

        // 5. Explore (read_only=true) vs Exec (read_only=false) scope enforcement.
        let ro_check = env
            .run(
                &rw_principal,
                true,
                r#"
                    let writeBlocked = false;
                    let shellBlocked = false;
                    try { tools.write; } catch (e) { writeBlocked = e.name === "TypeError"; }
                    try { tools.shell; } catch (e) { shellBlocked = e.name === "TypeError"; }
                    text(JSON.stringify({ writeBlocked, shellBlocked }));
                "#,
            )
            .await;
        assert_eq!(
            ro_check.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=4] ro scope check failed: {ro_check:?}"
        );
        let ro_txt = ro_check.render().0;
        assert!(
            ro_txt.contains(r#""writeBlocked":true"#) && ro_txt.contains(r#""shellBlocked":true"#),
            "[seed=0x{seed:x}, iter=4] read_only=true must block write/shell even for rw principal: {ro_txt}"
        );

        let rw_check = env
            .run(
                &rw_principal,
                false,
                r#"
                    text(JSON.stringify({
                        hasWrite: typeof tools.write === "function",
                        hasShell: typeof tools.sh === "function",
                    }));
                "#,
            )
            .await;
        assert_eq!(
            rw_check.status,
            CellStatus::Completed,
            "[seed=0x{seed:x}, iter=5] rw scope check failed: {rw_check:?}"
        );
        let rw_txt = rw_check.render().0;
        assert!(
            rw_txt.contains(r#""hasWrite":true"#) && rw_txt.contains(r#""hasShell":true"#),
            "[seed=0x{seed:x}, iter=5] read_only=false must expose write/shell for rw principal: {rw_txt}"
        );

        // 6. Randomized invalid `tools.*` shapes and property accesses never panic the runtime.
        let bad_props = [
            "tools.nonexistent_tool",
            "tools.write_file",
            "tools.write({ path: 'nope.txt', content: 'x' })",
            "tools.shell({ command: 'echo hi' })",
            "tools.read(12345)",
            "tools.glob(null)",
            "tools.read({ path: () => {} })",
        ];
        for iter in 0..8 {
            let expr = *rng.choose(&bad_props);
            let script = format!(
                "try {{ await {expr}; text(\"CALLED\"); }} catch (e) {{ text(\"ERR:\" + e.name); }}"
            );
            let out = env.run(&ro_principal, true, script).await;
            assert!(
                matches!(out.status, CellStatus::Completed | CellStatus::Failed),
                "[seed=0x{seed:x}, iter={iter}] unexpected status for `{expr}`: {out:?}"
            );
            let rendered = out.render().0;
            assert!(
                !rendered.contains("CALLED"),
                "[seed=0x{seed:x}, iter={iter}] invalid tool expression `{expr}` unexpectedly succeeded: {rendered}"
            );
        }

        env.hand.code_mode.shutdown();
    }
}

#[test]
fn wrap_cell_rejects_unclosed_template_interpolation() {
    let seed = 0xc0de_f00d_0000_0001u64;
    for (iter, src) in ["`tpl ${a + b", "`outer ${`inner ${1}", "`a ${ { x: 1 }"]
        .iter()
        .enumerate()
    {
        assert!(
            wrap_cell_expression_fn(src).is_none(),
            "[seed=0x{seed:x}, iter={iter}] expected None for unclosed template interpolation {src:?}"
        );
    }
}
