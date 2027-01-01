use super::*;
use crate::{Config, auth::Principal, policy::BasePolicy};

fn test_policy(dir: &Path) -> Policy {
    let cfg = Config {
        listen: "127.0.0.1:42373".parse().unwrap(),
        default_cwd: dir.to_path_buf(),
        shell: crate::ShellKind::Auto,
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
        home_dir: (dir.join("state")).clone(),
        config_file: Default::default(),
        auth_file: dir.join("auth.json"),
        state_dir: dir.join("state"),
        tickets_file: (dir.join("state")).join("login-tickets.json"),
    };
    let base = BasePolicy::new(&cfg).unwrap();
    let mut p = Principal::full("t");
    p.path_mode = crate::auth::PathMode::Allow;
    p.roots = vec![dir.to_path_buf()];
    Policy::with_base(&base, &cfg, &p).unwrap()
}

#[test]
fn extracts_rust_python_msvc_error_snippets_and_blocks_outside_root() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/main.rs"),
        "fn a() {}\nfn b() {\n    let x = 1;\n    let y = oops;\n    let z = 3;\n}\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("app.py"), "x = 1\ny = boom()\nz = 3\n").unwrap();
    let secret = outside.path().join("secret.rs");
    std::fs::write(&secret, "const SECRET: &str = \"nope\";\n").unwrap();

    let policy = test_policy(dir.path());

    let stderr = format!(
        "error[E0425]: cannot find value\n --> \"src/main.rs:4:13\"\nFile \"app.py\", line 2\n{}:1:1\n",
        secret.display()
    );
    let snippets = extract_error_context(dir.path(), &policy, "", &stderr, None, None);
    assert_eq!(snippets.len(), 2, "{snippets:?}");
    assert!(snippets[0].snippet.contains(">    4 |     let y = oops;"));
    assert_eq!(snippets[0].sha256.len(), 16);
    assert!(snippets[1].snippet.contains(">    2 | y = boom()"));
}

#[test]
fn conflict_diff_is_scoped_by_owner_path_and_valid_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let file_a = dir.path().join("a.txt");
    let file_b = dir.path().join("b.txt");
    let old = b"line1\nline2\nline3\n";
    std::fs::write(&file_a, old).unwrap();
    std::fs::write(&file_b, b"other\n").unwrap();

    let cache = files::SnapshotCache::default();
    let old_hash = files::hash(old);
    cache.insert("alice", &file_a, &old_hash, old.to_vec());
    let new = b"line1\nline2_changed\nline3\n";

    // Matching owner + path + valid 12-char prefix works.
    let diff = conflict_diff(&cache, "alice", &file_a, &old_hash[..12], new).expect("diff");
    assert!(
        diff.contains("-line2") && diff.contains("+line2_changed"),
        "{diff}"
    );

    // Empty, short, non-hex, wrong owner, or wrong path MUST return None.
    assert!(conflict_diff(&cache, "alice", &file_a, "", new).is_none());
    assert!(conflict_diff(&cache, "alice", &file_a, &old_hash[..6], new).is_none());
    assert!(conflict_diff(&cache, "alice", &file_a, "zzzzzzzzzzzz", new).is_none());
    assert!(conflict_diff(&cache, "bob", &file_a, &old_hash[..12], new).is_none());
    assert!(conflict_diff(&cache, "alice", &file_b, &old_hash[..12], new).is_none());
}

#[test]
fn first_error_snippet_and_conflict_diff_respect_strict_byte_cap() {
    let dir = tempfile::tempdir().unwrap();
    let cjk_line = "中".repeat(200); // 600 UTF-8 bytes per line
    let body = (0..10)
        .map(|_| cjk_line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(dir.path().join("wide.rs"), &body).unwrap();

    let policy = test_policy(dir.path());
    let snippets = extract_error_context(dir.path(), &policy, "", " --> wide.rs:5:1\n", None, None);
    assert_eq!(snippets.len(), 1);
    assert!(
        snippets[0].snippet.len() + 64 <= MAX_TOTAL_BYTES,
        "first snippet exceeded strict cap: {} + 64 > {MAX_TOTAL_BYTES}",
        snippets[0].snippet.len()
    );
    assert!(snippets[0].snippet.ends_with("..."));

    let cache = files::SnapshotCache::default();
    let file = dir.path().join("big.txt");
    let old: String = (0..200).map(|i| format!("old_line_{i:04}\n")).collect();
    let new: String = (0..200).map(|i| format!("new_line_{i:04}\n")).collect();
    std::fs::write(&file, &new).unwrap();
    let old_hash = files::hash(old.as_bytes());
    cache.insert("alice", &file, &old_hash, old.into_bytes());
    let diff = conflict_diff(&cache, "alice", &file, &old_hash[..12], new.as_bytes()).unwrap();
    assert!(
        diff.len() <= MAX_CONFLICT_DIFF_BYTES,
        "conflict_diff exceeded cap: {} > {MAX_CONFLICT_DIFF_BYTES}",
        diff.len()
    );
    assert!(diff.ends_with("[diff truncated]"));
}

#[test]
fn error_context_budget_accounts_for_long_paths_and_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seg = "a".repeat(80);
    let deep = dir.path().join(&seg).join(&seg);
    std::fs::create_dir_all(&deep).expect("mkdir");
    let mut stderr = String::new();
    for i in 0..3 {
        let name = format!("long_file_{i}.rs");
        let file_path = deep.join(&name);
        let body = "let x = 1;\n".repeat(12);
        std::fs::write(&file_path, body).expect("write");
        let _ = writeln!(stderr, " --> {seg}/{seg}/{name}:5:1");
    }
    let policy = test_policy(dir.path());
    let snippets = extract_error_context(dir.path(), &policy, "", &stderr, None, None);
    let accounted: usize = snippets
        .iter()
        .map(|s| s.path.as_os_str().len() + s.sha256.len() + s.snippet.len() + 64)
        .sum();
    assert!(
        accounted <= MAX_TOTAL_BYTES,
        "accounted error_context budget {accounted} > {MAX_TOTAL_BYTES}"
    );
}

#[test]
fn extracts_error_snippets_for_paths_with_spaces_without_swallowing_log_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let spaced_dir = dir.path().join("my dir");
    std::fs::create_dir_all(&spaced_dir).unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        spaced_dir.join("main.rs"),
        "fn a() {}\nfn b() {\n    let bad = 1;\n}\n",
    )
    .unwrap();
    std::fs::write(
        spaced_dir.join("my file.cpp"),
        "int ok = 0;\nint broken = undeclared;\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/plain.rs"),
        "fn f() {\n    panic!();\n}\n",
    )
    .unwrap();

    let policy = test_policy(dir.path());

    let stderr = "error[E0425]: fail\n --> my dir/main.rs:3:5\nmy dir/my file.cpp(2,14): error C2065\nbuild failed at src/plain.rs:2:5\n";
    let snippets = extract_error_context(dir.path(), &policy, "", stderr, None, None);
    assert_eq!(snippets.len(), 3, "{snippets:?}");
    assert!(snippets[0].snippet.contains(">    3 |     let bad = 1;"));
    assert!(
        snippets[1]
            .snippet
            .contains(">    2 | int broken = undeclared;")
    );
    assert!(snippets[2].snippet.contains(">    2 |     panic!();"));

    // Absolute path with spaces after multi-word log prefix also matches cleanly.
    let abs_stderr = format!(
        "build failed at {}:3:5\n",
        spaced_dir.join("main.rs").display()
    );
    let abs_snippets = extract_error_context(dir.path(), &policy, "", &abs_stderr, None, None);
    assert_eq!(abs_snippets.len(), 1, "{abs_snippets:?}");
    assert!(
        abs_snippets[0]
            .snippet
            .contains(">    3 |     let bad = 1;")
    );
}

#[test]
fn extracts_ts_node_file_url_go_panic_and_pytest_snippets() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
    std::fs::create_dir_all(dir.path().join("tests")).unwrap();
    std::fs::create_dir_all(dir.path().join("my dir")).unwrap();

    std::fs::write(
        dir.path().join("src/index.ts"),
        "const a = 1;\nconst b: number = 'oops';\nexport { a, b };\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/app.mjs"),
        "export function run() {\n  throw new Error('boom');\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("my dir/esm.mjs"),
        "const ok = 1;\nthrow new Error('spaced');\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("pkg/server.go"),
        "package pkg\nfunc Serve() {\n\tpanic(\"boom\")\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("tests/test_foo.py"),
        "def test_x():\n    assert 1 == 2\n",
    )
    .unwrap();
    let secret_mjs = outside.path().join("secret.mjs");
    std::fs::write(&secret_mjs, "const SECRET = 1;\n").unwrap();

    let policy = test_policy(dir.path());

    // TypeScript (tsc paren + pretty colon)
    let ts_err = "src/index.ts(2,7): error TS2322: Type 'string' is not assignable to type 'number'.\nsrc/index.ts:2:7 - error TS2322: duplicate\n";
    let ts_snips = extract_error_context(dir.path(), &policy, "", ts_err, None, None);
    assert_eq!(ts_snips.len(), 1, "{ts_snips:?}");
    assert!(
        ts_snips[0]
            .snippet
            .contains(">    2 | const b: number = 'oops';")
    );

    // Node.js stack trace with file:/// URL, percent-encoded space, and outside-root block
    let canon_app = std::fs::canonicalize(dir.path().join("src/app.mjs")).unwrap();
    let canon_spaced = std::fs::canonicalize(dir.path().join("my dir/esm.mjs")).unwrap();
    let canon_secret = std::fs::canonicalize(&secret_mjs).unwrap();
    let to_file_url = |p: &Path| {
        let clean = crate::policy::clean_path(p);
        let s = clean
            .to_string_lossy()
            .replace('\\', "/")
            .replace(' ', "%20");
        if s.starts_with('/') {
            format!("file://{s}")
        } else {
            format!("file:///{s}")
        }
    };
    let node_err = format!(
        "Error: boom\n    at run ({}:2:9)\n    at {}:2:1\n    at {}:1:1\n",
        to_file_url(&canon_app),
        to_file_url(&canon_spaced),
        to_file_url(&canon_secret),
    );
    let node_snips = extract_error_context(dir.path(), &policy, "", &node_err, None, None);
    assert_eq!(node_snips.len(), 2, "{node_snips:?}");
    assert!(
        node_snips[0]
            .snippet
            .contains(">    2 |   throw new Error('boom');")
    );
    assert!(
        node_snips[1]
            .snippet
            .contains(">    2 | throw new Error('spaced');")
    );

    // Go panic (`path/file.go:line +0x1a`) & compiler (`path/file.go:line:col:`)
    let go_err = "panic: boom\n\ngoroutine 1 [running]:\npkg.Serve()\n\tpkg/server.go:3 +0x1a\n";
    let go_snips = extract_error_context(dir.path(), &policy, "", go_err, None, None);
    assert_eq!(go_snips.len(), 1, "{go_snips:?}");
    assert!(go_snips[0].snippet.contains(">    3 | \tpanic(\"boom\")"));

    // pytest
    let pytest_err = "FAILED tests/test_foo.py::test_x\ntests/test_foo.py:2: AssertionError\n";
    let py_snips = extract_error_context(dir.path(), &policy, "", pytest_err, None, None);
    assert_eq!(py_snips.len(), 1, "{py_snips:?}");
    assert!(py_snips[0].snippet.contains(">    2 |     assert 1 == 2"));
}

#[test]
fn diagnose_shell_error_matches_high_confidence_patterns_without_false_positives() {
    // 1. PowerShell 5.1 `&&`
    let h1 = diagnose_shell_error(
        Some(crate::ShellKind::Powershell),
        Some("echo a && echo b"),
        Some(1),
        "The token '&&' is not a valid statement separator in this version.",
    );
    assert_eq!(
        h1.as_deref(),
        Some("PowerShell 5.1 does not support '&&'; use ';' or set shell: \"pwsh\" / \"bash\".")
    );

    // 2. PowerShell POSIX `VAR=val cmd`
    let h2 = diagnose_shell_error(
        Some(crate::ShellKind::Pwsh),
        Some("FOO=1 cargo test"),
        Some(1),
        "FOO=1 : The term 'FOO=1' is not recognized as the name of a cmdlet, function, script file, or operable program.",
    );
    assert_eq!(
        h2.as_deref(),
        Some(
            "PowerShell does not support POSIX 'VAR=val cmd' syntax; pass env: { ... } or set shell: \"bash\"."
        )
    );

    // 3. PowerShell `<` / `<<`
    let h3 = diagnose_shell_error(
        Some(crate::ShellKind::Powershell),
        Some("cat < in.txt"),
        Some(1),
        "The '<' operator is reserved for future use.",
    );
    assert_eq!(
        h3.as_deref(),
        Some(
            "PowerShell reserves '<'/'<<' redirection; pass stdin: \"...\" or set shell: \"bash\"."
        )
    );

    // 4. Missing POSIX tool (PowerShell, cmd, bash)
    let h4_ps = diagnose_shell_error(
        Some(crate::ShellKind::Powershell),
        Some("rg foo src/"),
        Some(1),
        "rg : The term 'rg' is not recognized as the name of a cmdlet.",
    );
    assert_eq!(
        h4_ps.as_deref(),
        Some(
            "'rg' was not found; consider built-in tools.grep/tools.glob, JS processing, or shell: \"bash\"."
        )
    );

    let h4_bash = diagnose_shell_error(
        Some(crate::ShellKind::Bash),
        Some("jq '.a' data.json"),
        Some(127),
        "bash: line 1: jq: command not found",
    );
    assert_eq!(
        h4_bash.as_deref(),
        Some("'jq' was not found; consider built-in tools.grep/tools.glob or JS processing.")
    );

    // Negative cases: exit 0, None exit, non-POSIX tool, file not found
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("echo a && echo b"),
            Some(0),
            "The token '&&' is not a valid statement separator in this version.",
        )
        .is_none()
    );
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Powershell),
            Some("echo a && echo b"),
            None,
            "The token '&&' is not a valid statement separator in this version.",
        )
        .is_none()
    );
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("cat missing.txt"),
            Some(1),
            "cat: missing.txt: not found",
        )
        .is_none()
    );
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("custom_tool --version"),
            Some(127),
            "bash: custom_tool: command not found",
        )
        .is_none()
    );
}

#[test]
fn diagnose_shell_error_regression_multiline_pipes_and_false_positives() {
    // PowerShell 5.1 `||` separator reports `||` rather than `&&`.
    let h_or = diagnose_shell_error(
        Some(crate::ShellKind::Powershell),
        Some("echo a || echo b"),
        Some(1),
        "The token '||' is not a valid statement separator in this version.",
    );
    assert_eq!(
        h_or.as_deref(),
        Some("PowerShell 5.1 does not support '||'; use ';' or set shell: \"pwsh\" / \"bash\".")
    );

    // Plain log/test lines like `diff: not found` or `sort: not found` must NOT false-positive.
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("cargo test"),
            Some(1),
            "test failed\ndiff: not found\nsort: not found",
        )
        .is_none()
    );

    // Shell-prefixed bare `not found` (e.g. dash/sh) still matches.
    let h_sh = diagnose_shell_error(
        Some(crate::ShellKind::Auto),
        Some("rg foo src/"),
        Some(127),
        "sh: 1: rg: not found",
    );
    assert_eq!(
        h_sh.as_deref(),
        Some(
            "'rg' was not found; consider built-in tools.grep/tools.glob, JS processing, or shell: \"bash\"."
        )
    );

    // Multi-line stderr: unrelated first line must not mask line 2 `bash: jq: command not found`.
    let h_multi = diagnose_shell_error(
        Some(crate::ShellKind::Bash),
        Some("foo && jq '.a' data.json"),
        Some(127),
        "foo: not found\nbash: jq: command not found",
    );
    assert_eq!(
        h_multi.as_deref(),
        Some("'jq' was not found; consider built-in tools.grep/tools.glob or JS processing.")
    );

    // Pipeline `cat a.txt | missing_cmd` must NOT fall back to `cat`.
    assert!(
        diagnose_shell_error(
            Some(crate::ShellKind::Bash),
            Some("cat a.txt | missing_cmd"),
            Some(127),
            "bash: missing_cmd: command not found",
        )
        .is_none()
    );

    // PowerShell `rm -f` parameter ambiguity hints Remove-Item alias.
    let h_rm = diagnose_shell_error(
        Some(crate::ShellKind::Pwsh),
        Some("rm -f temp.log"),
        Some(1),
        "Remove-Item: Parameter cannot be processed because the parameter name 'f' is ambiguous.",
    );
    assert!(
        h_rm.as_deref()
            .is_some_and(|s| s.contains("Remove-Item") && s.contains("tools.delete")),
        "got: {h_rm:?}"
    );

    // Mid-command POSIX assignment `code=$?` on line 2 of pwsh stderr is diagnosed.
    let h_mid_assign = diagnose_shell_error(
        Some(crate::ShellKind::Pwsh),
        Some("node a.js; code=$?; echo $code"),
        Some(1),
        "some warning\ncode=True: The term 'code=True' is not recognized as the name of a cmdlet.",
    );
    assert!(
        h_mid_assign
            .as_deref()
            .is_some_and(|s| s.contains("VAR=val")),
        "got: {h_mid_assign:?}"
    );
}

#[test]
fn format_more_locations_caps_at_200_bytes_on_utf8_boundary() {
    assert_eq!(format_more_locations(&[]), None);
    let simple = vec!["a.rs:42".to_owned(), "b.rs:18".to_owned()];
    assert_eq!(
        format_more_locations(&simple).as_deref(),
        Some("More locations: a.rs:42, b.rs:18")
    );
    let long_utf8 = vec![format!("{}:1", "日".repeat(90))];
    let formatted = format_more_locations(&long_utf8).expect("non-empty");
    assert!(formatted.len() <= MAX_MORE_LOCATIONS_BYTES);
    assert!(formatted.starts_with("More locations: "));
}

#[test]
fn static_location_and_diagnostic_regexes_all_compile() {
    assert_eq!(PATTERNS.len(), PATTERN_SOURCES.len());
    assert_eq!(PATTERNS.len(), 8);
    assert!(ENV_ASSIGN_RE.is_some());
    assert!(PS_TERM_RE.is_some());
    assert!(CMD_NOT_RECOGNIZED_RE.is_some());
    assert!(POSIX_CMD_NOT_FOUND_RE.is_some());
    assert!(POSIX_BARE_NOT_FOUND_RE.is_some());
}
