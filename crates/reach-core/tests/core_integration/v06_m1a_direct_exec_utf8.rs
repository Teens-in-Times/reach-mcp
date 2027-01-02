//! `v0.6.0` M1a (`feat/v06-m1a-direct-exec-utf8`) Pillar 1 integration tests:
//! 1. `direct_exec_fast_path_and_anti_cwd_hijack`
//! 2. `python_isolated_mode_and_conpty_utf8_immunity`
//! 3. `terminal_stream_folds_progress_but_preserves_every_warning_and_error`

use crate::common::hand::{HandFixture, PrincipalSpec};
#[cfg(windows)]
use reach_core::types::Number;
use reach_core::types::{ProcOpenArgs, ProcReadArgs};
#[cfg(windows)]
use serde_json::{Value, json};

#[cfg(windows)]
async fn run_shell_json(fix: &HandFixture, args: Value) -> Value {
    let p = PrincipalSpec::alice().build(fix.workspace.path());
    let reply = fix
        .hand
        .execute_for(&p, "Shell", args)
        .await
        .expect("execute Shell");
    serde_json::to_value(&reply).expect("serialize Shell Reply")
}

#[cfg(windows)]
#[tokio::test]
async fn direct_exec_fast_path_and_anti_cwd_hijack() {
    let fix = HandFixture::new();
    let ws = fix.workspace.path();

    // Plant a real runnable Windows executable (`whoami.exe`) masquerading as `cwd\git.exe`.
    // If bare `"git --version"` or `"git status"` ever resolved `cwd`, it would execute `whoami.exe`!
    let sys_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let whoami = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join("whoami.exe");
    assert!(whoami.is_file(), "expected System32\\whoami.exe to exist");
    let fake_cwd_git = ws.join("git.exe");
    std::fs::copy(&whoami, &fake_cwd_git).expect("plant fake cwd/git.exe");

    // 1. `"git --version"` hits direct-exec fast path and NEVER runs `cwd\git.exe`.
    let r_git = run_shell_json(&fix, json!({ "command": "git --version" })).await;
    assert_eq!(r_git["exit_code"], json!(0), "git reply: {r_git}");
    let git_out = r_git["stdout"].as_str().unwrap_or("");
    assert!(
        git_out.to_ascii_lowercase().contains("git version"),
        "expected real git --version output (not cwd/git.exe), got: {git_out:?}"
    );

    // `"git status"` inside a non-git temp dir runs real `git.exe` (exiting 128 "not a git repository")
    // rather than `cwd\git.exe` (`whoami.exe` would exit 0 and print `domain\user`).
    let r_status = run_shell_json(&fix, json!({ "command": "git status" })).await;
    assert_ne!(
        r_status["exit_code"],
        json!(0),
        "cwd/git.exe hijack! reply={r_status}"
    );
    assert!(
        r_status["stderr"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("not a git repository"),
        "expected real git stderr, got: {r_status}"
    );

    // 2. `"python -c \"print(1)\""` & parent-PID proof: direct-exec spawns `python.exe` directly
    // under the current test runner process (`ppid == std::process::id()`), zero `pwsh.exe` wrapper!
    let r_py1 = run_shell_json(&fix, json!({ "command": "python -c \"print(1)\"" })).await;
    assert_eq!(r_py1["exit_code"], json!(0), "reply: {r_py1}");
    assert_eq!(r_py1["stdout"].as_str().unwrap_or("").trim(), "1");

    let my_pid = std::process::id();
    let r_direct_ppid = run_shell_json(
        &fix,
        json!({ "command": "python -c \"import os; print(os.getppid())\"" }),
    )
    .await;
    assert_eq!(
        r_direct_ppid["exit_code"],
        json!(0),
        "reply: {r_direct_ppid}"
    );
    let direct_ppid: u32 = r_direct_ppid["stdout"]
        .as_str()
        .unwrap_or("")
        .trim()
        .parse()
        .expect("parse direct python ppid");
    assert_eq!(
        direct_ppid, my_pid,
        "direct-exec python parent PID should be the Reach host process itself"
    );

    // 3. Single quote immediately falls back to Shell (`ppid != my_pid`).
    let r_sq = run_shell_json(
        &fix,
        json!({ "command": "python -c 'import os; print(os.getppid())'" }),
    )
    .await;
    assert_eq!(r_sq["exit_code"], json!(0), "reply: {r_sq}");
    let sq_ppid: u32 = r_sq["stdout"]
        .as_str()
        .unwrap_or("")
        .trim()
        .parse()
        .expect("parse shell python ppid");
    assert_ne!(
        sq_ppid, my_pid,
        "single-quoted command must fall back to PowerShell"
    );

    // 4. `REACH_NO_DIRECT_EXEC=1` emergency switch forces fallback to Shell.
    let r_disabled = run_shell_json(
        &fix,
        json!({
            "command": "python -c \"import os; print(os.getppid())\"",
            "env": { "REACH_NO_DIRECT_EXEC": "1" }
        }),
    )
    .await;
    assert_eq!(r_disabled["exit_code"], json!(0));
    let disabled_ppid: u32 = r_disabled["stdout"]
        .as_str()
        .unwrap_or("")
        .trim()
        .parse()
        .expect("parse disabled ppid");
    assert_ne!(
        disabled_ppid, my_pid,
        "REACH_NO_DIRECT_EXEC=1 must bypass direct-exec"
    );

    // 5. Pipe `|`, `$env:FOO`, and PowerShell Cmdlet `Get-Item` fall back to Shell cleanly.
    let r_pipe = run_shell_json(
        &fix,
        json!({
            "command": "Write-Output $env:REACH_TEST_VAR | ForEach-Object { \"val=$_\" }",
            "env": { "REACH_TEST_VAR": "ok_shell" }
        }),
    )
    .await;
    assert_eq!(r_pipe["exit_code"], json!(0), "reply: {r_pipe}");
    assert_eq!(
        r_pipe["stdout"].as_str().unwrap_or("").trim(),
        "val=ok_shell"
    );

    let r_cmdlet = run_shell_json(&fix, json!({ "command": "Get-Item git.exe" })).await;
    assert_eq!(r_cmdlet["exit_code"], json!(0), "reply: {r_cmdlet}");
    assert!(
        r_cmdlet["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("git.exe")
    );

    // 6. Invalid/0-byte `.exe` failing `CreateProcessW` (`ERROR_BAD_EXE_FORMAT`) falls back to
    // Shell cleanly and returns a standard non-zero `ShellReply` rather than an RPC error.
    let bad_exe = ws.join("corrupt_stub.exe");
    std::fs::write(&bad_exe, b"NOT_A_VALID_PE").expect("write corrupt_stub.exe");
    let r_bad_exe = run_shell_json(&fix, json!({ "command": "./corrupt_stub.exe --help" })).await;
    assert_ne!(
        r_bad_exe["exit_code"],
        json!(0),
        "expected non-zero ShellReply fallback on invalid PE: {r_bad_exe}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn python_isolated_mode_and_conpty_utf8_immunity() {
    let fix = HandFixture::new();
    let p = PrincipalSpec::alice().build(fix.workspace.path());
    let sample_unicode = "\u{2192}\u{4e2d}\u{6587}";

    // 1. `ShellArgs.argv` with `python -I` auto-injects `-X utf8` (0 `UnicodeEncodeError`).
    let r_argv_iso = run_shell_json(
        &fix,
        json!({
            "argv": ["python", "-I", "-c", format!("print('{sample_unicode}')")]
        }),
    )
    .await;
    assert_eq!(r_argv_iso["exit_code"], json!(0), "reply: {r_argv_iso}");
    assert_eq!(
        r_argv_iso["stdout"].as_str().unwrap_or("").trim(),
        sample_unicode
    );

    // 2. String direct-exec `python -I` also auto-injects `-X utf8`.
    let script_path = fix.workspace.path().join("iso_utf8.py");
    std::fs::write(
        &script_path,
        format!("import sys\nprint(sys.flags.utf8_mode)\nprint('{sample_unicode}')\n"),
    )
    .expect("write iso_utf8.py");
    let r_direct_iso = run_shell_json(&fix, json!({ "command": "python -I iso_utf8.py" })).await;
    assert_eq!(r_direct_iso["exit_code"], json!(0), "reply: {r_direct_iso}");
    let lines: Vec<&str> = r_direct_iso["stdout"]
        .as_str()
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    assert_eq!(lines, vec!["1", sample_unicode]);

    // 3. Explicit `-X utf8=0` strictly respected (never overridden by auto-injection).
    let r_explicit_off = run_shell_json(
        &fix,
        json!({
            "argv": ["python", "-I", "-X", "utf8=0", "-c", "import sys; print(sys.flags.utf8_mode)"]
        }),
    )
    .await;
    assert_eq!(r_explicit_off["exit_code"], json!(0));
    assert_eq!(r_explicit_off["stdout"].as_str().unwrap_or("").trim(), "0");

    // 4. `proc_open({ pty: true })` ConPTY weak-default `PYTHONUTF8=1` & `python -I` immunity.
    if reach_core::terminal::backend().available {
        for argv in [
            vec![
                "python".to_owned(),
                "-c".to_owned(),
                format!("print('{sample_unicode}')"),
            ],
            vec![
                "python".to_owned(),
                "-I".to_owned(),
                "-c".to_owned(),
                format!("print('{sample_unicode}')"),
            ],
        ] {
            let rec = fix
                .hand
                .terminals
                .create(
                    &p.id,
                    fix.workspace.path(),
                    ProcOpenArgs {
                        pty: true,
                        argv: Some(argv.clone()),
                        ..Default::default()
                    },
                )
                .expect("spawn ConPTY python");
            let proc_id = rec.proc_id();
            let rr = fix
                .hand
                .terminals
                .read(
                    &p.id,
                    ProcReadArgs {
                        id: proc_id.clone(),
                        wait_for: Some("@exit".into()),
                        wait_ms: Number::new(10_000),
                        scrollback: Number::new(50),
                        ..Default::default()
                    },
                )
                .await
                .expect("read ConPTY python");
            assert_eq!(
                rr.exit_code,
                Some(0),
                "ConPTY python failed for {argv:?}: {rr:?}"
            );
            let screen = rr.screen.expect("ConPTY screen");
            let all_text = screen
                .scrollback
                .iter()
                .chain(screen.lines.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                all_text.contains(sample_unicode),
                "expected {sample_unicode:?} in ConPTY output for {argv:?}, got:\n{all_text}"
            );
        }
    }

    // 5. 1-turn GBK `UnicodeEncodeError` hint when legacy console encoding fails.
    let r_gbk_hint = run_shell_json(
        &fix,
        json!({
            "argv": [
                "python",
                "-c",
                r#"import sys; sys.stderr.write("UnicodeEncodeError: 'gbk' codec can't encode character '\\u2192'\n"); sys.exit(1)"#
            ]
        }),
    )
    .await;
    assert_eq!(r_gbk_hint["exit_code"], json!(1));
    assert_eq!(
        r_gbk_hint["hint"].as_str(),
        Some(
            "Python hit legacy Windows console encoding (note: 'python -I' / '-E' ignores PYTHONUTF8=1; pass '-X utf8' or open files with encoding='utf-8')."
        )
    );
}

#[tokio::test]
async fn terminal_stream_folds_progress_but_preserves_every_warning_and_error() {
    let fix = HandFixture::new();
    let p = PrincipalSpec::alice().build(fix.workspace.path());

    let emitter_py = fix.workspace.path().join("emit_frames.py");
    std::fs::write(
        &emitter_py,
        concat!(
            "import sys, time\n",
            "time.sleep(0.25)\n",
            "for i in range(1, 101):\n",
            "    sys.stdout.write(f'Saved: frame_{i:05d}.png\\n')\n",
            "sys.stdout.write('WARNING Topology differs\\n')\n",
            "sys.stdout.write('Traceback (most recent call last):\\n')\n",
            "sys.stdout.write('  File \"render.py\", line 42, in step\\n')\n",
            "sys.stdout.write('RuntimeError: non-manifold edge\\n')\n",
            "for i in range(101, 201):\n",
            "    sys.stdout.write(f'Saved: frame_{i:05d}.png\\n')\n",
            "sys.stdout.flush()\n",
        ),
    )
    .expect("write emit_frames.py");

    let py_bin = if cfg!(windows) { "python" } else { "python3" };
    let rec = fix
        .hand
        .terminals
        .create(
            &p.id,
            fix.workspace.path(),
            ProcOpenArgs {
                pty: false,
                argv: Some(vec![
                    py_bin.into(),
                    emitter_py.to_string_lossy().into_owned(),
                ]),
                ..Default::default()
            },
        )
        .expect("spawn emit_frames.py");
    let proc_id = rec.proc_id();

    // Wait for exit via `wait_proc_cancellable_with_match` (exercises the outer `Wait` path).
    let folded_rr = fix
        .hand
        .terminals
        .wait_proc_cancellable_with_match(
            &p.id,
            &proc_id,
            Some(10_000),
            None,
            Some("@exit".into()),
            None,
        )
        .await
        .expect("wait for emit_frames.py");
    assert_eq!(folded_rr.exit_code, Some(0));
    let folded_stream = folded_rr.stream.as_ref().expect("folded stream");
    let folded_text = folded_stream.text.as_deref().expect("folded text");

    // Full raw replay with `compact: false` must return all 204 lines unfolded.
    let raw_rr = fix
        .hand
        .terminals
        .read(
            &p.id,
            ProcReadArgs {
                id: proc_id.clone(),
                cursor: Some(0),
                compact: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("read raw unfolded");
    let raw_text = raw_rr
        .stream
        .as_ref()
        .and_then(|s| s.text.as_deref())
        .expect("raw text");
    assert_eq!(raw_text.lines().count(), 204);

    // Folding ratio must exceed 85% while keeping warning + 3-line traceback 100% verbatim.
    let reduction = 1.0 - (folded_text.len() as f64 / raw_text.len() as f64);
    assert!(
        reduction > 0.85,
        "expected >85% stream folding reduction, got {:.1}%:\n{folded_text}",
        reduction * 100.0
    );
    for verbatim in [
        "WARNING Topology differs",
        "Traceback (most recent call last):",
        "  File \"render.py\", line 42, in step",
        "RuntimeError: non-manifold edge",
        "  [... 96 similar progress lines folded ...]",
    ] {
        assert!(
            folded_text.contains(verbatim),
            "missing verbatim line {verbatim:?} in:\n{folded_text}"
        );
    }

    // Subsequent default `Wait` must NOT replay any tail bytes (cursor advanced to raw end).
    let follow_rr = fix
        .hand
        .terminals
        .wait_proc_cancellable(&p.id, &proc_id, Some(0), None, None)
        .await
        .expect("follow-up wait");
    assert_eq!(
        follow_rr
            .stream
            .as_ref()
            .and_then(|s| s.text.as_deref())
            .unwrap_or(""),
        ""
    );
}
