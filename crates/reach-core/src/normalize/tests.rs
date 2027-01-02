use super::*;
use crate::error::Code;
use crate::operation::Operation;
use serde_json::json;

#[test]
fn read_and_sh_aliases_and_clamps() {
    let op = Operation::decode(
        "Read",
        json!({ "file_path": "  src/lib.rs:10-20  ", "start_line": 5, "max_lines": 9999, "depth": 9 }),
    )
    .unwrap();
    let Operation::Read(a) = op else {
        panic!("expected Read");
    };
    assert_eq!(a.path, "src/lib.rs:10-20");
    assert_eq!(a.offset.unwrap().get(), 5);
    assert_eq!(a.limit.unwrap().get(), 2000);
    assert_eq!(a.depth.unwrap().get(), 4);

    let (sh_op, stats) =
        Operation::decode_with_stats("Sh", json!({ "cmd": "echo hi", "timeout_seconds": 120 }))
            .unwrap();
    let Operation::Shell(s) = sh_op else {
        panic!("expected Sh");
    };
    assert_eq!(s.command.as_deref(), Some("echo hi"));
    assert_eq!(s.timeout_ms.unwrap().get(), 120_000);
    assert_eq!(stats.alias_rewrites, 2);

    let err = Operation::decode("Sh", json!({ "command": "x", "timeout_s": 90000 })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    let err_alias =
        Operation::decode("Sh", json!({ "command": "x", "timeout_seconds": 90000 })).unwrap_err();
    assert_eq!(err_alias.code, Code::InvalidArguments);
    assert!(
        err_alias.message.contains("timeout_seconds"),
        "{}",
        err_alias.message
    );

    // Explicit JSON `null` for timeout_ms / timeout_s decodes cleanly as None.
    let Operation::Shell(s_null_ms) =
        Operation::decode("Shell", json!({ "command": "x", "timeout_ms": null })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert!(s_null_ms.timeout_ms.is_none());
    let Operation::Shell(s_null_s) =
        Operation::decode("Shell", json!({ "command": "x", "timeout_s": null })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert!(s_null_s.timeout_ms.is_none());

    // Shell `compact`: boolean canonical + legacy `"auto"`/`"off"` aliases
    let (sh_auto, cstats) =
        Operation::decode_with_stats("Shell", json!({ "command": "x", "compact": "auto" }))
            .unwrap();
    let Operation::Shell(sa) = sh_auto else {
        panic!("expected Shell");
    };
    assert_eq!(sa.compact, Some(true));
    assert_eq!(cstats.alias_rewrites, 1);

    let Operation::Shell(so) =
        Operation::decode("Shell", json!({ "command": "x", "compact": "off" })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(so.compact, Some(false));

    let Operation::Shell(sb) =
        Operation::decode("Shell", json!({ "command": "x", "compact": false })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(sb.compact, Some(false));

    assert!(Operation::decode("Shell", json!({ "command": "x", "compact": "bogus" })).is_err());
}

#[test]
fn edit_multi_file_aliases_and_path_cleaning() {
    let op = Operation::decode(
        "Edit",
        json!({
            "files": [
                { "file_path": "  src/a.rs  ", "old_text": "foo", "new_text": "bar" }
            ]
        }),
    )
    .unwrap();
    let Operation::Edit(e) = op else {
        panic!("expected Edit");
    };
    let files = e.files.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "src/a.rs");
    assert_eq!(files[0].old_string.as_deref(), Some("foo"));
    assert_eq!(files[0].new_string.as_deref(), Some("bar"));
}

#[test]
fn camel_case_glob_dir_grep_type_and_edit_aliases() {
    let (glob_op, stats) =
        Operation::decode_with_stats("Glob", json!({ "pattern": "*.rs", "dir": "src" })).unwrap();
    let Operation::Glob(g) = glob_op else {
        panic!("expected Glob");
    };
    assert_eq!(g.path.as_deref(), Some("src"));
    assert!(g.cwd.is_none());
    assert_eq!(stats.alias_rewrites, 1);

    let (grep_op, gstats) = Operation::decode_with_stats(
        "Grep",
        json!({ "pattern": "fn main", "ignoreCase": true, "contextLines": 3, "type": "rust" }),
    )
    .unwrap();
    let Operation::Grep(gr) = grep_op else {
        panic!("expected Grep");
    };
    assert!(gr.case_insensitive);
    assert_eq!(gr.context.unwrap().get(), 3);
    assert_eq!(gr.glob.as_deref(), Some("*.rs"));
    assert_eq!(gstats.alias_rewrites, 3);

    let (_, ic_stats) =
        Operation::decode_with_stats("Grep", json!({ "pattern": "x", "ignoreCase": true }))
            .unwrap();
    assert_eq!(ic_stats.alias_rewrites, 1);

    // Conflict between glob and type
    let err = Operation::decode(
        "Grep",
        json!({ "pattern": "x", "glob": "*.rs", "type": "rust" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Unknown grep type
    let err = Operation::decode("Grep", json!({ "pattern": "x", "type": "cobol99" })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Conflict between camelCase and snake_case
    let err = Operation::decode(
        "Edit",
        json!({ "path": "a.rs", "oldString": "a", "old_string": "b", "new_string": "c" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);

    // Conflict between two distinct camelCase variants normalizing to the same snake_case key
    let err = Operation::decode(
        "Edit",
        json!({ "path": "a.rs", "oldString": "a", "OldString": "b", "new_string": "c" }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(err.message.contains("oldString"), "{}", err.message);
    assert!(err.message.contains("OldString"), "{}", err.message);

    // Edit camelCase + target/replacement aliases
    let op = Operation::decode(
        "Edit",
        json!({
            "filePath": "a.rs",
            "edits": [{ "target": "a", "replacement": "b", "replaceAll": true }]
        }),
    )
    .unwrap();
    let Operation::Edit(e) = op else {
        panic!("expected Edit");
    };
    assert_eq!(e.path.as_deref(), Some("a.rs"));
    let edits = e.edits.unwrap();
    assert_eq!(edits[0].old_string.as_deref(), Some("a"));
    assert_eq!(edits[0].new_string, "b");
    assert!(edits[0].replace_all);

    // Read numLines -> limit
    let (op, rstats) =
        Operation::decode_with_stats("Read", json!({ "filePath": "a.rs", "numLines": 42 }))
            .unwrap();
    let Operation::Read(r) = op else {
        panic!("expected Read");
    };
    assert_eq!(r.limit.unwrap().get(), 42);
    assert_eq!(rstats.alias_rewrites, 2);

    // Read numeric tail + numLines conflict names tail cleanly
    let err = Operation::decode(
        "Read",
        json!({ "path": "a.rs", "tail": 10, "numLines": 20 }),
    )
    .unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(err.message.contains("tail"), "{}", err.message);
}

#[test]
fn clean_path_handles_file_uris_and_percent_encoding() {
    assert_eq!(
        clean_path(" file:///tmp/hello%20world.rs "),
        "/tmp/hello world.rs"
    );
    assert_eq!(clean_path("file:///C:/Users/dev/a.rs"), "C:/Users/dev/a.rs");
}

#[test]
fn enrich_decode_failure_lists_expected_fields_when_distance_gt_2() {
    let err = Operation::decode("Read", json!({ "completely_wrong_field": true })).unwrap_err();
    assert_eq!(err.code, Code::InvalidArguments);
    assert!(
        err.recovery.contains("Expected fields:"),
        "unexpected recovery hint: {}",
        err.recovery
    );
}

#[test]
fn cross_tool_dialect_aliases_for_read_proc_send_and_write_overwrite() {
    // Read outline canonical `pattern` + legacy `match` / `symbol_match` aliases
    let (op, stats) = Operation::decode_with_stats(
        "Read",
        json!({ "path": "src", "outline": true, "pattern": "fn run_" }),
    )
    .unwrap();
    let Operation::Read(r) = op else {
        panic!("expected Read");
    };
    assert_eq!(r.symbol_match.as_deref(), Some("fn run_"));
    assert_eq!(stats.alias_rewrites, 0);

    let (op_m, stats_m) = Operation::decode_with_stats(
        "Read",
        json!({ "path": "src", "outline": true, "match": "fn run_" }),
    )
    .unwrap();
    let Operation::Read(rm) = op_m else {
        panic!("expected Read");
    };
    assert_eq!(rm.symbol_match.as_deref(), Some("fn run_"));
    assert_eq!(stats_m.alias_rewrites, 1);

    // Conflict between `match` and `pattern`
    let m_conflict = Operation::decode(
        "Read",
        json!({ "path": "src", "outline": true, "match": "a", "pattern": "b" }),
    )
    .unwrap_err();
    assert_eq!(m_conflict.code, Code::InvalidArguments);

    // Edit camelCase + snake_case aliases & falsy-value conflict detection (Rust SSOT)
    let Operation::Edit(ed) = Operation::decode(
        "Edit",
        json!({
            "files": [
                { "path": "d.rs", "edits": [{ "old_text": "p", "new_text": "q", "endLine": 5, "replaceAll": true }] },
                { "path": "e.rs", "oldText": "m", "newText": "n", "replaceAll": false }
            ]
        }),
    )
    .unwrap() else {
        panic!("expected Edit");
    };
    let ed_files = ed.files.unwrap();
    assert_eq!(
        ed_files[0].edits.as_ref().unwrap()[0].old_string.as_deref(),
        Some("p")
    );
    assert_eq!(
        ed_files[0].edits.as_ref().unwrap()[0]
            .end_line
            .unwrap()
            .get(),
        5
    );
    assert!(ed_files[0].edits.as_ref().unwrap()[0].replace_all);
    assert_eq!(ed_files[1].old_string.as_deref(), Some("m"));
    assert!(!ed_files[1].replace_all);
    assert!(
        Operation::decode(
            "Edit",
            json!({ "path": "a.rs", "replace_all": false, "replaceAll": true, "old_string": "a", "new_string": "b" })
        )
        .is_err()
    );
    assert!(
        Operation::decode(
            "Edit",
            json!({ "path": "a.rs", "old_string": "", "old_text": "x", "new_string": "y" })
        )
        .is_err()
    );

    // ProcSend `input` / `content` -> `text`
    let (ps_op, ps_stats) =
        Operation::decode_with_stats("ProcSend", json!({ "id": "p_123456", "input": "hello\n" }))
            .unwrap();
    let Operation::ProcSend(ps) = ps_op else {
        panic!("expected ProcSend");
    };
    assert_eq!(ps.text.as_deref(), Some("hello\n"));
    assert_eq!(ps_stats.alias_rewrites, 1);

    let ps_conflict = Operation::decode(
        "ProcSend",
        json!({ "id": "p_123456", "text": "a", "content": "b" }),
    )
    .unwrap_err();
    assert_eq!(ps_conflict.code, Code::InvalidArguments);

    // Write `overwrite: true` and `Overwrite: true` strip cleanly; `overwrite: false` fails closed
    let (w_op, w_stats) = Operation::decode_with_stats(
        "Write",
        json!({ "path": "a.txt", "content": "ok", "Overwrite": true }),
    )
    .unwrap();
    assert!(matches!(w_op, Operation::Write(_)));
    assert_eq!(w_stats.alias_rewrites, 1);

    let w_false = Operation::decode(
        "Write",
        json!({ "path": "a.txt", "content": "ok", "overwrite": false }),
    )
    .unwrap_err();
    assert_eq!(w_false.code, Code::InvalidArguments);
}

#[test]
fn local_harness_gcd_audit_antigravity_codex_and_claudecode_inbound_aliases() {
    // 1. Antigravity dual-harness (`oneharness` + classic Cascade PascalCase)
    let (ag_read, ag_r_stats) = Operation::decode_with_stats(
        "Read",
        json!({
            "AbsolutePath": "  src/main.rs  ",
            "StartLine": 10,
            "EndLine": 29,
            "ContentOffset": 128,
            "workdir": "crates/core"
        }),
    )
    .unwrap();
    let Operation::Read(r) = ag_read else {
        panic!("expected Read");
    };
    assert_eq!(r.path, "src/main.rs");
    assert_eq!(r.offset.unwrap().get(), 10);
    assert_eq!(r.limit.unwrap().get(), 20);
    assert_eq!(r.byte_offset, Some(128));
    assert_eq!(r.cwd, Some(std::path::PathBuf::from("crates/core")));
    assert!(ag_r_stats.alias_rewrites >= 5);

    let (ag_write, _) = Operation::decode_with_stats(
        "Write",
        json!({
            "TargetFile": "src/out.rs",
            "CodeContent": "fn ok() {}\n",
            "Overwrite": true,
            "Append": false
        }),
    )
    .unwrap();
    let Operation::Write(w) = ag_write else {
        panic!("expected Write");
    };
    assert_eq!(w.path, "src/out.rs");
    assert_eq!(w.content, "fn ok() {}\n");
    assert!(!w.append);

    let (ag_edit, _) = Operation::decode_with_stats(
        "Edit",
        json!({
            "TargetFile": "src/lib.rs",
            "ReplacementChunks": [
                {
                    "TargetContent": "old_a",
                    "ReplacementContent": "new_a",
                    "AllowMultiple": true,
                    "StartLine": 1,
                    "EndLine": 10
                }
            ]
        }),
    )
    .unwrap();
    let Operation::Edit(e) = ag_edit else {
        panic!("expected Edit");
    };
    assert_eq!(e.path.as_deref(), Some("src/lib.rs"));
    let chunks = e.edits.unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].old_string.as_deref(), Some("old_a"));
    assert_eq!(chunks[0].new_string, "new_a");
    assert!(chunks[0].replace_all);
    assert_eq!(chunks[0].start_line.unwrap().get(), 1);
    assert_eq!(chunks[0].end_line.unwrap().get(), 10);

    // `target_file` (`oneharness` json tag) + `AllowMultiple` conflict with `replace_all`
    assert!(
        Operation::decode(
            "Edit",
            json!({
                "target_file": "a.rs",
                "target": "x",
                "replacement": "y",
                "replace_all": false,
                "AllowMultiple": true
            })
        )
        .is_err()
    );

    // Antigravity Glob/Grep/Shell/Proc aliases
    let Operation::Glob(ag_glob) = Operation::decode(
        "Glob",
        json!({ "Pattern": "**/*.rs", "SearchDirectory": "crates/reach-core" }),
    )
    .unwrap() else {
        panic!("expected Glob");
    };
    assert_eq!(ag_glob.pattern, "**/*.rs");
    assert_eq!(ag_glob.path.as_deref(), Some("crates/reach-core"));

    let Operation::Shell(ag_sh) = Operation::decode(
        "Shell",
        json!({ "CommandLine": "cargo --version", "Cwd": "crates" }),
    )
    .unwrap() else {
        panic!("expected Shell");
    };
    assert_eq!(ag_sh.command.as_deref(), Some("cargo --version"));
    assert_eq!(ag_sh.cwd, Some(std::path::PathBuf::from("crates")));

    // 2. Codex 0.180.0 `write_stdin` / `proc_*` (`session_id`, `chars`, `yield_time_ms`)
    let (cx_send, cx_stats) = Operation::decode_with_stats(
        "ProcSend",
        json!({
            "session_id": "p_abcdef",
            "chars": "pytest -q\n",
            "yield_time_ms": 2500
        }),
    )
    .unwrap();
    let Operation::ProcSend(ps) = cx_send else {
        panic!("expected ProcSend");
    };
    assert_eq!(ps.id, "p_abcdef");
    assert_eq!(ps.text.as_deref(), Some("pytest -q\n"));
    assert_eq!(ps.wait_ms.unwrap().get(), 2500);
    assert_eq!(cx_stats.alias_rewrites, 3);

    let Operation::ProcRead(pr) = Operation::decode(
        "ProcRead",
        json!({ "CommandId": "p_abcdef", "yield_time_ms": 5000 }),
    )
    .unwrap() else {
        panic!("expected ProcRead");
    };
    assert_eq!(pr.id, "p_abcdef");
    assert_eq!(pr.wait_ms.unwrap().get(), 5000);

    // 3. Claude Code 2.1.358: `Read.offset: 0` clamp, `Shell.timeout` ms + `<100` guard, `Grep` flags
    let (cc_read, cc_r_stats) = Operation::decode_with_stats(
        "Read",
        json!({ "file_path": "a.rs", "offset": 0, "end_line": 15 }),
    )
    .unwrap();
    let Operation::Read(cc_r) = cc_read else {
        panic!("expected Read");
    };
    assert_eq!(cc_r.offset.unwrap().get(), 1);
    assert_eq!(cc_r.limit.unwrap().get(), 15);
    assert_eq!(cc_r_stats.bound_clamps, 1);
    // `start_line: 0` remains strictly invalid (1-indexed)
    assert!(Operation::decode("Read", json!({ "path": "a.rs", "start_line": 0 })).is_err());
    assert!(Operation::decode("Read", json!({ "path": "a.rs", "offset": -1 })).is_err());

    // Claude Code `Bash.timeout` in ms (`120000`) succeeds; unitless `< 100` fails closed; explicit `timeout_ms: 10` works
    let Operation::Shell(cc_sh) =
        Operation::decode("Shell", json!({ "command": "echo ok", "timeout": 120_000 })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(cc_sh.timeout_ms.unwrap().get(), 120_000);

    let Operation::Shell(short_ms) =
        Operation::decode("Shell", json!({ "command": "echo ok", "timeout_ms": 10 })).unwrap()
    else {
        panic!("expected Shell");
    };
    assert_eq!(short_ms.timeout_ms.unwrap().get(), 10);

    assert!(Operation::decode("Shell", json!({ "command": "echo ok", "timeout": 30 })).is_err());
    assert!(
        Operation::decode(
            "Shell",
            json!({ "command": "echo ok", "timeout": 5000, "timeout_ms": 5000 })
        )
        .is_err()
    );

    // Claude Code `Grep`: `head_limit`, `output_mode`, `-i`, `-C`, `-n`
    let (cc_grep, cc_g_stats) = Operation::decode_with_stats(
        "Grep",
        json!({
            "pattern": "CodingAgentKind",
            "path": "crates",
            "head_limit": 50,
            "output_mode": "files_with_matches",
            "-i": true,
            "-C": 3,
            "-n": true
        }),
    )
    .unwrap();
    let Operation::Grep(gr) = cc_grep else {
        panic!("expected Grep");
    };
    assert_eq!(gr.limit.unwrap().get(), 50);
    assert!(gr.files_only);
    assert!(gr.case_insensitive);
    assert_eq!(gr.context.unwrap().get(), 3);
    assert_eq!(cc_g_stats.alias_rewrites, 5);
    assert!(cc_g_stats.rewritten_keys.contains(&"-i".to_owned()));
    assert!(cc_g_stats.rewritten_keys.contains(&"-C".to_owned()));
    assert!(cc_g_stats.rewritten_keys.contains(&"-n".to_owned()));

    let Operation::Grep(gr_unlim) = Operation::decode(
        "Grep",
        json!({ "pattern": "fn ", "head_limit": 0, "output_mode": "content" }),
    )
    .unwrap() else {
        panic!("expected Grep");
    };
    assert_eq!(gr_unlim.limit.unwrap().get(), 1000);
    assert!(!gr_unlim.files_only);

    assert!(
        Operation::decode("Grep", json!({ "pattern": "fn ", "output_mode": "count" })).is_err()
    );
    assert!(
        Operation::decode(
            "Grep",
            json!({ "pattern": "fn ", "limit": 10, "head_limit": 20 })
        )
        .is_err()
    );
    assert!(
        Operation::decode(
            "Grep",
            json!({ "pattern": "fn ", "files_only": true, "output_mode": "content" })
        )
        .is_err()
    );

    // Grep `limit: 0` mirrors Claude Code `head_limit: 0` ("unlimited" -> 1000 cap).
    let (Operation::Grep(gr_zero), gr_zero_stats) =
        Operation::decode_with_stats("Grep", json!({ "pattern": "fn ", "limit": 0 })).unwrap()
    else {
        panic!("expected Grep");
    };
    assert_eq!(gr_zero.limit.unwrap().get(), 1000);
    assert_eq!(gr_zero_stats.bound_clamps, 1);
    assert!(
        Operation::decode(
            "Grep",
            json!({ "pattern": "fn ", "limit": 0, "head_limit": 20 })
        )
        .is_err()
    );

    // Read `limit: 0` stays fail-closed (ambiguous between default read vs metadata_only) with an actionable hint.
    let read_zero_err =
        Operation::decode("Read", json!({ "path": "a.rs", "limit": 0 })).unwrap_err();
    assert!(
        read_zero_err.recovery.contains("Omit `limit`")
            && read_zero_err.recovery.contains("metadata_only: true"),
        "recovery={}",
        read_zero_err.recovery
    );
}

#[test]
fn shell_and_proc_open_promote_array_command_to_argv_and_reject_conflicts() {
    // Shell: `command: string[]` promotes to `argv` and records `command` alias rewrite.
    let (sh_op, sh_stats) = Operation::decode_with_stats(
        "Shell",
        json!({ "command": ["python", "-c", "print(1)"], "timeout_ms": 5000 }),
    )
    .unwrap();
    let Operation::Shell(sh) = sh_op else {
        panic!("expected Shell");
    };
    assert!(sh.command.is_none());
    assert_eq!(
        sh.argv.as_deref(),
        Some(&["python".to_owned(), "-c".to_owned(), "print(1)".to_owned()][..])
    );
    assert_eq!(sh.timeout_ms.unwrap().get(), 5000);
    assert_eq!(sh_stats.alias_rewrites, 1);
    assert_eq!(sh_stats.rewritten_keys, vec!["command".to_owned()]);

    // Shell: `argv: null` allows promotion cleanly.
    let (sh_null_op, sh_null_stats) = Operation::decode_with_stats(
        "Shell",
        json!({ "command": ["git", "status"], "argv": null }),
    )
    .unwrap();
    let Operation::Shell(sh_null) = sh_null_op else {
        panic!("expected Shell");
    };
    assert!(sh_null.command.is_none());
    assert_eq!(
        sh_null.argv.as_deref(),
        Some(&["git".to_owned(), "status".to_owned()][..])
    );
    assert_eq!(sh_null_stats.alias_rewrites, 1);
    assert_eq!(sh_null_stats.rewritten_keys, vec!["command".to_owned()]);

    // Shell: alias `cmd` / PascalCase `Command` with array counts as a single rewrite.
    let (sh_cmd_op, sh_cmd_stats) =
        Operation::decode_with_stats("Shell", json!({ "cmd": ["git", "status"] })).unwrap();
    let Operation::Shell(sh_cmd) = sh_cmd_op else {
        panic!("expected Shell");
    };
    assert_eq!(
        sh_cmd.argv.as_deref(),
        Some(&["git".to_owned(), "status".to_owned()][..])
    );
    assert_eq!(sh_cmd_stats.alias_rewrites, 1);
    assert_eq!(sh_cmd_stats.rewritten_keys, vec!["cmd".to_owned()]);

    let (sh_pascal_op, sh_pascal_stats) =
        Operation::decode_with_stats("Shell", json!({ "Command": ["git", "status"] })).unwrap();
    let Operation::Shell(sh_pascal) = sh_pascal_op else {
        panic!("expected Shell");
    };
    assert_eq!(
        sh_pascal.argv.as_deref(),
        Some(&["git".to_owned(), "status".to_owned()][..])
    );
    assert_eq!(sh_pascal_stats.alias_rewrites, 1);
    assert_eq!(sh_pascal_stats.rewritten_keys, vec!["Command".to_owned()]);

    // Null canonical `command` + array `cmd` alias does not double-count rewrites.
    let (sh_null_cmd_op, sh_null_cmd_stats) = Operation::decode_with_stats(
        "Shell",
        json!({ "command": null, "cmd": ["git", "status"] }),
    )
    .unwrap();
    let Operation::Shell(sh_null_cmd) = sh_null_cmd_op else {
        panic!("expected Shell");
    };
    assert_eq!(
        sh_null_cmd.argv.as_deref(),
        Some(&["git".to_owned(), "status".to_owned()][..])
    );
    assert_eq!(sh_null_cmd_stats.alias_rewrites, 1);
    assert_eq!(sh_null_cmd_stats.rewritten_keys, vec!["cmd".to_owned()]);

    // Shell: both `command: [...]` and non-null `argv` fail closed.
    let sh_conflict = Operation::decode(
        "Shell",
        json!({ "command": ["git", "status"], "argv": ["git", "diff"] }),
    )
    .unwrap_err();
    assert_eq!(sh_conflict.code, Code::InvalidArguments);
    assert!(
        sh_conflict.message.contains("command") && sh_conflict.message.contains("argv"),
        "msg={}",
        sh_conflict.message
    );
    assert!(
        Operation::decode("Shell", json!({ "command": ["git", "status"], "argv": [] })).is_err()
    );
    // Empty command array fails closed against Sequence<String, 1, 128>.
    assert!(Operation::decode("Shell", json!({ "command": [] })).is_err());

    // ProcOpen: `command: string[]` promotes to `argv` and records `command` alias rewrite.
    let (po_op, po_stats) = Operation::decode_with_stats(
        "ProcOpen",
        json!({ "command": ["python", "-i"], "pty": false }),
    )
    .unwrap();
    let Operation::ProcOpen(po) = po_op else {
        panic!("expected ProcOpen");
    };
    assert!(po.command.is_none());
    assert_eq!(
        po.argv.as_deref(),
        Some(&["python".to_owned(), "-i".to_owned()][..])
    );
    assert_eq!(po_stats.alias_rewrites, 1);
    assert_eq!(po_stats.rewritten_keys, vec!["command".to_owned()]);

    // ProcOpen: `argv: null` allows promotion cleanly.
    let Operation::ProcOpen(po_null) = Operation::decode(
        "ProcOpen",
        json!({ "command": ["python", "-i"], "argv": null }),
    )
    .unwrap() else {
        panic!("expected ProcOpen");
    };
    assert_eq!(
        po_null.argv.as_deref(),
        Some(&["python".to_owned(), "-i".to_owned()][..])
    );

    // ProcOpen: `command: [...]` conflicts with both `argv` and `program`.
    let po_conflict = Operation::decode(
        "ProcOpen",
        json!({ "command": ["python", "-i"], "argv": ["bash"] }),
    )
    .unwrap_err();
    assert_eq!(po_conflict.code, Code::InvalidArguments);
    assert!(
        po_conflict.message.contains("command") && po_conflict.message.contains("argv"),
        "msg={}",
        po_conflict.message
    );
    let po_prog_conflict = Operation::decode(
        "ProcOpen",
        json!({ "command": ["python", "-i"], "program": "node" }),
    )
    .unwrap_err();
    assert_eq!(po_prog_conflict.code, Code::InvalidArguments);
}

#[test]
fn read_allow_large_returns_targeted_raw_and_max_bytes_recovery_hint() {
    for key in ["allow_large", "allowLarge"] {
        let err = Operation::decode("Read", json!({ "path": "big.json", key: true })).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
        assert!(
            err.message.contains("unknown field `allow_large`"),
            "key={key} msg={}",
            err.message
        );
        assert!(
            err.recovery.contains("raw: true")
                && err.recovery.contains("512 KiB")
                && err.recovery.contains("max_bytes")
                && err.recovery.contains("Signature: tools.read("),
            "key={key} recovery={}",
            err.recovery
        );
    }

    // Antigravity dialect projects `start_line`/`end_line` in the targeted recovery hint.
    let ag_err = Operation::decode_with_stats_for_dialect(
        "Read",
        crate::operation::dialect::DialectKind::Antigravity,
        json!({ "path": "big.json", "allow_large": true }),
    )
    .unwrap_err();
    assert_eq!(ag_err.code, Code::InvalidArguments);
    assert!(
        ag_err.recovery.contains("raw: true")
            && ag_err.recovery.contains("`start_line`/`end_line`")
            && ag_err.recovery.contains("Signature: tools.read("),
        "ag_recovery={}",
        ag_err.recovery
    );

    // Non-Read ops keep the generic unknown-field recovery hint.
    let glob_err =
        Operation::decode("Glob", json!({ "pattern": "*.rs", "allow_large": true })).unwrap_err();
    assert_eq!(glob_err.code, Code::InvalidArguments);
    assert!(
        glob_err.recovery.contains("Expected fields:") && !glob_err.recovery.contains("raw: true"),
        "recovery={}",
        glob_err.recovery
    );
}
