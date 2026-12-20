//! Contract tests verifying Reach MCP wire JSON matches rendered TypeScript declarations.

use super::*;
use crate::changes::{FileReceipt, Outcome, Receipt};
use crate::context::ErrorSnippet;
use crate::error::{Code, Failure};
use crate::files::{
    DiffFile, Directory, DirectoryEntry, Encoding, LineEndingKind, MetadataFile, OutlineFile,
    PathFailure, ReadEntry, TextFile, UnchangedFile,
};
use crate::image::Image;
use crate::jobs::{
    CommandOutput, Data, List, LivePreview, OutputPages, Page, Phase, PollReport, Report, State,
    Summary, TaskOutput,
};
use crate::operation::{Operation, OperationKind};
use crate::results::{CancelReply, Info, MutationReply, ShellReply, TasksReply};
use crate::terminal;
use crate::types::{OutlineSymbol, PathMode, PromptMode};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use uuid::Uuid;

fn strip_ts_block_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Split a top-level TypeScript `{ ... }` object type into `(field_name -> is_optional)`.
fn parse_ts_object_fields(ts_obj: &str) -> BTreeMap<String, bool> {
    let cleaned = strip_ts_block_comments(ts_obj);
    let trimmed = cleaned.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or_else(|| panic!("expected TS object type `{{...}}`, got: {ts_obj}"));

    let mut fields = BTreeMap::new();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in inner.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ';' if brace_depth == 0 && bracket_depth == 0 && paren_depth == 0 => {
                insert_ts_field(&mut fields, &inner[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    insert_ts_field(&mut fields, &inner[start..]);
    fields
}

fn insert_ts_field(fields: &mut BTreeMap<String, bool>, raw_entry: &str) {
    let entry = raw_entry.trim();
    if entry.is_empty() {
        return;
    }
    let Some((raw_key, _ty)) = entry.split_once(':') else {
        panic!("expected `key: type` in TS object entry, got: {entry}");
    };
    let raw_key = raw_key.trim();
    let (name, optional) = match raw_key.strip_suffix('?') {
        Some(k) => (k.trim(), true),
        None => (raw_key, false),
    };
    let name = name.trim_matches('"').trim_matches('\'');
    assert!(!name.is_empty(), "empty field name in TS entry: {entry}");
    fields.insert(name.to_string(), optional);
}

fn emitted_alias_block() -> String {
    let specs = build_specs(&Operation::definitions());
    let mut out = String::new();
    AliasNeeds::for_specs(&specs).emit_into(&mut out, None);
    out
}

fn extract_alias_fields(ts_block: &str, alias_name: &str) -> BTreeMap<String, bool> {
    let prefix = format!("type {alias_name}=");
    let line = ts_block
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| {
            panic!("alias `{alias_name}` not found in emitted TS declarations:\n{ts_block}")
        });
    let body = line
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or_else(|| panic!("malformed alias declaration for `{alias_name}`: {line}"));
    parse_ts_object_fields(body)
}

fn assert_wire_matches_ts(type_name: &str, value: &Value, ts_fields: &BTreeMap<String, bool>) {
    let obj = value
        .as_object()
        .unwrap_or_else(|| panic!("{type_name}: expected JSON object, got {value}"));
    let json_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let ts_keys: BTreeSet<&str> = ts_fields.keys().map(String::as_str).collect();
    let required_ts_keys: BTreeSet<&str> = ts_fields
        .iter()
        .filter_map(|(k, optional)| (!optional).then_some(k.as_str()))
        .collect();

    let extra_in_json: Vec<&str> = json_keys.difference(&ts_keys).copied().collect();
    assert!(
        extra_in_json.is_empty(),
        "{type_name}: serialized JSON contains keys not declared in TypeScript: {extra_in_json:?}\n  ts_keys: {ts_keys:?}\n  json: {value}"
    );

    let missing_required: Vec<&str> = required_ts_keys.difference(&json_keys).copied().collect();
    assert!(
        missing_required.is_empty(),
        "{type_name}: serialized JSON is missing required TypeScript keys: {missing_required:?}\n  json_keys: {json_keys:?}\n  json: {value}"
    );
}

fn sample_failure() -> Failure {
    Failure::new(Code::ExecutionFailed, "boom", "retry safely")
}

fn sample_error_snippet() -> ErrorSnippet {
    ErrorSnippet {
        path: PathBuf::from("src/main.rs"),
        sha256: "0123456789abcdef".into(),
        line: 42,
        start_line: 40,
        snippet: "fn main() {}".into(),
    }
}

fn sample_command_output() -> CommandOutput {
    CommandOutput {
        exit_code: Some(1),
        pid: Some(1234),
        stdout: "hello\n".into(),
        stderr: "warn\n".into(),
        stdout_tail: Some("tail out".into()),
        stderr_tail: Some("tail err".into()),
        stdout_bytes: 6,
        stderr_bytes: 5,
        stdout_stored: 6,
        stderr_stored: 5,
        stdout_next_offset: 6,
        stderr_next_offset: 5,
        stdout_encoding_errors: false,
        stderr_encoding_errors: false,
        output_truncated: true,
        logs_truncated: false,
        error_context: vec![sample_error_snippet()],
        hint: Some("use bash syntax".into()),
    }
}

fn sample_file_receipt() -> FileReceipt {
    let full_after = "b".repeat(64);
    FileReceipt {
        path: PathBuf::from("src/lib.rs"),
        before_sha256: Some("a".repeat(64)),
        sha256: Some(full_after),
        outcome: Outcome::Applied,
        error: Some(sample_failure()),
        diff: "@@ -1 +1 @@\n-old\n+new\n".into(),
        diff_truncated: true,
        added_lines: 1,
        removed_lines: 1,
    }
}

#[test]
fn wire_file_entry_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "FileEntry");

    let text = ReadEntry::Text(TextFile {
        path: PathBuf::from("src/main.rs"),
        sha256: "0123456789abcdef".into(),
        encoding: Encoding::Utf8Bom,
        line_endings: Some(LineEndingKind::Crlf),
        total_lines: 10,
        text: "1: fn main() {}".into(),
        next_offset: Some(11),
        long_lines_truncated: true,
    });
    assert_wire_matches_ts(
        "FileEntry::Text",
        &serde_json::to_value(&text).unwrap(),
        &ts_fields,
    );

    let dir = ReadEntry::Directory(Directory {
        path: PathBuf::from("src"),
        entries: vec![DirectoryEntry {
            name: "main.rs".into(),
            directory: false,
            bytes: Some(128),
        }],
        truncated: true,
    });
    assert_wire_matches_ts(
        "FileEntry::Directory",
        &serde_json::to_value(&dir).unwrap(),
        &ts_fields,
    );

    let image = ReadEntry::Image(Image {
        path: PathBuf::from("logo.png"),
        mime_type: "image/png".into(),
        bytes: 2048,
        sha256: "0123456789abcdef".into(),
        width: Some(640),
        height: Some(480),
        original_width: Some(1280),
        original_height: Some(960),
        resized: true,
        data: "base64data".into(),
    });
    assert_wire_matches_ts(
        "FileEntry::Image",
        &serde_json::to_value(&image).unwrap(),
        &ts_fields,
    );

    let err = ReadEntry::Error(PathFailure {
        path: PathBuf::from("missing.rs"),
        error: sample_failure(),
    });
    assert_wire_matches_ts(
        "FileEntry::Error",
        &serde_json::to_value(&err).unwrap(),
        &ts_fields,
    );

    // Additional ReadEntry variants kept aligned with FileEntry.
    let meta = ReadEntry::Metadata(MetadataFile {
        path: PathBuf::from("src/main.rs"),
        sha256: "0123456789abcdef".into(),
        bytes: 128,
        encoding: Encoding::Utf8Bom,
        line_endings: Some(LineEndingKind::Mixed),
        total_lines: 10,
        metadata_only: true,
    });
    assert_wire_matches_ts(
        "FileEntry::Metadata",
        &serde_json::to_value(&meta).unwrap(),
        &ts_fields,
    );

    let unchanged = ReadEntry::Unchanged(UnchangedFile {
        path: PathBuf::from("src/main.rs"),
        sha256: "0123456789abcdef".into(),
        total_lines: 10,
        unchanged: true,
    });
    assert_wire_matches_ts(
        "FileEntry::Unchanged",
        &serde_json::to_value(&unchanged).unwrap(),
        &ts_fields,
    );

    let diff = ReadEntry::Diff(DiffFile {
        path: PathBuf::from("src/main.rs"),
        from_sha256: "1111111111111111".into(),
        sha256: "2222222222222222".into(),
        total_lines: 12,
        added_lines: 3,
        removed_lines: 1,
        diff: "@@ -1 +1 @@\n-a\n+b\n".into(),
    });
    assert_wire_matches_ts(
        "FileEntry::Diff",
        &serde_json::to_value(&diff).unwrap(),
        &ts_fields,
    );

    let outline = ReadEntry::Outline(OutlineFile {
        path: PathBuf::from("src/main.rs"),
        sha256: "0123456789abcdef".into(),
        language: "rust".into(),
        total_lines: 100,
        symbols: vec![OutlineSymbol {
            kind: "fn".into(),
            name: "main".into(),
            start_line: 1,
            end_line: 5,
            signature: "fn main()".into(),
            depth: 0,
        }],
        truncated: true,
    });
    assert_wire_matches_ts(
        "FileEntry::Outline",
        &serde_json::to_value(&outline).unwrap(),
        &ts_fields,
    );
}

#[test]
fn wire_shell_res_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "ShellRes");
    let tid = Uuid::nil();

    // Completed/exited command with all optional command fields populated.
    let exited = ShellReply(Report {
        task_id: tid,
        tool: OperationKind::Shell,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 100,
        finished_ms: Some(250),
        phase: Phase::Failed {
            error: sample_failure(),
            result: Some(TaskOutput::Command(Box::new(sample_command_output()))),
        },
        live: None,
        recovery_available: false,
    });
    assert_wire_matches_ts(
        "ShellRes (failed with command output)",
        &serde_json::to_value(&exited).unwrap(),
        &ts_fields,
    );

    // Running command with `live` preview populated.
    let running = ShellReply(Report {
        task_id: tid,
        tool: OperationKind::Shell,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 100,
        finished_ms: None,
        phase: Phase::Running,
        live: Some(Box::new(LivePreview {
            elapsed_ms: 500,
            stdout_bytes: 12,
            stderr_bytes: 4,
            stdout_tail: "working...".into(),
            stderr_tail: "note".into(),
        })),
        recovery_available: false,
    });
    assert_wire_matches_ts(
        "ShellRes (running with live preview)",
        &serde_json::to_value(&running).unwrap(),
        &ts_fields,
    );
}

#[test]
fn wire_mut_res_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "MutRes");
    let tid = Uuid::nil();

    let preview = MutationReply::Preview(Receipt {
        preview: true,
        success: true,
        crash_atomic: true,
        files: vec![sample_file_receipt()],
        error: Some(sample_failure()),
        cwd: None,
    });
    assert_wire_matches_ts(
        "MutRes::Preview",
        &serde_json::to_value(&preview).unwrap(),
        &ts_fields,
    );

    let task = MutationReply::Task(Report {
        task_id: tid,
        tool: OperationKind::Edit,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 1,
        finished_ms: Some(2),
        phase: Phase::Completed {
            result: TaskOutput::Files(Receipt {
                preview: false,
                success: true,
                crash_atomic: true,
                files: vec![sample_file_receipt()],
                error: None,
                cwd: None,
            }),
        },
        live: None,
        recovery_available: true,
    });
    assert_wire_matches_ts(
        "MutRes::Task (completed)",
        &serde_json::to_value(&task).unwrap(),
        &ts_fields,
    );

    let failed = MutationReply::Task(Report {
        task_id: tid,
        tool: OperationKind::Write,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 1,
        finished_ms: Some(2),
        phase: Phase::Failed {
            error: sample_failure(),
            result: Some(TaskOutput::Files(Receipt {
                preview: false,
                success: false,
                crash_atomic: false,
                files: vec![sample_file_receipt()],
                error: Some(sample_failure()),
                cwd: None,
            })),
        },
        live: None,
        recovery_available: true,
    });
    assert_wire_matches_ts(
        "MutRes::Task (failed)",
        &serde_json::to_value(&failed).unwrap(),
        &ts_fields,
    );
}

#[test]
fn wire_term_rec_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "TermRec");

    let rec = terminal::Record {
        terminal_id: Uuid::nil(),
        owner: "local-owner".into(),
        cwd: PathBuf::from("/tmp"),
        program: "bash".into(),
        pid: Some(4321),
        state: terminal::State::Exited,
        rows: 24,
        cols: 80,
        created_ms: 1000,
        last_client_ms: 2000,
        ended_ms: Some(3000),
        exit_code: Some(0),
        output_closed: true,
        output_expired: false,
        error: Some(sample_failure()),
        fingerprint: "fp".into(),
        close_reason: Some(terminal::State::Closed),
        caller_id: true,
    };
    assert_wire_matches_ts("TermRec", &serde_json::to_value(&rec).unwrap(), &ts_fields);
}

#[test]
fn wire_info_matches_ts_declaration() {
    let ts_fields = parse_ts_object_fields(return_ts_type(OperationKind::Info));

    let info = Info {
        server: "reach-mcp",
        version: "1.1.0",
        os: "linux",
        shell: "bash",
        available_shells: vec!["bash"],
        default_cwd: PathBuf::from("/tmp"),
        path_mode: PathMode::Deny,
        roots: vec![PathBuf::from("/tmp")],
        denied_paths: vec![PathBuf::from("/etc")],
        prompt_mode: PromptMode::Code,
        tool_surface: crate::types::ToolSurface::Split,
        host_label: Some("dev-box".into()),
        principal: "local".into(),
        scopes: vec!["read".into(), "write".into()],
        js_engine: "quickjs",
        stateless_http: false,
        pty: true,
        terminal_backend: terminal::Backend {
            implementation: "portable-pty".into(),
            available: true,
            alternate_screen: true,
            process_tree_owned_before_start: true,
            error: Some("none".into()),
        },
    };
    assert_wire_matches_ts("Info", &serde_json::to_value(&info).unwrap(), &ts_fields);
}

#[test]
fn wire_poll_matches_ts_declaration() {
    let ts_fields = parse_ts_object_fields(return_ts_type(OperationKind::Poll));

    let poll = PollReport {
        task: Report {
            task_id: Uuid::nil(),
            tool: OperationKind::Shell,
            cwd: PathBuf::from("/tmp"),
            submitted_ms: 100,
            finished_ms: Some(200),
            phase: Phase::Failed {
                error: sample_failure(),
                result: Some(TaskOutput::Command(Box::new(sample_command_output()))),
            },
            live: None,
            recovery_available: false,
        },
        output: OutputPages {
            stdout: Page {
                data: Data::Text {
                    text: "out".into(),
                    encoding_errors: false,
                },
                next_offset: 3,
                available_bytes: 3,
                total_bytes: Some(10),
                has_more: true,
                truncated: Some(true),
            },
            stderr: Page {
                data: Data::Base64 {
                    data_base64: "ZXJy".into(),
                },
                next_offset: 3,
                available_bytes: 3,
                total_bytes: Some(3),
                has_more: false,
                truncated: Some(false),
            },
        },
    };
    assert_wire_matches_ts("Poll", &serde_json::to_value(&poll).unwrap(), &ts_fields);
}

#[test]
fn wire_tasks_matches_ts_declaration() {
    let ts_fields = parse_ts_object_fields(return_ts_type(OperationKind::Tasks));
    let tid = Uuid::nil();

    let list = TasksReply::List(List {
        cwd: Some(PathBuf::from("/tmp")),
        tasks: vec![Summary {
            task_id: tid,
            owner: "local".into(),
            tool: OperationKind::Shell,
            cwd: PathBuf::from("/tmp"),
            status: State::Completed,
            submitted_ms: 10,
            finished_ms: Some(20),
        }],
        total: 1,
    });
    assert_wire_matches_ts(
        "TasksReply::List",
        &serde_json::to_value(&list).unwrap(),
        &ts_fields,
    );

    // `TasksReply::Task` serializes `WireTaskReport` (flat task report without internal telemetry).
    let task = TasksReply::Task(Box::new(Report {
        task_id: tid,
        tool: OperationKind::Shell,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 10,
        finished_ms: Some(20),
        phase: Phase::Completed {
            result: TaskOutput::Command(Box::new(sample_command_output())),
        },
        live: None,
        recovery_available: true,
    }));
    let tv = serde_json::to_value(&task).unwrap();
    let obj = tv.as_object().expect("TasksReply::Task must be an object");
    for required in ["task_id", "tool", "status"] {
        assert!(
            obj.contains_key(required),
            "TasksReply::Task missing required key `{required}`: {tv}"
        );
    }
    assert_eq!(obj["status"], "exited");
    for internal in ["owner", "submitted_ms", "finished_ms"] {
        assert!(
            !obj.contains_key(internal),
            "TasksReply::Task leaked internal field `{internal}`: {tv}"
        );
    }
}

#[test]
fn wire_cancel_matches_ts_declaration() {
    let ts_fields = parse_ts_object_fields(return_ts_type(OperationKind::Cancel));

    let cancel = CancelReply(Report {
        task_id: Uuid::nil(),
        tool: OperationKind::Shell,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 100,
        finished_ms: Some(150),
        phase: Phase::Cancelled {
            result: Some(Box::new(sample_command_output())),
            not_started: true,
        },
        live: None,
        recovery_available: false,
    });
    assert_wire_matches_ts(
        "Cancel (not_started + exit_code)",
        &serde_json::to_value(&cancel).unwrap(),
        &ts_fields,
    );

    let failed_cancel = CancelReply(Report {
        task_id: Uuid::nil(),
        tool: OperationKind::Shell,
        cwd: PathBuf::from("/tmp"),
        submitted_ms: 100,
        finished_ms: Some(150),
        phase: Phase::Failed {
            error: sample_failure(),
            result: Some(TaskOutput::Command(Box::new(sample_command_output()))),
        },
        live: None,
        recovery_available: false,
    });
    assert_wire_matches_ts(
        "Cancel (failed with error)",
        &serde_json::to_value(&failed_cancel).unwrap(),
        &ts_fields,
    );
}

#[test]
fn operation_kind_all_is_exhaustive_and_consistent() {
    let defs = Operation::definitions();
    let def_names: BTreeSet<&str> = defs.iter().map(|t| t.name.as_ref()).collect();

    assert_eq!(
        defs.len(),
        OperationKind::ALL.len(),
        "Operation::definitions() count must match OperationKind::ALL.len()"
    );

    for &kind in OperationKind::ALL {
        let name = kind.as_str();
        let js_name = kind.js_name();
        assert!(!name.is_empty(), "{kind:?}: as_str() must be non-empty");
        assert!(!js_name.is_empty(), "{kind:?}: js_name() must be non-empty");
        assert_eq!(
            OperationKind::from_name(name),
            Some(kind),
            "{kind:?}: from_name({name:?}) must round-trip"
        );
        assert!(
            def_names.contains(name),
            "{kind:?}: missing tool definition for `{name}` in Operation::definitions()"
        );
    }
}

#[test]
fn wire_edit_symbol_and_grep_symbols_match_ts() {
    let ts_block = emitted_alias_block();
    let edit_op_fields = extract_alias_fields(&ts_block, "EditOp");
    assert_eq!(edit_op_fields.get("symbol"), Some(&true));

    let specs = build_specs(&Operation::definitions());
    let edit_sig = specs
        .iter()
        .find(|s| s.op_name == OperationKind::Edit.as_str())
        .expect("Edit spec missing");
    assert!(
        edit_sig.ts_signature.contains("symbol?:string"),
        "Edit TS signature missing symbol?:string: {}",
        edit_sig.ts_signature
    );

    let grep_sig = specs
        .iter()
        .find(|s| s.op_name == OperationKind::Grep.as_str())
        .expect("Grep spec missing");
    assert!(
        grep_sig.ts_signature.contains("include_symbols?:boolean"),
        "Grep TS signature missing include_symbols?:boolean: {}",
        grep_sig.ts_signature
    );

    let grep_ret = return_ts_type(OperationKind::Grep);
    let grep_ret_fields = parse_ts_object_fields(grep_ret);
    assert!(grep_ret_fields.contains_key("matches"));
    let match_start = grep_ret
        .find("matches:{")
        .expect("Grep return type missing matches object")
        + "matches:".len();
    let match_end = grep_ret[match_start..]
        .find("}[]")
        .expect("Grep return type missing matches array end")
        + match_start
        + 1;
    let match_fields = parse_ts_object_fields(&grep_ret[match_start..match_end]);
    assert_eq!(match_fields.get("enclosing_symbol"), Some(&true));

    let sample_match = crate::files::SearchMatch {
        path: PathBuf::from("src/lib.rs"),
        line: Some(10),
        text: Some("let x = 1;".into()),
        line_truncated: Some(false),
        snippet: Some(">10: let x = 1;".into()),
        enclosing_symbol: Some("MyStruct::run".into()),
    };
    assert_wire_matches_ts(
        "Grep::SearchMatch",
        &serde_json::to_value(&sample_match).unwrap(),
        &match_fields,
    );
}
