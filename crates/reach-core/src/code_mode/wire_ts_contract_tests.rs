//! Contract tests verifying Reach MCP wire JSON matches rendered TypeScript declarations.

use super::*;
use crate::changes::{FileReceipt, Outcome, Receipt};
use crate::context::ErrorSnippet;
use crate::error::{Code, Failure};
use crate::files::{
    DiffFile, DirOutline, DirOutlineFile, Directory, DirectoryEntry, Encoding, LineEndingKind,
    MetadataFile, OutlineFile, PathFailure, ReadEntry, TextFile, UnchangedFile,
};
use crate::image::Image;
use crate::jobs::{Phase, Report, TaskOutput};
use crate::operation::{Operation, OperationKind};
use crate::results::{Info, MutationReply, ShellReply};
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
    resolve_ts_type_fields(ts_block, body)
}

fn resolve_ts_type_fields(ts_block: &str, expr: &str) -> BTreeMap<String, bool> {
    let mut fields = BTreeMap::new();
    for raw_part in expr.split('&') {
        let part = raw_part.trim();
        if part.starts_with('{') && part.ends_with('}') {
            fields.extend(parse_ts_object_fields(part));
        } else if let Some(inner) = part
            .strip_prefix("Partial<")
            .and_then(|s| s.strip_suffix('>'))
        {
            for (k, _) in extract_alias_fields(ts_block, inner.trim()) {
                fields.insert(k, true);
            }
        } else {
            fields.extend(extract_alias_fields(ts_block, part));
        }
    }
    fields
}

fn assert_wire_matches_ts(type_name: &str, value: &Value, ts_fields: &BTreeMap<String, bool>) {
    assert_wire_matches_ts_allowing_cold(type_name, value, ts_fields, &[]);
}

fn assert_wire_matches_ts_allowing_cold(
    type_name: &str,
    value: &Value,
    ts_fields: &BTreeMap<String, bool>,
    cold_omitted: &[&str],
) {
    let obj = value
        .as_object()
        .unwrap_or_else(|| panic!("{type_name}: expected JSON object, got {value}"));
    let json_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let ts_keys: BTreeSet<&str> = ts_fields.keys().map(String::as_str).collect();
    let required_ts_keys: BTreeSet<&str> = ts_fields
        .iter()
        .filter_map(|(k, optional)| (!optional).then_some(k.as_str()))
        .collect();

    let extra_in_json: Vec<&str> = json_keys
        .difference(&ts_keys)
        .copied()
        .filter(|k| !cold_omitted.contains(k))
        .collect();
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
        matched_by: None,
        total_lines: Some(10),
        line_delta: Some(0),
        edit_spans: Some(vec![crate::changes::EditSpan {
            start_line: 1,
            end_line: 1,
            delta: 0,
        }]),
        seam_preview: Some("1: new".into()),
        impact_hint: Some("impact: fn foo sig changed; callers(1): src/main.rs:4".into()),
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
        truncated: true,
        eof: true,
        next_symbols: Some(vec!["fn helper (L11-20)".into()]),
    });
    const FILE_ENTRY_COLD: &[&str] = &[
        "encoding",
        "line_endings",
        "long_lines_truncated",
        "from_sha256",
        "remaining_files",
        "metadata_only",
        "width",
        "height",
        "data_omitted",
    ];
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Text",
        &serde_json::to_value(&text).unwrap(),
        &ts_fields,
        FILE_ENTRY_COLD,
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
    let image_val = serde_json::to_value(&image).unwrap();
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Image",
        &image_val,
        &ts_fields,
        FILE_ENTRY_COLD,
    );
    assert_eq!(ts_fields.get("data"), Some(&true));
    let mut image_with_data = image_val.clone();
    image_with_data
        .as_object_mut()
        .unwrap()
        .insert("data".into(), Value::String("base64data".into()));
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Image (injected data)",
        &image_with_data,
        &ts_fields,
        FILE_ENTRY_COLD,
    );
    let mut image_omitted = image_val;
    image_omitted
        .as_object_mut()
        .unwrap()
        .insert("data_omitted".into(), Value::Bool(true));
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Image (injected data_omitted)",
        &image_omitted,
        &ts_fields,
        FILE_ENTRY_COLD,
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
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Metadata",
        &serde_json::to_value(&meta).unwrap(),
        &ts_fields,
        FILE_ENTRY_COLD,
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
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::Diff",
        &serde_json::to_value(&diff).unwrap(),
        &ts_fields,
        FILE_ENTRY_COLD,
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

    let dir_outline = ReadEntry::DirOutline(DirOutline {
        path: PathBuf::from("src"),
        files: vec![DirOutlineFile {
            path: PathBuf::from("src/main.rs"),
            language: "rust".into(),
            symbols: vec![OutlineSymbol {
                kind: "fn".into(),
                name: "run_app".into(),
                start_line: 1,
                end_line: 8,
                signature: "pub fn run_app()".into(),
                depth: 0,
            }],
            summary_only: false,
        }],
        remaining_files: vec![PathBuf::from("src/extra.rs")],
        truncated: true,
    });
    assert_wire_matches_ts_allowing_cold(
        "FileEntry::DirOutline",
        &serde_json::to_value(&dir_outline).unwrap(),
        &ts_fields,
        FILE_ENTRY_COLD,
    );
}

#[test]
fn wire_shell_res_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "ShellRes");

    let exited = ShellReply {
        exit_code: Some(1),
        stdout: "hello".into(),
        stderr: "err".into(),
        spill_key: Some("_out_1".into()),
        truncated: true,
        error_context: vec![ErrorSnippet {
            path: PathBuf::from("src/lib.rs"),
            sha256: "a".repeat(64),
            line: 10,
            start_line: 8,
            snippet: "fn foo() {}".into(),
        }],
        hint: Some("use bash syntax".into()),
        error: Some(sample_failure()),
    };
    assert_wire_matches_ts(
        "ShellRes (all optional fields)",
        &serde_json::to_value(&exited).unwrap(),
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
        not_found: false,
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
                not_found: false,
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
                not_found: false,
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
fn wire_proc_rec_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = extract_alias_fields(&ts_block, "ProcRec");

    let rec = terminal::Record {
        terminal_id: Uuid::nil(),
        pty: true,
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
        screen: Some(Box::new(crate::terminal_output::Screen {
            version: "v1".into(),
            rows: 24,
            cols: 80,
            cursor: (0, 0),
            cursor_visible: true,
            alternate_screen: true,
            start_row: 0,
            lines: vec!["boom".into()],
            next_row: Some(1),
            scrollback: vec!["prev".into()],
        })),
        stream: Some(Box::new(crate::terminal_output::Stream {
            text: Some("boom".into()),
            data_base64: Some("Ym9vbQ==".into()),
            next_cursor: 4,
            oldest_cursor: 0,
            end_cursor: 4,
            gap: Some(crate::terminal_output::Gap { from: 0, to: 1 }),
            has_more: true,
        })),
    };
    assert_wire_matches_ts("ProcRec", &serde_json::to_value(&rec).unwrap(), &ts_fields);

    let screen_fields = extract_alias_fields(&ts_block, "ProcScreen");
    assert_wire_matches_ts_allowing_cold(
        "ProcScreen",
        &serde_json::to_value(rec.screen.as_ref().unwrap()).unwrap(),
        &screen_fields,
        &[
            "cursor_visible",
            "alternate_screen",
            "start_row",
            "next_row",
        ],
    );
    let stream_fields = extract_alias_fields(&ts_block, "ProcStream");
    assert_wire_matches_ts_allowing_cold(
        "ProcStream",
        &serde_json::to_value(rec.stream.as_ref().unwrap()).unwrap(),
        &stream_fields,
        &["data_base64", "oldest_cursor", "end_cursor"],
    );

    let read_fields = extract_alias_fields(&ts_block, "ProcReadRes");
    let read_receipt = terminal::ReadReceipt {
        id: rec.proc_id(),
        pty: true,
        state: terminal::State::Exited,
        exit_code: Some(1),
        error: Some(sample_failure()),
        screen: rec.screen.as_deref().cloned(),
        stream: rec.stream.as_deref().cloned(),
        terminal: rec,
        idle_ms: 0,
        dropped_bytes: 0,
        end_cursor: 0,
        wait_for_matched: Some(true),
        waited_ms: 6_000,
        delta_bytes: 4_198,
        delta_lines: 84,
    };
    assert_wire_matches_ts_allowing_cold(
        "ProcReadRes",
        &serde_json::to_value(&read_receipt).unwrap(),
        &read_fields,
        &[
            "idle_ms",
            "dropped_bytes",
            "waited_ms",
            "delta_bytes",
            "delta_lines",
        ],
    );

    // Zero `any` allowed in proc_open / proc_read / proc_send signatures and aliases.
    let specs = build_specs(&Operation::definitions());
    for op in ["ProcOpen", "ProcRead", "ProcSend"] {
        let sig = &specs
            .iter()
            .find(|s| s.op_name == op)
            .expect("proc spec missing")
            .ts_signature;
        assert!(
            !sig.contains("any"),
            "{op} TS signature must not contain any: {sig}"
        );
    }
    for alias in ["ProcScreen", "ProcStream", "ProcRec", "ProcReadRes"] {
        let line = ts_block
            .lines()
            .find(|l| l.starts_with(&format!("type {alias}=")))
            .expect("proc alias missing");
        assert!(
            !line.contains("any"),
            "{alias} TS alias must not contain any: {line}"
        );
    }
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
        js_engine: "v8",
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
fn wire_proc_send_matches_ts_declaration() {
    let ts_block = emitted_alias_block();
    let ts_fields = resolve_ts_type_fields(&ts_block, return_ts_type(OperationKind::ProcSend));
    let receipt = terminal::SendReceipt {
        id: format!("p_{}", Uuid::nil()),
        delivery: Some(terminal::Delivery::Written),
        resized: true,
        eof_sent: true,
        error: Some(sample_failure()),
        state: Some(terminal::State::Running),
        exit_code: Some(0),
        screen: None,
        stream: None,
        conpty_newline_rewritten: true,
        wait_for_matched: Some(true),
    };
    assert_wire_matches_ts_allowing_cold(
        "ProcSend",
        &serde_json::to_value(&receipt).unwrap(),
        &ts_fields,
        &["resized", "eof_sent", "conpty_newline_rewritten"],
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
    // `symbol` is demoted to help("edit") / full_ts_signature to keep hot EditOp lean.
    assert!(!edit_op_fields.contains_key("symbol"));

    let specs = build_specs(&Operation::definitions());
    let edit_sig = specs
        .iter()
        .find(|s| s.op_name == OperationKind::Edit.as_str())
        .expect("Edit spec missing");
    assert!(
        edit_sig.ts_signature.contains("FileEdit")
            && edit_sig.full_ts_signature.contains("symbol?:string"),
        "Edit TS signature/full_ts_signature mismatch: hot={} full={}",
        edit_sig.ts_signature,
        edit_sig.full_ts_signature
    );

    let grep_sig = specs
        .iter()
        .find(|s| s.op_name == OperationKind::Grep.as_str())
        .expect("Grep spec missing");
    assert!(
        !grep_sig.ts_signature.contains("include_symbols?:boolean")
            && grep_sig.ts_signature.contains("/*more: help()*/")
            && grep_sig
                .full_ts_signature
                .contains("include_symbols?:boolean"),
        "Grep should demote include_symbols to help() while keeping it in full_ts_signature: hot={} full={}",
        grep_sig.ts_signature,
        grep_sig.full_ts_signature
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
        bytes: None,
        mtime_unix: None,
    };
    assert_wire_matches_ts_allowing_cold(
        "Grep::SearchMatch",
        &serde_json::to_value(&sample_match).unwrap(),
        &match_fields,
        &["line_truncated"],
    );
}

#[test]
fn v211_hot_signatures_hoist_wait_for_and_tips_document_auto_mkdir() {
    let ts_block = emitted_alias_block();
    assert!(
        ts_block.contains(
            "type Cmd={command?:string;argv?:string[];shell?:ShellKind;env?:Record<string,string>};"
        ),
        "Cmd alias must be hoisted for shell & proc_open:\n{ts_block}"
    );
    assert!(
        ts_block.contains(r#"type ProcWait={id:string;wait_ms?:number;wait_for?:string;view?:"screen"|"stream"|"both"};"#),
        "ProcWait alias must be hoisted for proc_read & proc_send:\n{ts_block}"
    );

    let specs = build_specs(&Operation::definitions());
    let proc_read = specs
        .iter()
        .find(|s| s.op_name == "ProcRead")
        .expect("ProcRead spec");
    assert!(
        proc_read.ts_signature.contains("ProcWait")
            && proc_read.ts_signature.contains("/*more: help()*/"),
        "proc_read hot sig must use ProcWait and /*more: help()*/: {}",
        proc_read.ts_signature
    );
    for cold_param in [
        "since_screen",
        "expected_screen",
        "start_row",
        "rows",
        "limit",
        "encoding",
    ] {
        assert!(
            !proc_read.ts_signature.contains(cold_param),
            "proc_read hot sig should demote {cold_param} to help(): {}",
            proc_read.ts_signature
        );
        assert!(
            proc_read.full_ts_signature.contains(cold_param),
            "proc_read full_ts_signature must keep {cold_param}: {}",
            proc_read.full_ts_signature
        );
    }

    let proc_send = specs
        .iter()
        .find(|s| s.op_name == "ProcSend")
        .expect("ProcSend spec");
    assert!(
        proc_send.ts_signature.contains("ProcWait")
            && proc_send
                .ts_signature
                .contains("Promise<ProcReadRes&{delivery?:string}>")
            && !proc_send.ts_signature.contains("encoding?")
            && !proc_send.ts_signature.contains("ctrl?:")
            && !proc_send.ts_signature.contains("resize?:"),
        "proc_send hot sig must use ProcWait + ProcReadRes and demote cold flags: {}",
        proc_send.ts_signature
    );
    assert!(
        proc_send.full_ts_signature.contains("encoding?")
            && proc_send.full_ts_signature.contains("ctrl?:")
            && proc_send.full_ts_signature.contains("resize?:"),
        "proc_send full_ts_signature must keep cold flags: {}",
        proc_send.full_ts_signature
    );

    let desc = render_tool_description("Exec", &specs, false);
    assert!(
        desc.contains("proc_send(wait_ms, wait_for?)") && desc.contains("(Wait/Cancel c_*/p_*)"),
        "SHELL_TIP must stay concise and mention spill/Wait/Cancel: {desc}"
    );
    assert!(
        desc.contains("write auto-mkdir;"),
        "MUTATION_TIP must mention write auto-mkdir: {desc}"
    );
}

#[test]
fn v212_default_yield_60s_and_proc_send_close_signature() {
    assert_eq!(DEFAULT_YIELD_TIME_MS, 60_000);
    let specs = build_specs(&Operation::definitions());
    let proc_send = specs
        .iter()
        .find(|s| s.op_name == "ProcSend")
        .expect("ProcSend spec");
    assert!(
        proc_send
            .ts_signature
            .contains("eof?:boolean;close?:boolean"),
        "proc_send hot sig must expose close?:boolean after eof?:boolean: {}",
        proc_send.ts_signature
    );
    assert!(
        proc_send.full_ts_signature.contains("close?:boolean"),
        "proc_send full_ts_signature must include close?:boolean: {}",
        proc_send.full_ts_signature
    );
}

#[test]
fn w2c_read_opts_pattern_and_load_query_contract() {
    let ts_block = emitted_alias_block();
    let read_opts_fields = extract_alias_fields(&ts_block, "ReadOpts");
    assert_eq!(
        read_opts_fields.get("pattern"),
        Some(&true),
        "ReadOpts must expose unified optional pattern?:string"
    );
    assert_eq!(read_opts_fields.get("outline"), Some(&true));
    assert!(
        !read_opts_fields.contains_key("symbol"),
        "ReadOpts should demote symbol to help()"
    );

    let specs = build_specs(&Operation::definitions());
    let read_spec = specs
        .iter()
        .find(|s| s.op_name == OperationKind::Read.as_str())
        .expect("Read spec");
    assert!(
        read_spec.full_ts_signature.contains("pattern?:string;")
            && read_spec.full_ts_signature.contains("outline?:boolean;"),
        "Read full_ts_signature must include outline?:boolean and pattern?:string: {}",
        read_spec.full_ts_signature
    );
    assert!(
        !read_spec.full_ts_signature.contains("download_ticket"),
        "Read must no longer expose duplicate download_ticket: {}",
        read_spec.full_ts_signature
    );

    let desc = render_tool_description("Exec", &specs, false);
    assert!(
        desc.contains("load(k,{jq?,query?,section?,grep?})"),
        "Exec prompt must document load jq/query?: {desc}"
    );
    assert!(
        desc.contains(
            r#"verbose>=2KiB auto-compacts w/ raw in load("_out_N"); compact:false disables"#
        ),
        "SHELL_TIP must document default auto-compact with boolean toggle: {desc}"
    );
    assert!(
        desc.contains("path:L1-L2,L3-L4/-N"),
        "read tip must document multi-range syntax: {desc}"
    );
}

#[test]
fn every_inner_tool_property_has_param_doc_and_prunes_legacy_duplicates() {
    let defs = Operation::definitions();
    let specs = build_specs(&defs);
    for spec in &specs {
        let def = defs.iter().find(|d| d.name == spec.op_name).unwrap();
        let prop_count = def
            .input_schema
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .map_or(0, |m| m.len());
        assert_eq!(
            spec.params.len(),
            prop_count,
            "Tool `{}` has undocumented schema properties (documented={}, total={}): {:?}",
            spec.op_name,
            spec.params.len(),
            prop_count,
            spec.params
        );
    }

    let proc_open = specs.iter().find(|s| s.op_name == "ProcOpen").unwrap();
    assert!(!proc_open.full_ts_signature.contains("program?:"));
    assert!(!proc_open.full_ts_signature.contains("args?:"));

    let proc_read = specs.iter().find(|s| s.op_name == "ProcRead").unwrap();
    assert!(!proc_read.full_ts_signature.contains("screen?:boolean"));

    let read_spec = specs.iter().find(|s| s.op_name == "Read").unwrap();
    assert!(!read_spec.full_ts_signature.contains("encoding?:"));

    let shell_spec = specs.iter().find(|s| s.op_name == "Shell").unwrap();
    assert!(
        shell_spec.ts_signature.contains("Cmd&")
            && shell_spec.ts_signature.contains("timeout_ms?:number")
            && shell_spec.ts_signature.contains("compact?:boolean")
            && !shell_spec.ts_signature.contains("timeout_s")
            && !shell_spec.ts_signature.contains("quiet?:")
            && !shell_spec.ts_signature.contains("raw_ansi?:"),
        "Shell hot sig must unify Cmd, timeout_ms, compact?:boolean and demote quiet/raw_ansi: {}",
        shell_spec.ts_signature
    );
    assert!(
        shell_spec.full_ts_signature.contains("timeout_ms?:number")
            && shell_spec.full_ts_signature.contains("compact?:boolean")
            && shell_spec.full_ts_signature.contains("quiet?:boolean")
            && shell_spec.full_ts_signature.contains("raw_ansi?:boolean"),
        "Shell full_ts_signature mismatch: {}",
        shell_spec.full_ts_signature
    );

    let proc_open_hot = specs.iter().find(|s| s.op_name == "ProcOpen").unwrap();
    assert!(
        proc_open_hot.ts_signature.contains("string|string[]|(Cmd&"),
        "ProcOpen hot sig must mirror Shell's Cmd shorthand: {}",
        proc_open_hot.ts_signature
    );

    let grep_spec = specs.iter().find(|s| s.op_name == "Grep").unwrap();
    assert!(
        grep_spec.ts_signature.contains("/*or type:rust|ts|py...*/"),
        "{}",
        grep_spec.ts_signature
    );

    // Outer prompt must surface `cd(dir)`, `jq?`, and direct-return auto-AST nudge.
    let desc = render_tool_description("Exec", &specs, false);
    assert!(
        desc.contains("cd(dir)"),
        "missing cd(dir) in prompt: {desc}"
    );
    assert!(desc.contains("jq?"), "missing jq? in prompt: {desc}");
    assert!(
        !desc.contains("apply_patch"),
        "removed apply_patch still in prompt: {desc}"
    );
    assert!(
        !desc.contains("git("),
        "removed git still in prompt: {desc}"
    );
    assert!(
        !desc.contains("rename("),
        "removed rename still in prompt: {desc}"
    );

    // Outer Markdown code fences are auto-stripped without touching real JS template literals.
    let fenced = parse_exec_source("```ts\nconst x = 1;\nreturn x;\n```", None, None).unwrap();
    assert_eq!(fenced.code.trim(), "const x = 1;\nreturn x;");
    let bare_fenced = parse_exec_source("```\nreturn 42;\n```", None, None).unwrap();
    assert_eq!(bare_fenced.code.trim(), "return 42;");
    let non_js_fence = parse_exec_source("```json\n{\"a\": 1}\n```", None, None).unwrap();
    assert!(non_js_fence.code.starts_with("```json"));
}

#[test]
fn wire_ts_contract_holds_across_all_dialects_and_lean_skeleton() {
    use crate::operation::dialect::DialectKind;
    use crate::types::PromptStyle;

    let defs = Operation::definitions();
    for dialect in DialectKind::ALL {
        let specs = super::build_specs_for_dialect(&defs, dialect);
        assert_eq!(specs.len(), OperationKind::ALL.len());
        let overlay = dialect.overlay();

        for style in [PromptStyle::Guided, PromptStyle::Lean] {
            let rendered = super::render_tool_description_with_options(
                "Exec",
                &specs,
                false,
                None,
                crate::ShellKind::Auto,
                PromptMode::Code,
                None,
                dialect,
                style,
                false,
            );
            assert!(rendered.contains("Params match native tools; Reach extensions below."));
            let cwd_field = overlay.inner_param(OperationKind::Shell, "cwd");
            assert!(
                rendered.contains(&format!("// All: {cwd_field}?.")),
                "missing hoisted cwd comment for {dialect:?}: {rendered}"
            );
            let cmd_field = overlay.inner_param(OperationKind::Shell, "command");
            assert!(
                rendered.contains(&format!("type Cmd={{{cmd_field}?:string;")),
                "missing projected Cmd alias for {dialect:?}: {rendered}"
            );
            let old_field = overlay.inner_param(OperationKind::Edit, "old_string");
            let new_field = overlay.inner_param(OperationKind::Edit, "new_string");
            assert!(
                rendered.contains(&format!("type EditOp={{{old_field}?:string;"))
                    && rendered.contains(&format!("{new_field}:string;")),
                "missing projected EditOp alias for {dialect:?}: {rendered}"
            );
            let path_field = overlay.inner_param(OperationKind::Edit, "path");
            assert!(
                rendered.contains(&format!(
                    "type FileEdit=Partial<EditOp>&{{{path_field}:string;"
                )),
                "missing projected FileEdit alias for {dialect:?}: {rendered}"
            );
            if style == PromptStyle::Guided {
                assert!(rendered.contains("// 1) Fan-out"));
                assert!(rendered.contains("// 5) Event-driven proc"));
            } else {
                assert!(!rendered.contains("// 1) Fan-out"));
            }
        }
    }
}
