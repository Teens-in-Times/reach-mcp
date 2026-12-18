//! LLM-native compact plain-text rendering for MCP `content[0].text`.
//! Programmatic clients still receive typed JSON via `structuredContent`.
use crate::{
    changes::{FileReceipt, Outcome, Receipt},
    error::{Code, Failure},
    files::{
        Directory, Encoding, LineEndingKind, MetadataFile, OutlineFile, ReadBatch, ReadEntry,
        SearchMatch, SearchResult, TextFile,
    },
    image::Image,
    jobs::{Data, LivePreview, Page, Phase, PollReport, Report},
    journal::{Inspection, Version},
    operation::Reply,
    results::{
        CommandOutput, Info, InputReceipt, MutationReply, RecoveryReply, TaskOutput, TasksReply,
        TerminalList,
    },
    terminal::{Delivery, ReadReceipt, Record as TerminalRecord, State as TermState},
    terminal_output::{Screen, Stream},
};
use std::{borrow::Cow, collections::BTreeMap, fmt::Write, path::Path};

pub fn display_path(path: &Path) -> Cow<'_, str> {
    let cleaned = crate::policy::clean_path(path);
    Cow::Owned(cleaned.to_string_lossy().into_owned())
}

fn rel_slash(path: &Path) -> Cow<'_, str> {
    let s = path.to_string_lossy();
    if s.contains('\\') {
        Cow::Owned(s.replace('\\', "/"))
    } else {
        s
    }
}

fn human_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n}B")
    } else if n < 1024 * 1024 {
        format!("{:.1}KB", n as f64 / 1024.0)
    } else {
        format!("{:.1}MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn push_nonempty_block(out: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str(text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
}

fn push_text_format_meta(
    meta: &mut Vec<String>,
    encoding: Encoding,
    line_endings: Option<LineEndingKind>,
) {
    if matches!(encoding, Encoding::Utf8Bom) {
        meta.push("utf8_bom".into());
    }
    match line_endings {
        Some(LineEndingKind::Mixed) => meta.push("mixed".into()),
        Some(LineEndingKind::Crlf) => meta.push("crlf".into()),
        Some(LineEndingKind::LoneCr) => meta.push("lone_cr".into()),
        None => {}
    }
}

fn code_name(c: Code) -> &'static str {
    match c {
        Code::InvalidArguments => "invalid_arguments",
        Code::PermissionDenied => "permission_denied",
        Code::NotFound => "not_found",
        Code::Conflict => "conflict",
        Code::AmbiguousMatch => "ambiguous_match",
        Code::UnsupportedEncoding => "unsupported_encoding",
        Code::CapacityExceeded => "capacity_exceeded",
        Code::InvalidState => "invalid_state",
        Code::CursorInvalid => "cursor_invalid",
        Code::Io => "io",
        Code::Internal => "internal",
        Code::ExecutionFailed => "execution_failed",
        Code::Interrupted => "interrupted",
        Code::DurabilityLost => "durability_lost",
        Code::OutputExpired => "output_expired",
    }
}

fn term_state_name(s: TermState) -> &'static str {
    match s {
        TermState::Starting => "starting",
        TermState::Running => "running",
        TermState::Closing => "closing",
        TermState::Exited => "exited",
        TermState::Closed => "closed",
        TermState::IdleExpired => "idle_expired",
        TermState::Interrupted => "interrupted",
    }
}

fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Planned => "planned",
        Outcome::Applied => "applied",
        Outcome::NotAttempted => "not_attempted",
        Outcome::Failed => "failed",
        Outcome::RolledBack => "rolled_back",
        Outcome::RollbackFailed => "rollback_failed",
    }
}

fn delivery_name(d: Delivery) -> &'static str {
    match d {
        Delivery::Queued => "queued",
        Delivery::Written => "written",
        Delivery::Unknown => "unknown",
    }
}

pub fn failure(err: &Failure) -> String {
    format!(
        "[Error: {}] {}\nHint: {}",
        code_name(err.code),
        err.message,
        err.recovery
    )
}

pub fn reply(reply: &Reply) -> String {
    match reply {
        Reply::Read(entry) => {
            let mut out = String::new();
            render_read_entry(&mut out, entry);
            out.trim_end_matches('\n').to_owned()
        }
        Reply::ReadMany(b) => render_read(b),
        Reply::Glob(r) => render_glob(r),
        Reply::Grep(r) => render_grep(r),
        Reply::Shell(s) => render_report(&s.0),
        Reply::Cancel(r) => render_report(&r.0),
        Reply::Tasks(t) => render_tasks(t),
        Reply::Poll(p) => render_poll(p),
        Reply::Input(r) => render_input(r),
        Reply::Info(i) => render_info(i),
        Reply::TerminalOpen(r) | Reply::TerminalResize(r) | Reply::TerminalClose(r) => {
            render_terminal(r)
        }
        Reply::TerminalRead(r) => render_terminal_read(r),
        Reply::TerminalInput(r) => render_terminal_input(r),
        Reply::Terminals(l) => render_terminals(l),
        Reply::Recover(r) => render_recovery(r),
        Reply::Write(m)
        | Reply::Edit(m)
        | Reply::ApplyPatch(m)
        | Reply::Delete(m)
        | Reply::Rename(m) => render_mutation(m),
    }
}

fn render_read(batch: &ReadBatch) -> String {
    let mut out = String::new();
    for (idx, entry) in batch.files.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        render_read_entry(&mut out, entry);
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_read_metadata(out: &mut String, m: &MetadataFile) {
    let mut meta = vec![
        "metadata".to_string(),
        format!("{} lines", m.total_lines),
        human_bytes(m.bytes as u64),
    ];
    push_text_format_meta(&mut meta, m.encoding, m.line_endings);
    meta.push(format!("v={}", crate::changes::short_hash(&m.sha256)));
    let _ = writeln!(
        out,
        "=== {} ({}) ===",
        display_path(&m.path),
        meta.join(", ")
    );
}

fn render_read_outline(out: &mut String, o: &OutlineFile) {
    let trunc = if o.truncated { ", truncated" } else { "" };
    let _ = writeln!(
        out,
        "=== {} (outline {}, {} lines, {} symbols{}, v={}) ===",
        display_path(&o.path),
        o.language,
        o.total_lines,
        o.symbols.len(),
        trunc,
        crate::changes::short_hash(&o.sha256)
    );
    for sym in &o.symbols {
        let indent = "  ".repeat(sym.depth);
        let label = if sym.signature.is_empty() {
            format!("{} {}", sym.kind, sym.name)
        } else {
            sym.signature.clone()
        };
        let _ = writeln!(out, "L{}-{}  {indent}{label}", sym.start_line, sym.end_line);
    }
}

fn render_read_text(out: &mut String, f: &TextFile) {
    let mut meta = vec![format!("{} lines", f.total_lines)];
    if let Some(next) = f.next_offset {
        meta.push(format!("next_offset={next}"));
    }
    push_text_format_meta(&mut meta, f.encoding, f.line_endings);
    if f.long_lines_truncated {
        meta.push("long_lines_truncated".into());
    }
    meta.push(format!("v={}", crate::changes::short_hash(&f.sha256)));
    let _ = writeln!(
        out,
        "=== {} ({}) ===",
        display_path(&f.path),
        meta.join(", ")
    );
    push_nonempty_block(out, &f.text);
}

fn render_read_directory(out: &mut String, d: &Directory) {
    let trunc = if d.truncated { ", truncated" } else { "" };
    let _ = writeln!(
        out,
        "=== {}/ ({} entries{}) ===",
        display_path(&d.path),
        d.entries.len(),
        trunc
    );
    for e in &d.entries {
        if e.directory {
            let _ = writeln!(out, "{}/", e.name);
        } else if let Some(bytes) = e.bytes {
            let _ = writeln!(out, "{} ({})", e.name, human_bytes(bytes));
        } else {
            let _ = writeln!(out, "{}", e.name);
        }
    }
}

fn render_read_entry(out: &mut String, entry: &ReadEntry) {
    match entry {
        ReadEntry::Metadata(m) => render_read_metadata(out, m),
        ReadEntry::Unchanged(u) => {
            let _ = writeln!(
                out,
                "=== {} (unchanged, {} lines, v={}) ===",
                display_path(&u.path),
                u.total_lines,
                crate::changes::short_hash(&u.sha256)
            );
        }
        ReadEntry::Diff(d) => {
            let _ = writeln!(
                out,
                "=== {} (diff v={} -> v={}, +{}/-{}, {} lines) ===",
                display_path(&d.path),
                crate::changes::short_hash(&d.from_sha256),
                crate::changes::short_hash(&d.sha256),
                d.added_lines,
                d.removed_lines,
                d.total_lines
            );
            push_nonempty_block(out, &d.diff);
        }
        ReadEntry::Outline(o) => render_read_outline(out, o),
        ReadEntry::Text(f) => render_read_text(out, f),
        ReadEntry::Directory(d) => render_read_directory(out, d),
        ReadEntry::Image(i) => {
            let _ = writeln!(out, "{}", render_image(i));
        }
        ReadEntry::Error(e) => {
            let _ = writeln!(
                out,
                "=== {} [Error: {}] {} ===",
                display_path(&e.path),
                code_name(e.error.code),
                e.error.message
            );
            if !e.error.recovery.is_empty() {
                let _ = writeln!(out, "Hint: {}", e.error.recovery);
            }
        }
    }
}

fn push_search_header(out: &mut String, kind: &str, unit: &str, r: &SearchResult) {
    let _ = write!(
        out,
        "# {kind} {} ({} {unit}",
        display_path(&r.root),
        r.matches.len()
    );
    if r.truncated {
        out.push_str(", truncated");
    }
    if r.skipped > 0 {
        let _ = write!(out, ", skipped={}", r.skipped);
    }
    out.push_str(")\n");
}

fn render_glob(r: &SearchResult) -> String {
    let mut out = String::new();
    push_search_header(&mut out, "Glob", "files", r);
    for m in &r.matches {
        let _ = writeln!(out, "{}", rel_slash(&m.path));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_grep_match_line(
    out: &mut String,
    path: &str,
    m: &SearchMatch,
    file_hashes: &BTreeMap<String, String>,
) {
    if let Some(snippet) = m.snippet.as_deref() {
        let _ = writeln!(out, "{snippet}");
        return;
    }
    match (m.line, m.text.as_deref()) {
        (Some(line), Some(text)) => {
            let trunc = if m.line_truncated == Some(true) {
                " [truncated]"
            } else {
                ""
            };
            let _ = writeln!(out, "{path}:{line}: {text}{trunc}");
        }
        _ => {
            if let Some(h) = file_hashes.get(path) {
                let _ = writeln!(out, "{path} (v={h})");
            } else {
                let _ = writeln!(out, "{path}");
            }
        }
    }
}

fn render_grep(r: &SearchResult) -> String {
    let mut out = String::new();
    push_search_header(&mut out, "Grep", "matches", r);
    let has_context = r.matches.iter().any(|m| m.snippet.is_some());
    let mut last_path: Option<&Path> = None;
    for (idx, m) in r.matches.iter().enumerate() {
        let same_file = last_path == Some(m.path.as_path());
        if has_context && idx > 0 && same_file {
            out.push_str("--\n");
        }
        let path = rel_slash(&m.path);
        if !same_file && m.line.is_some() {
            if let Some(h) = r.file_hashes.get(path.as_ref()) {
                let _ = writeln!(out, "=== {path} (v={h}) ===");
            } else if m.snippet.is_some() {
                let _ = writeln!(out, "=== {path} ===");
            }
        }
        last_path = Some(m.path.as_path());
        render_grep_match_line(&mut out, path.as_ref(), m, &r.file_hashes);
    }
    out.trim_end_matches('\n').to_owned()
}

struct CommandStream<'a> {
    label: &'static str,
    unit: &'static str,
    middle_hint: &'static str,
    show_header: bool,
    text: &'a str,
    tail: Option<&'a str>,
    total_bytes: u64,
    next_offset: u64,
}

fn render_command_stream(out: &mut String, task_id: uuid::Uuid, s: CommandStream<'_>) {
    let has_more = s.total_bytes > s.next_offset;
    if s.text.is_empty() && s.tail.is_none() && !has_more {
        return;
    }
    if s.show_header {
        let _ = writeln!(out, "--- {} ---", s.label);
    }
    push_nonempty_block(out, s.text);
    if let Some(tail) = s.tail {
        let omitted = s
            .total_bytes
            .saturating_sub(s.next_offset)
            .saturating_sub(tail.len() as u64);
        let _ = writeln!(
            out,
            "... [{omitted} {} omitted; Tasks(task_id={task_id}, {}_offset={}){}] ...",
            s.unit, s.label, s.next_offset, s.middle_hint
        );
        out.push_str(tail);
        if !tail.ends_with('\n') {
            out.push('\n');
        }
    } else if has_more {
        let omitted = s.total_bytes.saturating_sub(s.next_offset);
        let _ = writeln!(
            out,
            "... [{omitted} {} truncated; Tasks(task_id={task_id}, {}_offset={})] ...",
            s.unit, s.label, s.next_offset
        );
    }
}

fn render_command(out: &mut String, task_id: uuid::Uuid, c: &CommandOutput) {
    let both = !c.stdout.is_empty() && !c.stderr.is_empty();
    render_command_stream(
        out,
        task_id,
        CommandStream {
            label: "stdout",
            unit: "bytes",
            middle_hint: " for middle",
            show_header: both,
            text: &c.stdout,
            tail: c.stdout_tail.as_deref(),
            total_bytes: c.stdout_bytes,
            next_offset: c.stdout_next_offset,
        },
    );
    render_command_stream(
        out,
        task_id,
        CommandStream {
            label: "stderr",
            unit: "stderr bytes",
            middle_hint: "",
            show_header: true,
            text: &c.stderr,
            tail: c.stderr_tail.as_deref(),
            total_bytes: c.stderr_bytes,
            next_offset: c.stderr_next_offset,
        },
    );
    let mut notes = Vec::new();
    if c.stdout_encoding_errors {
        notes.push("stdout_encoding_errors (use Tasks encoding=base64)");
    }
    if c.stderr_encoding_errors {
        notes.push("stderr_encoding_errors (use Tasks encoding=base64)");
    }
    if c.logs_truncated {
        notes.push("logs_truncated (>16MiB)");
    }
    if !notes.is_empty() {
        let _ = writeln!(out, "[notes: {}]", notes.join("; "));
    }
    if let Some(h) = c.hint.as_deref() {
        let _ = writeln!(out, "hint: {h}");
    }
    render_error_context(out, &c.error_context);
}

fn render_error_context(out: &mut String, snippets: &[crate::context::ErrorSnippet]) {
    if snippets.is_empty() {
        return;
    }
    out.push_str("--- Error Context (auto-attached) ---\n");
    for s in snippets {
        let _ = writeln!(
            out,
            "{} (v={}) around L{}:",
            rel_slash(&s.path),
            s.sha256,
            s.line
        );
        out.push_str(&s.snippet);
        if !s.snippet.ends_with('\n') {
            out.push('\n');
        }
    }
}

fn render_file_receipt(out: &mut String, f: &FileReceipt) {
    let _ = write!(out, "{} {}", outcome_name(f.outcome), display_path(&f.path));
    if matches!(f.outcome, Outcome::Planned | Outcome::Applied) {
        if let Some(sha) = &f.sha256 {
            let _ = write!(out, " v={}", crate::changes::short_hash(sha));
        } else if f.before_sha256.is_some() {
            out.push_str(" (deleted)");
        }
    }
    if f.added_lines > 0 || f.removed_lines > 0 {
        let _ = write!(out, " (+{}/-{})", f.added_lines, f.removed_lines);
    }
    if let Some(err) = &f.error {
        let _ = write!(out, " [Error: {}] {}", code_name(err.code), err.message);
    }
    out.push('\n');
    if !f.diff.is_empty() {
        push_nonempty_block(out, &f.diff);
        if f.diff_truncated {
            out.push_str("[diff truncated]\n");
        }
    }
}

fn render_receipt(out: &mut String, r: &Receipt) {
    for f in &r.files {
        render_file_receipt(out, f);
    }
    if let Some(err) = &r.error {
        let _ = writeln!(out, "{}", failure(err));
    }
}

fn render_task_output(out: &mut String, task_id: uuid::Uuid, res: &TaskOutput) {
    match res {
        TaskOutput::Command(c) => render_command(out, task_id, c),
        TaskOutput::Files(rc) => render_receipt(out, rc),
    }
}

fn render_live_phase(
    out: &mut String,
    status: &str,
    task_id: uuid::Uuid,
    live: Option<&LivePreview>,
) {
    if let Some(live) = live {
        let _ = writeln!(
            out,
            "Still {status} ({:.1}s, stdout={}, stderr={}); call Tasks(task_id={task_id}, wait_seconds=30).",
            live.elapsed_ms as f64 / 1000.0,
            human_bytes(live.stdout_bytes),
            human_bytes(live.stderr_bytes),
        );
        if !live.stdout_tail.is_empty() {
            out.push_str("--- stdout (live tail) ---\n");
            push_nonempty_block(out, &live.stdout_tail);
        }
        if !live.stderr_tail.is_empty() {
            out.push_str("--- stderr (live tail) ---\n");
            push_nonempty_block(out, &live.stderr_tail);
        }
    } else {
        let _ = writeln!(
            out,
            "Still {status}; call Tasks(task_id={task_id}, wait_seconds=10)."
        );
    }
}

fn render_report(r: &Report) -> String {
    let mut out = String::new();
    let status = crate::jobs::wire_status(r.tool, r.phase.status());
    let _ = write!(out, "[{} {status}", r.tool.name());
    if let Some(code) = r.phase.command().and_then(|c| c.exit_code) {
        let _ = write!(out, " exit={code}");
    }
    let _ = write!(out, " task={}", r.task_id);
    if r.recovery_available {
        out.push_str(" recovery");
    }
    out.push_str("]\n");
    match &r.phase {
        Phase::Queued | Phase::Running => {
            render_live_phase(&mut out, status, r.task_id, r.live.as_deref());
        }
        Phase::Completed { result } => render_task_output(&mut out, r.task_id, result),
        Phase::Failed { error, result } | Phase::Unknown { error, result } => {
            let receipt_has_error = matches!(
                result,
                Some(TaskOutput::Files(rc)) if rc.error.is_some()
            );
            if let Some(res) = result {
                render_task_output(&mut out, r.task_id, res);
            }
            if !receipt_has_error {
                let _ = writeln!(out, "{}", failure(error));
            }
        }
        Phase::Cancelled {
            result,
            not_started,
        } => {
            if *not_started {
                out.push_str("Cancelled before start.\n");
            }
            if let Some(c) = result {
                render_command(&mut out, r.task_id, c);
            }
        }
        Phase::TimedOut { result } => {
            render_command(&mut out, r.task_id, result);
            out.push_str("Command timed out and its process tree was terminated.\n");
        }
        Phase::Interrupted { error } => {
            let _ = writeln!(out, "{}", failure(error));
        }
        Phase::Expired {} => {
            out.push_str("Task payload expired; retry identity retained.\n");
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_tasks(t: &TasksReply) -> String {
    match t {
        TasksReply::Task(r) => render_report(r),
        TasksReply::List(l) => {
            let mut out = format!("# Tasks ({}/{})\n", l.tasks.len(), l.total);
            for s in &l.tasks {
                let _ = writeln!(
                    out,
                    "{} {} {} {}",
                    s.task_id,
                    s.tool.name(),
                    crate::jobs::wire_status(s.tool, s.status),
                    display_path(&s.cwd)
                );
            }
            out.trim_end_matches('\n').to_owned()
        }
    }
}

fn render_page(out: &mut String, label: &str, p: &Page) {
    let empty = match &p.data {
        Data::Text { text, .. } => text.is_empty(),
        Data::Base64 { data_base64 } => data_base64.is_empty(),
    };
    if empty && !p.has_more && p.available_bytes == 0 {
        return;
    }
    let _ = write!(
        out,
        "--- {label} (next={}/{}",
        p.next_offset, p.available_bytes
    );
    if p.has_more {
        out.push_str(", has_more");
    }
    if p.truncated == Some(true) {
        out.push_str(", truncated");
    }
    if let Data::Text {
        encoding_errors: true,
        ..
    } = &p.data
    {
        out.push_str(", encoding_errors");
    }
    out.push_str(") ---\n");
    match &p.data {
        Data::Text { text, .. } => push_nonempty_block(out, text),
        Data::Base64 { data_base64 } => {
            let _ = writeln!(out, "base64:{data_base64}");
        }
    }
}

fn render_poll(p: &PollReport) -> String {
    let mut out = String::new();
    let status = crate::jobs::wire_status(p.task.tool, p.task.phase.status());
    let _ = write!(out, "[Poll {status}");
    if let Some(code) = p.task.phase.command().and_then(|c| c.exit_code) {
        let _ = write!(out, " exit={code}");
    }
    let _ = writeln!(out, " task={}]", p.task.task_id);
    render_page(&mut out, "stdout", &p.output.stdout);
    render_page(&mut out, "stderr", &p.output.stderr);
    if let Some(c) = p.task.phase.command() {
        if let Some(h) = c.hint.as_deref() {
            let _ = writeln!(out, "hint: {h}");
        }
        render_error_context(&mut out, &c.error_context);
    }
    if let Phase::Failed { error, .. }
    | Phase::Unknown { error, .. }
    | Phase::Interrupted { error } = &p.task.phase
    {
        let _ = writeln!(out, "{}", failure(error));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_mutation(m: &MutationReply) -> String {
    match m {
        MutationReply::Preview(r) => {
            let mut out = if r.preview {
                format!("[Preview {}]\n", if r.success { "ok" } else { "failed" })
            } else {
                format!("[{}]\n", if r.success { "ok" } else { "failed" })
            };
            render_receipt(&mut out, r);
            out.trim_end_matches('\n').to_owned()
        }
        MutationReply::Task(r) => render_report(r),
    }
}

fn render_input(r: &InputReceipt) -> String {
    let closed = if r.stdin_closed { " stdin_closed" } else { "" };
    format!(
        "[Input accepted={}B task={}{closed}]",
        r.accepted_bytes, r.task_id
    )
}

fn render_image(i: &Image) -> String {
    let dims = match (i.original_width, i.original_height, i.width, i.height) {
        (Some(ow), Some(oh), Some(w), Some(h)) if i.resized => {
            format!(" {ow}x{oh}->{w}x{h} (pass original_image:true for full-res)")
        }
        (_, _, Some(w), Some(h)) => format!(" {w}x{h}"),
        _ => String::new(),
    };
    format!(
        "[Image {} {}{} {} v={}]",
        display_path(&i.path),
        i.mime_type,
        dims,
        human_bytes(i.bytes as u64),
        crate::changes::short_hash(&i.sha256)
    )
}

fn render_info(i: &Info) -> String {
    let roots: Vec<String> = i
        .roots
        .iter()
        .map(|p| display_path(p).into_owned())
        .collect();
    format!(
        "Reach {} ({}) shell={} js={} available=[{}]\ncwd={}\nroots=[{}]\nprincipal={} scopes=[{}]\npty={} alt_screen={}",
        i.version,
        i.os,
        i.shell,
        i.js_engine,
        i.available_shells.join(","),
        display_path(&i.default_cwd),
        roots.join(", "),
        i.principal,
        i.scopes.join(","),
        i.terminal_backend.implementation,
        i.terminal_backend.alternate_screen
    )
}

fn render_terminal(r: &TerminalRecord) -> String {
    let mut out = format!(
        "[Terminal {} {} {}x{} {}",
        r.terminal_id,
        term_state_name(r.state),
        r.rows,
        r.cols,
        r.program
    );
    if let Some(pid) = r.pid {
        let _ = write!(out, " pid={pid}");
    }
    if let Some(code) = r.exit_code {
        let _ = write!(out, " exit={code}");
    }
    let _ = write!(out, " cwd={}]", display_path(&r.cwd));
    if let Some(err) = &r.error {
        let _ = write!(out, "\n{}", failure(err));
    }
    out
}

fn render_terminals(l: &TerminalList) -> String {
    let mut out = format!("# Terminals ({})\n", l.terminals.len());
    for t in &l.terminals {
        let _ = writeln!(out, "{}", render_terminal(t));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_terminal_screen(out: &mut String, s: &Screen) {
    if !s.scrollback.is_empty() {
        let _ = writeln!(out, "--- scrollback ({} lines) ---", s.scrollback.len());
        for line in &s.scrollback {
            let _ = writeln!(out, "{line}");
        }
        out.push_str("--- screen ---\n");
    }
    // Trim trailing empty rows from plain-text screen view to save tokens;
    // full rows remain in structuredContent.
    let last_non_empty = s
        .lines
        .iter()
        .rposition(|l| !l.trim_end().is_empty())
        .map(|i| i + 1)
        .unwrap_or(0);
    for line in &s.lines[..last_non_empty] {
        let _ = writeln!(out, "{line}");
    }
    if let Some(next) = s.next_row {
        let _ = writeln!(out, "[next_row={next} expected_screen={}]", s.version);
    }
}

fn render_terminal_stream(out: &mut String, st: &Stream) {
    let _ = write!(
        out,
        "--- stream (next={} oldest={} end={}",
        st.next_cursor, st.oldest_cursor, st.end_cursor
    );
    if let Some(g) = &st.gap {
        let _ = write!(out, " gap={}..{}", g.from, g.to);
    }
    if st.has_more {
        out.push_str(" has_more");
    }
    let _ = writeln!(out, ") ---\n{}", st.data_base64);
}

fn render_terminal_read(r: &ReadReceipt) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "[Terminal {} {} {}x{}",
        r.terminal.terminal_id,
        term_state_name(r.terminal.state),
        r.terminal.rows,
        r.terminal.cols
    );
    if let Some(code) = r.terminal.exit_code {
        let _ = write!(out, " exit={code}");
    }
    if let Some(s) = &r.screen {
        let _ = write!(out, " cursor={},{}", s.cursor.0, s.cursor.1);
        if s.alternate_screen {
            out.push_str(" alt");
        }
        let _ = write!(out, " screen={}", s.version);
    } else if r.stream.is_none() {
        out.push_str(" unchanged");
    }
    if r.terminal.output_closed {
        out.push_str(" output_closed");
    }
    out.push_str("]\n");
    if let Some(s) = &r.screen {
        render_terminal_screen(&mut out, s);
    }
    if let Some(st) = &r.stream {
        render_terminal_stream(&mut out, st);
    }
    if let Some(err) = &r.terminal.error {
        let _ = writeln!(out, "{}", failure(err));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_terminal_input(r: &crate::terminal::InputReceipt) -> String {
    let mut out = format!(
        "[TerminalInput {} terminal={} input_id={}]",
        delivery_name(r.delivery),
        r.terminal_id,
        r.input_id
    );
    if let Some(err) = &r.error {
        let _ = write!(out, "\n{}", failure(err));
    }
    out
}

fn render_version(v: &Version) -> String {
    match v {
        Version::Absent => "absent".into(),
        Version::Present { sha256 } => sha256.clone(),
    }
}

fn render_inspection(i: &Inspection) -> String {
    let mut out = format!("# Recovery inspection task={}\n", i.source_task_id);
    for f in &i.files {
        let tag = if f.matches_before {
            "matches_before"
        } else if f.matches_proposed {
            "matches_proposed"
        } else {
            "DRIFTED"
        };
        let _ = writeln!(
            out,
            "{} [{tag}] before={} proposed={} current={}",
            display_path(&f.path),
            render_version(&f.before),
            render_version(&f.proposed),
            render_version(&f.current)
        );
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_recovery(r: &RecoveryReply) -> String {
    match r {
        RecoveryReply::Inspection(i) => render_inspection(i),
        RecoveryReply::Mutation(m) => render_mutation(m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        context::ErrorSnippet,
        jobs::{Data, OutputPages, Page, Phase, PollReport, Report},
        operation::Kind,
        results::{CommandOutput, TaskOutput},
    };
    use std::path::PathBuf;
    use uuid::Uuid;

    #[test]
    fn render_poll_includes_auto_attached_error_context() {
        let cmd = CommandOutput {
            exit_code: Some(1),
            pid: None,
            stdout: String::new(),
            stderr: "error[E0425]".to_string(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 0,
            stderr_bytes: 12,
            stdout_stored: 0,
            stderr_stored: 12,
            stdout_next_offset: 0,
            stderr_next_offset: 12,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![ErrorSnippet {
                path: PathBuf::from("src/main.rs"),
                sha256: "abcdef123456".to_string(),
                line: 4,
                start_line: 2,
                snippet: ">    4 |     let y = oops;\n".to_string(),
            }],
            hint: None,
        };
        let empty_page = Page {
            data: Data::Text {
                text: String::new(),
                encoding_errors: false,
            },
            next_offset: 0,
            available_bytes: 0,
            total_bytes: Some(0),
            has_more: false,
            truncated: None,
        };
        let report = PollReport {
            task: Report {
                task_id: Uuid::nil(),
                tool: Kind::Shell,
                cwd: PathBuf::from("."),
                phase: Phase::Failed {
                    error: crate::error::Failure::new(Code::ExecutionFailed, "exit 1", "fix it"),
                    result: Some(TaskOutput::Command(Box::new(cmd))),
                },
                submitted_ms: 0,
                finished_ms: Some(10),
                recovery_available: false,
                live: None,
            },
            output: OutputPages {
                stdout: empty_page,
                stderr: Page {
                    data: Data::Text {
                        text: "error[E0425]\n".to_string(),
                        encoding_errors: false,
                    },
                    next_offset: 13,
                    available_bytes: 13,
                    total_bytes: Some(13),
                    has_more: false,
                    truncated: None,
                },
            },
        };
        let rendered = render_poll(&report);
        assert!(
            rendered.contains("--- Error Context (auto-attached) ---"),
            "{rendered}"
        );
        assert!(
            rendered.contains("src/main.rs (v=abcdef123456) around L4:"),
            "{rendered}"
        );
        assert!(
            rendered.contains(">    4 |     let y = oops;"),
            "{rendered}"
        );
    }

    #[test]
    fn render_tasks_list_uses_wire_status() {
        let list = TasksReply::List(crate::jobs::List {
            cwd: None,
            tasks: vec![
                crate::jobs::Summary {
                    task_id: uuid::Uuid::nil(),
                    owner: "u".into(),
                    tool: crate::operation::Kind::Shell,
                    cwd: std::path::PathBuf::from("/tmp"),
                    status: crate::jobs::State::Completed,
                    submitted_ms: 0,
                    finished_ms: Some(10),
                },
                crate::jobs::Summary {
                    task_id: uuid::Uuid::nil(),
                    owner: "u".into(),
                    tool: crate::operation::Kind::Edit,
                    cwd: std::path::PathBuf::from("/tmp"),
                    status: crate::jobs::State::Completed,
                    submitted_ms: 0,
                    finished_ms: Some(10),
                },
            ],
            total: 2,
        });
        let rendered = render_tasks(&list);
        assert!(rendered.contains("Shell exited "), "{rendered}");
        assert!(rendered.contains("Edit completed "), "{rendered}");
    }

    #[test]
    fn render_command_includes_diagnostic_hint() {
        let cmd = CommandOutput {
            exit_code: Some(1),
            pid: None,
            stdout: String::new(),
            stderr: "The '<' operator is reserved for future use.\n".to_string(),
            stdout_tail: None,
            stderr_tail: None,
            stdout_bytes: 0,
            stderr_bytes: 45,
            stdout_stored: 0,
            stderr_stored: 45,
            stdout_next_offset: 0,
            stderr_next_offset: 45,
            stdout_encoding_errors: false,
            stderr_encoding_errors: false,
            output_truncated: false,
            logs_truncated: false,
            error_context: vec![],
            hint: Some(
                "PowerShell reserves '<'/'<<' redirection; pass stdin: \"...\" or set shell: \"bash\"."
                    .to_string(),
            ),
        };
        let mut out = String::new();
        render_command(&mut out, Uuid::nil(), &cmd);
        assert!(
            out.contains(
                "hint: PowerShell reserves '<'/'<<' redirection; pass stdin: \"...\" or set shell: \"bash\".\n"
            ),
            "{out}"
        );
    }
}
