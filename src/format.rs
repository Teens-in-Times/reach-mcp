//! LLM-native compact plain-text rendering for MCP `content[0].text`.
//! Programmatic clients still receive typed JSON via `structuredContent`.
use crate::{
    changes::{FileReceipt, Outcome, Receipt},
    error::{Code, Failure},
    files::{Encoding, ReadBatch, ReadEntry, SearchResult},
    image::Image,
    jobs::{Data, Page, Phase, PollReport, Report, State as JobState},
    journal::{Inspection, Version},
    operation::Reply,
    results::{
        CommandOutput, Info, InputReceipt, MutationReply, RecoveryReply, TaskOutput, TasksReply,
        TerminalList,
    },
    terminal::{Delivery, ReadReceipt, Record as TerminalRecord, State as TermState},
};
use std::{borrow::Cow, fmt::Write, path::Path};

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

fn job_state_name(s: JobState) -> &'static str {
    match s {
        JobState::Queued => "queued",
        JobState::Running => "running",
        JobState::Completed => "completed",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
        JobState::TimedOut => "timed_out",
        JobState::Interrupted => "interrupted",
        JobState::Unknown => "unknown",
        JobState::Expired => "expired",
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
        Reply::Read(b) => render_read(b),
        Reply::Glob(r) => render_glob(r),
        Reply::Grep(r) => render_grep(r),
        Reply::Shell(r) | Reply::Cancel(r) => render_report(r),
        Reply::Tasks(t) => render_tasks(t),
        Reply::Poll(p) => render_poll(p),
        Reply::Input(r) => render_input(r),
        Reply::Image(i) => render_image(i),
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
        match entry {
            ReadEntry::Metadata(m) => {
                let mut meta = vec![
                    "metadata".to_string(),
                    format!("{} lines", m.total_lines),
                    human_bytes(m.bytes as u64),
                ];
                if matches!(m.encoding, Encoding::Utf8Bom) {
                    meta.push("utf8_bom".into());
                }
                if m.line_endings.crlf > 0 && m.line_endings.lf > 0 {
                    meta.push("mixed_eol".into());
                } else if m.line_endings.crlf > 0 {
                    meta.push("crlf".into());
                } else if m.line_endings.lone_cr > 0 {
                    meta.push("lone_cr".into());
                }
                meta.push(format!("v={}", crate::changes::short_hash(&m.sha256)));
                let _ = writeln!(
                    out,
                    "=== {} ({}) ===",
                    display_path(&m.path),
                    meta.join(", ")
                );
            }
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
                out.push_str(&d.diff);
                if !d.diff.is_empty() && !d.diff.ends_with('\n') {
                    out.push('\n');
                }
            }
            ReadEntry::Outline(o) => {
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
            ReadEntry::Text(f) => {
                let mut meta = Vec::new();
                meta.push(format!("{} lines", f.total_lines));
                if let Some(next) = f.next_offset {
                    meta.push(format!("next_offset={next}"));
                }
                if matches!(f.encoding, Encoding::Utf8Bom) {
                    meta.push("utf8_bom".into());
                }
                if f.line_endings.crlf > 0 && f.line_endings.lf > 0 {
                    meta.push("mixed_eol".into());
                } else if f.line_endings.crlf > 0 {
                    meta.push("crlf".into());
                } else if f.line_endings.lone_cr > 0 {
                    meta.push("lone_cr".into());
                }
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
                out.push_str(&f.text);
                if !f.text.is_empty() && !f.text.ends_with('\n') {
                    out.push('\n');
                }
            }
            ReadEntry::Directory(d) => {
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
    out.trim_end_matches('\n').to_owned()
}

fn render_glob(r: &SearchResult) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "# Glob {} ({} files",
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
    for m in &r.matches {
        let _ = writeln!(out, "{}", rel_slash(&m.path));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_grep(r: &SearchResult) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "# Grep {} ({} matches",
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
    let has_context = r
        .matches
        .iter()
        .any(|m| !m.before.is_empty() || !m.after.is_empty());
    let mut last_path: Option<&std::path::Path> = None;
    for (idx, m) in r.matches.iter().enumerate() {
        let same_file = last_path == Some(m.path.as_path());
        if has_context && idx > 0 && same_file {
            out.push_str("--\n");
        }
        if !same_file && m.line.is_some() {
            let key = rel_slash(&m.path);
            if let Some(h) = r.file_hashes.get(key.as_ref()) {
                let _ = writeln!(out, "=== {key} (v={h}) ===");
            }
        }
        last_path = Some(m.path.as_path());
        let path = rel_slash(&m.path);
        match (m.line, m.text.as_deref()) {
            (Some(line), Some(text)) => {
                let start = line.saturating_sub(m.before.len());
                for (i, ctx) in m.before.iter().enumerate() {
                    let _ = writeln!(out, "{path}-{}- {ctx}", start + i);
                }
                let trunc = if m.line_truncated == Some(true) {
                    " [truncated]"
                } else {
                    ""
                };
                let _ = writeln!(out, "{path}:{line}: {text}{trunc}");
                for (i, ctx) in m.after.iter().enumerate() {
                    let _ = writeln!(out, "{path}-{}- {ctx}", line + 1 + i);
                }
            }
            _ => {
                if let Some(h) = r.file_hashes.get(path.as_ref()) {
                    let _ = writeln!(out, "{path} (v={h})");
                } else {
                    let _ = writeln!(out, "{path}");
                }
            }
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_command(out: &mut String, task_id: uuid::Uuid, c: &CommandOutput) {
    let both = !c.stdout.is_empty() && !c.stderr.is_empty();
    let stdout_has_more = c.stdout_bytes > c.stdout_next_offset;
    if !c.stdout.is_empty() || c.stdout_tail.is_some() || stdout_has_more {
        if both {
            out.push_str("--- stdout ---\n");
        }
        out.push_str(&c.stdout);
        if !c.stdout.is_empty() && !c.stdout.ends_with('\n') {
            out.push('\n');
        }
        if let Some(tail) = &c.stdout_tail {
            let omitted = c
                .stdout_bytes
                .saturating_sub(c.stdout_next_offset)
                .saturating_sub(tail.len() as u64);
            let _ = writeln!(
                out,
                "... [{omitted} bytes omitted; Poll(task_id={task_id}, stdout_offset={}) for middle] ...",
                c.stdout_next_offset
            );
            out.push_str(tail);
            if !tail.ends_with('\n') {
                out.push('\n');
            }
        } else if stdout_has_more {
            let omitted = c.stdout_bytes.saturating_sub(c.stdout_next_offset);
            let _ = writeln!(
                out,
                "... [{omitted} bytes truncated; Poll(task_id={task_id}, stdout_offset={})] ...",
                c.stdout_next_offset
            );
        }
    }
    let stderr_has_more = c.stderr_bytes > c.stderr_next_offset;
    if !c.stderr.is_empty() || c.stderr_tail.is_some() || stderr_has_more {
        out.push_str("--- stderr ---\n");
        out.push_str(&c.stderr);
        if !c.stderr.is_empty() && !c.stderr.ends_with('\n') {
            out.push('\n');
        }
        if let Some(tail) = &c.stderr_tail {
            let omitted = c
                .stderr_bytes
                .saturating_sub(c.stderr_next_offset)
                .saturating_sub(tail.len() as u64);
            let _ = writeln!(
                out,
                "... [{omitted} stderr bytes omitted; Poll(task_id={task_id}, stderr_offset={})] ...",
                c.stderr_next_offset
            );
            out.push_str(tail);
            if !tail.ends_with('\n') {
                out.push('\n');
            }
        } else if stderr_has_more {
            let omitted = c.stderr_bytes.saturating_sub(c.stderr_next_offset);
            let _ = writeln!(
                out,
                "... [{omitted} stderr bytes truncated; Poll(task_id={task_id}, stderr_offset={})] ...",
                c.stderr_next_offset
            );
        }
    }
    let mut notes = Vec::new();
    if c.stdout_encoding_errors {
        notes.push("stdout_encoding_errors (use Poll encoding=base64)");
    }
    if c.stderr_encoding_errors {
        notes.push("stderr_encoding_errors (use Poll encoding=base64)");
    }
    if c.logs_truncated {
        notes.push("logs_truncated (>16MiB)");
    }
    if !notes.is_empty() {
        let _ = writeln!(out, "[notes: {}]", notes.join("; "));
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
        if let Some(sha) = &f.proposed_sha256 {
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
        out.push_str(&f.diff);
        if !f.diff.ends_with('\n') {
            out.push('\n');
        }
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

fn render_report(r: &Report) -> String {
    let mut out = String::new();
    let status = job_state_name(r.phase.status());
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
            if let Some(live) = &r.live {
                let _ = writeln!(
                    out,
                    "Still {status} ({:.1}s, stdout={}, stderr={}); call Tasks(task_id={}, wait_seconds=30) or Poll(task_id={}).",
                    live.elapsed_ms as f64 / 1000.0,
                    human_bytes(live.stdout_bytes),
                    human_bytes(live.stderr_bytes),
                    r.task_id,
                    r.task_id
                );
                if !live.stdout_tail.is_empty() {
                    out.push_str("--- stdout (live tail) ---\n");
                    out.push_str(&live.stdout_tail);
                    if !live.stdout_tail.ends_with('\n') {
                        out.push('\n');
                    }
                }
                if !live.stderr_tail.is_empty() {
                    out.push_str("--- stderr (live tail) ---\n");
                    out.push_str(&live.stderr_tail);
                    if !live.stderr_tail.ends_with('\n') {
                        out.push('\n');
                    }
                }
            } else {
                let _ = writeln!(
                    out,
                    "Still {status}; call Poll(task_id={}) or Tasks(task_id={}, wait_seconds=10).",
                    r.task_id, r.task_id
                );
            }
        }
        Phase::Completed { result } => match result {
            TaskOutput::Command(c) => render_command(&mut out, r.task_id, c),
            TaskOutput::Files(rc) => render_receipt(&mut out, rc),
        },
        Phase::Failed { error, result } | Phase::Unknown { error, result } => {
            let routine_nonzero_exit = matches!(
                (&r.phase, result),
                (Phase::Failed { .. }, Some(TaskOutput::Command(c)))
                    if error.code == Code::ExecutionFailed && c.exit_code.is_some()
            );
            let receipt_has_error = matches!(
                result,
                Some(TaskOutput::Files(rc)) if rc.error.is_some()
            );
            if let Some(res) = result {
                match res {
                    TaskOutput::Command(c) => render_command(&mut out, r.task_id, c),
                    TaskOutput::Files(rc) => render_receipt(&mut out, rc),
                }
            }
            if !routine_nonzero_exit && !receipt_has_error {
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
                    job_state_name(s.status),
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
        Data::Text { text, .. } => {
            out.push_str(text);
            if !text.is_empty() && !text.ends_with('\n') {
                out.push('\n');
            }
        }
        Data::Base64 { data_base64 } => {
            let _ = writeln!(out, "base64:{data_base64}");
        }
    }
}

fn render_poll(p: &PollReport) -> String {
    let mut out = String::new();
    let status = job_state_name(p.task.phase.status());
    let _ = write!(out, "[Poll {status}");
    if let Some(code) = p.task.phase.command().and_then(|c| c.exit_code) {
        let _ = write!(out, " exit={code}");
    }
    let _ = writeln!(out, " task={}]", p.task.task_id);
    render_page(&mut out, "stdout", &p.output.stdout);
    render_page(&mut out, "stderr", &p.output.stderr);
    if let Some(c) = p.task.phase.command() {
        render_error_context(&mut out, &c.error_context);
    }
    match &p.task.phase {
        Phase::Failed { error, result } | Phase::Unknown { error, result } => {
            let routine_nonzero_exit = matches!(
                (&p.task.phase, result),
                (Phase::Failed { .. }, Some(TaskOutput::Command(c)))
                    if error.code == Code::ExecutionFailed && c.exit_code.is_some()
            );
            if !routine_nonzero_exit {
                let _ = writeln!(out, "{}", failure(error));
            }
        }
        Phase::Interrupted { error } => {
            let _ = writeln!(out, "{}", failure(error));
        }
        _ => {}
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
        "Reach {} ({}) shell={} js={} available=[{}]\ncwd={}\nroots=[{}]\nprincipal={} scopes=[{}] profile={:?}\npty={} alt_screen={}",
        i.version,
        i.os,
        i.shell,
        i.js_engine,
        i.available_shells.join(","),
        display_path(&i.default_cwd),
        roots.join(", "),
        i.principal,
        i.scopes.join(","),
        i.profile,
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
    if let Some(st) = &r.stream {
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
}
