use super::{display_path, failure, human_bytes, push_nonempty_block, rel_slash};
use crate::{
    changes::{FileReceipt, Outcome, Receipt},
    jobs::{Data, LivePreview, Page, Phase, PollReport, Report},
    results::{CommandOutput, InputReceipt, MutationReply, TaskOutput, TasksReply},
};
use std::fmt::Write;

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

pub(super) fn render_command(out: &mut String, task_id: uuid::Uuid, c: &CommandOutput) {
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
    let _ = write!(out, "{} {}", f.outcome.as_str(), display_path(&f.path));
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
        let _ = write!(out, " [Error: {}] {}", err.code.as_str(), err.message);
    }
    out.push('\n');
    if !f.diff.is_empty() {
        push_nonempty_block(out, &f.diff);
        if f.diff_truncated {
            out.push_str("[diff truncated]\n");
        }
    }
}

pub(super) fn render_receipt(out: &mut String, r: &Receipt) {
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

pub(super) fn render_report(r: &Report) -> String {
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

pub(super) fn render_tasks(t: &TasksReply) -> String {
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

pub(super) fn render_poll(p: &PollReport) -> String {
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

pub(super) fn render_mutation(m: &MutationReply) -> String {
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

pub(super) fn render_input(r: &InputReceipt) -> String {
    let closed = if r.stdin_closed { " stdin_closed" } else { "" };
    format!(
        "[Input accepted={}B task={}{closed}]",
        r.accepted_bytes, r.task_id
    )
}
