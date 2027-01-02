use super::{display_path, failure, push_nonempty_block, rel_slash};
use crate::{
    changes::{FileReceipt, Outcome, Receipt},
    jobs::{Phase, Report},
    results::{MutationReply, ShellReply, TaskOutput},
};
use std::fmt::Write;

/// Formats persistent process throughput (` | +4.1KB / 84L in 300s`) when a `Wait`/`proc_read`
/// call waited for at least 5,000 ms.
pub(super) fn format_proc_wait_throughput(
    waited_ms: u64,
    delta_bytes: u64,
    delta_lines: u64,
) -> Option<String> {
    if waited_ms < crate::terminal_output::WAIT_THROUGHPUT_HEADER_MIN_MS {
        return None;
    }
    let secs = waited_ms.saturating_add(500) / 1_000;
    Some(format!(
        " | +{} / {}L in {}s",
        super::human_bytes(delta_bytes),
        delta_lines,
        secs
    ))
}

pub(super) fn render_shell(r: &ShellReply) -> String {
    let mut out = String::new();
    let _ = write!(out, "[shell");
    if let Some(code) = r.exit_code {
        let _ = write!(out, " exit={code}");
    }
    if r.truncated {
        out.push_str(" truncated");
    }
    out.push_str("]\n");
    let both = !r.stdout.is_empty() && !r.stderr.is_empty();
    if !r.stdout.is_empty() {
        if both {
            out.push_str("--- stdout ---\n");
        }
        push_nonempty_block(&mut out, &r.stdout);
    }
    if !r.stderr.is_empty() {
        out.push_str("--- stderr ---\n");
        push_nonempty_block(&mut out, &r.stderr);
    }
    if let Some(ref key) = r.spill_key {
        let _ = writeln!(out, "[shell spill: load(\"{key}\")]");
    }
    if let Some(h) = r.hint.as_deref() {
        let _ = writeln!(out, "hint: {h}");
    }
    render_error_context(&mut out, &r.error_context);
    if let Some(err) = &r.error {
        let _ = writeln!(out, "{}", failure(err));
    }
    out.trim_end_matches('\n').to_owned()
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
    if let Some(total) = f.total_lines {
        if let Some(delta) = f.line_delta {
            let sign = if delta >= 0 { "+" } else { "" };
            let _ = write!(out, " (total {total} lines, {sign}{delta})");
        } else {
            let _ = write!(out, " (total {total} lines)");
        }
    }
    if let Some(ref spans) = f.edit_spans
        && !spans.is_empty()
    {
        out.push_str(": ");
        for (i, sp) in spans.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let sign = if sp.delta >= 0 { "+" } else { "" };
            let _ = write!(
                out,
                "L{}-{} ({sign}{})",
                sp.start_line, sp.end_line, sp.delta
            );
        }
    }
    if let Some(ref matched_by) = f.matched_by {
        let _ = write!(out, " matched_by={matched_by}");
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
    if let Some(ref impact) = f.impact_hint
        && !impact.is_empty()
    {
        let _ = writeln!(out, "[impact] {impact}");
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

fn render_task_output(out: &mut String, res: &TaskOutput) {
    match res {
        TaskOutput::Files(rc) => render_receipt(out, rc),
        TaskOutput::Command(_) => {}
    }
}

pub(super) fn render_report(r: &Report) -> String {
    let mut out = String::new();
    let status = crate::jobs::wire_status(r.tool, r.phase.status());
    let omit_task_id = !r.recovery_available
        && matches!(
            r.phase,
            Phase::Failed { .. }
                | Phase::Unknown { .. }
                | Phase::Cancelled { .. }
                | Phase::TimedOut { .. }
                | Phase::Interrupted { .. }
        );
    if omit_task_id {
        let _ = write!(out, "[{} {status}", r.tool.name());
    } else {
        let _ = write!(out, "[{} {status} task={}", r.tool.name(), r.task_id);
    }
    if r.recovery_available {
        out.push_str(" recovery");
    }
    out.push_str("]\n");
    match &r.phase {
        Phase::Queued | Phase::Running => {
            let _ = writeln!(out, "Still {status}.");
        }
        Phase::Completed { result } => render_task_output(&mut out, result),
        Phase::Failed { error, result } | Phase::Unknown { error, result } => {
            let receipt_has_error = matches!(
                result,
                Some(TaskOutput::Files(rc)) if rc.error.is_some()
            );
            if let Some(res) = result {
                render_task_output(&mut out, res);
            }
            if !receipt_has_error {
                let _ = writeln!(out, "{}", failure(error));
            }
        }
        Phase::Cancelled { not_started, .. } => {
            if *not_started {
                out.push_str("Cancelled before start.\n");
            }
        }
        Phase::TimedOut { .. } => {
            out.push_str("Timed out.\n");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_shell_omits_duplicate_spill_header() {
        let reply = ShellReply {
            exit_code: Some(0),
            stdout: "tail".to_string(),
            stderr: String::new(),
            spill_key: Some("_out_1".to_string()),
            truncated: true,
            error_context: Vec::new(),
            hint: None,
            error: None,
        };
        let rendered = render_shell(&reply);
        assert!(
            rendered.starts_with("[shell exit=0 truncated]\n"),
            "{rendered}"
        );
        assert!(!rendered.contains("spill=_out_1"), "{rendered}");
        assert!(
            rendered.contains("[shell spill: load(\"_out_1\")]"),
            "{rendered}"
        );
    }

    fn sample_report(phase: Phase, recovery_available: bool) -> Report {
        Report {
            task_id: uuid::Uuid::nil(),
            tool: crate::operation::Kind::Edit,
            cwd: std::path::PathBuf::from("."),
            phase,
            submitted_ms: 1,
            finished_ms: Some(2),
            recovery_available,
            live: None,
        }
    }

    #[test]
    fn render_report_omits_task_id_on_non_recoverable_failure_and_keeps_when_needed() {
        let id = uuid::Uuid::nil();
        let err = crate::error::Failure::conflict("mismatch");

        let failed_no_rec = render_report(&sample_report(
            Phase::Failed {
                error: err.clone(),
                result: None,
            },
            false,
        ));
        assert!(
            failed_no_rec.starts_with("[Edit failed]\n"),
            "{failed_no_rec}"
        );
        assert!(!failed_no_rec.contains("task="), "{failed_no_rec}");

        let failed_rec = render_report(&sample_report(
            Phase::Failed {
                error: err,
                result: None,
            },
            true,
        ));
        assert!(
            failed_rec.starts_with(&format!("[Edit failed task={id} recovery]\n")),
            "{failed_rec}"
        );

        let completed = render_report(&sample_report(
            Phase::Completed {
                result: TaskOutput::Files(Receipt {
                    success: true,
                    preview: false,
                    crash_atomic: false,
                    files: Vec::new(),
                    error: None,
                    not_found: false,
                    cwd: None,
                }),
            },
            false,
        ));
        assert_eq!(completed, format!("[Edit completed task={id}]"));

        let running = render_report(&sample_report(Phase::Running, false));
        assert!(
            running.starts_with(&format!("[Edit running task={id}]\n")),
            "{running}"
        );
    }

    #[test]
    fn proc_wait_throughput_renders_only_at_or_above_five_seconds() {
        assert_eq!(format_proc_wait_throughput(4_999, 4_198, 84), None);
        assert_eq!(
            format_proc_wait_throughput(300_000, 4_198, 84).as_deref(),
            Some(" | +4.1KB / 84L in 300s")
        );
        let term = crate::terminal::Record {
            terminal_id: uuid::Uuid::nil(),
            pty: false,
            owner: "alice".into(),
            cwd: std::path::PathBuf::from("."),
            program: "python".into(),
            pid: Some(42),
            state: crate::terminal::State::Running,
            rows: 24,
            cols: 80,
            created_ms: 1,
            last_client_ms: 2,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: "fp".into(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };
        let rr = crate::terminal::ReadReceipt {
            id: term.proc_id(),
            pty: false,
            state: crate::terminal::State::Running,
            exit_code: None,
            error: None,
            screen: None,
            stream: Some(crate::terminal_output::Stream {
                text: Some("step ok\n".into()),
                data_base64: None,
                next_cursor: 4_198,
                oldest_cursor: 0,
                end_cursor: 4_198,
                gap: None,
                has_more: false,
            }),
            idle_ms: 0,
            dropped_bytes: 0,
            wait_for_matched: None,
            waited_ms: 300_000,
            delta_bytes: 4_198,
            delta_lines: 84,
            terminal: term,
            end_cursor: 4_198,
        };
        let rendered = crate::format::reply(&crate::results::Reply::ProcRead(Box::new(rr)));
        let first_line = rendered.lines().next().unwrap_or("");
        assert!(
            first_line.ends_with(" | +4.1KB / 84L in 300s]"),
            "unexpected header: {first_line}"
        );
    }
}
