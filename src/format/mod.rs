//! LLM-native compact plain-text rendering for MCP `content[0].text`.
mod files;
mod tasks;

use files::{render_glob, render_grep, render_read, render_read_entry};
#[cfg(test)]
use tasks::render_command;
use tasks::{render_input, render_mutation, render_poll, render_report, render_tasks};

use crate::{
    error::Failure,
    image::Image,
    journal::{Inspection, Version},
    results::{Info, RecoveryReply, Reply, TerminalList},
    terminal::{ReadReceipt, Record as TerminalRecord},
    terminal_output::{Screen, Stream},
};
use std::{borrow::Cow, fmt::Write, path::Path};

pub fn display_path(path: &Path) -> Cow<'_, str> {
    let cleaned = crate::util::clean_path(path);
    Cow::Owned(cleaned.to_string_lossy().into_owned())
}

pub(super) fn rel_slash(path: &Path) -> Cow<'_, str> {
    let s = path.to_string_lossy();
    if s.contains('\\') && !s.starts_with(r"\\?\") {
        Cow::Owned(s.replace('\\', "/"))
    } else {
        s
    }
}

pub(super) fn human_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n}B")
    } else if n < 1024 * 1024 {
        format!("{:.1}KB", n as f64 / 1024.0)
    } else {
        format!("{:.1}MB", n as f64 / (1024.0 * 1024.0))
    }
}

pub(super) fn push_nonempty_block(out: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str(text);
    if !text.ends_with('\n') {
        out.push('\n');
    }
}

pub fn failure(err: &Failure) -> String {
    format!(
        "[Error: {}] {}\nHint: {}",
        err.code.as_str(),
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

pub(super) fn render_image(i: &Image) -> String {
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
        r.state.as_str(),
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
    // Trim trailing empty rows from plain-text screen view to save tokens.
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
        r.terminal.state.as_str(),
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
        r.delivery.as_str(),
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
    use crate::results::TasksReply;
    use crate::{
        context::ErrorSnippet,
        error::Code,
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
