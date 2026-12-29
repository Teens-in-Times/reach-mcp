//! LLM-native compact plain-text rendering for MCP `content[0].text`.
mod files;
mod tasks;

use files::{render_glob, render_grep, render_read_entry};
use tasks::{render_mutation, render_shell};

use crate::{
    error::Failure,
    image::Image,
    journal::{Inspection, Version},
    results::{CellSummary, Info, RecoveryReply, Reply},
    terminal::{ReadReceipt, Record as ProcRecord, SendReceipt},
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
        Reply::Glob(r) => render_glob(r),
        Reply::Grep(r) => render_grep(r),
        Reply::Shell(s) => render_shell(s),
        Reply::ProcOpen(r) => render_proc(r),
        Reply::ProcRead(r) => render_proc_read(r),
        Reply::ProcSend(r) => render_proc_send(r),
        Reply::Info(i) => render_info(i),
        Reply::Transfer(t) => render_transfer(t),
        Reply::Git(g) => render_git(g),
        Reply::Recover(r) => render_recovery(r),
        Reply::Write(m)
        | Reply::Edit(m)
        | Reply::ApplyPatch(m)
        | Reply::Delete(m)
        | Reply::Rename(m) => render_mutation(m),
    }
}

const MAX_WAIT_ERROR_SUMMARY_BYTES: usize = 120;

fn format_error_summary_attr(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_WAIT_ERROR_SUMMARY_BYTES + 16));
    let mut prev_space = true;
    for ch in raw.chars() {
        let ch = if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            ' '
        } else {
            ch
        };
        if ch == ' ' {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;
        if ch == '"' || ch == '\\' {
            cleaned.push('\\');
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_WAIT_ERROR_SUMMARY_BYTES {
        return Some(trimmed.to_owned());
    }
    let mut end = MAX_WAIT_ERROR_SUMMARY_BYTES.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    // Avoid leaving a dangling backslash right before the ellipsis.
    let backslashes = trimmed[..end]
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\')
        .count();
    if backslashes % 2 == 1 {
        end = end.saturating_sub(1);
    }
    Some(format!("{}...", &trimmed[..end]))
}

/// Render unified `Wait({})` listing of active yielded cells (`c_*`) and persistent procs (`p_*`).
pub fn wait_list(cells: &[CellSummary], procs: &[ProcRecord]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Cells ({})", cells.len());
    for c in cells {
        let _ = write!(out, "{} {} {}ms", c.id, c.status.as_str(), c.wall_time_ms);
        if let Some(err) = c
            .error_summary
            .as_deref()
            .and_then(format_error_summary_attr)
        {
            let _ = write!(out, " err=\"{err}\"");
        }
        out.push('\n');
    }
    let _ = writeln!(out, "# Procs ({})", procs.len());
    for p in procs {
        let _ = writeln!(out, "{}", render_proc(p));
    }
    out.trim_end_matches('\n').to_owned()
}

pub(super) fn render_image(i: &Image) -> String {
    let dims = match (i.original_width, i.original_height, i.width, i.height) {
        (Some(ow), Some(oh), Some(w), Some(h)) if i.resized => {
            format!(" {ow}x{oh}->{w}x{h} (pass original_image:true for full-res)")
        }
        (_, _, Some(w), Some(h)) => format!(" {w}x{h}"),
        _ => String::new(),
    };
    let ticket = i
        .download_path
        .as_deref()
        .map(|p| format!(" ticket:{p}"))
        .unwrap_or_default();
    format!(
        "[Image {} {}{} {} v={}{ticket}]",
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

pub fn render_proc(r: &ProcRecord) -> String {
    let mut out = format!("[Proc {} {}", r.proc_id(), r.state.as_str());
    if r.pty {
        let _ = write!(out, " pty {}x{}", r.rows, r.cols);
    }
    let _ = write!(out, " {}", r.program);
    if let Some(pid) = r.pid {
        let _ = write!(out, " pid={pid}");
    }
    if let Some(code) = r.exit_code {
        let _ = write!(out, " exit={code}");
    }
    let _ = write!(out, " cwd={}]", display_path(&r.cwd));
    if let Some(s) = &r.screen {
        out.push('\n');
        render_proc_screen(&mut out, s);
    }
    if let Some(st) = &r.stream {
        out.push('\n');
        render_proc_stream(&mut out, st);
    }
    if let Some(err) = &r.error {
        let _ = write!(out, "\n{}", failure(err));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_proc_screen(out: &mut String, s: &Screen) {
    if !s.scrollback.is_empty() {
        let _ = writeln!(out, "--- scrollback ({} lines) ---", s.scrollback.len());
        for line in &s.scrollback {
            let _ = writeln!(out, "{line}");
        }
        out.push_str("--- screen ---\n");
    }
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

fn render_proc_stream(out: &mut String, st: &Stream) {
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
    if let Some(ref txt) = st.text {
        let _ = writeln!(out, ") ---");
        push_nonempty_block(out, txt);
    } else if let Some(ref b64) = st.data_base64 {
        let _ = writeln!(out, " base64) ---\n{b64}");
    } else {
        let _ = writeln!(out, ") ---");
    }
}

fn render_proc_read(r: &ReadReceipt) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "[Proc {} {}",
        r.terminal.proc_id(),
        r.terminal.state.as_str()
    );
    if r.terminal.pty {
        let _ = write!(out, " pty {}x{}", r.terminal.rows, r.terminal.cols);
    }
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
        render_proc_screen(&mut out, s);
    }
    if let Some(st) = &r.stream {
        render_proc_stream(&mut out, st);
    }
    if let Some(err) = &r.terminal.error {
        let _ = writeln!(out, "{}", failure(err));
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_proc_send(r: &SendReceipt) -> String {
    let mut out = format!("[ProcSend id={}", r.id);
    if let Some(d) = r.delivery {
        let _ = write!(out, " delivery={}", d.as_str());
    }
    if r.resized {
        out.push_str(" resized");
    }
    if r.eof_sent {
        out.push_str(" eof");
    }
    if let Some(st) = r.state {
        let _ = write!(out, " state={}", st.as_str());
    }
    if let Some(code) = r.exit_code {
        let _ = write!(out, " exit={code}");
    }
    out.push_str("]\n");
    if let Some(s) = &r.screen {
        render_proc_screen(&mut out, s);
    }
    if let Some(st) = &r.stream {
        render_proc_stream(&mut out, st);
    }
    if let Some(err) = &r.error {
        let _ = writeln!(out, "{}", failure(err));
    }
    out.trim_end_matches('\n').to_owned()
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

fn render_transfer(t: &crate::results::TransferReply) -> String {
    let mut parts = vec![format!("transfer:{}", t.action)];
    if let Some(ref dl) = t.download_path {
        parts.push(format!("download_path={dl}"));
    }
    if let Some(ref url) = t.url_path {
        parts.push(format!("url_path={url}"));
    }
    if let Some(ref mime) = t.mime_type {
        parts.push(format!("mime={mime}"));
    }
    if let Some(b) = t.bytes {
        parts.push(format!("bytes={b}"));
    }
    if let Some(ttl) = t.expires_in_s {
        parts.push(format!("expires_in_s={ttl}"));
    }
    if let Some(rev) = t.revoked {
        parts.push(format!("revoked={rev}"));
    }
    parts.join(" ")
}

fn render_git(g: &crate::files::git::GitReply) -> String {
    use crate::files::git::GitReply;
    match g {
        GitReply::Status(s) => format!(
            "git status ({}) branch={} clean={} staged={} unstaged={} untracked={}{}",
            s.repo,
            s.branch,
            s.clean,
            s.staged.len(),
            s.unstaged.len(),
            s.untracked.len(),
            if s.truncated { " [truncated]" } else { "" }
        ),
        GitReply::Diff(d) => format!(
            "git diff ({}) files={} +{}/-{}{}
{}",
            d.repo,
            d.files,
            d.insertions,
            d.deletions,
            if d.truncated { " [truncated]" } else { "" },
            d.diff
        ),
        GitReply::Log(l) => {
            let mut out = format!(
                "git log ({}) {} commits{}",
                l.repo,
                l.commits.len(),
                if l.truncated { " [truncated]" } else { "" }
            );
            for c in &l.commits {
                let _ = write!(out, "\n{} {} {} {}", c.hash, c.date, c.author, c.subject);
            }
            out
        }
        GitReply::Blame(b) => {
            let mut out = format!(
                "git blame {} ({} spans{})",
                b.path,
                b.spans.len(),
                if b.truncated { ", truncated" } else { "" }
            );
            for s in &b.spans {
                let _ = write!(
                    out,
                    "\nL{}-{} {} {}",
                    s.start_line, s.end_line, s.hash, s.author
                );
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ErrorSnippet;
    use crate::results::ShellReply;
    use std::path::PathBuf;

    #[test]
    fn render_shell_includes_error_context_and_hint() {
        let reply = ShellReply {
            exit_code: Some(1),
            stdout: String::new(),
            stderr: "error[E0425]".to_string(),
            truncated: false,
            spill_key: None,
            hint: Some("PowerShell reserves '<'.".to_string()),
            error_context: vec![ErrorSnippet {
                path: PathBuf::from("src/main.rs"),
                sha256: "abcdef123456".to_string(),
                line: 4,
                start_line: 2,
                snippet: ">    4 |     let y = oops;\n".to_string(),
            }],
            error: None,
        };
        let rendered = render_shell(&reply);
        assert!(
            rendered.contains("hint: PowerShell reserves '<'.\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("--- Error Context (auto-attached) ---"),
            "{rendered}"
        );
        assert!(
            rendered.contains("src/main.rs (v=abcdef123456) around L4:"),
            "{rendered}"
        );
    }

    #[test]
    fn render_grep_includes_enclosing_symbol_when_present() {
        use crate::files::{SearchMatch, SearchResult};
        use std::collections::BTreeMap;

        let res_none = SearchResult {
            root: PathBuf::from("."),
            matches: vec![SearchMatch {
                path: PathBuf::from("src/lib.rs"),
                line: Some(12),
                text: Some("let x = 1;".to_string()),
                line_truncated: None,
                snippet: None,
                enclosing_symbol: None,
                bytes: None,
                mtime_unix: None,
            }],
            file_hashes: BTreeMap::new(),
            truncated: false,
            skipped: 0,
            notice: None,
            observed_hashes: Vec::new(),
        };
        assert_eq!(
            files::render_grep(&res_none),
            "# Grep . (1 matches)\nsrc/lib.rs:12: let x = 1;"
        );

        let res_sym = SearchResult {
            root: PathBuf::from("."),
            matches: vec![
                SearchMatch {
                    path: PathBuf::from("src/lib.rs"),
                    line: Some(12),
                    text: Some("let x = 1;".to_string()),
                    line_truncated: None,
                    snippet: None,
                    enclosing_symbol: Some("fn alpha".to_string()),
                    bytes: None,
                    mtime_unix: None,
                },
                SearchMatch {
                    path: PathBuf::from("src/lib.rs"),
                    line: Some(25),
                    text: Some("let y = 2;".to_string()),
                    line_truncated: None,
                    snippet: Some(">25: let y = 2;".to_string()),
                    enclosing_symbol: Some("fn beta".to_string()),
                    bytes: None,
                    mtime_unix: None,
                },
            ],
            file_hashes: BTreeMap::new(),
            truncated: false,
            skipped: 0,
            notice: None,
            observed_hashes: Vec::new(),
        };
        let rendered = files::render_grep(&res_sym);
        assert!(
            rendered.contains("src/lib.rs:12 [fn alpha]: let x = 1;"),
            "{rendered}"
        );
        assert!(
            rendered.contains("src/lib.rs:25 [fn beta]:\n>25: let y = 2;"),
            "{rendered}"
        );
    }

    #[test]
    fn wait_list_renders_single_line_bounded_error_summary() {
        use crate::results::CellStatus;

        let cells = vec![
            CellSummary {
                id: "c_ok".into(),
                status: CellStatus::Completed,
                wall_time_ms: 42,
                error_summary: None,
            },
            CellSummary {
                id: "c_fail".into(),
                status: CellStatus::Failed,
                wall_time_ms: 120,
                error_summary: Some("line1\r\nline2\t\"quoted\"\x07\n  end".into()),
            },
            CellSummary {
                id: "c_long".into(),
                status: CellStatus::Failed,
                wall_time_ms: 9,
                error_summary: Some("x".repeat(200)),
            },
        ];
        let rendered = wait_list(&cells, &[]);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines[0], "# Cells (3)");
        assert_eq!(lines[1], "c_ok completed 42ms");
        assert_eq!(
            lines[2],
            "c_fail failed 120ms err=\"line1 line2 \\\"quoted\\\" end\""
        );
        let long_prefix = "c_long failed 9ms err=\"";
        assert!(lines[3].starts_with(long_prefix), "{}", lines[3]);
        let long_val = &lines[3][long_prefix.len()..lines[3].len() - 1];
        assert!(long_val.len() <= 120, "len={}", long_val.len());
        assert!(long_val.ends_with("..."), "{long_val}");
    }
}
