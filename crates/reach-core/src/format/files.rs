use super::{display_path, human_bytes, push_nonempty_block, rel_slash, render_image};
use crate::files::{
    DirOutline, Directory, Encoding, LineEndingKind, MetadataFile, OutlineFile, ReadEntry,
    SearchMatch, SearchResult, TextFile,
};
use std::{collections::BTreeMap, fmt::Write, path::Path};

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

fn render_dir_outline(out: &mut String, d: &DirOutline) {
    let trunc = if d.truncated { ", truncated" } else { "" };
    let _ = writeln!(
        out,
        "=== {}/ (outline {} files{}) ===",
        display_path(&d.path),
        d.files.len(),
        trunc
    );
    for f in &d.files {
        let _ = writeln!(out, "--- {} ({}) ---", rel_slash(&f.path), f.language);
        for sym in &f.symbols {
            let indent = "  ".repeat(sym.depth);
            let label = if sym.signature.is_empty() {
                format!("{} {}", sym.kind, sym.name)
            } else {
                sym.signature.clone()
            };
            let _ = writeln!(out, "L{}-{}  {indent}{label}", sym.start_line, sym.end_line);
        }
    }
    if !d.remaining_files.is_empty() {
        let _ = writeln!(out, "--- remaining ({} files) ---", d.remaining_files.len());
        for p in &d.remaining_files {
            let _ = writeln!(out, "{}", rel_slash(p));
        }
    }
}

fn render_read_text(out: &mut String, f: &TextFile) {
    let mut meta = if f.eof {
        vec!["eof".to_string(), format!("total_lines={}", f.total_lines)]
    } else {
        vec![format!("{} lines", f.total_lines)]
    };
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
    if let Some(syms) = f.next_symbols.as_deref()
        && !syms.is_empty()
    {
        let _ = writeln!(out, "[next symbols: {}]", syms.join(", "));
    }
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

pub(super) fn render_read_entry(out: &mut String, entry: &ReadEntry) {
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
        ReadEntry::DirOutline(d) => render_dir_outline(out, d),
        ReadEntry::Text(f) => render_read_text(out, f),
        ReadEntry::Directory(d) => render_read_directory(out, d),
        ReadEntry::Image(i) => {
            let _ = writeln!(out, "{}", render_image(i));
        }
        ReadEntry::Audio(a) => {
            let sha = crate::changes::short_hash(&a.sha256);
            let ticket = a
                .download_path
                .as_deref()
                .map(|p| format!(", ticket:{p}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{} [audio {}, {}B, sha256:{sha}{ticket}]",
                display_path(&a.path),
                a.mime_type,
                a.bytes
            );
        }
        ReadEntry::Blob(b) => {
            let sha = crate::changes::short_hash(&b.sha256);
            let ticket = b
                .download_path
                .as_deref()
                .map(|p| format!(", ticket:{p}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{} [blob {}, {}B, sha256:{sha}{ticket}]",
                display_path(&b.path),
                b.mime_type,
                b.bytes
            );
        }
        ReadEntry::MediaMeta(m) => {
            let sha = if m.sha256_prefix.is_empty() {
                String::new()
            } else {
                format!(", sha256:{}", m.sha256_prefix)
            };
            let ticket = m
                .download_path
                .as_deref()
                .map(|p| format!(", ticket:{p}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{} [{} {}, {}B{sha}{ticket}]
{}",
                display_path(&m.path),
                m.kind,
                m.mime_type,
                m.total_bytes,
                m.hint
            );
        }
        ReadEntry::BinaryChunk(c) => {
            let sha = if c.sha256_prefix.is_empty() {
                String::new()
            } else {
                format!(", sha256:{}", c.sha256_prefix)
            };
            let eof = if c.eof { ", eof" } else { "" };
            let ticket = c
                .download_path
                .as_deref()
                .map(|p| format!(", ticket:{p}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{} [binary_chunk {}, {}+{}/{}B{eof}{sha}{ticket}]",
                display_path(&c.path),
                c.mime_type,
                c.byte_offset,
                c.bytes,
                c.total_bytes
            );
        }
        ReadEntry::Error(e) => {
            let _ = writeln!(
                out,
                "=== {} [Error: {}] {} ===",
                display_path(&e.path),
                e.error.code.as_str(),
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

fn format_utc_and_relative(unix_secs: u64, now_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    let rel = if now_secs >= unix_secs {
        let diff = now_secs - unix_secs;
        if diff < 60 {
            format!("{diff}s ago")
        } else if diff < 3600 {
            format!("{}m ago", diff / 60)
        } else if diff < 86_400 {
            format!("{}h ago", diff / 3600)
        } else {
            format!("{}d ago", diff / 86_400)
        }
    } else {
        "future".to_owned()
    };
    format!("{yr:04}-{m:02}-{d:02} {hh:02}:{mm:02}Z / {rel}")
}

pub(super) fn render_glob(r: &SearchResult) -> String {
    let mut out = String::new();
    push_search_header(&mut out, "Glob", "files", r);
    let show_meta = r.matches.len() <= 50;
    let now = crate::util::now_secs();
    for m in &r.matches {
        let p = rel_slash(&m.path);
        if show_meta && (m.bytes.is_some() || m.mtime_unix.is_some()) {
            let mut parts = Vec::new();
            if let Some(b) = m.bytes {
                parts.push(human_bytes(b));
            }
            if let Some(ts) = m.mtime_unix {
                parts.push(format_utc_and_relative(ts, now));
            }
            let _ = writeln!(out, "{p}  ({})", parts.join(", "));
        } else {
            let _ = writeln!(out, "{p}");
        }
    }
    out.trim_end_matches('\n').to_owned()
}

fn render_grep_match_line(
    out: &mut String,
    path: &str,
    m: &SearchMatch,
    file_hashes: &BTreeMap<String, String>,
) {
    let sym = m.enclosing_symbol.as_deref().filter(|s| !s.is_empty());
    if let Some(snippet) = m.snippet.as_deref() {
        match (m.line, sym) {
            (Some(line), Some(sym)) => {
                let _ = writeln!(out, "{path}:{line} [{sym}]:\n{snippet}");
            }
            (None, Some(sym)) => {
                let _ = writeln!(out, "[{sym}]:\n{snippet}");
            }
            (_, None) => {
                let _ = writeln!(out, "{snippet}");
            }
        }
        return;
    }
    match (m.line, m.text.as_deref()) {
        (Some(line), Some(text)) => {
            let trunc = if m.line_truncated == Some(true) {
                " [truncated]"
            } else {
                ""
            };
            if let Some(sym) = sym {
                let _ = writeln!(out, "{path}:{line} [{sym}]: {text}{trunc}");
            } else {
                let _ = writeln!(out, "{path}:{line}: {text}{trunc}");
            }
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

pub(super) fn render_grep(r: &SearchResult) -> String {
    let mut out = String::new();
    push_search_header(&mut out, "Grep", "matches", r);
    if let Some(notice) = r.notice.as_deref()
        && !notice.is_empty()
    {
        let _ = writeln!(out, "{notice}");
    }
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
