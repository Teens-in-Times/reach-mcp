//! Atomic diagnostic-block cascading error folder for `cargo`/`rustc`, `tsc`, and `go`.
//!
//! Preserves the first `MAX_ERRORS_PER_FILE` (`3`) complete root-cause diagnostic blocks per source
//! file (including all source-pointer windows and trailing `note:` / `help:` / `= note:` / `= help:`
//! fix suggestions so `context::extract_error_context_full` continues seeding auto-OCC), folds
//! the 4th+ cascading blocks per file, and **100% exempts** linker errors (`LNK\d+`,
//! `undefined reference`, `unresolved external symbol`, `ld:`), build-script/test panics,
//! `error: could not compile`, and `error: aborting due to` summaries.

use super::milestone::strip_ansi;
use std::collections::HashMap;

pub(super) const MAX_ERRORS_PER_FILE: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockRole {
    /// Error attributed to a specific file path; kept for counts `1..=3`, folded for `4+`.
    FileError { file: String },
    /// Non-error block (warnings, package headers, interlude lines) — preserved verbatim.
    Passthrough,
    /// Global fatal block without single-file cascading semantics (linker, build-script panic) — 100% exempt.
    ExemptFatal,
    /// Compiler trailing summary (`error: aborting due to`, `error: could not compile`, `Found N errors`, `FAIL`).
    /// Pending omission notices are flushed right before entering a `TrailingSummary` block.
    TrailingSummary,
}

struct DiagBlock<'a> {
    role: BlockRole,
    lines: Vec<&'a str>,
}

#[inline]
pub(super) fn looks_like_rustc_diagnostics(text: &str) -> bool {
    (text.contains("error[E") || text.contains("error: ")) && text.contains("--> ")
}

#[inline]
pub(super) fn looks_like_tsc_diagnostics(text: &str) -> bool {
    text.contains(": error TS") || text.contains(" - error TS")
}

#[inline]
pub(super) fn looks_like_go_diagnostics(text: &str) -> bool {
    text.contains(".go:")
        && (text.starts_with("# ") || text.contains("\n# ") || text.contains("\nFAIL\t"))
}

/// Fold cascading `rustc` / `cargo` error blocks in linear O(N) time over `lines`.
pub(super) fn fold_rustc_lines<'a>(lines: &[&'a str]) -> (String, bool) {
    if lines.is_empty() {
        return (String::new(), false);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ActiveKind {
        Error,
        Warning,
        Exempt,
        Summary,
    }

    let mut blocks: Vec<DiagBlock<'a>> = Vec::new();
    let mut cur_lines: Vec<&'a str> = Vec::new();
    let mut cur_kind: Option<ActiveKind> = None;
    let mut cur_file: Option<String> = None;
    let mut seen_subdiag = false;

    let finish_block = |blocks: &mut Vec<DiagBlock<'a>>,
                        cur_lines: &mut Vec<&'a str>,
                        cur_kind: &mut Option<ActiveKind>,
                        cur_file: &mut Option<String>,
                        seen_subdiag: &mut bool| {
        let Some(kind) = cur_kind.take() else {
            return;
        };
        if cur_lines.is_empty() {
            *cur_file = None;
            *seen_subdiag = false;
            return;
        }
        let lines_taken = std::mem::take(cur_lines);
        let file_taken = cur_file.take();
        *seen_subdiag = false;
        let role = match kind {
            ActiveKind::Summary => BlockRole::TrailingSummary,
            ActiveKind::Exempt => BlockRole::ExemptFatal,
            ActiveKind::Warning => BlockRole::Passthrough,
            ActiveKind::Error => match file_taken {
                Some(file) => BlockRole::FileError { file },
                // Unattributed errors (e.g. linker or workspace manifest errors) are 100% exempt.
                None => BlockRole::ExemptFatal,
            },
        };
        blocks.push(DiagBlock {
            role,
            lines: lines_taken,
        });
    };

    let mut i = 0usize;
    while i < lines.len() {
        let raw_line = lines[i];
        let clean_cow = strip_ansi(raw_line);
        let clean = clean_cow.as_ref();
        let trimmed = clean.trim_start();

        // 1. Check top-level summary markers first (`error: aborting due to`, `error: could not compile`, etc.).
        if is_rustc_summary_header(clean) {
            finish_block(
                &mut blocks,
                &mut cur_lines,
                &mut cur_kind,
                &mut cur_file,
                &mut seen_subdiag,
            );
            cur_kind = Some(ActiveKind::Summary);
            cur_lines.push(raw_line);
            i += 1;
            continue;
        }

        // 1b. Once inside an `ActiveKind::Exempt` block (custom build script output, linker dump,
        // or `---- test stdout ----`), keep unnumbered lines (even `error: ...` printed by user
        // scripts/tests) inside `Exempt` until a summary marker or numbered `error[E...]` arrives.
        if cur_kind == Some(ActiveKind::Exempt) && !clean.starts_with("error[") {
            cur_lines.push(raw_line);
            i += 1;
            continue;
        }

        // 2. Check global exempt fatal starts (custom build script failure, linker errors, panics, test failure listings).
        if is_rustc_exempt_fatal_start(clean) {
            finish_block(
                &mut blocks,
                &mut cur_lines,
                &mut cur_kind,
                &mut cur_file,
                &mut seen_subdiag,
            );
            cur_kind = Some(ActiveKind::Exempt);
            cur_lines.push(raw_line);
            i += 1;
            continue;
        }

        // 3. Check primary `error[E...]:` or `error:` header at column 0.
        if is_rustc_primary_error_start(clean) {
            finish_block(
                &mut blocks,
                &mut cur_lines,
                &mut cur_kind,
                &mut cur_file,
                &mut seen_subdiag,
            );
            let kind = if contains_linker_or_panic_marker(clean) {
                ActiveKind::Exempt
            } else {
                ActiveKind::Error
            };
            cur_kind = Some(kind);
            cur_lines.push(raw_line);
            i += 1;
            continue;
        }

        // 4. Check primary `warning[...]:` or `warning:` header at column 0.
        if is_rustc_primary_warning_start(clean) {
            finish_block(
                &mut blocks,
                &mut cur_lines,
                &mut cur_kind,
                &mut cur_file,
                &mut seen_subdiag,
            );
            cur_kind = Some(ActiveKind::Warning);
            cur_lines.push(raw_line);
            i += 1;
            continue;
        }

        // 5. Continuation of an active diagnostic block.
        if let Some(active) = cur_kind {
            if active == ActiveKind::Exempt {
                // Build script panics and linker dumps stay inside Exempt until the next primary diagnostic/summary.
                cur_lines.push(raw_line);
                i += 1;
                continue;
            }

            if contains_linker_or_panic_marker(clean) {
                cur_kind = Some(ActiveKind::Exempt);
                cur_file = None;
                cur_lines.push(raw_line);
                i += 1;
                continue;
            }

            if trimmed.is_empty() {
                // Attach blank separator line to the active block so folded blocks don't leave blank-line floods,
                // and close the block unless the next line is still an indented diagnostic continuation.
                cur_lines.push(raw_line);
                let next_continues = lines.get(i + 1).is_some_and(|nxt| {
                    let nc = strip_ansi(nxt);
                    is_rustc_indented_or_subdiag_continuation(nc.as_ref())
                });
                if !next_continues {
                    finish_block(
                        &mut blocks,
                        &mut cur_lines,
                        &mut cur_kind,
                        &mut cur_file,
                        &mut seen_subdiag,
                    );
                }
                i += 1;
                continue;
            }

            if is_rustc_subdiag_header(clean) {
                seen_subdiag = true;
                cur_lines.push(raw_line);
                i += 1;
                continue;
            }

            // Capture primary `--> file:line:col` within lines 2..=6 before any `note:`/`help:` sub-diagnostic.
            if active == ActiveKind::Error
                && cur_file.is_none()
                && !seen_subdiag
                && cur_lines.len() < 6
                && let Some(file) = parse_rustc_arrow_file(trimmed)
            {
                cur_file = Some(file.to_owned());
                cur_lines.push(raw_line);
                i += 1;
                continue;
            }

            if is_rustc_continuation_line(clean, cur_lines.len() <= 4 && cur_file.is_none()) {
                cur_lines.push(raw_line);
                i += 1;
                continue;
            }

            finish_block(
                &mut blocks,
                &mut cur_lines,
                &mut cur_kind,
                &mut cur_file,
                &mut seen_subdiag,
            );
        }

        // 6. Standalone passthrough line outside any diagnostic block.
        blocks.push(DiagBlock {
            role: if contains_linker_or_panic_marker(clean) {
                BlockRole::ExemptFatal
            } else {
                BlockRole::Passthrough
            },
            lines: vec![raw_line],
        });
        i += 1;
    }

    finish_block(
        &mut blocks,
        &mut cur_lines,
        &mut cur_kind,
        &mut cur_file,
        &mut seen_subdiag,
    );

    render_folded_blocks(&blocks)
}

/// Fold cascading TypeScript `tsc` error blocks (both classic `file(l,c): error TS...` and `--pretty` `file:l:c - error TS...`).
pub(super) fn fold_tsc_output<'a>(text: &'a str) -> (String, bool) {
    let lines: Vec<&'a str> = text.lines().collect();
    if lines.is_empty() {
        return (String::new(), false);
    }

    let mut blocks: Vec<DiagBlock<'a>> = Vec::new();
    let mut cur_role: Option<BlockRole> = None;
    let mut cur_lines: Vec<&'a str> = Vec::new();

    let flush_cur = |blocks: &mut Vec<DiagBlock<'a>>,
                     cur_role: &mut Option<BlockRole>,
                     cur_lines: &mut Vec<&'a str>| {
        if let Some(role) = cur_role.take()
            && !cur_lines.is_empty()
        {
            blocks.push(DiagBlock {
                role,
                lines: std::mem::take(cur_lines),
            });
        }
    };

    for &raw_line in &lines {
        let clean_cow = strip_ansi(raw_line);
        let clean = clean_cow.as_ref();
        let trimmed = clean.trim_start();

        if is_tsc_summary_line(clean) {
            flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);
            cur_role = Some(BlockRole::TrailingSummary);
            cur_lines.push(raw_line);
            continue;
        }

        if let Some((file_opt, is_err)) = parse_tsc_header(clean) {
            flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);
            cur_role = Some(match (is_err, file_opt) {
                (true, Some(f)) => BlockRole::FileError { file: f.to_owned() },
                (true, None) => BlockRole::ExemptFatal,
                (false, _) => BlockRole::Passthrough,
            });
            cur_lines.push(raw_line);
            continue;
        }

        if matches!(cur_role, Some(BlockRole::TrailingSummary)) {
            if trimmed.is_empty() || clean.starts_with(' ') || clean.starts_with('\t') {
                cur_lines.push(raw_line);
                continue;
            }
            flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);
        } else if cur_role.is_some()
            && (trimmed.is_empty()
                || clean.starts_with(' ')
                || clean.starts_with('\t')
                || is_tsc_pretty_gutter_line(clean))
        {
            cur_lines.push(raw_line);
            continue;
        }

        flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);
        blocks.push(DiagBlock {
            role: if contains_linker_or_panic_marker(clean) {
                BlockRole::ExemptFatal
            } else {
                BlockRole::Passthrough
            },
            lines: vec![raw_line],
        });
    }
    flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);

    render_folded_blocks(&blocks)
}

/// Fold cascading Go compiler (`go build` / `go test` / `go vet`) error blocks.
pub(super) fn fold_go_lines<'a>(lines: &[&'a str]) -> (String, bool) {
    if lines.is_empty() {
        return (String::new(), false);
    }

    let mut blocks: Vec<DiagBlock<'a>> = Vec::new();
    let mut cur_role: Option<BlockRole> = None;
    let mut cur_lines: Vec<&'a str> = Vec::new();

    let flush_cur = |blocks: &mut Vec<DiagBlock<'a>>,
                     cur_role: &mut Option<BlockRole>,
                     cur_lines: &mut Vec<&'a str>| {
        if let Some(role) = cur_role.take()
            && !cur_lines.is_empty()
        {
            blocks.push(DiagBlock {
                role,
                lines: std::mem::take(cur_lines),
            });
        }
    };

    for &raw_line in lines {
        let clean_cow = strip_ansi(raw_line);
        let clean = clean_cow.as_ref();

        if is_go_summary_line(clean) {
            flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);
            blocks.push(DiagBlock {
                role: BlockRole::TrailingSummary,
                lines: vec![raw_line],
            });
            continue;
        }

        if cur_role.is_some() && (clean.starts_with('\t') || clean.starts_with("  ")) {
            if contains_linker_or_panic_marker(clean) {
                cur_role = Some(BlockRole::ExemptFatal);
            }
            cur_lines.push(raw_line);
            continue;
        }

        flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);

        if contains_linker_or_panic_marker(clean)
            || clean.starts_with("panic:")
            || clean.starts_with("go: ")
            || clean.contains("/link:")
        {
            blocks.push(DiagBlock {
                role: BlockRole::ExemptFatal,
                lines: vec![raw_line],
            });
            continue;
        }

        if let Some(file) = parse_go_error_file(clean) {
            cur_role = Some(BlockRole::FileError {
                file: file.to_owned(),
            });
            cur_lines.push(raw_line);
            continue;
        }

        blocks.push(DiagBlock {
            role: BlockRole::Passthrough,
            lines: vec![raw_line],
        });
    }
    flush_cur(&mut blocks, &mut cur_role, &mut cur_lines);

    render_folded_blocks(&blocks)
}

fn render_folded_blocks(blocks: &[DiagBlock<'_>]) -> (String, bool) {
    let mut per_file_counts: HashMap<String, usize> = HashMap::new();
    let mut pending_omitted: Vec<(String, usize)> = Vec::new();
    let mut pending_idx: HashMap<String, usize> = HashMap::new();
    let mut out_lines: Vec<std::borrow::Cow<'_, str>> = Vec::new();
    let mut did_fold = false;

    let flush_omitted = |pending_omitted: &mut Vec<(String, usize)>,
                         pending_idx: &mut HashMap<String, usize>,
                         out_lines: &mut Vec<std::borrow::Cow<'_, str>>| {
        if pending_omitted.is_empty() {
            return;
        }
        for (file, omitted) in pending_omitted.drain(..) {
            let safe_file = sanitize_and_cap_diag_file(&file, 200);
            out_lines.push(std::borrow::Cow::Owned(format!(
                "[compact: omitted {omitted} cascading error(s) in {safe_file}; full output in raw_stdout / load(\"_out_N\")]"
            )));
        }
        pending_idx.clear();
    };

    for block in blocks {
        match &block.role {
            BlockRole::FileError { file } => {
                let count = per_file_counts.entry(file.clone()).or_insert(0);
                *count += 1;
                if *count <= MAX_ERRORS_PER_FILE {
                    for &l in &block.lines {
                        out_lines.push(std::borrow::Cow::Borrowed(l));
                    }
                } else {
                    did_fold = true;
                    if let Some(&slot) = pending_idx.get(file) {
                        pending_omitted[slot].1 += 1;
                    } else {
                        let slot = pending_omitted.len();
                        pending_idx.insert(file.clone(), slot);
                        pending_omitted.push((file.clone(), 1));
                    }
                }
            }
            BlockRole::TrailingSummary => {
                flush_omitted(&mut pending_omitted, &mut pending_idx, &mut out_lines);
                for &l in &block.lines {
                    out_lines.push(std::borrow::Cow::Borrowed(l));
                }
            }
            BlockRole::ExemptFatal | BlockRole::Passthrough => {
                for &l in &block.lines {
                    out_lines.push(std::borrow::Cow::Borrowed(l));
                }
            }
        }
    }

    flush_omitted(&mut pending_omitted, &mut pending_idx, &mut out_lines);

    if !did_fold {
        return (String::new(), false);
    }

    let total_bytes: usize = out_lines
        .iter()
        .map(|s| s.len())
        .sum::<usize>()
        .saturating_add(out_lines.len());
    let mut rendered = String::with_capacity(total_bytes);
    for (idx, line) in out_lines.iter().enumerate() {
        if idx > 0 {
            rendered.push('\n');
        }
        rendered.push_str(line);
    }
    (rendered, true)
}

fn sanitize_and_cap_diag_file(raw: &str, max_bytes: usize) -> String {
    let mut clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    if clean.len() > max_bytes {
        let mut end = max_bytes.saturating_sub(3);
        while end > 0 && !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean.truncate(end);
        clean.push_str("...");
    }
    clean
}

fn is_rustc_summary_header(clean: &str) -> bool {
    clean.starts_with("error: aborting due to ")
        || clean.starts_with("error: could not compile ")
        || clean.starts_with("Some errors have detailed explanations:")
        || clean.starts_with("For more information about an error,")
        || clean.starts_with("error: build failed")
        || clean.starts_with("error: test failed")
        || (clean.starts_with("error: ") && clean.contains(" target failed:"))
        || (clean.starts_with("warning: ")
            && clean.contains(" generated ")
            && clean.contains(" warning"))
        || clean.starts_with("warning: build failed, waiting for other jobs to finish")
}

fn is_rustc_exempt_fatal_start(clean: &str) -> bool {
    clean.starts_with("error: failed to run custom build command for ")
        || clean.starts_with("error: linking with ")
        || clean.starts_with("failures:")
        || (clean.starts_with("---- ") && clean.ends_with(" stdout ----"))
        || contains_linker_or_panic_marker(clean)
}

fn is_rustc_primary_error_start(clean: &str) -> bool {
    clean.starts_with("error:") || clean.starts_with("error[") || clean.starts_with("fatal error:")
}

fn is_rustc_primary_warning_start(clean: &str) -> bool {
    clean.starts_with("warning:") || clean.starts_with("warning[")
}

fn is_rustc_subdiag_header(clean: &str) -> bool {
    let t = clean.trim_start();
    clean.starts_with("note:")
        || clean.starts_with("help:")
        || clean.starts_with("note[")
        || clean.starts_with("help[")
        || t.starts_with("= note:")
        || t.starts_with("= help:")
        || t.starts_with("= warning:")
}

fn is_rustc_indented_or_subdiag_continuation(clean: &str) -> bool {
    if is_rustc_subdiag_header(clean) {
        return true;
    }
    let t = clean.trim_start();
    t.starts_with("--> ")
        || t.starts_with("::: ")
        || t.starts_with('|')
        || t == "..."
        || t.starts_with("... ")
        || starts_with_gutter_number_pipe(clean)
}

fn is_rustc_continuation_line(clean: &str, allow_wrapped_header: bool) -> bool {
    if is_rustc_indented_or_subdiag_continuation(clean) {
        return true;
    }
    // Indented multi-line note/help/header text inside an active diagnostic block.
    if clean.starts_with("  ") || clean.starts_with('\t') {
        return true;
    }
    allow_wrapped_header && clean.starts_with(' ')
}

fn starts_with_gutter_number_pipe(clean: &str) -> bool {
    let t = clean.trim_start();
    let digits_end = t.bytes().take_while(u8::is_ascii_digit).count();
    if digits_end == 0 {
        return false;
    }
    let after_digits = t[digits_end..].trim_start();
    after_digits.starts_with('|')
}

/// Extract `<file>` from `--> <file>:<line>:<col>` (or `--> <file>:<line>`), handling Windows
/// drive letters (`G:\Project\src\a.rs:42:9`) cleanly by stripping numeric suffixes from the right.
fn parse_rustc_arrow_file(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("-->")?.trim();
    strip_trailing_line_col(rest)
}

fn strip_trailing_line_col(spec: &str) -> Option<&str> {
    let (lhs, rhs) = spec.rsplit_once(':')?;
    let rhs_digits = rhs.bytes().take_while(u8::is_ascii_digit).count();
    if rhs_digits == 0 || lhs.is_empty() {
        return None;
    }
    if let Some((file_candidate, mid)) = lhs.rsplit_once(':')
        && !mid.is_empty()
        && mid.bytes().all(|b| b.is_ascii_digit())
        && !file_candidate.is_empty()
    {
        return Some(file_candidate.trim());
    }
    // Single `<file>:<line>` form (guard against lone Windows drive letter `"C"`).
    if lhs.len() == 1 && lhs.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    Some(lhs.trim())
}

fn contains_linker_or_panic_marker(clean: &str) -> bool {
    if has_msvc_lnk_code(clean) {
        return true;
    }
    let hb = clean.as_bytes();
    use super::compact::contains_ascii_ci;
    contains_ascii_ci(hb, b"undefined reference")
        || contains_ascii_ci(hb, b"unresolved external symbol")
        || contains_ascii_ci(hb, b"duplicate symbol")
        || (hb.len() >= 3 && hb[..3].eq_ignore_ascii_case(b"ld:"))
        || contains_ascii_ci(hb, b" ld: ")
        || contains_ascii_ci(hb, b"/ld:")
        || contains_ascii_ci(hb, b"\\ld.exe:")
        || contains_ascii_ci(hb, b"lld-link:")
        || contains_ascii_ci(hb, b"rust-lld:")
        || contains_ascii_ci(hb, b"collect2: error:")
        || contains_ascii_ci(hb, b"link : fatal error")
        || contains_ascii_ci(hb, b"panicked at ")
        || (hb.len() >= 8
            && hb[..8].eq_ignore_ascii_case(b"thread '")
            && contains_ascii_ci(hb, b"panicked"))
}

fn has_msvc_lnk_code(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 7 {
        return false;
    }
    for i in 0..=b.len() - 7 {
        if b[i..i + 3].eq_ignore_ascii_case(b"lnk")
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            && b[i + 3..i + 7].iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn is_tsc_summary_line(clean: &str) -> bool {
    let t = clean.trim_start();
    (t.starts_with("Found ") && t.contains(" error"))
        || (t.starts_with("Errors") && t.contains("Files"))
}

/// Returns `Some((Some(file) | None, is_error))` when `clean` starts a `tsc` diagnostic block.
fn parse_tsc_header(clean: &str) -> Option<(Option<&str>, bool)> {
    // 1. Global unattributed TS error (`error TS6053: ...`).
    let trimmed = clean.trim_start();
    if let Some(rest) = trimmed.strip_prefix("error TS")
        && has_ts_code_colon(rest)
    {
        return Some((None, true));
    }

    // 2. Classic format: `path/file.ts(12,5): error TS2322: ...`
    for (marker, is_err) in [("): error TS", true), ("): warning TS", false)] {
        if let Some(pos) = clean.find(marker)
            && has_ts_code_colon(&clean[pos + marker.len()..])
            && let Some(open_paren) = clean[..pos].rfind('(')
        {
            let coords = &clean[open_paren + 1..pos];
            if let Some((l, c)) = coords.split_once(',')
                && !l.is_empty()
                && !c.is_empty()
                && l.bytes().all(|b| b.is_ascii_digit())
                && c.bytes().all(|b| b.is_ascii_digit())
            {
                let file = clean[..open_paren].trim();
                if !file.is_empty() {
                    return Some((Some(file), is_err));
                }
            }
        }
    }

    // 3. Pretty format: `path/file.ts:12:5 - error TS2322: ...`
    for (marker, is_err) in [(" - error TS", true), (" - warning TS", false)] {
        if let Some(pos) = clean.find(marker)
            && has_ts_code_colon(&clean[pos + marker.len()..])
            && let Some(file) = strip_trailing_line_col(&clean[..pos])
        {
            return Some((Some(file), is_err));
        }
    }

    None
}

fn has_ts_code_colon(rest: &str) -> bool {
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    (3..=5).contains(&digits) && rest.as_bytes().get(digits) == Some(&b':')
}

fn is_tsc_pretty_gutter_line(clean: &str) -> bool {
    let digits = clean.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && clean.as_bytes().get(digits) == Some(&b' ')
}

fn is_go_summary_line(clean: &str) -> bool {
    clean == "FAIL"
        || clean.starts_with("FAIL\t")
        || clean.starts_with("FAIL ")
        || clean.starts_with("exit status ")
}

fn parse_go_error_file(clean: &str) -> Option<&str> {
    if clean.starts_with([' ', '\t', '#']) {
        return None;
    }
    let go_pos = clean.find(".go:")?;
    let file = &clean[..go_pos + 3];
    if file.is_empty() {
        return None;
    }
    let after = &clean[go_pos + 4..];
    let line_digits = after.bytes().take_while(u8::is_ascii_digit).count();
    if line_digits == 0 || after.as_bytes().get(line_digits) != Some(&b':') {
        return None;
    }
    Some(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustc_atomic_blocks_keep_first_three_with_notes_exempt_linker_and_fold_rest() {
        let mut raw_lines: Vec<String> = Vec::new();
        for idx in 1..=5 {
            raw_lines.push(format!("error[E0308]: mismatched types #{idx}"));
            raw_lines.push(format!("  --> crates/foo/src/bar.rs:{}:9", idx * 10));
            raw_lines.push("   |".into());
            raw_lines.push(format!("{} |     let x: u32 = \"bad_{idx}\";", idx * 10));
            raw_lines.push("   |                  ^^^^^ expected `u32`, found `&str`".into());
            raw_lines.push(format!("help: fix suggestion #{idx}"));
            raw_lines.push(format!("   = note: extra note #{idx}"));
            raw_lines.push(String::new());
        }
        // Second file error (count = 1 for other.rs -> must be kept!).
        raw_lines.push("error[E0425]: cannot find value `missing_val`".into());
        raw_lines.push("  --> G:\\Project\\crates\\foo\\src\\other.rs:14:5".into());
        raw_lines.push("   |".into());
        raw_lines.push("14 |     missing_val".into());
        raw_lines.push("   |     ^^^^^^^^^^^ not found in this scope".into());
        raw_lines.push(String::new());

        // Linker error (100% exempt!).
        raw_lines.push("error: linking with `link.exe` failed: exit code: 1120".into());
        raw_lines
            .push("  = note: foo.obj : error LNK2019: unresolved external symbol c_hook".into());
        raw_lines.push("  = note: ld: undefined reference to `c_hook`".into());
        raw_lines.push(String::new());

        // Trailing summaries (100% exempt; omission notice inserted right before!).
        raw_lines.push("error: aborting due to 7 previous errors".into());
        raw_lines.push("error: could not compile `foo` (lib) due to 7 previous errors".into());

        let refs: Vec<&str> = raw_lines.iter().map(String::as_str).collect();
        let (folded, did_fold) = fold_rustc_lines(&refs);
        assert!(did_fold);

        // Blocks 1..=3 of bar.rs + their help/note lines preserved completely.
        for kept_idx in 1..=3 {
            assert!(folded.contains(&format!("mismatched types #{kept_idx}")));
            assert!(folded.contains(&format!("fix suggestion #{kept_idx}")));
            assert!(folded.contains(&format!("extra note #{kept_idx}")));
        }
        // Blocks 4..=5 of bar.rs omitted completely (no orphaned help/note!).
        for dropped_idx in 4..=5 {
            assert!(!folded.contains(&format!("mismatched types #{dropped_idx}")));
            assert!(!folded.contains(&format!("fix suggestion #{dropped_idx}")));
            assert!(!folded.contains(&format!("extra note #{dropped_idx}")));
        }
        // Windows drive-letter path other.rs preserved.
        assert!(folded.contains("cannot find value `missing_val`"));
        assert!(folded.contains("G:\\Project\\crates\\foo\\src\\other.rs:14:5"));

        // Linker error & summaries 100% preserved, and omission notice placed right before `error: aborting`.
        assert!(folded.contains("error LNK2019: unresolved external symbol c_hook"));
        assert!(folded.contains("ld: undefined reference to `c_hook`"));
        let notice = "[compact: omitted 2 cascading error(s) in crates/foo/src/bar.rs; full output in raw_stdout / load(\"_out_N\")]";
        let notice_pos = folded.find(notice).expect("omission notice present");
        let abort_pos = folded
            .find("error: aborting due to 7 previous errors")
            .expect("aborting summary present");
        assert!(
            notice_pos < abort_pos,
            "omission notice must appear before trailing summary:\n{folded}"
        );
        assert!(folded.contains("error: could not compile `foo`"));
    }

    #[test]
    fn tsc_and_go_fold_fourth_plus_per_file_errors() {
        let mut tsc = String::new();
        for i in 1..=5 {
            tsc.push_str(&format!(
                "src/app.ts({i}0,5): error TS2322: Type 'string' is not assignable #{i}.\n  Types of property 'id' are incompatible #{i}.\n"
            ));
        }
        tsc.push_str("Found 5 errors in the same file, starting at: src/app.ts:10\n");
        let (folded_tsc, did_tsc) = fold_tsc_output(&tsc);
        assert!(did_tsc);
        assert!(folded_tsc.contains("not assignable #3"));
        assert!(!folded_tsc.contains("not assignable #4"));
        assert!(!folded_tsc.contains("incompatible #4"));
        assert!(folded_tsc.contains(
            "[compact: omitted 2 cascading error(s) in src/app.ts; full output in raw_stdout / load(\"_out_N\")]\nFound 5 errors"
        ));

        let mut go_lines = vec!["# example.com/app"];
        let owned: Vec<String> = (1..=5)
            .map(|i| format!("pkg/handler.go:{i}2:4: undefined: missingSym{i}"))
            .collect();
        for s in &owned {
            go_lines.push(s.as_str());
        }
        go_lines.push("FAIL\texample.com/app [build failed]");
        let (folded_go, did_go) = fold_go_lines(&go_lines);
        assert!(did_go);
        assert!(folded_go.contains("# example.com/app"));
        assert!(folded_go.contains("missingSym3"));
        assert!(!folded_go.contains("missingSym4"));
        assert!(folded_go.contains(
            "[compact: omitted 2 cascading error(s) in pkg/handler.go; full output in raw_stdout / load(\"_out_N\")]\nFAIL\texample.com/app"
        ));
    }

    #[test]
    fn compound_tsc_resets_trailing_summary_and_exempt_build_script_keeps_inner_error_lines() {
        let mut compound_tsc = String::new();
        for i in 1..=4 {
            compound_tsc.push_str(&format!("pkgA/a.ts({i},1): error TS2322: bad A #{i}\n"));
        }
        compound_tsc.push_str("Found 4 errors in the same file, starting at: pkgA/a.ts:1\n");
        for i in 1..=4 {
            compound_tsc.push_str(&format!("pkgB/b.ts({i},1): error TS999: bad B #{i}\n"));
        }
        compound_tsc.push_str("Found 4 errors in the same file, starting at: pkgB/b.ts:1\n");
        let (folded_tsc, did_tsc) = fold_tsc_output(&compound_tsc);
        assert!(did_tsc);
        assert!(folded_tsc.contains("bad B #3"), "{folded_tsc}");
        assert!(!folded_tsc.contains("bad B #4"), "{folded_tsc}");
        assert!(folded_tsc.contains("omitted 1 cascading error(s) in pkgA/a.ts"));
        assert!(folded_tsc.contains("omitted 1 cascading error(s) in pkgB/b.ts"));

        // Custom build script failure printing `error: missing libssl` must stay 100% exempt.
        let mut build_lines: Vec<String> = Vec::new();
        for idx in 1..=4 {
            build_lines.push(format!("error[E0425]: cannot find `sym_{idx}`"));
            build_lines.push(format!("  --> src/lib.rs:{idx}:5"));
            build_lines.push("   |".into());
            build_lines.push(format!("{idx} |     sym_{idx}"));
            build_lines.push(String::new());
        }
        build_lines
            .push("error: failed to run custom build command for `openssl-sys v0.9.100`".into());
        build_lines.push("--- stderr".into());
        build_lines.push("error: pkg-config could not find libssl".into());
        build_lines.push("warning: build failed, waiting for other jobs to finish...".into());
        let refs: Vec<&str> = build_lines.iter().map(String::as_str).collect();
        let (folded_rs, did_rs) = fold_rustc_lines(&refs);
        assert!(did_rs);
        assert!(
            folded_rs.contains("error: pkg-config could not find libssl"),
            "{folded_rs}"
        );

        // Issue #23 #3: primary `-->` on line 6 IS attributed to the file, whereas line 7 is NOT.
        let mut line7_blocks: Vec<String> = Vec::new();
        for idx in 1..=4 {
            line7_blocks.push(format!("error[E0308]: wrapped header #{idx}"));
            line7_blocks.push("  wrapped line 2".into());
            line7_blocks.push("  wrapped line 3".into());
            line7_blocks.push("  wrapped line 4".into());
            line7_blocks.push("  wrapped line 5".into());
            line7_blocks.push("  wrapped line 6".into());
            line7_blocks.push(format!("  --> src/late.rs:{idx}:1"));
            line7_blocks.push(String::new());
        }
        let refs7: Vec<&str> = line7_blocks.iter().map(String::as_str).collect();
        let (_, folded7) = fold_rustc_lines(&refs7);
        assert!(
            !folded7,
            "arrow pointer on line 7 (beyond 2..=6) must not trigger per-file folding"
        );

        let mut line6_blocks: Vec<String> = Vec::new();
        for idx in 1..=4 {
            line6_blocks.push(format!("error[E0308]: wrapped header #{idx}"));
            line6_blocks.push("  wrapped line 2".into());
            line6_blocks.push("  wrapped line 3".into());
            line6_blocks.push("  wrapped line 4".into());
            line6_blocks.push("  wrapped line 5".into());
            line6_blocks.push(format!("  --> src/sixth.rs:{idx}:1"));
            line6_blocks.push(String::new());
        }
        let refs6: Vec<&str> = line6_blocks.iter().map(String::as_str).collect();
        let (out6, folded6) = fold_rustc_lines(&refs6);
        assert!(
            folded6,
            "arrow pointer on line 6 must be attributed and fold 4th block"
        );
        assert!(out6.contains("omitted 1 cascading error(s) in src/sixth.rs"));
    }
}
