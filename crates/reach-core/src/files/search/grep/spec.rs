use crate::{
    error::{Code, Failure, Result},
    operation::GrepArgs,
};
use memchr::memmem;
use regex::bytes::RegexBuilder;

/// Returns true if a regex character class `[...]` contains a range or nested class that could
/// match `\n` (`0x0A`) or `\r` (`0x0D`), while keeping common printable ASCII ranges like
/// `[0-9]` and `[a-z]` on the fast jump-ahead path.
fn has_unsafe_char_class_range(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    let mut at_class_start = false;
    let mut prev_printable: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            prev_printable = None;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_class {
            if b == b'[' {
                in_class = true;
                at_class_start = true;
                prev_printable = None;
            }
            i += 1;
            continue;
        }
        if b == b']' && !at_class_start {
            in_class = false;
            prev_printable = None;
            i += 1;
            continue;
        }
        if b == b'[' {
            // Nested character class / set operator (e.g. `[[a-z]--[b]]`): bail out conservatively.
            return true;
        }
        if b == b'-' && !at_class_start && i + 1 < bytes.len() && bytes[i + 1] != b']' {
            let next = bytes[i + 1];
            let next_safe = !matches!(next, b'\\' | b'[' | b'-') && (0x20..=0x7e).contains(&next);
            let prev_safe = prev_printable.is_some_and(|p| (0x20..=0x7e).contains(&p));
            if !(prev_safe && next_safe) {
                return true;
            }
            prev_printable = None;
            i += 2;
            continue;
        }
        if at_class_start && b == b'^' {
            return true;
        }
        at_class_start = false;
        prev_printable = (0x20..=0x7e).contains(&b).then_some(b);
        i += 1;
    }
    in_class
}

pub(super) fn is_jump_safe(pattern: &str, fixed_strings: bool) -> bool {
    if pattern.is_empty() || pattern.contains(['\n', '\r']) {
        return false;
    }
    if fixed_strings {
        return true;
    }
    const UNSAFE_SUBSTRINGS: &[&str] = &[
        "^", "$", "\\A", "\\z", "\\Z", "\\n", "\\r", "\\t", "\\v", "\\f", "\\a", "\\0", "\\s",
        "\\W", "\\D", "[^", "(?", "[[:", "\\p", "\\P", "\\x", "\\u", "\\U", "\\b", "\\B",
    ];
    !UNSAFE_SUBSTRINGS.iter().any(|s| pattern.contains(s)) && !has_unsafe_char_class_range(pattern)
}

pub(in crate::files::search) struct GrepSpec {
    pub(super) glob: Option<globset::GlobMatcher>,
    pub(super) regex: regex::bytes::Regex,
    pub(super) literal: Option<memmem::Finder<'static>>,
    pub(super) jump_safe: bool,
    pub(super) skip_prefilter: bool,
    pub(super) max: usize,
    pub(super) files_only: bool,
    pub(super) include_ignored: bool,
    pub(super) include_symbols: bool,
    pub(super) context: usize,
    pub(super) context_omitted: bool,
    pub(super) max_per_file: Option<usize>,
    pub(super) kind_mask: u8,
    pub(super) notice: Option<String>,
}

pub(in crate::files::search) fn compile_grep_spec(
    a: &GrepArgs,
    glob: Option<globset::GlobMatcher>,
    max: usize,
) -> Result<GrepSpec> {
    let pattern = &a.pattern;
    let mut fixed_strings = a.fixed_strings;
    let mut notice: Option<String> = None;
    let effective_pattern = if fixed_strings {
        regex::escape(pattern)
    } else {
        pattern.clone()
    };
    // Multi-line + CRLF mode ensures line-anchored patterns (`^...`, `...$`) match on
    // every line (both LF and CRLF) during the whole-file fast pre-filter.
    let build_re = |pat: &str| {
        RegexBuilder::new(pat)
            .multi_line(true)
            .crlf(true)
            .case_insensitive(a.case_insensitive)
            .size_limit(2 * 1024 * 1024)
            .build()
    };
    let regex = match build_re(&effective_pattern) {
        Ok(r) => r,
        Err(regex::Error::Syntax(_)) if !fixed_strings => {
            fixed_strings = true;
            notice = Some("[grep: invalid regex syntax, auto-matched as literal]".to_owned());
            build_re(&regex::escape(pattern)).map_err(|e| {
                Failure::new(
                    Code::InvalidArguments,
                    format!("Invalid pattern: {e}"),
                    "Shorten or simplify the search pattern.",
                )
            })?
        }
        Err(e) => {
            return Err(Failure::new(
                Code::InvalidArguments,
                format!("Invalid regex pattern: {e}"),
                "Pass fixed_strings: true for literal search, or escape regex metacharacters (e.g. \\{).",
            ));
        }
    };
    let jump_safe = is_jump_safe(pattern, fixed_strings)
        && (fixed_strings
            || (!regex.is_match(b"") && !regex.is_match(b"\n") && !regex.is_match(b"\r")));
    let skip_prefilter = !fixed_strings
        && (pattern.contains("\\A") || pattern.contains("\\z") || pattern.contains("\\Z"));
    let kind_mask = match a.kind.as_deref() {
        Some(list) if !list.is_empty() => {
            let mut mask = 0u8;
            for item in list {
                mask |= crate::outline::ast_kind::parse_kind_mask(item)?;
            }
            mask
        }
        _ => 0,
    };
    if kind_mask != 0 && cfg!(not(feature = "ast")) {
        return Err(Failure::invalid(
            "grep `kind` filter requires the `ast` feature (disabled in this build)",
        ));
    }
    let literal = if fixed_strings && !a.case_insensitive && jump_safe {
        Some(memmem::Finder::new(pattern.as_bytes()).into_owned())
    } else {
        None
    };
    Ok(GrepSpec {
        glob,
        regex,
        literal,
        jump_safe,
        skip_prefilter,
        max,
        files_only: a.files_only,
        include_ignored: a.include_ignored,
        include_symbols: a.include_symbols,
        context: a.context.map(|n| n.get() as usize).unwrap_or(0),
        context_omitted: a.context.is_none(),
        max_per_file: a.max_per_file.map(|n| n.get() as usize),
        kind_mask,
        notice,
    })
}
