//! Spill-to-Store 7-class semantic distillation (`DocProfile`) and pure-Rust
//! identifier/CJK-aware sparse BM25 query engine with fence-balanced snippets.
// Adapted in part from QwinkleTee/fastsh (MIT License)

pub(crate) mod bm25;
pub(crate) mod chunks;
pub(crate) mod profile;
pub(crate) mod renderers;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub(in crate::code_mode) use profile::DocProfile;
pub(in crate::code_mode) use renderers::{render_spilled_section, render_spilled_with_profile};

pub(in crate::code_mode) const CACHED_STRUCTURE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DocKind {
    Json,
    Table,
    BuildLog,
    Markdown,
    Code,
    Diff,
    Flat,
}

impl DocKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Table => "table",
            Self::BuildLog => "build_log",
            Self::Markdown => "markdown",
            Self::Code => "code",
            Self::Diff => "diff",
            Self::Flat => "flat",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Chunk {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) level: u8,
    pub(crate) heading: String,
    pub(crate) breadcrumb: String,
    pub(crate) preview: String,
    pub(crate) is_boilerplate: bool,
    pub(crate) has_code: bool,
    pub(crate) byte_start: usize,
    pub(crate) byte_end: usize,
}

/// Serializable pre-computed structural index (ready for sidecar caching and W3-C reuse)
/// with strict byte/UTF-8 boundary and line-count validation via [`CachedStructure::applies_to`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedStructure {
    pub(crate) version: u32,
    pub(crate) doc_kind: DocKind,
    pub(crate) byte_len: usize,
    pub(crate) line_count: usize,
    pub(crate) chunks: Vec<Chunk>,
    pub(crate) sub_chunks: Vec<Chunk>,
}

impl CachedStructure {
    #[allow(dead_code)]
    pub(in crate::code_mode) fn from_profile(profile: &DocProfile) -> Self {
        Self {
            version: CACHED_STRUCTURE_VERSION,
            doc_kind: profile.kind,
            byte_len: profile.byte_len,
            line_count: profile.line_count,
            chunks: profile.chunks.clone(),
            sub_chunks: profile.sub_chunks.clone(),
        }
    }

    /// Validates that every cached byte span and line span safely applies to `text` without
    /// out-of-bounds slicing, non-monotonic overlap, or mid-codepoint UTF-8 splits.
    #[allow(dead_code)]
    pub(crate) fn applies_to(&self, text: &str) -> bool {
        if self.version != CACHED_STRUCTURE_VERSION || self.byte_len != text.len() {
            return false;
        }
        let actual_lines = approx_lines(text);
        if self.line_count != actual_lines {
            return false;
        }
        let valid_chunk = |c: &Chunk| -> bool {
            if c.byte_start > c.byte_end || c.byte_end > text.len() {
                return false;
            }
            if !text.is_char_boundary(c.byte_start) || !text.is_char_boundary(c.byte_end) {
                return false;
            }
            if self.line_count == 0 {
                c.start_line == 0 && c.end_line == 0
            } else {
                c.start_line >= 1 && c.start_line <= c.end_line && c.end_line <= self.line_count
            }
        };
        let valid_monotonic = |list: &[Chunk]| -> bool {
            if text.is_empty() {
                return list.is_empty();
            }
            if list.is_empty() {
                return false;
            }
            list.windows(2)
                .all(|w| w[0].byte_end <= w[1].byte_start && w[0].end_line <= w[1].start_line)
                && list.first().is_some_and(|f| f.byte_start == 0)
                && list.last().is_some_and(|l| l.byte_end == text.len())
        };
        self.chunks.iter().all(valid_chunk)
            && self.sub_chunks.iter().all(valid_chunk)
            && valid_monotonic(&self.chunks)
            && valid_monotonic(&self.sub_chunks)
    }
}

pub(crate) fn approx_lines(s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        memchr::memchr_iter(b'\n', s.as_bytes()).count() + usize::from(!s.ends_with('\n'))
    }
}

/// Trims `s` to at most `cap` UTF-8 bytes and guarantees that any open CommonMark
/// fenced code block (3+ backticks or tildes) is properly closed within `cap` bytes
/// — even when `s.len() <= cap` (where `wire_fence::trim_utf8_fence_safe_to_bytes`
/// early-returns without closing an unclosed fence).
/// If `cap` is too small to accommodate a required closing fence, returns `""`.
pub(in crate::code_mode::output) fn close_and_trim_fence_bounded(s: &str, cap: usize) -> String {
    if cap == 0 || s.is_empty() {
        return String::new();
    }
    let mut out = if s.len() > cap {
        super::wire_fence::trim_utf8_fence_safe_to_bytes(s, cap)
    } else {
        s.to_owned()
    };

    for _ in 0..8 {
        let mut ft = super::wire_fence::FenceTracker::new();
        ft.feed_str(&out);
        let Some(close_line) = ft.closing_line() else {
            return out;
        };
        let sep = if out.is_empty() || out.ends_with('\n') {
            ""
        } else {
            "\n"
        };
        let needed = sep.len() + close_line.len();
        if out.len() + needed <= cap {
            out.push_str(sep);
            out.push_str(&close_line);
            break;
        }
        if needed >= cap || out.is_empty() {
            return String::new();
        }
        let target = (cap - needed).min(out.len().saturating_sub(1));
        let cut = super::floor_char_boundary(&out, target);
        out.truncate(cut);
    }

    let mut ft_final = super::wire_fence::FenceTracker::new();
    ft_final.feed_str(&out);
    if ft_final.closing_line().is_some() || out.len() > cap {
        String::new()
    } else {
        out
    }
}
