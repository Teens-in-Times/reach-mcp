//! Bounded, timed unified diffs for optimistic-concurrency conflicts on `Edit`/`Write`.
use crate::{changes, files};
use similar::TextDiff;
use std::{
    fmt::{self, Write},
    path::Path,
    time::Duration,
};

#[cfg(test)]
pub(super) const MAX_CONFLICT_DIFF_BYTES: usize = 1_500;
#[cfg(not(test))]
const MAX_CONFLICT_DIFF_BYTES: usize = 1_500;
const CONFLICT_DIFF_TIMEOUT: Duration = Duration::from_millis(100);

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

struct BoundedWriter {
    buf: String,
    limit: usize,
    truncated: bool,
}

impl Write for BoundedWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.truncated {
            return Err(fmt::Error);
        }
        let remain = self.limit.saturating_sub(self.buf.len());
        if s.len() <= remain {
            self.buf.push_str(s);
            Ok(())
        } else {
            let end = floor_char_boundary(s, remain);
            if end > 0 {
                self.buf.push_str(&s[..end]);
            }
            self.truncated = true;
            Err(fmt::Error)
        }
    }
}

/// Render a bounded, timed unified diff between a principal+path-scoped cached snapshot matching
/// `expected_prefix` (8..=64 hex) and `current_bytes`.
#[cfg(test)]
pub fn conflict_diff(
    cache: &files::SnapshotCache,
    owner: &str,
    path: &Path,
    expected_prefix: &str,
    current_bytes: &[u8],
) -> Option<String> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    conflict_diff_canonical(cache, owner, &canon, expected_prefix, current_bytes)
}

pub fn conflict_diff_canonical(
    cache: &files::SnapshotCache,
    owner: &str,
    canon_path: &Path,
    expected_prefix: &str,
    current_bytes: &[u8],
) -> Option<String> {
    if !files::SnapshotCache::is_valid_prefix(expected_prefix)
        || current_bytes.len() > files::SnapshotCache::MAX_SINGLE_FILE
    {
        return None;
    }
    let (_, old_bytes) = cache.get_prefix_canonical(owner, canon_path, expected_prefix)?;
    let old_text = changes::text(&old_bytes).ok()?;
    let new_text = changes::text(current_bytes).ok()?;
    let mut cfg = TextDiff::configure();
    cfg.timeout(CONFLICT_DIFF_TIMEOUT);
    let diff = cfg.diff_lines(old_text, new_text);
    const TRUNC_SUFFIX: &str = "\n... [diff truncated]";
    let mut writer = BoundedWriter {
        buf: String::new(),
        limit: MAX_CONFLICT_DIFF_BYTES.saturating_sub(TRUNC_SUFFIX.len()),
        truncated: false,
    };
    let _ = write!(writer, "{}", diff.unified_diff().context_radius(2));
    if writer.buf.is_empty() {
        return None;
    }
    if writer.truncated {
        writer.buf.push_str(TRUNC_SUFFIX);
    }
    Some(writer.buf.trim_end().to_owned())
}
