//! Terminal operation facade.
//!
//! Submodule responsibility map:
//! - `manage`: list, close, admin inspection, sweep/eviction, and shutdown
//! - `read`:   `read`, `read_cancellable`, and `wait_proc_cancellable*`
//! - `send`:   `send`, `send_cancellable`, resize, and input enqueue/await
//! - `wait`:   wait clock, `wait_for` matching, and output sampling helpers

mod manage;
mod read;
mod send;
#[cfg(test)]
mod tests;
mod wait;

use super::*;
use crate::terminal_output::{Screen, Stream};

pub(super) const DEFAULT_PTY_SETTLE_MS: u64 = 50;
pub(super) const MAX_WAIT_FOR_BYTES: usize = 256;

pub(super) enum CloseTarget {
    Session(Arc<Session>),
    Tombstone(Box<Record>),
}

pub(super) fn output_expired_err_for(state: State, idle_s: u64) -> Failure {
    let msg = match state {
        State::Interrupted => {
            "Process output expired (reason: executor_restarted): the Reach server restarted while this process was running.".to_string()
        }
        State::IdleExpired => format!(
            "Process output expired (reason: idle_expired): idle timeout ({idle_s}s) exceeded; adjust advanced.terminal_idle_s if longer idle windows are needed."
        ),
        _ => {
            "Process output expired (reason: retention_expired): finished process output buffer was reclaimed after the retention window.".to_string()
        }
    };
    Failure::new(
        Code::OutputExpired,
        msg,
        "Use Wait({}) for lifecycle metadata. A previous process is never silently recreated.",
    )
}

pub(super) fn validate_wait_for(w: Option<&str>) -> Result<Option<&str>> {
    match w {
        None => Ok(None),
        Some(s) if s.is_empty() || s.len() > MAX_WAIT_FOR_BYTES => Err(Failure::invalid(format!(
            "`wait_for` must be a non-empty string of at most {MAX_WAIT_FOR_BYTES} bytes"
        ))),
        Some(s) => Ok(Some(s)),
    }
}

/// Compute `(delivery_end, scan_end)` after a wait/read completes.
/// - For PTY sessions, `delivery_end` rolls back on `wait_for` timeout so legacy screen/stream
///   overlap checks keep working.
/// - For non-PTY sessions, `delivery_end` never rolls back (so subsequent `Wait({})` never
///   replays tail bytes), while `scan_end` rolls back to preserve split-marker `wait_for` overlap.
pub(super) fn compute_wait_progress_cursors(
    is_pty: bool,
    sampled_end: u64,
    wait_for_len: usize,
    wait_for_hit: bool,
) -> (u64, Option<u64>) {
    if wait_for_len > 0 && !wait_for_hit {
        let overlap = sampled_end.saturating_sub(wait_for_len.saturating_sub(1) as u64);
        if is_pty {
            (overlap, Some(u64::MAX))
        } else {
            (sampled_end, Some(overlap))
        }
    } else if wait_for_len > 0 {
        (sampled_end, Some(u64::MAX))
    } else {
        (sampled_end, None)
    }
}

pub(super) fn advance_wait_progress(
    s: &Session,
    delivery_end: u64,
    scan_end: Option<u64>,
    screen: Option<&Screen>,
    stream: Option<&Stream>,
    use_end_cursor_fallback: bool,
) {
    if let Some(sc) = screen {
        s.advance_last_wait_screen(delivery_end, sc.version.clone());
    }
    let advanced_delivery = if use_end_cursor_fallback {
        let cursor_end = stream
            .map(|st| st.next_cursor.min(delivery_end))
            .unwrap_or(delivery_end);
        s.last_wait_cursor.fetch_max(cursor_end, Ordering::AcqRel) < cursor_end
    } else if let Some(st) = stream {
        let cursor_end = st.next_cursor.min(delivery_end);
        s.last_wait_cursor.fetch_max(cursor_end, Ordering::AcqRel) < cursor_end
    } else {
        false
    };
    if let Some(scan) = scan_end {
        s.last_wait_scan_cursor.store(scan, Ordering::Release);
    } else if advanced_delivery {
        // A plain wait/read delivered new bytes past the previous overlap boundary;
        // clear the stale scan rollback so later `wait_for` calls cannot match old output.
        s.last_wait_scan_cursor.store(u64::MAX, Ordering::Release);
    }
}
