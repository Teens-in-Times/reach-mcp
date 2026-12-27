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

pub(super) fn advance_wait_progress(
    s: &Session,
    end_cursor: u64,
    screen: Option<&Screen>,
    stream: Option<&Stream>,
    use_end_cursor_fallback: bool,
) {
    if let Some(sc) = screen {
        s.advance_last_wait_screen(end_cursor, sc.version.clone());
    }
    // Clamp `stream.next_cursor` to `end_cursor` so an intentional `wait_for` overlap
    // rollback on timeout is never overwritten by the un-rolled-back stream cursor
    // (e.g. `proc_send` with `view: "both"` or non-PTY `view: "stream"`).
    if use_end_cursor_fallback {
        let cursor_end = stream
            .map(|st| st.next_cursor.min(end_cursor))
            .unwrap_or(end_cursor);
        s.last_wait_cursor.fetch_max(cursor_end, Ordering::AcqRel);
    } else if let Some(st) = stream {
        s.last_wait_cursor
            .fetch_max(st.next_cursor.min(end_cursor), Ordering::AcqRel);
    }
}
