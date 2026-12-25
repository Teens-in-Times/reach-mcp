use super::*;
use crate::terminal_output::{Screen, Stream};

pub(super) struct WaitConfig<'a> {
    pub(super) wait_for: Option<&'a str>,
    pub(super) cursor: u64,
    pub(super) cursor_omitted: bool,
    pub(super) is_pty: bool,
    pub(super) settle_ms: u64,
    pub(super) track_empty_screen: bool,
    pub(super) effective_since_screen: Option<String>,
    pub(super) trim_trailing_blank: bool,
    pub(super) start_row: u16,
    pub(super) max_rows: u16,
    pub(super) scrollback: u16,
    pub(super) limit: usize,
    pub(super) encoding: crate::types::OutputEncoding,
    pub(super) view: Option<View>,
    pub(super) expected_screen: Option<&'a str>,
    pub(super) since_screen_omitted: bool,
    pub(super) start_row_omitted: bool,
    pub(super) screen_requested: bool,
    pub(super) idle_s: u64,
}

impl<'a> WaitConfig<'a> {
    pub(super) fn from_args(
        a: &'a ProcReadArgs,
        s: &Session,
        wait_for: Option<&'a str>,
        idle_s: u64,
    ) -> (Self, tokio::time::Instant) {
        let cursor_omitted = a.cursor.is_none();
        let cursor = a
            .cursor
            .unwrap_or_else(|| s.last_wait_cursor.load(Ordering::Acquire));
        let wait_ms = a.wait_ms.map(|n| n.get()).unwrap_or(0);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let is_pty = lock_or_recover(&s.record).pty;
        let settle_ms =
            a.settle_ms
                .map(|n| n.get())
                .unwrap_or(if is_pty { DEFAULT_PTY_SETTLE_MS } else { 0 });
        let track_empty_screen = is_pty
            && wait_ms > 0
            && a.since_screen.is_none()
            && a.start_row.is_none()
            && a.wait_for.is_none()
            && a.expected_screen.is_none()
            && a.scrollback.is_none();
        let effective_since_screen = if let Some(ref since) = a.since_screen {
            Some(since.clone())
        } else if track_empty_screen {
            s.last_wait_screen_version()
        } else {
            None
        };
        let cfg = Self {
            wait_for,
            cursor,
            cursor_omitted,
            is_pty,
            settle_ms,
            track_empty_screen,
            effective_since_screen,
            trim_trailing_blank: a.start_row.is_none() && a.rows.is_none(),
            start_row: a.start_row.map(|n| n.get() as u16).unwrap_or(0),
            max_rows: a.rows.map(|n| n.get() as u16).unwrap_or(120),
            scrollback: a.scrollback.map(|n| n.get() as u16).unwrap_or(0),
            limit: a.limit.map(|n| n.get() as usize).unwrap_or(12000),
            encoding: a.encoding,
            view: if a.screen && a.view.is_none() {
                Some(View::Screen)
            } else {
                a.view
            },
            expected_screen: a.expected_screen.as_deref(),
            since_screen_omitted: a.since_screen.is_none(),
            start_row_omitted: a.start_row.is_none(),
            screen_requested: a.screen,
            idle_s,
        };
        (cfg, deadline)
    }

    pub(super) fn wants(&self, pty: bool) -> (bool, bool, View) {
        let default_view = if pty { View::Screen } else { View::Stream };
        let view = self.view.unwrap_or(default_view);
        let want_screen =
            (pty || self.screen_requested) && matches!(view, View::Screen | View::Both);
        let want_stream =
            (!pty && !self.screen_requested) || matches!(view, View::Stream | View::Both);
        (want_screen, want_stream, view)
    }
}

pub(super) struct WaitTick {
    pub(super) state: State,
    pub(super) output_closed: bool,
    pub(super) changed: bool,
    pub(super) wait_for_hit: bool,
    pub(super) has_wait_for: bool,
    pub(super) settle_ms: u64,
    pub(super) cur_end: u64,
    pub(super) now_inst: tokio::time::Instant,
    pub(super) ct_cancelled: bool,
}

pub(super) struct WaitClock {
    pub(super) deadline: tokio::time::Instant,
    drain_deadline: Option<tokio::time::Instant>,
    exit_grace_deadline: Option<tokio::time::Instant>,
    settle_deadline: Option<tokio::time::Instant>,
    last_seen_end: Option<u64>,
}

impl WaitClock {
    pub(super) fn new(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            drain_deadline: None,
            exit_grace_deadline: None,
            settle_deadline: None,
            last_seen_end: None,
        }
    }

    pub(super) fn allow_defer_utf8_tail(
        &self,
        output_closed: bool,
        now_inst: tokio::time::Instant,
        ct_cancelled: bool,
    ) -> bool {
        !output_closed && now_inst < self.drain_deadline.unwrap_or(self.deadline) && !ct_cancelled
    }

    pub(super) fn evaluate(&mut self, tick: WaitTick) -> (tokio::time::Instant, bool) {
        let WaitTick {
            state,
            output_closed,
            changed,
            wait_for_hit,
            has_wait_for,
            settle_ms,
            cur_end,
            now_inst,
            ct_cancelled,
        } = tick;
        // Case 1: Process already exited while pipe/PTY reader threads are still flushing
        // buffered bytes -> allow up to 500ms drain grace before returning empty output.
        // Case 2: Pipe/PTY output hit EOF while child-waiter thread is still flipping
        // `state` from active -> Exited -> allow up to 150ms grace (bounded by caller's
        // `wait_ms` deadline) so a single `proc_read` observes `exited` + `exit_code`.
        let waiting_for_exit_state =
            output_closed && state.active() && !changed && self.deadline > now_inst;
        let done_output = output_closed && !waiting_for_exit_state;
        let mut effective_deadline = if !state.active() && !output_closed && !changed {
            *self
                .drain_deadline
                .get_or_insert_with(|| self.deadline.max(now_inst + Duration::from_millis(500)))
        } else if waiting_for_exit_state {
            *self
                .exit_grace_deadline
                .get_or_insert_with(|| self.deadline.min(now_inst + Duration::from_millis(150)))
        } else {
            self.deadline
        };
        if changed
            && !wait_for_hit
            && !has_wait_for
            && state.active()
            && !output_closed
            && settle_ms > 0
            && now_inst < self.deadline
            && !ct_cancelled
        {
            if self.last_seen_end != Some(cur_end) {
                self.last_seen_end = Some(cur_end);
                self.settle_deadline = Some(
                    self.deadline
                        .min(now_inst + Duration::from_millis(settle_ms)),
                );
            }
            if let Some(sd) = self.settle_deadline {
                effective_deadline = sd;
            }
        } else {
            self.settle_deadline = None;
            self.last_seen_end = None;
        }
        let should_return = ct_cancelled
            || done_output
            || wait_for_hit
            || now_inst >= effective_deadline
            || (changed && !has_wait_for && (!state.active() || output_closed || settle_ms == 0));
        (effective_deadline, should_return)
    }
}

pub(super) struct WaitMatchState {
    stream_scan_cursor: u64,
    stream_wait_for_matched: bool,
}

impl WaitMatchState {
    pub(super) fn new(cursor: u64) -> Self {
        Self {
            stream_scan_cursor: cursor,
            stream_wait_for_matched: false,
        }
    }

    pub(super) fn scan_stream(&mut self, o: &Output, needle: &str) {
        if !self.stream_wait_for_matched {
            let (hit, next_scan) =
                o.contains_bytes_from(self.stream_scan_cursor, needle.as_bytes());
            self.stream_scan_cursor = next_scan;
            if hit {
                self.stream_wait_for_matched = true;
            }
        }
    }

    pub(super) fn is_hit(
        &self,
        wait_for: Option<&str>,
        stream: Option<&Stream>,
        screen: Option<&Screen>,
    ) -> bool {
        wait_for.is_some_and(|needle| {
            self.stream_wait_for_matched
                || stream
                    .and_then(|st| st.text.as_deref())
                    .is_some_and(|t| t.contains(needle))
                || matches_wait_for_screen(needle, screen)
        })
    }
}

fn matches_wait_for_screen(needle: &str, screen: Option<&Screen>) -> bool {
    if let Some(sc) = screen {
        if sc.scrollback.iter().any(|l| l.contains(needle)) {
            return true;
        }
        if sc.lines.iter().any(|l| l.contains(needle)) {
            return true;
        }
        if needle.contains('\n') && sc.lines.join("\n").contains(needle) {
            return true;
        }
    }
    false
}

pub(super) struct OutputSample {
    pub(super) screen: Option<Screen>,
    pub(super) stream: Option<Stream>,
    pub(super) changed: bool,
    pub(super) cur_end: u64,
}

pub(super) fn sample_output_once(
    s: &Session,
    cfg: &WaitConfig<'_>,
    pty: bool,
    allow_defer_utf8_tail: bool,
    matcher: &mut WaitMatchState,
) -> Result<OutputSample> {
    let (want_screen, want_stream, view) = cfg.wants(pty);
    let mut o = lock_or_recover(&s.output);
    let o = o.as_mut().ok_or_else(|| {
        let st = lock_or_recover(&s.record).state;
        output_expired_err_for(st, cfg.idle_s)
    })?;
    if cfg.expected_screen.is_some_and(|v| v != o.screen_version()) {
        return Err(Failure::conflict(
            "Terminal screen changed during pagination; start again at row 0",
        ));
    }
    let screen = if want_screen {
        o.screen_with_options(
            if cfg.start_row > 0 {
                None
            } else {
                cfg.effective_since_screen.as_deref()
            },
            cfg.start_row,
            cfg.max_rows,
            cfg.scrollback,
            cfg.trim_trailing_blank,
        )?
    } else {
        None
    };
    let stream = if want_stream {
        Some(o.stream_encoded_with_tail(
            cfg.cursor,
            cfg.limit,
            cfg.encoding,
            allow_defer_utf8_tail,
        )?)
    } else {
        None
    };
    let cur_end = o.end();
    if want_stream && let Some(needle) = cfg.wait_for {
        matcher.scan_stream(o, needle);
    }
    let screen_changed =
        if cfg.track_empty_screen && cfg.effective_since_screen.is_none() && cur_end == 0 {
            false
        } else {
            screen.is_some()
        };
    let stream_progressed = stream
        .as_ref()
        .is_some_and(|st| st.next_cursor > cfg.cursor);
    let changed = screen_changed
        || ((!pty || !matches!(view, View::Screen))
            && if allow_defer_utf8_tail {
                stream_progressed
            } else {
                cur_end > cfg.cursor
            });
    Ok(OutputSample {
        screen,
        stream,
        changed,
        cur_end,
    })
}

pub(super) async fn await_change_or_cancel(
    notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    effective_deadline: tokio::time::Instant,
    ct: Option<&CancellationToken>,
) {
    if let Some(ct) = ct {
        tokio::select! {
            _ = tokio::time::timeout_at(effective_deadline, notified) => {}
            _ = ct.cancelled() => {}
        }
    } else {
        let _ = tokio::time::timeout_at(effective_deadline, notified).await;
    }
}
