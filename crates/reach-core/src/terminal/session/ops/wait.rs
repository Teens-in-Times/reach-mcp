// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::wait_pred::{
    RegexWindowMeta, WaitPredicate, eval_regex_window, matches_literal_screen,
    matches_literal_stream, matches_regex_screen, prepare_regex_window,
};
use super::*;
use crate::terminal_output::{Screen, Stream};

pub(super) struct WaitConfig<'a> {
    pub(super) wait_for: Option<WaitPredicate<'a>>,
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
    pub(super) scan_stream_only_for_wait: bool,
    pub(super) idle_s: u64,
    pub(super) deadline: tokio::time::Instant,
}

impl<'a> WaitConfig<'a> {
    pub(super) fn from_args(
        a: &'a ProcReadArgs,
        s: &Session,
        wait_for: Option<WaitPredicate<'a>>,
        idle_s: u64,
    ) -> (Self, tokio::time::Instant) {
        let cursor_omitted = a.cursor.is_none();
        let last_wait_cursor = s.last_wait_cursor.load(Ordering::Acquire);
        let (prev_screen_end, matches_last_wait_screen) = {
            let guard = lock_or_recover(&s.last_wait_screen);
            match guard.as_ref() {
                Some((end, ver)) => (
                    *end,
                    a.since_screen
                        .as_deref()
                        .is_some_and(|sv| sv == ver.as_str()),
                ),
                None => (0, false),
            }
        };
        let wait_ms = a.wait_ms.map(|n| n.get()).unwrap_or(0);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let is_pty = s.pty;
        let has_stream_wait_baseline =
            a.cursor.is_some() || last_wait_cursor > 0 || matches_last_wait_screen;
        let scan_stream_only_for_wait = is_pty
            && wait_for.is_some()
            && ((a.since_screen.is_some() && has_stream_wait_baseline)
                || a.cursor.is_some_and(|c| c > 0));
        let cursor = a.cursor.unwrap_or(if scan_stream_only_for_wait {
            last_wait_cursor.max(prev_screen_end)
        } else {
            last_wait_cursor
        });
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
            scan_stream_only_for_wait,
            idle_s,
            deadline,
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
    pub(super) ignores_output_eof_while_active: bool,
    pub(super) abort_on_process_exit: bool,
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

    /// Hold back trailing `1..=3` incomplete UTF-8 lead/continuation bytes whenever the process is
    /// still alive (`state_active && !output_closed`) so cross-chunk multi-byte UTF-8 scalars
    /// never emit spurious `U+FFFD`, even on `wait_ms == 0` polls or deadline expiry.
    pub(super) fn allow_defer_utf8_tail(
        &self,
        state_active: bool,
        output_closed: bool,
        now_inst: tokio::time::Instant,
        ct_cancelled: bool,
    ) -> bool {
        !output_closed
            && !ct_cancelled
            && (state_active || now_inst < self.drain_deadline.unwrap_or(self.deadline))
    }

    pub(super) fn evaluate(&mut self, tick: WaitTick) -> (tokio::time::Instant, bool) {
        let WaitTick {
            state,
            output_closed,
            changed,
            wait_for_hit,
            has_wait_for,
            ignores_output_eof_while_active,
            abort_on_process_exit,
            settle_ms,
            cur_end,
            now_inst,
            ct_cancelled,
        } = tick;

        // `@exit` and `port:<N>` continue waiting on a live process even if stdout/stderr closed
        // early (e.g. daemonizing or `exec >&- 2>&-`), whereas output/pattern waits use a 500ms
        // grace window after `output_closed` to capture final exit status under heavy Windows load.
        let keep_waiting_active_despite_eof =
            ignores_output_eof_while_active && state.active() && !wait_for_hit;
        let waiting_for_exit_state = !keep_waiting_active_despite_eof
            && output_closed
            && state.active()
            && !wait_for_hit
            && (!changed || has_wait_for)
            && self.deadline > now_inst;
        let done_output =
            output_closed && !waiting_for_exit_state && !keep_waiting_active_despite_eof;

        let mut effective_deadline = if !state.active() && !output_closed && !changed {
            *self
                .drain_deadline
                .get_or_insert_with(|| self.deadline.max(now_inst + Duration::from_millis(500)))
        } else if waiting_for_exit_state {
            *self
                .exit_grace_deadline
                .get_or_insert_with(|| self.deadline.min(now_inst + Duration::from_millis(500)))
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
        let exited_and_drained = !state.active() && output_closed;
        let should_return = ct_cancelled
            || done_output
            || wait_for_hit
            || (abort_on_process_exit && exited_and_drained)
            || now_inst >= effective_deadline
            || (changed && !has_wait_for && (!state.active() || output_closed || settle_ms == 0));
        (effective_deadline, should_return)
    }
}

pub(super) struct WaitMatchState {
    min_cursor: u64,
    stream_scan_cursor: u64,
    regex_scan_anchor: u64,
    regex_raw_buf: Vec<u8>,
    stream_wait_for_matched: bool,
    port_connected: bool,
}

impl WaitMatchState {
    pub(super) fn new(min_cursor: u64, literal_scan_start: u64) -> Self {
        Self {
            min_cursor,
            stream_scan_cursor: literal_scan_start,
            regex_scan_anchor: min_cursor,
            regex_raw_buf: Vec::new(),
            stream_wait_for_matched: false,
            port_connected: false,
        }
    }

    pub(super) fn mark_port_connected(&mut self) {
        self.port_connected = true;
    }

    /// Perform only lightweight raw-byte work under `Session::output` lock:
    /// SIMD `memmem` for literals, or raw ring-buffer slice copy into `self.regex_raw_buf` for regexes.
    fn prepare_stream_scan(
        &mut self,
        o: &Output,
        pred: &WaitPredicate<'_>,
    ) -> Option<RegexWindowMeta> {
        if self.stream_wait_for_matched {
            return None;
        }
        match pred {
            WaitPredicate::Literal(needle) => {
                let (hit, next_scan) =
                    o.contains_bytes_from(self.stream_scan_cursor, needle.as_bytes());
                self.stream_scan_cursor = next_scan;
                if hit {
                    self.stream_wait_for_matched = true;
                }
                None
            }
            WaitPredicate::Regex(compiled) => prepare_regex_window(
                o,
                compiled,
                self.min_cursor,
                self.regex_scan_anchor,
                &mut self.regex_raw_buf,
            ),
            WaitPredicate::Exit | WaitPredicate::Port(_) => None,
        }
    }

    /// Evaluate ANSI stripping, UTF-8 offset mapping, line alignment, and regex matching outside
    /// the `Session::output` mutex.
    fn finish_regex_scan(
        &mut self,
        pred: Option<&WaitPredicate<'_>>,
        meta: Option<RegexWindowMeta>,
        allow_defer_utf8_tail: bool,
    ) {
        if self.stream_wait_for_matched {
            return;
        }
        if let (Some(WaitPredicate::Regex(compiled)), Some(m)) = (pred, meta)
            && eval_regex_window(
                &self.regex_raw_buf,
                m,
                compiled,
                self.min_cursor,
                &mut self.regex_scan_anchor,
                allow_defer_utf8_tail,
            )
        {
            self.stream_wait_for_matched = true;
        }
    }

    pub(super) fn is_hit(
        &self,
        wait_for: Option<&WaitPredicate<'_>>,
        state: State,
        output_closed: bool,
        stream: Option<&Stream>,
        screen: Option<&Screen>,
    ) -> bool {
        let Some(pred) = wait_for else {
            return false;
        };
        match pred {
            WaitPredicate::Literal(needle) => {
                self.stream_wait_for_matched
                    || matches_literal_stream(needle, stream)
                    || matches_literal_screen(needle, screen)
            }
            WaitPredicate::Regex(compiled) => {
                self.stream_wait_for_matched
                    || (self.min_cursor == 0 && matches_regex_screen(compiled, screen))
            }
            WaitPredicate::Exit => !state.active() && output_closed,
            WaitPredicate::Port(_) => self.port_connected,
        }
    }
}

pub(super) struct OutputSample {
    pub(super) screen: Option<Screen>,
    pub(super) stream: Option<Stream>,
    pub(super) changed: bool,
    pub(super) cur_end: u64,
}

fn expired_output_failure(s: &Session, idle_s: u64) -> Failure {
    let st = lock_or_recover(&s.record).state;
    output_expired_err_for(st, idle_s)
}

pub(super) fn sample_output_once(
    s: &Session,
    cfg: &WaitConfig<'_>,
    pty: bool,
    allow_defer_utf8_tail: bool,
    matcher: &mut WaitMatchState,
) -> Result<OutputSample> {
    let (want_screen, want_stream, view) = cfg.wants(pty);
    let scan_raw_stream = cfg.wait_for.as_ref().is_some_and(|pred| {
        want_stream || cfg.scan_stream_only_for_wait || matches!(pred, WaitPredicate::Regex(_))
    });

    let mut scanned_end = 0u64;
    if let Some(ref pred) = cfg.wait_for {
        // Phase 1: hold `s.output` only long enough to validate cursors and copy the raw scan window.
        let regex_meta = {
            let mut out_guard = lock_or_recover(&s.output);
            let Some(o) = out_guard.as_mut() else {
                drop(out_guard);
                return Err(expired_output_failure(s, cfg.idle_s));
            };
            if cfg.expected_screen.is_some_and(|v| v != o.screen_version()) {
                return Err(Failure::conflict(
                    "Terminal screen changed during pagination; start again at row 0",
                ));
            }
            scanned_end = o.end();
            if want_stream && cfg.cursor > scanned_end {
                return Err(Failure::new(
                    Code::CursorInvalid,
                    "Cursor is ahead of terminal output",
                    "Use a cursor returned by this terminal, or 0 to read available history.",
                ));
            }
            if scan_raw_stream {
                matcher.prepare_stream_scan(o, pred)
            } else {
                None
            }
        };

        // Evaluate ANSI stripping, UTF-8 mapping, and regex matching completely outside `s.output`.
        matcher.finish_regex_scan(Some(pred), regex_meta, allow_defer_utf8_tail);

        // Skip expensive `vt100` full-screen SHA-256 + 24 KiB scrollback and stream decoding on
        // intermediate ticks when `wait_for` has not matched, screen is not needed for matching,
        // and the active wait loop cannot return yet.
        let wait_needs_screen = want_screen
            && !cfg.scan_stream_only_for_wait
            && match pred {
                WaitPredicate::Literal(_) => !matcher.stream_wait_for_matched,
                WaitPredicate::Regex(_) => {
                    !matcher.stream_wait_for_matched && matcher.min_cursor == 0
                }
                WaitPredicate::Exit | WaitPredicate::Port(_) => false,
            };
        let non_screen_hit = match pred {
            WaitPredicate::Literal(needle) => {
                matcher.stream_wait_for_matched || needle.contains('\u{FFFD}')
            }
            WaitPredicate::Regex(_) => matcher.stream_wait_for_matched,
            WaitPredicate::Port(_) => matcher.port_connected,
            WaitPredicate::Exit => false,
        };
        let can_skip_payload_snapshot = allow_defer_utf8_tail
            && (want_screen || want_stream)
            && !wait_needs_screen
            && !non_screen_hit
            && tokio::time::Instant::now() < cfg.deadline
            && {
                let rec = lock_or_recover(&s.record);
                rec.state.active() && !rec.output_closed
            };
        if can_skip_payload_snapshot {
            return Ok(OutputSample {
                screen: None,
                stream: None,
                changed: scanned_end > cfg.cursor,
                cur_end: scanned_end,
            });
        }
    }

    // Phase 2: materialize `screen` and/or raw `stream` slice at a consistent `cur_end`,
    // decoding `stream` and any tail regex delta outside `s.output`.
    let mut stream_raw_buf = Vec::new();
    let (screen, stream_meta, tail_regex_meta, cur_end) = {
        let mut out_guard = lock_or_recover(&s.output);
        let Some(o) = out_guard.as_mut() else {
            drop(out_guard);
            return Err(expired_output_failure(s, cfg.idle_s));
        };
        if cfg.expected_screen.is_some_and(|v| v != o.screen_version()) {
            return Err(Failure::conflict(
                "Terminal screen changed during pagination; start again at row 0",
            ));
        }
        let tail_meta = if scan_raw_stream
            && !matcher.stream_wait_for_matched
            && o.end() > scanned_end
            && let Some(ref pred) = cfg.wait_for
        {
            matcher.prepare_stream_scan(o, pred)
        } else {
            None
        };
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
        let stream_meta = if want_stream {
            Some(o.copy_stream_raw(cfg.cursor, cfg.limit, &mut stream_raw_buf)?)
        } else {
            None
        };
        (screen, stream_meta, tail_meta, o.end())
    };

    matcher.finish_regex_scan(
        cfg.wait_for.as_ref(),
        tail_regex_meta,
        allow_defer_utf8_tail,
    );
    let stream =
        stream_meta.map(|m| m.decode(&stream_raw_buf, cfg.encoding, allow_defer_utf8_tail));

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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pty_session(root: &std::path::Path) -> (Uuid, Arc<Session>) {
        let id = Uuid::new_v4();
        let ts = now();
        let record = Record {
            terminal_id: id,
            pty: true,
            owner: "alice".into(),
            cwd: root.to_path_buf(),
            program: "test".into(),
            pid: None,
            state: State::Running,
            rows: 24,
            cols: 80,
            created_ms: ts,
            last_client_ms: ts,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: format!("fp-{id}"),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };
        let s = Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)));
        (id, s)
    }

    #[test]
    fn subsequent_pty_wait_for_ignores_stale_scrollback_on_screen_bump() {
        let d = tempfile::tempdir().unwrap();
        let (id, s) = make_pty_session(d.path());
        let proc_id = crate::types::format_proc_id(id);

        let (v1, turn1_end) = {
            let mut o = lock_or_recover(&s.output);
            let o = o.as_mut().unwrap();
            o.push(b"TURN1_DONE\r\n");
            for i in 0..30 {
                o.push(format!("line {i}\r\n").as_bytes());
            }
            let sc = o
                .screen_with_options(None, 0, 120, 200, true)
                .unwrap()
                .unwrap();
            assert!(sc.scrollback.iter().any(|l| l.contains("TURN1_DONE")));
            (sc.version, o.end())
        };
        s.advance_last_wait_screen(turn1_end, v1.clone());

        let first_args = ProcReadArgs {
            id: proc_id.clone(),
            view: Some(View::Screen),
            scrollback: crate::types::Number::new(200),
            wait_for: Some("TURN1_DONE".into()),
            ..Default::default()
        };
        let first_pred = parse_wait_for(first_args.wait_for.as_deref()).unwrap();
        let (first_cfg, _) = WaitConfig::from_args(&first_args, &s, first_pred, 60);
        assert!(!first_cfg.scan_stream_only_for_wait);
        let mut first_matcher = WaitMatchState::new(first_cfg.cursor, first_cfg.cursor);
        let first_sample =
            sample_output_once(&s, &first_cfg, true, false, &mut first_matcher).unwrap();
        assert!(
            first_matcher.is_hit(
                first_cfg.wait_for.as_ref(),
                State::Running,
                false,
                first_sample.stream.as_ref(),
                (!first_cfg.scan_stream_only_for_wait)
                    .then_some(first_sample.screen.as_ref())
                    .flatten(),
            )
        );

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"still working...\r\n");
        }

        let second_args = ProcReadArgs {
            id: proc_id,
            view: Some(View::Screen),
            cursor: Some(turn1_end),
            since_screen: Some(v1),
            scrollback: crate::types::Number::new(200),
            wait_for: Some("TURN1_DONE".into()),
            ..Default::default()
        };
        let second_pred = parse_wait_for(second_args.wait_for.as_deref()).unwrap();
        let (second_cfg, _) = WaitConfig::from_args(&second_args, &s, second_pred, 60);
        assert!(second_cfg.scan_stream_only_for_wait);
        let mut second_matcher = WaitMatchState::new(second_cfg.cursor, second_cfg.cursor);
        let second_sample =
            sample_output_once(&s, &second_cfg, true, false, &mut second_matcher).unwrap();
        assert!(
            second_sample
                .screen
                .as_ref()
                .is_some_and(|sc| sc.scrollback.iter().any(|l| l.contains("TURN1_DONE")))
        );
        assert!(
            !second_matcher.is_hit(
                second_cfg.wait_for.as_ref(),
                State::Running,
                false,
                second_sample.stream.as_ref(),
                (!second_cfg.scan_stream_only_for_wait)
                    .then_some(second_sample.screen.as_ref())
                    .flatten(),
            )
        );

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"TURN1_DONE\r\n");
        }
        let third_sample =
            sample_output_once(&s, &second_cfg, true, false, &mut second_matcher).unwrap();
        assert!(
            second_matcher.is_hit(
                second_cfg.wait_for.as_ref(),
                State::Running,
                false,
                third_sample.stream.as_ref(),
                (!second_cfg.scan_stream_only_for_wait)
                    .then_some(third_sample.screen.as_ref())
                    .flatten(),
            )
        );
    }

    #[test]
    fn direct_read_without_advancing_baseline_does_not_scan_from_zero() {
        let d = tempfile::tempdir().unwrap();
        let (id, s) = make_pty_session(d.path());
        let proc_id = crate::types::format_proc_id(id);

        let v1 = {
            let mut o = lock_or_recover(&s.output);
            let o = o.as_mut().unwrap();
            o.push(b"OLD_DONE\r\n");
            o.screen_with_options(None, 0, 120, 200, true)
                .unwrap()
                .unwrap()
                .version
        };
        let args = ProcReadArgs {
            id: proc_id.clone(),
            view: Some(View::Screen),
            since_screen: Some(v1.clone()),
            wait_for: Some("OLD_DONE".into()),
            ..Default::default()
        };
        let pred = parse_wait_for(args.wait_for.as_deref()).unwrap();
        let (cfg, _) = WaitConfig::from_args(&args, &s, pred.clone(), 60);
        assert!(!cfg.scan_stream_only_for_wait);

        let end = lock_or_recover(&s.output).as_ref().unwrap().end();
        s.advance_last_wait_screen(end, v1.clone());
        let (cfg2, _) = WaitConfig::from_args(&args, &s, pred, 60);
        assert!(cfg2.scan_stream_only_for_wait);
        assert_eq!(cfg2.cursor, end);

        let mut matcher = WaitMatchState::new(cfg2.cursor, cfg2.cursor);
        let sample = sample_output_once(&s, &cfg2, true, false, &mut matcher).unwrap();
        assert!(
            !matcher.is_hit(
                cfg2.wait_for.as_ref(),
                State::Running,
                false,
                sample.stream.as_ref(),
                (!cfg2.scan_stream_only_for_wait)
                    .then_some(sample.screen.as_ref())
                    .flatten(),
            )
        );
    }

    #[tokio::test]
    async fn timed_out_pty_wait_for_preserves_split_marker_overlap() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        let (v1, turn1_end) = {
            let mut o = lock_or_recover(&s.output);
            let o = o.as_mut().unwrap();
            o.push(b"prompt>\r\n");
            let sc = o
                .screen_with_options(None, 0, 120, 200, true)
                .unwrap()
                .unwrap();
            (sc.version, o.end())
        };
        s.advance_last_wait_screen(turn1_end, v1);
        s.last_wait_cursor.store(turn1_end, Ordering::Release);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"DO");
        }
        let turn2 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(250),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(turn2.end_cursor, turn1_end + 2);
        assert!(s.last_wait_cursor.load(Ordering::Acquire) <= turn1_end);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"NE\r\n");
        }
        let turn3 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(1000),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert!(
            turn3
                .screen
                .as_ref()
                .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
        );
    }

    #[tokio::test]
    async fn first_turn_timed_out_pty_wait_for_preserves_split_marker_overlap() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"prompt>\r\nDO");
        }
        let turn1 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(250),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(turn1.end_cursor, 11);
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"NE\r\n");
        }
        let turn2 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(1000),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert!(
            turn2
                .screen
                .as_ref()
                .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
        );
    }

    #[tokio::test]
    async fn advance_wait_progress_preserves_wait_for_overlap_when_stream_is_present() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        let (sc, st, sampled_end) = {
            let mut o = lock_or_recover(&s.output);
            let o = o.as_mut().unwrap();
            o.push(b"prompt>\r\nDO");
            let sc = o
                .screen_with_options(None, 0, 120, 200, true)
                .unwrap()
                .unwrap();
            let st = o.stream(0, 4096).unwrap();
            (sc, st, o.end())
        };
        assert_eq!(sampled_end, 11);
        assert_eq!(st.next_cursor, 11);

        advance_wait_progress(&s, 8, Some(u64::MAX), Some(&sc), Some(&st), true);
        assert_eq!(
            s.last_wait_cursor.load(Ordering::Acquire),
            8,
            "stream.next_cursor must not clobber wait_for overlap rollback"
        );

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"NE\r\n");
        }
        let follow = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(1000),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert!(
            follow
                .screen
                .as_ref()
                .is_some_and(|sc| sc.lines.iter().any(|l| l.contains("DONE")))
        );
    }

    fn make_non_pty_session(root: &std::path::Path) -> (Uuid, Arc<Session>) {
        let id = Uuid::new_v4();
        let ts = now();
        let record = Record {
            terminal_id: id,
            pty: false,
            owner: "alice".into(),
            cwd: root.to_path_buf(),
            program: "test".into(),
            pid: None,
            state: State::Running,
            rows: 24,
            cols: 80,
            created_ms: ts,
            last_client_ms: ts,
            ended_ms: None,
            exit_code: None,
            output_closed: false,
            output_expired: false,
            error: None,
            fingerprint: format!("fp-{id}"),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };
        let s = Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)));
        (id, s)
    }

    #[tokio::test]
    async fn non_pty_wait_for_timeout_does_not_replay_tail_on_plain_wait() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_non_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"hello DO");
        }
        let t1 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(250),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            t1.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("hello DO")
        );
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

        let t2 = mgr
            .wait_proc_cancellable("alice", &proc_id, Some(0), None, None)
            .await
            .unwrap();
        assert_eq!(
            t2.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("")
        );
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"NE\n");
        }
        let t3 = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(1000),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            t3.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("NE\n")
        );
        assert_eq!(t3.end_cursor, 11);
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 11);
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), u64::MAX);
    }

    #[test]
    fn wait_clock_keeps_exit_grace_when_wait_for_unmatched_on_eof() {
        let now_inst = tokio::time::Instant::now();
        let mut clock = WaitClock::new(now_inst + Duration::from_secs(5));
        let (eff, should_return) = clock.evaluate(WaitTick {
            state: State::Running,
            output_closed: true,
            changed: true,
            wait_for_hit: false,
            has_wait_for: true,
            ignores_output_eof_while_active: false,
            abort_on_process_exit: false,
            settle_ms: 0,
            cur_end: 10,
            now_inst,
            ct_cancelled: false,
        });
        assert!(!should_return);
        assert_eq!(eff, now_inst + Duration::from_millis(500));
    }

    #[test]
    fn wait_clock_drain_deadline_grants_at_least_500ms_after_exit() {
        let now_inst = tokio::time::Instant::now();
        let mut short_clock = WaitClock::new(now_inst + Duration::from_millis(50));
        let (short_eff, short_ret) = short_clock.evaluate(WaitTick {
            state: State::Exited,
            output_closed: false,
            changed: false,
            wait_for_hit: false,
            has_wait_for: false,
            ignores_output_eof_while_active: false,
            abort_on_process_exit: false,
            settle_ms: 0,
            cur_end: 0,
            now_inst,
            ct_cancelled: false,
        });
        assert!(!short_ret);
        assert_eq!(short_eff, now_inst + Duration::from_millis(500));

        let mut long_clock = WaitClock::new(now_inst + Duration::from_millis(2000));
        let (long_eff, long_ret) = long_clock.evaluate(WaitTick {
            state: State::Exited,
            output_closed: false,
            changed: false,
            wait_for_hit: false,
            has_wait_for: false,
            ignores_output_eof_while_active: false,
            abort_on_process_exit: false,
            settle_ms: 0,
            cur_end: 0,
            now_inst,
            ct_cancelled: false,
        });
        assert!(!long_ret);
        assert_eq!(long_eff, now_inst + Duration::from_millis(2000));
    }

    #[tokio::test]
    async fn non_pty_plain_wait_advancing_cursor_clears_stale_scan_rollback() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_non_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"hello DO");
        }
        let _ = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(50),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 5);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"NE_old\n");
        }
        let plain = mgr
            .wait_proc_cancellable("alice", &proc_id, Some(0), None, None)
            .await
            .unwrap();
        assert_eq!(
            plain.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("NE_old\n")
        );
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 15);
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), u64::MAX);

        let late = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(50),
                None,
                Some("DONE".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            late.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("")
        );
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 12);
    }

    #[tokio::test]
    async fn non_pty_short_wait_for_clamps_longer_previous_scan_rollback() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let (id, s) = make_non_pty_session(d.path());
        rwlock_write_or_recover(&mgr.sessions).insert(id, s.clone());
        let proc_id = crate::types::format_proc_id(id);

        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"OK_padding_12345");
        }
        let _ = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(50),
                None,
                Some("LONG_MARKER_1234".into()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 16);
        assert_eq!(s.last_wait_scan_cursor.load(Ordering::Acquire), 1);

        let started = std::time::Instant::now();
        let _ = mgr
            .wait_proc_cancellable_with_match(
                "alice",
                &proc_id,
                Some(80),
                None,
                Some("OK".into()),
                None,
            )
            .await
            .unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(40),
            "short wait_for must not immediately false-match already-delivered 'OK'"
        );
    }

    #[test]
    fn sample_output_once_skips_vt100_snapshot_until_wait_for_matches_and_decouples_expired_lock() {
        let d = tempfile::tempdir().unwrap();
        let (id, s) = make_pty_session(d.path());
        let proc_id = crate::types::format_proc_id(id);

        // Seed baseline screen version so subsequent PTY `wait_for` uses `scan_stream_only_for_wait`.
        let (v0, end0) = {
            let mut guard = lock_or_recover(&s.output);
            let o = guard.as_mut().unwrap();
            o.push(b"PS C:\\> ");
            let sc = o
                .screen_with_options(None, 0, 120, 200, true)
                .unwrap()
                .unwrap();
            (sc.version, o.end())
        };
        s.advance_last_wait_screen(end0, v0.clone());

        let args = ProcReadArgs {
            id: proc_id,
            view: Some(View::Both),
            cursor: Some(end0),
            since_screen: Some(v0),
            scrollback: crate::types::Number::new(200),
            wait_ms: crate::types::Number::new(30_000),
            wait_for: Some("/BUILD_OK_\\d+/".into()),
            ..Default::default()
        };
        let pred = parse_wait_for(args.wait_for.as_deref()).unwrap();
        let (cfg, _) = WaitConfig::from_args(&args, &s, pred, 60);
        assert!(cfg.scan_stream_only_for_wait);
        let mut matcher = WaitMatchState::new(cfg.cursor, cfg.cursor);

        // Push 10 unmatched intermediate chunks: `sample_output_once` must NOT compute `screen_version`
        // or extract 200 lines of scrollback (`version_cache` stays `None`).
        for idx in 0..10 {
            {
                let mut guard = lock_or_recover(&s.output);
                guard
                    .as_mut()
                    .unwrap()
                    .push(format!("compiling crate {idx}...\r\n").as_bytes());
                assert!(!guard.as_ref().unwrap().has_cached_screen_version());
            }
            let inter = sample_output_once(&s, &cfg, true, true, &mut matcher).unwrap();
            assert!(inter.screen.is_none());
            assert!(inter.stream.is_none());
            assert!(
                !lock_or_recover(&s.output)
                    .as_ref()
                    .unwrap()
                    .has_cached_screen_version(),
                "intermediate unmatched tick must skip vt100 screen_with_options"
            );
        }

        // Now push the matching chunk: `sample_output_once` materializes both `screen` and `stream`!
        {
            let mut guard = lock_or_recover(&s.output);
            guard.as_mut().unwrap().push(b"done: BUILD_OK_2026\r\n");
        }
        let hit_sample = sample_output_once(&s, &cfg, true, true, &mut matcher).unwrap();
        assert!(hit_sample.screen.is_some());
        assert!(
            hit_sample
                .stream
                .as_ref()
                .and_then(|st| st.text.as_deref())
                .is_some_and(|t| t.contains("BUILD_OK_2026"))
        );
        assert!(
            lock_or_recover(&s.output)
                .as_ref()
                .unwrap()
                .has_cached_screen_version()
        );

        // Brand-new PTY (`cursor == 0`) with `since_screen: Some(v_blank)` (as used by `proc_send`
        // before any output arrives) also sets `scan_stream_only_for_wait` and skips intermediate
        // `screen_with_options` calls until `wait_for` matches.
        let (fresh_id, fresh_s) = make_pty_session(d.path());
        let fresh_blank_ver = lock_or_recover(&fresh_s.output)
            .as_mut()
            .unwrap()
            .screen_version();
        let fresh_args = ProcReadArgs {
            id: crate::types::format_proc_id(fresh_id),
            view: Some(View::Screen),
            cursor: Some(0),
            since_screen: Some(fresh_blank_ver),
            wait_ms: crate::types::Number::new(30_000),
            wait_for: Some("/READY_PROMPT/".into()),
            ..Default::default()
        };
        let fresh_pred = parse_wait_for(fresh_args.wait_for.as_deref()).unwrap();
        let (fresh_cfg, _) = WaitConfig::from_args(&fresh_args, &fresh_s, fresh_pred, 60);
        assert!(fresh_cfg.scan_stream_only_for_wait);
        let mut fresh_matcher = WaitMatchState::new(fresh_cfg.cursor, fresh_cfg.cursor);
        lock_or_recover(&fresh_s.output)
            .as_mut()
            .unwrap()
            .push(b"booting...\r\n");
        let fresh_inter =
            sample_output_once(&fresh_s, &fresh_cfg, true, true, &mut fresh_matcher).unwrap();
        assert!(fresh_inter.screen.is_none());
        assert!(
            !lock_or_recover(&fresh_s.output)
                .as_ref()
                .unwrap()
                .has_cached_screen_version()
        );

        // `expected_screen` conflict combined with `wait_for` is caught deterministically.
        let conflict_args = ProcReadArgs {
            id: crate::types::format_proc_id(fresh_id),
            view: Some(View::Screen),
            expected_screen: Some("stale-version".into()),
            wait_ms: crate::types::Number::new(5_000),
            wait_for: Some("/READY_PROMPT/".into()),
            ..Default::default()
        };
        let conflict_pred = parse_wait_for(conflict_args.wait_for.as_deref()).unwrap();
        let (conflict_cfg, _) = WaitConfig::from_args(&conflict_args, &fresh_s, conflict_pred, 60);
        let mut conflict_matcher = WaitMatchState::new(conflict_cfg.cursor, conflict_cfg.cursor);
        let conflict_err =
            match sample_output_once(&fresh_s, &conflict_cfg, true, true, &mut conflict_matcher) {
                Ok(_) => panic!("expected screen pagination conflict"),
                Err(e) => e,
            };
        assert_eq!(conflict_err.code, Code::Conflict);

        // Expired output (`None`) drops `s.output` cleanly before reading `s.record` and returns `OutputExpired`.
        *lock_or_recover(&s.output) = None;
        lock_or_recover(&s.record).state = State::IdleExpired;
        let err = match sample_output_once(&s, &cfg, true, false, &mut matcher) {
            Ok(_) => panic!("expected OutputExpired"),
            Err(e) => e,
        };
        assert_eq!(err.code, Code::OutputExpired);
    }
}
