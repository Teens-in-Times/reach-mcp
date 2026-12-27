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
    pub(super) scan_stream_only_for_wait: bool,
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
        let scan_stream_only_for_wait =
            is_pty && wait_for.is_some() && a.since_screen.is_some() && has_stream_wait_baseline;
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
        let waiting_for_exit_state = output_closed
            && state.active()
            && !wait_for_hit
            && (!changed || has_wait_for)
            && self.deadline > now_inst;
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
    if (want_stream || cfg.scan_stream_only_for_wait)
        && let Some(needle) = cfg.wait_for
    {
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

        // Turn 1: emit marker plus enough lines to push it into scrollback, record version/end.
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

        // Turn 1 (first wait, since_screen = None) still matches full screen/scrollback.
        let first_args = ProcReadArgs {
            id: proc_id.clone(),
            view: Some(View::Screen),
            scrollback: crate::types::Number::new(200),
            wait_for: Some("TURN1_DONE".into()),
            ..Default::default()
        };
        let (first_cfg, _) =
            WaitConfig::from_args(&first_args, &s, first_args.wait_for.as_deref(), 60);
        assert!(!first_cfg.scan_stream_only_for_wait);
        let mut first_matcher = WaitMatchState::new(first_cfg.cursor);
        let first_sample =
            sample_output_once(&s, &first_cfg, true, false, &mut first_matcher).unwrap();
        assert!(
            first_matcher.is_hit(
                first_cfg.wait_for,
                first_sample.stream.as_ref(),
                (!first_cfg.scan_stream_only_for_wait)
                    .then_some(first_sample.screen.as_ref())
                    .flatten(),
            )
        );

        // Emit unrelated new bytes so screen_version bumps from v1 -> v2.
        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"still working...\r\n");
        }

        // Turn 2 (subsequent wait, since_screen = Some(v1), cursor = Some(turn1_end)):
        // screen is returned and still contains stale TURN1_DONE in scrollback, but must NOT hit.
        let second_args = ProcReadArgs {
            id: proc_id,
            view: Some(View::Screen),
            cursor: Some(turn1_end),
            since_screen: Some(v1),
            scrollback: crate::types::Number::new(200),
            wait_for: Some("TURN1_DONE".into()),
            ..Default::default()
        };
        let (second_cfg, _) =
            WaitConfig::from_args(&second_args, &s, second_args.wait_for.as_deref(), 60);
        assert!(second_cfg.scan_stream_only_for_wait);
        let mut second_matcher = WaitMatchState::new(second_cfg.cursor);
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
                second_cfg.wait_for,
                second_sample.stream.as_ref(),
                (!second_cfg.scan_stream_only_for_wait)
                    .then_some(second_sample.screen.as_ref())
                    .flatten(),
            )
        );

        // Once genuinely new bytes contain the marker, Turn 2 matches.
        {
            let mut o = lock_or_recover(&s.output);
            o.as_mut().unwrap().push(b"TURN1_DONE\r\n");
        }
        let third_sample =
            sample_output_once(&s, &second_cfg, true, false, &mut second_matcher).unwrap();
        assert!(
            second_matcher.is_hit(
                second_cfg.wait_for,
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
        // Simulate a non-advancing screen read (e.g., start_row: 0): neither
        // last_wait_cursor nor last_wait_screen was recorded.
        let args = ProcReadArgs {
            id: proc_id.clone(),
            view: Some(View::Screen),
            since_screen: Some(v1.clone()),
            wait_for: Some("OLD_DONE".into()),
            ..Default::default()
        };
        let (cfg, _) = WaitConfig::from_args(&args, &s, args.wait_for.as_deref(), 60);
        assert!(!cfg.scan_stream_only_for_wait);

        // Once last_wait_screen records (end, v1), omitting cursor uses prev_screen_end (not 0).
        let end = lock_or_recover(&s.output).as_ref().unwrap().end();
        s.advance_last_wait_screen(end, v1.clone());
        let (cfg2, _) = WaitConfig::from_args(&args, &s, args.wait_for.as_deref(), 60);
        assert!(cfg2.scan_stream_only_for_wait);
        assert_eq!(cfg2.cursor, end);

        let mut matcher = WaitMatchState::new(cfg2.cursor);
        let sample = sample_output_once(&s, &cfg2, true, false, &mut matcher).unwrap();
        assert!(
            !matcher.is_hit(
                cfg2.wait_for,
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

        // Turn 1: initial output establishes v1 / end_cursor.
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

        // Emit first half of "DONE" before Turn 2 times out.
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
        // Overlap bytes must remain unscanned so "DO" is not dropped before "NE" arrives.
        assert!(s.last_wait_cursor.load(Ordering::Acquire) <= turn1_end);

        // Emit second half of "DONE" and verify Turn 3 catches the split marker.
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

        // Fresh PTY session (no prior last_wait_screen): emit first half of "DONE".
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
        // Must preserve needle.len() - 1 = 3 overlap bytes even on Turn 1.
        assert_eq!(s.last_wait_cursor.load(Ordering::Acquire), 8);

        // Emit second half of "DONE"; Turn 2 must match the split marker immediately.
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

        // Emit prefix + first half of "DONE" (total 11 bytes), sample both screen and stream.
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

        // Simulate proc_send(view: "both", wait_for: "DONE") timeout rollback:
        // wait_cursor_end = 11 - (4 - 1) = 8, while stream.next_cursor is still 11.
        advance_wait_progress(&s, 8, Some(u64::MAX), Some(&sc), Some(&st), true);
        assert_eq!(
            s.last_wait_cursor.load(Ordering::Acquire),
            8,
            "stream.next_cursor must not clobber wait_for overlap rollback"
        );

        // Emit remaining "NE\r\n"; subsequent Wait must catch the split "DONE" marker.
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

        // Step 1: emit "hello DO" and time out waiting for "DONE".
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

        // Step 2: plain Wait({}) must NOT replay "DO".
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

        // Step 3: emit "NE\n" and Wait(wait_for: "DONE") receives "NE\n" and matches "DONE".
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
            settle_ms: 0,
            cur_end: 10,
            now_inst,
            ct_cancelled: false,
        });
        assert!(!should_return);
        assert_eq!(eff, now_inst + Duration::from_millis(150));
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

        // Step 1: emit "hello DO" and time out waiting for "DONE" -> scan_cursor = 5.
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

        // Step 2: emit "NE_old\n" and consume it via plain Wait({}) -> must clear stale scan cursor.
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

        // Step 3: a later Wait(wait_for: "DONE") must NOT false-match the already-delivered "DONE".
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

        // Emit "OK_padding_12345" (len 16); time out waiting for a 16-byte marker -> scan_cursor = 1.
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

        // Subsequent short Wait(wait_for: "OK") must clamp scan_start to 15 (16 - 1),
        // not scan back to byte 1 and false-match the old "OK".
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
}
