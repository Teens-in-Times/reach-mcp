use super::*;
use crate::terminal_output::Screen;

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

impl Terminals {
    /// Stateful outer `Wait({ id: "p_*", wait_ms })` reader: tracks last cursor / screen version
    /// per process so repeated waits block for genuinely new output, screen updates, or exit.
    pub async fn wait_proc_cancellable(
        &self,
        owner: &str,
        id: &str,
        wait_ms: Option<u64>,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        let tid = parse_proc_or_uuid(id).ok_or_else(unavailable)?;
        let s = match self.get(owner, tid) {
            Ok(s) => s,
            Err(e) => {
                if self.get_tombstone(owner, tid).is_ok() {
                    return Err(output_expired_err());
                }
                return Err(e);
            }
        };
        let is_pty = lock_or_recover(&s.record).pty;
        let (cursor, since_screen) = if is_pty {
            (None, s.last_wait_screen_version())
        } else {
            (Some(s.last_wait_cursor.load(Ordering::Acquire)), None)
        };
        let read_args = ProcReadArgs {
            id: id.to_owned(),
            wait_ms: wait_ms.and_then(|n| crate::types::Number::new(n.min(300_000))),
            view: Some(if is_pty { View::Screen } else { View::Stream }),
            cursor,
            since_screen,
            encoding: crate::types::OutputEncoding::Text,
            ..Default::default()
        };
        let receipt = self.read_cancellable(owner, read_args, ct).await?;
        if let Some(ref st) = receipt.stream {
            s.last_wait_cursor
                .fetch_max(st.next_cursor, Ordering::AcqRel);
        }
        if let Some(ref sc) = receipt.screen {
            s.advance_last_wait_screen(receipt.end_cursor, sc.version.clone());
        }
        Ok(receipt)
    }

    pub async fn read(&self, owner: &str, a: ProcReadArgs) -> Result<ReadReceipt> {
        self.read_cancellable(owner, a, None).await
    }

    pub async fn read_cancellable(
        &self,
        owner: &str,
        a: ProcReadArgs,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        let wait_for = validate_wait_for(a.wait_for.as_deref())?;
        let tid = parse_proc_or_uuid(&a.id).ok_or_else(unavailable)?;
        let s = match self.get(owner, tid) {
            Ok(s) => s,
            Err(e) => {
                if self.get_tombstone(owner, tid).is_ok() {
                    return Err(output_expired_err());
                }
                return Err(e);
            }
        };
        s.touch();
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
        let effective_since_screen: Option<String> = if let Some(ref since) = a.since_screen {
            Some(since.clone())
        } else if track_empty_screen {
            s.last_wait_screen_version()
        } else {
            None
        };
        let trim_trailing_blank = a.start_row.is_none() && a.rows.is_none();
        let start_row = a.start_row.map(|n| n.get() as u16).unwrap_or(0);
        let max_rows = a.rows.map(|n| n.get() as u16).unwrap_or(120);
        let scrollback = a.scrollback.map(|n| n.get() as u16).unwrap_or(0);
        let limit = a.limit.map(|n| n.get() as usize).unwrap_or(12000);
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        let mut exit_grace_deadline: Option<tokio::time::Instant> = None;
        let mut settle_deadline: Option<tokio::time::Instant> = None;
        let mut last_seen_end: Option<u64> = None;
        let mut stream_scan_cursor = cursor;
        let mut stream_wait_for_matched = false;
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (pty, state, output_closed) = {
                let rec = lock_or_recover(&s.record);
                (rec.pty, rec.state, rec.output_closed)
            };
            let now_inst = tokio::time::Instant::now();
            let ct_cancelled = ct.is_some_and(CancellationToken::is_cancelled);
            let allow_defer_utf8_tail =
                !output_closed && now_inst < drain_deadline.unwrap_or(deadline) && !ct_cancelled;
            let default_view = if pty { View::Screen } else { View::Stream };
            let view = a.view.as_ref().unwrap_or(&default_view);
            let want_screen = pty && matches!(view, View::Screen | View::Both);
            let want_stream = !pty || matches!(view, View::Stream | View::Both);
            let (mut screen, stream, changed, mut cur_end) = {
                let mut o = lock_or_recover(&s.output);
                let o = o.as_mut().ok_or_else(output_expired_err)?;
                if a.expected_screen
                    .as_deref()
                    .is_some_and(|v| v != o.screen_version())
                {
                    return Err(Failure::conflict(
                        "Terminal screen changed during pagination; start again at row 0",
                    ));
                }
                let screen = if want_screen {
                    o.screen_with_options(
                        if start_row > 0 {
                            None
                        } else {
                            effective_since_screen.as_deref()
                        },
                        start_row,
                        max_rows,
                        scrollback,
                        trim_trailing_blank,
                    )?
                } else {
                    None
                };
                let stream = if want_stream {
                    Some(o.stream_encoded_with_tail(
                        cursor,
                        limit,
                        a.encoding,
                        allow_defer_utf8_tail,
                    )?)
                } else {
                    None
                };
                let cur_end = o.end();
                if want_stream
                    && !stream_wait_for_matched
                    && let Some(needle) = wait_for
                {
                    let (hit, next_scan) =
                        o.contains_bytes_from(stream_scan_cursor, needle.as_bytes());
                    stream_scan_cursor = next_scan;
                    if hit {
                        stream_wait_for_matched = true;
                    }
                }
                let screen_changed =
                    if track_empty_screen && effective_since_screen.is_none() && cur_end == 0 {
                        false
                    } else {
                        screen.is_some()
                    };
                let stream_progressed = stream.as_ref().is_some_and(|st| st.next_cursor > cursor);
                let changed = screen_changed
                    || ((!pty || !matches!(view, View::Screen))
                        && if allow_defer_utf8_tail {
                            stream_progressed
                        } else {
                            cur_end > cursor
                        });
                (screen, stream, changed, cur_end)
            };
            let wait_for_hit = wait_for.is_some_and(|needle| {
                stream_wait_for_matched
                    || stream
                        .as_ref()
                        .and_then(|st| st.text.as_deref())
                        .is_some_and(|t| t.contains(needle))
                    || matches_wait_for_screen(needle, screen.as_ref())
            });
            // Case 1: Process already exited while pipe/PTY reader threads are still flushing
            // buffered bytes -> allow up to 500ms drain grace before returning empty output.
            // Case 2: Pipe/PTY output hit EOF while child-waiter thread is still flipping
            // `state` from active -> Exited -> allow up to 150ms grace (bounded by caller's
            // `wait_ms` deadline) so a single `proc_read` observes `exited` + `exit_code`.
            let waiting_for_exit_state =
                output_closed && state.active() && !changed && deadline > now_inst;
            let done_output = output_closed && !waiting_for_exit_state;
            let mut effective_deadline = if !state.active() && !output_closed && !changed {
                *drain_deadline
                    .get_or_insert_with(|| deadline.max(now_inst + Duration::from_millis(500)))
            } else if waiting_for_exit_state {
                *exit_grace_deadline
                    .get_or_insert_with(|| deadline.min(now_inst + Duration::from_millis(150)))
            } else {
                deadline
            };
            if changed
                && !wait_for_hit
                && wait_for.is_none()
                && state.active()
                && !output_closed
                && settle_ms > 0
                && now_inst < deadline
                && !ct_cancelled
            {
                if last_seen_end != Some(cur_end) {
                    last_seen_end = Some(cur_end);
                    settle_deadline =
                        Some(deadline.min(now_inst + Duration::from_millis(settle_ms)));
                }
                if let Some(sd) = settle_deadline {
                    effective_deadline = sd;
                }
            } else {
                settle_deadline = None;
                last_seen_end = None;
            }
            let should_return = ct_cancelled
                || done_output
                || wait_for_hit
                || now_inst >= effective_deadline
                || (changed
                    && wait_for.is_none()
                    && (!state.active() || output_closed || settle_ms == 0));
            if should_return {
                if a.since_screen.is_none() && screen.is_none() && want_screen {
                    let mut o = lock_or_recover(&s.output);
                    if let Some(o) = o.as_mut() {
                        screen = o.screen_with_options(
                            None,
                            start_row,
                            max_rows,
                            scrollback,
                            trim_trailing_blank,
                        )?;
                        cur_end = o.end();
                    }
                }
                if is_pty
                    && a.since_screen.is_none()
                    && a.start_row.is_none()
                    && let Some(ref sc) = screen
                {
                    s.advance_last_wait_screen(cur_end, sc.version.clone());
                }
                if cursor_omitted && let Some(ref st) = stream {
                    s.last_wait_cursor
                        .fetch_max(st.next_cursor, Ordering::AcqRel);
                }
                let r = lock_or_recover(&s.record).clone();
                return Ok(ReadReceipt {
                    id: r.proc_id(),
                    pty: r.pty,
                    state: r.state,
                    exit_code: r.exit_code,
                    error: r.error.clone(),
                    screen,
                    stream,
                    terminal: r,
                    end_cursor: cur_end,
                });
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(effective_deadline, notified) => {}
                    _ = ct.cancelled() => {}
                }
            } else {
                let _ = tokio::time::timeout_at(effective_deadline, notified).await;
            }
        }
    }
}
