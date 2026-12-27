use super::wait::{
    WaitClock, WaitConfig, WaitMatchState, WaitTick, await_change_or_cancel, sample_output_once,
};
use super::*;

impl Terminals {
    /// Stateful outer `Wait({ id: "p_*", wait_ms })` reader: tracks last cursor / screen version
    /// per process so repeated waits block for genuinely new output, screen updates, or exit.
    pub async fn wait_proc_cancellable(
        &self,
        owner: &str,
        id: &str,
        wait_ms: Option<u64>,
        max_stream_bytes: Option<usize>,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        self.wait_proc_cancellable_with_match(owner, id, wait_ms, max_stream_bytes, None, ct)
            .await
    }

    pub async fn wait_proc_cancellable_with_match(
        &self,
        owner: &str,
        id: &str,
        wait_ms: Option<u64>,
        max_stream_bytes: Option<usize>,
        wait_for: Option<String>,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        let s = self.get_live_or_expired(owner, id)?;
        let is_pty = s.pty;
        let wait_for_len = wait_for.as_deref().map_or(0, str::len);
        let (cursor, since_screen, scrollback) = if is_pty {
            let (prev_screen_end, prev_ver) = {
                let guard = lock_or_recover(&s.last_wait_screen);
                match guard.as_ref() {
                    Some((end, ver)) => (*end, Some(ver.clone())),
                    None => (0, None),
                }
            };
            if wait_for.is_some() {
                let cur = prev_ver.as_ref().map(|_| {
                    s.last_wait_cursor
                        .load(Ordering::Acquire)
                        .max(prev_screen_end)
                });
                (cur, prev_ver, crate::types::Number::new(200))
            } else {
                (None, prev_ver, None)
            }
        } else {
            (None, None, None)
        };
        let limit = if is_pty {
            None
        } else {
            max_stream_bytes.and_then(|b| {
                let clamped = (b as u64).clamp(1, 65_536);
                crate::types::Number::new(clamped)
            })
        };
        let read_args = ProcReadArgs {
            id: id.to_owned(),
            wait_ms: wait_ms.and_then(|n| {
                let clamped = if n > 0 { n.max(250) } else { 0 };
                crate::types::Number::new(clamped.min(300_000))
            }),
            view: Some(if is_pty { View::Screen } else { View::Stream }),
            cursor,
            since_screen,
            scrollback,
            limit,
            wait_for,
            encoding: crate::types::OutputEncoding::Text,
            ..Default::default()
        };
        let (receipt, wait_for_hit, sampled_end) = self
            .read_cancellable_inner(owner, read_args, ct, true)
            .await?;
        let (delivery_end, scan_end) =
            compute_wait_progress_cursors(is_pty, sampled_end, wait_for_len, wait_for_hit);
        advance_wait_progress(
            &s,
            delivery_end,
            scan_end,
            receipt.screen.as_ref(),
            receipt.stream.as_ref(),
            is_pty,
        );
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
        self.read_cancellable_inner(owner, a, ct, false)
            .await
            .map(|(receipt, _, _)| receipt)
    }

    pub(super) async fn read_cancellable_inner(
        &self,
        owner: &str,
        a: ProcReadArgs,
        ct: Option<&CancellationToken>,
        defer_advance: bool,
    ) -> Result<(ReadReceipt, bool, u64)> {
        if a.screen && matches!(a.view, Some(View::Stream)) {
            return Err(Failure::invalid(
                "`screen: true` cannot be combined with `view: \"stream\"`",
            ));
        }
        let wait_for = validate_wait_for(a.wait_for.as_deref())?;
        let s = self.get_live_or_expired(owner, &a.id)?;
        s.touch();
        let (cfg, deadline) = WaitConfig::from_args(&a, &s, wait_for, self.limits.idle.as_secs());
        let mut clock = WaitClock::new(deadline);
        let scan_start = if !cfg.is_pty
            && cfg.cursor_omitted
            && let Some(needle) = cfg.wait_for
        {
            let min_scan = cfg
                .cursor
                .saturating_sub(needle.len().saturating_sub(1) as u64);
            cfg.cursor.min(
                s.last_wait_scan_cursor
                    .load(Ordering::Acquire)
                    .max(min_scan),
            )
        } else {
            cfg.cursor
        };
        let mut matcher = WaitMatchState::new(scan_start);
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let pty = s.pty;
            let (state, output_closed) = {
                let rec = lock_or_recover(&s.record);
                (rec.state, rec.output_closed)
            };
            let now_inst = tokio::time::Instant::now();
            let ct_cancelled = ct.is_some_and(CancellationToken::is_cancelled);
            let allow_defer_utf8_tail =
                clock.allow_defer_utf8_tail(output_closed, now_inst, ct_cancelled);
            let mut sample =
                sample_output_once(&s, &cfg, pty, allow_defer_utf8_tail, &mut matcher)?;
            let wait_for_hit = matcher.is_hit(
                cfg.wait_for,
                sample.stream.as_ref(),
                (!cfg.scan_stream_only_for_wait)
                    .then_some(sample.screen.as_ref())
                    .flatten(),
            );
            let (effective_deadline, should_return) = clock.evaluate(WaitTick {
                state,
                output_closed,
                changed: sample.changed,
                wait_for_hit,
                has_wait_for: cfg.wait_for.is_some(),
                settle_ms: cfg.settle_ms,
                cur_end: sample.cur_end,
                now_inst,
                ct_cancelled,
            });
            if should_return {
                let (want_screen, _, _) = cfg.wants(pty);
                if cfg.since_screen_omitted && sample.screen.is_none() && want_screen {
                    let mut o = lock_or_recover(&s.output);
                    if let Some(o) = o.as_mut() {
                        sample.screen = o.screen_with_options(
                            None,
                            cfg.start_row,
                            cfg.max_rows,
                            cfg.scrollback,
                            cfg.trim_trailing_blank,
                        )?;
                        sample.cur_end = o.end();
                    }
                }
                let sampled_end = sample.cur_end;
                if !defer_advance {
                    let advance_screen =
                        cfg.is_pty && cfg.since_screen_omitted && cfg.start_row_omitted;
                    let wait_for_len = cfg.wait_for.map_or(0, str::len);
                    let (delivery_end, scan_end) = compute_wait_progress_cursors(
                        cfg.is_pty,
                        sampled_end,
                        wait_for_len,
                        wait_for_hit,
                    );
                    advance_wait_progress(
                        &s,
                        delivery_end,
                        scan_end,
                        advance_screen.then_some(sample.screen.as_ref()).flatten(),
                        cfg.cursor_omitted
                            .then_some(sample.stream.as_ref())
                            .flatten(),
                        advance_screen && sample.screen.is_some(),
                    );
                }
                let r = lock_or_recover(&s.record).clone();
                // Keep `end_cursor` / `stream.has_more` consistent with `r.state`: if more output
                // landed and the process exited between `sample_output_once` and cloning `r`,
                // callers checking `state == Exited && next_cursor >= end_cursor` must still see
                // the unread tail (`has_more = true`).
                let latest_end = lock_or_recover(&s.output)
                    .as_ref()
                    .map_or(sample.cur_end, Output::end)
                    .max(sample.cur_end);
                if latest_end > sample.cur_end {
                    sample.cur_end = latest_end;
                    if let Some(st) = sample.stream.as_mut() {
                        st.end_cursor = latest_end;
                        st.has_more = st.next_cursor < latest_end;
                    }
                }
                let idle_ms = now().saturating_sub(s.last_output_ms.load(Ordering::Acquire));
                let dropped_bytes = sample
                    .stream
                    .as_ref()
                    .and_then(|st| st.gap.as_ref())
                    .map_or(0, |g| g.to.saturating_sub(g.from));
                return Ok((
                    ReadReceipt {
                        id: r.proc_id(),
                        pty: r.pty,
                        state: r.state,
                        exit_code: r.exit_code,
                        error: r.error.clone(),
                        screen: sample.screen,
                        stream: sample.stream,
                        idle_ms,
                        dropped_bytes,
                        terminal: r,
                        end_cursor: sample.cur_end,
                    },
                    wait_for_hit,
                    sampled_end,
                ));
            }
            await_change_or_cancel(notified, effective_deadline, ct).await;
        }
    }
}
