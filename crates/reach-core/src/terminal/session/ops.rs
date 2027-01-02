// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Client and admin terminal operations: `list`, `close`, `read`, `wait_proc_cancellable*`,
//! `send`, `resize`, sweep/eviction, and shutdown.

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;

use super::wait::{
    PORT_POLL_INTERVAL_MS, WaitClock, WaitConfig, WaitMatchState, WaitPredicate, WaitTick,
    await_change_or_cancel, parse_wait_for, probe_loopback_port_once, sample_output_once,
};
use super::*;
use crate::terminal_output::{Screen, Stream};
use std::fs;

pub(super) const DEFAULT_PTY_SETTLE_MS: u64 = 50;
pub(super) const MAX_WAIT_FOR_BYTES: usize = 256;

enum CloseTarget {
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

pub(super) fn literal_overlap_len(pred: Option<&WaitPredicate<'_>>) -> usize {
    match pred {
        Some(WaitPredicate::Literal(s)) => s.len(),
        _ => 0,
    }
}

/// Compute `(delivery_end, scan_end)` after a wait/read completes.
/// - For PTY sessions, `delivery_end` rolls back on literal `wait_for` timeout so legacy
///   screen/stream overlap checks keep working (regex predicates already look back 2–16 KiB).
/// - For non-PTY sessions, `delivery_end` never rolls back (so subsequent `Wait({})` never
///   replays tail bytes), while `scan_end` rolls back to preserve split-marker literal overlap.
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

impl Terminals {
    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.list_filtered(owner, true)
    }

    pub fn list_filtered(&self, owner: &str, include_closed: bool) -> Vec<Record> {
        self.try_sweep();
        let sessions = rwlock_read_or_recover(&self.sessions);
        let mut r: Vec<_> = sessions
            .values()
            .filter_map(|s| {
                if s.owner.as_ref() != owner {
                    return None;
                }
                let rec = lock_or_recover(&s.record);
                (include_closed || rec.state.active()).then(|| rec.clone())
            })
            .collect();
        if include_closed {
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            r.extend(
                tombstones
                    .values()
                    .filter(|t| t.record.owner == owner)
                    .map(|t| t.record.clone()),
            );
        }
        r.sort_by_key(|r| std::cmp::Reverse(r.created_ms));
        r.truncate(100);
        r
    }

    pub(super) fn get_live_or_expired(&self, owner: &str, id: &str) -> Result<Arc<Session>> {
        let tid = self.resolve_owned(owner, id)?;
        match self.get(owner, tid) {
            Ok(s) => Ok(s),
            Err(e) => {
                if let Ok(t) = self.get_tombstone(owner, tid) {
                    return Err(output_expired_err_for(
                        t.record.state,
                        self.limits.idle.as_secs(),
                    ));
                }
                Err(e)
            }
        }
    }

    fn lookup_for_close(&self, owner: &str, id: Uuid) -> Result<CloseTarget> {
        match self.get(owner, id) {
            Ok(s) => Ok(CloseTarget::Session(s)),
            Err(e) => {
                if let Ok(t) = self.get_tombstone(owner, id) {
                    return Ok(CloseTarget::Tombstone(Box::new(t.record)));
                }
                Err(e)
            }
        }
    }

    pub fn close(&self, owner: &str, id: Uuid) -> Result<Record> {
        let s = match self.lookup_for_close(owner, id)? {
            CloseTarget::Session(s) => s,
            CloseTarget::Tombstone(rec) => return Ok(*rec),
        };
        s.close(State::Closed);
        let _ = s.wait_exited(Duration::from_millis(500));
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn admin_close(&self, id: Uuid) -> Result<Record> {
        let s = rwlock_read_or_recover(&self.sessions).get(&id).cloned();
        let Some(s) = s else {
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            let t = tombstones.get(&id).cloned().ok_or_else(unavailable)?;
            return Ok(t.record);
        };
        s.close(State::Closed);
        let _ = s.wait_exited(Duration::from_millis(500));
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn active_count(&self) -> usize {
        rwlock_read_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .count()
    }

    pub fn active_count_for(&self, owner: &str) -> usize {
        rwlock_read_or_recover(&self.sessions)
            .values()
            .filter(|s| s.owner.as_ref() == owner && lock_or_recover(&s.record).state.active())
            .count()
    }

    pub fn ledger_stats(&self) -> (usize, usize) {
        let sessions = rwlock_read_or_recover(&self.sessions);
        let tombstones = rwlock_read_or_recover(&self.tombstones);
        (sessions.len() + tombstones.len(), MAX_LEDGER_ENTRIES)
    }

    pub fn all_summaries(&self, limit: usize) -> Vec<Record> {
        self.try_sweep();
        let mut rows: Vec<Record> = {
            let sessions = rwlock_read_or_recover(&self.sessions);
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            let mut rows: Vec<Record> = sessions
                .values()
                .map(|s| lock_or_recover(&s.record).clone())
                .collect();
            rows.extend(tombstones.values().map(|t| t.record.clone()));
            rows
        };
        rows.sort_by_key(|r| {
            (
                if r.state.active() { 0u8 } else { 1u8 },
                std::cmp::Reverse(r.created_ms),
            )
        });
        rows.truncate(limit);
        rows
    }

    pub fn sweep(&self) {
        let _guard = lock_or_recover(&self.sweep_lock);
        self.sweep_inner();
    }

    pub(in crate::terminal::session) fn try_sweep(&self) {
        let Ok(_guard) = self.sweep_lock.try_lock() else {
            return;
        };
        self.sweep_inner();
    }

    fn sweep_inner(&self) {
        let now_ms = now();
        let mut entries: Vec<(u64, Arc<Session>)> = rwlock_read_or_recover(&self.sessions)
            .values()
            .map(|s| {
                let ended = lock_or_recover(&s.record).ended_ms.unwrap_or(0);
                (ended, s.clone())
            })
            .collect();
        entries.sort_by_key(|(ended, _)| std::cmp::Reverse(*ended));
        let idle_ms = u64::try_from(self.limits.idle.as_millis()).unwrap_or(u64::MAX);
        let retention_ms = u64::try_from(self.limits.retention.as_millis()).unwrap_or(u64::MAX);
        let mut total_sessions = entries.len();
        let mut retained = 0usize;
        let mut kept_ephemeral: Vec<(Uuid, Arc<Session>)> = Vec::new();
        let mut reclaim: Vec<(Uuid, Arc<Session>)> = Vec::new();
        let mut demote: Vec<(Uuid, Arc<Session>, ExpiredTerminalTombstone)> = Vec::new();
        for (_, s) in entries {
            let terminal_id = s.id;
            let (
                mut state,
                last_client_ms,
                mut output_closed,
                mut output_expired,
                ended_ms,
                caller_id,
            ) = {
                let r = lock_or_recover(&s.record);
                (
                    r.state,
                    r.last_client_ms,
                    r.output_closed,
                    r.output_expired,
                    r.ended_ms,
                    r.caller_id,
                )
            };
            let mut effective_ended_ms = ended_ms;
            if state == State::Running && now_ms.saturating_sub(last_client_ms) > idle_ms {
                s.close(State::IdleExpired);
                let r = lock_or_recover(&s.record);
                state = r.state;
                output_closed = r.output_closed;
                output_expired = r.output_expired;
                effective_ended_ms = r.ended_ms;
            }
            if !state.active() && output_closed && !output_expired {
                if retained >= self.limits.retained
                    || effective_ended_ms
                        .is_some_and(|end| now_ms.saturating_sub(end) > retention_ms)
                {
                    lock_or_recover(&s.output).take();
                    lock_or_recover(&s.inputs).clear();
                    s.update(|rec| rec.output_expired = true);
                    output_expired = true;
                } else {
                    retained += 1;
                }
            }
            if !state.active() && output_closed && output_expired {
                if caller_id {
                    let rec = lock_or_recover(&s.record).clone();
                    let tombstone = ExpiredTerminalTombstone::from_record(rec);
                    demote.push((terminal_id, s, tombstone));
                    total_sessions = total_sessions.saturating_sub(1);
                } else if kept_ephemeral.len() >= MAX_EXPIRED_EPHEMERAL {
                    reclaim.push((terminal_id, s));
                    total_sessions = total_sessions.saturating_sub(1);
                } else {
                    kept_ephemeral.push((terminal_id, s));
                }
            }
        }
        // If ledger still exceeds soft limit, evict the oldest expired ephemeral records first.
        while total_sessions >= LEDGER_SOFT_LIMIT {
            let Some(oldest) = kept_ephemeral.pop() else {
                break;
            };
            reclaim.push(oldest);
            total_sessions = total_sessions.saturating_sub(1);
        }
        let mut evict_tombstone_ids: Vec<Uuid> = Vec::new();
        {
            let mut sessions = rwlock_write_or_recover(&self.sessions);
            for (id, _) in &reclaim {
                sessions.remove(id);
            }
            let mut tombstones = rwlock_write_or_recover(&self.tombstones);
            for (id, s, tombstone) in demote {
                sessions.remove(&id);
                if tombstone.is_ttl_expired(now_ms) {
                    reclaim.push((id, s));
                } else {
                    tombstones.insert(id, tombstone);
                }
            }
            let sessions_len = sessions.len();
            drop(sessions);
            tombstones.retain(|id, t| {
                if t.is_ttl_expired(now_ms) {
                    evict_tombstone_ids.push(*id);
                    false
                } else {
                    true
                }
            });
            let max_tombstones = LEDGER_SOFT_LIMIT.saturating_sub(sessions_len);
            if tombstones.len() > max_tombstones {
                let mut order: Vec<(u64, u64, Uuid)> = tombstones
                    .values()
                    .map(|t| (t.expired_at_ms, t.record.created_ms, t.record.terminal_id))
                    .collect();
                order.sort_unstable();
                let evict_count = tombstones.len() - max_tombstones;
                for (_, _, id) in order.into_iter().take(evict_count) {
                    tombstones.remove(&id);
                    evict_tombstone_ids.push(id);
                }
            }
        }
        for (id, s) in reclaim {
            let _save = lock_or_recover(&s.save_lock);
            s.reclaimed.store(true, Ordering::Release);
            let _ = fs::remove_file(self.root.join(format!("{id}.json")));
        }
        for id in evict_tombstone_ids {
            let _ = fs::remove_file(self.root.join(format!("{id}.json")));
        }
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let active: Vec<Arc<Session>> = rwlock_read_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .cloned()
            .collect();
        for s in active {
            s.close(State::Closed);
        }
    }
}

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
        let parsed_pred = parse_wait_for(wait_for.as_deref())?;
        let wait_for_len = literal_overlap_len(parsed_pred.as_ref());
        let s = self.get_live_or_expired(owner, id)?;
        let is_pty = s.pty;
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
        let wait_started = tokio::time::Instant::now();
        let wait_pred = parse_wait_for(a.wait_for.as_deref())?;
        let s = self.get_live_or_expired(owner, &a.id)?;
        s.touch();
        let (cfg, deadline) = WaitConfig::from_args(&a, &s, wait_pred, self.limits.idle.as_secs());
        let mut clock = WaitClock::new(deadline);
        let literal_scan_start = if !cfg.is_pty
            && cfg.cursor_omitted
            && let Some(WaitPredicate::Literal(needle)) = cfg.wait_for.as_ref()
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
        let mut matcher = WaitMatchState::new(cfg.cursor, literal_scan_start);
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            s.flush_overdue_piped_lines();

            let pty = s.pty;
            let (mut state, mut output_closed) = {
                let rec = lock_or_recover(&s.record);
                (rec.state, rec.output_closed)
            };
            let ct_cancelled = ct.is_some_and(CancellationToken::is_cancelled);

            if let Some(WaitPredicate::Port(port)) = cfg.wait_for.as_ref()
                && state.active()
                && !ct_cancelled
            {
                if probe_loopback_port_once(&s, *port, clock.deadline, ct).await {
                    matcher.mark_port_connected();
                }
                s.flush_overdue_piped_lines();
                let rec = lock_or_recover(&s.record);
                state = rec.state;
                output_closed = rec.output_closed;
            }

            let now_inst = tokio::time::Instant::now();
            let ct_cancelled = ct.is_some_and(CancellationToken::is_cancelled);
            let allow_defer_utf8_tail =
                clock.allow_defer_utf8_tail(state.active(), output_closed, now_inst, ct_cancelled);
            let mut sample =
                sample_output_once(&s, &cfg, pty, allow_defer_utf8_tail, &mut matcher)?;
            let wait_for_hit = matcher.is_hit(
                cfg.wait_for.as_ref(),
                state,
                output_closed,
                sample.stream.as_ref(),
                (!cfg.scan_stream_only_for_wait)
                    .then_some(sample.screen.as_ref())
                    .flatten(),
            );
            let ignores_output_eof_while_active = cfg
                .wait_for
                .as_ref()
                .is_some_and(WaitPredicate::ignores_output_eof_while_active);
            let abort_on_process_exit = matches!(cfg.wait_for, Some(WaitPredicate::Port(_)));
            let (mut effective_deadline, should_return) = clock.evaluate(WaitTick {
                state,
                output_closed,
                changed: sample.changed,
                wait_for_hit,
                has_wait_for: cfg.wait_for.is_some(),
                ignores_output_eof_while_active,
                abort_on_process_exit,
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
                    let wait_for_len = literal_overlap_len(cfg.wait_for.as_ref());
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
                let elapsed_ms = wait_started.elapsed().as_millis() as u64;
                let (raw_delta_bytes, raw_delta_lines) =
                    if let Some(txt) = sample.stream.as_ref().and_then(|st| st.text.as_deref()) {
                        (txt.len() as u64, txt.lines().count() as u64)
                    } else if sample.screen.is_some() {
                        let delta_b = sampled_end.saturating_sub(cfg.cursor);
                        let delta_l = lock_or_recover(&s.output)
                            .as_ref()
                            .map_or(0, |o| o.count_lines_in_range(cfg.cursor, sampled_end));
                        (delta_b, delta_l)
                    } else {
                        (0, 0)
                    };
                let should_fold_stream = match a.compact {
                    Some(true) => true,
                    Some(false) => false,
                    None => cfg.cursor_omitted,
                };
                if should_fold_stream
                    && let Some(st) = sample.stream.as_mut()
                    && let Some(ref txt) = st.text
                    && txt.len() >= crate::terminal_output::STREAM_FOLD_MIN_BYTES
                {
                    st.text = Some(crate::terminal_output::fold_repetitive_stream_lines(txt));
                }
                let (waited_ms, delta_bytes, delta_lines) =
                    if elapsed_ms >= crate::terminal_output::WAIT_THROUGHPUT_HEADER_MIN_MS {
                        (elapsed_ms, raw_delta_bytes, raw_delta_lines)
                    } else {
                        (0, 0, 0)
                    };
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
                        wait_for_matched: if a.wait_for.is_some() {
                            Some(wait_for_hit)
                        } else {
                            None
                        },
                        waited_ms,
                        delta_bytes,
                        delta_lines,
                        terminal: r,
                        end_cursor: sample.cur_end,
                    },
                    wait_for_hit,
                    sampled_end,
                ));
            }

            if matches!(cfg.wait_for, Some(WaitPredicate::Port(_))) && state.active() {
                let poll_step = now_inst + Duration::from_millis(PORT_POLL_INTERVAL_MS);
                effective_deadline = effective_deadline.min(poll_step);
            }
            if let Some(grace_dl) = s.next_piped_grace_deadline() {
                effective_deadline = effective_deadline.min(grace_dl);
            }
            await_change_or_cancel(notified, effective_deadline, ct).await;
        }
    }
}

impl Terminals {
    pub async fn send(&self, owner: &str, a: ProcSendArgs) -> Result<SendReceipt> {
        self.send_cancellable(owner, a, None).await
    }

    pub async fn send_cancellable(
        &self,
        owner: &str,
        a: ProcSendArgs,
        ct: Option<&CancellationToken>,
    ) -> Result<SendReceipt> {
        if a.close {
            return self.handle_close_send(owner, &a).await;
        }
        let parsed_pred = parse_wait_for(a.wait_for.as_deref())?;
        let effective_wait_ms = match (a.wait_for.is_some(), a.wait_ms) {
            (true, Some(n)) if n.get() == 0 => {
                return Err(Failure::invalid("`wait_for` requires `wait_ms` > 0"));
            }
            (true, None) => crate::types::Number::new(5_000),
            (_, other) => other,
        };
        let s = self.get_live_or_expired(owner, &a.id)?;
        if !a.has_input() && a.resize.is_none() {
            return Err(Failure::invalid(
                "Provide `text`, `key`, `eof: true`, `close: true`, or `resize`",
            ));
        }
        if a.has_input() && a.input_id.is_none() {
            s.ensure_stdin_writable()?;
        }

        // Capture cursor/screen before sending so one-shot `wait_ms` / `wait_for` excludes
        // output emitted prior to this `proc_send`.
        s.flush_overdue_piped_lines();
        let (pre_cursor, pre_screen, is_pty) = capture_pre_send_state(&s);
        validate_send_mode_flags(&a, is_pty)?;
        let normalized = if a.has_input() {
            Some(a.normalize_input()?)
        } else {
            None
        };

        let mut resized = false;
        if let Some(ref spec) = a.resize {
            apply_resize(&s, spec.rows.get() as u16, spec.cols.get() as u16).await?;
            resized = true;
        }

        let (delivery, mut send_error, eof_sent, conpty_newline_rewritten) =
            if let Some(ref normalized) = normalized {
                enqueue_and_await_input(&s, a.input_id, normalized, is_pty, ct).await?
            } else {
                (None, None, false, false)
            };

        let mut state = None;
        let mut exit_code = None;
        let mut screen = None;
        let mut stream = None;
        let mut wait_for_matched = None;
        if let Some(wait) = effective_wait_ms
            && send_error.is_none()
        {
            let read_args = ProcReadArgs {
                id: a.id.clone(),
                view: a
                    .view
                    .or(Some(if is_pty { View::Screen } else { View::Stream })),
                cursor: Some(pre_cursor),
                limit: None,
                since_screen: if is_pty { pre_screen } else { None },
                expected_screen: None,
                start_row: None,
                rows: None,
                scrollback: None,
                wait_ms: Some(wait),
                encoding: a.encoding,
                settle_ms: a.settle_ms,
                wait_for: a.wait_for.clone(),
                compact: None,
            };
            let wait_for_len = literal_overlap_len(parsed_pred.as_ref());
            match self
                .read_cancellable_inner(owner, read_args, ct, true)
                .await
            {
                Ok((rr, wait_for_hit, sampled_end)) => {
                    let (delivery_end, scan_end) = compute_wait_progress_cursors(
                        is_pty,
                        sampled_end,
                        wait_for_len,
                        wait_for_hit,
                    );
                    advance_wait_progress(
                        &s,
                        delivery_end,
                        scan_end,
                        rr.screen.as_ref(),
                        rr.stream.as_ref(),
                        is_pty,
                    );
                    state = Some(rr.state);
                    exit_code = rr.exit_code;
                    screen = rr.screen;
                    stream = rr.stream;
                    wait_for_matched = if a.wait_for.is_some() {
                        Some(wait_for_hit)
                    } else {
                        None
                    };
                }
                Err(err) => {
                    send_error = Some(err);
                }
            }
        }

        let proc_id = crate::types::format_proc_id(s.id);
        Ok(SendReceipt {
            id: proc_id,
            delivery,
            resized,
            eof_sent,
            error: send_error,
            state,
            exit_code,
            screen,
            stream,
            wait_for_matched,
            conpty_newline_rewritten,
        })
    }

    async fn handle_close_send(&self, owner: &str, a: &ProcSendArgs) -> Result<SendReceipt> {
        if a.text.is_some()
            || a.key.is_some()
            || a.eof
            || a.resize.is_some()
            || a.paste
            || a.wait_for.is_some()
            || a.wait_ms.is_some()
            || a.input_id.is_some()
            || a.ctrl
            || a.alt
            || a.view.is_some()
            || a.settle_ms.is_some()
            || !matches!(a.encoding, crate::types::OutputEncoding::Text)
        {
            return Err(Failure::invalid(
                "`close: true` cannot be combined with `text`, `key`, `ctrl`, `alt`, `eof`, `resize`, `paste`, `view`, `encoding`, `wait_for`, `wait_ms`, `settle_ms`, or `input_id`",
            ));
        }
        let tid = self.resolve_owned(owner, &a.id)?;
        let rec = match self.lookup_for_close(owner, tid)? {
            CloseTarget::Tombstone(rec) => *rec,
            CloseTarget::Session(s) => tokio::task::spawn_blocking(move || -> Record {
                s.close(State::Closed);
                let _ = s.wait_exited(Duration::from_millis(500));
                lock_or_recover(&s.record).clone()
            })
            .await
            .map_err(|e| {
                Failure::new(
                    Code::Internal,
                    format!("close task failed: {e}"),
                    "Retry proc_send close.",
                )
            })?,
        };
        Ok(SendReceipt {
            id: rec.proc_id(),
            delivery: None,
            resized: false,
            eof_sent: false,
            error: rec.error,
            state: Some(rec.state),
            exit_code: rec.exit_code,
            screen: None,
            stream: None,
            wait_for_matched: None,
            conpty_newline_rewritten: false,
        })
    }
}

fn capture_pre_send_state(s: &Session) -> (u64, Option<String>, bool) {
    let pty = s.pty;
    let mut o = lock_or_recover(&s.output);
    let cur = o.as_ref().map(|out| out.end()).unwrap_or(0);
    let scr = if pty {
        o.as_mut().map(|out| out.screen_version())
    } else {
        None
    };
    (cur, scr, pty)
}

fn validate_send_mode_flags(a: &ProcSendArgs, is_pty: bool) -> Result<()> {
    // Validate all arguments before applying any side effects (such as PTY resize).
    if a.eof && is_pty {
        return Err(Failure::invalid(
            "eof is only supported for pty: false processes; send key `ctrl+d` for PTYs",
        ));
    }
    if a.paste && !is_pty {
        return Err(Failure::invalid(
            "`paste: true` is only supported for pty: true processes",
        ));
    }
    if a.resize.is_some() && !is_pty {
        return Err(Failure::invalid(
            "`resize` is only supported for pty: true processes",
        ));
    }
    Ok(())
}

async fn apply_resize(s: &Arc<Session>, rows: u16, cols: u16) -> Result<()> {
    let s_clone = Arc::clone(s);
    tokio::task::spawn_blocking(move || -> Result<()> {
        {
            let controls = lock_or_recover(&s_clone.controls);
            let c = controls.as_ref().ok_or_else(|| {
                Failure::new(
                    Code::InvalidState,
                    "Process is closed",
                    "Open a new process when appropriate.",
                )
            })?;
            c.resize(rows, cols)?;
        }
        {
            let mut out_guard = lock_or_recover(&s_clone.output);
            if let Some(o) = out_guard.as_mut() {
                o.resize(rows, cols);
                s_clone.sync_input_modes(o);
            }
        }
        s_clone.update(|r| {
            r.rows = rows;
            r.cols = cols;
            r.last_client_ms = now();
        });
        Ok(())
    })
    .await
    .map_err(|e| {
        Failure::new(
            Code::Internal,
            format!("resize task failed: {e}"),
            "Retry proc_send resize if the process is still running.",
        )
    })?
}

async fn enqueue_and_await_input(
    s: &Session,
    explicit_id: Option<Uuid>,
    normalized: &crate::terminal::protocol::NormalizedInput,
    is_pty: bool,
    ct: Option<&CancellationToken>,
) -> Result<(Option<Delivery>, Option<Failure>, bool, bool)> {
    let fingerprint = hash(&serde_json::to_vec(normalized).map_err(|e| {
        Failure::new(
            Code::Internal,
            e.to_string(),
            "Retry proc_send with valid input arguments.",
        )
    })?);
    let (sent, conpty_newline_rewritten) =
        resolve_or_enqueue_input(s, explicit_id, fingerprint, normalized, is_pty)?;
    s.touch();
    let stall_ms = s.stdin_stall_ms.load(Ordering::Acquire);
    let await_budget = Duration::from_millis(stall_ms.saturating_add(5_000).max(5_000));
    let notified = sent.changed.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let queued = matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued);
    if queued {
        if let Some(ct) = ct {
            tokio::select! {
                biased;
                _ = ct.cancelled() => {
                    sent.cancel_write.store(true, Ordering::Release);
                    // Wait briefly for the input thread to drain `CancelIoEx` / `GetOverlappedResult`
                    // and publish the exact confirmed byte count into `sent.delivery`.
                    let drain_notified = sent.changed.notified();
                    tokio::pin!(drain_notified);
                    drain_notified.as_mut().enable();
                    if matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued) {
                        let _ = tokio::time::timeout(Duration::from_millis(500), drain_notified).await;
                    }
                }
                _ = tokio::time::timeout(await_budget, notified) => {}
            }
        } else {
            let _ = tokio::time::timeout(await_budget, notified).await;
        }
    }
    let (d, err) = lock_or_recover(&sent.delivery).clone();
    let eof_sent = normalized.eof && matches!(d, Delivery::Written);
    Ok((Some(d), err, eof_sent, conpty_newline_rewritten))
}

#[cfg(test)]
mod send_tests {
    use super::*;

    fn make_test_session(root: &std::path::Path, pty: bool) -> Arc<Session> {
        let id = Uuid::new_v4();
        let ts = now();
        let record = Record {
            terminal_id: id,
            pty,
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
        Session::new(root.to_path_buf(), record, Some(Output::new(24, 80, 4096)))
    }

    #[test]
    fn capture_pre_send_state_skips_screen_version_for_non_pty_and_captures_for_pty() {
        let d = tempfile::tempdir().unwrap();

        let non_pty = make_test_session(d.path(), false);
        lock_or_recover(&non_pty.output)
            .as_mut()
            .unwrap()
            .push(b"piped log line\n");
        let (cur_piped, scr_piped, is_pty_piped) = capture_pre_send_state(&non_pty);
        assert!(!is_pty_piped);
        assert_eq!(cur_piped, 15);
        assert!(scr_piped.is_none());
        assert!(
            !lock_or_recover(&non_pty.output)
                .as_ref()
                .unwrap()
                .has_cached_screen_version(),
            "non-PTY proc_send must not compute vt100 screen_version SHA-256"
        );

        let pty = make_test_session(d.path(), true);
        lock_or_recover(&pty.output)
            .as_mut()
            .unwrap()
            .push(b"PS C:\\> ");
        let (cur_pty, scr_pty, is_pty_flag) = capture_pre_send_state(&pty);
        assert!(is_pty_flag);
        assert_eq!(cur_pty, 8);
        assert!(scr_pty.is_some());
        assert!(
            lock_or_recover(&pty.output)
                .as_ref()
                .unwrap()
                .has_cached_screen_version()
        );
    }
}
