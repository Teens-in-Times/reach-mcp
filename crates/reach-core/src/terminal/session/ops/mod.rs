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
            "Process output expired (reason: idle_expired): idle timeout ({idle_s}s) exceeded; adjust exec_limits.terminal_idle_s if longer idle windows are needed."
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
    if use_end_cursor_fallback {
        let cursor_end = stream.map(|st| st.next_cursor).unwrap_or(end_cursor);
        s.last_wait_cursor.fetch_max(cursor_end, Ordering::AcqRel);
    } else if let Some(st) = stream {
        s.last_wait_cursor
            .fetch_max(st.next_cursor, Ordering::AcqRel);
    }
}

impl Terminals {
    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.list_filtered(owner, true)
    }

    pub fn list_filtered(&self, owner: &str, include_closed: bool) -> Vec<Record> {
        self.try_sweep();
        let sessions = lock_or_recover(&self.sessions);
        let mut r: Vec<_> = sessions
            .values()
            .filter_map(|s| {
                let rec = lock_or_recover(&s.record);
                (rec.owner == owner && (include_closed || rec.state.active())).then(|| rec.clone())
            })
            .collect();
        if include_closed {
            let tombstones = lock_or_recover(&self.tombstones);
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
        let tid = parse_proc_or_uuid(id).ok_or_else(unavailable)?;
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

    pub(super) fn lookup_for_close(&self, owner: &str, id: Uuid) -> Result<CloseTarget> {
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
        let s = lock_or_recover(&self.sessions).get(&id).cloned();
        let Some(s) = s else {
            let tombstones = lock_or_recover(&self.tombstones);
            let t = tombstones.get(&id).cloned().ok_or_else(unavailable)?;
            return Ok(t.record);
        };
        s.close(State::Closed);
        let _ = s.wait_exited(Duration::from_millis(500));
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn active_count(&self) -> usize {
        lock_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .count()
    }

    pub fn ledger_stats(&self) -> (usize, usize) {
        let sessions = lock_or_recover(&self.sessions);
        let tombstones = lock_or_recover(&self.tombstones);
        (sessions.len() + tombstones.len(), MAX_LEDGER_ENTRIES)
    }

    pub fn all_summaries(&self, limit: usize) -> Vec<Record> {
        self.try_sweep();
        let mut rows: Vec<Record> = {
            let sessions = lock_or_recover(&self.sessions);
            let tombstones = lock_or_recover(&self.tombstones);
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

    pub(super) fn try_sweep(&self) {
        let Ok(_guard) = self.sweep_lock.try_lock() else {
            return;
        };
        self.sweep_inner();
    }

    fn sweep_inner(&self) {
        let now_ms = now();
        let mut entries: Vec<(u64, Arc<Session>)> = lock_or_recover(&self.sessions)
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
            let (
                terminal_id,
                mut state,
                last_client_ms,
                mut output_closed,
                mut output_expired,
                ended_ms,
                caller_id,
            ) = {
                let r = lock_or_recover(&s.record);
                (
                    r.terminal_id,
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
            let mut sessions = lock_or_recover(&self.sessions);
            for (id, _) in &reclaim {
                sessions.remove(id);
            }
            let mut tombstones = lock_or_recover(&self.tombstones);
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
        let active: Vec<Arc<Session>> = lock_or_recover(&self.sessions)
            .values()
            .filter(|s| lock_or_recover(&s.record).state.active())
            .cloned()
            .collect();
        for s in active {
            s.close(State::Closed);
        }
    }
}
