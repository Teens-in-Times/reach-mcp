use super::*;

impl Terminals {
    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.try_sweep();
        let sessions = lock_or_recover(&self.sessions);
        let mut r: Vec<_> = sessions
            .values()
            .map(|s| lock_or_recover(&s.record).clone())
            .filter(|r| r.owner == owner)
            .collect();
        r.sort_by_key(|r| std::cmp::Reverse(r.created_ms));
        r.truncate(100);
        r
    }

    pub async fn read(&self, owner: &str, a: ReadArgs) -> Result<ReadReceipt> {
        self.read_cancellable(owner, a, None).await
    }

    pub async fn read_cancellable(
        &self,
        owner: &str,
        a: ReadArgs,
        ct: Option<&CancellationToken>,
    ) -> Result<ReadReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        s.touch();
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(a.wait_seconds.map(|n| n.get()).unwrap_or(0));
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = lock_or_recover(&s.record).clone();
            let (screen, stream, changed) = {
                let mut o = lock_or_recover(&s.output);
                let o=o.as_mut().ok_or_else(||Failure::new(Code::OutputExpired,"Terminal output expired or executor restarted","Use Terminals for lifecycle metadata. A previous PTY is never silently recreated."))?;
                let view = a.view.as_ref().unwrap_or(&View::Screen);
                if a.expected_screen
                    .as_deref()
                    .is_some_and(|v| v != o.screen_version())
                {
                    return Err(Failure::conflict(
                        "Terminal screen changed during pagination; start again at row 0",
                    ));
                }
                let screen = if matches!(view, View::Screen | View::Both) {
                    o.screen(
                        if a.start_row.is_some_and(|n| n.get() > 0) {
                            None
                        } else {
                            a.since_screen.as_deref()
                        },
                        a.start_row.map(|n| n.get() as u16).unwrap_or(0),
                        a.rows.map(|n| n.get() as u16).unwrap_or(120),
                        a.scrollback.map(|n| n.get() as u16).unwrap_or(0),
                    )?
                } else {
                    None
                };
                let cursor = a.cursor.unwrap_or(0);
                let stream = if matches!(view, View::Stream | View::Both) {
                    Some(o.stream(cursor, a.limit.map(|n| n.get() as usize).unwrap_or(12000))?)
                } else {
                    None
                };
                let changed =
                    screen.is_some() || (!matches!(view, View::Screen) && o.end() > cursor);
                (screen, stream, changed)
            };
            if changed
                || r.output_closed
                || tokio::time::Instant::now() >= deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                return Ok(ReadReceipt {
                    terminal: r,
                    screen,
                    stream,
                });
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(deadline, notified) => {}
                    _ = ct.cancelled() => {
                        return Ok(ReadReceipt {
                            terminal: r,
                            screen,
                            stream,
                        });
                    }
                }
            } else {
                let _ = tokio::time::timeout_at(deadline, notified).await;
            }
        }
    }

    pub async fn input(&self, owner: &str, a: InputArgs) -> Result<InputReceipt> {
        let s = self.get(owner, a.terminal_id)?;
        let explicit_id = a.input_id;
        let id = explicit_id.unwrap_or_else(Uuid::new_v4);
        let normalized = a.normalize()?;
        // Hash normalized semantic input before terminal modes encode it; retrying after a
        // mode change or alias form (e.g. `ctrl+c` vs `ctrl_c`) deduplicates identically.
        let fingerprint = hash(&serde_json::to_vec(&normalized).expect("terminal input"));
        let existing = if let Some(explicit) = explicit_id {
            lookup_input(&lock_or_recover(&s.inputs), explicit, &fingerprint)?
        } else {
            None
        };
        let sent = if let Some(sent) = existing {
            sent
        } else {
            let bytes = encode(&normalized, &s)?;
            resolve_or_enqueue_input(&s, explicit_id, fingerprint, bytes)?
        };
        s.touch();
        let notified = sent.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let queued = matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued);
        if queued {
            let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
        }
        let (delivery, error) = lock_or_recover(&sent.delivery).clone();
        Ok(InputReceipt {
            terminal_id: a.terminal_id,
            input_id: id,
            delivery,
            error,
        })
    }

    pub fn resize(&self, owner: &str, a: ResizeArgs) -> Result<Record> {
        let s = self.get(owner, a.terminal_id)?;
        let rows = a.rows.get() as u16;
        let cols = a.cols.get() as u16;
        {
            let controls = lock_or_recover(&s.controls);
            let c = controls.as_ref().ok_or_else(|| {
                Failure::new(
                    Code::InvalidState,
                    "Terminal is closed",
                    "Open a new terminal when appropriate.",
                )
            })?;
            c.master.resize(size(rows, cols)).map_err(Failure::from)?;
        }
        if let Some(o) = lock_or_recover(&s.output).as_mut() {
            o.resize(rows, cols);
        }
        s.update(|r| {
            r.rows = rows;
            r.cols = cols;
            r.last_client_ms = now();
        });
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn close(&self, owner: &str, id: Uuid) -> Result<Record> {
        let s = self.get(owner, id)?;
        s.close(State::Closed);
        let r = lock_or_recover(&s.record).clone();
        Ok(r)
    }

    pub fn admin_close(&self, id: Uuid) -> Result<Record> {
        let s = lock_or_recover(&self.sessions)
            .get(&id)
            .cloned()
            .ok_or_else(unavailable)?;
        s.close(State::Closed);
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
        (lock_or_recover(&self.sessions).len(), 10000)
    }

    pub fn all_summaries(&self, limit: usize) -> Vec<Record> {
        self.try_sweep();
        let mut rows: Vec<Record> = lock_or_recover(&self.sessions)
            .values()
            .map(|s| lock_or_recover(&s.record).clone())
            .collect();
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
        let mut expired_ephemeral = 0usize;
        let mut reclaim: Vec<(Uuid, Arc<Session>)> = Vec::new();
        for (_, s) in entries {
            let mut r = lock_or_recover(&s.record).clone();
            if r.state == State::Running && now().saturating_sub(r.last_client_ms) > idle_ms {
                s.close(State::IdleExpired);
                r = lock_or_recover(&s.record).clone();
            }
            if !r.state.active() && r.output_closed && !r.output_expired {
                if retained >= self.limits.retained
                    || r.ended_ms
                        .is_some_and(|end| now().saturating_sub(end) > retention_ms)
                {
                    lock_or_recover(&s.output).take();
                    lock_or_recover(&s.inputs).clear();
                    s.update(|rec| rec.output_expired = true);
                    r.output_expired = true;
                } else {
                    retained += 1;
                }
            }
            if !r.state.active() && r.output_closed && r.output_expired && !r.caller_id {
                if expired_ephemeral >= MAX_EXPIRED_EPHEMERAL || total_sessions >= 9_500 {
                    reclaim.push((r.terminal_id, s));
                    total_sessions = total_sessions.saturating_sub(1);
                } else {
                    expired_ephemeral += 1;
                }
            }
        }
        if !reclaim.is_empty() {
            {
                let mut sessions = lock_or_recover(&self.sessions);
                for (id, _) in &reclaim {
                    sessions.remove(id);
                }
            }
            for (id, s) in reclaim {
                let _save = lock_or_recover(&s.save_lock);
                s.reclaimed.store(true, Ordering::Release);
                let _ = fs::remove_file(self.root.join(format!("{id}.json")));
            }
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
