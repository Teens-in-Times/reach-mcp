use super::*;

impl Terminals {
    pub fn list(&self, owner: &str) -> Vec<Record> {
        self.list_filtered(owner, true)
    }

    pub fn list_filtered(&self, owner: &str, include_closed: bool) -> Vec<Record> {
        self.try_sweep();
        let sessions = lock_or_recover(&self.sessions);
        let mut r: Vec<_> = sessions
            .values()
            .map(|s| lock_or_recover(&s.record).clone())
            .filter(|r| r.owner == owner && (include_closed || r.state.active()))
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

    fn output_expired_err() -> Failure {
        Failure::new(
            Code::OutputExpired,
            "Process output expired or executor restarted",
            "Use Wait({}) for lifecycle metadata. A previous process is never silently recreated.",
        )
    }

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
                    return Err(Self::output_expired_err());
                }
                return Err(e);
            }
        };
        let is_pty = lock_or_recover(&s.record).pty;
        let (cursor, since_screen) = if is_pty {
            (None, lock_or_recover(&s.last_wait_screen).clone())
        } else {
            (Some(*lock_or_recover(&s.last_wait_cursor)), None)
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
            let mut cur = lock_or_recover(&s.last_wait_cursor);
            if st.next_cursor > *cur {
                *cur = st.next_cursor;
            }
        }
        if let Some(ref sc) = receipt.screen {
            *lock_or_recover(&s.last_wait_screen) = Some(sc.version.clone());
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
        let tid = parse_proc_or_uuid(&a.id).ok_or_else(unavailable)?;
        let s = match self.get(owner, tid) {
            Ok(s) => s,
            Err(e) => {
                if self.get_tombstone(owner, tid).is_ok() {
                    return Err(Self::output_expired_err());
                }
                return Err(e);
            }
        };
        s.touch();
        let cursor_omitted = a.cursor.is_none();
        let cursor = a
            .cursor
            .unwrap_or_else(|| *lock_or_recover(&s.last_wait_cursor));
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(a.wait_ms.map(|n| n.get()).unwrap_or(0));
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        let mut exit_grace_deadline: Option<tokio::time::Instant> = None;
        loop {
            let notified = s.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = lock_or_recover(&s.record).clone();
            let now_inst = tokio::time::Instant::now();
            let allow_defer_utf8_tail = !r.output_closed
                && now_inst < drain_deadline.unwrap_or(deadline)
                && !ct.is_some_and(CancellationToken::is_cancelled);
            let (screen, stream, changed) = {
                let mut o = lock_or_recover(&s.output);
                let o = o.as_mut().ok_or_else(|| {
                    Failure::new(
                        Code::OutputExpired,
                        "Process output expired or executor restarted",
                        "Use Wait({}) for lifecycle metadata. A previous process is never silently recreated.",
                    )
                })?;
                // Default view: Screen for PTY processes, Stream for piped processes.
                let default_view = if r.pty { View::Screen } else { View::Stream };
                let view = a.view.as_ref().unwrap_or(&default_view);
                if a.expected_screen
                    .as_deref()
                    .is_some_and(|v| v != o.screen_version())
                {
                    return Err(Failure::conflict(
                        "Terminal screen changed during pagination; start again at row 0",
                    ));
                }
                let screen = if r.pty && matches!(view, View::Screen | View::Both) {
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
                let stream = if !r.pty || matches!(view, View::Stream | View::Both) {
                    Some(o.stream_encoded_with_tail(
                        cursor,
                        a.limit.map(|n| n.get() as usize).unwrap_or(12000),
                        a.encoding,
                        allow_defer_utf8_tail,
                    )?)
                } else {
                    None
                };
                let stream_progressed = stream.as_ref().is_some_and(|st| st.next_cursor > cursor);
                let changed = screen.is_some()
                    || ((!r.pty || !matches!(view, View::Screen))
                        && if allow_defer_utf8_tail {
                            stream_progressed
                        } else {
                            o.end() > cursor
                        });
                (screen, stream, changed)
            };
            // Case 1: Process already exited while pipe/PTY reader threads are still flushing
            // buffered bytes -> allow up to 500ms drain grace before returning empty output.
            // Case 2: Pipe/PTY output hit EOF while child-waiter thread is still flipping
            // `r.state` from active -> Exited -> allow up to 150ms grace (bounded by caller's
            // `wait_ms` deadline) so a single `proc_read` observes `exited` + `exit_code`.
            let waiting_for_exit_state =
                r.output_closed && r.state.active() && !changed && deadline > now_inst;
            let effective_deadline = if !r.state.active() && !r.output_closed && !changed {
                *drain_deadline
                    .get_or_insert_with(|| deadline.max(now_inst + Duration::from_millis(500)))
            } else if waiting_for_exit_state {
                *exit_grace_deadline
                    .get_or_insert_with(|| deadline.min(now_inst + Duration::from_millis(150)))
            } else {
                deadline
            };
            let done_output = r.output_closed && !waiting_for_exit_state;
            if changed
                || done_output
                || now_inst >= effective_deadline
                || ct.is_some_and(CancellationToken::is_cancelled)
            {
                if cursor_omitted && let Some(ref st) = stream {
                    let mut cur = lock_or_recover(&s.last_wait_cursor);
                    if st.next_cursor > *cur {
                        *cur = st.next_cursor;
                    }
                }
                return Ok(ReadReceipt {
                    id: r.proc_id(),
                    pty: r.pty,
                    state: r.state,
                    exit_code: r.exit_code,
                    error: r.error.clone(),
                    screen,
                    stream,
                    terminal: r,
                });
            }
            if let Some(ct) = ct {
                tokio::select! {
                    _ = tokio::time::timeout_at(effective_deadline, notified) => {}
                    _ = ct.cancelled() => {
                        if cursor_omitted
                            && let Some(ref st) = stream
                        {
                            let mut cur = lock_or_recover(&s.last_wait_cursor);
                            if st.next_cursor > *cur {
                                *cur = st.next_cursor;
                            }
                        }
                        return Ok(ReadReceipt {
                            id: r.proc_id(),
                            pty: r.pty,
                            state: r.state,
                            exit_code: r.exit_code,
                            error: r.error.clone(),
                            screen,
                            stream,
                            terminal: r,
                        });
                    }
                }
            } else {
                let _ = tokio::time::timeout_at(effective_deadline, notified).await;
            }
        }
    }

    pub async fn send(&self, owner: &str, a: ProcSendArgs) -> Result<SendReceipt> {
        self.send_cancellable(owner, a, None).await
    }

    pub async fn send_cancellable(
        &self,
        owner: &str,
        a: ProcSendArgs,
        ct: Option<&CancellationToken>,
    ) -> Result<SendReceipt> {
        let tid = parse_proc_or_uuid(&a.id).ok_or_else(unavailable)?;
        let s = match self.get(owner, tid) {
            Ok(s) => s,
            Err(e) => {
                if self.get_tombstone(owner, tid).is_ok() {
                    return Err(Self::output_expired_err());
                }
                return Err(e);
            }
        };
        if !a.has_input() && a.resize.is_none() {
            return Err(Failure::invalid(
                "Provide `text`, `key`, `eof: true`, or `resize`",
            ));
        }

        // Capture cursor/screen before sending so one-shot `wait_ms` returns only new output.
        let (pre_cursor, pre_screen, is_pty) = {
            let pty = lock_or_recover(&s.record).pty;
            let mut o = lock_or_recover(&s.output);
            let cur = o.as_ref().map(|out| out.end()).unwrap_or(0);
            let scr = o.as_mut().map(|out| out.screen_version().to_owned());
            (cur, scr, pty)
        };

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
        let mut conpty_newline_rewritten = false;
        let normalized = if a.has_input() {
            Some(a.normalize_input()?)
        } else {
            None
        };

        let mut resized = false;
        if let Some(ref spec) = a.resize {
            let rows = spec.rows.get() as u16;
            let cols = spec.cols.get() as u16;
            {
                let controls = lock_or_recover(&s.controls);
                let c = controls.as_ref().ok_or_else(|| {
                    Failure::new(
                        Code::InvalidState,
                        "Process is closed",
                        "Open a new process when appropriate.",
                    )
                })?;
                c.resize(rows, cols)?;
            }
            if let Some(o) = lock_or_recover(&s.output).as_mut() {
                o.resize(rows, cols);
            }
            s.update(|r| {
                r.rows = rows;
                r.cols = cols;
                r.last_client_ms = now();
            });
            resized = true;
        }

        let mut delivery = None;
        let mut send_error = None;
        let mut eof_sent = false;
        if let Some(normalized) = normalized {
            let explicit_id = a.input_id;
            let fingerprint = hash(&serde_json::to_vec(&normalized).map_err(|e| {
                Failure::new(
                    Code::Internal,
                    e.to_string(),
                    "Retry proc_send with valid input arguments.",
                )
            })?);
            let existing = if let Some(explicit) = explicit_id {
                lookup_input(&lock_or_recover(&s.inputs), explicit, &fingerprint)?
            } else {
                None
            };
            let sent = if let Some(sent) = existing {
                sent
            } else {
                // Compute fingerprint from the raw (pre-stateful-rewrite) normalized input above,
                // then serialize read/rewrite/encode/enqueue/update under `last_conpty_ended_cr`
                // so retries with the same `input_id` stay idempotent and concurrent sends never
                // race and swallow a carriage return.
                let mut prev_cr_guard = lock_or_recover(&s.last_conpty_ended_cr);
                if let Some(explicit) = explicit_id
                    && let Some(sent) =
                        lookup_input(&lock_or_recover(&s.inputs), explicit, &fingerprint)?
                {
                    sent
                } else {
                    let mut effective = normalized.clone();
                    let next_cr = if let Some(ref text) = effective.text {
                        let (rewritten, cr_tail) = normalize_windows_conpty_text_stateful(
                            cfg!(windows),
                            is_pty,
                            effective.paste,
                            text,
                            *prev_cr_guard,
                        );
                        if let Some(rewritten) = rewritten {
                            effective.text = Some(rewritten);
                            conpty_newline_rewritten = true;
                        }
                        if effective.key.is_some() {
                            false
                        } else {
                            cr_tail
                        }
                    } else {
                        false
                    };
                    let bytes = encode(&effective, &s)?;
                    let queued_sent = resolve_or_enqueue_input(
                        &s,
                        explicit_id,
                        fingerprint,
                        bytes,
                        effective.eof,
                    )?;
                    *prev_cr_guard = next_cr;
                    queued_sent
                }
            };
            s.touch();
            let notified = sent.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let queued = matches!(lock_or_recover(&sent.delivery).0, Delivery::Queued);
            if queued {
                let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
            }
            let (d, err) = lock_or_recover(&sent.delivery).clone();
            eof_sent = normalized.eof && matches!(d, Delivery::Written);
            delivery = Some(d);
            send_error = err;
        }

        let mut state = None;
        let mut exit_code = None;
        let mut screen = None;
        let mut stream = None;
        if let Some(wait) = a.wait_ms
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
            };
            match self.read_cancellable(owner, read_args, ct).await {
                Ok(rr) => {
                    if let Some(ref sc) = rr.screen {
                        *lock_or_recover(&s.last_wait_screen) = Some(sc.version.clone());
                    }
                    if let Some(ref st) = rr.stream {
                        let mut cur = lock_or_recover(&s.last_wait_cursor);
                        if st.next_cursor > *cur {
                            *cur = st.next_cursor;
                        }
                    } else if let Some(end) = lock_or_recover(&s.output).as_ref().map(|o| o.end()) {
                        let mut cur = lock_or_recover(&s.last_wait_cursor);
                        if end > *cur {
                            *cur = end;
                        }
                    }
                    state = Some(rr.state);
                    exit_code = rr.exit_code;
                    screen = rr.screen;
                    stream = rr.stream;
                }
                Err(err) if send_error.is_none() => {
                    send_error = Some(err);
                }
                Err(_) => {}
            }
        }

        let proc_id = lock_or_recover(&s.record).proc_id();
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
            conpty_newline_rewritten,
        })
    }

    pub fn close(&self, owner: &str, id: Uuid) -> Result<Record> {
        let s = match self.get(owner, id) {
            Ok(s) => s,
            Err(e) => {
                if let Ok(t) = self.get_tombstone(owner, id) {
                    return Ok(t.record);
                }
                return Err(e);
            }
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
            let mut r = lock_or_recover(&s.record).clone();
            if r.state == State::Running && now_ms.saturating_sub(r.last_client_ms) > idle_ms {
                s.close(State::IdleExpired);
                r = lock_or_recover(&s.record).clone();
            }
            if !r.state.active() && r.output_closed && !r.output_expired {
                if retained >= self.limits.retained
                    || r.ended_ms
                        .is_some_and(|end| now_ms.saturating_sub(end) > retention_ms)
                {
                    lock_or_recover(&s.output).take();
                    lock_or_recover(&s.inputs).clear();
                    s.update(|rec| rec.output_expired = true);
                    r.output_expired = true;
                } else {
                    retained += 1;
                }
            }
            if !r.state.active() && r.output_closed && r.output_expired {
                if r.caller_id {
                    let tombstone = ExpiredTerminalTombstone::from_record(r.clone());
                    demote.push((r.terminal_id, s, tombstone));
                    total_sessions = total_sessions.saturating_sub(1);
                } else if kept_ephemeral.len() >= MAX_EXPIRED_EPHEMERAL {
                    reclaim.push((r.terminal_id, s));
                    total_sessions = total_sessions.saturating_sub(1);
                } else {
                    kept_ephemeral.push((r.terminal_id, s));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn explicit_cursor_replay_does_not_advance_default_cursor() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let id = Uuid::new_v4();
        let ts = now();
        let record = Record {
            terminal_id: id,
            pty: false,
            owner: "alice".into(),
            cwd: d.path().to_path_buf(),
            program: "echo".into(),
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
            fingerprint: "fp-cur".into(),
            close_reason: None,
            caller_id: false,
            screen: None,
            stream: None,
        };
        let s = Session::new(mgr.root.clone(), record, Some(Output::new(24, 80, 4096)));
        lock_or_recover(&s.output)
            .as_mut()
            .unwrap()
            .push(b"0123456789abcdef");
        *lock_or_recover(&s.last_wait_cursor) = 4;
        lock_or_recover(&mgr.sessions).insert(id, s.clone());

        // Explicit cursor: 0 reads full 16 bytes but must NOT advance default cursor past 4.
        let replay = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: crate::types::format_proc_id(id),
                    cursor: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            replay.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("0123456789abcdef")
        );
        assert_eq!(*lock_or_recover(&s.last_wait_cursor), 4);

        // Subsequent omitted-cursor read resumes at byte 4 and advances to 16.
        let inc = mgr
            .read(
                "alice",
                ProcReadArgs {
                    id: crate::types::format_proc_id(id),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            inc.stream.as_ref().and_then(|st| st.text.as_deref()),
            Some("456789abcdef")
        );
        assert_eq!(*lock_or_recover(&s.last_wait_cursor), 16);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn pty_escaped_grandchild_converges_output_closed() {
        let d = tempfile::tempdir().unwrap();
        let mgr = Terminals::open(d.path()).unwrap();
        let open_args: ProcOpenArgs = serde_json::from_value(serde_json::json!({
            "command": "setsid sh -c 'sleep 30' </dev/null & echo hi-pty-escaped",
            "pty": true
        }))
        .unwrap();
        let start = std::time::Instant::now();
        let mut rec = mgr.create("alice", d.path(), open_args).unwrap();
        let pid = rec.proc_id();
        while rec.state.active() || !rec.output_closed {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "PTY escaped grandchild did not converge in time: state={:?}, output_closed={}",
                rec.state,
                rec.output_closed
            );
            let read = mgr
                .read(
                    "alice",
                    serde_json::from_value(serde_json::json!({
                        "id": pid,
                        "view": "stream",
                        "wait_ms": 1500
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            rec = read.terminal;
            if rec.state.active() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert_eq!(rec.state, State::Exited);
        assert!(rec.output_closed);
    }
}
