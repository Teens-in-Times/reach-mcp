// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::*;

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
                screen: false,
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
    let scr = o.as_mut().map(|out| out.screen_version().to_owned());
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
        if let Some(o) = lock_or_recover(&s_clone.output).as_mut() {
            o.resize(rows, cols);
            s_clone.sync_input_modes(o);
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
