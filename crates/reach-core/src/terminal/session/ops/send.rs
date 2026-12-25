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
        validate_wait_for(a.wait_for.as_deref())?;
        if a.wait_for.is_some() && a.wait_ms.is_none_or(|n| n.get() == 0) {
            return Err(Failure::invalid("`wait_for` requires `wait_ms` > 0"));
        }
        let s = self.get_live_or_expired(owner, &a.id)?;
        if !a.has_input() && a.resize.is_none() {
            return Err(Failure::invalid(
                "Provide `text`, `key`, `eof: true`, `close: true`, or `resize`",
            ));
        }

        // Capture cursor/screen before sending so one-shot `wait_ms` returns only new output.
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
                enqueue_and_await_input(&s, a.input_id, normalized, is_pty).await?
            } else {
                (None, None, false, false)
            };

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
            match self.read_cancellable(owner, read_args, ct).await {
                Ok(rr) => {
                    advance_wait_progress(
                        &s,
                        rr.end_cursor,
                        rr.screen.as_ref(),
                        rr.stream.as_ref(),
                        true,
                    );
                    state = Some(rr.state);
                    exit_code = rr.exit_code;
                    screen = rr.screen;
                    stream = rr.stream;
                }
                Err(err) => {
                    send_error = Some(err);
                }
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
        let tid = parse_proc_or_uuid(&a.id).ok_or_else(unavailable)?;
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
            conpty_newline_rewritten: false,
        })
    }
}

fn capture_pre_send_state(s: &Session) -> (u64, Option<String>, bool) {
    let pty = lock_or_recover(&s.record).pty;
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
) -> Result<(Option<Delivery>, Option<Failure>, bool, bool)> {
    let mut conpty_newline_rewritten = false;
    let fingerprint = hash(&serde_json::to_vec(normalized).map_err(|e| {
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
            && let Some(sent) = lookup_input(&lock_or_recover(&s.inputs), explicit, &fingerprint)?
        {
            sent
        } else {
            let mut effective = normalized.clone();
            let next_cr = if let Some(ref text) = effective.text {
                let (rewritten, cr_tail, newline_rewritten) =
                    crate::terminal::protocol::normalize_windows_conpty_text_detailed(
                        cfg!(windows),
                        is_pty,
                        effective.paste,
                        text,
                        *prev_cr_guard,
                    );
                if let Some(rewritten) = rewritten {
                    effective.text = Some(rewritten);
                    conpty_newline_rewritten = newline_rewritten;
                }
                if effective.key.is_some() {
                    false
                } else {
                    cr_tail
                }
            } else {
                false
            };
            let bytes = encode(&effective, s)?;
            let queued_sent =
                resolve_or_enqueue_input(s, explicit_id, fingerprint, bytes, effective.eof)?;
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
    let eof_sent = normalized.eof && matches!(d, Delivery::Written);
    Ok((Some(d), err, eof_sent, conpty_newline_rewritten))
}
