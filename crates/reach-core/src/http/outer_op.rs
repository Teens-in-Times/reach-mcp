use super::deadline::HostDeadlinePolicy;
use super::overrides::{attach_signature, reject_duplicate_aliases};
use crate::{auth::Principal, catalog, engine::Hand, operation::CancelArgs};
use rmcp::model::{ContentBlock, ResourceContents};
use serde_json::Value;
use std::{sync::Arc, time::Instant};
use tokio_util::sync::CancellationToken;

pub(super) enum OuterOp {
    Exec {
        read_only: bool,
        args: crate::code_mode::ExecArgs,
    },
    WaitList {
        include_closed: bool,
    },
    WaitCell {
        id: String,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
    },
    WaitProc {
        id: String,
        wait_ms: Option<u64>,
        max_output_tokens: Option<usize>,
        wait_for: Option<String>,
    },
    CancelCell(String),
    CancelProc(String),
}

pub(super) fn render_cell_outcome(
    cell: crate::code_mode::CellOutput,
    telemetry: &crate::audit::Telemetry,
) -> (String, bool, Vec<ContentBlock>) {
    let (text, _) = cell.render();
    let mut media = Vec::new();
    for item in &cell.items {
        match item {
            crate::code_mode::OutputItem::Image {
                data, mime_type, ..
            } => {
                media.push(ContentBlock::image(data.clone(), mime_type.clone()));
            }
            crate::code_mode::OutputItem::Audio {
                data, mime_type, ..
            } => {
                telemetry.record_media_audio_emit();
                media.push(ContentBlock::audio(data.clone(), mime_type.clone()));
            }
            crate::code_mode::OutputItem::ResourceBlob {
                uri,
                data,
                mime_type,
                ..
            } => {
                media.push(ContentBlock::resource(
                    ResourceContents::BlobResourceContents {
                        uri: uri.clone(),
                        mime_type: Some(mime_type.clone()),
                        blob: data.clone(),
                        meta: None,
                    },
                ));
            }
            crate::code_mode::OutputItem::Text { .. } => {}
        }
    }
    (text, cell.is_error(), media)
}

pub(super) fn render_reply_outcome(
    reply: crate::results::Reply,
    telemetry: &crate::audit::Telemetry,
) -> (String, bool, Vec<ContentBlock>) {
    let mut media: Vec<ContentBlock> = reply
        .images()
        .into_iter()
        .map(|i| ContentBlock::image(i.data.clone(), i.mime_type.clone()))
        .collect();
    if let Some(a) = reply.audio() {
        telemetry.record_media_audio_emit();
        media.push(ContentBlock::audio(a.data.clone(), a.mime_type.clone()));
    }
    if let Some(b) = reply.blob() {
        media.push(ContentBlock::resource(
            ResourceContents::BlobResourceContents {
                uri: b.uri.clone(),
                mime_type: Some(b.mime_type.clone()),
                blob: b.data.clone(),
                meta: None,
            },
        ));
    }
    (
        crate::format::reply(&reply),
        reply.execution_failed(),
        media,
    )
}

impl Hand {
    pub(super) fn decode_outer_op(
        &self,
        p: &Principal,
        surface: crate::types::ToolSurface,
        name: &str,
        arguments: Value,
    ) -> crate::error::Result<OuterOp> {
        let decode_outer = |err: serde_json::Error| {
            attach_signature(crate::error::Failure::invalid(err.to_string()), name)
        };
        let invalid_id = |id: &str| {
            attach_signature(
                crate::error::Failure::invalid(format!(
                    "Invalid id `{id}`; expected `c_<hex>` (cell) or `p_<hex>` (proc)"
                )),
                name,
            )
        };
        match name {
            "Explore" | "Exec" => {
                reject_duplicate_aliases(
                    &arguments,
                    &[
                        ("yield_ms", "yield_time_ms"),
                        ("yield_ms", "timeout_ms"),
                        ("yield_time_ms", "timeout_ms"),
                    ],
                    name,
                )?;
                let args: crate::code_mode::ExecArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                let read_only = if name == "Explore" {
                    true
                } else if surface == crate::types::ToolSurface::Unified {
                    !catalog::has_mutating_scope(p)
                } else {
                    false
                };
                Ok(OuterOp::Exec { read_only, args })
            }
            "Wait" => {
                reject_duplicate_aliases(
                    &arguments,
                    &[("id", "cell_id"), ("wait_ms", "yield_time_ms")],
                    name,
                )?;
                let args: crate::code_mode::WaitArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                let target = args.id.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let bad_wf = || {
                    attach_signature(
                        crate::error::Failure::invalid(
                            "`wait_for` is only supported for `p_*` processes",
                        ),
                        name,
                    )
                };
                match target {
                    None if args.wait_for.is_some() => Err(bad_wf()),
                    None => Ok(OuterOp::WaitList {
                        include_closed: args.include_closed,
                    }),
                    Some(id) if crate::types::is_cell_id(id) && args.wait_for.is_some() => {
                        Err(bad_wf())
                    }
                    Some(id) if crate::types::is_cell_id(id) => Ok(OuterOp::WaitCell {
                        id: id.to_owned(),
                        wait_ms: args.wait_ms,
                        max_output_tokens: args.max_output_tokens,
                    }),
                    Some(id) if crate::types::is_proc_id_like(id) => Ok(OuterOp::WaitProc {
                        id: id.to_owned(),
                        wait_ms: args.wait_ms,
                        max_output_tokens: args.max_output_tokens,
                        wait_for: args.wait_for,
                    }),
                    Some(id) => Err(invalid_id(id)),
                }
            }
            "Cancel" => {
                let args: CancelArgs = serde_json::from_value(arguments).map_err(decode_outer)?;
                let id = args.id.trim();
                if crate::types::is_cell_id(id) {
                    Ok(OuterOp::CancelCell(id.to_owned()))
                } else if crate::types::is_proc_id_like(id) {
                    Ok(OuterOp::CancelProc(id.to_owned()))
                } else {
                    Err(invalid_id(id))
                }
            }
            _ => Err(crate::error::Failure::invalid("Unknown tool")),
        }
    }

    pub(super) async fn dispatch_outer_op(
        &self,
        p: &Principal,
        outer_op: OuterOp,
        keepalive_safe: bool,
        request_ct: &CancellationToken,
        host_deadline: Option<HostDeadlinePolicy>,
        call_started: Instant,
    ) -> crate::error::Result<(String, bool, Vec<ContentBlock>)> {
        let host_max_wait_ms =
            host_deadline.map(|d| d.effective_max_wait_ms(call_started.elapsed()));
        match outer_op {
            OuterOp::Exec { read_only, args } => {
                let effective_ro = read_only || p.is_read_only();
                let sync_grace_possible = keepalive_safe && args.yield_ms.is_none();
                let requested_yield_ms = args
                    .yield_ms
                    .unwrap_or(crate::code_mode::DEFAULT_YIELD_TIME_MS);
                let max_effective_wait_ms = if sync_grace_possible {
                    requested_yield_ms.saturating_add(15_000)
                } else {
                    requested_yield_ms
                };
                tokio::select! {
                    res = self.code_mode.execute_with_grace_and_deadline(Arc::new(self.clone()), p.clone(), effective_ro, args, keepalive_safe, host_max_wait_ms) => {
                        res.map(|c| {
                            let hit_host_deadline = matches!(
                                (host_deadline, host_max_wait_ms),
                                (Some(_), Some(cap))
                                    if c.status == crate::code_mode::CellStatus::Yielded
                                        && max_effective_wait_ms >= cap
                                        && c.wall_time_ms.saturating_add(25) >= cap
                            );
                            let cell_id = c.cell_id.clone();
                            let (mut text, is_err, media) = render_cell_outcome(c, self.audit.telemetry());
                            if hit_host_deadline && let Some(policy) = host_deadline {
                                text.push('\n');
                                text.push_str(&policy.format_not_finished_notice(&cell_id));
                            }
                            (text, is_err, media)
                        })
                    }
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Use Wait({ id }) if the started cell is still running.",
                    )),
                }
            }
            OuterOp::WaitList { include_closed } => {
                let cells = self.code_mode.list_cells(&p.credential_id, include_closed);
                let procs = if p.allows("ProcRead") {
                    let terms = self.terminals.clone();
                    let owner = p.id.clone();
                    tokio::task::spawn_blocking(move || terms.list_filtered(&owner, include_closed))
                        .await
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                Ok((crate::format::wait_list(&cells, &procs), false, Vec::new()))
            }
            OuterOp::WaitCell {
                id,
                wait_ms,
                max_output_tokens,
            } => {
                let requested_wait_ms = wait_ms.unwrap_or(crate::code_mode::DEFAULT_YIELD_TIME_MS);
                tokio::select! {
                    res = self.code_mode.wait_cell_with_deadline(p, &id, wait_ms, max_output_tokens, host_max_wait_ms) => {
                        res.map(|c| {
                            let hit_host_deadline = matches!(
                                (host_deadline, host_max_wait_ms),
                                (Some(_), Some(cap))
                                    if c.status == crate::code_mode::CellStatus::Yielded
                                        && requested_wait_ms >= cap
                                        && c.wall_time_ms.saturating_add(25) >= cap
                            );
                            let cell_id = c.cell_id.clone();
                            let (mut text, is_err, media) = render_cell_outcome(c, self.audit.telemetry());
                            if hit_host_deadline && let Some(policy) = host_deadline {
                                text.push('\n');
                                text.push_str(&policy.format_not_finished_notice(&cell_id));
                            }
                            (text, is_err, media)
                        })
                    }
                    _ = request_ct.cancelled() => Err(crate::error::Failure::new(
                        crate::error::Code::Interrupted,
                        "Request cancelled by client",
                        "Retry Wait if you still need the cell output.",
                    )),
                }
            }
            OuterOp::WaitProc {
                id,
                wait_ms,
                max_output_tokens,
                wait_for,
            } => {
                if !p.allows("ProcRead") {
                    Err(crate::error::Failure::new(
                        crate::error::Code::PermissionDenied,
                        "Operation `ProcRead` is not permitted",
                        "Inspect your token scopes.",
                    ))
                } else {
                    let effective_wait_ms = match (wait_ms, host_max_wait_ms) {
                        (Some(w), Some(cap)) => {
                            let clamped = w.min(cap);
                            // Prevent `terminal/session/ops/read.rs` from bumping sub-250ms waits to 250ms.
                            if clamped > 0 && clamped < 250 && cap < 250 {
                                Some(0)
                            } else {
                                Some(clamped)
                            }
                        }
                        (w, _) => w,
                    };
                    let max_stream_bytes = max_output_tokens.map(|toks| {
                        let clamped = toks.clamp(
                            crate::types::MIN_MAX_OUTPUT_TOKENS,
                            crate::types::MAX_MAX_OUTPUT_TOKENS,
                        );
                        clamped.saturating_mul(4).saturating_sub(256).max(64)
                    });
                    let proc_wait_started = Instant::now();
                    self.terminals
                        .wait_proc_cancellable_with_match(
                            &p.id,
                            &id,
                            effective_wait_ms,
                            max_stream_bytes,
                            wait_for,
                            Some(request_ct),
                        )
                        .await
                        .map(|r| {
                            let waited_ms = proc_wait_started.elapsed().as_millis() as u64;
                            let is_pty = r.terminal.pty;
                            let still_active = r.terminal.state.active();
                            let proc_id = r.terminal.proc_id();
                            let (mut text, is_error, images) = render_reply_outcome(
                                crate::results::Reply::ProcRead(Box::new(r)),
                                self.audit.telemetry(),
                            );
                            if let Some(toks) = max_output_tokens {
                                let clamped = toks.clamp(
                                    crate::types::MIN_MAX_OUTPUT_TOKENS,
                                    crate::types::MAX_MAX_OUTPUT_TOKENS,
                                );
                                let max_bytes = clamped.saturating_mul(4);
                                if text.len() > max_bytes {
                                    let mut end = max_bytes;
                                    while end > 0 && !text.is_char_boundary(end) {
                                        end -= 1;
                                    }
                                    text.truncate(end);
                                    if is_pty {
                                        text.push_str(
                                            "\n[truncated to max_output_tokens; use proc_read({ id, start_row }) for full screen]",
                                        );
                                    } else {
                                        text.push_str("\n[truncated to max_output_tokens]");
                                    }
                                }
                            }
                            if let Some(policy) = host_deadline
                                && let Some(cap) = host_max_wait_ms
                                && wait_ms.is_some_and(|w| w >= cap)
                                && still_active
                                && waited_ms.saturating_add(25) >= cap
                            {
                                text.push('\n');
                                text.push_str(&policy.format_proc_not_finished_notice(&proc_id));
                            }
                            (text, is_error, images)
                        })
                }
            }
            OuterOp::CancelCell(cell_id) => self
                .code_mode
                .cancel_cell(p, &cell_id)
                .await
                .map(|c| render_cell_outcome(c, self.audit.telemetry())),
            OuterOp::CancelProc(raw_id) => {
                if !p.allows("ProcSend") {
                    Err(crate::error::Failure::new(
                        crate::error::Code::PermissionDenied,
                        "Closing a persistent process requires `exec` or `terminal` scope",
                        "Inspect your token scopes.",
                    ))
                } else {
                    match self.terminals.resolve_owned(&p.id, &raw_id) {
                        Err(e) => Err(e),
                        Ok(uuid) => {
                            let scope_err =
                                if let Some(is_pty) = self.terminals.is_pty_owned(&p.id, uuid) {
                                    let has_star = p.scopes.iter().any(|s| s == "*");
                                    let req = if is_pty { "terminal" } else { "exec" };
                                    if !has_star && !p.scopes.iter().any(|s| s == req) {
                                        Some(if is_pty {
                                            "Closing a PTY process requires `terminal` scope"
                                        } else {
                                            "Closing a piped process requires `exec` scope"
                                        })
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                            if let Some(msg) = scope_err {
                                Err(crate::error::Failure::new(
                                    crate::error::Code::PermissionDenied,
                                    msg,
                                    "Inspect your token scopes.",
                                ))
                            } else {
                                let terms = self.terminals.clone();
                                let owner = p.id.clone();
                                tokio::task::spawn_blocking(move || terms.close(&owner, uuid))
                                    .await
                                    .map_err(|e| {
                                        crate::error::Failure::new(
                                            crate::error::Code::Internal,
                                            e.to_string(),
                                            "Retry Cancel.",
                                        )
                                    })?
                                    .map(|rec| {
                                        render_reply_outcome(
                                            crate::results::Reply::ProcOpen(rec),
                                            self.audit.telemetry(),
                                        )
                                    })
                            }
                        }
                    }
                }
            }
        }
    }
}
