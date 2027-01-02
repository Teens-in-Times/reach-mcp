use super::deadline::HostDeadlinePolicy;
use super::overrides::{attach_signature_for_dialect, reject_duplicate_aliases_for_dialect};
use super::progress::ProgressStageSlot;
use crate::{
    auth::Principal,
    catalog,
    engine::Hand,
    operation::{
        CancelArgs,
        dialect::{DialectKind, OuterToolKind},
    },
};
use rmcp::model::{ContentBlock, ResourceContents};
use serde_json::Value;
use std::{sync::Arc, time::Instant};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Default)]
pub(super) struct OuterV2Capture {
    pub(super) max_tok_eff: Option<u64>,
    pub(super) cell_delta: crate::code_mode::telemetry::CellV2TelemetryDelta,
    pub(super) cell_error: Option<String>,
}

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

pub(super) fn render_cell_outcome_for_dialect(
    cell: crate::code_mode::CellOutput,
    telemetry: &crate::audit::Telemetry,
    dialect: DialectKind,
) -> (String, bool, Vec<ContentBlock>) {
    let (text, _) = cell.render_for_dialect(dialect);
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

fn resolve_wait_max_tokens(p: &Principal, server_default: usize, explicit: Option<usize>) -> usize {
    let effective_default = p.effective_max_output_tokens(server_default);
    p.cap_explicit_max_output_tokens_with_default(explicit, server_default)
        .unwrap_or(effective_default)
        .clamp(
            crate::types::MIN_MAX_OUTPUT_TOKENS,
            crate::types::MAX_MAX_OUTPUT_TOKENS,
        )
}

/// Bound outer `Wait` / deadline-notice text to both the raw token-byte budget (`max_tokens * 4`)
/// and, when in the conservative Antigravity tier (`<= 8,800 B`), the JSON-escaped wire cap
/// (`<= 9,200 B`). Preserves both header and latest tail progress for non-PTY streams while
/// guaranteeing any trailing host-deadline notice fits intact inside the budget.
fn bound_wait_text(
    text: String,
    max_tokens: usize,
    is_pty: bool,
    trailing_notice: Option<&str>,
) -> String {
    use crate::code_mode::output::{
        json_escaped_len, trim_utf8_fence_safe_to_dual_budget, truncate_head_tail,
        wire_cap_for_raw_budget,
    };

    let raw_max_bytes = max_tokens.saturating_mul(crate::code_mode::BYTES_PER_TOKEN);
    let wire_cap = wire_cap_for_raw_budget(raw_max_bytes);
    let notice_suffix = trailing_notice
        .filter(|n| !n.is_empty())
        .map(|n| format!("\n{n}"))
        .unwrap_or_default();
    let notice_raw = notice_suffix.len();
    let notice_wire = json_escaped_len(&notice_suffix);

    let body_raw_budget = raw_max_bytes.saturating_sub(notice_raw);
    let body_wire_budget = wire_cap.map(|w| w.saturating_sub(notice_wire));

    let fits_raw = text.len() <= body_raw_budget;
    let fits_wire = body_wire_budget.is_none_or(|w| json_escaped_len(&text) <= w);
    if fits_raw && fits_wire {
        if notice_suffix.is_empty() {
            return text;
        }
        let mut out = String::with_capacity(text.len() + notice_suffix.len());
        out.push_str(&text);
        out.push_str(&notice_suffix);
        return out;
    }

    let trimmed = if is_pty {
        const PTY_SUFFIX: &str =
            "\n[truncated to max_output_tokens; use proc_read({ id, start_row }) for full screen]";
        let suffix_raw = PTY_SUFFIX.len();
        let suffix_wire = json_escaped_len(PTY_SUFFIX);
        let can_fit_suffix =
            body_raw_budget > suffix_raw && body_wire_budget.is_none_or(|w| w > suffix_wire);
        if can_fit_suffix {
            let avail_raw = body_raw_budget.saturating_sub(suffix_raw);
            let avail_wire = body_wire_budget
                .map(|w| w.saturating_sub(suffix_wire))
                .unwrap_or(usize::MAX);
            let mut body = trim_utf8_fence_safe_to_dual_budget(&text, avail_raw, avail_wire);
            body.push_str(PTY_SUFFIX);
            body
        } else {
            trim_utf8_fence_safe_to_dual_budget(
                &text,
                body_raw_budget,
                body_wire_budget.unwrap_or(usize::MAX),
            )
        }
    } else {
        // Non-PTY stream / listing: prefer Head+Tail so the `[p_*]` header AND newest tail
        // lines survive truncation, converging cleanly under the JSON-escaped wire cap.
        let mut target = body_raw_budget;
        let mut cand = truncate_head_tail(&text, target, None);
        if let Some(wire_limit) = body_wire_budget {
            for _ in 0..4 {
                let wire_len = json_escaped_len(&cand);
                if cand.len() <= body_raw_budget && wire_len <= wire_limit {
                    break;
                }
                if wire_len == 0 || target <= 128 {
                    break;
                }
                let scaled = target
                    .saturating_mul(wire_limit)
                    .checked_div(wire_len)
                    .unwrap_or(0)
                    .saturating_sub(64);
                let next_target = scaled.min(target.saturating_sub(64));
                if next_target == 0 {
                    break;
                }
                target = next_target;
                cand = truncate_head_tail(&text, target, None);
            }
            if cand.len() > body_raw_budget || json_escaped_len(&cand) > wire_limit {
                cand = trim_utf8_fence_safe_to_dual_budget(&cand, body_raw_budget, wire_limit);
            }
        } else if cand.len() > body_raw_budget {
            cand = trim_utf8_fence_safe_to_dual_budget(&cand, body_raw_budget, usize::MAX);
        }
        cand
    };

    if notice_suffix.is_empty() {
        trimmed
    } else {
        let mut out = String::with_capacity(trimmed.len() + notice_suffix.len());
        out.push_str(&trimmed);
        out.push_str(&notice_suffix);
        out
    }
}

fn append_deadline_notice_bounded(text: String, max_tokens: usize, notice: &str) -> String {
    bound_wait_text(text, max_tokens, false, Some(notice))
}

fn normalize_outer_timeout_s(
    arguments: &mut Value,
    ms_key: &'static str,
    tool_name: &str,
    dialect: DialectKind,
) -> crate::error::Result<()> {
    let Some(map) = arguments.as_object_mut() else {
        return Ok(());
    };
    let Some(raw) = map.remove("timeout_s") else {
        return Ok(());
    };
    if raw.is_null() {
        return Ok(());
    }
    let display_ms_key = OuterToolKind::from_name(tool_name)
        .map(|k| dialect.overlay().outer_param(k, ms_key))
        .unwrap_or(ms_key);
    let Some(secs) = raw.as_u64().filter(|&n| (1..=86_400).contains(&n)) else {
        return Err(attach_signature_for_dialect(
            crate::error::Failure::invalid(format!(
                "`timeout_s` must be an integer 1..=86400 seconds (pass milliseconds via `{display_ms_key}`)."
            )),
            tool_name,
            dialect,
        ));
    };
    let ms = secs
        .saturating_mul(1_000)
        .min(crate::code_mode::schema::MAX_YIELD_TIME_MS);
    map.insert(ms_key.to_string(), Value::from(ms));
    Ok(())
}

fn collect_present_outer_aliases<'a>(arguments: &Value, candidates: &[&'a str]) -> Vec<&'a str> {
    let Some(map) = arguments.as_object() else {
        return Vec::new();
    };
    candidates
        .iter()
        .copied()
        .filter(|k| map.get(*k).is_some_and(|v| !v.is_null()))
        .collect()
}

fn record_outer_param_keys(
    telemetry: &crate::audit::Telemetry,
    p: &Principal,
    tool_name: &str,
    used_aliases: &[&str],
) {
    let outer_kind = OuterToolKind::from_name(tool_name);
    let overlay = p.dialect.overlay();
    for &alias in used_aliases {
        if outer_kind.is_some_and(|k| overlay.is_active_outer_native(k, alias)) {
            telemetry.record_dialect_hits_for_agent(p.client_kind, 1);
        } else {
            telemetry.record_alias_rewrite_key(p.client_kind, tool_name, alias);
        }
    }
}

impl Hand {
    pub(super) fn decode_outer_op(
        &self,
        p: &Principal,
        surface: crate::types::ToolSurface,
        name: &str,
        mut arguments: Value,
    ) -> crate::error::Result<OuterOp> {
        let decode_outer = |err: serde_json::Error| {
            let msg = err.to_string();
            self.audit
                .telemetry()
                .record_unknown_field_from_error(p.client_kind, name, &msg);
            crate::normalize::enrich_outer_decode_failure_for_dialect(
                name,
                p.dialect,
                crate::error::Failure::invalid(msg),
            )
        };
        let invalid_id = |id: &str| {
            attach_signature_for_dialect(
                crate::error::Failure::invalid(format!(
                    "Invalid id `{id}`; expected `c_<hex>` (cell) or `p_<hex>` (proc)"
                )),
                name,
                p.dialect,
            )
        };
        match name {
            "Explore" | "Exec" => {
                reject_duplicate_aliases_for_dialect(
                    &mut arguments,
                    &[
                        ("cwd", "workdir"),
                        ("yield_ms", "yield_time_ms"),
                        ("yield_ms", "timeout_ms"),
                        ("yield_ms", "timeout_s"),
                        ("yield_time_ms", "timeout_ms"),
                        ("yield_time_ms", "timeout_s"),
                        ("timeout_ms", "timeout_s"),
                    ],
                    name,
                    p.dialect,
                )?;
                let used_aliases = collect_present_outer_aliases(
                    &arguments,
                    &["workdir", "yield_time_ms", "timeout_ms", "timeout_s"],
                );
                normalize_outer_timeout_s(&mut arguments, "yield_ms", name, p.dialect)?;
                let args: crate::code_mode::ExecArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                record_outer_param_keys(self.audit.telemetry(), p, name, &used_aliases);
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
                reject_duplicate_aliases_for_dialect(
                    &mut arguments,
                    &[
                        ("id", "cell_id"),
                        ("id", "proc_id"),
                        ("id", "session_id"),
                        ("cell_id", "proc_id"),
                        ("cell_id", "session_id"),
                        ("proc_id", "session_id"),
                        ("wait_ms", "yield_time_ms"),
                        ("wait_ms", "timeout_ms"),
                        ("wait_ms", "timeout_s"),
                        ("yield_time_ms", "timeout_ms"),
                        ("yield_time_ms", "timeout_s"),
                        ("timeout_ms", "timeout_s"),
                    ],
                    name,
                    p.dialect,
                )?;
                let used_aliases = collect_present_outer_aliases(
                    &arguments,
                    &[
                        "cell_id",
                        "proc_id",
                        "session_id",
                        "yield_time_ms",
                        "timeout_ms",
                        "timeout_s",
                    ],
                );
                normalize_outer_timeout_s(&mut arguments, "wait_ms", name, p.dialect)?;
                let args: crate::code_mode::WaitArgs =
                    serde_json::from_value(arguments).map_err(decode_outer)?;
                let target = args.id.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let bad_wf = || {
                    attach_signature_for_dialect(
                        crate::error::Failure::invalid(
                            "`wait_for` is only supported for `p_*` processes",
                        ),
                        name,
                        p.dialect,
                    )
                };
                let parsed = match target {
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
                }?;
                record_outer_param_keys(self.audit.telemetry(), p, name, &used_aliases);
                Ok(parsed)
            }
            "Cancel" => {
                reject_duplicate_aliases_for_dialect(
                    &mut arguments,
                    &[
                        ("id", "cell_id"),
                        ("id", "proc_id"),
                        ("id", "session_id"),
                        ("cell_id", "proc_id"),
                        ("cell_id", "session_id"),
                        ("proc_id", "session_id"),
                    ],
                    name,
                    p.dialect,
                )?;
                let used_aliases = collect_present_outer_aliases(
                    &arguments,
                    &["cell_id", "proc_id", "session_id"],
                );
                let args: CancelArgs = serde_json::from_value(arguments).map_err(decode_outer)?;
                let id = args.id.trim();
                let parsed = if crate::types::is_cell_id(id) {
                    OuterOp::CancelCell(id.to_owned())
                } else if crate::types::is_proc_id_like(id) {
                    OuterOp::CancelProc(id.to_owned())
                } else {
                    return Err(invalid_id(id));
                };
                record_outer_param_keys(self.audit.telemetry(), p, name, &used_aliases);
                Ok(parsed)
            }
            _ => Err(crate::error::Failure::invalid("Unknown tool")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_outer_op(
        &self,
        p: &Principal,
        outer_op: OuterOp,
        keepalive_safe: bool,
        request_ct: &CancellationToken,
        host_deadline: Option<HostDeadlinePolicy>,
        call_started: Instant,
        progress_slot: Option<&Arc<ProgressStageSlot>>,
    ) -> crate::error::Result<(String, bool, Vec<ContentBlock>, OuterV2Capture)> {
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
                let exec_effective_tokens = resolve_wait_max_tokens(
                    p,
                    self.config.advanced.default_max_output_tokens,
                    args.max_output_tokens,
                );
                let bind_cb = progress_slot.cloned().map(|slot| {
                    move |stage: Arc<crate::code_mode::CellStageTracker>| {
                        slot.bind_cell(stage);
                    }
                });
                let bind_ref = bind_cb
                    .as_ref()
                    .map(|f| f as &(dyn Fn(Arc<crate::code_mode::CellStageTracker>) + Send + Sync));
                tokio::select! {
                    res = self.code_mode.execute_with_grace_deadline_and_stage(
                        Arc::new(self.clone()),
                        p.clone(),
                        effective_ro,
                        args,
                        keepalive_safe,
                        host_max_wait_ms,
                        bind_ref,
                    ) => {
                        res.map(|c| {
                            let hit_host_deadline = matches!(
                                (host_deadline, host_max_wait_ms),
                                (Some(_), Some(cap))
                                    if c.status == crate::code_mode::CellStatus::Yielded
                                        && max_effective_wait_ms >= cap
                                        && c.wall_time_ms.saturating_add(25) >= cap
                            );
                            let cell_id = c.cell_id.clone();
                            let cell_error = c.error.clone();
                            let cell_delta = if c.status == crate::code_mode::CellStatus::Yielded {
                                crate::code_mode::telemetry::CellV2TelemetryDelta::default()
                            } else {
                                self.code_mode.take_v2_delta(&cell_id)
                            };
                            let (mut text, is_err, media) = render_cell_outcome_for_dialect(
                                c,
                                self.audit.telemetry(),
                                p.dialect,
                            );
                            if hit_host_deadline && let Some(policy) = host_deadline {
                                let notice =
                                    policy.format_not_finished_notice_for_dialect(&cell_id, p.dialect);
                                text = append_deadline_notice_bounded(text, exec_effective_tokens, &notice);
                            }
                            (
                                text,
                                is_err,
                                media,
                                OuterV2Capture {
                                    max_tok_eff: Some(exec_effective_tokens as u64),
                                    cell_delta,
                                    cell_error,
                                },
                            )
                        })
                    }
                    _ = request_ct.cancelled() => {
                        let wait_id = p
                            .dialect
                            .overlay()
                            .outer_param(OuterToolKind::Wait, "id");
                        Err(crate::error::Failure::new(
                            crate::error::Code::Interrupted,
                            "Request cancelled by client",
                            format!("Use Wait({{ {wait_id} }}) if the started cell is still running."),
                        ))
                    }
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
                let effective_tokens = resolve_wait_max_tokens(
                    p,
                    self.config.advanced.default_max_output_tokens,
                    None,
                );
                let rendered = bound_wait_text(
                    crate::format::wait_list(&cells, &procs),
                    effective_tokens,
                    false,
                    None,
                );
                Ok((
                    rendered,
                    false,
                    Vec::new(),
                    OuterV2Capture {
                        max_tok_eff: Some(effective_tokens as u64),
                        ..Default::default()
                    },
                ))
            }
            OuterOp::WaitCell {
                id,
                wait_ms,
                max_output_tokens,
            } => {
                let requested_wait_ms = wait_ms.unwrap_or(crate::code_mode::DEFAULT_YIELD_TIME_MS);
                let wait_effective_tokens = resolve_wait_max_tokens(
                    p,
                    self.config.advanced.default_max_output_tokens,
                    max_output_tokens,
                );
                let bind_cb = progress_slot.cloned().map(|slot| {
                    move |stage: Arc<crate::code_mode::CellStageTracker>| {
                        slot.bind_cell(stage);
                    }
                });
                let bind_ref = bind_cb
                    .as_ref()
                    .map(|f| f as &(dyn Fn(Arc<crate::code_mode::CellStageTracker>) + Send + Sync));
                tokio::select! {
                    res = self.code_mode.wait_cell_with_deadline_and_stage(
                        p,
                        &id,
                        wait_ms,
                        max_output_tokens,
                        host_max_wait_ms,
                        bind_ref,
                    ) => {
                        res.map(|c| {
                            let hit_host_deadline = matches!(
                                (host_deadline, host_max_wait_ms),
                                (Some(_), Some(cap))
                                    if c.status == crate::code_mode::CellStatus::Yielded
                                        && requested_wait_ms >= cap
                                        && c.wall_time_ms.saturating_add(25) >= cap
                            );
                            let cell_id = c.cell_id.clone();
                            let cell_error = c.error.clone();
                            let cell_delta = if c.status == crate::code_mode::CellStatus::Yielded {
                                crate::code_mode::telemetry::CellV2TelemetryDelta::default()
                            } else {
                                self.code_mode.take_v2_delta(&cell_id)
                            };
                            let (mut text, is_err, media) = render_cell_outcome_for_dialect(
                                c,
                                self.audit.telemetry(),
                                p.dialect,
                            );
                            if hit_host_deadline && let Some(policy) = host_deadline {
                                let notice =
                                    policy.format_not_finished_notice_for_dialect(&cell_id, p.dialect);
                                text = append_deadline_notice_bounded(text, wait_effective_tokens, &notice);
                            }
                            (
                                text,
                                is_err,
                                media,
                                OuterV2Capture {
                                    max_tok_eff: Some(wait_effective_tokens as u64),
                                    cell_delta,
                                    cell_error,
                                },
                            )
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
                    let effective_tokens = resolve_wait_max_tokens(
                        p,
                        self.config.advanced.default_max_output_tokens,
                        max_output_tokens,
                    );
                    let raw_budget_bytes =
                        effective_tokens.saturating_mul(crate::code_mode::BYTES_PER_TOKEN);
                    // Paginate non-PTY stream reads at the effective budget when an explicit cap
                    // or conservative host profile (e.g. Antigravity 2,200 tokens) applies, so
                    // Wait returns clean cursor-tracked chunks instead of overshooting 10 KiB.
                    let max_stream_bytes = (max_output_tokens.is_some()
                        || effective_tokens < crate::types::DEFAULT_MAX_OUTPUT_TOKENS)
                        .then(|| raw_budget_bytes.saturating_sub(512).max(64));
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
                            let (text, is_error, images) = render_reply_outcome(
                                crate::results::Reply::ProcRead(Box::new(r)),
                                self.audit.telemetry(),
                            );
                            let deadline_notice = if let Some(policy) = host_deadline
                                && let Some(cap) = host_max_wait_ms
                                && wait_ms.is_some_and(|w| w >= cap)
                                && still_active
                                && waited_ms.saturating_add(25) >= cap
                            {
                                Some(policy.format_proc_not_finished_notice_for_dialect(
                                    &proc_id, p.dialect,
                                ))
                            } else {
                                None
                            };
                            let text = bound_wait_text(
                                text,
                                effective_tokens,
                                is_pty,
                                deadline_notice.as_deref(),
                            );
                            (
                                text,
                                is_error,
                                images,
                                OuterV2Capture {
                                    max_tok_eff: Some(effective_tokens as u64),
                                    ..Default::default()
                                },
                            )
                        })
                }
            }
            OuterOp::CancelCell(cell_id) => {
                self.code_mode.cancel_cell(p, &cell_id).await.map(|c| {
                    let cell_error = c.error.clone();
                    let cell_delta = self.code_mode.take_v2_delta(&c.cell_id);
                    let (text, is_err, media) =
                        render_cell_outcome_for_dialect(c, self.audit.telemetry(), p.dialect);
                    (
                        text,
                        is_err,
                        media,
                        OuterV2Capture {
                            max_tok_eff: None,
                            cell_delta,
                            cell_error,
                        },
                    )
                })
            }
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
                                        let (t, is_err, m) = render_reply_outcome(
                                            crate::results::Reply::ProcOpen(rec),
                                            self.audit.telemetry(),
                                        );
                                        (t, is_err, m, OuterV2Capture::default())
                                    })
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_mode::output::{
        ANTIGRAVITY_CONSERVATIVE_RAW_BYTES, ANTIGRAVITY_MAX_WIRE_BYTES, json_escaped_len,
    };

    #[test]
    fn bound_wait_text_enforces_antigravity_raw_and_wire_caps_and_keeps_tail() {
        let mut raw = String::from("[p_10295c running cursor=0/25000]\n");
        for i in 1..=300 {
            raw.push_str(&format!(
                "05:{:02}.100 render | Saved: 'D:\\pv-studio\\axium_crisis\\output\\v3_work\\frame_{i:05}.png'\n",
                i % 60
            ));
        }
        let notice = r#"NOT FINISHED (paused before host 180s call deadline): process p_10295c is still running. Call Wait({ id: "p_10295c" })."#;
        let out = bound_wait_text(raw, 2_200, false, Some(notice));
        assert!(
            out.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES,
            "raw len={} > 8800",
            out.len()
        );
        assert!(
            json_escaped_len(&out) <= ANTIGRAVITY_MAX_WIRE_BYTES,
            "wire len={} > 9200",
            json_escaped_len(&out)
        );
        assert!(out.starts_with("[p_10295c running"), "{out}");
        assert!(
            out.contains("frame_00300.png"),
            "Head+Tail should preserve latest frame in tail: {out}"
        );
        assert!(
            out.ends_with(notice),
            "deadline notice must stay intact: {out}"
        );
    }

    #[test]
    fn bound_wait_text_pty_preserves_screen_hint_within_wire_cap() {
        let mut screen = String::from("[p_abcdef running pty]\n");
        for i in 0..200 {
            screen.push_str(&format!(
                "row_{i:03}: \"C:\\\\Users\\\\dev\\\\project\\\\file_{i}.rs\"\n"
            ));
        }
        let out = bound_wait_text(screen, 2_200, true, None);
        assert!(out.len() <= ANTIGRAVITY_CONSERVATIVE_RAW_BYTES);
        assert!(json_escaped_len(&out) <= ANTIGRAVITY_MAX_WIRE_BYTES);
        assert!(
            out.contains("use proc_read({ id, start_row }) for full screen"),
            "{out}"
        );
    }
}
