// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Terminal output wait clock, `@exit` / `port:<N>` / `/regex/ims` / literal predicate engine,
//! and output sampling helpers.

#[cfg(test)]
#[path = "wait_tests.rs"]
mod tests;

use super::ops::{DEFAULT_PTY_SETTLE_MS, MAX_WAIT_FOR_BYTES, output_expired_err_for};
use super::*;
use crate::terminal_output::{Output, Screen, Stream};
use regex::{Regex, RegexBuilder};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, OnceLock},
};

pub(super) struct WaitConfig<'a> {
    pub(super) wait_for: Option<WaitPredicate<'a>>,
    pub(super) cursor: u64,
    pub(super) cursor_omitted: bool,
    pub(super) is_pty: bool,
    pub(super) settle_ms: u64,
    pub(super) track_empty_screen: bool,
    pub(super) effective_since_screen: Option<String>,
    pub(super) trim_trailing_blank: bool,
    pub(super) start_row: u16,
    pub(super) max_rows: u16,
    pub(super) scrollback: u16,
    pub(super) limit: usize,
    pub(super) encoding: crate::types::OutputEncoding,
    pub(super) view: Option<View>,
    pub(super) expected_screen: Option<&'a str>,
    pub(super) since_screen_omitted: bool,
    pub(super) start_row_omitted: bool,
    pub(super) scan_stream_only_for_wait: bool,
    pub(super) idle_s: u64,
    pub(super) deadline: tokio::time::Instant,
}

impl<'a> WaitConfig<'a> {
    pub(super) fn from_args(
        a: &'a ProcReadArgs,
        s: &Session,
        wait_for: Option<WaitPredicate<'a>>,
        idle_s: u64,
    ) -> (Self, tokio::time::Instant) {
        let cursor_omitted = a.cursor.is_none();
        let last_wait_cursor = s.last_wait_cursor.load(Ordering::Acquire);
        let (prev_screen_end, matches_last_wait_screen) = {
            let guard = lock_or_recover(&s.last_wait_screen);
            match guard.as_ref() {
                Some((end, ver)) => (
                    *end,
                    a.since_screen
                        .as_deref()
                        .is_some_and(|sv| sv == ver.as_str()),
                ),
                None => (0, false),
            }
        };
        let wait_ms = a.wait_ms.map(|n| n.get()).unwrap_or(0);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let is_pty = s.pty;
        let has_stream_wait_baseline =
            a.cursor.is_some() || last_wait_cursor > 0 || matches_last_wait_screen;
        let scan_stream_only_for_wait = is_pty
            && wait_for.is_some()
            && ((a.since_screen.is_some() && has_stream_wait_baseline)
                || a.cursor.is_some_and(|c| c > 0));
        let cursor = a.cursor.unwrap_or(if scan_stream_only_for_wait {
            last_wait_cursor.max(prev_screen_end)
        } else {
            last_wait_cursor
        });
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
        let effective_since_screen = if let Some(ref since) = a.since_screen {
            Some(since.clone())
        } else if track_empty_screen {
            s.last_wait_screen_version()
        } else {
            None
        };
        let cfg = Self {
            wait_for,
            cursor,
            cursor_omitted,
            is_pty,
            settle_ms,
            track_empty_screen,
            effective_since_screen,
            trim_trailing_blank: a.start_row.is_none() && a.rows.is_none(),
            start_row: a.start_row.map(|n| n.get() as u16).unwrap_or(0),
            max_rows: a.rows.map(|n| n.get() as u16).unwrap_or(120),
            scrollback: a.scrollback.map(|n| n.get() as u16).unwrap_or(0),
            limit: a.limit.map(|n| n.get() as usize).unwrap_or(12000),
            encoding: a.encoding,
            view: a.view,
            expected_screen: a.expected_screen.as_deref(),
            since_screen_omitted: a.since_screen.is_none(),
            start_row_omitted: a.start_row.is_none(),
            scan_stream_only_for_wait,
            idle_s,
            deadline,
        };
        (cfg, deadline)
    }

    pub(super) fn wants(&self, pty: bool) -> (bool, bool, View) {
        let default_view = if pty { View::Screen } else { View::Stream };
        let view = self.view.unwrap_or(default_view);
        let want_screen = matches!(view, View::Screen | View::Both);
        let want_stream = matches!(view, View::Stream | View::Both);
        (want_screen, want_stream, view)
    }
}

pub(super) struct WaitTick {
    pub(super) state: State,
    pub(super) output_closed: bool,
    pub(super) changed: bool,
    pub(super) wait_for_hit: bool,
    pub(super) has_wait_for: bool,
    pub(super) ignores_output_eof_while_active: bool,
    pub(super) abort_on_process_exit: bool,
    pub(super) settle_ms: u64,
    pub(super) cur_end: u64,
    pub(super) now_inst: tokio::time::Instant,
    pub(super) ct_cancelled: bool,
}

pub(super) struct WaitClock {
    pub(super) deadline: tokio::time::Instant,
    drain_deadline: Option<tokio::time::Instant>,
    exit_grace_deadline: Option<tokio::time::Instant>,
    settle_deadline: Option<tokio::time::Instant>,
    last_seen_end: Option<u64>,
}

impl WaitClock {
    pub(super) fn new(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            drain_deadline: None,
            exit_grace_deadline: None,
            settle_deadline: None,
            last_seen_end: None,
        }
    }

    /// Hold back trailing `1..=3` incomplete UTF-8 lead/continuation bytes whenever the process is
    /// still alive (`state_active && !output_closed`) so cross-chunk multi-byte UTF-8 scalars
    /// never emit spurious `U+FFFD`, even on `wait_ms == 0` polls or deadline expiry.
    pub(super) fn allow_defer_utf8_tail(
        &self,
        state_active: bool,
        output_closed: bool,
        now_inst: tokio::time::Instant,
        ct_cancelled: bool,
    ) -> bool {
        !output_closed
            && !ct_cancelled
            && (state_active || now_inst < self.drain_deadline.unwrap_or(self.deadline))
    }

    pub(super) fn evaluate(&mut self, tick: WaitTick) -> (tokio::time::Instant, bool) {
        let WaitTick {
            state,
            output_closed,
            changed,
            wait_for_hit,
            has_wait_for,
            ignores_output_eof_while_active,
            abort_on_process_exit,
            settle_ms,
            cur_end,
            now_inst,
            ct_cancelled,
        } = tick;

        // `@exit` and `port:<N>` continue waiting on a live process even if stdout/stderr closed
        // early (e.g. daemonizing or `exec >&- 2>&-`), whereas output/pattern waits use a 500ms
        // grace window after `output_closed` to capture final exit status under heavy Windows load.
        let keep_waiting_active_despite_eof =
            ignores_output_eof_while_active && state.active() && !wait_for_hit;
        let waiting_for_exit_state = !keep_waiting_active_despite_eof
            && output_closed
            && state.active()
            && !wait_for_hit
            && (!changed || has_wait_for)
            && self.deadline > now_inst;
        let done_output =
            output_closed && !waiting_for_exit_state && !keep_waiting_active_despite_eof;

        let mut effective_deadline = if !state.active() && !output_closed && !changed {
            *self
                .drain_deadline
                .get_or_insert_with(|| self.deadline.max(now_inst + Duration::from_millis(500)))
        } else if waiting_for_exit_state {
            *self
                .exit_grace_deadline
                .get_or_insert_with(|| self.deadline.min(now_inst + Duration::from_millis(500)))
        } else {
            self.deadline
        };
        if changed
            && !wait_for_hit
            && !has_wait_for
            && state.active()
            && !output_closed
            && settle_ms > 0
            && now_inst < self.deadline
            && !ct_cancelled
        {
            if self.last_seen_end != Some(cur_end) {
                self.last_seen_end = Some(cur_end);
                self.settle_deadline = Some(
                    self.deadline
                        .min(now_inst + Duration::from_millis(settle_ms)),
                );
            }
            if let Some(sd) = self.settle_deadline {
                effective_deadline = sd;
            }
        } else {
            self.settle_deadline = None;
            self.last_seen_end = None;
        }
        let exited_and_drained = !state.active() && output_closed;
        let should_return = ct_cancelled
            || done_output
            || wait_for_hit
            || (abort_on_process_exit && exited_and_drained)
            || now_inst >= effective_deadline
            || (changed && !has_wait_for && (!state.active() || output_closed || settle_ms == 0));
        (effective_deadline, should_return)
    }
}

pub(super) struct WaitMatchState {
    min_cursor: u64,
    stream_scan_cursor: u64,
    regex_scan_anchor: u64,
    regex_raw_buf: Vec<u8>,
    stream_wait_for_matched: bool,
    port_connected: bool,
}

impl WaitMatchState {
    pub(super) fn new(min_cursor: u64, literal_scan_start: u64) -> Self {
        Self {
            min_cursor,
            stream_scan_cursor: literal_scan_start,
            regex_scan_anchor: min_cursor,
            regex_raw_buf: Vec::new(),
            stream_wait_for_matched: false,
            port_connected: false,
        }
    }

    pub(super) fn mark_port_connected(&mut self) {
        self.port_connected = true;
    }

    /// Perform only lightweight raw-byte work under `Session::output` lock:
    /// SIMD `memmem` for literals, or raw ring-buffer slice copy into `self.regex_raw_buf` for regexes.
    fn prepare_stream_scan(
        &mut self,
        o: &Output,
        pred: &WaitPredicate<'_>,
    ) -> Option<RegexWindowMeta> {
        if self.stream_wait_for_matched {
            return None;
        }
        match pred {
            WaitPredicate::Literal(needle) => {
                let (hit, next_scan) =
                    o.contains_bytes_from(self.stream_scan_cursor, needle.as_bytes());
                self.stream_scan_cursor = next_scan;
                if hit {
                    self.stream_wait_for_matched = true;
                }
                None
            }
            WaitPredicate::Regex(compiled) => prepare_regex_window(
                o,
                compiled,
                self.min_cursor,
                self.regex_scan_anchor,
                &mut self.regex_raw_buf,
            ),
            WaitPredicate::Exit | WaitPredicate::Port(_) => None,
        }
    }

    /// Evaluate ANSI stripping, UTF-8 offset mapping, line alignment, and regex matching outside
    /// the `Session::output` mutex.
    fn finish_regex_scan(
        &mut self,
        pred: Option<&WaitPredicate<'_>>,
        meta: Option<RegexWindowMeta>,
        allow_defer_utf8_tail: bool,
    ) {
        if self.stream_wait_for_matched {
            return;
        }
        if let (Some(WaitPredicate::Regex(compiled)), Some(m)) = (pred, meta)
            && eval_regex_window(
                &self.regex_raw_buf,
                m,
                compiled,
                self.min_cursor,
                &mut self.regex_scan_anchor,
                allow_defer_utf8_tail,
            )
        {
            self.stream_wait_for_matched = true;
        }
    }

    pub(super) fn is_hit(
        &self,
        wait_for: Option<&WaitPredicate<'_>>,
        state: State,
        output_closed: bool,
        stream: Option<&Stream>,
        screen: Option<&Screen>,
    ) -> bool {
        let Some(pred) = wait_for else {
            return false;
        };
        match pred {
            WaitPredicate::Literal(needle) => {
                self.stream_wait_for_matched
                    || matches_literal_stream(needle, stream)
                    || matches_literal_screen(needle, screen)
            }
            WaitPredicate::Regex(compiled) => {
                self.stream_wait_for_matched
                    || (self.min_cursor == 0 && matches_regex_screen(compiled, screen))
            }
            WaitPredicate::Exit => !state.active() && output_closed,
            WaitPredicate::Port(_) => self.port_connected,
        }
    }
}

pub(super) struct OutputSample {
    pub(super) screen: Option<Screen>,
    pub(super) stream: Option<Stream>,
    pub(super) changed: bool,
    pub(super) cur_end: u64,
}

fn expired_output_failure(s: &Session, idle_s: u64) -> Failure {
    let st = lock_or_recover(&s.record).state;
    output_expired_err_for(st, idle_s)
}

pub(super) fn sample_output_once(
    s: &Session,
    cfg: &WaitConfig<'_>,
    pty: bool,
    allow_defer_utf8_tail: bool,
    matcher: &mut WaitMatchState,
) -> Result<OutputSample> {
    let (want_screen, want_stream, view) = cfg.wants(pty);
    let scan_raw_stream = cfg.wait_for.as_ref().is_some_and(|pred| {
        want_stream || cfg.scan_stream_only_for_wait || matches!(pred, WaitPredicate::Regex(_))
    });

    let mut scanned_end = 0u64;
    if let Some(ref pred) = cfg.wait_for {
        // Phase 1: hold `s.output` only long enough to validate cursors and copy the raw scan window.
        let regex_meta = {
            let mut out_guard = lock_or_recover(&s.output);
            let Some(o) = out_guard.as_mut() else {
                drop(out_guard);
                return Err(expired_output_failure(s, cfg.idle_s));
            };
            if cfg.expected_screen.is_some_and(|v| v != o.screen_version()) {
                return Err(Failure::conflict(
                    "Terminal screen changed during pagination; start again at row 0",
                ));
            }
            scanned_end = o.end();
            if want_stream && cfg.cursor > scanned_end {
                return Err(Failure::new(
                    Code::CursorInvalid,
                    "Cursor is ahead of terminal output",
                    "Use a cursor returned by this terminal, or 0 to read available history.",
                ));
            }
            if scan_raw_stream {
                matcher.prepare_stream_scan(o, pred)
            } else {
                None
            }
        };

        // Evaluate ANSI stripping, UTF-8 mapping, and regex matching completely outside `s.output`.
        matcher.finish_regex_scan(Some(pred), regex_meta, allow_defer_utf8_tail);

        // Skip expensive `vt100` full-screen SHA-256 + 24 KiB scrollback and stream decoding on
        // intermediate ticks when `wait_for` has not matched, screen is not needed for matching,
        // and the active wait loop cannot return yet.
        let wait_needs_screen = want_screen
            && !cfg.scan_stream_only_for_wait
            && match pred {
                WaitPredicate::Literal(_) => !matcher.stream_wait_for_matched,
                WaitPredicate::Regex(_) => {
                    !matcher.stream_wait_for_matched && matcher.min_cursor == 0
                }
                WaitPredicate::Exit | WaitPredicate::Port(_) => false,
            };
        let non_screen_hit = match pred {
            WaitPredicate::Literal(needle) => {
                matcher.stream_wait_for_matched || needle.contains('\u{FFFD}')
            }
            WaitPredicate::Regex(_) => matcher.stream_wait_for_matched,
            WaitPredicate::Port(_) => matcher.port_connected,
            WaitPredicate::Exit => false,
        };
        let can_skip_payload_snapshot = allow_defer_utf8_tail
            && (want_screen || want_stream)
            && !wait_needs_screen
            && !non_screen_hit
            && tokio::time::Instant::now() < cfg.deadline
            && {
                let rec = lock_or_recover(&s.record);
                rec.state.active() && !rec.output_closed
            };
        if can_skip_payload_snapshot {
            return Ok(OutputSample {
                screen: None,
                stream: None,
                changed: scanned_end > cfg.cursor,
                cur_end: scanned_end,
            });
        }
    }

    // Phase 2: materialize `screen` and/or raw `stream` slice at a consistent `cur_end`,
    // decoding `stream` and any tail regex delta outside `s.output`.
    let mut stream_raw_buf = Vec::new();
    let (screen, stream_meta, tail_regex_meta, cur_end) = {
        let mut out_guard = lock_or_recover(&s.output);
        let Some(o) = out_guard.as_mut() else {
            drop(out_guard);
            return Err(expired_output_failure(s, cfg.idle_s));
        };
        if cfg.expected_screen.is_some_and(|v| v != o.screen_version()) {
            return Err(Failure::conflict(
                "Terminal screen changed during pagination; start again at row 0",
            ));
        }
        let tail_meta = if scan_raw_stream
            && !matcher.stream_wait_for_matched
            && o.end() > scanned_end
            && let Some(ref pred) = cfg.wait_for
        {
            matcher.prepare_stream_scan(o, pred)
        } else {
            None
        };
        let screen = if want_screen {
            o.screen_with_options(
                if cfg.start_row > 0 {
                    None
                } else {
                    cfg.effective_since_screen.as_deref()
                },
                cfg.start_row,
                cfg.max_rows,
                cfg.scrollback,
                cfg.trim_trailing_blank,
            )?
        } else {
            None
        };
        let stream_meta = if want_stream {
            Some(o.copy_stream_raw(cfg.cursor, cfg.limit, &mut stream_raw_buf)?)
        } else {
            None
        };
        (screen, stream_meta, tail_meta, o.end())
    };

    matcher.finish_regex_scan(
        cfg.wait_for.as_ref(),
        tail_regex_meta,
        allow_defer_utf8_tail,
    );
    let stream =
        stream_meta.map(|m| m.decode(&stream_raw_buf, cfg.encoding, allow_defer_utf8_tail));

    let screen_changed =
        if cfg.track_empty_screen && cfg.effective_since_screen.is_none() && cur_end == 0 {
            false
        } else {
            screen.is_some()
        };
    let stream_progressed = stream
        .as_ref()
        .is_some_and(|st| st.next_cursor > cfg.cursor);
    let changed = screen_changed
        || ((!pty || !matches!(view, View::Screen))
            && if allow_defer_utf8_tail {
                stream_progressed
            } else {
                cur_end > cfg.cursor
            });
    Ok(OutputSample {
        screen,
        stream,
        changed,
        cur_end,
    })
}

pub(super) async fn await_change_or_cancel(
    notified: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    effective_deadline: tokio::time::Instant,
    ct: Option<&CancellationToken>,
) {
    if let Some(ct) = ct {
        tokio::select! {
            _ = tokio::time::timeout_at(effective_deadline, notified) => {}
            _ = ct.cancelled() => {}
        }
    } else {
        let _ = tokio::time::timeout_at(effective_deadline, notified).await;
    }
}

pub(in crate::terminal::session) const REGEX_SCAN_OVERLAP_BYTES: usize = 2_048;
pub(in crate::terminal::session) const REGEX_SCAN_MULTILINE_OVERLAP_BYTES: usize = 16 * 1024;
pub(in crate::terminal::session) const WAIT_FOR_CACHE_MAX: usize = 32;
pub(in crate::terminal::session) const WAIT_FOR_CACHE_MAX_PATTERN_BYTES: usize = 1_024;
pub(in crate::terminal::session) const PORT_PROBE_TIMEOUT_MS: u64 = 10;
pub(in crate::terminal::session) const PORT_POLL_INTERVAL_MS: u64 = 25;
const MAX_WAIT_FOR_REGEX_BYTES: usize = 4_096;

#[derive(Clone)]
pub(in crate::terminal::session) struct CompiledWaitRegex {
    pub(in crate::terminal::session) regex: Regex,
    pub(in crate::terminal::session) multiline_window: bool,
}

#[derive(Clone)]
pub(in crate::terminal::session) enum WaitPredicate<'a> {
    Literal(&'a str),
    Exit,
    Port(u16),
    Regex(CompiledWaitRegex),
}

impl<'a> WaitPredicate<'a> {
    pub(in crate::terminal::session) const fn ignores_output_eof_while_active(&self) -> bool {
        matches!(self, Self::Exit | Self::Port(_))
    }
}

static WAIT_REGEX_CACHE: OnceLock<Mutex<hashlink::LruCache<String, CompiledWaitRegex>>> =
    OnceLock::new();

fn regex_may_span_lines(pattern: &str, flag_s: bool, flag_m: bool) -> bool {
    flag_s
        || flag_m
        || pattern.contains('\n')
        || pattern.contains('\r')
        || pattern.contains(r"\n")
        || pattern.contains(r"\r")
        || pattern.contains(r"\s")
        || pattern.contains("[^")
        || pattern.contains("(?")
}

fn compile_or_get_cached_regex(
    cache_key: &str,
    pattern: &str,
    flag_i: bool,
    flag_m: bool,
    flag_s: bool,
) -> Result<CompiledWaitRegex> {
    let cacheable = cache_key.len() <= WAIT_FOR_CACHE_MAX_PATTERN_BYTES;
    let store =
        WAIT_REGEX_CACHE.get_or_init(|| Mutex::new(hashlink::LruCache::new(WAIT_FOR_CACHE_MAX)));
    if cacheable && let Some(cached) = lock_or_recover(store).get(cache_key).cloned() {
        return Ok(cached);
    }
    let regex = RegexBuilder::new(pattern)
        .multi_line(true)
        .crlf(true)
        .case_insensitive(flag_i)
        .dot_matches_new_line(flag_s)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build()
        .map_err(|e| Failure::invalid(format!("Invalid `wait_for` regex `{cache_key}`: {e}")))?;
    let compiled = CompiledWaitRegex {
        regex,
        multiline_window: regex_may_span_lines(pattern, flag_s, flag_m),
    };
    if cacheable {
        let mut guard = lock_or_recover(store);
        if !guard.contains_key(cache_key) {
            guard.insert(cache_key.to_owned(), compiled.clone());
        }
    }
    Ok(compiled)
}

/// Attempt to parse `/pattern/` or `/pattern/ims` (supporting `\/` escapes inside the pattern).
/// Returns:
/// - `Ok(Some(compiled))` if `raw` is a valid `/pattern/[ims]*` regex;
/// - `Err(...)` if `raw` uses `/.../[ims]*` syntax with an empty or invalid regex;
/// - `Ok(None)` if `raw` is not `/.../[ims]*` syntax (e.g. `"/bin/sh"` or `"/root"`), preserving
///   100% literal substring backward compatibility.
fn try_parse_slash_regex(raw: &str) -> Result<Option<CompiledWaitRegex>> {
    if !raw.starts_with('/') || raw.len() < 2 {
        return Ok(None);
    }
    let bytes = raw.as_bytes();
    let mut i = 1usize;
    let mut last_unescaped_slash = None;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'/' {
            last_unescaped_slash = Some(i);
        }
        i += 1;
    }
    let Some(close_idx) = last_unescaped_slash else {
        return Ok(None);
    };
    let flags_str = &raw[close_idx + 1..];
    let mut seen_flags = 0u8;
    for b in flags_str.bytes() {
        let bit = match b {
            b'i' => 1u8,
            b'm' => 2u8,
            b's' => 4u8,
            _ => return Ok(None),
        };
        if (seen_flags & bit) != 0 {
            return Ok(None);
        }
        seen_flags |= bit;
    }
    // When trailing `[ims]` flags follow the closing `/`, require `1..close_idx` to contain no
    // unescaped `/` so multi-segment Unix paths like `"/tmp/foo/i"`, `"/var/log/m"`, or `"/opt/s"`
    // remain 100% literal substring `wait_for` strings (regex slashes use `\/`).
    if !flags_str.is_empty() {
        let mut k = 1usize;
        while k < close_idx {
            if bytes[k] == b'\\' {
                k += 2;
                continue;
            }
            if bytes[k] == b'/' {
                return Ok(None);
            }
            k += 1;
        }
    }
    if raw.len() > MAX_WAIT_FOR_REGEX_BYTES {
        return Err(Failure::invalid(format!(
            "`wait_for` regex must be at most {MAX_WAIT_FOR_REGEX_BYTES} bytes"
        )));
    }
    let raw_body = &raw[1..close_idx];
    if raw_body.is_empty() {
        return Err(Failure::invalid(
            "`wait_for` regex pattern `//` must not be empty",
        ));
    }
    // Unescape `\/` -> `/` while keeping all other regex escapes (`\n`, `\r`, `\d`, `\\`, etc.) intact.
    let mut unescaped = String::with_capacity(raw_body.len());
    let mut chars = raw_body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('/') => unescaped.push('/'),
                Some(next) => {
                    unescaped.push('\\');
                    unescaped.push(next);
                }
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(ch);
        }
    }
    let flag_i = flags_str.contains('i');
    let flag_m = flags_str.contains('m');
    let flag_s = flags_str.contains('s');
    compile_or_get_cached_regex(raw, &unescaped, flag_i, flag_m, flag_s).map(Some)
}

pub(in crate::terminal::session) fn parse_wait_for<'a>(
    w: Option<&'a str>,
) -> Result<Option<WaitPredicate<'a>>> {
    let Some(raw) = w else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(Failure::invalid(format!(
            "`wait_for` must be a non-empty string of at most {MAX_WAIT_FOR_BYTES} bytes"
        )));
    }
    if raw == "@exit" {
        return Ok(Some(WaitPredicate::Exit));
    }
    if let Some(port_str) = raw.strip_prefix("port:") {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Failure::invalid(format!(
                "Invalid `wait_for` port specification `{raw}`: expected `port:<1..=65535>`"
            )));
        }
        let port: u16 = port_str.parse().map_err(|_| {
            Failure::invalid(format!(
                "Invalid `wait_for` port `{raw}`: port must be in 1..=65535"
            ))
        })?;
        if port == 0 {
            return Err(Failure::invalid(
                "Invalid `wait_for` port `port:0`: port must be in 1..=65535",
            ));
        }
        return Ok(Some(WaitPredicate::Port(port)));
    }
    if let Some(compiled) = try_parse_slash_regex(raw)? {
        return Ok(Some(WaitPredicate::Regex(compiled)));
    }
    if raw.len() > MAX_WAIT_FOR_BYTES {
        return Err(Failure::invalid(format!(
            "`wait_for` must be a non-empty string of at most {MAX_WAIT_FOR_BYTES} bytes"
        )));
    }
    Ok(Some(WaitPredicate::Literal(raw)))
}

/// Strip ANSI escape sequences (CSI `\x1b[...`, OSC `\x1b]...(\x07|\x1b\\)`, and 2-byte ESC)
/// from `raw`, simultaneously mapping `raw_min_offset` into the exact byte offset in the
/// returned UTF-8 string.
pub(in crate::terminal::session) fn strip_ansi_bytes_with_offset(
    raw: &[u8],
    raw_min_offset: usize,
) -> (String, usize) {
    let clamped_min = raw_min_offset.min(raw.len());
    let mut stripped = Vec::with_capacity(raw.len());
    let mut stripped_min_offset = None;
    let mut i = 0usize;
    while i < raw.len() {
        if stripped_min_offset.is_none() && i >= clamped_min {
            stripped_min_offset = Some(stripped.len());
        }
        if raw[i] != 0x1B {
            stripped.push(raw[i]);
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            // Trailing incomplete ESC at buffer end: drop from pattern view.
            break;
        }
        match raw[i + 1] {
            b'[' => {
                // CSI: ESC '[' [0x30..=0x3F]* [0x20..=0x2F]* [0x40..=0x7E]
                i += 2;
                while i < raw.len() && (0x20..=0x3F).contains(&raw[i]) {
                    i += 1;
                }
                if i < raw.len() && (0x40..=0x7E).contains(&raw[i]) {
                    i += 1;
                }
            }
            b']' => {
                // OSC: ESC ']' ... (BEL 0x07 | ST ESC '\')
                i += 2;
                while i < raw.len() {
                    if raw[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if raw[i] == 0x1B && raw.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            _ => {
                // Two-byte ESC sequence (e.g. ESC '=', ESC '>', ESC 'c', ESC '(B')
                if matches!(raw[i + 1], b'(' | b')' | b'*' | b'+') {
                    i = (i + 3).min(raw.len());
                } else {
                    i += 2;
                }
            }
        }
    }
    let min_byte = stripped_min_offset.unwrap_or(stripped.len());
    utf8_lossy_with_mapped_offset(&stripped, min_byte)
}

/// Convert `bytes` to UTF-8 in a single pass while mapping `raw_offset` into the resulting
/// `String` without splitting a valid multi-byte UTF-8 scalar across `raw_offset`.
/// If `raw_offset` lands inside the continuation bytes of a newly completed multi-byte UTF-8
/// character, `min_pos` snaps to the start of that character so its post-cursor completion can match.
fn utf8_lossy_with_mapped_offset(bytes: &[u8], raw_offset: usize) -> (String, usize) {
    let target = raw_offset.min(bytes.len());
    if let Ok(valid) = std::str::from_utf8(bytes) {
        let mut snap = target;
        while snap > 0 && !valid.is_char_boundary(snap) {
            snap -= 1;
        }
        return (valid.to_owned(), snap);
    }
    let mut out = String::with_capacity(bytes.len());
    let mut mapped = None;
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if mapped.is_none() && cursor >= target {
            mapped = Some(out.len());
        }
        match std::str::from_utf8(&bytes[cursor..]) {
            Ok(valid) => {
                if mapped.is_none() {
                    let rel = target - cursor;
                    let mut snap = rel.min(valid.len());
                    while snap > 0 && !valid.is_char_boundary(snap) {
                        snap -= 1;
                    }
                    mapped = Some(out.len() + snap);
                }
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    let valid =
                        std::str::from_utf8(&bytes[cursor..cursor + valid_len]).unwrap_or_default();
                    if mapped.is_none() && target <= cursor + valid_len {
                        let rel = target - cursor;
                        let mut snap = rel.min(valid.len());
                        while snap > 0 && !valid.is_char_boundary(snap) {
                            snap -= 1;
                        }
                        mapped = Some(out.len() + snap);
                    }
                    out.push_str(valid);
                    cursor += valid_len;
                }
                let bad_len = err.error_len().unwrap_or(bytes.len() - cursor);
                if mapped.is_none() && target <= cursor + bad_len {
                    mapped = Some(out.len());
                }
                out.push('\u{FFFD}');
                cursor += bad_len;
            }
        }
    }
    let final_min = mapped.unwrap_or(out.len());
    (out, final_min)
}

/// Evaluate `regex` against `text` starting at `initial_pos` (`0`, or `1` when a 1-byte mid-line
/// `^` guard char was prepended), requiring `m.end() > min_pos` (`m.start() >= min_pos` for
/// zero-width matches). Advances by 1 UTF-8 scalar on old hits (jumping to `min_pos - 2 KiB` when
/// far behind to avoid O(N^2) rescanning) so overlapping boundary matches (`aba` across `ab`+`a`)
/// are never missed.
pub(in crate::terminal::session) fn regex_matches_with_min_pos(
    re: &Regex,
    text: &str,
    initial_pos: usize,
    min_pos: usize,
) -> bool {
    let mut pos = initial_pos.min(text.len());
    while pos <= text.len() {
        let Some(m) = re.find_at(text, pos) else {
            return false;
        };
        let is_new = if m.start() == m.end() {
            m.start() >= min_pos
        } else {
            m.end() > min_pos
        };
        if is_new {
            return true;
        }
        // Old match strictly at/before `min_pos`: jump near `min_pos - 2 KiB` if far behind,
        // otherwise advance by 1 UTF-8 scalar from `m.start()` to preserve overlapping matches.
        let jump_floor = min_pos.saturating_sub(REGEX_SCAN_OVERLAP_BYTES);
        let mut next = if m.start() < jump_floor {
            let mut j = jump_floor.max(m.start() + 1);
            while j < text.len() && !text.is_char_boundary(j) {
                j += 1;
            }
            j
        } else if m.start() < text.len() {
            let ch_len = text[m.start()..].chars().next().map_or(1, char::len_utf8);
            m.start() + ch_len
        } else {
            return false;
        };
        if next <= pos {
            if pos >= text.len() {
                return false;
            }
            next = pos + text[pos..].chars().next().map_or(1, char::len_utf8);
        }
        pos = next;
    }
    false
}

#[derive(Clone, Copy, Debug)]
pub(in crate::terminal::session) struct RegexWindowMeta {
    pub(in crate::terminal::session) anchor: u64,
    pub(in crate::terminal::session) desired_from: u64,
    pub(in crate::terminal::session) next_cursor: u64,
}

/// Copy only the raw lookback + delta byte window `[fetch_from .. cur_end]` from `o` into
/// `raw_buf` while holding `Session::output`, doing zero Base64/UTF-8/ANSI/regex work under lock.
pub(in crate::terminal::session) fn prepare_regex_window(
    o: &Output,
    compiled: &CompiledWaitRegex,
    min_cursor: u64,
    scan_anchor: u64,
    raw_buf: &mut Vec<u8>,
) -> Option<RegexWindowMeta> {
    let cur_end = o.end();
    if cur_end == 0 || cur_end <= min_cursor {
        raw_buf.clear();
        return None;
    }
    let overlap_cap = if compiled.multiline_window {
        REGEX_SCAN_MULTILINE_OVERLAP_BYTES
    } else {
        REGEX_SCAN_OVERLAP_BYTES
    };
    let anchor = scan_anchor.max(min_cursor).min(cur_end);
    let desired_from = anchor.saturating_sub(overlap_cap as u64);
    let fetch_from = desired_from.saturating_sub(1);
    let fetch_limit = usize::try_from(cur_end.saturating_sub(fetch_from))
        .unwrap_or(usize::MAX)
        .max(1);
    let next_cursor = o.copy_raw_range(fetch_from, fetch_limit, raw_buf);
    if raw_buf.is_empty() {
        return None;
    }
    Some(RegexWindowMeta {
        anchor,
        desired_from,
        next_cursor,
    })
}

/// Align, ANSI-strip, UTF-8-map, and evaluate `compiled` against `raw_fetched` completely outside
/// the `Session::output` mutex while excluding matches that ended at or before `min_cursor`.
pub(in crate::terminal::session) fn eval_regex_window(
    raw_fetched: &[u8],
    meta: RegexWindowMeta,
    compiled: &CompiledWaitRegex,
    min_cursor: u64,
    scan_anchor: &mut u64,
    allow_defer_utf8_tail: bool,
) -> bool {
    if raw_fetched.is_empty() {
        return false;
    }
    let fetched_abs_start = meta.next_cursor.saturating_sub(raw_fetched.len() as u64);
    let valid_raw = if allow_defer_utf8_tail {
        crate::util::trim_incomplete_utf8_tail(raw_fetched)
    } else {
        raw_fetched
    };
    if valid_raw.is_empty() {
        return false;
    }
    let valid_abs_end = fetched_abs_start + valid_raw.len() as u64;
    // Never match when zero new bytes have arrived past `min_cursor`.
    if valid_abs_end <= min_cursor {
        return false;
    }

    // Separate optional 1-byte guard prefix fetched before `desired_from`.
    let base_rel = usize::try_from(meta.desired_from.saturating_sub(fetched_abs_start))
        .unwrap_or(0)
        .min(valid_raw.len());
    let anchor_rel = usize::try_from(meta.anchor.saturating_sub(fetched_abs_start))
        .unwrap_or(0)
        .min(valid_raw.len());

    // Align `win_rel` inside `[base_rel .. anchor_rel]` right after a `\n` (never splitting `\r\n`)
    // when starting mid-stream; if no `\n` exists in the lookback slice, skip 0..=3 leading UTF-8
    // continuation bytes.
    let mut win_rel = base_rel;
    if fetched_abs_start + (win_rel as u64) > 0 && win_rel < anchor_rel {
        let lookback = &valid_raw[win_rel..anchor_rel];
        if win_rel > 0 && valid_raw[win_rel - 1] == b'\n' {
            // Already aligned right after `\n`.
        } else if let Some(nl_off) = memchr::memchr(b'\n', lookback) {
            win_rel += nl_off + 1;
        } else {
            let mut skipped = 0usize;
            while win_rel < anchor_rel
                && skipped < 3
                && (valid_raw[win_rel] & 0b1100_0000) == 0b1000_0000
            {
                win_rel += 1;
                skipped += 1;
            }
        }
    }

    let win_abs_start = fetched_abs_start + win_rel as u64;
    let prev_byte = if win_rel > 0 {
        Some(valid_raw[win_rel - 1])
    } else {
        None
    };
    let at_line_start = win_abs_start == 0 || prev_byte == Some(b'\n');
    let raw_min_offset = usize::try_from(min_cursor.saturating_sub(win_abs_start))
        .unwrap_or(0)
        .min(valid_raw.len().saturating_sub(win_rel));
    let (stripped, min_pos) = strip_ansi_bytes_with_offset(&valid_raw[win_rel..], raw_min_offset);
    if min_pos >= stripped.len() {
        *scan_anchor = valid_abs_end;
        return false;
    }

    let matched = if at_line_start {
        regex_matches_with_min_pos(&compiled.regex, &stripped, 0, min_pos)
    } else {
        // Prepend a 1-byte non-newline guard character (preserving ASCII word/non-word class
        // for `\b` while blocking false `^` / `\A` matches at mid-line window cuts) and search
        // starting at offset 1.
        let guard_ch = match prev_byte {
            Some(b) if b.is_ascii() && !matches!(b, b'\n' | b'\r' | 0x1B | 0) => b as char,
            _ => '\x1f',
        };
        let mut guarded = String::with_capacity(1 + stripped.len());
        guarded.push(guard_ch);
        guarded.push_str(&stripped);
        regex_matches_with_min_pos(&compiled.regex, &guarded, 1, min_pos + 1)
    };

    if !matched {
        *scan_anchor = valid_abs_end;
    }
    matched
}

/// Extract an aligned lookback window `[window_start .. scan_end]` from `o` and test `compiled`
/// while excluding matches that ended at or before `min_cursor`.
#[cfg(test)]
pub(in crate::terminal::session) fn scan_output_regex(
    o: &Output,
    compiled: &CompiledWaitRegex,
    min_cursor: u64,
    scan_anchor: &mut u64,
    allow_defer_utf8_tail: bool,
) -> bool {
    let mut raw_buf = Vec::new();
    let Some(meta) = prepare_regex_window(o, compiled, min_cursor, *scan_anchor, &mut raw_buf)
    else {
        return false;
    };
    eval_regex_window(
        &raw_buf,
        meta,
        compiled,
        min_cursor,
        scan_anchor,
        allow_defer_utf8_tail,
    )
}

pub(in crate::terminal::session) fn matches_regex_screen(
    compiled: &CompiledWaitRegex,
    screen: Option<&Screen>,
) -> bool {
    let Some(sc) = screen else {
        return false;
    };
    if !compiled.multiline_window {
        return sc
            .scrollback
            .iter()
            .chain(sc.lines.iter())
            .any(|l| compiled.regex.is_match(l));
    }
    let mut full = String::new();
    for line in sc.scrollback.iter().chain(sc.lines.iter()) {
        if !full.is_empty() {
            full.push('\n');
        }
        full.push_str(line);
    }
    compiled.regex.is_match(&full)
}

pub(in crate::terminal::session) fn matches_literal_screen(
    needle: &str,
    screen: Option<&Screen>,
) -> bool {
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

pub(in crate::terminal::session) fn matches_literal_stream(
    needle: &str,
    stream: Option<&Stream>,
) -> bool {
    stream
        .and_then(|st| st.text.as_deref())
        .is_some_and(|t| t.contains(needle))
}

async fn try_connect_addr(
    addr: SocketAddr,
    timeout: Duration,
    ct: Option<&CancellationToken>,
) -> bool {
    let fut = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr));
    let res = if let Some(ct) = ct {
        tokio::select! {
            biased;
            _ = ct.cancelled() => return false,
            r = fut => r,
        }
    } else {
        fut.await
    };
    matches!(res, Ok(Ok(_stream)))
}

/// Single dual-stack (`127.0.0.1` then `[::1]`) loopback TCP probe guarded against false positives
/// when the session process has already exited or crashes (`EADDRINUSE`) during startup.
pub(in crate::terminal::session) async fn probe_loopback_port_once(
    s: &Session,
    port: u16,
    deadline: tokio::time::Instant,
    ct: Option<&CancellationToken>,
) -> bool {
    if ct.is_some_and(CancellationToken::is_cancelled) || !s.is_process_alive_for_port_probe() {
        return false;
    }
    let single_budget = Duration::from_millis(PORT_PROBE_TIMEOUT_MS);
    let now_v4 = tokio::time::Instant::now();
    let allow_expired_initial_probe = now_v4 >= deadline;
    let v4_timeout = if deadline > now_v4 {
        single_budget.min(deadline - now_v4)
    } else {
        single_budget
    };
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut connected = try_connect_addr(v4, v4_timeout, ct).await;

    if !connected
        && !ct.is_some_and(CancellationToken::is_cancelled)
        && s.is_process_alive_for_port_probe()
    {
        let now_v6 = tokio::time::Instant::now();
        if deadline > now_v6 || allow_expired_initial_probe {
            let v6_timeout = if deadline > now_v6 {
                single_budget.min(deadline - now_v6)
            } else {
                single_budget
            };
            let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
            connected = try_connect_addr(v6, v6_timeout, ct).await;
        }
    }

    if !connected {
        return false;
    }
    if !s.is_process_alive_for_port_probe() {
        return false;
    }
    // Brief anti-race check: if the child died right as `connect` hit a pre-existing external
    // listener (`EADDRINUSE`), `s.changed` / `exited_signal` fires within milliseconds.
    let max_grace = Duration::from_millis(30);
    let grace = if allow_expired_initial_probe {
        max_grace
    } else {
        deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .clamp(Duration::from_millis(5), max_grace)
    };
    let notified = s.changed.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let start = tokio::time::Instant::now();
    loop {
        if !s.is_process_alive_for_port_probe() || ct.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        let elapsed = start.elapsed();
        if elapsed >= grace {
            break;
        }
        let rem = grace - elapsed;
        if let Some(ct) = ct {
            tokio::select! {
                biased;
                _ = ct.cancelled() => return false,
                _ = tokio::time::timeout(rem, notified.as_mut()) => {}
            }
        } else {
            let _ = tokio::time::timeout(rem, notified.as_mut()).await;
        }
        // Re-arm for any remaining slice if woken by stdout/stderr rather than exit.
        notified.set(s.changed.notified());
        notified.as_mut().enable();
    }
    s.is_process_alive_for_port_probe()
}
