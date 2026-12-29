// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Structured `wait_for` predicate parser and matchers (`@exit`, `port:<N>`, `/pattern/ims`,
//! and backward-compatible literal substrings).

use super::*;
use crate::terminal_output::{Output, Screen, Stream};
use regex::{Regex, RegexBuilder};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, OnceLock},
};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_regex_distinguishes_unix_paths_escaped_slashes_and_flags() {
        for literal_path in [
            "/usr/bin/python",
            "/tmp/foo/i",
            "/var/log/m",
            "/opt/app/s",
            "/etc/conf/ims",
            "/bin/ii",
            "plain_substring",
        ] {
            match parse_wait_for(Some(literal_path)).expect("must parse as literal") {
                Some(WaitPredicate::Literal(lit)) => assert_eq!(lit, literal_path),
                other => panic!(
                    "expected Literal for {literal_path:?}, got {}",
                    other.is_some()
                ),
            }
        }

        match parse_wait_for(Some(r"/\/api\/v1\/ready/i")).expect("escaped slash regex") {
            Some(WaitPredicate::Regex(c)) => assert!(c.regex.is_match("/API/V1/READY")),
            _ => panic!("expected Regex"),
        }
        match parse_wait_for(Some(r"/^PROMPT>\s*$/im")).expect("multiline crlf regex") {
            Some(WaitPredicate::Regex(c)) => {
                assert!(c.multiline_window);
                assert!(
                    c.regex.is_match(
                        "header\r\nnprompt> \r\n"
                            .replace("nprompt", "prompt")
                            .as_str()
                    )
                );
            }
            _ => panic!("expected Regex"),
        }
        assert!(parse_wait_for(Some("//")).is_err());
        assert!(parse_wait_for(Some("/[unclosed/")).is_err());
        assert!(parse_wait_for(Some("port:0")).is_err());
        assert!(parse_wait_for(Some("port:65536")).is_err());
    }

    #[test]
    fn strip_ansi_with_offset_preserves_multibyte_utf8_across_cursor() {
        // "\x1b[32m你好\x1b[0m" -> '你' (3 bytes: E4 BD A0), '好' (3 bytes: E5 A5 BD)
        let raw = "\x1b[32m你好世界\x1b[0m".as_bytes();
        // Offset 5 is start of '你', offset 8 is start of '好', offset 9 & 10 are interior bytes of '好'!
        for interior in [8usize, 9, 10] {
            let (clean, min_pos) = strip_ansi_bytes_with_offset(raw, interior);
            assert_eq!(clean, "你好世界");
            assert!(!clean.contains('\u{FFFD}'));
            // Snaps cleanly to start of '好' (byte 3 in "你好世界")!
            assert_eq!(min_pos, "你".len());
        }
        // Offset 11 is start of '世' -> '好' was fully pre-cursor so min_pos == "你好".len() == 6
        let (clean_after, min_after) = strip_ansi_bytes_with_offset(raw, 11);
        assert_eq!(clean_after, "你好世界");
        assert_eq!(min_after, "你好".len());
    }

    #[test]
    fn regex_cache_evicts_over_32_and_skips_patterns_over_1kib() {
        for idx in 0..40 {
            let pat = format!("/token_{idx}_\\d+/");
            assert!(matches!(
                parse_wait_for(Some(&pat)).unwrap(),
                Some(WaitPredicate::Regex(_))
            ));
        }
        let store = WAIT_REGEX_CACHE
            .get_or_init(|| Mutex::new(hashlink::LruCache::new(WAIT_FOR_CACHE_MAX)));
        assert!(lock_or_recover(store).len() <= 32);

        let large_pat = format!("/{}/", "a".repeat(1_100));
        assert!(large_pat.len() > 1_024);
        assert!(matches!(
            parse_wait_for(Some(&large_pat)).unwrap(),
            Some(WaitPredicate::Regex(_))
        ));
        assert!(
            !lock_or_recover(store).contains_key(&large_pat),
            "> 1 KiB pattern must not be cached"
        );
    }

    #[test]
    fn bug19_zero_width_regex_never_matches_stale_pre_cursor_or_ansi_only_post_cursor_bytes() {
        let mut out = Output::new(24, 80, 64 * 1024);
        let _ = out.push(b"stale prompt line\n");
        let min_cursor = out.end();
        let mut scan_anchor = min_cursor;

        for raw_pat in ["/$/m", r"/\b/", "/a*/", r"/\z/"] {
            let Some(WaitPredicate::Regex(compiled)) = parse_wait_for(Some(raw_pat)).unwrap()
            else {
                panic!("expected regex for {raw_pat}");
            };
            assert!(
                !scan_output_regex(&out, &compiled, min_cursor, &mut scan_anchor, true),
                "zero new bytes at min_cursor must NOT match {raw_pat}"
            );
        }

        // Invisible post-cursor ANSI sequence (zero visible stripped chars) must also not false-match.
        let _ = out.push(b"\x1b[0m");
        let Some(WaitPredicate::Regex(eol_re)) = parse_wait_for(Some("/$/m")).unwrap() else {
            panic!("expected regex");
        };
        assert!(
            !scan_output_regex(&out, &eol_re, min_cursor, &mut scan_anchor, true),
            "post-cursor ANSI-only bytes must not match stale line end"
        );

        // Once real visible post-cursor text arrives, zero-width and line-end regexes match promptly.
        let _ = out.push(b"fresh\n");
        assert!(scan_output_regex(
            &out,
            &eol_re,
            min_cursor,
            &mut scan_anchor,
            true
        ));
    }

    #[test]
    fn regex_window_handles_ring_wraparound_eviction_and_split_utf8_deferral() {
        // Small 48-byte ring buffer forces continuous eviction + wraparound across ANSI & 4-byte UTF-8.
        let mut out = Output::new(24, 80, 48);
        for i in 0..15 {
            out.push(format!("\x1b[33mstep-{i:02}\x1b[0m\r\n").as_bytes());
        }
        let stale_min_cursor = 10u64; // evicted long ago (`out.end() > 200`, `start = end - 48`)
        let mut anchor = stale_min_cursor;
        let mut reused_buf = Vec::new();

        let Some(WaitPredicate::Regex(emoji_re)) =
            parse_wait_for(Some(r"/部署完成🚀:\d+/")).unwrap()
        else {
            panic!("expected regex");
        };

        // Push "部署完成" + first 2 bytes of 4-byte '🚀' ([0xF0, 0x9F, 0x9A, 0x80]).
        out.push("部署完成".as_bytes());
        out.push(&[0xF0, 0x9F]);
        let meta1 =
            prepare_regex_window(&out, &emoji_re, stale_min_cursor, anchor, &mut reused_buf)
                .expect("window must be non-empty");
        assert!(!eval_regex_window(
            &reused_buf,
            meta1,
            &emoji_re,
            stale_min_cursor,
            &mut anchor,
            true
        ));
        // Anchor must hold back the 2 incomplete UTF-8 lead/continuation bytes.
        assert_eq!(anchor, out.end() - 2);

        // Push remaining 2 bytes of '🚀' + ANSI color + ":42\r\n" -> must match cleanly without U+FFFD!
        out.push(&[0x9A, 0x80]);
        out.push(b"\x1b[32m:42\x1b[0m\r\n");
        let meta2 =
            prepare_regex_window(&out, &emoji_re, stale_min_cursor, anchor, &mut reused_buf)
                .expect("window must be non-empty");
        assert!(eval_regex_window(
            &reused_buf,
            meta2,
            &emoji_re,
            stale_min_cursor,
            &mut anchor,
            true
        ));

        // When `min_cursor` equals `out.end()`, `prepare_regex_window` fast-exits with `None`.
        let at_end = out.end();
        assert!(prepare_regex_window(&out, &emoji_re, at_end, at_end, &mut reused_buf).is_none());
        assert!(reused_buf.is_empty());
    }

    #[test]
    fn perf_scan_output_regex_zero_b64_benchmark() {
        let chunk = b"\x1b[38;5;39m[2026-12-30T00:00:00Z]\x1b[0m INFO worker::pipeline step=compile status=running progress=42% \xe4\xb8\xad\xe6\x96\x87\r\n";
        let Some(WaitPredicate::Regex(single_re)) =
            parse_wait_for(Some(r"/__NEVER_MATCH_SENTINEL_\d+__/")).unwrap()
        else {
            panic!("regex");
        };
        let Some(WaitPredicate::Regex(multi_re)) =
            parse_wait_for(Some(r"/^\[2026.*__NEVER_MATCH_SENTINEL__$/ms")).unwrap()
        else {
            panic!("multiline regex");
        };
        let mut reused_buf = Vec::with_capacity(64 * 1024);

        // Benchmark A: 64 KiB ring prefilled + 500 incremental chunks with multiline regex (16 KiB lookback + chunk)
        let mut out_inc_multi = Output::new(24, 80, 64 * 1024);
        while out_inc_multi.end() < 64 * 1024 {
            out_inc_multi.push(chunk);
        }
        let min_cur_a = out_inc_multi.end();
        let mut anchor_a = min_cur_a;
        let mut lock_copy_multi = Duration::ZERO;
        let t_a = std::time::Instant::now();
        for _ in 0..500 {
            out_inc_multi.push(chunk);
            let tc = std::time::Instant::now();
            let meta = prepare_regex_window(
                &out_inc_multi,
                &multi_re,
                min_cur_a,
                anchor_a,
                &mut reused_buf,
            );
            lock_copy_multi += tc.elapsed();
            if let Some(m) = meta {
                assert!(!eval_regex_window(
                    &reused_buf,
                    m,
                    &multi_re,
                    min_cur_a,
                    &mut anchor_a,
                    true
                ));
            }
        }
        let dur_inc_multi = t_a.elapsed();

        // Benchmark B: 64 KiB ring prefilled + 500 incremental chunks with single-line regex (2 KiB lookback + chunk)
        let mut out_inc_single = Output::new(24, 80, 64 * 1024);
        while out_inc_single.end() < 64 * 1024 {
            out_inc_single.push(chunk);
        }
        let min_cur_b = out_inc_single.end();
        let mut anchor_b = min_cur_b;
        let mut lock_copy_single = Duration::ZERO;
        let t_b = std::time::Instant::now();
        for _ in 0..500 {
            out_inc_single.push(chunk);
            let tc = std::time::Instant::now();
            let meta = prepare_regex_window(
                &out_inc_single,
                &single_re,
                min_cur_b,
                anchor_b,
                &mut reused_buf,
            );
            lock_copy_single += tc.elapsed();
            if let Some(m) = meta {
                assert!(!eval_regex_window(
                    &reused_buf,
                    m,
                    &single_re,
                    min_cur_b,
                    &mut anchor_b,
                    true
                ));
            }
        }
        let dur_inc_single = t_b.elapsed();

        // Benchmark C: Full 64 KiB ring window x 500 regex scans
        let mut out_full = Output::new(24, 80, 64 * 1024);
        while out_full.end() < 64 * 1024 {
            out_full.push(chunk);
        }
        let mut lock_copy_full = Duration::ZERO;
        let t_c = std::time::Instant::now();
        for _ in 0..500 {
            let mut anchor_c = 0u64;
            let tc = std::time::Instant::now();
            let meta = prepare_regex_window(&out_full, &single_re, 0, anchor_c, &mut reused_buf);
            lock_copy_full += tc.elapsed();
            if let Some(m) = meta {
                assert!(!eval_regex_window(
                    &reused_buf,
                    m,
                    &single_re,
                    0,
                    &mut anchor_c,
                    true
                ));
            }
        }
        let dur_full_64k = t_c.elapsed();

        println!(
            "AFTER_ZERO_B64: inc_multi_500={dur_inc_multi:?} (in_lock_copy={lock_copy_multi:?}) \
             inc_single_500={dur_inc_single:?} (in_lock_copy={lock_copy_single:?}) \
             full_64k_500={dur_full_64k:?} (in_lock_copy={lock_copy_full:?})"
        );
    }
}
