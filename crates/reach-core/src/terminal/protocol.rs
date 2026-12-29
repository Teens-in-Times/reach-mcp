use super::session::Session;
use crate::{
    error::{Failure, Result},
    types::{Key, ProcSendArgs},
};
use serde::Serialize;
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) enum KeyAction {
    Key(Key),
    Ctrl(u8),
    Alt(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct NormalizedInput {
    pub(super) text: Option<String>,
    pub(super) paste: bool,
    pub(super) key: Option<KeyAction>,
    pub(super) eof: bool,
}

pub(super) fn parse_key(raw: &str) -> Result<KeyAction> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Failure::invalid("key must not be empty"));
    }
    if trimmed.len() >= 4
        && trimmed.as_bytes()[..3].eq_ignore_ascii_case(b"alt")
        && matches!(trimmed.as_bytes()[3], b'+' | b'_')
    {
        let bytes = &trimmed.as_bytes()[4..];
        if bytes.len() == 1 && bytes[0].is_ascii_graphic() {
            return Ok(KeyAction::Alt(bytes[0]));
        }
        return Err(Failure::invalid(
            "alt key must be a single printable ASCII character",
        ));
    }
    let s = trimmed.to_ascii_lowercase();
    let mapped = match s.as_str() {
        "enter" | "return" | "cr" => Some(KeyAction::Key(Key::Enter)),
        "tab" => Some(KeyAction::Key(Key::Tab)),
        "shift+tab" | "shift_tab" | "backtab" => Some(KeyAction::Key(Key::ShiftTab)),
        "space" => Some(KeyAction::Key(Key::Space)),
        "backspace" | "bs" => Some(KeyAction::Key(Key::Backspace)),
        "esc" | "escape" => Some(KeyAction::Key(Key::Escape)),
        "up" => Some(KeyAction::Key(Key::Up)),
        "down" => Some(KeyAction::Key(Key::Down)),
        "left" => Some(KeyAction::Key(Key::Left)),
        "right" => Some(KeyAction::Key(Key::Right)),
        "home" => Some(KeyAction::Key(Key::Home)),
        "end" => Some(KeyAction::Key(Key::End)),
        "delete" | "del" => Some(KeyAction::Key(Key::Delete)),
        "pageup" | "page_up" | "pgup" => Some(KeyAction::Key(Key::PageUp)),
        "pagedown" | "page_down" | "pgdn" => Some(KeyAction::Key(Key::PageDown)),
        "f1" => Some(KeyAction::Key(Key::F1)),
        "f2" => Some(KeyAction::Key(Key::F2)),
        "f3" => Some(KeyAction::Key(Key::F3)),
        "f4" => Some(KeyAction::Key(Key::F4)),
        "f5" => Some(KeyAction::Key(Key::F5)),
        "f6" => Some(KeyAction::Key(Key::F6)),
        "f7" => Some(KeyAction::Key(Key::F7)),
        "f8" => Some(KeyAction::Key(Key::F8)),
        "f9" => Some(KeyAction::Key(Key::F9)),
        "f10" => Some(KeyAction::Key(Key::F10)),
        "f11" => Some(KeyAction::Key(Key::F11)),
        "f12" => Some(KeyAction::Key(Key::F12)),
        _ => None,
    };
    if let Some(hit) = mapped {
        return Ok(hit);
    }
    if let Some(rest) = s.strip_prefix("ctrl+").or_else(|| s.strip_prefix("ctrl_")) {
        let bytes = rest.as_bytes();
        if bytes.len() == 1 && bytes[0].is_ascii_lowercase() {
            return Ok(KeyAction::Ctrl(bytes[0]));
        }
        return Err(Failure::invalid(
            "ctrl key must be a single ASCII letter (a-z)",
        ));
    }
    Err(Failure::invalid(format!("Unknown terminal key: {raw}")))
}

impl ProcSendArgs {
    pub(super) fn has_input(&self) -> bool {
        self.text.is_some() || self.key.is_some() || self.eof
    }

    pub(super) fn normalize_input(&self) -> Result<NormalizedInput> {
        if self.ctrl && self.alt {
            return Err(Failure::invalid(
                "Cannot combine `ctrl: true` and `alt: true`",
            ));
        }
        if self.text.is_none() && self.paste {
            return Err(Failure::invalid(
                "`paste: true` is only allowed with `text`",
            ));
        }
        let mut text = self.text.clone();
        let key = match self.key.as_deref() {
            Some(k) if self.ctrl => {
                let lower = k.trim().to_ascii_lowercase();
                if lower.starts_with("ctrl+") || lower.starts_with("ctrl_") {
                    Some(parse_key(&lower)?)
                } else {
                    Some(parse_key(&format!("ctrl+{lower}"))?)
                }
            }
            Some(k) if self.alt => {
                let trimmed = k.trim();
                if trimmed.len() >= 4 && trimmed.as_bytes()[..3].eq_ignore_ascii_case(b"alt") {
                    Some(parse_key(trimmed)?)
                } else {
                    Some(parse_key(&format!("alt+{trimmed}"))?)
                }
            }
            Some(k) => Some(parse_key(k)?),
            None if self.ctrl || self.alt => {
                let Some(t) = text.take() else {
                    return Err(Failure::invalid(
                        "`ctrl`/`alt` modifiers require `key` or single-character `text`",
                    ));
                };
                if self.paste {
                    return Err(Failure::invalid(
                        "`paste: true` cannot be combined with `ctrl`/`alt` modifiers on `text`",
                    ));
                }
                let trimmed = t.trim();
                if self.ctrl {
                    Some(parse_key(&format!(
                        "ctrl+{}",
                        trimmed.to_ascii_lowercase()
                    ))?)
                } else {
                    Some(parse_key(&format!("alt+{trimmed}"))?)
                }
            }
            None => None,
        };
        Ok(NormalizedInput {
            text,
            paste: self.paste,
            key,
            eof: self.eof,
        })
    }
}

/// Windows ConPTY 4-condition narrow guardrail:
/// only when `is_windows && is_pty && !paste` and `text` contains `\n`,
/// normalize `\r\n` and bare `\n` to `\r` (Enter).
/// Never touches Linux/macOS PTYs, `pty: false` pipes, `paste: true`, or `key: "ctrl+j"`.
#[cfg(test)]
pub(super) fn normalize_windows_conpty_text(
    is_windows: bool,
    is_pty: bool,
    paste: bool,
    text: &str,
) -> Option<String> {
    normalize_windows_conpty_text_stateful(is_windows, is_pty, paste, text, false).0
}

/// Stateful Windows ConPTY 4-condition narrow guardrail:
/// tracks whether the previous chunk ended with `\r` so a `\r\n` split across
/// consecutive `proc_send` calls coalesces into a single `\r` instead of `\r\r`.
#[cfg(test)]
pub(super) fn normalize_windows_conpty_text_stateful(
    is_windows: bool,
    is_pty: bool,
    paste: bool,
    text: &str,
    prev_ended_cr: bool,
) -> (Option<String>, bool) {
    let (out, next_ended_cr, _) =
        normalize_windows_conpty_text_detailed(is_windows, is_pty, paste, text, prev_ended_cr);
    (out, next_ended_cr)
}

/// Same as `normalize_windows_conpty_text_stateful`, plus whether a newline (`\n`/`\r\n`)
/// was actually rewritten (false when only `\x08` Backspace was rewritten).
pub(super) fn normalize_windows_conpty_text_detailed(
    is_windows: bool,
    is_pty: bool,
    paste: bool,
    text: &str,
    prev_ended_cr: bool,
) -> (Option<String>, bool, bool) {
    if !is_windows || !is_pty || paste {
        return (None, false, false);
    }
    let strip_leading_lf = prev_ended_cr && text.starts_with('\n');
    let next_ended_cr = text.ends_with('\r');
    let has_lf = strip_leading_lf || text.contains('\n');
    let has_bs = text.contains('\x08');
    if !has_lf && !has_bs {
        return (None, next_ended_cr, false);
    }
    let src = if strip_leading_lf { &text[1..] } else { text };
    let mut out = if has_lf {
        src.replace("\r\n", "\r").replace('\n', "\r")
    } else {
        src.to_string()
    };
    if has_bs {
        out = out.replace('\x08', "\x7f");
    }
    (Some(out), next_ended_cr, has_lf)
}

pub(super) fn encode(input: &NormalizedInput, s: &Session) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(text) = &input.text {
        if input.paste && text.contains("\x1b[201~") {
            return Err(Failure::invalid(
                "Bracketed paste text must not contain paste-end sequence",
            ));
        }
        let bracketed = input.paste && s.bracketed_paste.load(Ordering::Acquire);
        if bracketed {
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
        } else {
            out.extend_from_slice(text.as_bytes());
        }
    }
    if let Some(key) = &input.key {
        match key {
            KeyAction::Ctrl(letter) => out.push((*letter - b'a') + 1),
            KeyAction::Alt(ch) => out.extend_from_slice(&[0x1b, *ch]),
            KeyAction::Key(key) => {
                let application_cursor = matches!(
                    key,
                    Key::Up | Key::Down | Key::Right | Key::Left | Key::Home | Key::End
                ) && s.application_cursor.load(Ordering::Acquire);
                let bytes: &[u8] = match key {
                    Key::Up if application_cursor => b"\x1bOA",
                    Key::Down if application_cursor => b"\x1bOB",
                    Key::Right if application_cursor => b"\x1bOC",
                    Key::Left if application_cursor => b"\x1bOD",
                    Key::Home if application_cursor => b"\x1bOH",
                    Key::End if application_cursor => b"\x1bOF",
                    Key::Enter => b"\r",
                    Key::Tab => b"\t",
                    Key::ShiftTab => b"\x1b[Z",
                    Key::Space => b" ",
                    Key::Backspace => b"\x7f",
                    Key::Escape => b"\x1b",
                    Key::Up => b"\x1b[A",
                    Key::Down => b"\x1b[B",
                    Key::Right => b"\x1b[C",
                    Key::Left => b"\x1b[D",
                    Key::Home => b"\x1b[H",
                    Key::End => b"\x1b[F",
                    Key::Delete => b"\x1b[3~",
                    Key::PageUp => b"\x1b[5~",
                    Key::PageDown => b"\x1b[6~",
                    Key::F1 => b"\x1bOP",
                    Key::F2 => b"\x1bOQ",
                    Key::F3 => b"\x1bOR",
                    Key::F4 => b"\x1bOS",
                    Key::F5 => b"\x1b[15~",
                    Key::F6 => b"\x1b[17~",
                    Key::F7 => b"\x1b[18~",
                    Key::F8 => b"\x1b[19~",
                    Key::F9 => b"\x1b[20~",
                    Key::F10 => b"\x1b[21~",
                    Key::F11 => b"\x1b[23~",
                    Key::F12 => b"\x1b[24~",
                };
                out.extend_from_slice(bytes);
            }
        }
    }
    if out.len() > 8192 {
        return Err(Failure::new(
            crate::error::Code::InvalidArguments,
            "Process input exceeds 8 KiB",
            "Split into chunks <= 8 KiB or write a script via tools.write and execute it.",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::normalize_windows_conpty_text_stateful;

    #[test]
    fn stateful_conpty_cr_coalesces_split_crlf() {
        let (r1, ended_cr1) =
            normalize_windows_conpty_text_stateful(true, true, false, "echo hi\r", false);
        assert_eq!(r1, None);
        assert!(ended_cr1);

        let (r2, ended_cr2) =
            normalize_windows_conpty_text_stateful(true, true, false, "\n", ended_cr1);
        assert_eq!(r2.as_deref(), Some(""));
        assert!(!ended_cr2);

        // Leading LF stripped and remaining lines still normalized.
        let (r3, ended_cr3) =
            normalize_windows_conpty_text_stateful(true, true, false, "\nnext\r\n", true);
        assert_eq!(r3.as_deref(), Some("next\r"));
        assert!(!ended_cr3);

        // Paste mode clears state and never rewrites.
        let (r4, ended_cr4) = normalize_windows_conpty_text_stateful(true, true, true, "\n", true);
        assert_eq!(r4, None);
        assert!(!ended_cr4);
    }

    #[test]
    fn conpty_bs_normalized_only_on_windows_pty_non_paste() {
        let (win_pty, ended_cr) =
            normalize_windows_conpty_text_stateful(true, true, false, "ab\x08c", false);
        assert_eq!(win_pty.as_deref(), Some("ab\x7fc"));
        assert!(!ended_cr);

        let (bs_only, _, nl_bs_only) =
            super::normalize_windows_conpty_text_detailed(true, true, false, "ab\x08c", false);
        assert_eq!(bs_only.as_deref(), Some("ab\x7fc"));
        assert!(!nl_bs_only);

        let (nl_and_bs, _, nl_both) =
            super::normalize_windows_conpty_text_detailed(true, true, false, "a\x08\r\nb", false);
        assert_eq!(nl_and_bs.as_deref(), Some("a\x7f\rb"));
        assert!(nl_both);

        let (win_pty_lf, _) =
            normalize_windows_conpty_text_stateful(true, true, false, "a\x08\r\nb\x08", false);
        assert_eq!(win_pty_lf.as_deref(), Some("a\x7f\rb\x7f"));

        let (win_pty_paste, _) =
            normalize_windows_conpty_text_stateful(true, true, true, "ab\x08c", false);
        assert_eq!(win_pty_paste, None);

        let (win_pipe, _) =
            normalize_windows_conpty_text_stateful(true, false, false, "ab\x08c", false);
        assert_eq!(win_pipe, None);

        let (non_win_pty, _) =
            normalize_windows_conpty_text_stateful(false, true, false, "ab\x08c", false);
        assert_eq!(non_win_pty, None);
    }
}
