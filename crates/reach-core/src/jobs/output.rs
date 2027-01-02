use super::{LivePreview, StreamStats, now};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

fn strip_leading_utf8_continuations(buf: &mut Vec<u8>) -> usize {
    let mut lead = 0usize;
    while lead < buf.len().min(3) && (buf[lead] & 0xC0) == 0x80 {
        lead += 1;
    }
    if lead > 0 {
        buf.drain(..lead);
    }
    lead
}

use crate::util::trim_incomplete_utf8_tail;

/// Decode command output bytes as UTF-8, falling back on Windows to the active ANSI/OEM codepage
/// (e.g. CP936 GBK on Chinese Windows) so localized error messages remain human-readable while
/// still flagging `encoding_errors = true` to indicate non-UTF-8 raw bytes.
pub fn decode_text_bytes(bytes: &[u8]) -> (String, bool) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_owned(), false);
    }
    #[cfg(windows)]
    if let Some(decoded) = decode_windows_codepage(bytes) {
        return (decoded, true);
    }
    (String::from_utf8_lossy(bytes).into_owned(), true)
}

/// Zero-copy UTF-8 ownership transfer variant of `decode_text_bytes`.
pub fn decode_text_vec(bytes: Vec<u8>) -> (String, bool) {
    match String::from_utf8(bytes) {
        Ok(s) => (s, false),
        Err(err) => {
            let raw = err.into_bytes();
            #[cfg(windows)]
            if let Some(decoded) = decode_windows_codepage(&raw) {
                return (decoded, true);
            }
            (String::from_utf8_lossy(&raw).into_owned(), true)
        }
    }
}

#[cfg(windows)]
fn decode_windows_codepage(bytes: &[u8]) -> Option<String> {
    const CP_ACP: u32 = 0;
    const CP_OEMCP: u32 = 1;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            multi_byte_len: i32,
            wide_char_str: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }
    if bytes.is_empty() {
        return Some(String::new());
    }
    let len = i32::try_from(bytes.len()).ok()?;
    for cp in [CP_ACP, CP_OEMCP] {
        unsafe {
            let needed = MultiByteToWideChar(
                cp,
                MB_ERR_INVALID_CHARS,
                bytes.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    cp,
                    MB_ERR_INVALID_CHARS,
                    bytes.as_ptr(),
                    len,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    wide.truncate(written as usize);
                    return Some(String::from_utf16_lossy(&wide));
                }
            }
        }
    }
    None
}

#[inline]
fn has_bare_cr(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'\r', bytes).any(|idx| bytes.get(idx + 1) != Some(&b'\n'))
}

fn skip_osc_sequence(bytes: &[u8], start: usize) -> usize {
    // OSC: ESC ] ... (BEL | ESC \), bounded to 1024 bytes and aborting on CR/LF.
    let limit = (start + 1024).min(bytes.len());
    let mut j = start;
    while j < limit {
        if bytes[j] == 0x07 {
            return j + 1;
        }
        if bytes[j] == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
            return j + 2;
        }
        if bytes[j] == b'\n' || bytes[j] == b'\r' {
            break;
        }
        j += 1;
    }
    start
}

fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let Some(rel) = memchr::memchr(0x1B, &bytes[i..]) else {
            out.push_str(&input[i..]);
            break;
        };
        if rel > 0 {
            out.push_str(&input[i..i + rel]);
        }
        i += rel;
        if i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'[' => {
                    // CSI: ESC [ <params/interm 0x20..=0x3F>* <final 0x40..=0x7E>?
                    // Never swallow newlines or UTF-8 bytes on malformed/unterminated sequences.
                    i += 2;
                    while i < bytes.len() && (0x20..=0x3F).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() && (0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    continue;
                }
                b']' => {
                    i = skip_osc_sequence(bytes, i + 2);
                    continue;
                }
                b'(' | b')' | b'*' | b'+' => {
                    // 3-byte character set designation sequences such as `ESC ( B`.
                    if i + 2 < bytes.len() && (0x20..=0x7E).contains(&bytes[i + 2]) {
                        i += 3;
                    } else {
                        i += 2;
                    }
                    continue;
                }
                0x40..=0x5F => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        i += 1;
    }
    out
}

fn collapse_bare_cr(stripped: &str) -> String {
    let mut out = String::with_capacity(stripped.len());
    for segment in stripped.split_inclusive('\n') {
        let (body, ending) = if let Some(b) = segment.strip_suffix("\r\n") {
            (b, "\r\n")
        } else if let Some(b) = segment.strip_suffix('\n') {
            (b, "\n")
        } else {
            (segment, "")
        };
        if memchr::memchr(b'\r', body.as_bytes()).is_some() {
            let kept = body
                .split('\r')
                .rfind(|part| !part.is_empty())
                .unwrap_or("");
            out.push_str(kept);
            out.push_str(ending);
        } else {
            out.push_str(segment);
        }
    }
    out
}

/// Strip ANSI CSI/OSC escape sequences and collapse bare `\r` carriage-return progress-bar
/// overwrites (preserving normal `\r\n` newlines) for clean LLM text output; raw log bytes
/// remain untouched on disk.
pub fn clean_terminal_noise(input: &str) -> String {
    let bytes = input.as_bytes();
    let has_esc = memchr::memchr(0x1B, bytes).is_some();
    let bare_cr = has_bare_cr(bytes);
    if !has_esc && !bare_cr {
        return input.to_owned();
    }
    // Pass 1: strip ANSI CSI / OSC / short ESC sequences using SIMD jump between ESC bytes.
    let stripped: std::borrow::Cow<'_, str> = if has_esc {
        std::borrow::Cow::Owned(strip_ansi_escapes(input))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    if !has_bare_cr(stripped.as_bytes()) {
        return stripped.into_owned();
    }
    // Pass 2: collapse bare `\r` progress overwrites while preserving ordinary `\r\n`.
    collapse_bare_cr(&stripped)
}

fn read_tail_snippet(path: &Path, max_bytes: usize) -> String {
    let Ok(mut f) = fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    let len = meta.len();
    if len == 0 {
        return String::new();
    }
    let start = len.saturating_sub(max_bytes as u64);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = vec![0u8; (len - start) as usize];
    let Ok(n) = f.read(&mut buf) else {
        return String::new();
    };
    buf.truncate(n);
    if start > 0 {
        strip_leading_utf8_continuations(&mut buf);
    }
    let trimmed = trim_incomplete_utf8_tail(&buf);
    let slice = if trimmed.is_empty() { &buf } else { trimmed };
    clean_terminal_noise(&decode_text_bytes(slice).0)
}

pub(super) fn read_live_preview(
    stdout_path: &Path,
    stderr_path: &Path,
    streams: [Option<StreamStats>; 2],
    submitted_ms: u64,
) -> LivePreview {
    const LIVE_TAIL_BYTES: usize = 2048;
    let stdout_bytes = streams[0].map_or_else(
        || fs::metadata(stdout_path).map_or(0, |m| m.len()),
        |s| s.total,
    );
    let stderr_bytes = streams[1].map_or_else(
        || fs::metadata(stderr_path).map_or(0, |m| m.len()),
        |s| s.total,
    );
    LivePreview {
        elapsed_ms: now().saturating_sub(submitted_ms),
        stdout_bytes,
        stderr_bytes,
        stdout_tail: if stdout_bytes > 0 {
            read_tail_snippet(stdout_path, LIVE_TAIL_BYTES)
        } else {
            String::new()
        },
        stderr_tail: if stderr_bytes > 0 {
            read_tail_snippet(stderr_path, LIVE_TAIL_BYTES)
        } else {
            String::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_terminal_noise_handles_malformed_csi_osc_and_charset_sequences() {
        // Malformed CSI must not swallow newline or UTF-8 text.
        assert_eq!(clean_terminal_noise("\x1b[12\n中文"), "\n中文");
        assert_eq!(clean_terminal_noise("\x1b[12中文"), "中文");
        // Unterminated OSC aborts on newline and does not swallow subsequent lines.
        assert_eq!(
            clean_terminal_noise("\x1b]0;unterminated\nkept line"),
            "0;unterminated\nkept line"
        );
        // Unterminated OSC longer than 1024 bytes aborts cleanly.
        let long_osc = format!("\x1b]{}", "a".repeat(1200));
        assert_eq!(clean_terminal_noise(&long_osc), "a".repeat(1200));
        // 3-byte charset designation `ESC ( B` is stripped cleanly.
        assert_eq!(clean_terminal_noise("\x1b(Bhello\x1b)0world"), "helloworld");
    }
}
