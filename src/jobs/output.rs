use super::{LivePreview, Report, StreamStats, now};
use crate::{
    error::{Code, Failure, Result},
    util::is_false,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputEncoding {
    #[default]
    Text,
    Base64,
}
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Data {
    Text {
        text: String,
        #[serde(skip_serializing_if = "is_false")]
        encoding_errors: bool,
    },
    Base64 {
        data_base64: String,
    },
}
#[derive(Debug, Serialize)]
pub struct Page {
    #[serde(flatten)]
    pub data: Data,
    pub next_offset: u64,
    pub available_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "is_false")]
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}
#[derive(Debug, Serialize)]
pub struct OutputPages {
    pub stdout: Page,
    pub stderr: Page,
}
#[derive(Debug)]
pub struct PollReport {
    pub task: Report,
    pub output: OutputPages,
}
impl Serialize for PollReport {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct WirePollReport<'a> {
            task_id: uuid::Uuid,
            tool: crate::operation::Kind,
            status: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit_code: Option<i32>,
            output: &'a OutputPages,
            #[serde(skip_serializing_if = "Option::is_none")]
            error_context: Option<&'a [crate::context::ErrorSnippet]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a Failure>,
        }
        let cmd = self.task.phase.command();
        let error_context = cmd
            .map(|c| c.error_context.as_slice())
            .filter(|s| !s.is_empty());
        let error = match &self.task.phase {
            super::Phase::Failed { error, .. }
            | super::Phase::Interrupted { error }
            | super::Phase::Unknown { error, .. } => Some(error),
            _ => None,
        };
        WirePollReport {
            task_id: self.task.task_id,
            tool: self.task.tool,
            status: super::wire_status(self.task.tool, self.task.phase.status()),
            exit_code: cmd.and_then(|c| c.exit_code),
            output: &self.output,
            error_context,
            error,
        }
        .serialize(serializer)
    }
}
/// Trim up to 3 trailing bytes if they form an incomplete UTF-8 sequence split
/// across a chunk boundary, even when earlier bytes contain invalid UTF-8 (e.g. OEM output).
pub(crate) fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    if len == 0 {
        return bytes;
    }
    let start = len.saturating_sub(3);
    for i in (start..len).rev() {
        let b = bytes[i];
        if b < 0x80 {
            return bytes;
        }
        if (b & 0xC0) != 0x80 {
            let expected = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return bytes;
            };
            if len - i < expected
                && std::str::from_utf8(&bytes[i..]).is_err_and(|e| e.error_len().is_none())
            {
                return &bytes[..i];
            }
            return bytes;
        }
    }
    bytes
}

pub(super) fn page(
    path: &Path,
    requested_offset: Option<u64>,
    limit: usize,
    tail: bool,
    stats: Option<StreamStats>,
    encoding: OutputEncoding,
    running: bool,
) -> Result<Page> {
    let mut file = match fs::File::open(path) {
        Ok(f) => Some(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if file.is_none() && stats.is_some_and(|s| s.total > 0 || s.stored > 0) {
        return Err(Failure::new(
            Code::OutputExpired,
            "Task output log is no longer available",
            "The output log was removed or expired.",
        ));
    }
    let len = file
        .as_ref()
        .map(|f| f.metadata())
        .transpose()?
        .map_or(0, |m| m.len());
    let (mut offset, from_tail) = match requested_offset {
        Some(o) => (o, false),
        None if tail => (len.saturating_sub(limit as u64), true),
        None => (0, false),
    };
    if offset > len {
        return Err(Failure::new(
            Code::CursorInvalid,
            "Output offset exceeds retained log length",
            "Use a cursor returned by this task. Expired output is not reset to offset zero.",
        ));
    }
    let mut data = vec![0; limit];
    let mut n = 0usize;
    if let Some(f) = file.as_mut() {
        f.seek(SeekFrom::Start(offset))?;
        while n < limit {
            match f.read(&mut data[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    data.truncate(n);
    if from_tail && offset > 0 && matches!(encoding, OutputEncoding::Text) {
        let mut lead = 0usize;
        while lead < data.len().min(3) && (data[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
        if lead > 0 {
            data.drain(..lead);
            offset += lead as u64;
        }
    }
    if matches!(encoding, OutputEncoding::Text) && (offset + (data.len() as u64) < len || running) {
        let trimmed = trim_incomplete_utf8_tail(&data).len();
        if trimmed > 0 || (running && offset + (data.len() as u64) >= len) {
            data.truncate(trimmed);
        }
    }
    let next_offset = offset + data.len() as u64;
    let available = len.max(next_offset);
    let data = match encoding {
        OutputEncoding::Text => {
            let (raw_text, encoding_errors) = decode_text_bytes(&data);
            Data::Text {
                encoding_errors,
                text: clean_terminal_noise(&raw_text),
            }
        }
        OutputEncoding::Base64 => Data::Base64 {
            data_base64: base64::engine::general_purpose::STANDARD.encode(data),
        },
    };
    Ok(Page {
        data,
        next_offset,
        available_bytes: available,
        total_bytes: stats.map(|s| s.total.max(available)),
        has_more: next_offset < available,
        truncated: stats.map(|s| s.total > s.stored),
    })
}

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

/// Strip ANSI CSI/OSC escape sequences and collapse bare `\r` carriage-return progress-bar
/// overwrites (preserving normal `\r\n` newlines) for clean LLM text output; raw log bytes
/// remain untouched for `Poll(encoding="base64")`.
pub fn clean_terminal_noise(input: &str) -> String {
    let bytes = input.as_bytes();
    let has_esc = memchr::memchr(0x1B, bytes).is_some();
    let has_bare_cr =
        memchr::memchr_iter(b'\r', bytes).any(|idx| bytes.get(idx + 1) != Some(&b'\n'));
    if !has_esc && !has_bare_cr {
        return input.to_owned();
    }
    // Pass 1: strip ANSI CSI / OSC / short ESC sequences using SIMD jump between ESC bytes.
    let stripped: std::borrow::Cow<'_, str> = if has_esc {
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
                        // OSC: ESC ] ... (BEL | ESC \), bounded to 1024 bytes and aborting on CR/LF.
                        let start = i + 2;
                        let limit = (start + 1024).min(bytes.len());
                        let mut j = start;
                        let mut terminated = false;
                        while j < limit {
                            if bytes[j] == 0x07 {
                                j += 1;
                                terminated = true;
                                break;
                            }
                            if bytes[j] == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                                j += 2;
                                terminated = true;
                                break;
                            }
                            if bytes[j] == b'\n' || bytes[j] == b'\r' {
                                break;
                            }
                            j += 1;
                        }
                        i = if terminated { j } else { start };
                        continue;
                    }
                    b'(' | b')' | b'*' | b'+' => {
                        // 3-byte character set designation sequences such as `ESC ( B`.
                        if i + 2 < bytes.len() && bytes[i + 2].is_ascii() {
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
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let sbytes = stripped.as_bytes();
    if !memchr::memchr_iter(b'\r', sbytes).any(|idx| sbytes.get(idx + 1) != Some(&b'\n')) {
        return stripped.into_owned();
    }
    // Pass 2: collapse bare `\r` progress overwrites while preserving ordinary `\r\n`.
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
        let mut lead = 0usize;
        while lead < buf.len().min(3) && (buf[lead] & 0xC0) == 0x80 {
            lead += 1;
        }
        if lead > 0 {
            buf.drain(..lead);
        }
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
    fn page_defers_incomplete_multibyte_utf8_at_running_tail() {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("out.log");
        // Write only the first 2 bytes of 3-byte UTF-8 '中' (0xE4, 0xB8, 0xAD).
        fs::write(&log, [0xE4u8, 0xB8]).unwrap();
        let p = page(
            &log,
            Some(0),
            64,
            false,
            Some(StreamStats {
                total: 2,
                stored: 2,
            }),
            OutputEncoding::Text,
            true,
        )
        .unwrap();
        assert_eq!(p.next_offset, 0);
        assert_eq!(p.available_bytes, 2);
        assert_eq!(p.total_bytes, Some(2));
        assert!(matches!(
            p.data,
            Data::Text {
                ref text,
                encoding_errors: false
            } if text.is_empty()
        ));

        // Once the final byte arrives, reading from offset 0 yields '中' cleanly.
        fs::write(&log, "中").unwrap();
        let p2 = page(
            &log,
            Some(0),
            64,
            false,
            Some(StreamStats {
                total: 3,
                stored: 3,
            }),
            OutputEncoding::Text,
            true,
        )
        .unwrap();
        assert_eq!(p2.next_offset, 3);
        assert!(matches!(
            p2.data,
            Data::Text {
                ref text,
                encoding_errors: false
            } if text == "中"
        ));
    }

    #[test]
    fn page_returns_output_expired_when_missing_log_had_output() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("missing.log");
        let err = page(
            &missing,
            Some(0),
            64,
            false,
            Some(StreamStats {
                total: 10,
                stored: 10,
            }),
            OutputEncoding::Text,
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, Code::OutputExpired);
    }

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
