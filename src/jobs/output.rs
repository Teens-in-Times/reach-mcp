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
#[derive(Debug, Serialize)]
pub struct PollReport {
    #[serde(flatten)]
    pub task: Report,
    pub output: OutputPages,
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
    let n = if let Some(f) = file.as_mut() {
        f.seek(SeekFrom::Start(offset))?;
        f.read(&mut data)?
    } else {
        0
    };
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
        if trimmed > 0 {
            data.truncate(trimmed);
        }
    }
    let next_offset = offset + data.len() as u64;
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
        available_bytes: len,
        total_bytes: stats.map(|s| s.total),
        has_more: next_offset < len,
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
                        // CSI: ESC [ <params 0x30..=0x3F>* <interm 0x20..=0x2F>* <final 0x40..=0x7E>
                        i += 2;
                        while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() {
                            i += 1;
                        }
                        continue;
                    }
                    b']' => {
                        // OSC: ESC ] ... (BEL | ESC \)
                        i += 2;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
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
