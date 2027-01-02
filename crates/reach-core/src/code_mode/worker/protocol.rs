//! IPC frame wire types, bounded serialization/deserialization, and exit classification.
use super::{MAX_IPC_FRAME_BYTES, PROTOCOL_VERSION};
use crate::code_mode::{common::OutputItem, schema::ToolSpecEntry};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::io::{self, Read, Write};

const FRAME_MAGIC: [u8; 4] = *b"RCM3";
pub(super) const STATUS_BREAKPOINT: i32 = 0x8000_0003u32 as i32;
pub(super) const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;

pub(super) fn is_compatible_protocol(protocol: u32, version: &str) -> bool {
    protocol == PROTOCOL_VERSION && version == env!("CARGO_PKG_VERSION")
}

pub(super) fn maybe_shrink_ipc_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > 256 * 1024 {
        buf.clear();
        buf.shrink_to(4096);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ParentInitOut<'a> {
    Init {
        protocol: u32,
        version: &'static str,
        cell_seq: u64,
        source: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        enabled_tools: Option<&'a RawValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools_hash: Option<u64>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        stored_values: Vec<(&'a str, &'a RawValue, usize)>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        store_upserts: Vec<(&'a str, u64, &'a RawValue, usize)>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        store_keep: Vec<(&'a str, u64)>,
        #[serde(default)]
        delta_store: bool,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        inputs: Vec<(&'a str, &'a str)>,
        #[serde(default)]
        tool_surface: crate::types::ToolSurface,
    },
}

/// Externally tagged enum so `Box<RawValue>` deserializes zero-DOM directly from `serde_json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ParentMsg {
    Init {
        protocol: u32,
        version: String,
        cell_seq: u64,
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled_tools: Option<Vec<ToolSpecEntry>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tools_hash: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stored_values: Vec<(String, Box<RawValue>, usize)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        store_upserts: Vec<(String, u64, Box<RawValue>, usize)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        store_keep: Vec<(String, u64)>,
        #[serde(default)]
        delta_store: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inputs: Vec<(String, String)>,
        #[serde(default)]
        tool_surface: crate::types::ToolSurface,
    },
    ToolResponse {
        cell_seq: u64,
        id: String,
        value: Box<RawValue>,
    },
    ToolError {
        cell_seq: u64,
        id: String,
        error_text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery: Option<String>,
    },
    InjectSpill {
        cell_seq: u64,
        key: String,
        value: Box<RawValue>,
        bytes: usize,
    },
    Terminate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cell_seq: Option<u64>,
    },
}

pub(super) type WireStoredWrite = (String, Option<(Box<RawValue>, usize)>);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WorkerMsg {
    Ready {
        protocol: u32,
        version: String,
    },
    OutputBatch {
        cell_seq: u64,
        items: Vec<OutputItem>,
    },
    OutputText {
        cell_seq: u64,
        text: String,
    },
    OutputTextContinuation {
        cell_seq: u64,
        text: String,
    },
    OutputImage {
        cell_seq: u64,
        data: String,
        mime_type: String,
        bytes: usize,
    },
    OutputAudio {
        cell_seq: u64,
        data: String,
        mime_type: String,
        bytes: usize,
    },
    OutputBlob {
        cell_seq: u64,
        uri: String,
        data: String,
        mime_type: String,
        bytes: usize,
    },
    OutputTruncated {
        cell_seq: u64,
    },
    YieldRequested {
        cell_seq: u64,
    },
    ToolCall {
        cell_seq: u64,
        id: String,
        op_name: String,
        input: Box<RawValue>,
        #[serde(default)]
        positional: bool,
    },
    ToolAck {
        cell_seq: u64,
        id: String,
    },
    Result {
        cell_seq: u64,
        stored_writes: Vec<WireStoredWrite>,
        error_text: Option<String>,
        #[serde(default)]
        spill_reads: u64,
    },
    ThreadPanicked,
    Fatal {
        message: String,
    },
}

impl WorkerMsg {
    pub(super) fn cell_seq(&self) -> Option<u64> {
        match self {
            Self::OutputBatch { cell_seq, .. }
            | Self::OutputText { cell_seq, .. }
            | Self::OutputTextContinuation { cell_seq, .. }
            | Self::OutputImage { cell_seq, .. }
            | Self::OutputAudio { cell_seq, .. }
            | Self::OutputBlob { cell_seq, .. }
            | Self::OutputTruncated { cell_seq }
            | Self::YieldRequested { cell_seq }
            | Self::ToolCall { cell_seq, .. }
            | Self::ToolAck { cell_seq, .. }
            | Self::Result { cell_seq, .. } => Some(*cell_seq),
            Self::Ready { .. } | Self::ThreadPanicked | Self::Fatal { .. } => None,
        }
    }
}

pub(crate) enum WriterCmd {
    RawFrame(Vec<u8>),
    Msg(ParentMsg),
}

struct BoundedFrameWriter<'a> {
    buf: &'a mut Vec<u8>,
    max_total: usize,
    limit: usize,
}

impl Write for BoundedFrameWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IPC frame exceeds {}-byte limit", self.limit),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn encode_frame_into(
    buf: &mut Vec<u8>,
    msg: &impl Serialize,
    limit: usize,
) -> io::Result<()> {
    buf.clear();
    buf.extend_from_slice(&FRAME_MAGIC);
    buf.extend_from_slice(&[0u8; 4]);
    let mut writer = BoundedFrameWriter {
        buf,
        max_total: 8usize.saturating_add(limit),
        limit,
    };
    serde_json::to_writer(&mut writer, msg).map_err(|e| {
        if e.is_io() {
            io::Error::new(io::ErrorKind::InvalidData, e.to_string())
        } else {
            io::Error::new(io::ErrorKind::InvalidData, e)
        }
    })?;
    let payload_len = buf.len() - 8;
    buf[4..8].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(())
}

pub(super) fn write_frame_buf<W: Write>(
    w: &mut W,
    buf: &mut Vec<u8>,
    msg: &impl Serialize,
) -> io::Result<()> {
    encode_frame_into(buf, msg, MAX_IPC_FRAME_BYTES)?;
    w.write_all(buf)?;
    w.flush()
}

pub(super) fn read_frame_with_buf<R: Read, T: DeserializeOwned>(
    r: &mut R,
    payload: &mut Vec<u8>,
    limit: usize,
) -> io::Result<Option<(T, usize)>> {
    let mut header = [0u8; 8];
    let mut read = 0usize;
    while read < header.len() {
        match r.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPC header",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe && read == 0 => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    if header[..4] != FRAME_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame magic",
        ));
    }
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame exceeds {limit}-byte limit ({len} bytes)"),
        ));
    }
    payload.resize(len, 0);
    r.read_exact(payload)?;
    let parsed = serde_json::from_slice(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Release unusually large scratch buffers after handling oversized frames.
    maybe_shrink_ipc_buf(payload);
    Ok(Some((parsed, len)))
}

pub(super) fn drain_bounded(mut r: std::fs::File, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = limit.saturating_sub(out.len()).min(n);
                if take > 0 {
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

pub(super) fn sanitize_worker_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 240 && !trimmed.contains('\\') && !trimmed.contains('/') {
        trimmed.to_string()
    } else {
        "V8 worker initialization failed".to_string()
    }
}

pub(super) fn classify_worker_exit(
    exit_code: Option<i32>,
    stderr: &str,
    proto_err: Option<&str>,
) -> String {
    if matches!(exit_code, Some(STATUS_BREAKPOINT) | Some(STATUS_NO_MEMORY))
        || stderr.contains("FatalProcessOutOfMemory")
        || stderr.contains("heap limit")
        || stderr.contains("out of memory")
        || stderr.contains("Allocation failed")
        || stderr.contains("last resort")
    {
        return "JavaScript worker terminated due to memory limit".to_string();
    }
    if proto_err.is_some() {
        return "V8 worker terminated due to IPC protocol error".to_string();
    }
    match exit_code {
        Some(code) => format!("V8 worker exited unexpectedly (exit 0x{:x})", code as u32),
        None => "V8 worker terminated unexpectedly".to_string(),
    }
}
