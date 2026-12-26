//! Pre-analyzed UTF-8 text snapshot stored zero-copy inside `SnapshotCache`.

use super::super::{Encoding, LineEndings};
use super::lru::FileStamp;
use crate::error::Failure;
use crate::util::hash;
use std::sync::Arc;

/// Pre-analyzed UTF-8 text snapshot shared zero-copy across warm reads, paginated slicing,
/// conditional `since_sha256` diffs, and edit-conflict diffs.
#[derive(Debug)]
pub struct CachedSnapshot {
    pub bytes: Arc<[u8]>,
    pub sha256: String,
    pub stamp: Option<FileStamp>,
    pub encoding: Encoding,
    pub line_endings: LineEndings,
    pub total_lines: usize,
    /// Byte offsets (relative to `body_text` after optional UTF-8 BOM) for each 1-based line start.
    pub line_offsets: Vec<u32>,
}

impl CachedSnapshot {
    fn analyze_utf8(bytes: &[u8]) -> Result<(Encoding, LineEndings, usize, Vec<u32>), Failure> {
        let full_text = crate::changes::text(bytes)?;
        let (encoding, body_text) = if let Some(stripped) = full_text.strip_prefix('\u{feff}') {
            (Encoding::Utf8Bom, stripped)
        } else {
            (Encoding::Utf8, full_text)
        };
        let body_bytes = body_text.as_bytes();
        let mut lf = 0usize;
        let mut crlf = 0usize;
        let mut lone_cr = 0usize;
        let mut line_offsets = Vec::new();
        if !bytes.is_empty() {
            line_offsets.push(0u32);
        }
        let mut i = 0usize;
        while let Some(rel) = memchr::memchr2(b'\r', b'\n', &body_bytes[i..]) {
            let pos = i + rel;
            if body_bytes[pos] == b'\r' {
                if body_bytes.get(pos + 1) == Some(&b'\n') {
                    crlf += 1;
                    i = pos + 2;
                    if i < body_bytes.len() {
                        line_offsets.push(i as u32);
                    }
                } else {
                    lone_cr += 1;
                    i = pos + 1;
                }
            } else {
                lf += 1;
                i = pos + 1;
                if i < body_bytes.len() {
                    line_offsets.push(i as u32);
                }
            }
        }
        let total_lines = line_offsets.len();
        Ok((
            encoding,
            LineEndings { lf, crlf, lone_cr },
            total_lines,
            line_offsets,
        ))
    }

    /// Analyze raw UTF-8 bytes in a single SIMD pass (encoding + line endings + line start offsets).
    pub fn from_utf8_bytes(
        bytes: Vec<u8>,
        precomputed_sha: Option<String>,
        stamp: Option<FileStamp>,
    ) -> Result<Self, Failure> {
        let (encoding, line_endings, total_lines, line_offsets) = Self::analyze_utf8(&bytes)?;
        let sha256 = precomputed_sha.unwrap_or_else(|| hash(&bytes));
        Ok(Self {
            bytes: Arc::from(bytes),
            sha256,
            stamp,
            encoding,
            line_endings,
            total_lines,
            line_offsets,
        })
    }

    pub(super) fn from_raw_bytes(bytes: Vec<u8>, sha256: String, stamp: Option<FileStamp>) -> Self {
        if let Ok((encoding, line_endings, total_lines, line_offsets)) = Self::analyze_utf8(&bytes)
        {
            return Self {
                bytes: Arc::from(bytes),
                sha256,
                stamp,
                encoding,
                line_endings,
                total_lines,
                line_offsets,
            };
        }
        Self {
            bytes: Arc::from(bytes),
            sha256,
            stamp: None,
            encoding: Encoding::Utf8,
            line_endings: LineEndings {
                lf: 0,
                crlf: 0,
                lone_cr: 0,
            },
            total_lines: 0,
            line_offsets: Vec::new(),
        }
    }

    pub fn mem_bytes(&self) -> usize {
        self.bytes.len()
            + self.sha256.capacity()
            + self.line_offsets.capacity() * std::mem::size_of::<u32>()
            + 128
    }
}
