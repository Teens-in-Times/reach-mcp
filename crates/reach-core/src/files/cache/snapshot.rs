//! Pre-analyzed UTF-8 text snapshot stored zero-copy inside `SnapshotCache`.

use super::super::{Encoding, LineEndings};
use super::lru::FileStamp;
use crate::error::{Code, Failure};
use crate::util::hash;
use std::{ops::Deref, sync::Arc};

/// Single-allocation snapshot payload distinguishing pre-validated NUL-free UTF-8 text (`Arc<str>`)
/// from arbitrary binary / non-UTF-8 bytes (`Arc<[u8]>`) so warm cache hits never re-run UTF-8 or
/// `memchr(0)` validation.
#[derive(Debug, Clone)]
pub enum SnapshotData {
    Utf8(Arc<str>),
    Binary(Arc<[u8]>),
}

impl SnapshotData {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Utf8(s) => s.as_bytes(),
            Self::Binary(b) => b,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8(s) => Some(s),
            Self::Binary(_) => None,
        }
    }
}

impl Deref for SnapshotData {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for SnapshotData {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

/// Pre-analyzed UTF-8 text snapshot shared zero-copy across warm reads, paginated slicing,
/// conditional `since_sha256` diffs, and edit-conflict diffs.
#[derive(Debug)]
pub struct CachedSnapshot {
    pub bytes: SnapshotData,
    pub sha256: String,
    pub stamp: Option<FileStamp>,
    pub encoding: Encoding,
    pub line_endings: LineEndings,
    pub total_lines: usize,
    /// Byte offsets (relative to `body_text` after optional UTF-8 BOM) for each 1-based line start.
    pub line_offsets: Vec<u32>,
}

impl CachedSnapshot {
    fn analyze_valid_utf8_str(full_text: &str) -> (Encoding, LineEndings, usize, Vec<u32>) {
        let (encoding, body_text) = if let Some(stripped) = full_text.strip_prefix('\u{feff}') {
            (Encoding::Utf8Bom, stripped)
        } else {
            (Encoding::Utf8, full_text)
        };
        let body_bytes = body_text.as_bytes();
        let mut lf = 0usize;
        let mut crlf = 0usize;
        let mut lone_cr = 0usize;
        let est_lines = (body_bytes.len() / 36).clamp(16, 131_072);
        let mut line_offsets =
            Vec::with_capacity(if full_text.is_empty() { 0 } else { est_lines });
        if !full_text.is_empty() {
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
        (
            encoding,
            LineEndings { lf, crlf, lone_cr },
            total_lines,
            line_offsets,
        )
    }

    fn into_validated_utf8_string(
        bytes: Vec<u8>,
    ) -> std::result::Result<String, (Vec<u8>, Failure)> {
        // Preserve exact error precedence of `crate::changes::text`: UTF-8 validity first, NUL second.
        let s = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(err) => {
                return Err((
                    err.into_bytes(),
                    Failure::new(
                        Code::UnsupportedEncoding,
                        "Expected UTF-8 text (UTF-8 BOM is preserved); UTF-16 and binary data are not rewritten",
                        "Convert the file deliberately with an appropriate encoding tool.",
                    ),
                ));
            }
        };
        if memchr::memchr(0, s.as_bytes()).is_some() {
            return Err((
                s.into_bytes(),
                Failure::new(
                    Code::UnsupportedEncoding,
                    "Text contains NUL bytes",
                    "Use an explicit binary/encoding tool.",
                ),
            ));
        }
        Ok(s)
    }

    /// Analyze raw UTF-8 bytes in a single SIMD pass (UTF-8 + NUL check + encoding + line offsets).
    pub fn from_utf8_bytes(
        bytes: Vec<u8>,
        precomputed_sha: Option<String>,
        stamp: Option<FileStamp>,
    ) -> Result<Self, Failure> {
        Self::try_from_utf8_vec(bytes, precomputed_sha, stamp).map_err(|(_, err)| err)
    }

    /// Attempt to convert `bytes` into a pre-validated UTF-8 `CachedSnapshot`, returning ownership
    /// of the original `Vec<u8>` alongside the `Failure` on non-UTF-8 / NUL input with zero copies.
    pub(crate) fn try_from_utf8_vec(
        bytes: Vec<u8>,
        precomputed_sha: Option<String>,
        stamp: Option<FileStamp>,
    ) -> std::result::Result<Self, (Vec<u8>, Failure)> {
        let s = Self::into_validated_utf8_string(bytes)?;
        let (encoding, line_endings, total_lines, line_offsets) = Self::analyze_valid_utf8_str(&s);
        let sha256 = precomputed_sha.unwrap_or_else(|| hash(s.as_bytes()));
        Ok(Self {
            bytes: SnapshotData::Utf8(Arc::from(s)),
            sha256,
            stamp,
            encoding,
            line_endings,
            total_lines,
            line_offsets,
        })
    }

    pub(super) fn from_raw_bytes(bytes: Vec<u8>, sha256: String, stamp: Option<FileStamp>) -> Self {
        match Self::into_validated_utf8_string(bytes) {
            Ok(s) => {
                let (encoding, line_endings, total_lines, line_offsets) =
                    Self::analyze_valid_utf8_str(&s);
                Self {
                    bytes: SnapshotData::Utf8(Arc::from(s)),
                    sha256,
                    stamp,
                    encoding,
                    line_endings,
                    total_lines,
                    line_offsets,
                }
            }
            Err((raw, _)) => Self {
                bytes: SnapshotData::Binary(Arc::from(raw)),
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
            },
        }
    }

    pub fn mem_bytes(&self) -> usize {
        self.bytes.len()
            + self.sha256.capacity()
            + self.line_offsets.capacity() * std::mem::size_of::<u32>()
            + 128
    }
}
