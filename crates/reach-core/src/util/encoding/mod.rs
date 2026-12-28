// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Lossless text encoding detection, decoding, roundtrip verification, and re-encoding (T0).
//!
//! Zero external crate dependencies:
//! - Fast zero-copy path for valid UTF-8 (with or without UTF-8 BOM) containing no NUL bytes.
//! - Pure-Rust UTF-16LE / UTF-16BE (with BOM, including empty 2-byte BOM files and CJK bodies
//!   with zero NUL bytes, plus strict BOM-less UTF-16LE/BE lane-dominance detection).
//! - Pure-Rust Windows-1252 (`80..=9F` exact mapping with undefined bytes `81, 8D, 8F, 90, 9D`
//!   rejected) and IBM866 (`CP866`).
//! - On Windows (`#[cfg(windows)]`), direct `kernel32` FFI (`GetConsoleOutputCP`, `GetOEMCP`,
//!   `GetACP`, `MultiByteToWideChar` with `MB_ERR_INVALID_CHARS`, and `WideCharToMultiByte` with
//!   `WC_ERR_INVALID_CHARS` / `WC_NO_BEST_FIT_CHARS` + `lpUsedDefaultChar`) supporting all 16
//!   legacy Windows codepages (`866`, `874`, `932`, `936`, `949`, `950`, `1250..=1258`, `54936`).

mod codepage;

#[allow(unused_imports)]
pub use codepage::{CodePageId, detect_windows_codepage_encoding};

use codepage::{
    contains_nul_or_forbidden_c0, decode_codepage_strict, decode_cp1252, encode_cp1252_strict,
    encode_ibm866_strict, is_forbidden_decoded_char,
    looks_like_corrupted_multibyte_for_auto_cp1252,
};
#[cfg(windows)]
use codepage::{
    query_active_windows_codepages, win32_decode_codepage, win32_encode_codepage_strict,
};
use std::borrow::Cow;
use std::fmt;

/// Probe window size (64 KiB) used to validate non-UTF-8 text candidates before full decode.
pub const FALLBACK_PROBE_BYTES: usize = 64 * 1024;

/// Source byte encoding representation (including original BOM state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceEncoding {
    Utf8 { bom: bool },
    Utf16Le { bom: bool },
    Utf16Be { bom: bool },
    Codepage(CodePageId),
}

impl SourceEncoding {
    pub const fn has_bom(self) -> bool {
        match self {
            Self::Utf8 { bom } | Self::Utf16Le { bom } | Self::Utf16Be { bom } => bom,
            Self::Codepage(_) => false,
        }
    }

    #[allow(dead_code)]
    pub const fn is_utf8_family(self) -> bool {
        matches!(self, Self::Utf8 { .. })
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Utf8 { bom: false } => "utf-8",
            Self::Utf8 { bom: true } => "utf-8-bom",
            Self::Utf16Le { bom: true } => "utf-16le-bom",
            Self::Utf16Be { bom: true } => "utf-16be-bom",
            Self::Utf16Le { bom: false } => "utf-16le",
            Self::Utf16Be { bom: false } => "utf-16be",
            Self::Codepage(cp) => cp.label(),
        }
    }
}

/// Detected encoding metadata for a decoded text buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectedEncoding {
    pub source: SourceEncoding,
    pub has_bom: bool,
    pub lossy: bool,
}

impl DetectedEncoding {
    pub const fn new(source: SourceEncoding, lossy: bool) -> Self {
        Self {
            source,
            has_bom: source.has_bom(),
            lossy,
        }
    }

    #[allow(dead_code)]
    pub const fn label(self) -> &'static str {
        self.source.label()
    }
}

/// Decoded UTF-8 body (with any leading BOM stripped so `encode_text_with` re-attaches it cleanly)
/// paired with its detected encoding metadata.
#[derive(Clone, Debug)]
pub struct DecodedText<'a> {
    pub text: Cow<'a, str>,
    pub encoding: DetectedEncoding,
}

/// Three-state policy parsed from `REACH_FALLBACK_ENCODING`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackEncodingPolicy {
    Unset,
    Disabled,
    Explicit(SourceEncoding),
}

/// Content-free encoding failure (never embeds source file snippets, byte dumps, or line counts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingError {
    BinaryOrNul,
    MalformedUtf16,
    UnsupportedOrInvalidBytes,
    UnmappableCharacter,
    RoundtripMismatch,
    #[allow(dead_code)]
    InputTooLarge,
}

impl EncodingError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::BinaryOrNul => "Binary or NUL-containing data cannot be decoded as text",
            Self::MalformedUtf16 => {
                "Malformed UTF-16 byte sequence (odd byte length, unpaired surrogate, or NUL code unit)"
            }
            Self::UnsupportedOrInvalidBytes => {
                "File contains non-UTF-8 byte sequences that cannot be decoded losslessly"
            }
            Self::UnmappableCharacter => {
                "Replacement text contains characters that cannot be represented in the file's original encoding"
            }
            Self::RoundtripMismatch => {
                "Source file bytes do not roundtrip losslessly in the detected non-UTF-8 encoding"
            }
            Self::InputTooLarge => "Input buffer exceeds platform encoding size limit",
        }
    }
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for EncodingError {}

/// Parse `REACH_FALLBACK_ENCODING` specification string into a [`FallbackEncodingPolicy`].
pub fn parse_fallback_encoding_policy(raw: Option<&str>) -> FallbackEncodingPolicy {
    let Some(s) = raw.map(str::trim) else {
        return FallbackEncodingPolicy::Unset;
    };
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "" | "none" | "off" | "false" | "0" | "utf-8" | "utf8"
    ) {
        return FallbackEncodingPolicy::Disabled;
    }
    if s.eq_ignore_ascii_case("utf-16le") || s.eq_ignore_ascii_case("utf16le") {
        return FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Le { bom: false });
    }
    if s.eq_ignore_ascii_case("utf-16be") || s.eq_ignore_ascii_case("utf16be") {
        return FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Be { bom: false });
    }
    if let Some(cp) = CodePageId::from_name(s) {
        return FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(cp));
    }
    FallbackEncodingPolicy::Disabled
}

#[cfg(test)]
thread_local! {
    static TEST_FALLBACK_OVERRIDE: std::cell::Cell<Option<FallbackEncodingPolicy>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_fallback_encoding_policy<R>(
    policy: FallbackEncodingPolicy,
    f: impl FnOnce() -> R,
) -> R {
    struct Reset(Option<FallbackEncodingPolicy>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_FALLBACK_OVERRIDE.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_FALLBACK_OVERRIDE.with(|c| c.replace(Some(policy)));
    let _guard = Reset(prev);
    f()
}

pub fn current_fallback_encoding_policy() -> FallbackEncodingPolicy {
    #[cfg(test)]
    if let Some(override_policy) = TEST_FALLBACK_OVERRIDE.with(|c| c.get()) {
        return override_policy;
    }
    let val = std::env::var("REACH_FALLBACK_ENCODING").ok();
    parse_fallback_encoding_policy(val.as_deref())
}

fn decode_utf16_units_strict(
    units: impl Iterator<Item = u16>,
    cap_bytes: usize,
) -> Result<String, EncodingError> {
    let mut out = String::with_capacity(cap_bytes);
    for res in char::decode_utf16(units) {
        let ch = res.map_err(|_| EncodingError::MalformedUtf16)?;
        if ch == '\0' {
            return Err(EncodingError::BinaryOrNul);
        }
        out.push(ch);
    }
    Ok(out)
}

fn decode_utf16_bom_body(body: &[u8], little_endian: bool) -> Result<String, EncodingError> {
    if body.is_empty() {
        return Ok(String::new());
    }
    if !body.len().is_multiple_of(2) {
        return Err(EncodingError::MalformedUtf16);
    }
    // Validate first FALLBACK_PROBE_BYTES strictly before full allocation.
    let probe_len = body.len().min(FALLBACK_PROBE_BYTES) & !1;
    fn utf16_units(slice: &[u8], little_endian: bool) -> impl Iterator<Item = u16> + '_ {
        slice.as_chunks::<2>().0.iter().map(move |pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
    }
    if probe_len < body.len() {
        let mut consumed_units = 0usize;
        for res in char::decode_utf16(utf16_units(&body[..probe_len], little_endian)) {
            match res {
                Ok('\0') => return Err(EncodingError::BinaryOrNul),
                Ok(ch) => consumed_units += ch.len_utf16(),
                // Allow a lone high surrogate only if it sits right at the 64 KiB probe cut.
                Err(unpaired) => {
                    consumed_units += 1;
                    let is_trailing_high = (0xD800..=0xDBFF)
                        .contains(&unpaired.unpaired_surrogate())
                        && consumed_units * 2 == probe_len;
                    if !is_trailing_high {
                        return Err(EncodingError::MalformedUtf16);
                    }
                }
            }
        }
    }
    decode_utf16_units_strict(utf16_units(body, little_endian), body.len())
}

/// Detect and decode BOM-less UTF-16LE / UTF-16BE text using strict byte-lane NUL dominance
/// so arbitrary binary files with NUL bytes (ELF/PE/SQLite/`b"good\0bad"`) are never misclassified.
fn try_decode_bomless_utf16(
    bytes: &[u8],
) -> Result<Option<(String, SourceEncoding)>, EncodingError> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return Ok(None);
    }
    let probe = &bytes[..bytes.len().min(FALLBACK_PROBE_BYTES)];
    let total_units = probe.len() / 2;
    let mut even_zeros = 0usize;
    let mut odd_zeros = 0usize;
    for pair in probe.as_chunks::<2>().0 {
        if pair[0] == 0 && pair[1] == 0 {
            // U+0000 code unit => binary data, never valid BOM-less UTF-16 text.
            return Err(EncodingError::BinaryOrNul);
        }
        if pair[0] == 0 {
            even_zeros += 1;
        }
        if pair[1] == 0 {
            odd_zeros += 1;
        }
    }
    // Require >= 60% ASCII/Latin1 lane zeros and <= 5% opposite-lane zeros.
    let is_le = odd_zeros * 10 >= total_units * 6 && even_zeros * 20 <= total_units;
    let is_be = !is_le && even_zeros * 10 >= total_units * 6 && odd_zeros * 20 <= total_units;
    if !is_le && !is_be {
        return Ok(None);
    }
    let decoded = decode_utf16_bom_body(bytes, is_le)?;
    if decoded.chars().any(is_forbidden_decoded_char) {
        return Err(EncodingError::BinaryOrNul);
    }
    let enc = if is_le {
        SourceEncoding::Utf16Le { bom: false }
    } else {
        SourceEncoding::Utf16Be { bom: false }
    };
    Ok(Some((decoded, enc)))
}

/// Single-pass 256-byte LUT scan checking the entire non-UTF-8 buffer for NUL bytes and forbidden
/// binary C0 controls simultaneously before running any fallback decode.
#[inline]
fn probe_non_utf8_candidate(bytes: &[u8]) -> Result<(), EncodingError> {
    if contains_nul_or_forbidden_c0(bytes) {
        return Err(EncodingError::BinaryOrNul);
    }
    Ok(())
}

/// Decode text bytes with an explicit [`FallbackEncodingPolicy`].
///
/// Fast path: valid UTF-8 without NUL bytes returns `Cow::Borrowed` with zero heap allocation
/// (stripping a leading UTF-8 BOM `\xEF\xBB\xBF` while recording `has_bom: true`).
pub fn decode_text_bytes_with_policy<'a>(
    bytes: &'a [u8],
    policy: FallbackEncodingPolicy,
) -> Result<DecodedText<'a>, EncodingError> {
    // 1. UTF-8 BOM (`EF BB BF`) fast check before UTF-16 BOMs.
    if let Some(rest) = bytes.strip_prefix(b"\xEF\xBB\xBF")
        && let Ok(s) = std::str::from_utf8(rest)
    {
        if memchr::memchr(0, rest).is_some() {
            return Err(EncodingError::BinaryOrNul);
        }
        return Ok(DecodedText {
            text: Cow::Borrowed(s),
            encoding: DetectedEncoding::new(SourceEncoding::Utf8 { bom: true }, false),
        });
    }

    // 2. UTF-16LE / UTF-16BE BOM (`FF FE` / `FE FF`), including empty 2-byte BOM files and
    //    CJK UTF-16 bodies whose payload bytes contain zero NULs.
    if let Some(body) = bytes.strip_prefix(b"\xFF\xFE") {
        let decoded = decode_utf16_bom_body(body, true)?;
        return Ok(DecodedText {
            text: Cow::Owned(decoded),
            encoding: DetectedEncoding::new(SourceEncoding::Utf16Le { bom: true }, false),
        });
    }
    if let Some(body) = bytes.strip_prefix(b"\xFE\xFF") {
        let decoded = decode_utf16_bom_body(body, false)?;
        return Ok(DecodedText {
            text: Cow::Owned(decoded),
            encoding: DetectedEncoding::new(SourceEncoding::Utf16Be { bom: true }, false),
        });
    }

    // 3. Plain UTF-8 zero-copy fast path (when no NUL bytes exist).
    // If NUL bytes exist, defer to step 4 first so pure-ASCII BOM-less UTF-16LE/BE is detected.
    if memchr::memchr(0, bytes).is_none()
        && let Ok(s) = std::str::from_utf8(bytes)
    {
        return Ok(DecodedText {
            text: Cow::Borrowed(s),
            encoding: DetectedEncoding::new(SourceEncoding::Utf8 { bom: false }, false),
        });
    }

    // 4. Explicit UTF-16 or heuristic BOM-less UTF-16LE / UTF-16BE when NUL bytes are present.
    if let FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Le { .. }) = policy {
        let decoded = decode_utf16_bom_body(bytes, true)?;
        return Ok(DecodedText {
            text: Cow::Owned(decoded),
            encoding: DetectedEncoding::new(SourceEncoding::Utf16Le { bom: false }, false),
        });
    }
    if let FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Be { .. }) = policy {
        let decoded = decode_utf16_bom_body(bytes, false)?;
        return Ok(DecodedText {
            text: Cow::Owned(decoded),
            encoding: DetectedEncoding::new(SourceEncoding::Utf16Be { bom: false }, false),
        });
    }
    if let Some((decoded, enc)) = try_decode_bomless_utf16(bytes)? {
        return Ok(DecodedText {
            text: Cow::Owned(decoded),
            encoding: DetectedEncoding::new(enc, false),
        });
    }

    // 5. Non-UTF-8 codepage fallback (requires zero NUL bytes and clean C0 probe).
    probe_non_utf8_candidate(bytes)?;

    match policy {
        FallbackEncodingPolicy::Disabled
        | FallbackEncodingPolicy::Explicit(
            SourceEncoding::Utf8 { .. }
            | SourceEncoding::Utf16Le { .. }
            | SourceEncoding::Utf16Be { .. },
        ) => Err(EncodingError::UnsupportedOrInvalidBytes),
        FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(cp)) => {
            let decoded = decode_codepage_strict(cp, bytes)?;
            Ok(DecodedText {
                text: Cow::Owned(decoded),
                encoding: DetectedEncoding::new(SourceEncoding::Codepage(cp), false),
            })
        }
        FallbackEncodingPolicy::Unset => decode_system_fallback_strict(bytes),
    }
}

fn decode_system_fallback_strict_with_host_cp<'a>(
    bytes: &'a [u8],
    host_cp: Option<CodePageId>,
) -> Result<DecodedText<'a>, EncodingError> {
    if let Some(primary) = host_cp {
        if let Ok(decoded) = decode_codepage_strict(primary, bytes) {
            return Ok(DecodedText {
                text: Cow::Owned(decoded),
                encoding: DetectedEncoding::new(SourceEncoding::Codepage(primary), false),
            });
        }
        // GBK (936) active hosts often encounter GB18030 (54936) 4-byte extensions.
        if primary == CodePageId::GBK
            && let Ok(decoded) = decode_codepage_strict(CodePageId::GB18030, bytes)
        {
            return Ok(DecodedText {
                text: Cow::Owned(decoded),
                encoding: DetectedEncoding::new(
                    SourceEncoding::Codepage(CodePageId::GB18030),
                    false,
                ),
            });
        }
        // When the host explicitly runs a CJK multi-byte codepage and the file failed that
        // multi-byte decoder (e.g. truncated trailing lead byte), fail closed rather than
        // misinterpreting broken CJK bytes as Windows-1252.
        if matches!(primary.code(), 932 | 936 | 949 | 950 | 54936) {
            return Err(EncodingError::UnsupportedOrInvalidBytes);
        }
    }

    // Strict anti-mojibake Windows-1252 fallback (rejects undefined 81/8D/8F/90/9D bytes,
    // mixed valid+broken UTF-8, truncated UTF-8 tails, and >= 4 consecutive CJK high-byte runs).
    if looks_like_corrupted_multibyte_for_auto_cp1252(bytes) {
        return Err(EncodingError::UnsupportedOrInvalidBytes);
    }
    let decoded = decode_cp1252(bytes, true).map(|(s, _)| s)?;
    Ok(DecodedText {
        text: Cow::Owned(decoded),
        encoding: DetectedEncoding::new(SourceEncoding::Codepage(CodePageId::WINDOWS_1252), false),
    })
}

fn decode_system_fallback_strict<'a>(bytes: &'a [u8]) -> Result<DecodedText<'a>, EncodingError> {
    #[cfg(windows)]
    let host_cp = {
        let (console_cp, oem_cp, acp) = query_active_windows_codepages();
        detect_windows_codepage_encoding(console_cp, oem_cp, acp)
    };
    #[cfg(not(windows))]
    let host_cp = None;
    decode_system_fallback_strict_with_host_cp(bytes, host_cp)
}

/// Decode text bytes using the active environment/system fallback policy.
pub fn decode_text_bytes(bytes: &[u8]) -> Result<DecodedText<'_>, EncodingError> {
    decode_text_bytes_with_policy(bytes, current_fallback_encoding_policy())
}

/// Decode text bytes for read-only search (`grep`), falling back to `U+FFFD` replacement
/// (`encoding.lossy == true`) when non-binary text contains unmapped legacy bytes.
/// Binary / NUL-containing files (other than valid UTF-16) still return `Err`.
pub fn decode_text_bytes_for_search(bytes: &[u8]) -> Result<DecodedText<'_>, EncodingError> {
    decode_text_bytes_for_search_with_policy(bytes, current_fallback_encoding_policy())
}

pub fn decode_text_bytes_for_search_with_policy<'a>(
    bytes: &'a [u8],
    policy: FallbackEncodingPolicy,
) -> Result<DecodedText<'a>, EncodingError> {
    if let Ok(strict) = decode_text_bytes_with_policy(bytes, policy) {
        return Ok(strict);
    }
    // Never lossy-decode binary/NUL data or broken UTF-16 BOM files with NULs.
    if bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF") {
        // Attempt lossy UTF-16 decode only if there are no NUL code units (0x0000).
        let le = bytes.starts_with(b"\xFF\xFE");
        let body = &bytes[2..];
        let even_len = body.len() & !1;
        for pair in body[..even_len].as_chunks::<2>().0 {
            if pair[0] == 0 && pair[1] == 0 {
                return Err(EncodingError::BinaryOrNul);
            }
        }
        let units = body[..even_len].as_chunks::<2>().0.iter().map(|p| {
            if le {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        let mut s = String::from_utf16_lossy(&units.collect::<Vec<u16>>());
        if even_len < body.len() {
            s.push('\u{FFFD}');
        }
        let src = if le {
            SourceEncoding::Utf16Le { bom: true }
        } else {
            SourceEncoding::Utf16Be { bom: true }
        };
        return Ok(DecodedText {
            text: Cow::Owned(s),
            encoding: DetectedEncoding::new(src, true),
        });
    }

    probe_non_utf8_candidate(bytes)?;
    if matches!(policy, FallbackEncodingPolicy::Disabled) {
        return Err(EncodingError::UnsupportedOrInvalidBytes);
    }

    if matches!(
        policy,
        FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::WINDOWS_1252))
    ) && let Ok((s, _)) = decode_cp1252(bytes, false)
    {
        return Ok(DecodedText {
            text: Cow::Owned(s),
            encoding: DetectedEncoding::new(
                SourceEncoding::Codepage(CodePageId::WINDOWS_1252),
                true,
            ),
        });
    }

    #[cfg(windows)]
    {
        let target_cp = match policy {
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(cp)) => Some(cp),
            FallbackEncodingPolicy::Unset => {
                let (c, o, a) = query_active_windows_codepages();
                detect_windows_codepage_encoding(c, o, a)
            }
            _ => None,
        };
        if let Some(cp) = target_cp
            && let Ok((s, _)) = win32_decode_codepage(cp.code(), bytes, false)
        {
            return Ok(DecodedText {
                text: Cow::Owned(s),
                encoding: DetectedEncoding::new(SourceEncoding::Codepage(cp), true),
            });
        }
    }

    if !looks_like_corrupted_multibyte_for_auto_cp1252(bytes)
        && let Ok((s, _)) = decode_cp1252(bytes, false)
    {
        return Ok(DecodedText {
            text: Cow::Owned(s),
            encoding: DetectedEncoding::new(
                SourceEncoding::Codepage(CodePageId::WINDOWS_1252),
                true,
            ),
        });
    }
    Ok(DecodedText {
        text: String::from_utf8_lossy(bytes),
        encoding: DetectedEncoding::new(SourceEncoding::Utf8 { bom: false }, true),
    })
}

/// Encode `text` (body without leading BOM) back into `encoding`, re-attaching the original BOM
/// when `encoding.has_bom` is `true` and failing closed if any character is unmappable.
pub fn encode_text_with(text: &str, encoding: DetectedEncoding) -> Result<Vec<u8>, EncodingError> {
    encode_text_for_source(text, encoding.source)
}

/// Encode `text` (body without leading BOM) for [`SourceEncoding`], failing closed on any
/// unmappable character or embedded NUL.
pub fn encode_text_for_source(
    text: &str,
    source: SourceEncoding,
) -> Result<Vec<u8>, EncodingError> {
    if text.contains('\0') {
        return Err(EncodingError::BinaryOrNul);
    }
    match source {
        SourceEncoding::Utf8 { bom } => {
            if bom {
                let mut out = Vec::with_capacity(3 + text.len());
                out.extend_from_slice(b"\xEF\xBB\xBF");
                out.extend_from_slice(text.as_bytes());
                Ok(out)
            } else {
                Ok(text.as_bytes().to_vec())
            }
        }
        SourceEncoding::Utf16Le { bom } => {
            let mut out = Vec::with_capacity((if bom { 2 } else { 0 }) + text.len() * 2);
            if bom {
                out.extend_from_slice(b"\xFF\xFE");
            }
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            Ok(out)
        }
        SourceEncoding::Utf16Be { bom } => {
            let mut out = Vec::with_capacity((if bom { 2 } else { 0 }) + text.len() * 2);
            if bom {
                out.extend_from_slice(b"\xFE\xFF");
            }
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
            Ok(out)
        }
        SourceEncoding::Codepage(CodePageId::WINDOWS_1252) => encode_cp1252_strict(text),
        SourceEncoding::Codepage(CodePageId::IBM866) => encode_ibm866_strict(text),
        SourceEncoding::Codepage(cp) => {
            #[cfg(windows)]
            {
                win32_encode_codepage_strict(cp.code(), text)
            }
            #[cfg(not(windows))]
            {
                let _ = cp;
                Err(EncodingError::UnsupportedOrInvalidBytes)
            }
        }
    }
}

/// Mandatory pre-edit roundtrip gate: decodes `raw_bytes` strictly (zero lossy replacements)
/// and verifies that re-encoding the decoded text back into its detected [`SourceEncoding`]
/// reproduces `raw_bytes` **byte-for-byte** (including exact BOM and every byte).
pub fn verify_lossless_source_roundtrip(
    raw_bytes: &[u8],
) -> Result<(String, DetectedEncoding), EncodingError> {
    verify_lossless_source_roundtrip_with_policy(raw_bytes, current_fallback_encoding_policy())
}

pub fn verify_lossless_source_roundtrip_with_policy(
    raw_bytes: &[u8],
    policy: FallbackEncodingPolicy,
) -> Result<(String, DetectedEncoding), EncodingError> {
    let decoded = decode_text_bytes_with_policy(raw_bytes, policy)?;
    if decoded.encoding.lossy {
        return Err(EncodingError::RoundtripMismatch);
    }
    // UTF-8 (with or without BOM) validated via `std::str::from_utf8` with zero NUL bytes
    // is mathematically bijective.
    if matches!(decoded.encoding.source, SourceEncoding::Utf8 { .. }) {
        return Ok((decoded.text.into_owned(), decoded.encoding));
    }
    let reencoded = encode_text_with(&decoded.text, decoded.encoding)?;
    if reencoded.as_slice() != raw_bytes {
        return Err(EncodingError::RoundtripMismatch);
    }
    Ok((decoded.text.into_owned(), decoded.encoding))
}

/// Verify that `raw_bytes` decode strictly and roundtrip byte-for-byte under a specific
/// [`SourceEncoding`] (used by `changes::validate` to confirm an edited `after` buffer preserves
/// the exact encoding and BOM of `before`).
pub fn verify_lossless_bytes_in_source(
    raw_bytes: &[u8],
    source: SourceEncoding,
) -> Result<String, EncodingError> {
    match source {
        SourceEncoding::Utf8 { bom } => {
            let rest = if bom {
                raw_bytes
                    .strip_prefix(b"\xEF\xBB\xBF")
                    .ok_or(EncodingError::RoundtripMismatch)?
            } else {
                raw_bytes
            };
            if memchr::memchr(0, rest).is_some() {
                return Err(EncodingError::BinaryOrNul);
            }
            std::str::from_utf8(rest)
                .map(str::to_owned)
                .map_err(|_| EncodingError::UnsupportedOrInvalidBytes)
        }
        SourceEncoding::Utf16Le { bom } | SourceEncoding::Utf16Be { bom } => {
            let le = matches!(source, SourceEncoding::Utf16Le { .. });
            let prefix: &[u8] = if le { b"\xFF\xFE" } else { b"\xFE\xFF" };
            let body = if bom {
                raw_bytes
                    .strip_prefix(prefix)
                    .ok_or(EncodingError::MalformedUtf16)?
            } else {
                raw_bytes
            };
            decode_utf16_bom_body(body, le)
        }
        SourceEncoding::Codepage(cp) => {
            let decoded = decode_codepage_strict(cp, raw_bytes)?;
            let reencoded = encode_text_for_source(&decoded, SourceEncoding::Codepage(cp))?;
            if reencoded.as_slice() != raw_bytes {
                return Err(EncodingError::RoundtripMismatch);
            }
            Ok(decoded)
        }
    }
}

/// Fast 8 KiB probe predicate used by `grep` / large-file readers to distinguish plausible
/// non-UTF-8 text files (UTF-16LE/BE with or without BOM, or legacy single/multi-byte codepages)
/// from true binary assets (ELF/PE/PNG/SQLite/UTF-32/media) before reading up to 4 MiB.
pub fn is_non_utf8_search_candidate(probe: &[u8]) -> bool {
    if probe.len() >= 2 && (probe.starts_with(b"\xFF\xFE") || probe.starts_with(b"\xFE\xFF")) {
        let body = &probe[2..];
        let even = body.len() & !1;
        return !body[..even]
            .as_chunks::<2>()
            .0
            .iter()
            .any(|p| p[0] == 0 && p[1] == 0);
    }
    if memchr::memchr(0, probe).is_some() {
        let even = probe.len() & !1;
        return even >= 4 && matches!(try_decode_bomless_utf16(&probe[..even]), Ok(Some(_)));
    }
    !contains_nul_or_forbidden_c0(probe)
        && !matches!(
            current_fallback_encoding_policy(),
            FallbackEncodingPolicy::Disabled
        )
}

/// Returns `true` if `bytes` contains any forbidden binary C0 control byte (`0x00` or `< 0x20`
/// excluding TAB `0x09`, LF `0x0A`, FF `0x0C`, CR `0x0D`, ESC `0x1B`).
#[inline]
pub fn has_forbidden_binary_control(bytes: &[u8]) -> bool {
    contains_nul_or_forbidden_c0(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_fast_path_is_zero_copy_and_preserves_bom_flag() {
        let plain = b"fn main() {\n    println!(\"hi\");\n}\n";
        let d1 = decode_text_bytes(plain).unwrap();
        assert!(matches!(d1.text, Cow::Borrowed(_)));
        assert_eq!(d1.encoding.source, SourceEncoding::Utf8 { bom: false });
        assert!(!d1.encoding.has_bom);
        assert!(!d1.encoding.lossy);

        let with_bom = b"\xEF\xBB\xBFhello\r\n";
        let d2 = decode_text_bytes(with_bom).unwrap();
        assert!(matches!(d2.text, Cow::Borrowed("hello\r\n")));
        assert_eq!(d2.encoding.source, SourceEncoding::Utf8 { bom: true });
        assert!(d2.encoding.has_bom);
        assert_eq!(encode_text_with(&d2.text, d2.encoding).unwrap(), with_bom);
    }

    #[test]
    fn utf16_bom_handles_empty_body_cjk_no_nul_and_rejects_odd_or_surrogate_or_nul() {
        // Empty 2-byte UTF-16LE / UTF-16BE BOM files
        let (s_le, enc_le) = verify_lossless_source_roundtrip(b"\xFF\xFE").unwrap();
        assert_eq!(s_le, "");
        assert_eq!(enc_le.source, SourceEncoding::Utf16Le { bom: true });
        assert_eq!(encode_text_with(&s_le, enc_le).unwrap(), b"\xFF\xFE");

        let (s_be, enc_be) = verify_lossless_source_roundtrip(b"\xFE\xFF").unwrap();
        assert_eq!(s_be, "");
        assert_eq!(enc_be.source, SourceEncoding::Utf16Be { bom: true });
        assert_eq!(encode_text_with(&s_be, enc_be).unwrap(), b"\xFE\xFF");

        // `漢字` in UTF-16LE = `22 6F 57 5B` (zero NUL bytes, valid ASCII `"oW[` without BOM!)
        let kanji_le = [0xFF, 0xFE, 0x22, 0x6F, 0x57, 0x5B];
        let (kanji_text, kanji_enc) = verify_lossless_source_roundtrip(&kanji_le).unwrap();
        assert_eq!(kanji_text, "漢字");
        assert_eq!(kanji_enc.source, SourceEncoding::Utf16Le { bom: true });
        assert_eq!(encode_text_with(&kanji_text, kanji_enc).unwrap(), kanji_le);

        // Odd byte length after BOM -> fail closed
        assert_eq!(
            verify_lossless_source_roundtrip(&[0xFF, 0xFE, 0x80]).unwrap_err(),
            EncodingError::MalformedUtf16
        );
        // Unpaired high surrogate `0xD800` -> fail closed
        assert_eq!(
            verify_lossless_source_roundtrip(&[0xFF, 0xFE, 0x00, 0xD8]).unwrap_err(),
            EncodingError::MalformedUtf16
        );
        // UTF-32LE BOM / NUL code unit `0x0000` -> fail closed as BinaryOrNul
        assert_eq!(
            verify_lossless_source_roundtrip(&[0xFF, 0xFE, 0x00, 0x00, b'a', 0, 0, 0]).unwrap_err(),
            EncodingError::BinaryOrNul
        );
    }

    #[test]
    fn bomless_utf16_distinguishes_text_from_binary_nul_files() {
        let src = "fn demo() {\r\n    let x = 42;\r\n}\r\n";
        let le_bytes: Vec<u8> = src.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be_bytes: Vec<u8> = src.encode_utf16().flat_map(u16::to_be_bytes).collect();

        let (d_le, e_le) = verify_lossless_source_roundtrip(&le_bytes).unwrap();
        assert_eq!(d_le, src);
        assert_eq!(e_le.source, SourceEncoding::Utf16Le { bom: false });
        assert_eq!(encode_text_with(&d_le, e_le).unwrap(), le_bytes);

        let (d_be, e_be) = verify_lossless_source_roundtrip(&be_bytes).unwrap();
        assert_eq!(d_be, src);
        assert_eq!(e_be.source, SourceEncoding::Utf16Be { bom: false });
        assert_eq!(encode_text_with(&d_be, e_be).unwrap(), be_bytes);

        // Arbitrary NUL-containing binary/ASCII must still fail closed.
        assert!(verify_lossless_source_roundtrip(b"good\0bad").is_err());
        assert!(verify_lossless_source_roundtrip(b"\x7fELF\x02\x01\x01\x00").is_err());
    }

    #[test]
    fn cp1252_and_ibm866_roundtrip_and_reject_undefined_or_truncated_bytes() {
        let cp1252_sample = b"Price: \x80100 \x97 \x93caf\xe9\x94\r\n";
        let d_cp = decode_system_fallback_strict_with_host_cp(cp1252_sample, None).unwrap();
        let (txt, enc) = (d_cp.text.into_owned(), d_cp.encoding);
        assert_eq!(txt, "Price: €100 — “café”\r\n");
        assert_eq!(
            enc.source,
            SourceEncoding::Codepage(CodePageId::WINDOWS_1252)
        );
        assert_eq!(encode_text_with(&txt, enc).unwrap(), cp1252_sample);

        // Unmappable emoji in CP1252 must fail closed.
        assert_eq!(
            encode_text_with("café 🚀", enc).unwrap_err(),
            EncodingError::UnmappableCharacter
        );

        // Undefined CP1252 bytes (`0x81`, `0x8D`, `0x8F`, `0x90`, `0x9D`) fail closed.
        for &bad in &[0x81u8, 0x8D, 0x8F, 0x90, 0x9D] {
            let buf = [b'a', bad, b'\n'];
            assert!(
                verify_lossless_source_roundtrip_with_policy(
                    &buf,
                    FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(
                        CodePageId::WINDOWS_1252
                    ))
                )
                .is_err()
            );
        }

        // Truncated UTF-8 multi-byte tail (`"中"` = E4 B8 AD truncated to E4 B8) fails closed
        // under Western/auto CP1252 fallback (host_cp = None)!
        assert!(decode_system_fallback_strict_with_host_cp(b"hello \xe4\xb8", None).is_err());
        // Mixed valid UTF-8 + corrupted byte fails closed under BOTH Western CP1252 and CJK GBK!
        assert!(
            decode_system_fallback_strict_with_host_cp(b"valid \xe4\xb8\xad broken \xff", None)
                .is_err()
        );
        assert!(
            decode_system_fallback_strict_with_host_cp(
                b"valid \xe4\xb8\xad broken \xff",
                Some(CodePageId::GBK)
            )
            .is_err()
        );

        // IBM866 explicit roundtrip ("Привет\n")
        let ibm866_policy =
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::IBM866));
        let orig = "Привет, мир!\r\n";
        let raw_866 =
            encode_text_for_source(orig, SourceEncoding::Codepage(CodePageId::IBM866)).unwrap();
        let (dec_866, enc_866) =
            verify_lossless_source_roundtrip_with_policy(&raw_866, ibm866_policy).unwrap();
        assert_eq!(dec_866, orig);
        assert_eq!(encode_text_with(&dec_866, enc_866).unwrap(), raw_866);
    }

    #[test]
    fn windows_codepage_priority_follows_three_stage_rule() {
        // 1. Non-zero, non-65001 console_cp wins
        assert_eq!(
            detect_windows_codepage_encoding(936, 437, 1252),
            Some(CodePageId::GBK)
        );
        // 2. Detached/UTF-8 console falls back to OEM CP when supported
        assert_eq!(
            detect_windows_codepage_encoding(0, 866, 1251),
            Some(CodePageId::IBM866)
        );
        assert_eq!(
            detect_windows_codepage_encoding(65001, 932, 932),
            Some(CodePageId::SHIFT_JIS)
        );
        // 3. Unsupported OEM CP (437) only falls back to CJK multi-byte ACP, NOT 1252
        assert_eq!(
            detect_windows_codepage_encoding(65001, 437, 950),
            Some(CodePageId::BIG5)
        );
        assert_eq!(detect_windows_codepage_encoding(65001, 437, 1252), None);
    }

    #[test]
    fn utf16_64k_probe_boundary_surrogates_and_post_probe_validation() {
        // 32,767 BMP units = 65,534 bytes; unit 32,768 (bytes 65,534..65,536) sits right at
        // FALLBACK_PROBE_BYTES (65,536), straddling into bytes 65,536..65,538!
        let prefix_units = FALLBACK_PROBE_BYTES / 2 - 1; // 32,767 units = 65,534 bytes

        // (a) Valid surrogate pair `🚀` (0xD83D, 0xDE80) straddling 65,534..65,538 in UTF-16LE & BE
        for le in [true, false] {
            let mut raw = if le {
                vec![0xFF, 0xFE]
            } else {
                vec![0xFE, 0xFF]
            };
            let push_u16 = |buf: &mut Vec<u8>, u: u16| {
                let b = if le { u.to_le_bytes() } else { u.to_be_bytes() };
                buf.extend_from_slice(&b);
            };
            for _ in 0..prefix_units {
                push_u16(&mut raw, b'a' as u16);
            }
            push_u16(&mut raw, 0xD83D);
            push_u16(&mut raw, 0xDE80);
            push_u16(&mut raw, b'\n' as u16);

            let (decoded, enc) = verify_lossless_source_roundtrip(&raw)
                .expect("valid surrogate straddling 64 KiB boundary must roundtrip");
            assert!(decoded.ends_with("🚀\n"));
            assert_eq!(encode_text_with(&decoded, enc).unwrap(), raw);
        }

        // (b) Lone high surrogate at 65,534..65,536 followed by BMP `'A'` (0x0041) -> MalformedUtf16
        let mut lone_high = vec![0xFF, 0xFE];
        for _ in 0..prefix_units {
            lone_high.extend_from_slice(&(b'a' as u16).to_le_bytes());
        }
        lone_high.extend_from_slice(&0xD83Du16.to_le_bytes());
        lone_high.extend_from_slice(&(b'A' as u16).to_le_bytes());
        assert_eq!(
            decode_text_bytes(&lone_high).unwrap_err(),
            EncodingError::MalformedUtf16
        );

        // (c) Clean 64 KiB prefix followed by lone low surrogate `0xDC00` or `0x0000` past 64 KiB
        let mut late_low = vec![0xFF, 0xFE];
        for _ in 0..(FALLBACK_PROBE_BYTES / 2 + 128) {
            late_low.extend_from_slice(&(b'x' as u16).to_le_bytes());
        }
        let mut late_nul = late_low.clone();
        late_low.extend_from_slice(&0xDC00u16.to_le_bytes());
        late_nul.extend_from_slice(&0x0000u16.to_le_bytes());
        assert_eq!(
            decode_text_bytes(&late_low).unwrap_err(),
            EncodingError::MalformedUtf16
        );
        assert_eq!(
            decode_text_bytes(&late_nul).unwrap_err(),
            EncodingError::BinaryOrNul
        );
    }

    #[test]
    fn parse_fallback_encoding_policy_matrix_and_unknown_values() {
        assert_eq!(
            parse_fallback_encoding_policy(None),
            FallbackEncodingPolicy::Unset
        );
        for disabled in [
            "",
            "  ",
            "none",
            "NONE",
            "off",
            "false",
            "0",
            "utf-8",
            "UTF8",
            "bogus-unknown-cp",
        ] {
            assert_eq!(
                parse_fallback_encoding_policy(Some(disabled)),
                FallbackEncodingPolicy::Disabled,
                "expected Disabled for {disabled:?}"
            );
        }
        assert_eq!(
            parse_fallback_encoding_policy(Some("ibm866")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::IBM866))
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("cp866")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::IBM866))
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("latin1")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::WINDOWS_1252))
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("utf-16le")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Le { bom: false })
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("UTF16BE")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Utf16Be { bom: false })
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("gbk")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::GBK))
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("gb18030")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::GB18030))
        );
        assert_eq!(
            parse_fallback_encoding_policy(Some("shift_jis")),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::SHIFT_JIS))
        );
    }

    #[test]
    fn negative_utf32be_c0_controls_4byte_truncated_and_late_bomless_control() {
        // UTF-32BE BOM (`00 00 FE FF 00 00 00 41`) -> BinaryOrNul
        assert_eq!(
            decode_text_bytes(b"\x00\x00\xFE\xFF\x00\x00\x00A").unwrap_err(),
            EncodingError::BinaryOrNul
        );
        // CP1252 / IBM866 with embedded NUL or forbidden C0 controls (0x01, 0x07, 0x08)
        for bad_ctrl in [0x00u8, 0x01, 0x07, 0x08] {
            let buf = [b'h', b'i', bad_ctrl, 0xE9];
            assert!(
                decode_text_bytes_with_policy(
                    &buf,
                    FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(
                        CodePageId::WINDOWS_1252
                    ))
                )
                .is_err()
            );
            assert!(
                decode_text_bytes_with_policy(
                    &buf,
                    FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::IBM866))
                )
                .is_err()
            );
        }
        // Truncated 4-byte UTF-8 sequence (`F0 9F 98` without 4th byte) rejected under Unset policy
        assert_eq!(
            decode_text_bytes_with_policy(b"emoji \xF0\x9F\x98", FallbackEncodingPolicy::Unset)
                .unwrap_err(),
            EncodingError::UnsupportedOrInvalidBytes
        );
        // BOM-less UTF-16LE with > 4,096 clean ASCII chars followed by forbidden C0 control `0x07`
        let mut late_ctrl = Vec::with_capacity(10_200);
        for _ in 0..5_000 {
            late_ctrl.extend_from_slice(&[b'a', 0x00]);
        }
        late_ctrl.extend_from_slice(&[0x07, 0x00]);
        assert_eq!(
            decode_text_bytes(&late_ctrl).unwrap_err(),
            EncodingError::BinaryOrNul
        );
    }

    #[test]
    fn bug21_160kib_non_utf8_with_late_c0_control_at_140kib_returns_binary_or_nul() {
        // 160 KiB non-UTF-8 buffer with zero NUL bytes:
        // - non-UTF-8 CP1252 byte `0xE9` ('é') at byte 16 (so old head+error windows covered 0..64 KiB + 16..64 KiB+16)
        // - forbidden C0 control `0x02` at 140 KiB (inside the old >128 KiB blind spot)
        let mut buf = vec![b'a'; 160 * 1024];
        buf[16] = 0xE9;
        buf[140 * 1024] = 0x02;

        for policy in [
            FallbackEncodingPolicy::Unset,
            FallbackEncodingPolicy::Disabled,
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::WINDOWS_1252)),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::IBM866)),
            FallbackEncodingPolicy::Explicit(SourceEncoding::Codepage(CodePageId::GBK)),
        ] {
            assert_eq!(
                decode_text_bytes_with_policy(&buf, policy).unwrap_err(),
                EncodingError::BinaryOrNul,
                "strict decode must reject 140 KiB C0 control under {policy:?}"
            );
            assert_eq!(
                decode_text_bytes_for_search_with_policy(&buf, policy).unwrap_err(),
                EncodingError::BinaryOrNul,
                "search decode must reject 140 KiB C0 control under {policy:?}"
            );
        }
    }
}
