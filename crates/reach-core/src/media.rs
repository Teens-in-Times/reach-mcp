//! Zero-dependency magic-byte media sniffing and bounded binary/media loaders (L1).
//!
//! Never trusts file extensions for MIME classification so disguised payloads cannot spoof
//! native MCP `AudioContent` or `EmbeddedResource` MIME types.
use crate::error::{Code, Failure, Result};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};

/// Native MCP `AudioContent` inline byte ceiling (8 MiB).
pub const MAX_INLINE_AUDIO_BYTES: u64 = 8 * 1024 * 1024;
/// Native MCP `EmbeddedResource` (`BlobResourceContents`) inline byte ceiling (8 MiB).
pub const MAX_INLINE_BLOB_BYTES: u64 = 8 * 1024 * 1024;
/// Default chunk size for `read(..., { encoding: "base64" })` (256 KiB).
pub const DEFAULT_CHUNK_BYTES: usize = 256 * 1024;
/// Hard ceiling for a single base64 chunk returned through JS/IPC (2 MiB).
pub const MAX_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Maximum file size for computing a full-file SHA-256 digest during metadata/chunk reads (64 MiB).
pub const MAX_FULL_HASH_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Video,
    Binary,
}

impl MediaKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SniffedMedia {
    pub kind: MediaKind,
    pub mime_type: &'static str,
}

/// Sniffs magic bytes for audio, video, or known binary containers.
/// Returns `None` for images (handled by `crate::image`) or unrecognized/text headers.
pub fn sniff_magic(bytes: &[u8]) -> Option<SniffedMedia> {
    if bytes.is_empty() {
        return None;
    }
    // Images are handled by crate::image — do not misclassify them here.
    if sniff_image_mime(bytes).is_some() {
        return None;
    }

    // WAV: "RIFF" + 4-byte size + "WAVE"
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/wav",
        });
    }
    // AVI: "RIFF" + 4-byte size + "AVI "
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        return Some(SniffedMedia {
            kind: MediaKind::Video,
            mime_type: "video/x-msvideo",
        });
    }
    // FLAC: "fLaC" followed by STREAMINFO metadata block (type 0, length 34 bytes)
    if bytes.len() >= 8
        && &bytes[0..4] == b"fLaC"
        && (bytes[4] & 0x7f) == 0
        && u32::from_be_bytes([0, bytes[5], bytes[6], bytes[7]]) == 34
    {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/flac",
        });
    }
    // Ogg: "OggS" + stream structure version 0x00 (Opus / Vorbis / Ogg container)
    if bytes.len() >= 5 && &bytes[0..4] == b"OggS" && bytes[4] == 0x00 {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/ogg",
        });
    }
    // MP3: ID3v2 tag ("ID3" + major version 2..=4, revision < 0xFF, flags, 4 synchsafe bytes)
    if bytes.len() >= 10
        && &bytes[0..3] == b"ID3"
        && matches!(bytes[3], 2..=4)
        && bytes[4] < 0xFF
        && (bytes[6] & 0x80) == 0
        && (bytes[7] & 0x80) == 0
        && (bytes[8] & 0x80) == 0
        && (bytes[9] & 0x80) == 0
    {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/mpeg",
        });
    }
    // ISO BMFF (MP4 / QuickTime / M4A): valid box_size in 16..=65536 and offset 4..8 == "ftyp"
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let box_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if (16..=65536).contains(&box_size) {
            let brand = &bytes[8..12];
            if matches!(brand, b"M4A " | b"M4B " | b"M4P ") {
                return Some(SniffedMedia {
                    kind: MediaKind::Audio,
                    mime_type: "audio/mp4",
                });
            }
            if brand == b"qt  " {
                return Some(SniffedMedia {
                    kind: MediaKind::Video,
                    mime_type: "video/quicktime",
                });
            }
            if matches!(
                brand,
                b"isom"
                    | b"iso2"
                    | b"iso5"
                    | b"iso6"
                    | b"mp41"
                    | b"mp42"
                    | b"avc1"
                    | b"M4V "
                    | b"dash"
            ) {
                return Some(SniffedMedia {
                    kind: MediaKind::Video,
                    mime_type: "video/mp4",
                });
            }
        }
    }
    // EBML (WebM / Matroska): 0x1A 0x45 0xDF 0xA3
    if bytes.len() >= 4 && bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        let doc_head = &bytes[..bytes.len().min(128)];
        let head = &bytes[..bytes.len().min(4096)];
        if contains_subslice(doc_head, b"\x42\x82\x84webm") || contains_subslice(doc_head, b"webm")
        {
            // Distinguish audio-only WebM (e.g. Opus/Vorbis without video track markers) vs video/webm
            let has_video = contains_subslice(head, b"V_VP8")
                || contains_subslice(head, b"V_VP9")
                || contains_subslice(head, b"V_AV1");
            let has_audio =
                contains_subslice(head, b"A_OPUS") || contains_subslice(head, b"A_VORBIS");
            if has_audio && !has_video {
                return Some(SniffedMedia {
                    kind: MediaKind::Audio,
                    mime_type: "audio/webm",
                });
            }
            return Some(SniffedMedia {
                kind: MediaKind::Video,
                mime_type: "video/webm",
            });
        }
        if contains_subslice(doc_head, b"matroska") {
            return Some(SniffedMedia {
                kind: MediaKind::Video,
                mime_type: "video/x-matroska",
            });
        }
        return Some(SniffedMedia {
            kind: MediaKind::Binary,
            mime_type: "application/octet-stream",
        });
    }
    // Raw MPEG-1/2 Layer III frame sync or ADTS AAC sync
    if is_mpeg_audio_frame(bytes) {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/mpeg",
        });
    }
    if is_adts_aac_frame(bytes) {
        return Some(SniffedMedia {
            kind: MediaKind::Audio,
            mime_type: "audio/aac",
        });
    }
    // PDF: "%PDF-"
    if bytes.len() >= 5 && &bytes[0..5] == b"%PDF-" {
        return Some(SniffedMedia {
            kind: MediaKind::Binary,
            mime_type: "application/pdf",
        });
    }
    // ZIP: PK\x03\x04 / PK\x05\x06 / PK\x07\x08
    if bytes.len() >= 4
        && bytes[0] == 0x50
        && bytes[1] == 0x4B
        && matches!(
            (bytes[2], bytes[3]),
            (0x03, 0x04) | (0x05, 0x06) | (0x07, 0x08)
        )
    {
        return Some(SniffedMedia {
            kind: MediaKind::Binary,
            mime_type: "application/zip",
        });
    }
    // GZIP: 0x1F 0x8B 0x08
    if bytes.len() >= 3 && bytes[0..3] == [0x1F, 0x8B, 0x08] {
        return Some(SniffedMedia {
            kind: MediaKind::Binary,
            mime_type: "application/gzip",
        });
    }
    None
}

/// Sniffs magic bytes and falls back to `application/octet-stream` if bytes are not valid UTF-8
/// or contain NUL bytes.
pub fn sniff_media_or_binary(bytes: &[u8]) -> Option<SniffedMedia> {
    if let Some(m) = sniff_magic(bytes) {
        return Some(m);
    }
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return Some(SniffedMedia {
            kind: MediaKind::Binary,
            mime_type: "application/octet-stream",
        });
    }
    None
}

/// Returns the HTTP `Content-Type` for a file given its header bytes (never trusts extensions).
pub fn sniff_http_content_type(bytes: &[u8]) -> &'static str {
    if let Some(img_mime) = sniff_image_mime(bytes) {
        return img_mime;
    }
    if let Some(m) = sniff_magic(bytes) {
        return m.mime_type;
    }
    if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes[0..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        Some("image/png")
    } else if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        Some("image/jpeg")
    } else if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Validates a 4-byte MPEG Layer I/II/III frame header and returns its exact frame length in bytes.
fn mpeg_header_frame_len(hdr: &[u8]) -> Option<usize> {
    if hdr.len() < 4 || hdr[0] != 0xFF || (hdr[1] & 0xE0) != 0xE0 {
        return None;
    }
    let version = (hdr[1] >> 3) & 0x03; // 00=2.5, 01=reserved, 10=2, 11=1
    let layer = (hdr[1] >> 1) & 0x03; // 00=reserved, 01=III, 10=II, 11=I
    let bitrate_idx = (hdr[2] >> 4) & 0x0F;
    let sample_idx = (hdr[2] >> 2) & 0x03;
    let padding = ((hdr[2] >> 1) & 0x01) as usize;
    if version == 0x01
        || layer == 0x00
        || bitrate_idx == 0x00
        || bitrate_idx == 0x0F
        || sample_idx == 0x03
    {
        return None;
    }
    let sample_rate: usize = match (version, sample_idx) {
        (0x03, 0) => 44100,
        (0x03, 1) => 48000,
        (0x03, 2) => 32000,
        (0x02, 0) => 22050,
        (0x02, 1) => 24000,
        (0x02, 2) => 16000,
        (0x00, 0) => 11025,
        (0x00, 1) => 12000,
        (0x00, 2) => 8000,
        _ => return None,
    };
    const V1_L3: [usize; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const V1_L2: [usize; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0,
    ];
    const V1_L1: [usize; 16] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0,
    ];
    const V2_L23: [usize; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    const V2_L1: [usize; 16] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0,
    ];

    let kbps = match (version == 0x03, layer) {
        (true, 0x01) => V1_L3[bitrate_idx as usize],
        (true, 0x02) => V1_L2[bitrate_idx as usize],
        (true, 0x03) => V1_L1[bitrate_idx as usize],
        (false, 0x03) => V2_L1[bitrate_idx as usize],
        (false, _) => V2_L23[bitrate_idx as usize],
        _ => return None,
    };
    if kbps == 0 {
        return None;
    }
    let bitrate_bps = kbps * 1000;
    let frame_len = if layer == 0x03 {
        ((12 * bitrate_bps) / sample_rate + padding) * 4
    } else if version == 0x03 || layer == 0x02 {
        (144 * bitrate_bps) / sample_rate + padding
    } else {
        (72 * bitrate_bps) / sample_rate + padding
    };
    if frame_len >= 4 {
        Some(frame_len)
    } else {
        None
    }
}

fn is_mpeg_audio_frame(bytes: &[u8]) -> bool {
    let Some(frame_len) = mpeg_header_frame_len(bytes) else {
        return false;
    };
    // When enough bytes are buffered to reach the next frame, require a second valid sync header
    // to avoid false positives on random binary payloads starting with 0xFF 0xFB.
    if bytes.len() >= frame_len + 4 {
        mpeg_header_frame_len(&bytes[frame_len..]).is_some()
    } else {
        true
    }
}

fn is_adts_aac_frame(bytes: &[u8]) -> bool {
    if bytes.len() < 7 {
        return false;
    }
    // 12-bit syncword 0xFFF, layer == 00
    if bytes[0] != 0xFF || (bytes[1] & 0xF6) != 0xF0 {
        return false;
    }
    let sampling_freq_idx = (bytes[2] >> 2) & 0x0F;
    let frame_len = (((bytes[3] & 0x03) as usize) << 11)
        | ((bytes[4] as usize) << 3)
        | (((bytes[5] >> 5) & 0x07) as usize);
    if sampling_freq_idx >= 13 || frame_len < 7 {
        return false;
    }
    if bytes.len() >= frame_len + 2 {
        bytes[frame_len] == 0xFF && (bytes[frame_len + 1] & 0xF6) == 0xF0
    } else {
        true
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Streams a SHA-256 hex digest from a reader without loading the whole file into memory.
/// Rewinds the reader back to offset 0 before returning.
pub fn stream_sha256<R: Read + Seek>(reader: &mut R) -> Result<String> {
    reader.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    reader.seek(SeekFrom::Start(0))?;
    let digest = hasher.finalize();
    Ok(hex_lower(&digest))
}

/// Computes a full-file SHA-256 hex digest if `total_bytes <= MAX_FULL_HASH_BYTES`, otherwise
/// returns an empty string so large files do not burn CPU/IO on every metadata/chunk read.
pub fn maybe_stream_sha256<R: Read + Seek>(reader: &mut R, total_bytes: u64) -> Result<String> {
    if total_bytes <= MAX_FULL_HASH_BYTES {
        stream_sha256(reader)
    } else {
        Ok(String::new())
    }
}

/// Reads an inline media/blob payload up to `limit_bytes` and returns `(base64, byte_len, sha256)`.
pub fn read_inline_base64<R: Read + Seek>(
    reader: &mut R,
    total_bytes: u64,
    limit_bytes: u64,
) -> Result<(String, usize, String)> {
    if total_bytes > limit_bytes {
        return Err(Failure::new(
            Code::CapacityExceeded,
            format!("file size ({total_bytes} bytes) exceeds inline limit ({limit_bytes} bytes)"),
            "Use transfer({ action: \"download_ticket\", path }) for streaming download, or read(path, { encoding: \"base64\", byte_offset, max_bytes }) for chunked reading.",
        ));
    }
    reader.seek(SeekFrom::Start(0))?;
    let cap = usize::try_from(total_bytes).unwrap_or(0);
    let mut raw = Vec::with_capacity(cap);
    let mut limited = reader.take(limit_bytes.saturating_add(1));
    limited.read_to_end(&mut raw)?;
    if (raw.len() as u64) > limit_bytes {
        return Err(Failure::new(
            Code::CapacityExceeded,
            format!("file grew past inline limit ({limit_bytes} bytes) while reading"),
            "Use transfer({ action: \"download_ticket\", path }) for streaming download.",
        ));
    }
    let sha = hex_lower(&Sha256::digest(&raw));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
    Ok((b64, raw.len(), sha))
}

/// Reads a bounded binary chunk `[byte_offset, byte_offset + max_bytes)` and returns
/// `(base64, bytes_read, eof)`.
pub fn read_chunk_base64<R: Read + Seek>(
    reader: &mut R,
    total_bytes: u64,
    byte_offset: u64,
    max_bytes: usize,
) -> Result<(String, usize, bool)> {
    let clamped = max_bytes.clamp(1, MAX_CHUNK_BYTES);
    if byte_offset >= total_bytes {
        return Ok((String::new(), 0, true));
    }
    reader.seek(SeekFrom::Start(byte_offset))?;
    let mut raw = Vec::with_capacity(
        clamped.min(usize::try_from(total_bytes - byte_offset).unwrap_or(clamped)),
    );
    let mut limited = reader.take(clamped as u64);
    limited.read_to_end(&mut raw)?;
    let bytes_read = raw.len();
    let eof = byte_offset.saturating_add(bytes_read as u64) >= total_bytes;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
    Ok((b64, bytes_read, eof))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sniffs_audio_video_and_binary_magic() {
        assert_eq!(
            sniff_magic(b"ID3\x04\x00\x00\x00\x00\x00\x20"),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/mpeg"
            })
        );
        assert_eq!(
            sniff_magic(b"RIFF\x24\x00\x00\x00WAVEfmt "),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/wav"
            })
        );
        assert_eq!(
            sniff_magic(b"OggS\x00\x02"),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/ogg"
            })
        );
        assert_eq!(
            sniff_magic(b"fLaC\x00\x00\x00\x22"),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/flac"
            })
        );
        assert_eq!(sniff_magic(b"fLaC is a lossless codec\n"), None);
        assert_eq!(
            sniff_http_content_type(b"fLaC is a lossless codec\n"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            sniff_magic(b"\x00\x00\x00\x18ftypM4A \x00\x00"),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/mp4"
            })
        );
        assert_eq!(
            sniff_magic(b"\x00\x00\x00\x18ftypisom\x00\x00"),
            Some(SniffedMedia {
                kind: MediaKind::Video,
                mime_type: "video/mp4"
            })
        );
        assert_eq!(
            sniff_magic(b"\x00\x00\x00\x14ftypqt  \x00\x00"),
            Some(SniffedMedia {
                kind: MediaKind::Video,
                mime_type: "video/quicktime"
            })
        );
        assert_eq!(
            sniff_magic(b"\x1A\x45\xDF\xA3\x42\x82\x84webmV_VP9"),
            Some(SniffedMedia {
                kind: MediaKind::Video,
                mime_type: "video/webm"
            })
        );
        assert_eq!(
            sniff_magic(b"\x1A\x45\xDF\xA3\x42\x82\x84webmA_OPUS"),
            Some(SniffedMedia {
                kind: MediaKind::Audio,
                mime_type: "audio/webm"
            })
        );
        assert_eq!(
            sniff_magic(b"%PDF-1.7\n"),
            Some(SniffedMedia {
                kind: MediaKind::Binary,
                mime_type: "application/pdf"
            })
        );
        assert_eq!(sniff_magic(b"hello world\n"), None);
    }

    #[test]
    fn mpeg_frame_requires_valid_second_frame_when_buffered() {
        // MPEG-1 Layer III 128 kbps 44.1 kHz, no padding -> 417 bytes per frame
        let mut valid_mp3 = vec![0u8; 417 * 2 + 4];
        valid_mp3[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        valid_mp3[417..421].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        assert!(is_mpeg_audio_frame(&valid_mp3));

        // Random binary with 0xFF 0xFB prefix but no second sync frame at offset 417
        let mut fake = vec![0u8; 417 * 2 + 4];
        fake[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        assert!(!is_mpeg_audio_frame(&fake));
    }

    #[test]
    fn chunk_read_handles_offsets_and_eof() {
        let mut cur = Cursor::new(b"abcdefghij".to_vec());
        let (b64, n, eof) = read_chunk_base64(&mut cur, 10, 2, 4).expect("chunk 1");
        assert_eq!(n, 4);
        assert!(!eof);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .expect("decode"),
            b"cdef"
        );
        let (_, n2, eof2) = read_chunk_base64(&mut cur, 10, 8, 4).expect("chunk 2");
        assert_eq!(n2, 2);
        assert!(eof2);
    }
}
