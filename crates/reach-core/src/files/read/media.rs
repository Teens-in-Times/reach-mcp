//! Media, audio, blob, and chunked base64 file readers for `read(path, opts?)`.
use super::super::{AudioFile, BinaryChunk, BlobFile, MediaMeta, ReadEntry};
use crate::{
    changes,
    error::{Code, Failure, Result},
    media::{
        DEFAULT_CHUNK_BYTES, MAX_INLINE_AUDIO_BYTES, MAX_INLINE_BLOB_BYTES, MediaKind,
        maybe_stream_sha256, read_chunk_base64, read_inline_base64, sniff_magic,
        sniff_media_or_binary,
    },
};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

fn open_regular(canon_path: &Path) -> Result<fs::File> {
    match changes::open_regular_read(canon_path, true) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Failure::new(
            Code::NotFound,
            "File not found",
            "Check the path or list its parent directory.",
        )),
        Err(e) if changes::exclusive(&e) => Err(changes::exclusively_held()),
        Err(e) => Err(e.into()),
    }
}

fn sha_prefix(full_sha: &str) -> String {
    full_sha.chars().take(12).collect()
}

/// Explicit chunked base64 read (`binary: true` or `encoding: "base64"`).
pub(super) fn read_binary_chunk(
    path: &Path,
    canon_path: &Path,
    byte_offset: Option<u64>,
    max_bytes: Option<usize>,
) -> Result<ReadEntry> {
    let mut file = open_regular(canon_path)?;
    let total_bytes = file.metadata()?.len();
    let mut head = [0u8; 4096];
    let head_len = file.read(&mut head)?;
    let mime_type = crate::media::sniff_http_content_type(&head[..head_len])
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .to_owned();

    let offset = byte_offset.unwrap_or(0);
    let sha256_prefix = if offset == 0 {
        sha_prefix(&maybe_stream_sha256(&mut file, total_bytes)?)
    } else {
        String::new()
    };
    let want = max_bytes.unwrap_or(DEFAULT_CHUNK_BYTES);
    let (data_base64, bytes, eof) = read_chunk_base64(&mut file, total_bytes, offset, want)?;

    Ok(ReadEntry::BinaryChunk(BinaryChunk {
        path: crate::util::clean_path(path),
        mime_type,
        total_bytes,
        byte_offset: offset,
        bytes,
        eof,
        sha256_prefix,
        data_base64,
        download_path: None,
    }))
}

/// Explicit `emit_blob: true` read for small videos or arbitrary binary files (`<= 8 MiB`).
pub(super) fn read_inline_blob(path: &Path, canon_path: &Path) -> Result<ReadEntry> {
    let mut file = open_regular(canon_path)?;
    let total_bytes = file.metadata()?.len();
    let mut head = [0u8; 4096];
    let head_len = file.read(&mut head)?;
    let mime_type = crate::media::sniff_http_content_type(&head[..head_len])
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .to_owned();

    let (data, bytes, sha256) = read_inline_base64(&mut file, total_bytes, MAX_INLINE_BLOB_BYTES)?;
    let clean = crate::util::clean_path(path);
    let uri = path_to_file_uri(&clean);
    Ok(ReadEntry::Blob(BlobFile {
        kind: "blob".to_owned(),
        path: clean,
        uri,
        mime_type,
        bytes,
        sha256,
        data,
        download_path: None,
    }))
}

/// Automatic media/binary routing from an already-buffered small file (`<= 1 MiB`).
pub(super) fn read_non_text_media_from_bytes(path: &Path, buf: &[u8]) -> Option<ReadEntry> {
    let sniffed = sniff_media_or_binary(buf)?;
    let total_bytes = buf.len() as u64;
    let clean = crate::util::clean_path(path);

    if sniffed.kind == MediaKind::Audio && total_bytes <= MAX_INLINE_AUDIO_BYTES {
        let mut cursor = std::io::Cursor::new(buf);
        if let Ok((data, bytes, sha256)) =
            read_inline_base64(&mut cursor, total_bytes, MAX_INLINE_AUDIO_BYTES)
        {
            return Some(ReadEntry::Audio(AudioFile {
                kind: "audio".to_owned(),
                path: clean,
                mime_type: sniffed.mime_type.to_owned(),
                bytes,
                sha256,
                data,
                download_path: None,
            }));
        }
    }

    let full_sha = crate::util::hash(buf);
    let hint = media_hint(sniffed.kind, total_bytes);
    Some(ReadEntry::MediaMeta(MediaMeta {
        kind: sniffed.kind.as_str().to_owned(),
        path: clean,
        mime_type: sniffed.mime_type.to_owned(),
        total_bytes,
        sha256_prefix: sha_prefix(&full_sha),
        hint,
        download_path: None,
    }))
}

/// Automatic media/binary routing from an open file reader (for files `> 1 MiB` or fallback).
pub(super) fn read_non_text_media_from_reader<R: Read + Seek>(
    path: &Path,
    reader: &mut R,
    total_bytes: u64,
    peek_head: &[u8],
) -> Result<ReadEntry> {
    let sniffed = sniff_magic(peek_head).unwrap_or(crate::media::SniffedMedia {
        kind: MediaKind::Binary,
        mime_type: "application/octet-stream",
    });
    let clean = crate::util::clean_path(path);

    if sniffed.kind == MediaKind::Audio && total_bytes <= MAX_INLINE_AUDIO_BYTES {
        let (data, bytes, sha256) =
            read_inline_base64(reader, total_bytes, MAX_INLINE_AUDIO_BYTES)?;
        return Ok(ReadEntry::Audio(AudioFile {
            kind: "audio".to_owned(),
            path: clean,
            mime_type: sniffed.mime_type.to_owned(),
            bytes,
            sha256,
            data,
            download_path: None,
        }));
    }

    reader.seek(SeekFrom::Start(0))?;
    let full_sha = maybe_stream_sha256(reader, total_bytes)?;
    let hint = media_hint(sniffed.kind, total_bytes);
    Ok(ReadEntry::MediaMeta(MediaMeta {
        kind: sniffed.kind.as_str().to_owned(),
        path: clean,
        mime_type: sniffed.mime_type.to_owned(),
        total_bytes,
        sha256_prefix: sha_prefix(&full_sha),
        hint,
        download_path: None,
    }))
}

fn media_hint(kind: MediaKind, total_bytes: u64) -> String {
    match kind {
        MediaKind::Audio => {
            "Audio exceeds 8 MiB inline limit; use transfer({ action: \"download_ticket\", path }) for streaming download or read(path, { encoding: \"base64\", byte_offset, max_bytes }) for chunked reading.".to_owned()
        }
        MediaKind::Video | MediaKind::Binary if total_bytes <= MAX_INLINE_BLOB_BYTES => {
            "Use read(path, { emit_blob: true }) to emit an inline MCP resource blob (<= 8 MiB), read(path, { encoding: \"base64\", byte_offset, max_bytes }) for chunks, or transfer({ action: \"download_ticket\", path }) for streaming download.".to_owned()
        }
        MediaKind::Video | MediaKind::Binary => {
            "Use transfer({ action: \"download_ticket\", path }) or GET /files?path=... for streaming download, or read(path, { encoding: \"base64\", byte_offset, max_bytes }) for chunked reading.".to_owned()
        }
    }
}

/// Converts a local filesystem path into a standards-compliant RFC 8089 `file://` URI
/// (e.g., `D:\dir\中文 clip.mp4` -> `file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4`,
/// `/tmp/a b.mp4` -> `file:///tmp/a%20b.mp4`).
pub(crate) fn path_to_file_uri(path: &Path) -> String {
    path_str_to_file_uri(&path.to_string_lossy())
}

pub(crate) fn path_str_to_file_uri(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        if rest
            .get(..4)
            .is_some_and(|h| h.eq_ignore_ascii_case("unc/"))
        {
            s = format!("//{}", &rest[4..]);
        } else {
            s = rest.to_owned();
        }
    }
    if let Some(unc_rest) = s.strip_prefix("//") {
        let mut out = String::with_capacity(unc_rest.len() + 16);
        out.push_str("file://");
        percent_encode_uri_path(unc_rest, false, &mut out);
        return out;
    }
    let bytes = s.as_bytes();
    let is_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let mut out = String::with_capacity(s.len() + 16);
    if is_win_drive {
        out.push_str("file:///");
        percent_encode_uri_path(&s, true, &mut out);
    } else if s.starts_with('/') {
        out.push_str("file://");
        percent_encode_uri_path(&s, false, &mut out);
    } else {
        out.push_str("file:///");
        percent_encode_uri_path(&s, false, &mut out);
    }
    out
}

fn percent_encode_uri_path(s: &str, preserve_drive_colon: bool, out: &mut String) {
    use std::fmt::Write;
    for (idx, b) in s.bytes().enumerate() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/')
            || (preserve_drive_colon && idx == 1 && b == b':');
        if keep {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::path_str_to_file_uri;

    #[test]
    fn rfc8089_file_uri_handles_windows_posix_spaces_and_unicode() {
        assert_eq!(
            path_str_to_file_uri(r"D:\dir\中文 clip.mp4"),
            "file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4"
        );
        assert_eq!(
            path_str_to_file_uri(r"\\?\C:\Users\my name\clip.mp4"),
            "file:///C:/Users/my%20name/clip.mp4"
        );
        assert_eq!(
            path_str_to_file_uri("/tmp/a b.mp4"),
            "file:///tmp/a%20b.mp4"
        );
        assert_eq!(
            path_str_to_file_uri(r"\\server\share\a b.bin"),
            "file://server/share/a%20b.bin"
        );
    }
}
