//! Code Mode quotas, input/image/JSON validators, UTF-8 truncation, and unhandled rejections.
use super::OutputItem;
use base64::Engine;
use serde_json::value::RawValue;

pub(crate) const MAX_STORE_KEYS_PER_PRINCIPAL: usize = 64;
pub(crate) const MAX_STORE_BYTES_PER_PRINCIPAL: usize = 4 * 1024 * 1024;
pub(crate) const MAX_STORE_KEY_BYTES: usize = 256;
pub(crate) const MAX_STORED_VALUE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_INPUT_KEYS: usize = 64;
pub(crate) const MAX_INPUT_KEY_BYTES: usize = 256;
pub(crate) const MAX_INPUT_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGE_B64_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CELL_IMAGES: usize = 16;
pub(crate) const MAX_TOOL_REPLY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PENDING_HOST_BYTES_PER_CELL: usize = 16 * 1024 * 1024;

pub(crate) const MAX_ARRAY_BUFFER_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_NESTED_TOOL_CALLS: usize = 500;
pub(crate) const MAX_PENDING_TIMEOUTS: usize = 256;
pub(crate) const MAX_TOTAL_TIMEOUTS: usize = 4_096;
pub(crate) const MAX_TOOL_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_SINGLE_TEXT_BYTES: usize = 256 * 1024;
pub(crate) const MAX_CELL_TEXT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SINGLE_IMAGE_B64_BYTES: usize = 11 * 1024 * 1024; // ~8 MiB decoded
pub(crate) const MAX_ERROR_TEXT_BYTES: usize = 16 * 1024;
pub(crate) const ALLOWED_IMAGE_MIMES: &[&str] =
    &["image/png", "image/jpeg", "image/gif", "image/webp"];
pub(crate) const ALLOWED_AUDIO_MIMES: &[&str] = &[
    "audio/mpeg",
    "audio/wav",
    "audio/ogg",
    "audio/flac",
    "audio/mp4",
    "audio/aac",
    "audio/webm",
];

pub(crate) fn empty_raw_object() -> Box<RawValue> {
    // `"{}"` is statically valid JSON; `unwrap_or_default` avoids `.expect(` without `unsafe`.
    RawValue::from_string("{}".to_string()).unwrap_or_default()
}

pub(crate) fn contains_reserved_serde_key(json: &str) -> bool {
    if !json.contains("serde_json::private::") && !json.contains(r"\u") {
        return false;
    }
    let bytes = json.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let quote_start = i;
        i += 1;
        let mut has_escape = false;
        while i < len {
            if bytes[i] == b'\\' {
                has_escape = true;
                i = (i + 2).min(len);
            } else if bytes[i] == b'"' {
                break;
            } else {
                i += 1;
            }
        }
        if i >= len {
            break;
        }
        let quote_end = i;
        i += 1;

        // Only inspect strings in JSON object-key position (followed by optional whitespace + ':').
        let mut j = i;
        while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if j >= len || bytes[j] != b':' {
            continue;
        }

        let inner = &json[quote_start + 1..quote_end];
        if !has_escape {
            if inner == "$serde_json::private::RawValue" || inner == "$serde_json::private::Number"
            {
                return true;
            }
        } else if quote_end - quote_start <= 256
            && let Ok(decoded) = serde_json::from_str::<String>(&json[quote_start..=quote_end])
            && (decoded == "$serde_json::private::RawValue"
                || decoded == "$serde_json::private::Number")
        {
            return true;
        }
    }
    false
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

pub(crate) fn validate_inputs<'a>(
    inputs: impl ExactSizeIterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    if inputs.len() > MAX_INPUT_KEYS {
        return Err(format!("`inputs` exceeds {MAX_INPUT_KEYS}-key limit"));
    }
    let mut seen = std::collections::HashSet::with_capacity(inputs.len());
    let mut total = 0usize;
    for (k, v) in inputs {
        if k.len() > MAX_INPUT_KEY_BYTES {
            return Err(format!(
                "`inputs` key exceeds {MAX_INPUT_KEY_BYTES}-byte limit"
            ));
        }
        if !seen.insert(k) {
            return Err(format!("duplicate `inputs` key `{k}`"));
        }
        total = total.saturating_add(k.len()).saturating_add(v.len());
        if total > MAX_INPUT_TOTAL_BYTES {
            return Err(format!(
                "`inputs` total size exceeds {MAX_INPUT_TOTAL_BYTES}-byte limit"
            ));
        }
    }
    Ok(())
}

fn validate_base64_8mib(label: &str, data: &str) -> Result<usize, String> {
    if data.is_empty() || data.len() > MAX_SINGLE_IMAGE_B64_BYTES {
        return Err(format!(
            "{label} payload must be non-empty and <= 8 MiB decoded"
        ));
    }
    let mut decoded_len = 0usize;
    let mut scratch = [0u8; 3072];
    let bytes = data.as_bytes();
    let chunks = bytes.chunks(4096);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        if idx + 1 < total_chunks && chunk.ends_with(b"=") {
            return Err(format!("{label} payload is not valid base64"));
        }
        let n = base64::engine::general_purpose::STANDARD
            .decode_slice(chunk, &mut scratch)
            .map_err(|_| format!("{label} payload is not valid base64"))?;
        decoded_len += n;
        if decoded_len > 8 * 1024 * 1024 {
            return Err(format!("{label} payload exceeds 8 MiB decoded"));
        }
    }
    Ok(decoded_len)
}

pub(crate) fn validate_image_item(mime: &str, data: &str) -> Result<OutputItem, String> {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if !ALLOWED_IMAGE_MIMES.contains(&mime_lower.as_str()) {
        return Err(format!(
            "unsupported image MIME `{mime}` (allowed: png, jpeg, gif, webp)"
        ));
    }
    let decoded_len = validate_base64_8mib("image()", data)?;
    Ok(OutputItem::Image {
        data: data.to_string(),
        mime_type: mime_lower,
        bytes: decoded_len,
    })
}

pub(crate) fn validate_audio_item(mime: &str, data: &str) -> Result<OutputItem, String> {
    let mime_lower = mime.trim().to_ascii_lowercase();
    if !ALLOWED_AUDIO_MIMES.contains(&mime_lower.as_str()) {
        return Err(format!(
            "unsupported audio MIME `{mime}` (allowed: mpeg, wav, ogg, flac, mp4, aac, webm)"
        ));
    }
    let decoded_len = validate_base64_8mib("audio", data)?;
    Ok(OutputItem::Audio {
        data: data.to_string(),
        mime_type: mime_lower,
        bytes: decoded_len,
    })
}

pub(crate) fn validate_blob_item(uri: &str, mime: &str, data: &str) -> Result<OutputItem, String> {
    let clean_uri = uri.trim();
    if clean_uri.is_empty() || clean_uri.len() > 2048 {
        return Err("blob resource requires a non-empty `uri` <= 2048 bytes".to_string());
    }
    let mime_lower = mime.trim().to_ascii_lowercase();
    let is_rfc6838_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                    )
            })
    };
    let valid_mime = mime_lower.len() <= 128
        && mime_lower
            .split_once('/')
            .is_some_and(|(t, s)| !s.contains('/') && is_rfc6838_part(t) && is_rfc6838_part(s));
    if !valid_mime {
        return Err(format!("invalid blob MIME `{mime}`"));
    }
    let decoded_len = validate_base64_8mib("blob", data)?;
    Ok(OutputItem::ResourceBlob {
        uri: clean_uri.to_string(),
        data: data.to_string(),
        mime_type: mime_lower,
        bytes: decoded_len,
    })
}

pub(crate) fn parse_data_uri(uri: &str) -> Result<OutputItem, String> {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    };
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        return Err("remote http(s) image URLs are not supported; pass a data: URI".to_string());
    }
    if !scheme.eq_ignore_ascii_case("data") {
        return Err("invalid image URL; pass a base64 data: URI".to_string());
    }
    let (meta, data) = rest
        .split_once(',')
        .ok_or("invalid data: URI (missing comma)")?;
    let (mime, _) = meta
        .rsplit_once(';')
        .filter(|(_, enc)| enc.eq_ignore_ascii_case("base64"))
        .ok_or("data: URI must be base64-encoded")?;
    validate_image_item(mime, data)
}

pub(crate) const MAX_TRACKED_UNHANDLED_REJECTIONS: usize = 64;
pub(crate) const MAX_OVERFLOW_UNHANDLED_KEYS: usize = 8192;

#[derive(Default)]
pub(crate) struct UnhandledRejections {
    entries: Vec<(u64, String)>,
    overflow_keys: std::collections::HashMap<u64, usize>,
    untracked_overflow: usize,
}

impl UnhandledRejections {
    /// Record a rejected promise key before formatting any JS error string so re-entrant
    /// `.catch()` handlers inside exception getters find and remove the key cleanly.
    /// Returns `true` if a formatted message slot was reserved in `entries`.
    pub(crate) fn record_pending(&mut self, key: u64) -> bool {
        if self.entries.len() < MAX_TRACKED_UNHANDLED_REJECTIONS {
            self.entries.push((key, "Promise rejected".to_string()));
            true
        } else if let Some(count) = self.overflow_keys.get_mut(&key) {
            *count = count.saturating_add(1);
            false
        } else if self.overflow_keys.len() < MAX_OVERFLOW_UNHANDLED_KEYS {
            self.overflow_keys.insert(key, 1);
            false
        } else {
            self.untracked_overflow = self.untracked_overflow.saturating_add(1);
            false
        }
    }

    pub(crate) fn set_message(&mut self, key: u64, message: String) {
        if let Some((_, slot)) = self.entries.iter_mut().rev().find(|(k, _)| *k == key) {
            *slot = message;
        }
    }

    #[cfg(test)]
    pub(crate) fn record(&mut self, key: u64, message: String) {
        if self.record_pending(key) {
            self.set_message(key, message);
        }
    }

    pub(crate) fn mark_handled(&mut self, key: u64) {
        if let Some(pos) = self.entries.iter().rposition(|(k, _)| *k == key) {
            self.entries.remove(pos);
        } else if let Some(count) = self.overflow_keys.get_mut(&key) {
            if *count <= 1 {
                self.overflow_keys.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }

    pub(crate) fn take_error(&mut self) -> Option<String> {
        let overflow_total = self
            .overflow_keys
            .values()
            .copied()
            .fold(0usize, usize::saturating_add)
            .saturating_add(self.untracked_overflow);
        let total = self.entries.len().saturating_add(overflow_total);
        if total == 0 {
            return None;
        }
        let first = self.entries.first().map(|(_, m)| m.clone());
        self.entries.clear();
        self.overflow_keys.clear();
        self.untracked_overflow = 0;
        let msg = match first {
            Some(first) if total > 1 => format!(
                "Unhandled promise rejection: {first} (+{} more unhandled rejection(s))",
                total - 1
            ),
            Some(first) => format!("Unhandled promise rejection: {first}"),
            None => format!("Unhandled promise rejection ({total} unhandled rejection(s))"),
        };
        Some(truncate_utf8(&msg, MAX_ERROR_TEXT_BYTES).0)
    }
}

#[cfg(test)]
mod tests {
    use super::{contains_reserved_serde_key, empty_raw_object};

    #[test]
    fn contains_reserved_serde_key_blocks_whitespace_and_unicode_escapes() {
        for blocked in [
            r#"{"$serde_json::private::RawValue":"1"}"#,
            r#"{"a":1,"$serde_json::private::Number":"2"}"#,
            r#"{ "$serde_json::private::RawValue" : "1" }"#,
            "{\n\t\"$serde_json::private::Number\"\r\n:\t\"2\"\n}",
            r#"{"\u0024serde_json::private::RawValue":"1"}"#,
            r#"{ "\u0024serde_json::private::RawValue" : "1" }"#,
            r#"{"a":1, "\u0024serde_json::private::Number" : "2"}"#,
            r#"{"\u0024\u0073erde_json\u003a\u003aprivate\u003a\u003aRawValue":"1"}"#,
        ] {
            assert!(
                contains_reserved_serde_key(blocked),
                "expected reserved key detection for `{blocked}`"
            );
        }

        for allowed in [
            r#"{"normal":"value"}"#,
            r#"{"msg":"$serde_json::private::RawValue"}"#,
            r#"{"msg":"{\"$serde_json::private::RawValue\":1}"}"#,
            r#"{"msg":"\u0024serde_json::private::RawValue"}"#,
            r#"{"text":"\u4e2d\u6587"}"#,
        ] {
            assert!(
                !contains_reserved_serde_key(allowed),
                "unexpected reserved key detection for `{allowed}`"
            );
        }
    }

    #[test]
    fn empty_raw_object_produces_valid_empty_json_map() {
        let raw = empty_raw_object();
        assert_eq!(raw.get(), "{}");
        let parsed: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(raw.get()).expect("valid json object");
        assert!(parsed.is_empty());
    }
}
