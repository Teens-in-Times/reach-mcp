use super::*;

pub(in crate::code_mode) const FORBIDDEN_GLOBALS: &[&str] =
    &["console", "Atomics", "SharedArrayBuffer", "WebAssembly"];
pub(in crate::code_mode) const OOM_ERROR_TEXT: &str = "JavaScript heap memory limit exceeded";
pub(in crate::code_mode) const TERMINATED_ERROR_TEXT: &str = "JavaScript execution terminated";
pub(in crate::code_mode) const TOP_LEVEL_AWAIT_ERROR_TEXT: &str =
    "Top-level await never settled (no pending tool calls or timers)";
pub(in crate::code_mode) const IMAGE_ARG_ERROR: &str =
    "image() expects a data: URI, { image_url }, or { data, mime_type }";
pub(in crate::code_mode) const IMAGE_TYPE_ERROR: &str =
    "image() expects a data: URI or image object";
pub(in crate::code_mode) const IMAGE_PAYLOAD_LIMIT_ERROR: &str =
    "image() payload exceeds 8 MiB limit";
pub(in crate::code_mode) const SET_TIMEOUT_CALLBACK_ERROR: &str =
    "setTimeout expects a function callback";
pub(in crate::code_mode) const CONTENT_ARG_ERROR: &str = "content() expects a ContentBlock";
pub(in crate::code_mode) const CONTENT_OBJECT_ERROR: &str =
    "content() expects a ContentBlock object";
pub(in crate::code_mode) const CONTENT_TEXT_ERROR: &str =
    "text ContentBlock requires string `text`";
pub(in crate::code_mode) const MAX_TIMEOUT_DELAY_MS: f64 = 600_000.0;

/// Single source of truth for non-read-only JS tool names passed to `helpers.js`'s `wrapTools(...)`.
pub(in crate::code_mode) fn non_read_only_js_tools() -> Vec<&'static str> {
    OperationKind::ALL
        .iter()
        .filter(|k| !k.is_read_only())
        .map(|k| k.js_name())
        .collect()
}

pub(super) fn augment_sandbox_error(mut err: String) -> String {
    let first_line = err.lines().next().unwrap_or("");
    let tip = if err.contains("SyntaxError")
        && err.contains("JSON")
        && (err.contains("Unexpected token ':'") || err.contains("after JSON at position 1"))
    {
        Some(
            "\nTip: tools.read().text includes \"1: \" line numbers and truncates large files; call tools.read({ path, raw: true }) to read complete unnumbered JSON, or use entry.json() / entry.raw_text only when not truncated.",
        )
    } else if err.contains("SyntaxError") && err.contains("Octal escape") {
        Some(
            "\nTip: Backslash-digit sequences (e.g. Windows paths like \\04) fail in JS template strings; pass multi-line scripts or Windows paths via Exec({ inputs: { ... } }) and read INPUTS.<key>.",
        )
    } else if first_line.contains("SyntaxError")
        && !first_line.contains("JSON")
        && (err.contains("at line ")
            || first_line.contains("Unexpected")
            || first_line.contains("Invalid or unexpected token")
            || first_line.contains("missing )")
            || first_line.contains("Unterminated"))
    {
        Some(
            "\nTip: For multiline scripts/markdown or complex quotes, pass raw text via Exec({ inputs: { body: \"...\" } }) and reference INPUTS.body (e.g. tools.write(path, INPUTS.body)) to avoid JS escaping errors.",
        )
    } else if !err.contains("process.exit()")
        && !err.contains("call `exit()`")
        && !err.contains("call exit")
        && (err.contains("ReferenceError: process is not defined")
            || err.contains("ReferenceError: 'process' is not defined")
            || (err.contains("TypeError: process.") && err.contains("is not a function")))
    {
        Some(
            "\nTip: Only process.cwd() and process.platform are available in the sandbox; use tools.shell({ argv: [...] }) for env/commands.",
        )
    } else {
        None
    };
    if let Some(tip) = tip
        && err.len() + tip.len() <= MAX_ERROR_TEXT_BYTES
    {
        err.push_str(tip);
    }
    err
}

pub(in crate::code_mode) fn has_sandbox_tip(error_text: &str) -> bool {
    error_text.contains("\nTip: tools.read().text includes ")
        || error_text.contains("\nTip: Backslash-digit sequences (e.g. Windows paths like \\04)")
        || error_text.contains("\nTip: For multiline scripts/markdown or complex quotes,")
        || error_text.contains(
            "\nTip: Only process.cwd() and process.platform are available in the sandbox;",
        )
        || error_text.contains("process.exit() is unavailable in the V8 sandbox")
        || error_text.contains("process.exit() is not available in the sandbox;")
        || error_text.contains("process.env is unavailable in the V8 sandbox")
}

pub(in crate::code_mode) fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    true
}

#[inline]
pub(in crate::code_mode) fn clamp_timeout_delay_ms(n: f64) -> u64 {
    if n.is_finite() && n > 0.0 {
        n.trunc().min(MAX_TIMEOUT_DELAY_MS) as u64
    } else {
        0
    }
}

#[inline]
pub(in crate::code_mode) fn parse_timeout_id(n: f64) -> Option<u64> {
    (n.is_finite() && n > 0.0).then(|| n.trunc().min(u64::MAX as f64) as u64)
}

pub(in crate::code_mode) fn validate_store_json(
    json: String,
    max_bytes: usize,
) -> Result<(Box<RawValue>, usize), String> {
    if json.len() > max_bytes {
        return Err(format!(
            "serialized JS value exceeds {max_bytes}-byte limit ({} bytes)",
            json.len()
        ));
    }
    if contains_reserved_serde_key(&json) {
        return Err("reserved JSON key is not permitted".to_string());
    }
    let raw = RawValue::from_string(json)
        .map_err(|e| format!("failed to serialize JavaScript value: {e}"))?;
    let bytes = raw.get().len();
    Ok((raw, bytes))
}

#[inline]
pub(in crate::code_mode) fn store_key_too_long_error() -> String {
    format!("store() key exceeds {MAX_STORE_KEY_BYTES} bytes")
}

#[inline]
pub(in crate::code_mode) fn unserializable_store_error(key: &str) -> String {
    format!("Unable to store {key:?}: only plain JSON-serializable values can be stored")
}

#[inline]
pub(in crate::code_mode) fn format_content_block_error(other: &str) -> String {
    format!("unsupported ContentBlock type `{other}`")
}

#[inline]
pub(in crate::code_mode) fn unsupported_import_error(spec: &str) -> String {
    format!("Unsupported import in exec: {spec}")
}

pub(in crate::code_mode) fn parse_image_fields(
    image_url: Option<String>,
    data: Option<String>,
    mime_type: Option<String>,
    mime_type_camel: Option<String>,
) -> Result<OutputItem, String> {
    if let Some(url) = image_url {
        return parse_data_uri(&url);
    }
    let data = data.ok_or("image() object requires non-empty `data` or `image_url`")?;
    let mime = mime_type
        .or(mime_type_camel)
        .ok_or("image() object requires non-empty `mime_type`")?;
    validate_image_item(&mime, &data)
}

pub(in crate::code_mode) fn serialize_all_tools(
    enabled: &[ToolSpecEntry],
) -> Result<String, String> {
    #[derive(Serialize)]
    struct AllToolEntry<'a> {
        name: &'a str,
        description: &'a str,
        signature: &'a str,
        read_only: bool,
        cold: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        example: Option<&'a str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        params: &'a Vec<(String, String)>,
    }
    let arr: Vec<AllToolEntry<'_>> = enabled
        .iter()
        .map(|t| AllToolEntry {
            name: &t.js_name,
            description: &t.description,
            signature: if t.full_ts_signature.is_empty() {
                &t.ts_signature
            } else {
                &t.full_ts_signature
            },
            read_only: t.read_only,
            cold: t.cold,
            example: t.example.as_deref(),
            params: &t.params,
        })
        .collect();
    serde_json::to_string(&arr).map_err(|e| e.to_string())
}

#[inline]
pub(in crate::code_mode) fn prop_too_large_error(name: &str, max_bytes: usize) -> String {
    format!("`{name}` exceeds {max_bytes}-byte limit")
}

#[inline]
pub(in crate::code_mode) fn serialized_value_too_large_error(
    max_bytes: usize,
    actual: usize,
    approx: bool,
) -> String {
    if approx {
        format!("serialized JS value exceeds {max_bytes}-byte limit ({actual}+ bytes)")
    } else {
        format!("serialized JS value exceeds {max_bytes}-byte limit ({actual} bytes)")
    }
}

pub(in crate::code_mode) fn parse_image_object_with<E>(
    mut get_prop: impl FnMut(&str, usize) -> Result<Option<String>, E>,
    map_err: impl FnOnce(String) -> E,
) -> Result<OutputItem, E> {
    let image_url = get_prop("image_url", MAX_SINGLE_IMAGE_B64_BYTES + 64)?;
    if image_url.is_some() {
        return parse_image_fields(image_url, None, None, None).map_err(map_err);
    }
    let data = get_prop("data", MAX_SINGLE_IMAGE_B64_BYTES)?;
    if data.as_deref().is_none_or(|d| d.trim().is_empty()) {
        return parse_image_fields(None, data, None, None).map_err(map_err);
    }
    let mime_type = get_prop("mime_type", 128)?;
    let mime_type_camel = if mime_type.is_none() {
        get_prop("mimeType", 128)?
    } else {
        None
    };
    parse_image_fields(None, data, mime_type, mime_type_camel).map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn augment_sandbox_error_adds_inputs_tip_for_octal_escape_in_template_strings() {
        let raw = "SyntaxError: Octal escape sequences are not allowed in template strings.\n  at line 3:12"
            .to_owned();
        let augmented = augment_sandbox_error(raw);
        assert!(
            augmented.contains("INPUTS.<key>") && augmented.contains("Exec({ inputs:"),
            "{augmented}"
        );
        assert!(has_sandbox_tip(&augmented));
    }

    #[test]
    fn augment_sandbox_error_adds_inputs_tip_for_multiline_js_syntax_errors() {
        for raw in [
            "SyntaxError: Unexpected identifier 'fn'\n  at line 132:19\n  > 132 | md.append('JSON fn')",
            "SyntaxError: missing ) after argument list\n  at line 1:177",
        ] {
            let augmented = augment_sandbox_error(raw.to_owned());
            assert!(
                augmented.contains("INPUTS.body") && augmented.contains("Exec({ inputs:"),
                "{augmented}"
            );
            assert!(has_sandbox_tip(&augmented));
        }

        // JSON.parse SyntaxError keeps the JSON-specific tip rather than the multiline JS tip.
        let json_err =
            augment_sandbox_error("SyntaxError: Unexpected token ':' in JSON at position 1".into());
        assert!(
            json_err.contains("tools.read({ path, raw: true })"),
            "{json_err}"
        );
        assert!(!json_err.contains("INPUTS.body"), "{json_err}");
    }
}
