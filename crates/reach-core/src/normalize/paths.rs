use crate::operation::OperationKind;
use serde_json::{Map, Value};
use std::borrow::Cow;

pub(super) fn clean_paths(kind: OperationKind, map: &mut Map<String, Value>) {
    match kind {
        OperationKind::Read
        | OperationKind::Glob
        | OperationKind::Grep
        | OperationKind::Transfer
        | OperationKind::Git
        | OperationKind::Write
        | OperationKind::Delete => {
            clean_path_field(map, "path");
            clean_path_field(map, "cwd");
        }
        OperationKind::Edit => {
            clean_path_field(map, "path");
            clean_path_field(map, "cwd");
            if let Some(Value::Array(files)) = map.get_mut("files") {
                for item in files.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        clean_path_field(obj, "path");
                    }
                }
            }
        }
        OperationKind::Rename => {
            clean_path_field(map, "from");
            clean_path_field(map, "to");
            clean_path_field(map, "cwd");
        }
        OperationKind::ApplyPatch
        | OperationKind::Shell
        | OperationKind::ProcOpen
        | OperationKind::Recover => {
            clean_path_field(map, "cwd");
        }
        OperationKind::ProcRead | OperationKind::ProcSend | OperationKind::Info => {}
    }
}

fn clean_path_field(map: &mut Map<String, Value>, key: &str) {
    if let Some(Value::String(s)) = map.get_mut(key) {
        let cleaned = clean_path(s);
        if cleaned != *s {
            *s = cleaned;
        }
    }
}

/// Deterministically pre-clean a user-supplied path string while preserving `:LINE`,
/// `:START-END`, and `#Symbol` suffixes.
pub fn clean_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let after_uri: Cow<'_, str> = if let Some(rest) = strip_file_scheme(trimmed) {
        decode_file_uri_body(rest)
    } else {
        Cow::Borrowed(trimmed)
    };

    expand_tilde(&after_uri)
}

fn strip_file_scheme(s: &str) -> Option<&str> {
    if s.as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
    {
        Some(&s[7..])
    } else {
        None
    }
}

fn decode_file_uri_body(rest: &str) -> Cow<'_, str> {
    let rest = if rest
        .as_bytes()
        .get(..10)
        .is_some_and(|b| b[..9].eq_ignore_ascii_case(b"localhost") && b[9] == b'/')
    {
        &rest[9..]
    } else {
        rest
    };

    if rest.starts_with('/') {
        let decoded = percent_decode_utf8(rest);
        match decoded {
            Cow::Borrowed(b) => Cow::Borrowed(strip_leading_slash_before_drive(b)),
            Cow::Owned(o) => {
                let stripped = strip_leading_slash_before_drive(&o);
                if stripped.len() == o.len() {
                    Cow::Owned(o)
                } else {
                    Cow::Owned(stripped.to_string())
                }
            }
        }
    } else {
        let decoded = percent_decode_utf8(rest);
        if starts_with_windows_drive(&decoded) {
            decoded
        } else {
            Cow::Owned(format!("//{decoded}"))
        }
    }
}

fn starts_with_windows_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'/' || b[2] == b'\\')
}

fn strip_leading_slash_before_drive(s: &str) -> &str {
    match s.strip_prefix('/') {
        Some(after_slash) if starts_with_windows_drive(after_slash) => after_slash,
        _ => s,
    }
}

fn percent_decode_utf8(input: &str) -> Cow<'_, str> {
    if !input.contains('%') {
        return Cow::Borrowed(input);
    }

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let decoded = hex_val(bytes[i + 1]).zip(hex_val(bytes[i + 2]));
            if let Some((hi, lo)) = decoded {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    match String::from_utf8(out) {
        Ok(decoded) => Cow::Owned(decoded),
        Err(_) => Cow::Borrowed(input),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn expand_tilde(s: &str) -> String {
    if s == "~" {
        return home_dir().unwrap_or_else(|| "~".to_string());
    }
    let (sep, rest) = if let Some(rest) = s.strip_prefix("~/") {
        ('/', rest)
    } else if let Some(rest) = s.strip_prefix("~\\") {
        ('\\', rest)
    } else {
        return s.to_string();
    };
    let Some(home) = home_dir() else {
        return s.to_string();
    };
    let base = home.trim_end_matches(['/', '\\']);
    format!("{base}{sep}{rest}")
}

fn non_empty_env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|s| !s.is_empty())
}

fn home_dir() -> Option<String> {
    #[cfg(windows)]
    {
        non_empty_env("USERPROFILE")
            .or_else(|| non_empty_env("HOME"))
            .or_else(|| {
                let mut combined = non_empty_env("HOMEDRIVE")?;
                let path = non_empty_env("HOMEPATH")?;
                combined.push(path);
                Some(combined)
            })
            .map(|s| s.to_string_lossy().into_owned())
    }
    #[cfg(not(windows))]
    {
        non_empty_env("HOME")
            .or_else(|| non_empty_env("USERPROFILE"))
            .map(|s| s.to_string_lossy().into_owned())
    }
}
