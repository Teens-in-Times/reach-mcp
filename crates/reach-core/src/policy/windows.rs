//! Windows-specific path validation, device namespace allowlist, and normalization helpers.
use crate::error::{Failure, Result};
#[cfg_attr(not(windows), allow(dead_code))]
use crate::util::has_trailing_dot_or_space;
#[cfg(windows)]
use std::path::Component;
use std::path::Path;

#[cfg(windows)]
pub(super) fn is_verbatim_path(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if p.kind().is_verbatim()
    )
}

pub(crate) fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn is_windows_reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
    {
        return true;
    }
    if let Some(prefix) = stem.get(..3)
        && (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
    {
        let mut rest = stem[3..].chars();
        if let Some(digit) = rest.next()
            && rest.next().is_none()
            && (digit.is_ascii_digit() || matches!(digit, '¹' | '²' | '³'))
        {
            return true;
        }
    }
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn validate_windows_component(name: &str, is_verbatim: bool) -> Result<()> {
    if name.contains(':') {
        let (preview, _) = crate::util::truncate_chars(name, 32);
        return Err(Failure::invalid(format!(
            "Path component '{preview}' must not contain ':' (NTFS alternate data streams are forbidden; if this is a Windows drive like 'D:', check for accidental double-joined absolute paths — pass absolute paths as-is or use relative paths with cwd; if this was a line-range suffix, use tools.read({{ path, offset, limit }}) or tools.glob({{ pattern, cwd }}))"
        )));
    }
    if !is_verbatim && has_trailing_dot_or_space(name) {
        return Err(Failure::invalid(
            "Path component must not end with a trailing dot or space",
        ));
    }
    if is_windows_reserved_device(name) {
        return Err(Failure::invalid(
            "Path component uses a reserved Windows device name",
        ));
    }
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_allowed_verbatim_target(after: &str) -> bool {
    let bytes = after.as_bytes();
    // Allow `\\?\<ASCII letter>:\...` (drive letter followed by `:` and a separator).
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    // Allow `\\?\UNC\<host>\<share>...` where `<host>` is non-empty and not `.` / `?`,
    // and `<share>` is non-empty and not `pipe`.
    if bytes.len() >= 4
        && bytes[..3].eq_ignore_ascii_case(b"UNC")
        && matches!(bytes[3], b'\\' | b'/')
    {
        let unc_rest = &after[4..];
        let mut parts = unc_rest.split(['\\', '/']);
        let Some(host) = parts.next() else {
            return false;
        };
        if host.is_empty() || host == "." || host == "?" {
            return false;
        }
        let Some(share) = parts.next() else {
            return false;
        };
        if share.is_empty() || share.eq_ignore_ascii_case("pipe") {
            return false;
        }
        return true;
    }
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn is_windows_device_namespace(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let is_sep = |b: u8| matches!(b, b'\\' | b'/');
    // Reject NT object manager namespace (`\??\`).
    if bytes.len() >= 4
        && is_sep(bytes[0])
        && bytes[1] == b'?'
        && bytes[2] == b'?'
        && is_sep(bytes[3])
    {
        return true;
    }
    // Count leading path separators.
    let leading_seps = bytes.iter().take_while(|&&b| is_sep(b)).count();
    if leading_seps < 2 {
        return false;
    }
    let rest = &raw[leading_seps..];
    let mut rest_bytes = rest.bytes();
    match (rest_bytes.next(), rest_bytes.next()) {
        // Win32 device namespace (`\\.\...`, `//./...`, and multi-slash variants like `\\\.\...`).
        (Some(b'.'), Some(sep)) if is_sep(sep) => true,
        // Extended-length prefix (`\\?\...`): strict allowlist — only standard
        // `\\?\<Drive>:\...` and `\\?\UNC\<host>\<share>...` are permitted.
        (Some(b'?'), Some(sep)) if is_sep(sep) => {
            if leading_seps > 2 {
                return true;
            }
            !is_allowed_verbatim_target(&rest[2..])
        }
        _ => false,
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn reject_windows_device_namespace(path: &Path) -> Result<()> {
    if is_windows_device_namespace(&path.to_string_lossy()) {
        return Err(Failure::invalid(
            "Windows device namespace paths (`\\\\.\\`) are forbidden",
        ));
    }
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn normalize_windows_path_key(raw: &str) -> String {
    let lowered = if raw.is_ascii() {
        let mut out = String::with_capacity(raw.len());
        for &b in raw.as_bytes() {
            let mapped = if b == b'/' {
                b'\\'
            } else {
                b.to_ascii_lowercase()
            };
            out.push(mapped as char);
        }
        out
    } else {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if ch == '/' {
                out.push('\\');
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
        out
    };
    if let Some(unc) = lowered.strip_prefix(r"\\?\unc\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = lowered.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        lowered
    }
}
