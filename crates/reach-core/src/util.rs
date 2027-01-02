//! Small pure helpers shared across modules (serde skip predicates, clocks, bounded text, lock recovery).
pub mod encoding;
pub mod redact;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

#[inline]
pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

#[inline]
pub(crate) fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[inline]
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[inline]
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Lock a `std::sync::Mutex`, recovering the inner guard if a previous holder panicked
/// and clearing the poison flag so a single panic does not cascade across unrelated requests.
#[inline]
pub(crate) fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            mutex.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Lock a `std::sync::Mutex` protecting discardable cache state; if poisoned, reset the
/// inner state to `T::default()` and clear the poison flag so stale/half-updated invariants
/// are never observed.
#[inline]
pub(crate) fn lock_reset_on_poison<T: Default>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = T::default();
            mutex.clear_poison();
            guard
        }
    }
}

/// Acquire a read guard on a `std::sync::RwLock`, recovering cleanly if poisoned.
#[inline]
pub(crate) fn rwlock_read_or_recover<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => {
            lock.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Acquire a write guard on a `std::sync::RwLock`, recovering cleanly if poisoned.
#[inline]
pub(crate) fn rwlock_write_or_recover<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => {
            lock.clear_poison();
            poisoned.into_inner()
        }
    }
}

/// Sanitize a host label into a safe, bounded identifier (max 64 chars, no control chars or backticks).
pub(crate) fn sanitize_host_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() && *c != '`')
        .take(64)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Truncate a string to at most `max_chars` Unicode scalar values without allocating,
/// reporting whether truncation occurred.
#[inline]
pub(crate) fn truncate_chars_cow(
    line: &str,
    max_chars: usize,
) -> (std::borrow::Cow<'_, str>, bool) {
    if line.len() <= max_chars {
        return (std::borrow::Cow::Borrowed(line), false);
    }
    match line.char_indices().nth(max_chars) {
        Some((idx, _)) => (std::borrow::Cow::Borrowed(&line[..idx]), true),
        None => (std::borrow::Cow::Borrowed(line), false),
    }
}

/// Truncate a string to at most `max_chars` Unicode scalar values, reporting whether truncation occurred.
#[inline]
pub(crate) fn truncate_chars(line: &str, max_chars: usize) -> (String, bool) {
    let (s, truncated) = truncate_chars_cow(line, max_chars);
    (s.into_owned(), truncated)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn has_trailing_dot_or_space(seg: &str) -> bool {
    seg.ends_with(' ') || (seg.ends_with('.') && seg != "." && seg != "..")
}

/// Strip Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) for clean wire/display paths
/// while preserving long paths (>= 248 chars) or paths with trailing spaces/dots verbatim.
pub fn clean_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            if unc.len() + 2 < 248 && !unc.split('\\').any(has_trailing_dot_or_space) {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return path.to_path_buf();
        }
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() < 248
            && rest.as_bytes().get(1) == Some(&b':')
            && !rest.split('\\').any(has_trailing_dot_or_space)
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

pub fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Format a SHA-256 digest into a 64-byte lowercase ASCII hex buffer on the stack (zero heap allocation).
#[inline]
pub fn hash_hex_stack(bytes: &[u8]) -> [u8; 64] {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    out
}

pub const SHORT_HASH_LEN: usize = 8;
pub const WIRE_HASH_LEN: usize = 16;

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn short_hash(full: &str) -> &str {
    truncate_utf8_prefix(full, SHORT_HASH_LEN)
}

pub fn wire_hash(full: &str) -> &str {
    truncate_utf8_prefix(full, WIRE_HASH_LEN)
}

/// Trim up to 3 trailing bytes if they form an incomplete UTF-8 sequence split
/// across a chunk boundary, even when earlier bytes contain invalid UTF-8 (e.g. OEM output).
pub(crate) fn trim_incomplete_utf8_tail(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    if len == 0 {
        return bytes;
    }
    let start = len.saturating_sub(3);
    for i in (start..len).rev() {
        let b = bytes[i];
        if b < 0x80 {
            return bytes;
        }
        if (b & 0xC0) != 0x80 {
            let expected = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                return bytes;
            };
            if len - i < expected
                && std::str::from_utf8(&bytes[i..]).is_err_and(|e| e.error_len().is_none())
            {
                return &bytes[..i];
            }
            return bytes;
        }
    }
    bytes
}

/// Normalize an IP address for rate-limit bucketing: canonicalize IPv4-mapped IPv6
/// addresses and zero the lower 64 bits of IPv6 addresses to group by `/64` prefix.
pub(crate) fn normalize_rate_limit_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            let prefix = [
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7], 0, 0, 0, 0, 0, 0, 0, 0,
            ];
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(prefix))
        }
    }
}

#[cfg(unix)]
pub(crate) const O_NONBLOCK: i32 = {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0x0800
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

#[cfg(unix)]
pub(crate) const O_NOFOLLOW: i32 = {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x20000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

#[cfg(unix)]
fn is_eloop_for_os(os: &str, raw_os_error: Option<i32>) -> bool {
    match os {
        "linux" | "android" => raw_os_error == Some(40),
        // ELOOP (62) or EMLINK (31, returned by O_NOFOLLOW on FreeBSD).
        "freebsd" => matches!(raw_os_error, Some(62 | 31)),
        // ELOOP (62) or EFTYPE (79, returned by O_NOFOLLOW on NetBSD).
        "netbsd" => matches!(raw_os_error, Some(62 | 79)),
        "macos" | "ios" | "openbsd" | "dragonfly" => raw_os_error == Some(62),
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) fn is_eloop(e: &std::io::Error) -> bool {
    is_eloop_for_os(std::env::consts::OS, e.raw_os_error())
}

#[cfg(test)]
mod tests {
    use super::{short_hash, wire_hash};

    #[test]
    fn hash_truncation_respects_utf8_boundaries() {
        let s = "abcdef€ghijklmnoé";
        assert_eq!(short_hash(s), "abcdef");
        assert!(wire_hash(s).len() <= 16);
        assert_eq!(wire_hash(s), "abcdef€ghijklm");
        assert_eq!(short_hash("0123456789abcdef"), "01234567");
        assert_eq!(wire_hash("0123456789abcdef01"), "0123456789abcdef");
    }

    #[cfg(unix)]
    #[test]
    fn is_eloop_matches_platform_specific_errno_codes() {
        use super::is_eloop_for_os;
        assert!(is_eloop_for_os("linux", Some(40)));
        assert!(!is_eloop_for_os("linux", Some(62)));
        assert!(!is_eloop_for_os("linux", Some(31)));
        assert!(!is_eloop_for_os("linux", Some(79)));

        assert!(is_eloop_for_os("android", Some(40)));
        assert!(is_eloop_for_os("macos", Some(62)));
        assert!(!is_eloop_for_os("macos", Some(40)));

        assert!(is_eloop_for_os("freebsd", Some(62)));
        assert!(is_eloop_for_os("freebsd", Some(31)));
        assert!(!is_eloop_for_os("freebsd", Some(79)));

        assert!(is_eloop_for_os("netbsd", Some(62)));
        assert!(is_eloop_for_os("netbsd", Some(79)));
        assert!(!is_eloop_for_os("netbsd", Some(31)));

        assert!(is_eloop_for_os("openbsd", Some(62)));
        assert!(is_eloop_for_os("dragonfly", Some(62)));
        assert!(!is_eloop_for_os("solaris", Some(40)));
    }
}
