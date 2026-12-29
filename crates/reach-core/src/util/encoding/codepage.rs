// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Legacy Windows/OEM codepage tables, 3-stage system codepage priority selector, pure-Rust
//! CP1252 / IBM866 codecs, and Windows `kernel32` lossless `MultiByteToWideChar` /
//! `WideCharToMultiByte` FFI (`T0`, zero upward dependencies).

use super::{EncodingError, FALLBACK_PROBE_BYTES};

/// Supported Windows codepage identifiers (matching `fastsh` 16-codepage table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodePageId(pub u32);

impl CodePageId {
    pub const IBM866: Self = Self(866);
    pub const WINDOWS_874: Self = Self(874);
    pub const SHIFT_JIS: Self = Self(932);
    pub const GBK: Self = Self(936);
    pub const EUC_KR: Self = Self(949);
    pub const BIG5: Self = Self(950);
    pub const WINDOWS_1250: Self = Self(1250);
    pub const WINDOWS_1251: Self = Self(1251);
    pub const WINDOWS_1252: Self = Self(1252);
    pub const WINDOWS_1253: Self = Self(1253);
    pub const WINDOWS_1254: Self = Self(1254);
    pub const WINDOWS_1255: Self = Self(1255);
    pub const WINDOWS_1256: Self = Self(1256);
    pub const WINDOWS_1257: Self = Self(1257);
    pub const WINDOWS_1258: Self = Self(1258);
    pub const GB18030: Self = Self(54936);

    #[allow(dead_code)]
    pub const fn code(self) -> u32 {
        self.0
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub const fn is_supported_windows_cp(cp: u32) -> bool {
        matches!(cp, 866 | 874 | 932 | 936 | 949 | 950 | 1250..=1258 | 54936)
    }

    pub const fn label(self) -> &'static str {
        match self.0 {
            866 => "ibm866",
            874 => "windows-874",
            932 => "shift_jis",
            936 => "gbk",
            949 => "euc-kr",
            950 => "big5",
            1250 => "windows-1250",
            1251 => "windows-1251",
            1252 => "windows-1252",
            1253 => "windows-1253",
            1254 => "windows-1254",
            1255 => "windows-1255",
            1256 => "windows-1256",
            1257 => "windows-1257",
            1258 => "windows-1258",
            54936 => "gb18030",
            _ => "legacy_codepage",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "866" | "cp866" | "ibm866" | "oem866" => Some(Self::IBM866),
            "874" | "cp874" | "windows-874" | "tis-620" => Some(Self::WINDOWS_874),
            "932" | "cp932" | "shift_jis" | "shift-jis" | "sjis" | "ms932" => Some(Self::SHIFT_JIS),
            "936" | "cp936" | "gbk" | "gb2312" | "ms936" => Some(Self::GBK),
            "949" | "cp949" | "euc-kr" | "euc_kr" | "uhc" | "ms949" => Some(Self::EUC_KR),
            "950" | "cp950" | "big5" | "big5-hkscs" | "ms950" => Some(Self::BIG5),
            "1250" | "cp1250" | "windows-1250" => Some(Self::WINDOWS_1250),
            "1251" | "cp1251" | "windows-1251" => Some(Self::WINDOWS_1251),
            "1252" | "cp1252" | "windows-1252" | "latin1" | "iso-8859-1" => {
                Some(Self::WINDOWS_1252)
            }
            "1253" | "cp1253" | "windows-1253" => Some(Self::WINDOWS_1253),
            "1254" | "cp1254" | "windows-1254" => Some(Self::WINDOWS_1254),
            "1255" | "cp1255" | "windows-1255" => Some(Self::WINDOWS_1255),
            "1256" | "cp1256" | "windows-1256" => Some(Self::WINDOWS_1256),
            "1257" | "cp1257" | "windows-1257" => Some(Self::WINDOWS_1257),
            "1258" | "cp1258" | "windows-1258" => Some(Self::WINDOWS_1258),
            "54936" | "cp54936" | "gb18030" => Some(Self::GB18030),
            _ => None,
        }
    }
}

/// Exact Windows-1252 (`CP1252`) mapping table for bytes `0x80..=0x9F`.
/// `0xFFFD` marks the 5 unassigned/undefined bytes (`0x81`, `0x8D`, `0x8F`, `0x90`, `0x9D`).
const CP1252_80_9F: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, // 80..=87 (81 undef)
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, // 88..=8F (8D, 8F undef)
    0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, // 90..=97 (90 undef)
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178, // 98..=9F (9D undef)
];

/// Exact IBM866 (`CP866`) Cyrillic OEM mapping table for bytes `0x80..=0xFF`.
const IBM866_80_FF: [u16; 128] = [
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417, 0x0418, 0x0419, 0x041A, 0x041B,
    0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F, 0x0430, 0x0431, 0x0432, 0x0433,
    0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557,
    0x255D, 0x255C, 0x255B, 0x2510, 0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044A, 0x044B,
    0x044C, 0x044D, 0x044E, 0x044F, 0x0401, 0x0451, 0x0404, 0x0454, 0x0407, 0x0457, 0x040E, 0x045E,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x2116, 0x00A4, 0x25A0, 0x00A0,
];

/// Three-stage Windows codepage priority selector (distilled from `fastsh/src/encoding.rs`):
/// 1. Non-zero, non-UTF8 (`!= 65001`) `GetConsoleOutputCP()` if supported;
/// 2. Supported `GetOEMCP()`;
/// 3. CJK multi-byte ANSI `GetACP()` (`932 | 936 | 949 | 950 | 54936`), intentionally refusing
///    to blindly assume `Windows-1252` on Western `CP437`/`65001` consoles for arbitrary bytes.
#[cfg_attr(not(windows), allow(dead_code))]
pub const fn detect_windows_codepage_encoding(
    console_cp: u32,
    oem_cp: u32,
    acp: u32,
) -> Option<CodePageId> {
    if console_cp != 0 && console_cp != 65001 && CodePageId::is_supported_windows_cp(console_cp) {
        return Some(CodePageId(console_cp));
    }
    if CodePageId::is_supported_windows_cp(oem_cp) {
        return Some(CodePageId(oem_cp));
    }
    if matches!(acp, 932 | 936 | 949 | 950 | 54936) {
        return Some(CodePageId(acp));
    }
    None
}

#[cfg(windows)]
pub(super) fn query_active_windows_codepages() -> (u32, u32, u32) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleOutputCP() -> u32;
        fn GetOEMCP() -> u32;
        fn GetACP() -> u32;
    }
    // SAFETY: Parameterless Win32 codepage queries with no memory operands or side effects.
    unsafe { (GetConsoleOutputCP(), GetOEMCP(), GetACP()) }
}

/// 256-byte lookup table mapping `true` to NUL (`0x00`) and forbidden binary C0 control bytes
/// (`0x01..=0x1F` excluding TAB `0x09`, LF `0x0A`, FF `0x0C`, CR `0x0D`, ESC `0x1B`).
pub(super) const FORBIDDEN_BINARY_BYTE_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut b = 0usize;
    while b < 0x20 {
        if b != (b'\t' as usize)
            && b != (b'\n' as usize)
            && b != 0x0C
            && b != (b'\r' as usize)
            && b != 0x1B
        {
            lut[b] = true;
        }
        b += 1;
    }
    lut
};

#[inline]
pub(super) const fn is_forbidden_binary_control(b: u8) -> bool {
    FORBIDDEN_BINARY_BYTE_LUT[b as usize]
}

/// Single-pass 256-byte LUT scan checking the entire slice for NUL (`0x00`) or forbidden binary
/// C0 control bytes simultaneously (eliminating `> 128 KiB` mid-file C0 blind spots).
#[inline]
pub(super) fn contains_nul_or_forbidden_c0(bytes: &[u8]) -> bool {
    for &b in bytes {
        if FORBIDDEN_BINARY_BYTE_LUT[b as usize] {
            return true;
        }
    }
    false
}

#[inline]
pub(super) fn is_forbidden_decoded_char(ch: char) -> bool {
    let u = ch as u32;
    u == 0
        || (u < 0x20 && !matches!(u, 0x09 | 0x0A | 0x0C | 0x0D | 0x1B))
        || u == 0x7F
        || (0x80..=0x9F).contains(&u)
}

pub(super) fn decode_cp1252(bytes: &[u8], strict: bool) -> Result<(String, bool), EncodingError> {
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 8);
    let mut had_lossy = false;
    for &b in bytes {
        if is_forbidden_binary_control(b) {
            return Err(EncodingError::BinaryOrNul);
        }
        if !(0x80..0xA0).contains(&b) {
            out.push(b as char);
        } else {
            match CP1252_80_9F[(b - 0x80) as usize] {
                0xFFFD if strict => return Err(EncodingError::UnsupportedOrInvalidBytes),
                0xFFFD => {
                    had_lossy = true;
                    out.push('\u{FFFD}');
                }
                u => out.push(
                    char::from_u32(u32::from(u)).ok_or(EncodingError::UnsupportedOrInvalidBytes)?,
                ),
            }
        }
    }
    Ok((out, had_lossy))
}

pub(super) fn encode_cp1252_strict(text: &str) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let u = ch as u32;
        if u == 0 {
            return Err(EncodingError::BinaryOrNul);
        }
        if u < 0x80 || (0xA0..=0xFF).contains(&u) {
            out.push(u as u8);
        } else if let Some(idx) = CP1252_80_9F
            .iter()
            .position(|&m| m != 0xFFFD && u32::from(m) == u)
        {
            out.push(0x80 + idx as u8);
        } else {
            return Err(EncodingError::UnmappableCharacter);
        }
    }
    Ok(out)
}

pub(super) fn decode_ibm866_strict(bytes: &[u8]) -> Result<String, EncodingError> {
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 4);
    for &b in bytes {
        if is_forbidden_binary_control(b) {
            return Err(EncodingError::BinaryOrNul);
        }
        if b < 0x80 {
            out.push(b as char);
        } else {
            let u = u32::from(IBM866_80_FF[(b - 0x80) as usize]);
            let Some(ch) = char::from_u32(u) else {
                return Err(EncodingError::UnsupportedOrInvalidBytes);
            };
            out.push(ch);
        }
    }
    Ok(out)
}

pub(super) fn encode_ibm866_strict(text: &str) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let u = ch as u32;
        if u == 0 {
            return Err(EncodingError::BinaryOrNul);
        }
        if u < 0x80 {
            out.push(u as u8);
        } else if let Some(idx) = IBM866_80_FF.iter().position(|&m| u32::from(m) == u) {
            out.push(0x80 + idx as u8);
        } else {
            return Err(EncodingError::UnmappableCharacter);
        }
    }
    Ok(out)
}

/// Guards heuristic (unconfigured) Windows-1252 fallback against swallowing:
/// 1. Mixed valid multi-byte UTF-8 + corrupted/truncated bytes (e.g. `b"你好\xff"` or `b"caf\xc3\xa9\xff"`);
/// 2. Truncated trailing 3/4-byte UTF-8 sequences at EOF (e.g. `b"hello \xe4\xb8"`);
/// 3. Consecutive high-byte runs (`>= 4` bytes in `0xA0..=0xFF`) typical of unconfigured CJK GBK/Big5.
pub(super) fn looks_like_corrupted_multibyte_for_auto_cp1252(bytes: &[u8]) -> bool {
    const CP1252_CLOSING_PUNCT: &[u8] = &[0x85, 0x92, 0x94, 0x96, 0x97, 0xBB];

    // Check trailing incomplete 3/4-byte UTF-8 sequence at EOF.
    let tail_start = bytes.len().saturating_sub(3);
    for i in tail_start..bytes.len() {
        let rem = &bytes[i..];
        if rem.len() >= 2
            && (rem[0] >= 0xE0 && rem[0] <= 0xF4)
            && !CP1252_CLOSING_PUNCT.contains(&rem[1])
            && std::str::from_utf8(rem)
                .is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
        {
            return true;
        }
    }

    // Scan probe window for valid multi-byte UTF-8 sequences or >= 4 consecutive 0xA0..=0xFF CJK runs.
    let probe = &bytes[..bytes.len().min(FALLBACK_PROBE_BYTES)];
    let mut consecutive_high = 0usize;
    let mut i = 0usize;
    let mut valid_utf8_multibyte = 0usize;
    while i < probe.len() {
        let b = probe[i];
        if b >= 0xA0 {
            consecutive_high += 1;
            if consecutive_high >= 4 {
                return true;
            }
        } else {
            consecutive_high = 0;
        }
        if (0xC2..=0xDF).contains(&b) && i + 1 < probe.len() && (probe[i + 1] & 0xC0) == 0x80 {
            // Exclude legitimate CP1252 letter followed by CP1252 closing quote/dash (`é”`, `é»`, `é—`).
            if !CP1252_CLOSING_PUNCT.contains(&probe[i + 1]) {
                valid_utf8_multibyte += 1;
            }
        } else if ((0xE0..=0xEF).contains(&b)
            && i + 2 < probe.len()
            && std::str::from_utf8(&probe[i..i + 3]).is_ok())
            || ((0xF0..=0xF4).contains(&b)
                && i + 3 < probe.len()
                && std::str::from_utf8(&probe[i..i + 4]).is_ok())
        {
            valid_utf8_multibyte += 1;
        }
        i += 1;
    }
    valid_utf8_multibyte > 0
}

#[cfg(windows)]
pub(super) fn win32_decode_codepage(
    cp: u32,
    bytes: &[u8],
    strict: bool,
) -> Result<(String, bool), EncodingError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MultiByteToWideChar(
            codepage: u32,
            dwflags: u32,
            lpmultibytestr: *const u8,
            cbmultibyte: i32,
            lpwidecharstr: *mut u16,
            cchwidechar: i32,
        ) -> i32;
    }
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

    if bytes.is_empty() {
        return Ok((String::new(), false));
    }
    if contains_nul_or_forbidden_c0(bytes) {
        return Err(EncodingError::BinaryOrNul);
    }
    let cb = i32::try_from(bytes.len()).map_err(|_| EncodingError::InputTooLarge)?;
    let flags = if strict { MB_ERR_INVALID_CHARS } else { 0 };
    // SAFETY: `bytes.as_ptr()` is valid for `cb > 0` bytes; `cchwidechar == 0` queries required size.
    let needed =
        unsafe { MultiByteToWideChar(cp, flags, bytes.as_ptr(), cb, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(EncodingError::UnsupportedOrInvalidBytes);
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` is allocated with `needed` `u16` elements matching the query above.
    let written =
        unsafe { MultiByteToWideChar(cp, flags, bytes.as_ptr(), cb, wide.as_mut_ptr(), needed) };
    if written <= 0 {
        return Err(EncodingError::UnsupportedOrInvalidBytes);
    }
    wide.truncate(written as usize);
    let mut out = String::with_capacity(wide.len());
    let mut had_lossy = false;
    for res in char::decode_utf16(wide.iter().copied()) {
        match res {
            Ok('\0') => return Err(EncodingError::BinaryOrNul),
            Ok(ch) => {
                if !strict && ch == '\u{FFFD}' {
                    had_lossy = true;
                }
                out.push(ch);
            }
            Err(_) if strict => return Err(EncodingError::UnsupportedOrInvalidBytes),
            Err(_) => {
                had_lossy = true;
                out.push('\u{FFFD}');
            }
        }
    }
    Ok((out, had_lossy))
}

#[cfg(windows)]
pub(super) fn win32_encode_codepage_strict(cp: u32, text: &str) -> Result<Vec<u8>, EncodingError> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn WideCharToMultiByte(
            codepage: u32,
            dwflags: u32,
            lpwidecharstr: *const u16,
            cchwidechar: i32,
            lpmultibytestr: *mut u8,
            cbmultibyte: i32,
            lpdefaultchar: *const u8,
            lpuseddefaultchar: *mut i32,
        ) -> i32;
    }
    const WC_ERR_INVALID_CHARS: u32 = 0x0000_0080;
    const WC_NO_BEST_FIT_CHARS: u32 = 0x0000_0400;

    if text.is_empty() {
        return Ok(Vec::new());
    }
    if text.contains('\0') {
        return Err(EncodingError::BinaryOrNul);
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let cch = i32::try_from(wide.len()).map_err(|_| EncodingError::InputTooLarge)?;
    // Win32 rule: CP 65001 (UTF-8) and 54936 (GB18030) require `lpUsedDefaultChar == NULL`
    // and support `WC_ERR_INVALID_CHARS`; other legacy codepages require `WC_NO_BEST_FIT_CHARS`
    // plus `lpUsedDefaultChar` to reject unmappable characters without silent `?` replacement.
    let uses_err_flag = matches!(cp, 65001 | 54936);
    let flags = if uses_err_flag {
        WC_ERR_INVALID_CHARS
    } else {
        WC_NO_BEST_FIT_CHARS
    };
    let mut used_default: i32 = 0;
    let used_ptr: *mut i32 = if uses_err_flag {
        std::ptr::null_mut()
    } else {
        &mut used_default
    };
    // SAFETY: `wide.as_ptr()` is valid for `cch > 0` `u16` units; `cbmultibyte == 0` queries size.
    let needed = unsafe {
        WideCharToMultiByte(
            cp,
            flags,
            wide.as_ptr(),
            cch,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            used_ptr,
        )
    };
    if needed <= 0 || (!uses_err_flag && used_default != 0) {
        return Err(EncodingError::UnmappableCharacter);
    }
    let mut out = vec![0u8; needed as usize];
    used_default = 0;
    let used_ptr2: *mut i32 = if uses_err_flag {
        std::ptr::null_mut()
    } else {
        &mut used_default
    };
    // SAFETY: `out` is allocated with `needed` bytes matching the query above.
    let written = unsafe {
        WideCharToMultiByte(
            cp,
            flags,
            wide.as_ptr(),
            cch,
            out.as_mut_ptr(),
            needed,
            std::ptr::null(),
            used_ptr2,
        )
    };
    if written <= 0 || (!uses_err_flag && used_default != 0) {
        return Err(EncodingError::UnmappableCharacter);
    }
    out.truncate(written as usize);
    Ok(out)
}

pub(super) fn decode_codepage_strict(
    cp: CodePageId,
    bytes: &[u8],
) -> Result<String, EncodingError> {
    match cp {
        CodePageId::WINDOWS_1252 => decode_cp1252(bytes, true).map(|(s, _)| s),
        CodePageId::IBM866 => decode_ibm866_strict(bytes),
        _ => {
            #[cfg(windows)]
            {
                let (s, _) = win32_decode_codepage(cp.code(), bytes, true)?;
                Ok(s)
            }
            #[cfg(not(windows))]
            {
                let _ = bytes;
                Err(EncodingError::UnsupportedOrInvalidBytes)
            }
        }
    }
}
