//! Declarative multi-encoding workspace builder (`TestWorkspaceBuilder`), zero-`sleep`
//! deterministic `mtime` manipulation via `File::set_modified`, and cross-platform symlink helpers.

use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tempfile::TempDir;

/// Encode UTF-8 text into UTF-16LE code units (without BOM).
pub fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Encode UTF-8 text into UTF-16BE code units (without BOM).
pub fn encode_utf16be(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Deterministically encode a Unicode string into Windows-1252 (`CP1252`).
/// Panics if `text` contains a character outside the Windows-1252 repertoire.
#[track_caller]
pub fn encode_cp1252(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let b = match ch as u32 {
            u @ (0x00..=0x7F | 0xA0..=0xFF) => u as u8,
            0x20AC => 0x80, // €
            0x201A => 0x82, // ‚
            0x0192 => 0x83, // ƒ
            0x201E => 0x84, // „
            0x2026 => 0x85, // …
            0x2020 => 0x86, // †
            0x2021 => 0x87, // ‡
            0x02C6 => 0x88, // ˆ
            0x2030 => 0x89, // ‰
            0x0160 => 0x8A, // Š
            0x2039 => 0x8B, // ‹
            0x0152 => 0x8C, // Œ
            0x017D => 0x8E, // Ž
            0x2018 => 0x91, // ‘
            0x2019 => 0x92, // ’
            0x201C => 0x93, // “
            0x201D => 0x94, // ”
            0x2022 => 0x95, // •
            0x2013 => 0x96, // –
            0x2014 => 0x97, // —
            0x02DC => 0x98, // ˜
            0x2122 => 0x99, // ™
            0x0161 => 0x9A, // š
            0x203A => 0x9B, // ›
            0x0153 => 0x9C, // œ
            0x017E => 0x9E, // ž
            0x0178 => 0x9F, // Ÿ
            _ => panic!(
                "character {ch:?} (U+{:04X}) is not representable in CP1252",
                ch as u32
            ),
        };
        out.push(b);
    }
    out
}

/// Encode ASCII + common test GBK (CP936) Chinese characters without external crate dependencies.
/// Uses `kernel32!WideCharToMultiByte(936)` on Windows and a verified table for test fixtures on Unix.
#[track_caller]
pub fn encode_gbk(text: &str) -> Vec<u8> {
    #[cfg(windows)]
    {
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
        const CP_GBK: u32 = 936;
        const WC_NO_BEST_FIT_CHARS: u32 = 0x0000_0400;
        if text.is_empty() {
            return Vec::new();
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut used_default: i32 = 0;
        let needed = unsafe {
            WideCharToMultiByte(
                CP_GBK,
                WC_NO_BEST_FIT_CHARS,
                wide.as_ptr(),
                wide.len() as i32,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                &mut used_default,
            )
        };
        assert!(
            needed > 0 && used_default == 0,
            "text cannot encode cleanly as GBK: {text:?}"
        );
        let mut buf = vec![0u8; needed as usize];
        let written = unsafe {
            WideCharToMultiByte(
                CP_GBK,
                WC_NO_BEST_FIT_CHARS,
                wide.as_ptr(),
                wide.len() as i32,
                buf.as_mut_ptr(),
                needed,
                std::ptr::null(),
                &mut used_default,
            )
        };
        assert!(
            written == needed && used_default == 0,
            "GBK encode failed for {text:?}"
        );
        buf
    }
    #[cfg(not(windows))]
    {
        let mut out = Vec::with_capacity(text.len());
        for ch in text.chars() {
            if ch.is_ascii() {
                out.push(ch as u8);
                continue;
            }
            let pair: [u8; 2] = match ch {
                '中' => [0xD6, 0xD0],
                '文' => [0xCE, 0xC4],
                '测' => [0xB2, 0xE2],
                '试' => [0xCA, 0xD4],
                '状' => [0xD7, 0xB4],
                '态' => [0xCC, 0xAC],
                '旧' => [0xBE, 0xC9],
                '新' => [0xD0, 0xC2],
                '东' => [0xB6, 0xAB],
                '京' => [0xBE, 0xA9],
                '锁' => [0xCB, 0xF8],
                '·' => [0xA1, 0xA4],
                _ => panic!(
                    "character {ch:?} not in portable GBK fixture table; use `file_gbk_bytes` for arbitrary raw GBK sequences"
                ),
            };
            out.extend_from_slice(&pair);
        }
        out
    }
}

/// Set `path`'s modification timestamp explicitly via `std::fs::File::set_modified` (zero `sleep`).
#[track_caller]
pub fn set_file_mtime(path: &Path, mtime: SystemTime) {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {} for set_modified failed: {e}", path.display()));
    file.set_modified(mtime)
        .unwrap_or_else(|e| panic!("File::set_modified({}) failed: {e}", path.display()));
}

/// Shift `path`'s `mtime` relative to `SystemTime::now()` by `age_offset_secs` seconds
/// (negative values place `mtime` deterministically in the past, e.g. `-10` = 10s ago).
#[track_caller]
pub fn set_file_age(path: &Path, age_offset_secs: i64) {
    let now = SystemTime::now();
    let target = if age_offset_secs >= 0 {
        now + Duration::from_secs(age_offset_secs as u64)
    } else {
        now.checked_sub(Duration::from_secs(age_offset_secs.unsigned_abs()))
            .expect("SystemTime subtraction underflow")
    };
    set_file_mtime(path, target);
}

/// Cross-platform best-effort file symlink creation (returns `false` on Windows without symlink privilege).
#[track_caller]
pub fn try_symlink_file(target: &Path, link: &Path) -> bool {
    if let Some(parent) = link.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("mkdir {} for symlink_file failed: {e}", parent.display()));
    }
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_file(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!(
            "unexpected symlink_file({} -> {}) error: {e}",
            link.display(),
            target.display()
        ),
    }
}

/// Cross-platform best-effort directory symlink creation (returns `false` on Windows without symlink privilege).
#[track_caller]
pub fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    if let Some(parent) = link.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("mkdir {} for symlink_dir failed: {e}", parent.display()));
    }
    #[cfg(unix)]
    let res = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let res = std::os::windows::fs::symlink_dir(target, link);
    match res {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) =>
        {
            false
        }
        Err(e) => panic!(
            "unexpected symlink_dir({} -> {}) error: {e}",
            link.display(),
            target.display()
        ),
    }
}

/// Auto-dispatch symlink creation by inspecting whether `target` is currently a directory.
#[track_caller]
pub fn try_symlink(target: &Path, link: &Path) -> bool {
    if target.is_dir() {
        try_symlink_dir(target, link)
    } else {
        try_symlink_file(target, link)
    }
}

enum PendingEntry {
    Dir(PathBuf),
    File {
        rel: PathBuf,
        bytes: Vec<u8>,
        age_offset_secs: Option<i64>,
    },
    Symlink {
        target: PathBuf,
        link_rel: PathBuf,
        is_dir: Option<bool>,
    },
}

/// Declarative builder for populating an isolated temporary workspace directory with UTF-8,
/// BOM, UTF-16LE/BE, CP1252, GBK, binary, `.gitignore`, symlink, and explicit-`mtime` fixtures.
#[derive(Default)]
pub struct TestWorkspaceBuilder {
    entries: Vec<PendingEntry>,
}

impl TestWorkspaceBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn dir(mut self, rel: impl AsRef<Path>) -> Self {
        self.entries
            .push(PendingEntry::Dir(rel.as_ref().to_path_buf()));
        self
    }

    pub fn file_utf8(self, rel: impl AsRef<Path>, text: &str) -> Self {
        self.file_bytes(rel, text.as_bytes().to_vec())
    }

    pub fn file_utf8_bom(self, rel: impl AsRef<Path>, text: &str) -> Self {
        let mut bytes = Vec::with_capacity(3 + text.len());
        bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        bytes.extend_from_slice(text.as_bytes());
        self.file_bytes(rel, bytes)
    }

    pub fn file_utf16le_bom(self, rel: impl AsRef<Path>, text: &str) -> Self {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend_from_slice(&encode_utf16le(text));
        self.file_bytes(rel, bytes)
    }

    pub fn file_utf16be_bom(self, rel: impl AsRef<Path>, text: &str) -> Self {
        let mut bytes = vec![0xFE, 0xFF];
        bytes.extend_from_slice(&encode_utf16be(text));
        self.file_bytes(rel, bytes)
    }

    pub fn file_utf16le_bomless(self, rel: impl AsRef<Path>, text: &str) -> Self {
        self.file_bytes(rel, encode_utf16le(text))
    }

    pub fn file_utf16be_bomless(self, rel: impl AsRef<Path>, text: &str) -> Self {
        self.file_bytes(rel, encode_utf16be(text))
    }

    #[track_caller]
    pub fn file_cp1252(self, rel: impl AsRef<Path>, text: &str) -> Self {
        self.file_bytes(rel, encode_cp1252(text))
    }

    #[track_caller]
    pub fn file_gbk(self, rel: impl AsRef<Path>, text: &str) -> Self {
        self.file_bytes(rel, encode_gbk(text))
    }

    pub fn file_gbk_bytes(self, rel: impl AsRef<Path>, raw_gbk: impl Into<Vec<u8>>) -> Self {
        self.file_bytes(rel, raw_gbk)
    }

    pub fn file_bytes(mut self, rel: impl AsRef<Path>, bytes: impl Into<Vec<u8>>) -> Self {
        self.entries.push(PendingEntry::File {
            rel: rel.as_ref().to_path_buf(),
            bytes: bytes.into(),
            age_offset_secs: None,
        });
        self
    }

    /// Create a UTF-8 file and deterministically set its `mtime` to `now + age_offset_secs`
    /// via `std::fs::File::set_modified()` (zero `sleep`).
    pub fn file_with_age(
        mut self,
        rel: impl AsRef<Path>,
        text: &str,
        age_offset_secs: i64,
    ) -> Self {
        self.entries.push(PendingEntry::File {
            rel: rel.as_ref().to_path_buf(),
            bytes: text.as_bytes().to_vec(),
            age_offset_secs: Some(age_offset_secs),
        });
        self
    }

    /// Write a `.gitignore` file inside `rel_dir` (pass `""` or `"."` for workspace root).
    pub fn gitignore(self, rel_dir: impl AsRef<Path>, rules: &str) -> Self {
        let dir = rel_dir.as_ref();
        let path = if dir.as_os_str().is_empty() || dir == Path::new(".") {
            PathBuf::from(".gitignore")
        } else {
            dir.join(".gitignore")
        };
        self.file_utf8(path, rules)
    }

    /// Write a `.git/info/exclude` file inside `rel_repo_dir` (pass `""` or `"."` for workspace root).
    pub fn git_exclude(self, rel_repo_dir: impl AsRef<Path>, rules: &str) -> Self {
        let dir = rel_repo_dir.as_ref();
        let path = if dir.as_os_str().is_empty() || dir == Path::new(".") {
            PathBuf::from(".git/info/exclude")
        } else {
            dir.join(".git/info/exclude")
        };
        self.file_utf8(path, rules)
    }

    /// Attempt to create a symlink at `link_rel` pointing to `target` (relative to workspace root
    /// if relative, or used verbatim if absolute).
    pub fn try_symlink(mut self, target: impl AsRef<Path>, link_rel: impl AsRef<Path>) -> Self {
        self.entries.push(PendingEntry::Symlink {
            target: target.as_ref().to_path_buf(),
            link_rel: link_rel.as_ref().to_path_buf(),
            is_dir: None,
        });
        self
    }

    /// Materialize all entries into an existing directory `root`, returning whether all symlinks succeeded.
    #[track_caller]
    pub fn materialize_into(self, root: &Path) -> bool {
        fs::create_dir_all(root).expect("create workspace root");
        let mut all_symlinks_ok = true;
        for entry in self.entries {
            match entry {
                PendingEntry::Dir(rel) => {
                    fs::create_dir_all(root.join(rel)).expect("create workspace subdir");
                }
                PendingEntry::File {
                    rel,
                    bytes,
                    age_offset_secs,
                } => {
                    let full = root.join(rel);
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent).expect("create file parent dir");
                    }
                    fs::write(&full, &bytes)
                        .unwrap_or_else(|e| panic!("write {} failed: {e}", full.display()));
                    if let Some(offset) = age_offset_secs {
                        set_file_age(&full, offset);
                    }
                }
                PendingEntry::Symlink {
                    target,
                    link_rel,
                    is_dir,
                } => {
                    let full_target = if target.is_absolute() {
                        target
                    } else {
                        root.join(&target)
                    };
                    let full_link = root.join(link_rel);
                    let ok = match is_dir {
                        Some(true) => try_symlink_dir(&full_target, &full_link),
                        Some(false) => try_symlink_file(&full_target, &full_link),
                        None => try_symlink(&full_target, &full_link),
                    };
                    all_symlinks_ok &= ok;
                }
            }
        }
        all_symlinks_ok
    }

    /// Build into a fresh isolated `TempDir`.
    #[track_caller]
    pub fn build(self) -> TestWorkspace {
        let tempdir = tempfile::tempdir().expect("create TestWorkspace tempdir");
        let symlinks_created = self.materialize_into(tempdir.path());
        TestWorkspace {
            tempdir,
            symlinks_created,
        }
    }
}

/// Isolated temporary workspace directory created by [`TestWorkspaceBuilder`].
pub struct TestWorkspace {
    tempdir: TempDir,
    pub symlinks_created: bool,
}

impl TestWorkspace {
    pub fn builder() -> TestWorkspaceBuilder {
        TestWorkspaceBuilder::new()
    }

    pub fn path(&self) -> &Path {
        self.tempdir.path()
    }

    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.tempdir.path().join(rel)
    }

    #[track_caller]
    pub fn write_utf8(&self, rel: impl AsRef<Path>, text: &str) -> PathBuf {
        self.write_bytes(rel, text.as_bytes())
    }

    #[track_caller]
    pub fn write_with_age(
        &self,
        rel: impl AsRef<Path>,
        text: &str,
        age_offset_secs: i64,
    ) -> PathBuf {
        let p = self.write_utf8(rel, text);
        set_file_age(&p, age_offset_secs);
        p
    }

    #[track_caller]
    pub fn write_bytes(&self, rel: impl AsRef<Path>, bytes: &[u8]) -> PathBuf {
        let full = self.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("mkdir parent");
        }
        fs::write(&full, bytes).unwrap_or_else(|e| panic!("write {}: {e}", full.display()));
        full
    }

    #[track_caller]
    pub fn read_utf8(&self, rel: impl AsRef<Path>) -> String {
        let full = self.join(rel);
        fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("read_to_string {}: {e}", full.display()))
    }

    #[track_caller]
    pub fn read_bytes(&self, rel: impl AsRef<Path>) -> Vec<u8> {
        let full = self.join(rel);
        fs::read(&full).unwrap_or_else(|e| panic!("read {}: {e}", full.display()))
    }
}
