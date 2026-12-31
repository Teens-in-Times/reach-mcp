use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified: std::time::SystemTime,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub ctime: i64,
    #[cfg(unix)]
    pub ctime_nsec: i64,
    #[cfg(windows)]
    pub creation_time: u64,
    #[cfg(windows)]
    pub file_attributes: u32,
}

impl FileStamp {
    pub fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                modified,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // Mask out transient backup/indexer bits (ARCHIVE | NOT_CONTENT_INDEXED)
            // while keeping semantic attributes (READONLY, HIDDEN, SYSTEM, REPARSE_POINT, OFFLINE).
            const IGNORED_WIN_ATTRS: u32 = 0x20 | 0x2000;
            Some(Self {
                len: meta.len(),
                modified,
                creation_time: meta.creation_time(),
                file_attributes: meta.file_attributes() & !IGNORED_WIN_ATTRS,
            })
        }
        #[cfg(all(not(unix), not(windows)))]
        {
            Some(Self {
                len: meta.len(),
                modified,
            })
        }
    }
}

pub(super) struct BoundedLru<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize> {
    pub(super) items: std::collections::VecDeque<(K, V)>,
    pub(super) total_bytes: usize,
}
impl<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize> Default
    for BoundedLru<K, V, MAX_ENTRIES, MAX_BYTES>
{
    fn default() -> Self {
        Self {
            items: std::collections::VecDeque::new(),
            total_bytes: 0,
        }
    }
}
impl<K, V, const MAX_ENTRIES: usize, const MAX_BYTES: usize>
    BoundedLru<K, V, MAX_ENTRIES, MAX_BYTES>
{
    pub(super) fn upsert(
        &mut self,
        matches_key: impl Fn(&K) -> bool,
        make_key: impl FnOnce() -> K,
        value: V,
        cost_of: impl Fn(&V) -> usize,
    ) -> Vec<K> {
        let mut evicted_keys = Vec::new();
        let cost = cost_of(&value);
        if let Some(pos) = self.items.iter().position(|(k, _)| matches_key(k)) {
            if let Some((k, old)) = self.items.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(cost_of(&old));
                while self.total_bytes + cost > MAX_BYTES && !self.items.is_empty() {
                    if let Some((evicted_key, evicted)) = self.items.pop_front() {
                        self.total_bytes = self.total_bytes.saturating_sub(cost_of(&evicted));
                        evicted_keys.push(evicted_key);
                    }
                }
                self.total_bytes += cost;
                self.items.push_back((k, value));
            }
            return evicted_keys;
        }
        while self.items.len() >= MAX_ENTRIES
            || (self.total_bytes + cost > MAX_BYTES && !self.items.is_empty())
        {
            if let Some((evicted_key, evicted)) = self.items.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(cost_of(&evicted));
                evicted_keys.push(evicted_key);
            }
        }
        self.total_bytes += cost;
        self.items.push_back((make_key(), value));
        evicted_keys
    }
}

#[cfg(windows)]
pub(super) fn normalize_cache_path(p: &Path) -> PathBuf {
    PathBuf::from(
        crate::util::clean_path(p)
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase(),
    )
}
/// Fold Unicode case for macOS APFS/HFS+ cache keys.
/// Note: NFC/NFD normalization is not performed here (no extra unicode-normalization dep);
/// existing paths rely on OS `canonicalize` to converge to a single representation.
#[cfg(target_os = "macos")]
fn fold_unicode_lowercase(p: &Path) -> PathBuf {
    let folded: String = p
        .to_string_lossy()
        .chars()
        .flat_map(char::to_lowercase)
        .collect();
    PathBuf::from(folded)
}

#[cfg(target_os = "macos")]
fn swap_ascii_case(s: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    let bytes = s.as_encoded_bytes();
    let mut has_alpha = false;
    let swapped: Vec<u8> = bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_uppercase() {
                has_alpha = true;
                b.to_ascii_lowercase()
            } else if b.is_ascii_lowercase() {
                has_alpha = true;
                b.to_ascii_uppercase()
            } else {
                b
            }
        })
        .collect();
    if !has_alpha {
        return None;
    }
    // Only ASCII letters (0x41..=0x5A, 0x61..=0x7A) were swapped, preserving UTF-8 validity.
    String::from_utf8(swapped)
        .ok()
        .map(std::ffi::OsString::from)
}

#[cfg(target_os = "macos")]
fn probe_pathconf_case_insensitive(path: &Path) -> Option<bool> {
    use std::{
        ffi::{CString, c_char, c_int, c_long},
        os::unix::ffi::OsStrExt,
    };
    // macOS <sys/unistd.h> _PC_CASE_SENSITIVE = 11 (1 = case-sensitive, 0 = case-insensitive).
    const PC_CASE_SENSITIVE: c_int = 11;
    unsafe extern "C" {
        fn pathconf(path: *const c_char, name: c_int) -> c_long;
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    match unsafe { pathconf(c_path.as_ptr(), PC_CASE_SENSITIVE) } {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn probe_dir_case_insensitive(start: &Path, target_dev: u64) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            cur = dir.parent();
            continue;
        };
        if meta.dev() != target_dev {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        if parent == dir {
            break;
        }
        let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
            break;
        };
        if parent_meta.dev() != target_dev {
            // `dir` is a mount point; probing `parent.join(swapped)` would query the
            // parent volume instead of `target_dev`.
            break;
        }
        if let Some(name) = dir.file_name()
            && let Some(swapped) = swap_ascii_case(name)
        {
            match std::fs::symlink_metadata(parent.join(swapped)) {
                Ok(alt) => return Some(alt.dev() == meta.dev() && alt.ino() == meta.ino()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(false),
                Err(_) => {}
            }
        }
        cur = Some(parent);
    }
    None
}

#[cfg(target_os = "macos")]
fn is_case_insensitive_volume(p: &Path) -> bool {
    use std::{
        collections::HashMap,
        os::unix::fs::MetadataExt,
        sync::{Mutex, OnceLock},
    };
    const MAX_CACHED_DEVS: usize = 64;
    static DEV_CACHE: OnceLock<Mutex<HashMap<u64, bool>>> = OnceLock::new();

    let mut existing = p;
    let meta = loop {
        match std::fs::symlink_metadata(existing) {
            Ok(m) => break m,
            Err(_) => match existing.parent() {
                Some(parent) if parent != existing => existing = parent,
                _ => return false,
            },
        }
    };
    let dev = meta.dev();
    let cache = DEV_CACHE.get_or_init(Mutex::default);
    {
        let map = crate::util::lock_reset_on_poison(cache);
        if let Some(&ci) = map.get(&dev) {
            return ci;
        }
    }
    let Some(ci) = probe_pathconf_case_insensitive(existing)
        .or_else(|| probe_dir_case_insensitive(existing, dev))
    else {
        // Indeterminate (e.g., mount point or non-ASCII-only ancestors when pathconf is unsupported):
        // do not poison DEV_CACHE with a speculative false entry.
        return false;
    };
    let mut map = crate::util::lock_reset_on_poison(cache);
    if map.len() >= MAX_CACHED_DEVS {
        map.clear();
    }
    map.insert(dev, ci);
    ci
}

#[cfg(target_os = "macos")]
pub(super) fn normalize_cache_path(p: &Path) -> PathBuf {
    if is_case_insensitive_volume(p) {
        fold_unicode_lowercase(p)
    } else {
        p.to_path_buf()
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub(super) fn normalize_cache_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}

pub(super) fn paths_match_for_invalidation(a: &Path, b: &Path) -> bool {
    a == b
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    #[test]
    fn swap_ascii_case_returns_none_without_ascii_letters_and_root_is_indeterminate() {
        assert!(swap_ascii_case(std::ffi::OsStr::new("12345")).is_none());
        assert!(swap_ascii_case(std::ffi::OsStr::new("中文目录")).is_none());
        assert_eq!(
            swap_ascii_case(std::ffi::OsStr::new("AbC1")),
            Some(std::ffi::OsString::from("aBc1"))
        );
        use std::os::unix::fs::MetadataExt;
        let root = Path::new("/");
        let dev = std::fs::symlink_metadata(root).unwrap().dev();
        assert_eq!(probe_dir_case_insensitive(root, dev), None);
    }
}
