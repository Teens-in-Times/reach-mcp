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
        #[cfg(not(unix))]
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
#[cfg(not(windows))]
pub(super) fn normalize_cache_path(p: &Path) -> PathBuf {
    p.to_path_buf()
}

#[cfg(target_os = "macos")]
pub(super) fn paths_match_for_invalidation(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let sa = a.to_string_lossy();
    let sb = b.to_string_lossy();
    sa.chars()
        .flat_map(char::to_lowercase)
        .eq(sb.chars().flat_map(char::to_lowercase))
}

#[cfg(not(target_os = "macos"))]
pub(super) fn paths_match_for_invalidation(a: &Path, b: &Path) -> bool {
    a == b
}
