//! Persistent bounded per-credential LRU cache of MCP `initialize` client host profiles
//! (`<state_dir>/client-profiles.json`).
//!
//! Because Reach runs in stateless Streamable HTTP mode, already-connected clients (such as
//! Antigravity CLI) continue sending `tools/call` across `reach` restarts/upgrades without
//! re-sending `initialize`. Persisting `{ credential_id, max_output_tokens, is_antigravity }`
//! (zero secrets or raw tokens) ensures both the `2,200`-token Antigravity cap and the `175s`
//! non-destructive host-deadline yield clamp survive server restarts.

use super::overrides::{AgentTruncProfile, CodingAgentKind};
use crate::auth::create_owner_only_temp_file;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub(super) const MAX_CLIENT_PROFILES: usize = 256;
const PROFILE_FILE_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ClientProfile {
    #[serde(default)]
    pub(super) client_kind: Option<CodingAgentKind>,
    pub(super) max_output_tokens: Option<usize>,
    #[serde(default)]
    pub(super) max_output_tokens_cap: Option<usize>,
    pub(super) is_antigravity: bool,
}

impl ClientProfile {
    pub(super) fn from_agent(agent: AgentTruncProfile) -> Self {
        Self {
            client_kind: Some(agent.kind),
            max_output_tokens: agent.default_max_output_tokens,
            max_output_tokens_cap: agent.per_call_cap_tokens,
            is_antigravity: agent.is_antigravity,
        }
    }

    /// Upgrade legacy v1 persisted entries that lacked `client_kind` / `max_output_tokens_cap`.
    fn upgraded(mut self) -> Self {
        if self.client_kind.is_none() && self.max_output_tokens_cap.is_none() {
            match (self.max_output_tokens, self.is_antigravity) {
                (Some(6_000), _) => {
                    let p = AgentTruncProfile::for_kind(CodingAgentKind::ClaudeCode);
                    self.client_kind = Some(p.kind);
                    self.max_output_tokens_cap = p.per_call_cap_tokens;
                }
                (_, true) => {
                    let p = AgentTruncProfile::for_kind(CodingAgentKind::Antigravity);
                    self.client_kind = Some(p.kind);
                    self.max_output_tokens_cap = p.per_call_cap_tokens;
                }
                (Some(2_200), false) => {
                    let p = AgentTruncProfile::for_kind(CodingAgentKind::Codex);
                    self.client_kind = Some(p.kind);
                    self.max_output_tokens_cap = p.per_call_cap_tokens;
                }
                _ => {}
            }
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedProfileEntry {
    credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_kind: Option<CodingAgentKind>,
    max_output_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_output_tokens_cap: Option<usize>,
    is_antigravity: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedClientProfiles {
    version: u32,
    entries: Vec<PersistedProfileEntry>,
}

/// Bounded per-credential LRU cache (`capacity = 256`) unifying `client_output_defaults`
/// and `client_antigravity_flags`, optionally backed by `<state_dir>/client-profiles.json`.
pub(super) struct BoundedClientProfiles {
    cache: hashlink::LruCache<String, ClientProfile>,
    persist_path: Option<PathBuf>,
}

impl BoundedClientProfiles {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_capacity(MAX_CLIENT_PROFILES)
    }

    #[cfg(test)]
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            cache: hashlink::LruCache::new(capacity.max(1)),
            persist_path: None,
        }
    }

    /// Open (or initialize empty on missing/corrupt file) a persistent profile cache.
    pub(super) fn open(path: PathBuf) -> Self {
        let mut profiles = Self {
            cache: hashlink::LruCache::new(MAX_CLIENT_PROFILES),
            persist_path: Some(path.clone()),
        };
        if let Ok(bytes) = fs::read(&path)
            && let Ok(parsed) = serde_json::from_slice::<PersistedClientProfiles>(&bytes)
            && parsed.version == PROFILE_FILE_VERSION
        {
            // Keep at most `MAX_CLIENT_PROFILES` newest entries, preserving oldest -> newest LRU order.
            let skip = parsed.entries.len().saturating_sub(MAX_CLIENT_PROFILES);
            for entry in parsed.entries.into_iter().skip(skip) {
                if !entry.credential_id.is_empty() {
                    profiles.cache.insert(
                        entry.credential_id,
                        ClientProfile {
                            client_kind: entry.client_kind,
                            max_output_tokens: entry.max_output_tokens,
                            max_output_tokens_cap: entry.max_output_tokens_cap,
                            is_antigravity: entry.is_antigravity,
                        }
                        .upgraded(),
                    );
                }
            }
        }
        profiles
    }

    /// Insert or update a credential's client profile, returning `true` if the stored
    /// profile changed or was newly inserted (and thus warrants flushing to disk).
    pub(super) fn upsert(&mut self, credential_id: String, profile: ClientProfile) -> bool {
        let prev = self.cache.insert(credential_id, profile);
        prev != Some(profile)
    }

    pub(super) fn get_and_touch(&mut self, credential_id: &str) -> Option<ClientProfile> {
        self.cache.get(credential_id).copied()
    }

    fn snapshot_for_persist(&self) -> Option<(PathBuf, PersistedClientProfiles)> {
        let path = self.persist_path.clone()?;
        let entries = self
            .cache
            .iter()
            .map(|(credential_id, profile)| PersistedProfileEntry {
                credential_id: credential_id.clone(),
                client_kind: profile.client_kind,
                max_output_tokens: profile.max_output_tokens,
                max_output_tokens_cap: profile.max_output_tokens_cap,
                is_antigravity: profile.is_antigravity,
            })
            .collect();
        Some((
            path,
            PersistedClientProfiles {
                version: PROFILE_FILE_VERSION,
                entries,
            },
        ))
    }
}

/// Shared handle to `BoundedClientProfiles` with a separate serialization lock for atomic
/// disk flushes.
///
/// Lock ordering: ALWAYS acquire `persist_lock` before `inner` (never `inner` before
/// `persist_lock`), so concurrent `initialize` calls serialize monotonically without ever
/// overwriting a newer snapshot with an older one or holding `inner` during disk I/O.
#[derive(Clone)]
pub(super) struct ClientProfileStore {
    inner: Arc<Mutex<BoundedClientProfiles>>,
    persist_lock: Arc<Mutex<()>>,
}

impl ClientProfileStore {
    pub(super) fn open(path: PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BoundedClientProfiles::open(path))),
            persist_lock: Arc::new(Mutex::new(())),
        }
    }

    pub(super) fn get_and_touch(&self, credential_id: &str) -> Option<ClientProfile> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_and_touch(credential_id)
    }

    pub(super) async fn upsert_and_persist(&self, credential_id: String, profile: ClientProfile) {
        let changed = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upsert(credential_id, profile);
        if !changed {
            return;
        }
        let store = self.clone();
        let _ = tokio::task::spawn_blocking(move || {
            store.flush_snapshot_blocking();
        })
        .await;
    }

    fn flush_snapshot_blocking(&self) {
        let _flush_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_for_persist();
        if let Some((path, data)) = snapshot {
            let _ = write_profiles_atomic(&path, &data);
        }
    }
}

pub(super) const MAX_SESSION_DIALECTS: usize = 256;
pub(super) const MAX_SESSIONS_PER_CREDENTIAL: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SessionDialectEntry {
    pub(super) dialect: crate::operation::DialectKind,
    pub(super) agent: Option<AgentTruncProfile>,
}

/// Bounded 256-slot LRU locking an MCP session (`(credential_id, mcp_session_id)`) to a single
/// static [`crate::operation::DialectKind`] across turns so client prompt prefix caches never
/// invalidate and concurrent clients sharing one credential never cross-contaminate dialects.
#[derive(Clone)]
pub(super) struct SessionDialectMap {
    inner: Arc<Mutex<hashlink::LruCache<(String, String), SessionDialectEntry>>>,
}

impl SessionDialectMap {
    pub(super) fn new() -> Self {
        Self::with_capacity(MAX_SESSION_DIALECTS)
    }

    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(hashlink::LruCache::new(capacity.max(1)))),
        }
    }

    fn evict_credential_oldest_if_at_quota(
        guard: &mut hashlink::LruCache<(String, String), SessionDialectEntry>,
        credential_id: &str,
    ) {
        let mut oldest_key: Option<(String, String)> = None;
        let mut count = 0_usize;
        for (k, _) in guard.iter() {
            if k.0 == credential_id {
                if oldest_key.is_none() {
                    oldest_key = Some(k.clone());
                }
                count += 1;
            }
        }
        if count >= MAX_SESSIONS_PER_CREDENTIAL
            && let Some(victim) = oldest_key
        {
            guard.remove(&victim);
        }
    }

    pub(super) fn lock_session(
        &self,
        credential_id: &str,
        session_id: &str,
        dialect: crate::operation::DialectKind,
        agent: Option<AgentTruncProfile>,
    ) {
        let mut guard = crate::util::lock_or_recover(&self.inner);
        let key = (credential_id.to_owned(), session_id.to_owned());
        if !guard.contains_key(&key) {
            Self::evict_credential_oldest_if_at_quota(&mut guard, credential_id);
        }
        guard.insert(key, SessionDialectEntry { dialect, agent });
    }

    pub(super) fn get_and_touch(
        &self,
        credential_id: &str,
        session_id: &str,
    ) -> Option<SessionDialectEntry> {
        crate::util::lock_or_recover(&self.inner)
            .get(&(credential_id.to_owned(), session_id.to_owned()))
            .copied()
    }

    pub(super) fn insert_if_absent(
        &self,
        credential_id: &str,
        session_id: &str,
        dialect: crate::operation::DialectKind,
        agent: Option<AgentTruncProfile>,
    ) -> SessionDialectEntry {
        let mut guard = crate::util::lock_or_recover(&self.inner);
        let key = (credential_id.to_owned(), session_id.to_owned());
        if let Some(existing) = guard.get(&key).copied() {
            return existing;
        }
        Self::evict_credential_oldest_if_at_quota(&mut guard, credential_id);
        let entry = SessionDialectEntry { dialect, agent };
        guard.insert(key, entry);
        entry
    }
}

fn write_profiles_atomic(path: &Path, data: &PersistedClientProfiles) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tmp = create_owner_only_temp_file(parent)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_client_profiles_evicts_only_lru_and_preserves_touched_entries() {
        let mut lru = BoundedClientProfiles::with_capacity(3);
        let agy =
            ClientProfile::from_agent(AgentTruncProfile::for_kind(CodingAgentKind::Antigravity));
        let other =
            ClientProfile::from_agent(AgentTruncProfile::for_kind(CodingAgentKind::Generic));
        assert!(lru.upsert("cred-agy".into(), agy));
        assert!(!lru.upsert("cred-agy".into(), agy));
        assert!(lru.upsert("cred-1".into(), other));
        assert!(lru.upsert("cred-2".into(), other));

        // Touch `cred-agy` so `cred-1` becomes the oldest entry.
        assert_eq!(lru.get_and_touch("cred-agy"), Some(agy));

        // Inserting `cred-3` evicts `cred-1` ONLY (never clears the whole map).
        assert!(lru.upsert("cred-3".into(), other));
        assert_eq!(lru.get_and_touch("cred-1"), None);
        assert_eq!(lru.get_and_touch("cred-agy"), Some(agy));
        assert_eq!(lru.get_and_touch("cred-2"), Some(other));
        assert_eq!(lru.get_and_touch("cred-3"), Some(other));
    }

    #[tokio::test]
    async fn client_profile_store_persists_and_reloads_lru_order_and_handles_corrupt_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state").join("client-profiles.json");
        let agy =
            ClientProfile::from_agent(AgentTruncProfile::for_kind(CodingAgentKind::Antigravity));
        let claude =
            ClientProfile::from_agent(AgentTruncProfile::for_kind(CodingAgentKind::ClaudeCode));

        let store = ClientProfileStore::open(path.clone());
        store.upsert_and_persist("cred-agy".into(), agy).await;
        store.upsert_and_persist("cred-claude".into(), claude).await;
        assert!(path.exists(), "client-profiles.json must exist on disk");

        // Reload in a brand-new store instance (simulating server restart).
        let reloaded = ClientProfileStore::open(path.clone());
        assert_eq!(reloaded.get_and_touch("cred-agy"), Some(agy));
        assert_eq!(reloaded.get_and_touch("cred-claude"), Some(claude));

        // Legacy v1 file (without client_kind / max_output_tokens_cap) upgrades cleanly on open,
        // including Claude-in-Antigravity `(6000, is_antigravity: true)` and Codex `(2200, false)`.
        fs::write(
            &path,
            br#"{"version":1,"entries":[{"credential_id":"legacy-agy","max_output_tokens":2200,"is_antigravity":true},{"credential_id":"legacy-claude","max_output_tokens":6000,"is_antigravity":false},{"credential_id":"legacy-claude-agy","max_output_tokens":6000,"is_antigravity":true},{"credential_id":"legacy-codex","max_output_tokens":2200,"is_antigravity":false}]}"#,
        )
        .expect("legacy write");
        let upgraded = ClientProfileStore::open(path.clone());
        assert_eq!(upgraded.get_and_touch("legacy-agy"), Some(agy));
        assert_eq!(upgraded.get_and_touch("legacy-claude"), Some(claude));
        assert_eq!(
            upgraded.get_and_touch("legacy-claude-agy"),
            Some(ClientProfile {
                client_kind: Some(CodingAgentKind::ClaudeCode),
                max_output_tokens: Some(6_000),
                max_output_tokens_cap: Some(10_000),
                is_antigravity: true,
            })
        );
        assert_eq!(
            upgraded.get_and_touch("legacy-codex"),
            Some(ClientProfile::from_agent(AgentTruncProfile::for_kind(
                CodingAgentKind::Codex
            )))
        );

        // Corrupt file degrades gracefully to an empty cache.
        fs::write(&path, b"{not-valid-json").expect("corrupt write");
        let degraded = ClientProfileStore::open(path);
        assert_eq!(degraded.get_and_touch("cred-agy"), None);
    }

    #[test]
    fn bounded_client_profiles_new_has_default_capacity() {
        let mut lru = BoundedClientProfiles::new();
        for i in 0..(MAX_CLIENT_PROFILES + 10) {
            lru.upsert(
                format!("c-{i}"),
                ClientProfile::from_agent(AgentTruncProfile::for_kind(CodingAgentKind::Generic)),
            );
        }
        assert_eq!(lru.get_and_touch("c-0"), None);
        assert!(
            lru.get_and_touch(&format!("c-{}", MAX_CLIENT_PROFILES + 9))
                .is_some()
        );
    }
}
