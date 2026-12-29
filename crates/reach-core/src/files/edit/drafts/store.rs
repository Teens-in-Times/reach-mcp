//! Bounded in-memory store for 5-minute TTL staged multi-hunk edit drafts.

use crate::{
    error::{Code, Failure, Result},
    operation::EditOp,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const MAX_EDIT_DRAFTS: usize = 32;
pub const MAX_EDIT_DRAFTS_PER_OWNER: usize = 8;
pub const MAX_EDIT_DRAFT_BYTES: usize = 2 * 1024 * 1024;
pub const EDIT_DRAFT_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct StagedEditDraft {
    pub owner: String,
    pub path: PathBuf,
    pub display_path: String,
    pub base_sha256: String,
    pub edits: Vec<EditOp>,
    pub replace_all: bool,
    pub expires_at: Instant,
    pub last_used: Instant,
    pub mem_bytes: usize,
}

#[derive(Default)]
pub struct EditDraftStore {
    inner: Mutex<HashMap<String, StagedEditDraft>>,
}

fn estimate_edits_bytes(path: &Path, display_path: &str, edits: &[EditOp]) -> usize {
    let mut total = path.as_os_str().len() + display_path.len() + 128;
    for op in edits {
        total = total
            .saturating_add(op.old_string.as_ref().map_or(0, String::len))
            .saturating_add(op.new_string.len())
            .saturating_add(op.symbol.as_ref().map_or(0, String::len))
            .saturating_add(64);
    }
    total
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateDraftOutcome {
    Updated,
    Missing,
    TooLarge,
}

impl EditDraftStore {
    fn prune_expired(map: &mut HashMap<String, StagedEditDraft>, now: Instant) {
        map.retain(|_, d| d.expires_at > now);
    }

    fn oldest_owned_key(map: &HashMap<String, StagedEditDraft>, owner: &str) -> Option<String> {
        map.iter()
            .filter(|(_, d)| d.owner == owner)
            .min_by_key(|(_, d)| d.last_used)
            .map(|(k, _)| k.clone())
    }

    pub fn stage(
        &self,
        owner: &str,
        path: PathBuf,
        display_path: String,
        base_sha256: String,
        edits: Vec<EditOp>,
        replace_all: bool,
    ) -> Option<String> {
        let mem_bytes = estimate_edits_bytes(&path, &display_path, &edits);
        if mem_bytes > MAX_EDIT_DRAFT_BYTES {
            return None;
        }
        let now = Instant::now();
        let draft = StagedEditDraft {
            owner: owner.to_owned(),
            path,
            display_path,
            base_sha256,
            edits,
            replace_all,
            expires_at: now + EDIT_DRAFT_TTL,
            last_used: now,
            mem_bytes,
        };
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);

        // Enforce per-tenant cap (`MAX_EDIT_DRAFTS_PER_OWNER = 8`) strictly within `owner`.
        let mut owned_count = map.values().filter(|d| d.owner == owner).count();
        while owned_count >= MAX_EDIT_DRAFTS_PER_OWNER {
            let Some(victim) = Self::oldest_owned_key(&map, owner) else {
                break;
            };
            map.remove(&victim);
            owned_count = owned_count.saturating_sub(1);
        }

        // Enforce global cap (`MAX_EDIT_DRAFTS = 32`) with ZERO cross-tenant eviction:
        // only evict `owner`'s own drafts if present; otherwise degrade cleanly to `None`.
        while map.len() >= MAX_EDIT_DRAFTS {
            let victim = Self::oldest_owned_key(&map, owner)?;
            map.remove(&victim);
        }

        let mut draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..6]);
        for _ in 0..64 {
            if !map.contains_key(&draft_id) {
                break;
            }
            draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..6]);
        }
        if map.contains_key(&draft_id) {
            draft_id = format!("ed_{}", &Uuid::new_v4().simple().to_string()[..12]);
        }
        map.insert(draft_id.clone(), draft);
        Some(draft_id)
    }

    pub fn resolve_draft_id(&self, owner: &str, requested: Option<&str>) -> Result<String> {
        let trimmed = requested.map(str::trim).unwrap_or("");
        if !trimmed.is_empty() && trimmed != "last" {
            return Ok(trimmed.to_owned());
        }
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let mut owned: Vec<String> = map
            .iter()
            .filter(|(_, d)| d.owner == owner)
            .map(|(k, _)| k.clone())
            .collect();
        owned.sort();
        match owned.len() {
            1 => Ok(owned.remove(0)),
            0 => Err(Failure::new(
                Code::NotFound,
                "No active edit draft found for this principal (TTL 5m)",
                "Send a complete `tools.edit` call with `path` and `edits`.",
            )),
            _ => Err(Failure::invalid(format!(
                "Multiple active edit drafts exist ({}); pass `draft_id` explicitly",
                owned.join(", ")
            ))),
        }
    }

    pub fn get_owned(&self, owner: &str, draft_id: &str, touch: bool) -> Result<StagedEditDraft> {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let Some(draft) = map.get_mut(draft_id) else {
            return Err(draft_missing_err(draft_id));
        };
        if draft.owner != owner {
            return Err(draft_missing_err(draft_id));
        }
        if touch {
            draft.last_used = now;
        }
        Ok(draft.clone())
    }

    pub fn update_owned_outcome(
        &self,
        owner: &str,
        draft_id: &str,
        edits: Vec<EditOp>,
    ) -> UpdateDraftOutcome {
        let now = Instant::now();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_expired(&mut map, now);
        let Some(draft) = map.get_mut(draft_id) else {
            return UpdateDraftOutcome::Missing;
        };
        if draft.owner != owner {
            return UpdateDraftOutcome::Missing;
        }
        let mem_bytes = estimate_edits_bytes(&draft.path, &draft.display_path, &edits);
        if mem_bytes > MAX_EDIT_DRAFT_BYTES {
            return UpdateDraftOutcome::TooLarge;
        }
        draft.edits = edits;
        draft.mem_bytes = mem_bytes;
        draft.last_used = now;
        draft.expires_at = now + EDIT_DRAFT_TTL;
        UpdateDraftOutcome::Updated
    }

    pub fn update_owned(&self, owner: &str, draft_id: &str, edits: Vec<EditOp>) -> Result<()> {
        match self.update_owned_outcome(owner, draft_id, edits) {
            UpdateDraftOutcome::Updated => Ok(()),
            UpdateDraftOutcome::Missing => Err(draft_missing_err(draft_id)),
            UpdateDraftOutcome::TooLarge => Err(Failure::new(
                Code::InvalidArguments,
                format!(
                    "Updated edit draft `{draft_id}` exceeded the 2 MiB staging limit and was not saved"
                ),
                "Resend the full `tools.edit` call with all hunks.",
            )),
        }
    }

    pub fn remove_owned(&self, owner: &str, draft_id: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(draft_id).is_some_and(|d| d.owner == owner) {
            map.remove(draft_id);
        }
    }
}

fn draft_missing_err(draft_id: &str) -> Failure {
    Failure::new(
        Code::NotFound,
        format!("Edit draft `{draft_id}` not found or expired (TTL 5m)"),
        "Resend the full `tools.edit` call.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_op(new_string: &str) -> EditOp {
        EditOp {
            old_string: Some("a".to_owned()),
            new_string: new_string.to_owned(),
            replace_all: false,
            start_line: None,
            end_line: None,
            symbol: None,
        }
    }

    #[test]
    fn update_owned_distinguishes_missing_too_large_and_updated() {
        let store = EditDraftStore::default();
        let id = store
            .stage(
                "alice",
                PathBuf::from("/tmp/a.txt"),
                "a.txt".to_owned(),
                "0".repeat(64),
                vec![dummy_op("b")],
                false,
            )
            .expect("stage should succeed");

        assert_eq!(
            store.update_owned_outcome("alice", "ed_missing", vec![dummy_op("c")]),
            UpdateDraftOutcome::Missing
        );
        assert_eq!(
            store.update_owned_outcome("bob", &id, vec![dummy_op("c")]),
            UpdateDraftOutcome::Missing
        );
        let missing_err = store
            .update_owned("alice", "ed_missing", vec![dummy_op("c")])
            .expect_err("missing draft must fail");
        assert_eq!(missing_err.code, Code::NotFound);

        let oversized = vec![dummy_op(&"x".repeat(MAX_EDIT_DRAFT_BYTES + 1))];
        assert_eq!(
            store.update_owned_outcome("alice", &id, oversized.clone()),
            UpdateDraftOutcome::TooLarge
        );
        let large_err = store
            .update_owned("alice", &id, oversized)
            .expect_err("oversized update must fail");
        assert_eq!(large_err.code, Code::InvalidArguments);
        assert!(large_err.message.contains("2 MiB"));

        assert_eq!(
            store.update_owned_outcome("alice", &id, vec![dummy_op("ok")]),
            UpdateDraftOutcome::Updated
        );
        store
            .update_owned("alice", &id, vec![dummy_op("ok2")])
            .expect("valid update should succeed");
    }

    #[test]
    fn get_owned_without_touch_preserves_last_used() {
        let store = EditDraftStore::default();
        let id = store
            .stage(
                "alice",
                PathBuf::from("/tmp/b.txt"),
                "b.txt".to_owned(),
                "0".repeat(64),
                vec![dummy_op("b")],
                false,
            )
            .expect("stage should succeed");

        let before = store
            .get_owned("alice", &id, false)
            .expect("non-touching get should succeed")
            .last_used;
        std::thread::sleep(Duration::from_millis(5));
        let preview = store
            .get_owned("alice", &id, false)
            .expect("second non-touching get should succeed")
            .last_used;
        assert_eq!(before, preview);

        let touched = store
            .get_owned("alice", &id, true)
            .expect("touching get should succeed")
            .last_used;
        assert!(touched > before);
    }

    #[test]
    fn bug14_per_owner_quota_and_global_saturation_never_evict_cross_tenant() {
        let store = EditDraftStore::default();
        let bob_id = store
            .stage(
                "bob",
                PathBuf::from("/tmp/bob.txt"),
                "bob.txt".to_owned(),
                "b".repeat(64),
                vec![dummy_op("bob_edit")],
                false,
            )
            .expect("bob stage");

        let mut alice_ids = Vec::new();
        for i in 0..32 {
            let id = store
                .stage(
                    "alice",
                    PathBuf::from(format!("/tmp/alice_{i}.txt")),
                    format!("alice_{i}.txt"),
                    "a".repeat(64),
                    vec![dummy_op(&format!("edit_{i}"))],
                    false,
                )
                .expect("alice stage should recycle alice's own oldest slot");
            alice_ids.push(id);
        }

        // Bob's draft MUST survive 32 consecutive stagings by Alice.
        let bob_draft = store
            .get_owned("bob", &bob_id, false)
            .expect("bob's draft must never be evicted by alice");
        assert_eq!(bob_draft.edits[0].new_string, "bob_edit");

        // Alice retains strictly her latest MAX_EDIT_DRAFTS_PER_OWNER (8) drafts.
        for old_id in &alice_ids[..24] {
            assert!(store.get_owned("alice", old_id, false).is_err());
        }
        for recent_id in &alice_ids[24..] {
            assert!(store.get_owned("alice", recent_id, false).is_ok());
        }

        // Fill remaining global capacity (32 total = 4 principals * 8 drafts each):
        // bob already has 1 -> give bob 7 more (total 8), plus carol (8) and dave (8) => 32 total.
        for i in 1..MAX_EDIT_DRAFTS_PER_OWNER {
            assert!(
                store
                    .stage(
                        "bob",
                        PathBuf::from(format!("/tmp/bob_{i}.txt")),
                        format!("bob_{i}.txt"),
                        "b".repeat(64),
                        vec![dummy_op("b")],
                        false,
                    )
                    .is_some()
            );
        }
        for tenant in ["carol", "dave"] {
            for i in 0..MAX_EDIT_DRAFTS_PER_OWNER {
                assert!(
                    store
                        .stage(
                            tenant,
                            PathBuf::from(format!("/tmp/{tenant}_{i}.txt")),
                            format!("{tenant}_{i}.txt"),
                            "c".repeat(64),
                            vec![dummy_op("c")],
                            false,
                        )
                        .is_some()
                );
            }
        }

        // Global table is full (32 non-expired drafts owned by alice/bob/carol/dave).
        // A 5th principal `eve` with 0 existing drafts MUST return `None` without evicting anyone!
        assert!(
            store
                .stage(
                    "eve",
                    PathBuf::from("/tmp/eve.txt"),
                    "eve.txt".to_owned(),
                    "e".repeat(64),
                    vec![dummy_op("e")],
                    false,
                )
                .is_none()
        );
        assert!(store.get_owned("bob", &bob_id, false).is_ok());
    }
}
