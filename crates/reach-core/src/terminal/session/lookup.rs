//! Owner-scoped and admin process ID prefix resolution (`p_<4..32hex>` / full UUID) and 6-hex collision avoidance.
use super::{ExpiredTerminalTombstone, Session, Terminals, unavailable};
use crate::{
    error::{Failure, Result},
    types::{format_proc_id, parse_proc_prefix},
    util::{lock_or_recover, rwlock_read_or_recover},
};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

fn simple_hex(id: Uuid) -> String {
    id.simple().to_string()
}

impl Terminals {
    /// Allocate a fresh v4 UUID whose first 6 hex digits do not collide with any live session or tombstone.
    pub(super) fn allocate_unique_uuid(
        sessions: &HashMap<Uuid, std::sync::Arc<Session>>,
        tombstones: &HashMap<Uuid, ExpiredTerminalTombstone>,
    ) -> Uuid {
        let mut used: HashSet<[u8; 6]> = HashSet::with_capacity(sessions.len() + tombstones.len());
        for id in sessions.keys().chain(tombstones.keys()) {
            let h = simple_hex(*id);
            let mut prefix = [0u8; 6];
            prefix.copy_from_slice(&h.as_bytes()[..6]);
            used.insert(prefix);
        }
        for _ in 0..128 {
            let cand = Uuid::new_v4();
            let h = simple_hex(cand);
            let mut prefix = [0u8; 6];
            prefix.copy_from_slice(&h.as_bytes()[..6]);
            if !used.contains(&prefix) {
                return cand;
            }
        }
        Uuid::new_v4()
    }

    /// Resolve `p_<4..32hex>` / full UUID strictly within terminals owned by `owner`.
    /// Cross-tenant IDs never leak ambiguity and always return uniform `NotFound`.
    pub fn resolve_owned(&self, owner: &str, raw: &str) -> Result<Uuid> {
        let Some(prefix) = parse_proc_prefix(raw) else {
            return Err(unavailable());
        };
        let mut matches = Vec::new();
        {
            let sessions = rwlock_read_or_recover(&self.sessions);
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            for (id, s) in sessions.iter() {
                if s.owner.as_ref() == owner && simple_hex(*id).starts_with(&prefix) {
                    matches.push(*id);
                }
            }
            for (id, t) in tombstones.iter() {
                if t.record.owner == owner
                    && simple_hex(*id).starts_with(&prefix)
                    && !matches.contains(id)
                {
                    matches.push(*id);
                }
            }
        }
        match matches.len() {
            0 => Err(unavailable()),
            1 => Ok(matches[0]),
            n => Err(Failure::invalid(format!(
                "Ambiguous process ID prefix `{}` matches {n} owned processes; provide a longer prefix",
                raw.trim()
            ))),
        }
    }

    /// Resolve `p_<4..32hex>` / full UUID globally (Control Center admin routes only).
    pub fn resolve_admin(&self, raw: &str) -> Result<Uuid> {
        let Some(prefix) = parse_proc_prefix(raw) else {
            return Err(Failure::invalid("Invalid terminal ID"));
        };
        let mut matches = Vec::new();
        {
            let sessions = rwlock_read_or_recover(&self.sessions);
            let tombstones = rwlock_read_or_recover(&self.tombstones);
            for id in sessions.keys() {
                if simple_hex(*id).starts_with(&prefix) {
                    matches.push(*id);
                }
            }
            for id in tombstones.keys() {
                if simple_hex(*id).starts_with(&prefix) && !matches.contains(id) {
                    matches.push(*id);
                }
            }
        }
        match matches.len() {
            0 => Err(unavailable()),
            1 => Ok(matches[0]),
            n => Err(Failure::invalid(format!(
                "Ambiguous terminal ID prefix `{}` matches {n} terminals; provide a longer prefix",
                raw.trim()
            ))),
        }
    }

    /// Return `(short_proc_id, program)` for active terminals owned by `owner` (used for EADDRINUSE hints).
    pub fn list_active_owned(&self, owner: &str) -> Vec<(String, String)> {
        let sessions = rwlock_read_or_recover(&self.sessions);
        let mut out: Vec<(String, String)> = sessions
            .values()
            .filter_map(|s| {
                if s.owner.as_ref() != owner {
                    return None;
                }
                lock_or_recover(&s.record)
                    .state
                    .active()
                    .then(|| (format_proc_id(s.id), s.program.to_string()))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}
