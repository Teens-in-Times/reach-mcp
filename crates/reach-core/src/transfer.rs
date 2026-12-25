//! Bounded in-memory CSPRNG download-ticket store for `/transfer/{ticket}` (L1).
//!
//! Tickets are short-lived, bearer-free (path-carried opaque 192-bit random IDs), bound to the
//! issuing credential ID, and capped both globally (`MAX_TICKETS = 128`) and per credential
//! (`MAX_TICKETS_PER_CREDENTIAL = 32`) so one credential cannot evict another's active tickets.
use crate::{
    error::{Code, Failure, Result},
    util::lock_or_recover,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const MAX_TICKETS: usize = 128;
pub const MAX_TICKETS_PER_CREDENTIAL: usize = 32;
pub const DEFAULT_TICKET_TTL_SECS: u64 = 300;
pub const MAX_TICKET_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
pub struct TicketRecord {
    pub ticket: String,
    pub path: PathBuf,
    pub credential_id: Option<String>,
    pub issued_at: Instant,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct TransferTicketStore {
    inner: Mutex<HashMap<String, TicketRecord>>,
}

impl TransferTicketStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a new CSPRNG ticket for `path`, enforcing per-credential and global caps.
    /// Returns `(TicketRecord, ttl_secs)`.
    pub fn issue(
        &self,
        path: PathBuf,
        credential_id: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<(TicketRecord, u64)> {
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_TICKET_TTL_SECS)
            .clamp(10, MAX_TICKET_TTL_SECS);
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(ttl);

        let mut guard = lock_or_recover(&self.inner);
        guard.retain(|_, rec| rec.expires_at > now);

        // Enforce per-credential cap by evicting only the caller's own oldest ticket.
        let same_cred_count = guard
            .values()
            .filter(|rec| rec.credential_id == credential_id)
            .count();
        if same_cred_count >= MAX_TICKETS_PER_CREDENTIAL
            && let Some(oldest_key) = guard
                .iter()
                .filter(|(_, rec)| rec.credential_id == credential_id)
                .min_by_key(|(_, rec)| rec.issued_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }

        // Enforce global cap without allowing cross-credential eviction.
        if guard.len() >= MAX_TICKETS {
            if let Some(oldest_own) = guard
                .iter()
                .filter(|(_, rec)| rec.credential_id == credential_id)
                .min_by_key(|(_, rec)| rec.issued_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_own);
            } else {
                return Err(Failure::new(
                    Code::CapacityExceeded,
                    format!("transfer ticket store is at capacity ({MAX_TICKETS} active tickets)"),
                    "Wait for existing download tickets to expire or revoke unused tickets.",
                ));
            }
        }

        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).map_err(|e| {
            Failure::new(
                Code::Internal,
                format!("OS randomness failed: {e}"),
                "Retry issuing the download ticket.",
            )
        })?;
        let ticket = format!("rt_{}", hex_lower(&raw));
        let rec = TicketRecord {
            ticket: ticket.clone(),
            path,
            credential_id,
            issued_at: now,
            expires_at,
        };
        guard.insert(ticket, rec.clone());
        Ok((rec, ttl))
    }

    /// Looks up a live (unexpired) ticket without consuming it so Range/HEAD requests can reuse it.
    pub fn get(&self, ticket: &str) -> Option<TicketRecord> {
        let now = Instant::now();
        let mut guard = lock_or_recover(&self.inner);
        let rec = guard.get(ticket)?.clone();
        if rec.expires_at <= now {
            guard.remove(ticket);
            return None;
        }
        Some(rec)
    }

    /// Revokes a ticket only if owned by `credential_id` and still live.
    pub fn revoke_for_credential(&self, ticket: &str, credential_id: &str) -> bool {
        let now = Instant::now();
        let mut guard = lock_or_recover(&self.inner);
        match guard.get(ticket) {
            Some(rec) if rec.credential_id.as_deref() == Some(credential_id) => {
                let live = rec.expires_at > now;
                guard.remove(ticket);
                live
            }
            _ => false,
        }
    }

    /// Revokes all tickets issued by `credential_id`.
    pub fn revoke_credential(&self, credential_id: &str) -> usize {
        let mut guard = lock_or_recover(&self.inner);
        let before = guard.len();
        guard.retain(|_, rec| rec.credential_id.as_deref() != Some(credential_id));
        before.saturating_sub(guard.len())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_get_and_revoke_ticket() {
        let store = TransferTicketStore::new();
        let (rec, ttl) = store
            .issue(PathBuf::from("/tmp/a.bin"), Some("cred-1".into()), Some(60))
            .expect("issue");
        assert_eq!(ttl, 60);
        assert!(rec.ticket.starts_with("rt_"));
        assert!(store.get(&rec.ticket).is_some());
        assert!(!store.revoke_for_credential(&rec.ticket, "cred-other"));
        assert!(store.revoke_for_credential(&rec.ticket, "cred-1"));
        assert!(store.get(&rec.ticket).is_none());
    }

    #[test]
    fn global_cap_does_not_evict_other_credentials() {
        let store = TransferTicketStore::new();
        for c in 0..4 {
            for i in 0..MAX_TICKETS_PER_CREDENTIAL {
                store
                    .issue(
                        PathBuf::from(format!("/tmp/{c}_{i}.bin")),
                        Some(format!("cred-{c}")),
                        Some(300),
                    )
                    .expect("fill");
            }
        }
        let err = store
            .issue(
                PathBuf::from("/tmp/other.bin"),
                Some("cred-other".into()),
                Some(300),
            )
            .expect_err("must reject when full of other credentials");
        assert_eq!(err.code, Code::CapacityExceeded);
    }
}
