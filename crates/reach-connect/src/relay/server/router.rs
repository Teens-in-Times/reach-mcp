//! CAS-protected two-step routing table mapping `sni_label` -> active node tunnel handle.
//!
//! Partitioned into 16 cache-line-aligned `RwLock` shards (`LOCK-04`) routed by 64-bit FNV-1a of
//! `sni_label` so hot-path L4 SNI lookups and control-plane epoch updates/reconciliations never
//! contend on a single global router lock.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
};
use tokio_util::sync::CancellationToken;

use crate::{
    relay::{mux::MuxHandle, server::metrics::NodeStreamCounters},
    sync_util::{rwlock_read_or_recover, rwlock_write_or_recover},
};

const NUM_ROUTER_SHARDS: usize = 16;

#[derive(Clone)]
pub struct ActiveTunnel {
    pub mux: MuxHandle,
    pub stop: CancellationToken,
    pub counters: Arc<NodeStreamCounters>,
}

struct RouteSlot {
    epoch: u64,
    active: Option<ActiveTunnel>,
    pending_stop: Option<CancellationToken>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteConflict {
    EpochMismatch { current_epoch: u64 },
}

#[repr(align(64))]
#[derive(Default)]
struct RouterShard(RwLock<HashMap<String, RouteSlot>>);

#[inline]
fn sni_shard_index(sni_label: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in sni_label.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    ((h ^ (h >> 32)) as usize) & (NUM_ROUTER_SHARDS - 1)
}

#[derive(Clone)]
pub struct RelayRouter {
    shards: Arc<[RouterShard; NUM_ROUTER_SHARDS]>,
}

impl Default for RelayRouter {
    fn default() -> Self {
        Self {
            shards: Arc::new(std::array::from_fn(|_| RouterShard::default())),
        }
    }
}

impl RelayRouter {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn shard_for(&self, sni_label: &str) -> &RwLock<HashMap<String, RouteSlot>> {
        &self.shards[sni_shard_index(sni_label)].0
    }

    /// Read the current monotonic epoch for `sni_label` (0 if never registered).
    pub fn current_epoch(&self, sni_label: &str) -> u64 {
        rwlock_read_or_recover(self.shard_for(sni_label))
            .get(sni_label)
            .map_or(0, |slot| slot.epoch)
    }

    /// Return the total number of tracked `sni_label` route slots across all shards
    /// (acquiring at most one shard read lock at a time).
    pub fn slot_count(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| rwlock_read_or_recover(&shard.0).len())
            .sum()
    }

    /// Step 1 of atomic CAS registration: reserve `next_epoch` iff
    /// `stored_epoch == expected_current_epoch && next_epoch == expected_current_epoch + 1`.
    ///
    /// If `sni_label` has no existing slot yet, validates `expected_current_epoch == 0 && next_epoch == 1`
    /// BEFORE inserting into the hash map so invalid/probing epoch attempts leave zero map residue.
    /// Cancels any previous active or pending tunnel immediately, BEFORE sending `AuthOk`.
    pub fn try_reserve_epoch(
        &self,
        sni_label: &str,
        expected_current_epoch: u64,
        next_epoch: u64,
        stop: CancellationToken,
    ) -> Result<(), RouteConflict> {
        let mut guard = rwlock_write_or_recover(self.shard_for(sni_label));
        let Some(slot) = guard.get_mut(sni_label) else {
            if expected_current_epoch != 0 || next_epoch != 1 {
                return Err(RouteConflict::EpochMismatch { current_epoch: 0 });
            }
            guard.insert(
                sni_label.to_owned(),
                RouteSlot {
                    epoch: 1,
                    active: None,
                    pending_stop: Some(stop),
                },
            );
            return Ok(());
        };
        let Some(required_next) = slot.epoch.checked_add(1) else {
            return Err(RouteConflict::EpochMismatch {
                current_epoch: slot.epoch,
            });
        };
        if slot.epoch != expected_current_epoch || next_epoch != required_next {
            return Err(RouteConflict::EpochMismatch {
                current_epoch: slot.epoch,
            });
        }
        slot.epoch = next_epoch;
        let prev_active = slot.active.take();
        let prev_pending = slot.pending_stop.replace(stop);
        drop(guard);
        if let Some(old) = prev_active {
            old.stop.cancel();
        }
        if let Some(old_stop) = prev_pending {
            old_stop.cancel();
        }
        Ok(())
    }

    /// Step 2 of atomic CAS registration: attach the live `MuxHandle` + lock-free stream counters
    /// iff `epoch` still matches.
    pub fn attach_if_current_with_counters(
        &self,
        sni_label: &str,
        epoch: u64,
        mux: MuxHandle,
        stop: CancellationToken,
        counters: Arc<NodeStreamCounters>,
    ) -> bool {
        let (attached, prev_pending, prev_active) = {
            let mut guard = rwlock_write_or_recover(self.shard_for(sni_label));
            if let Some(slot) = guard.get_mut(sni_label)
                && slot.epoch == epoch
            {
                let prev_pending = slot.pending_stop.take();
                let prev_active = slot.active.replace(ActiveTunnel {
                    mux,
                    stop,
                    counters,
                });
                (true, prev_pending, prev_active)
            } else {
                (false, None, None)
            }
        };
        drop(prev_pending);
        drop(prev_active);
        attached
    }

    /// Step 2 of atomic CAS registration: attach the live `MuxHandle` iff `epoch` still matches.
    pub fn attach_if_current(
        &self,
        sni_label: &str,
        epoch: u64,
        mux: MuxHandle,
        stop: CancellationToken,
    ) -> bool {
        self.attach_if_current_with_counters(
            sni_label,
            epoch,
            mux,
            stop,
            Arc::new(NodeStreamCounters::default()),
        )
    }

    /// Convenience single-step registration helper (atomic reserve + attach).
    pub fn try_register(
        &self,
        sni_label: &str,
        expected_current_epoch: u64,
        next_epoch: u64,
        mux: MuxHandle,
        stop: CancellationToken,
    ) -> Result<(), RouteConflict> {
        self.try_reserve_epoch(sni_label, expected_current_epoch, next_epoch, stop.clone())?;
        let _ = self.attach_if_current(sni_label, next_epoch, mux, stop);
        Ok(())
    }

    /// Remove the active or pending tunnel only if it still corresponds to `epoch`,
    /// preserving the slot's monotonic `epoch` counter to prevent replay hijacking.
    pub fn remove_if_current(&self, sni_label: &str, epoch: u64) {
        let (prev_active, prev_pending) = {
            let mut guard = rwlock_write_or_recover(self.shard_for(sni_label));
            if let Some(slot) = guard.get_mut(sni_label)
                && slot.epoch == epoch
            {
                (slot.active.take(), slot.pending_stop.take())
            } else {
                (None, None)
            }
        };
        drop(prev_active);
        drop(prev_pending);
    }

    /// Reconcile route slots after a `nodes.json` hot-reload (`LOCK-04`):
    /// acquires each shard write lock briefly one shard at a time (never locking the entire router
    /// globally) and prunes ONLY historical idle slots (`active.is_none() && pending_stop.is_none()`)
    /// whose `sni_label` is NO LONGER present in `registered_snis`.
    ///
    /// CRITICAL INVARIANT: Never removes slots for nodes that remain registered in `nodes.json`
    /// (even when temporarily disconnected/idle), preserving their strictly monotonic `epoch`
    /// across reconnects to prevent replay hijacking.
    pub fn prune_unregistered_idle(&self, registered_snis: &HashSet<String>) -> usize {
        let mut pruned = 0usize;
        for shard in self.shards.iter() {
            let mut guard = rwlock_write_or_recover(&shard.0);
            let before = guard.len();
            guard.retain(|sni, slot| {
                registered_snis.contains(sni)
                    || slot.active.is_some()
                    || slot.pending_stop.is_some()
            });
            pruned = pruned.saturating_add(before.saturating_sub(guard.len()));
        }
        pruned
    }

    /// Disconnect currently active or pending sessions for revoked/unregistered `sni_label`s
    /// (cancelling their `CancellationToken`s after dropping each shard lock) and prune all idle
    /// unregistered slots, while preserving monotonic epochs for every still-registered node.
    pub fn disconnect_and_prune_unregistered(&self, registered_snis: &HashSet<String>) -> usize {
        let mut pruned = 0usize;
        for shard in self.shards.iter() {
            let mut tokens_to_cancel = Vec::new();
            {
                let mut guard = rwlock_write_or_recover(&shard.0);
                let before = guard.len();
                for (sni, slot) in guard.iter_mut() {
                    if !registered_snis.contains(sni) {
                        if let Some(active) = slot.active.take() {
                            tokens_to_cancel.push(active.stop);
                        }
                        if let Some(pending) = slot.pending_stop.take() {
                            tokens_to_cancel.push(pending);
                        }
                    }
                }
                guard.retain(|sni, slot| {
                    registered_snis.contains(sni)
                        || slot.active.is_some()
                        || slot.pending_stop.is_some()
                });
                pruned = pruned.saturating_add(before.saturating_sub(guard.len()));
            }
            for token in tokens_to_cancel {
                token.cancel();
            }
        }
        pruned
    }

    /// Alias for [`Self::prune_unregistered_idle`] reconciling per-shard registered node slots.
    pub fn reconcile_registered_nodes(&self, registered_snis: &HashSet<String>) -> usize {
        self.prune_unregistered_idle(registered_snis)
    }

    /// Lookup the active tunnel handle for a business SNI using a shared per-shard read lock.
    pub fn lookup(&self, sni_label: &str) -> Option<ActiveTunnel> {
        rwlock_read_or_recover(self.shard_for(sni_label))
            .get(sni_label)
            .and_then(|slot| slot.active.as_ref().filter(|t| !t.mux.is_closed()).cloned())
    }
}
