//! CAS-protected two-step routing table mapping `sni_label` -> active node tunnel handle.
//! Uses `RwLock` so hot-path blind L4 SNI lookups execute concurrently with shared read locks.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use tokio_util::sync::CancellationToken;

use crate::relay::mux::MuxHandle;

#[derive(Clone)]
pub struct ActiveTunnel {
    pub mux: MuxHandle,
    pub stop: CancellationToken,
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

#[derive(Clone, Default)]
pub struct RelayRouter {
    slots: Arc<RwLock<HashMap<String, RouteSlot>>>,
}

impl RelayRouter {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_slots(&self) -> RwLockReadGuard<'_, HashMap<String, RouteSlot>> {
        self.slots
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_slots(&self) -> RwLockWriteGuard<'_, HashMap<String, RouteSlot>> {
        self.slots
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Read the current monotonic epoch for `sni_label` (0 if never registered).
    pub fn current_epoch(&self, sni_label: &str) -> u64 {
        self.read_slots()
            .get(sni_label)
            .map_or(0, |slot| slot.epoch)
    }

    /// Return the total number of tracked `sni_label` route slots (active or historical).
    pub fn slot_count(&self) -> usize {
        self.read_slots().len()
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
        let mut guard = self.write_slots();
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

    /// Step 2 of atomic CAS registration: attach the live `MuxHandle` iff `epoch` still matches.
    pub fn attach_if_current(
        &self,
        sni_label: &str,
        epoch: u64,
        mux: MuxHandle,
        stop: CancellationToken,
    ) -> bool {
        let mut guard = self.write_slots();
        if let Some(slot) = guard.get_mut(sni_label)
            && slot.epoch == epoch
        {
            slot.pending_stop = None;
            slot.active = Some(ActiveTunnel { mux, stop });
            return true;
        }
        false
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
        let mut guard = self.write_slots();
        if let Some(slot) = guard.get_mut(sni_label)
            && slot.epoch == epoch
        {
            slot.active = None;
            slot.pending_stop = None;
        }
    }

    /// Reconcile route slots after a `nodes.json` hot-reload:
    /// prunes ONLY historical idle slots (`active.is_none() && pending_stop.is_none()`) whose
    /// `sni_label` is NO LONGER present in `registered_snis`.
    ///
    /// CRITICAL INVARIANT: Never removes slots for nodes that remain registered in `nodes.json`
    /// (even when temporarily disconnected/idle), preserving their strictly monotonic `epoch`
    /// across reconnects to prevent replay hijacking.
    pub fn prune_unregistered_idle(&self, registered_snis: &HashSet<String>) -> usize {
        let mut guard = self.write_slots();
        let before = guard.len();
        guard.retain(|sni, slot| {
            registered_snis.contains(sni) || slot.active.is_some() || slot.pending_stop.is_some()
        });
        before.saturating_sub(guard.len())
    }

    /// Lookup the active tunnel handle for a business SNI using a shared read lock.
    pub fn lookup(&self, sni_label: &str) -> Option<ActiveTunnel> {
        self.read_slots()
            .get(sni_label)
            .and_then(|slot| slot.active.as_ref().filter(|t| !t.mux.is_closed()).cloned())
    }
}
