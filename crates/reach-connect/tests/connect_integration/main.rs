//! Unified integration test binary for `reach-connect` (shares `CachedPkiPool::global()` singleton).

#[path = "../common/mod.rs"]
mod common;

mod overhaul_e2e;
mod p3_connect_lock_perf;
mod s3_connect_relay_bugs;
