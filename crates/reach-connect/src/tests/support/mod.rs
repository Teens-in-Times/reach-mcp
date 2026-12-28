//! Crate-internal shared test infrastructure for `reach-connect` (`src/tests/support/`).
//!
//! Zero cross-crate dependency (`reach-connect` never depends on `reach-core`).
#![allow(dead_code, unused_imports)]

pub(crate) mod duplex;
pub(crate) mod pki;

pub(crate) use duplex::{FaultAction, ScriptedDuplexStream};
pub(crate) use pki::{CachedCert, CachedPkiPool};
