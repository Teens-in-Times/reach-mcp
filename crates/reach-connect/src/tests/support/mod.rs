//! Crate-internal shared test infrastructure for `reach-connect` (`src/tests/support/`).
//!
//! Zero cross-crate dependency (`reach-connect` never depends on `reach-core`).
#![allow(dead_code, unused_imports)]

pub(crate) mod duplex;
pub(crate) mod pki;

pub(crate) use duplex::{FaultAction, ScriptedDuplexStream};
pub(crate) use pki::{CachedCert, CachedPkiPool};

/// RAII temporary directory wrapper backed by [`tempfile::TempDir`] that dereferences to [`std::path::Path`].
pub(crate) struct TestDir(tempfile::TempDir);

impl std::ops::Deref for TestDir {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        self.0.path()
    }
}

impl AsRef<std::path::Path> for TestDir {
    fn as_ref(&self) -> &std::path::Path {
        self.0.path()
    }
}

pub(crate) fn test_temp_dir() -> TestDir {
    TestDir(tempfile::tempdir().expect("create test tempdir"))
}
