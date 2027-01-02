//! Shared integration test infrastructure for `reach-connect`.
#![allow(dead_code, unused_imports)]

pub mod pki;
pub mod poll;
pub mod tls_wire;

pub use pki::{CachedCert, CachedPkiPool};
pub use poll::poll_until;
pub use tls_wire::{build_large_pq_client_hello, wrap_tls_record};

/// RAII temporary directory wrapper backed by [`tempfile::TempDir`] that dereferences to [`std::path::Path`].
pub struct TestDir(tempfile::TempDir);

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

pub fn unique_temp_dir(_tag: &str) -> TestDir {
    TestDir(tempfile::tempdir().expect("create integration test tempdir"))
}
