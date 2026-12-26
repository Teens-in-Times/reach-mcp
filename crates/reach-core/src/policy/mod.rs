//! Filesystem path policy enforcement and canonicalization.
//!
//! Submodule responsibility map:
//! - `normalize`: traversal-safe path canonicalization and dangling-symlink rejection
//! - `windows`: Windows device namespace, reserved-device, ADS, and reparse helpers
//! - `path_key`: platform canonical keys, `Prefix` matcher, root dedupe, and sensitive mutation hooks
//! - `rules`: `BasePolicy` denied-path cache and `Policy` access/mutation enforcement
//! - `cwd`: default working directory resolution helpers for `BasePolicy` and `Policy`
mod cwd;
mod normalize;
mod path_key;
mod rules;
mod windows;

pub use crate::util::clean_path;
pub(crate) use normalize::normalize;
pub use path_key::{POLICY_HOOK_DENIED_PREFIX, dedupe_roots, root_key};
pub use rules::{BasePolicy, Policy};
pub(crate) use windows::is_symlink_or_reparse;

#[cfg(test)]
use crate::error::Code;
#[cfg(test)]
use path_key::sensitive_mutation_rule;
#[cfg(all(test, unix, not(target_os = "macos")))]
use path_key::{Prefix, path_key};
#[cfg(test)]
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;
