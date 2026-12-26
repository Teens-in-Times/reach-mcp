//! Atomic file edit planning and matching facade.
//!
//! ## Module Responsibility Map
//! - `fs_ops`: Filesystem validation and planning for `write`, `delete`, and `rename`.
//! - `plan`: Atomic single-file and multi-file `edit` planning.
//! - `apply`: In-memory single-file edit dispatch, line-range replacement, BOM encoding, and
//!   argument validation.
//! - `batch`: Multi-hunk batch symbol resolution, non-overlapping line-range application, and
//!   bounded diagnostic aggregation.
//! - `matching`: Tier-1 SIMD exact matcher, Tier-2/Tier-3 fuzzy matching, and anchor-indexed
//!   recovery context scanning.
//! - `drafts`: 5-minute TTL multi-hunk draft staging, patch decoding, and recovery formatting.

mod apply;
mod batch;
pub mod drafts;
mod fs_ops;
mod matching;
mod plan;
#[cfg(test)]
mod tests;

pub use fs_ops::{plan_delete, plan_rename, plan_write};
pub use plan::plan_edit;
