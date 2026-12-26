//! 5-minute TTL multi-hunk `edit` draft staging, patch decoding, and recovery formatting facade.
//!
//! ## Module Responsibility Map
//! - `store`: Bounded in-memory draft store (`EditDraftStore`), ownership checks, TTL pruning,
//!   and LRU eviction.
//! - `patch`: Draft resume `patch` normalization/parsing, single-file precheck execution, and
//!   recovery error formatting.

mod patch;
mod store;

pub use patch::{
    StagedPrecheck, format_staged_draft_error, parse_draft_patch, precheck_single_file_edits,
};
pub use store::EditDraftStore;
