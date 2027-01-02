//! Engine file operation facade.
//!
//! Submodules:
//! - `ops`: `Context` read/glob/grep/mutation/empty-dir entry points and edit telemetry.
//! - `execute`: blocking mutation execution, draft-edit resume, journal commit, and receipt wiring.
//! - `occ`: target policy validation, implicit OCC cache injection, conflict diff enrichment, and snapshot sync.
//! - `scrub`: write-only (`!can_read`) error and receipt scrubbing.
//! - `delete_dir`: empty directory removal helper.
//! - `draft_edit`: partial-edit draft staging and resumption helpers.

mod delete_dir;
pub(super) mod draft_edit;
mod execute;
pub(crate) mod impact;
mod occ;
mod ops;
mod scrub;

pub(super) use execute::{MutationExecCtx, execute_mutation_blocking};
pub(super) use occ::{plan_work_checked, validate_and_probe_implicit_occ};
pub(super) use scrub::{delete_if_exists_missing_receipt, scrub_write_only_receipt};
