//! Unified integration, lock-contention, and deterministic stateful-fuzz suite for `reach-core`.
//!
//! Consolidates 13 integration suites into a single executable binary so `librusty_v8` is linked once.

#[path = "../common/mod.rs"]
mod common;

mod p1_storage_lock_perf;
mod p2_runtime_lock_perf;
mod perf_files_proptest;
mod perf_terminal_output_lock;
mod s2_core_bugs;
mod s3_security_http_bugs;
mod stateful_journal_fuzz;
mod v043_ergonomics;
mod v044_ergonomics;
mod v05_m1_dialect_guided;
mod v06_m1a_direct_exec_utf8;
mod v2_core_contract;
mod w2_digest_read_tests;
mod w2_workspace_cache;
