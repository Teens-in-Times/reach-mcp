//! Deterministic chaos and property-based test suite for Reach MCP v2.0.0.
//!
//! Pure-`std` fixed-seed PRNGs with zero external crates. Every property test
//! prints its PRNG seed and iteration index on assertion failure for 100%
//! deterministic reproduction.

mod code_mode_js_tests;
mod fs_journal_tests;
mod http_adversarial_tests;
mod jobs_cache_tests;
mod policy_isolation_tests;
mod prng_tests;
mod v2_edit_proc_tests;
mod v2_lean_wire_tests;
mod v2_spill_ring_tests;
mod vt_output_tests;
mod wave2_adversarial_tests;
