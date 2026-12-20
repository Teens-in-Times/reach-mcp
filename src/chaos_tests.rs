//! Deterministic chaos and property-based test suite for Reach MCP v1.3.0.
//!
//! Pure-`std` fixed-seed PRNGs with zero external crates. Every property test
//! prints its PRNG seed and iteration index on assertion failure for 100%
//! deterministic reproduction.

mod code_mode_js_tests;
mod fs_journal_tests;
mod jobs_cache_tests;
mod policy_http_tests;
mod prng_tests;
mod vt_output_tests;
