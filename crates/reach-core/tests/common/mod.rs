//! Shared integration-test infrastructure for `reach-core` (`tests/common/`).
//!
//! Design contracts:
//! - Never share a `Hand` instance across `#[tokio::test]` runtimes via globals (`OnceLock`/`LazyLock`);
//!   each test constructs its own isolated `HandFixture` (<5ms) and shuts down background resources on drop.
//! - Zero arbitrary `thread::sleep` for filesystem `mtime` ordering (`File::set_modified`) or
//!   process readiness (`READY\n` + `stdin.readline()` / loopback socket barriers).
#![allow(dead_code, unused_imports)]

pub mod env;
pub mod hand;
pub mod http;
pub mod poll;
pub mod proc_fixture;
pub mod workspace;

pub use env::ScopedEnvGuard;
pub use hand::{ExecFailure, HandFixture, PrincipalSpec, cell_text, extract_spill_key, sha256_hex};
pub use http::{extract_tool_text, mcp_call_tool, mcp_rpc, mcp_rpc_with_headers};
pub use poll::{
    DEFAULT_READY_LINE, poll_until, poll_until_async, poll_until_bool, release_proc_gate,
    wait_proc_ready,
};
pub use proc_fixture::{LoopbackGate, PythonProcBuilder, fast_line_echo_quit_args, python_bin};
pub use workspace::{
    TestWorkspace, TestWorkspaceBuilder, encode_cp1252, encode_utf16be, encode_utf16le,
    set_file_age, set_file_mtime, try_symlink, try_symlink_dir, try_symlink_file,
};
