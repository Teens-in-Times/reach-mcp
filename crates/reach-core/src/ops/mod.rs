//! Shared L1 management-plane operations reusable by CLI and Admin API.
//!
//! Strictly L1: depends only on L0 modules (`config`, `types`, `util`, `error`).
pub mod config_store;
pub mod connect_bridge;
pub mod logs;
pub mod upgrade;
pub mod upgrade_status;
