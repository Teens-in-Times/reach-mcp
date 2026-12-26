//! Host-side cell state, quotas, validation, and formatting for the V8 Code Mode runtime.
//!
//! - `cell_state`: `CellHostState` managing store quotas, streaming output budgets, timers, and tool reservations.
//! - `format`: sandbox constants, error-tip augmentation, JSON/image validation, and tool serialization helpers.

use super::common::*;
use super::schema::ToolSpecEntry;
use crate::operation::OperationKind;
use serde::Serialize;
use serde_json::value::RawValue;
use std::{
    cell::Cell,
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

mod cell_state;
mod format;

pub(super) use cell_state::CellHostState;
pub(super) use format::{
    CONTENT_ARG_ERROR, CONTENT_OBJECT_ERROR, CONTENT_TEXT_ERROR, FORBIDDEN_GLOBALS,
    IMAGE_ARG_ERROR, IMAGE_PAYLOAD_LIMIT_ERROR, IMAGE_TYPE_ERROR, OOM_ERROR_TEXT,
    SET_TIMEOUT_CALLBACK_ERROR, TERMINATED_ERROR_TEXT, TOP_LEVEL_AWAIT_ERROR_TEXT,
    clamp_timeout_delay_ms, format_content_block_error, has_sandbox_tip, non_read_only_js_tools,
    parse_image_object_with, parse_timeout_id, prop_too_large_error, serialize_all_tools,
    serialized_value_too_large_error, store_key_too_long_error, truncate_utf8_in_place,
    unserializable_store_error, unsupported_import_error, validate_store_json,
};
