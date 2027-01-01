//! Static outer MCP tool schemas and prompt-budget gates for `/fleet/mcp`.
//!
//! Invariants:
//! - Outer schemas are strictly static across turns and across node additions/removals (`node` is
//!   always a plain `string`, never a dynamic enum) to preserve client prompt prefix caches.
//! - Flat 0-`$defs` / 0-`$ref` / 0-nullable JSON Schemas with `_meta["anthropic/alwaysLoad"] = true`,
//!   exposing OpenAI/Gemini-strict `[{ key, value }]` for `inputs` (matching `reach-core` `InputsArg`).
//! - Dedicated outer prompt budget ceilings: `Unified <= 7,800 B`, `Split <= 8,800 B`.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const FLEET_UNIFIED_BUDGET_BYTES: usize = 7_800;
pub const FLEET_SPLIT_BUDGET_BYTES: usize = 8_800;

/// Fleet routing mode controlling whether `lease` is mandatory on every execution call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetMode {
    /// `lease` is optional; omitted `lease` falls back to `gateway.default_peer`.
    #[default]
    AutoDefault,
    /// Every `Explore`/`Exec`/`Wait`/`Cancel` call must supply a valid signed `lease`.
    Strict,
}

impl FleetMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AutoDefault => "auto_default",
            Self::Strict => "strict",
        }
    }
}

/// Outer MCP tool surface exposed on `/fleet/mcp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetSurface {
    /// 5 tools: `SelectNode`, `Explore`, `Exec`, `Wait`, `Cancel`.
    #[default]
    Split,
    /// 4 tools: `SelectNode`, `Exec`, `Wait`, `Cancel`.
    Unified,
}

impl FleetSurface {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Unified => "unified",
        }
    }
}

/// Concise server `instructions` string returned by `/fleet/mcp` `initialize`.
pub fn fleet_instructions(mode: FleetMode, surface: FleetSurface) -> String {
    let lease_rule = match mode {
        FleetMode::Strict => {
            "Call SelectNode({node}) first and pass the returned `lease` on every tool call."
        }
        FleetMode::AutoDefault => {
            "Call SelectNode({node}) to switch hosts and pass its `lease` (omitting `lease` targets the gateway default node)."
        }
    };
    let tools_summary = match surface {
        FleetSurface::Split => "Explore (read-only JS), Exec (read/write/shell JS), Wait, Cancel",
        FleetSurface::Unified => "Exec (full JS), Wait, Cancel",
    };
    format!(
        "Reach Fleet Gateway: multi-host Code Mode MCP. {lease_rule} Omit `node` in SelectNode({{}}) to list online nodes and policies. Tools: SelectNode, {tools_summary}. Output lines carry [node=<name>]."
    )
}

fn always_load_meta() -> Value {
    json!({ "anthropic/alwaysLoad": true })
}

fn tool_annotations(read_only: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": !read_only,
        "idempotentHint": read_only,
        "openWorldHint": open_world,
    })
}

fn lease_prop_schema(mode: FleetMode) -> Value {
    let desc = match mode {
        FleetMode::Strict => "Required signed node lease token returned by SelectNode.",
        FleetMode::AutoDefault => {
            "Signed node lease token returned by SelectNode (omit to use default_peer)."
        }
    };
    json!({ "type": "string", "description": desc })
}

fn code_exec_schema(mode: FleetMode) -> Value {
    let required: Vec<&str> = match mode {
        FleetMode::Strict => vec!["lease", "code"],
        FleetMode::AutoDefault => vec!["code"],
    };
    json!({
        "type": "object",
        "properties": {
            "lease": lease_prop_schema(mode),
            "code": {
                "type": "string",
                "description": "Async JS snippet using tools.* (read/glob/grep/edit/write/delete/shell/proc_*/recover/info/transfer), cd(dir), store/load, and top-level await/return."
            },
            "inputs": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "key": { "type": "string" },
                        "value": { "type": "string" }
                    },
                    "required": ["key", "value"],
                    "additionalProperties": false
                },
                "description": "Optional frozen INPUTS ([{key,value}] or {k:v})."
            },
            "cwd": {
                "type": "string",
                "description": "Optional initial working directory for this cell."
            },
            "yield_ms": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional sync yield deadline in ms before returning a cell handle (c_*)."
            },
            "max_output_tokens": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional output token cap override."
            }
        },
        "required": required,
        "additionalProperties": false
    })
}

fn wait_schema(mode: FleetMode) -> Value {
    let required: Vec<&str> = match mode {
        FleetMode::Strict => vec!["lease"],
        FleetMode::AutoDefault => vec![],
    };
    json!({
        "type": "object",
        "properties": {
            "lease": lease_prop_schema(mode),
            "id": {
                "type": "string",
                "description": "Optional cell (c_*) or process/PTY (p_*) ID; omit to list active handles."
            },
            "wait_ms": {
                "type": "integer",
                "minimum": 0,
                "description": "Wait duration in ms."
            },
            "wait_for": {
                "type": "string",
                "description": "Wait condition for p_*: port:<N>, @exit, /regex/flags, or substring."
            },
            "include_closed": {
                "type": "boolean",
                "description": "Include recently closed cells/procs when listing."
            },
            "max_output_tokens": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional output token cap override."
            }
        },
        "required": required,
        "additionalProperties": false
    })
}

fn cancel_schema(mode: FleetMode) -> Value {
    let required: Vec<&str> = match mode {
        FleetMode::Strict => vec!["lease", "id"],
        FleetMode::AutoDefault => vec!["id"],
    };
    json!({
        "type": "object",
        "properties": {
            "lease": lease_prop_schema(mode),
            "id": {
                "type": "string",
                "description": "Running cell (c_*) or proc/PTY (p_*) ID to stop."
            }
        },
        "required": required,
        "additionalProperties": false
    })
}

/// Build the static `tools` array returned by `/fleet/mcp` `tools/list`.
pub fn fleet_tools_list(surface: FleetSurface, mode: FleetMode) -> Vec<Value> {
    let select_node = json!({
        "name": "SelectNode",
        "description": "List online fleet nodes (omit `node`) or mint a signed conversation `lease` for a specific node name (`node`), returning host policy and environment metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {
                    "type": "string",
                    "description": "Logical fleet node name (omit to list available nodes)."
                }
            },
            "additionalProperties": false
        },
        "annotations": tool_annotations(true, false),
        "_meta": always_load_meta(),
    });

    let wait_tool = json!({
        "name": "Wait",
        "description": "List or wait for running cells (c_*) or interactive procs/PTYs (p_*) on the leased fleet node.",
        "inputSchema": wait_schema(mode),
        "annotations": tool_annotations(true, false),
        "_meta": always_load_meta(),
    });

    let cancel_tool = json!({
        "name": "Cancel",
        "description": "Stop a running cell (c_*) or close a proc/PTY (p_*) on the leased fleet node.",
        "inputSchema": cancel_schema(mode),
        "annotations": tool_annotations(false, false),
        "_meta": always_load_meta(),
    });

    match surface {
        FleetSurface::Split => {
            let explore_tool = json!({
                "name": "Explore",
                "description": "Read-only Async JS Code Mode cell on the leased fleet node (tools.read/glob/grep/proc_read/info/transfer, store/load, Promise.all). Call SelectNode first to bind a node.",
                "inputSchema": code_exec_schema(mode),
                "annotations": tool_annotations(true, false),
                "_meta": always_load_meta(),
            });
            let exec_tool = json!({
                "name": "Exec",
                "description": "Full Async JS Code Mode cell on the leased fleet node (tools.edit/write/delete/shell/proc_*/recover + all Explore tools). Denied on read_only nodes.",
                "inputSchema": code_exec_schema(mode),
                "annotations": tool_annotations(false, true),
                "_meta": always_load_meta(),
            });
            vec![select_node, explore_tool, exec_tool, wait_tool, cancel_tool]
        }
        FleetSurface::Unified => {
            let exec_tool = json!({
                "name": "Exec",
                "description": "Async JS Code Mode cell on the leased fleet node (tools.read/glob/grep/edit/write/delete/shell/proc_*/recover/info/transfer, store/load, Promise.all). Call SelectNode to switch hosts.",
                "inputSchema": code_exec_schema(mode),
                "annotations": tool_annotations(false, true),
                "_meta": always_load_meta(),
            });
            vec![select_node, exec_tool, wait_tool, cancel_tool]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_flat_schema(val: &Value) {
        let s = serde_json::to_string(val).unwrap();
        assert!(!s.contains("\"$defs\""), "fleet schema must have 0 $defs");
        assert!(!s.contains("\"$ref\""), "fleet schema must have 0 $ref");
        assert!(
            !s.contains("\"enum\""),
            "fleet schema must never embed dynamic enums"
        );
    }

    #[test]
    fn fleet_prompt_budgets_and_static_flat_schema_invariants() {
        for mode in [FleetMode::AutoDefault, FleetMode::Strict] {
            let unified_tools = fleet_tools_list(FleetSurface::Unified, mode);
            let unified_bytes = serde_json::to_string(&unified_tools).unwrap().len()
                + fleet_instructions(mode, FleetSurface::Unified).len();
            assert!(
                unified_bytes <= FLEET_UNIFIED_BUDGET_BYTES,
                "Unified fleet prompt {unified_bytes} B exceeds {FLEET_UNIFIED_BUDGET_BYTES} B"
            );
            assert_eq!(unified_tools.len(), 4);
            for t in &unified_tools {
                assert_flat_schema(t);
                assert_eq!(t["_meta"]["anthropic/alwaysLoad"], json!(true));
            }
            // Verify strict-schema array `inputs` and 0-minimum `max_output_tokens` parity with reach-core.
            let exec_props = &unified_tools[1]["inputSchema"]["properties"];
            assert_eq!(exec_props["inputs"]["type"], json!("array"));
            assert_eq!(
                exec_props["inputs"]["items"]["required"],
                json!(["key", "value"])
            );
            assert_eq!(exec_props["max_output_tokens"]["minimum"], json!(0));

            let unified_json = serde_json::to_string(&unified_tools).unwrap();
            for removed in ["apply_patch", "/git/", "rename"] {
                assert!(
                    !unified_json.contains(removed),
                    "unified fleet schema must not advertise removed tool `{removed}`: {unified_json}"
                );
            }

            let split_tools = fleet_tools_list(FleetSurface::Split, mode);
            let split_bytes = serde_json::to_string(&split_tools).unwrap().len()
                + fleet_instructions(mode, FleetSurface::Split).len();
            assert!(
                split_bytes <= FLEET_SPLIT_BUDGET_BYTES,
                "Split fleet prompt {split_bytes} B exceeds {FLEET_SPLIT_BUDGET_BYTES} B"
            );
            assert_eq!(split_tools.len(), 5);
            for t in &split_tools {
                assert_flat_schema(t);
                assert_eq!(t["_meta"]["anthropic/alwaysLoad"], json!(true));
            }
            let split_json = serde_json::to_string(&split_tools).unwrap();
            for removed in ["apply_patch", "/git/", "rename"] {
                assert!(
                    !split_json.contains(removed),
                    "split fleet schema must not advertise removed tool `{removed}`: {split_json}"
                );
            }
        }
    }
}
