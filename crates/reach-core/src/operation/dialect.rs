//! Single source of truth (SSOT) for GCD base + `<= 5` Micro-Delta harness dialect overlays.
//!
//! Keeps `engine/`, `files/`, `process/`, `terminal/`, `policy/`, `journal/`, and `auth/`
//! 100% dialect-free while driving all five outbound surfaces (`tools/list` outer JSON Schemas,
//! hoisted TypeScript aliases, `declare const tools` signatures, V8 `help(name)`, and serde
//! `Did you mean` decode recovery) from one static table.

use super::OperationKind;
use crate::types::CodingAgentKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Hard ceiling on Micro-Delta rules per coding-agent harness.
pub const MAX_DELTAS_PER_HARNESS: usize = 5;

/// All inner operations accepting an optional `cwd` (`workdir` in `Codex`).
pub const CWD_OPS: &[OperationKind] = &[
    OperationKind::Read,
    OperationKind::Glob,
    OperationKind::Grep,
    OperationKind::Shell,
    OperationKind::ProcOpen,
    OperationKind::Write,
    OperationKind::Edit,
    OperationKind::Delete,
    OperationKind::Transfer,
    OperationKind::Recover,
];

/// Concrete active outbound/inbound dialect resolved for an MCP session or request.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DialectKind {
    /// Industry GCD canonical surface (also covers Cursor, Gemini CLI, OpenCode, IdeAgent, Generic).
    #[default]
    Canonical,
    ClaudeCode,
    Codex,
    Antigravity,
}

impl DialectKind {
    pub const ALL: [Self; 4] = [
        Self::Canonical,
        Self::ClaudeCode,
        Self::Codex,
        Self::Antigravity,
    ];

    pub const fn from_agent(agent: CodingAgentKind) -> Self {
        match agent {
            CodingAgentKind::ClaudeCode => Self::ClaudeCode,
            CodingAgentKind::Codex => Self::Codex,
            CodingAgentKind::Antigravity => Self::Antigravity,
            CodingAgentKind::GeminiCli
            | CodingAgentKind::Cursor
            | CodingAgentKind::IdeAgent
            | CodingAgentKind::Generic => Self::Canonical,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canonical => "canonical",
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "canonical" => Some(Self::Canonical),
            "claude_code" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "antigravity" => Some(Self::Antigravity),
            _ => None,
        }
    }

    pub const fn overlay(self) -> HarnessDeltaOverlay {
        match self {
            Self::Canonical => HarnessDeltaOverlay {
                kind: Self::Canonical,
                rules: CANONICAL_RULES,
            },
            Self::ClaudeCode => HarnessDeltaOverlay {
                kind: Self::ClaudeCode,
                rules: CLAUDE_CODE_RULES,
            },
            Self::Codex => HarnessDeltaOverlay {
                kind: Self::Codex,
                rules: CODEX_RULES,
            },
            Self::Antigravity => HarnessDeltaOverlay {
                kind: Self::Antigravity,
                rules: ANTIGRAVITY_RULES,
            },
        }
    }
}

/// Operator/request configuration setting for dialect selection (`auto` or an explicit dialect).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DialectSetting {
    #[default]
    Auto,
    Canonical,
    ClaudeCode,
    Codex,
    Antigravity,
}

impl DialectSetting {
    pub const ALL: [Self; 5] = [
        Self::Auto,
        Self::Canonical,
        Self::ClaudeCode,
        Self::Codex,
        Self::Antigravity,
    ];

    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Canonical => "canonical",
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub const fn as_explicit_kind(self) -> Option<DialectKind> {
        match self {
            Self::Auto => None,
            Self::Canonical => Some(DialectKind::Canonical),
            Self::ClaudeCode => Some(DialectKind::ClaudeCode),
            Self::Codex => Some(DialectKind::Codex),
            Self::Antigravity => Some(DialectKind::Antigravity),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "canonical" => Some(Self::Canonical),
            "claude_code" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "antigravity" => Some(Self::Antigravity),
            _ => None,
        }
    }
}

/// Fixed outer MCP tool identifiers (names never change across dialects).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OuterToolKind {
    Explore,
    Exec,
    Wait,
    Cancel,
}

impl OuterToolKind {
    pub const ALL: [Self; 4] = [Self::Explore, Self::Exec, Self::Wait, Self::Cancel];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explore => "Explore",
            Self::Exec => "Exec",
            Self::Wait => "Wait",
            Self::Cancel => "Cancel",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Explore" => Some(Self::Explore),
            "Exec" => Some(Self::Exec),
            "Wait" => Some(Self::Wait),
            "Cancel" => Some(Self::Cancel),
            _ => None,
        }
    }
}

/// Declarative target surface for a single [`DeltaRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaTarget {
    OuterParam {
        tools: &'static [OuterToolKind],
        canonical: &'static str,
    },
    InnerParam {
        ops: &'static [OperationKind],
        canonical: &'static str,
    },
    /// `Read` 1-based inclusive line range pair projection: `(offset, limit)` <-> `(start_line, end_line)`.
    InnerReadLineRange,
    /// L2 optional verb projection (reserved for M3 telemetry evaluation; GCD verb remains callable).
    InnerVerb { op: OperationKind },
}

/// One logical Micro-Delta mapping rule within a [`HarnessDeltaOverlay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaRule {
    pub id: &'static str,
    pub targets: &'static [DeltaTarget],
    pub native: &'static str,
    pub native_secondary: Option<&'static str>,
}

/// Immutable per-dialect Micro-Delta overlay (`rules.len() <= MAX_DELTAS_PER_HARNESS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HarnessDeltaOverlay {
    pub kind: DialectKind,
    pub rules: &'static [DeltaRule],
}

const CANONICAL_RULES: &[DeltaRule] = &[];

const CLAUDE_CODE_RULES: &[DeltaRule] = &[
    DeltaRule {
        id: "file_locator",
        targets: &[DeltaTarget::InnerParam {
            ops: &[
                OperationKind::Read,
                OperationKind::Write,
                OperationKind::Edit,
                OperationKind::Delete,
            ],
            canonical: "path",
        }],
        native: "file_path",
        native_secondary: None,
    },
    DeltaRule {
        id: "shell_timeout",
        targets: &[DeltaTarget::InnerParam {
            ops: &[OperationKind::Shell],
            canonical: "timeout_ms",
        }],
        native: "timeout",
        native_secondary: None,
    },
];

const CODEX_RULES: &[DeltaRule] = &[
    DeltaRule {
        id: "exec_yield",
        targets: &[DeltaTarget::OuterParam {
            tools: &[OuterToolKind::Explore, OuterToolKind::Exec],
            canonical: "yield_ms",
        }],
        native: "yield_time_ms",
        native_secondary: None,
    },
    DeltaRule {
        id: "workdir",
        targets: &[
            DeltaTarget::OuterParam {
                tools: &[OuterToolKind::Explore, OuterToolKind::Exec],
                canonical: "cwd",
            },
            DeltaTarget::InnerParam {
                ops: CWD_OPS,
                canonical: "cwd",
            },
        ],
        native: "workdir",
        native_secondary: None,
    },
    DeltaRule {
        id: "handle_id",
        targets: &[DeltaTarget::OuterParam {
            tools: &[OuterToolKind::Wait, OuterToolKind::Cancel],
            canonical: "id",
        }],
        native: "cell_id",
        native_secondary: None,
    },
    DeltaRule {
        id: "wait_yield",
        targets: &[DeltaTarget::OuterParam {
            tools: &[OuterToolKind::Wait],
            canonical: "wait_ms",
        }],
        native: "yield_time_ms",
        native_secondary: None,
    },
    DeltaRule {
        id: "cmd_str",
        targets: &[DeltaTarget::InnerParam {
            ops: &[OperationKind::Shell, OperationKind::ProcOpen],
            canonical: "command",
        }],
        native: "cmd",
        native_secondary: None,
    },
];

const ANTIGRAVITY_RULES: &[DeltaRule] = &[
    DeltaRule {
        id: "read_range",
        targets: &[DeltaTarget::InnerReadLineRange],
        native: "start_line",
        native_secondary: Some("end_line"),
    },
    DeltaRule {
        id: "edit_target",
        targets: &[DeltaTarget::InnerParam {
            ops: &[OperationKind::Edit],
            canonical: "old_string",
        }],
        native: "target",
        native_secondary: None,
    },
    DeltaRule {
        id: "edit_replacement",
        targets: &[DeltaTarget::InnerParam {
            ops: &[OperationKind::Edit],
            canonical: "new_string",
        }],
        native: "replacement",
        native_secondary: None,
    },
];

impl HarnessDeltaOverlay {
    /// Forward-project an outer tool parameter name if covered by an `OuterParam` rule.
    pub fn outer_native_for(&self, tool: OuterToolKind, canonical: &str) -> Option<&'static str> {
        for rule in self.rules {
            for target in rule.targets {
                if let DeltaTarget::OuterParam {
                    tools,
                    canonical: c,
                } = target
                    && *c == canonical
                    && tools.contains(&tool)
                {
                    return Some(rule.native);
                }
            }
        }
        None
    }

    /// Forward-project an outer parameter, returning `canonical` unchanged when unmapped.
    pub fn outer_param<'a>(&self, tool: OuterToolKind, canonical: &'a str) -> &'a str {
        self.outer_native_for(tool, canonical).unwrap_or(canonical)
    }

    /// Reverse-lookup a projected outer parameter back to its GCD canonical field name.
    pub fn outer_canonical_for(&self, tool: OuterToolKind, native: &str) -> Option<&'static str> {
        for rule in self.rules {
            if rule.native != native {
                continue;
            }
            for target in rule.targets {
                if let DeltaTarget::OuterParam { tools, canonical } = target
                    && tools.contains(&tool)
                {
                    return Some(canonical);
                }
            }
        }
        None
    }

    /// True iff `field` is an active non-canonical native parameter published on `tool`.
    pub fn is_active_outer_native(&self, tool: OuterToolKind, field: &str) -> bool {
        self.outer_canonical_for(tool, field)
            .is_some_and(|canon| canon != field)
    }

    /// True iff this dialect projects `Read` `(offset, limit)` <-> `(start_line, end_line)`.
    pub fn has_read_line_range(&self) -> bool {
        self.rules.iter().any(|r| {
            r.targets
                .iter()
                .any(|t| matches!(t, DeltaTarget::InnerReadLineRange))
        })
    }

    /// Forward-project an inner operation parameter name if covered by this overlay.
    pub fn inner_native_for(&self, op: OperationKind, canonical: &str) -> Option<&'static str> {
        for rule in self.rules {
            for target in rule.targets {
                match target {
                    DeltaTarget::InnerParam { ops, canonical: c }
                        if *c == canonical && ops.contains(&op) =>
                    {
                        return Some(rule.native);
                    }
                    DeltaTarget::InnerReadLineRange if op == OperationKind::Read => {
                        if canonical == "offset" {
                            return Some(rule.native);
                        }
                        if canonical == "limit" {
                            return rule.native_secondary;
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }

    /// Forward-project an inner parameter, returning `canonical` unchanged when unmapped.
    pub fn inner_param<'a>(&self, op: OperationKind, canonical: &'a str) -> &'a str {
        self.inner_native_for(op, canonical).unwrap_or(canonical)
    }

    /// Reverse-lookup a projected inner parameter back to its GCD canonical field name.
    pub fn inner_canonical_for(&self, op: OperationKind, native: &str) -> Option<&'static str> {
        for rule in self.rules {
            for target in rule.targets {
                match target {
                    DeltaTarget::InnerParam { ops, canonical }
                        if rule.native == native && ops.contains(&op) =>
                    {
                        return Some(canonical);
                    }
                    DeltaTarget::InnerReadLineRange if op == OperationKind::Read => {
                        if rule.native == native {
                            return Some("offset");
                        }
                        if rule.native_secondary == Some(native) {
                            return Some("limit");
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }

    /// True iff `field` is an active non-canonical native parameter published on `op`.
    pub fn is_active_inner_native(&self, op: OperationKind, field: &str) -> bool {
        self.inner_canonical_for(op, field)
            .is_some_and(|canon| canon != field)
    }

    /// True iff `field` is already published as an active native parameter on `op_name`
    /// (outer or inner), used to filter `micro_delta_candidates`.
    pub fn is_native_for_op_name(&self, op_name: &str, field: &str) -> bool {
        if let Some(outer) = OuterToolKind::from_name(op_name) {
            return self.is_active_outer_native(outer, field);
        }
        if let Some(inner) = OperationKind::from_name(op_name) {
            return self.is_active_inner_native(inner, field);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::Operation;
    use std::collections::{BTreeMap, BTreeSet};

    fn outer_canonical_fields(tool: OuterToolKind) -> &'static [&'static str] {
        match tool {
            OuterToolKind::Explore | OuterToolKind::Exec => {
                &["code", "inputs", "cwd", "yield_ms", "max_output_tokens"]
            }
            OuterToolKind::Wait => &[
                "id",
                "wait_ms",
                "max_output_tokens",
                "include_closed",
                "wait_for",
            ],
            OuterToolKind::Cancel => &["id"],
        }
    }

    #[test]
    fn dialect_rules_budget_and_bijection() {
        assert_eq!(DialectKind::Canonical.overlay().rules.len(), 0);
        assert_eq!(DialectKind::ClaudeCode.overlay().rules.len(), 2);
        assert_eq!(DialectKind::Codex.overlay().rules.len(), 5);
        assert_eq!(DialectKind::Antigravity.overlay().rules.len(), 3);

        let defs = Operation::definitions();
        assert_eq!(defs.len(), OperationKind::ALL.len());

        for dialect in DialectKind::ALL {
            let overlay = dialect.overlay();
            assert_eq!(overlay.kind, dialect);
            assert!(
                overlay.rules.len() <= MAX_DELTAS_PER_HARNESS,
                "{dialect:?} exceeds MAX_DELTAS_PER_HARNESS ({} > {MAX_DELTAS_PER_HARNESS})",
                overlay.rules.len()
            );

            let mut rule_ids = BTreeSet::new();
            for rule in overlay.rules {
                assert!(!rule.id.is_empty(), "{dialect:?} has empty rule id");
                assert!(
                    rule_ids.insert(rule.id),
                    "{dialect:?} duplicate rule id `{}`",
                    rule.id
                );
                assert!(
                    !rule.targets.is_empty(),
                    "{dialect:?}:{} empty targets",
                    rule.id
                );
                assert!(
                    !rule.native.is_empty(),
                    "{dialect:?}:{} empty native",
                    rule.id
                );
            }

            // 1. Outer tools bijection & collision check across all 4 outer tools.
            for tool in OuterToolKind::ALL {
                let canon_fields = outer_canonical_fields(tool);
                let mut projected_to_canon: BTreeMap<&str, &str> = BTreeMap::new();
                for &canon in canon_fields {
                    let projected = overlay.outer_native_for(tool, canon).unwrap_or(canon);
                    if let Some(prev) = projected_to_canon.insert(projected, canon) {
                        panic!(
                            "{dialect:?} outer {tool:?}: field collision on `{projected}` between `{prev}` and `{canon}`"
                        );
                    }
                    if projected != canon {
                        assert_eq!(
                            overlay.outer_canonical_for(tool, projected),
                            Some(canon),
                            "{dialect:?} outer {tool:?}: reverse lookup failed for `{projected}`"
                        );
                        assert!(overlay.is_active_outer_native(tool, projected));
                    } else {
                        assert!(!overlay.is_active_outer_native(tool, canon));
                    }
                }
            }

            // 2. Inner operations bijection & real-schema property check across all 13 primitives.
            for &op in OperationKind::ALL {
                let def = defs
                    .iter()
                    .find(|d| d.name == op.as_str())
                    .expect("Operation::definitions entry");
                let props: BTreeSet<&str> = def
                    .input_schema
                    .get("properties")
                    .and_then(serde_json::Value::as_object)
                    .map(|m| m.keys().map(String::as_str).collect())
                    .unwrap_or_default();

                // Verify every rule targeting `op` references a real canonical property on `op`.
                for rule in overlay.rules {
                    for target in rule.targets {
                        match target {
                            DeltaTarget::InnerParam { ops, canonical } if ops.contains(&op) => {
                                assert!(
                                    props.contains(canonical),
                                    "{dialect:?} rule `{}` targets non-existent canonical `{canonical}` on {op:?} (props={props:?})",
                                    rule.id
                                );
                            }
                            DeltaTarget::InnerReadLineRange if op == OperationKind::Read => {
                                assert!(props.contains("offset") && props.contains("limit"));
                            }
                            _ => {}
                        }
                    }
                }

                let mut projected_to_canon: BTreeMap<&str, &str> = BTreeMap::new();
                for &canon in &props {
                    let projected = overlay.inner_native_for(op, canon).unwrap_or(canon);
                    if let Some(prev) = projected_to_canon.insert(projected, canon) {
                        panic!(
                            "{dialect:?} inner {op:?}: field collision on `{projected}` between `{prev}` and `{canon}`"
                        );
                    }
                    if projected != canon {
                        assert_eq!(
                            overlay.inner_canonical_for(op, projected),
                            Some(canon),
                            "{dialect:?} inner {op:?}: reverse lookup failed for `{projected}`"
                        );
                        assert!(overlay.is_active_inner_native(op, projected));
                    } else {
                        assert!(!overlay.is_active_inner_native(op, canon));
                    }
                }
            }
        }
    }

    #[test]
    fn dialect_kind_and_setting_serde_and_agent_mapping_roundtrip() {
        for kind in DialectKind::ALL {
            let s = serde_json::to_string(&kind).expect("serialize DialectKind");
            assert_eq!(s, format!("\"{}\"", kind.as_str()));
            let back: DialectKind = serde_json::from_str(&s).expect("deserialize DialectKind");
            assert_eq!(back, kind);
            assert_eq!(DialectKind::parse(kind.as_str()), Some(kind));
        }
        for setting in DialectSetting::ALL {
            let s = serde_json::to_string(&setting).expect("serialize DialectSetting");
            assert_eq!(s, format!("\"{}\"", setting.as_str()));
            let back: DialectSetting =
                serde_json::from_str(&s).expect("deserialize DialectSetting");
            assert_eq!(back, setting);
            assert_eq!(DialectSetting::parse(setting.as_str()), Some(setting));
        }
        assert_eq!(
            DialectKind::from_agent(CodingAgentKind::ClaudeCode),
            DialectKind::ClaudeCode
        );
        assert_eq!(
            DialectKind::from_agent(CodingAgentKind::Codex),
            DialectKind::Codex
        );
        assert_eq!(
            DialectKind::from_agent(CodingAgentKind::Antigravity),
            DialectKind::Antigravity
        );
        for other in [
            CodingAgentKind::GeminiCli,
            CodingAgentKind::Cursor,
            CodingAgentKind::IdeAgent,
            CodingAgentKind::Generic,
        ] {
            assert_eq!(DialectKind::from_agent(other), DialectKind::Canonical);
        }
    }
}
