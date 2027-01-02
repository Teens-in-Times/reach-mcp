//! Typed operation definitions, cold/hot classification, and cleaned JSON schemas.
mod args;
pub mod dialect;
pub use args::*;
pub use dialect::{
    CWD_OPS, DeltaRule, DeltaTarget, DialectKind, DialectSetting, HarnessDeltaOverlay,
    MAX_DELTAS_PER_HARNESS, OuterToolKind,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

macro_rules! path_hint {
    ($args:ident,$field:ident) => {
        Some($args.$field.as_str())
    };
    ($args:ident) => {
        None
    };
}

fn def_ref_name(map: &serde_json::Map<String, Value>) -> Option<&str> {
    map.get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
}

fn count_def_refs(node: &Value, counts: &mut BTreeMap<String, usize>) {
    match node {
        Value::Object(map) => {
            if let Some(def_name) = def_ref_name(map) {
                *counts.entry(def_name.to_owned()).or_insert(0) += 1;
            }
            for v in map.values() {
                count_def_refs(v, counts);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                count_def_refs(v, counts);
            }
        }
        _ => {}
    }
}

const MAX_INLINE_DEPTH: usize = 16;

struct DefInliner<'a> {
    defs: &'a serde_json::Map<String, Value>,
    ref_counts: BTreeMap<String, usize>,
    full_inline: bool,
    visiting: std::collections::BTreeSet<String>,
    kept_refs: std::collections::BTreeSet<String>,
}

impl<'a> DefInliner<'a> {
    fn try_inline_ref(&mut self, node: &mut Value, depth: usize) -> bool {
        let Some(def_name) = node.as_object().and_then(def_ref_name).map(str::to_owned) else {
            return false;
        };
        let Some(target) = self.defs.get(&def_name) else {
            return false;
        };
        let should_inline =
            self.full_inline || self.ref_counts.get(&def_name).copied().unwrap_or(0) <= 1;
        if depth < MAX_INLINE_DEPTH && should_inline && self.visiting.insert(def_name.clone()) {
            let mut resolved = target.clone();
            self.inline(&mut resolved, depth + 1);
            self.visiting.remove(&def_name);
            match (node, resolved) {
                (Value::Object(map), Value::Object(mut resolved_map)) => {
                    map.remove("$ref");
                    for (k, mut v) in std::mem::take(map) {
                        self.inline(&mut v, depth + 1);
                        resolved_map.insert(k, v);
                    }
                    *map = resolved_map;
                }
                (slot, resolved) => *slot = resolved,
            }
            true
        } else if self.full_inline {
            if let Value::Object(map) = node {
                map.remove("$ref");
                map.entry("type".to_string())
                    .or_insert_with(|| Value::String("object".to_string()));
                for v in map.values_mut() {
                    self.inline(v, depth + 1);
                }
            }
            true
        } else {
            self.kept_refs.insert(def_name);
            false
        }
    }

    fn inline(&mut self, node: &mut Value, depth: usize) {
        match node {
            Value::Object(_) => {
                if self.try_inline_ref(node, depth) {
                    return;
                }
                if let Value::Object(map) = node {
                    for v in map.values_mut() {
                        self.inline(v, depth);
                    }
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    self.inline(v, depth);
                }
            }
            _ => {}
        }
    }
}

fn inline_and_prune_defs(
    root: &mut serde_json::Map<String, Value>,
    defs: serde_json::Map<String, Value>,
    full_inline: bool,
) {
    let mut ref_counts = BTreeMap::new();
    for v in root.values() {
        count_def_refs(v, &mut ref_counts);
    }
    for v in defs.values() {
        count_def_refs(v, &mut ref_counts);
    }
    let mut inliner = DefInliner {
        defs: &defs,
        ref_counts,
        full_inline,
        visiting: std::collections::BTreeSet::new(),
        kept_refs: std::collections::BTreeSet::new(),
    };
    for v in root.values_mut() {
        inliner.inline(v, 0);
    }
    if full_inline {
        return;
    }
    let mut remaining = serde_json::Map::new();
    let mut processed = std::collections::BTreeSet::new();
    while let Some(name) = inliner
        .kept_refs
        .iter()
        .find(|k| !processed.contains(*k))
        .cloned()
    {
        processed.insert(name.clone());
        if let Some(mut def_val) = defs.get(&name).cloned() {
            inliner.visiting.insert(name.clone());
            inliner.inline(&mut def_val, 0);
            inliner.visiting.remove(&name);
            remaining.insert(name, def_val);
        }
    }
    if !remaining.is_empty() {
        root.insert("$defs".to_string(), Value::Object(remaining));
    }
}

fn simplify_nullable_union(map: &mut serde_json::Map<String, Value>) {
    if let Some(arr) = map.get("type").and_then(Value::as_array) {
        let non_null: Vec<Value> = arr
            .iter()
            .filter(|v| v.as_str() != Some("null"))
            .cloned()
            .collect();
        if non_null.len() == 1 {
            if let Some(first) = non_null.into_iter().next() {
                map.insert("type".to_string(), first);
            }
        } else if non_null.len() > 1 && non_null.len() < arr.len() {
            map.insert("type".to_string(), Value::Array(non_null));
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(arr) = map.get(key).and_then(Value::as_array) {
            let non_null: Vec<Value> = arr
                .iter()
                .filter(|v| {
                    !v.as_object()
                        .is_some_and(|o| o.get("type").and_then(Value::as_str) == Some("null"))
                })
                .cloned()
                .collect();
            if non_null.len() == 1
                && non_null.len() < arr.len()
                && let Some(inner_obj) = non_null[0].as_object().cloned()
            {
                map.remove(key);
                for (k, v) in inner_obj {
                    map.entry(k).or_insert(v);
                }
            } else if non_null.len() > 1 && non_null.len() < arr.len() {
                map.insert(key.to_string(), Value::Array(non_null));
            }
        }
    }
}

fn simplify_optional_property(prop: &mut Value) {
    let Some(map) = prop.as_object_mut() else {
        return;
    };
    if let Some(def) = map.get("default") {
        let noisy = def.is_null()
            || def == &Value::Bool(false)
            || def.as_array().is_some_and(Vec::is_empty);
        if noisy {
            map.remove("default");
        }
    }
    simplify_nullable_union(map);
}

fn strip_redundant_schema_fields(node: &mut Value, flatten_all: bool) {
    match node {
        Value::Object(map) => {
            if map.get("default").is_some_and(Value::is_null) {
                map.remove("default");
            }
            if map
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|f| matches!(f, "uint" | "uint64" | "uint32" | "uint16" | "uint8"))
            {
                map.remove("format");
            }
            if flatten_all {
                simplify_nullable_union(map);
            }
            let required: std::collections::BTreeSet<String> = map
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(Value::Object(props)) = map.get_mut("properties") {
                for (name, prop_val) in props.iter_mut() {
                    if !required.contains(name) {
                        simplify_optional_property(prop_val);
                    }
                }
            }
            for v in map.values_mut() {
                strip_redundant_schema_fields(v, flatten_all);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                strip_redundant_schema_fields(v, flatten_all);
            }
        }
        _ => {}
    }
}

pub(crate) fn clean_schema_with_mode(schema: &mut Value, full_inline: bool) {
    if let Some(root) = schema.as_object_mut() {
        root.remove("$schema");
        root.remove("title");
        if let Some(Value::Object(defs)) = root.remove("$defs") {
            inline_and_prune_defs(root, defs, full_inline);
        }
    }
    strip_redundant_schema_fields(schema, full_inline);
}

fn build_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
    outer: bool,
) -> rmcp::model::Tool {
    let mut schema = schemars::schema_for!(T).to_value();
    clean_schema_with_mode(&mut schema, outer);
    let schema_map = match schema {
        Value::Object(map) => map,
        Value::Bool(false) => {
            let mut deny = serde_json::Map::with_capacity(1);
            deny.insert("not".to_owned(), Value::Object(serde_json::Map::new()));
            deny
        }
        _ => serde_json::Map::new(),
    };
    let annotations = rmcp::model::ToolAnnotations::new()
        .read_only(read_only)
        .destructive(!read_only)
        .open_world(open_world);
    let mut tool = rmcp::model::Tool::new(
        name.to_owned(),
        description.to_owned(),
        std::sync::Arc::new(schema_map),
    )
    .with_annotations(annotations);
    if outer {
        let mut meta = rmcp::model::MetaObject::new();
        meta.0
            .insert("anthropic/alwaysLoad".to_string(), Value::Bool(true));
        tool = tool.with_meta(meta);
    }
    tool
}

pub fn typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> rmcp::model::Tool {
    build_tool::<T>(name, description, read_only, open_world, false)
}

/// Outer MCP tool (`Explore`, `Exec`, `Wait`, `Cancel`) with full schema flattening
/// (0-`$defs`, 0-`$ref`, 0-nullable type arrays/unions, 0-`uint*`) and `_meta["anthropic/alwaysLoad"]=true`.
pub fn outer_typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> rmcp::model::Tool {
    build_tool::<T>(name, description, read_only, open_world, true)
}

macro_rules! operations {
    (direct {$( $(#[$meta:meta])* $name:ident($args:ty) => $js_name:literal, $scope:literal, $read_only:literal, $description:literal; )+}
     mutations {$( $(#[$mmeta:meta])* $mutation:ident($margs:ty) => $mjs_name:literal, $mdescription:literal $(,path=$field:ident)?; )+})=>{
        #[derive(Debug,Clone,Serialize)]
        #[serde(tag="operation",content="arguments")]pub enum Operation {$($name($args),)+$($mutation($margs)),+}
        #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq,Hash)]pub enum OperationKind {$($(#[$meta])* $name,)+$($(#[$mmeta])* $mutation),+}
        pub use OperationKind as Kind;
        impl OperationKind {
            pub const ALL: &'static [OperationKind] = &[$(Self::$name,)+$(Self::$mutation),+];
            pub const fn as_str(self) -> &'static str {
                match self {$(Self::$name=>stringify!($name),)+$(Self::$mutation=>stringify!($mutation)),+}
            }
            pub const fn name(self) -> &'static str { self.as_str() }
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $(stringify!($name)=>Some(Self::$name),)+
                    $(stringify!($mutation)=>Some(Self::$mutation),)+
                    "Sh" | "sh" => Some(Self::Shell),
                    _=>None,
                }
            }
            pub const fn js_name(self) -> &'static str {
                match self {$(Self::$name=>$js_name,)+$(Self::$mutation=>$mjs_name),+}
            }
            pub const fn is_read_only(self) -> bool {
                match self {$(Self::$name=>$read_only,)+$(Self::$mutation=>false),+}
            }
            pub const fn is_cold(self) -> bool {
                matches!(self, Self::Recover | Self::Info | Self::Transfer)
            }
            pub const fn scope(self) -> &'static str {
                match self {$(Self::$name=>$scope,)+$(Self::$mutation=>"write"),+}
            }
            pub fn allows_scopes(self, scopes: &[String]) -> bool {
                if scopes.iter().any(|s| s == "*") {
                    return true;
                }
                match self {
                    Self::Info => true,
                    Self::Transfer => scopes.iter().any(|s| s == "read" || s == "write"),
                    Self::ProcOpen | Self::ProcSend => {
                        scopes.iter().any(|s| s == "exec" || s == "terminal")
                    }
                    Self::ProcRead => {
                        scopes.iter().any(|s| s == "terminal" || s == "exec" || s == "read")
                    }
                    _ => {
                        let req = self.scope();
                        req.is_empty() || scopes.iter().any(|s| s == req)
                    }
                }
            }
            pub const fn is_mutation(self) -> bool {
                match self {$(Self::$name=>false,)+$(Self::$mutation=>true),+}
            }
        }
        #[derive(Debug,Clone,Serialize)]pub(crate) enum Mutation {$($mutation($margs)),+}
        impl Mutation {
            pub fn kind(&self)->OperationKind {match self {$(Self::$mutation(_)=>OperationKind::$mutation),+}}
            pub fn options(&mut self)->(Option<PathBuf>,Option<Uuid>,bool) {match self {$(Self::$mutation(a)=>(a.cwd.take(),a.operation_id.take(),a.preview)),+}}
            pub fn target(&self)->Option<&str> {match self {$(Self::$mutation(a)=>{let _=a;path_hint!(a $(,$field)?) }),+}}
        }
        impl Operation {
            pub fn kind(&self)->OperationKind {match self {$(Self::$name(_)=>OperationKind::$name,)+$(Self::$mutation(_)=>OperationKind::$mutation),+}}
            pub fn name(&self)->&'static str {self.kind().as_str()}
            pub fn scope(name:&str)->Option<&'static str> {OperationKind::from_name(name).map(OperationKind::scope)}
            pub fn definitions()->Vec<rmcp::model::Tool> {vec![
                $(typed_tool::<$args>(stringify!($name),$description,$read_only,!$read_only && matches!($scope,"exec"|"terminal")),)+
                $(typed_tool::<$margs>(stringify!($mutation),$mdescription,false,false)),+
            ]}
        }
    }
}

operations! {
    direct {
        #[serde(alias = "Git")]
        Read(ReadArgs) => "read", "read", true, "Read one UTF-8 file (supports path:start-end, #Symbol, diff:true, outline:true on file or dir), image, or directory listing.";
        Glob(GlobArgs) => "glob", "read", true, "Find sorted workspace-relative paths respecting ignore files.";
        Grep(GrepArgs) => "grep", "read", true, "Search UTF-8 files by regex or literal with optional context and enclosing symbols.";
        #[serde(alias = "Sh")]
        Shell(ShellArgs) => "shell", "exec", false, "Run a command to completion (string or argv[]) with clean output, live tail on yield, quiet/auto-spill, and cell-cancel kill.";
        ProcOpen(crate::types::ProcOpenArgs) => "proc_open", "exec", false, "Launch a cell-independent persistent process (pty:false piped daemon/build or pty:true interactive PTY); returns id p_<uuid>.";
        ProcRead(crate::types::ProcReadArgs) => "proc_read", "read", true, "Read incremental output, VT screen, or scrollback from a persistent process p_<uuid>.";
        ProcSend(crate::types::ProcSendArgs) => "proc_send", "exec", false, "Send text, keys/modifiers, EOF, PTY resize, or close:true (terminate process tree) to p_<uuid>; optional wait_ms returns and consumes new output in one call (advances the incremental cursor).";
        Recover(RecoverArgs) => "recover", "write", false, "Inspect or restore a journaled file commit (defaults to latest commit when last:true or id omitted).";
        Info(Empty) => "info", "", true, "Report runtime capabilities, scopes, effective default_cwd, and terminal backend diagnostics.";
        Transfer(TransferArgs) => "transfer", "read", true, "Issue or revoke short-lived streaming HTTP download tickets (/transfer/<ticket>), or return a PUT /files upload URL hint.";
    }
    mutations {
        Write(WriteArgs) => "write", "Create, overwrite, or append a UTF-8 file (auto-creates parents; existing files require prior read or expected_sha256).", path=path;
        #[serde(alias = "ApplyPatch", alias = "Rename")]
        Edit(EditArgs) => "edit", "Edit one file (old_string, line range, symbol, or edits[]) or 1..25 files atomically via files[] with OCC and brace-language dedent fallback.";
        Delete(DeleteArgs) => "delete", "Delete one file (UTF-8 or binary, journaled) or one empty subdirectory (empty_dir:true).", path=path;
    }
}

static TOOL_DEFINITIONS: std::sync::LazyLock<Vec<rmcp::model::Tool>> =
    std::sync::LazyLock::new(Operation::definitions);

pub fn tool_definitions() -> &'static [rmcp::model::Tool] {
    &TOOL_DEFINITIONS
}

impl Mutation {
    pub fn targets(&self) -> Vec<&str> {
        match self {
            Self::Edit(a) => {
                if let Some(files) = &a.files {
                    files.iter().map(|f| f.path.as_str()).collect()
                } else {
                    a.path.as_deref().into_iter().collect()
                }
            }
            other => other.target().into_iter().collect(),
        }
    }
}

#[cfg(test)]
#[path = "../operation_tests.rs"]
mod tests;
