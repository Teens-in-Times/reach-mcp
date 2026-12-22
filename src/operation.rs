//! One registry owns operation names, scopes, descriptions and argument types.
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

pub use crate::types::Number;

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Sequence<T, const MIN: usize, const MAX: usize>(Vec<T>);
impl<T, const MIN: usize, const MAX: usize> std::ops::Deref for Sequence<T, MIN, MAX> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}
impl<T, const MIN: usize, const MAX: usize> std::ops::DerefMut for Sequence<T, MIN, MAX> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}
impl<'de, T: Deserialize<'de>, const MIN: usize, const MAX: usize> Deserialize<'de>
    for Sequence<T, MIN, MAX>
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(d)?;
        if !(MIN..=MAX).contains(&items.len()) {
            return Err(serde::de::Error::custom(format!(
                "expected {MIN}..={MAX} items, got {}",
                items.len()
            )));
        }
        Ok(Self(items))
    }
}
impl<T: JsonSchema, const MIN: usize, const MAX: usize> JsonSchema for Sequence<T, MIN, MAX> {
    fn schema_name() -> Cow<'static, str> {
        format!("Sequence_{}_{MIN}_{MAX}", T::schema_name()).into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let mut s = Vec::<T>::json_schema(generator);
        s.insert("minItems".into(), json!(MIN));
        s.insert("maxItems".into(), json!(MAX));
        s
    }
}

macro_rules! args {
    ($name:ident { $($fields:tt)* }) => {
        #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)] pub struct $name { $($fields)* }
    };
}

args!(ReadArgs {
    /// Path to read (file, directory, or image). Files may append `:LINE`, `:START-END`, `:-N`, or `#SymbolName`.
    pub path: String,
    pub cwd: Option<PathBuf>,
    pub offset: Option<Number<1, 4294967295>>,
    pub limit: Option<Number<1, 2000>>,
    /// When true and no offset/range is given, read the last `limit` lines of the text file.
    #[serde(default)]
    pub tail: Option<bool>,
    /// Directory listing or aggregate outline depth (1..=4; outline defaults to 3).
    #[serde(default)]
    pub depth: Option<Number<1, 4>>,
    /// Auto-diff against this principal's last-seen snapshot (or the previous distinct snapshot when the latest already matches the current file; `unchanged` if no earlier version is cached).
    #[serde(default)]
    pub diff: bool,
    /// Conditional diff-read against an explicit 8+ hex SHA-256 prefix.
    #[serde(default)]
    pub since_sha256: Option<String>,
    /// Return a compact AST/structural symbol outline (for a file or recursively across a directory).
    #[serde(default)]
    pub outline: bool,
    /// Extract a specific named symbol (e.g. `Hand::open` or `shell`) with its exact line range.
    #[serde(default)]
    pub symbol: Option<String>,
    /// Maximum pixel dimension for auto-resized images (default 1568). Ignored when `original_image: true`.
    #[serde(default)]
    pub max_image_dim: Option<Number<256, 4096>>,
    /// When true, return original unmodified image bytes (up to 8 MiB) without resizing/transcoding.
    #[serde(default)]
    pub original_image: bool,
    /// Fast path: stream-hash UTF-8 text files and return sha256/bytes/total_lines/encoding/line_endings without file text (and caches OCC sha256).
    #[serde(default)]
    pub metadata_only: bool,
    /// When true, omit the `1: ` line-number prefix from returned `text`.
    #[serde(default)]
    pub raw: bool,
});

args!(WriteArgs {
    /// Target file path (missing parent directories are created automatically).
    pub path: String,
    pub content: String,
    /// When true, append `content` to an existing file (or create if absent) instead of replacing.
    #[serde(default)]
    pub append: bool,
    /// Optional explicit SHA-256 guard (8+ hex prefix or full 64-char). Overwriting an existing file requires either this or a prior read in this session.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

args!(DeleteArgs {
    /// Path to an existing UTF-8 text file (up to 16 MiB) to delete, or an empty directory when `empty_dir: true`.
    pub path: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for regular files.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// When true, delete a single empty subdirectory inside a workspace root.
    #[serde(default)]
    pub empty_dir: bool,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

args!(RenameArgs {
    /// Existing source UTF-8 text file path (up to 16 MiB).
    pub from: String,
    /// Destination file path (must not already exist; missing parent directories are created automatically).
    pub to: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for `from`.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditOp {
    /// Text to replace (exact, trailing-whitespace tolerant, or brace-language dedent match; omit when using `start_line`/`symbol`).
    #[serde(default)]
    pub old_string: Option<String>,
    /// 1-based inclusive start line to replace.
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line to replace (defaults to `start_line`).
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    /// Replace a named symbol's line range (resolved via AST/structural outline).
    #[serde(default)]
    pub symbol: Option<String>,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileEditSpec {
    pub path: String,
    #[serde(default)]
    pub old_string: Option<String>,
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub new_string: Option<String>,
    #[serde(default)]
    pub edits: Option<Sequence<EditOp, 1, 50>>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub replace_all: bool,
}

args!(EditArgs {
    /// Target file path (mutually exclusive with `files`).
    #[serde(default)]
    pub path: Option<String>,
    /// Single replacement source text (omit when using `edits`, `start_line`, `symbol`, or `files`).
    #[serde(default)]
    pub old_string: Option<String>,
    /// 1-based inclusive start line for range replacement.
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line for range replacement (defaults to `start_line`).
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    /// Replace a named symbol's line range (resolved via AST/structural outline).
    #[serde(default)]
    pub symbol: Option<String>,
    /// Single replacement text (omit when using `edits` or `files`).
    #[serde(default)]
    pub new_string: Option<String>,
    /// Multiple ordered replacements applied to the same file in one version-guarded step.
    #[serde(default)]
    pub edits: Option<Sequence<EditOp, 1, 50>>,
    /// Multi-file atomic edit transaction (1..=25 files; mutually exclusive with top-level `path`).
    #[serde(default)]
    pub files: Option<Sequence<FileEditSpec, 1, 25>>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub replace_all: bool,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

args!(GlobArgs {
    pub pattern: String,
    pub path: Option<String>,
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub include_ignored: bool,
    pub limit: Option<Number<1, 2000>>,
});

args!(GrepArgs {
    pub pattern: String,
    pub path: Option<String>,
    pub glob: Option<String>,
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub fixed_strings: bool,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default)]
    pub files_only: bool,
    #[serde(default)]
    pub include_ignored: bool,
    /// Annotate each match with its enclosing symbol when supported by the outline extractor.
    #[serde(default)]
    pub include_symbols: bool,
    /// Number of context lines before and after each match (like `rg -C`).
    pub context: Option<Number<0, 25>>,
    /// Maximum matches returned from any single file.
    pub max_per_file: Option<Number<1, 500>>,
    pub limit: Option<Number<1, 1000>>,
});

args!(ShellArgs {
    /// Shell command string (interpreted by pwsh/powershell/cmd/bash). Provide either `command` or `argv`.
    #[serde(default)]
    pub command: Option<String>,
    /// Direct executable argv (e.g. `["git","status"]`). Skips shell startup and avoids shell quoting.
    #[serde(default)]
    pub argv: Option<Sequence<String, 1, 128>>,
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional one-shot stdin text written immediately to the child process and closed.
    #[serde(default)]
    pub stdin: Option<String>,
    /// Optional per-call shell override (pwsh, powershell, cmd, bash) when using `command`.
    #[serde(default)]
    pub shell: Option<crate::types::ShellKind>,
    /// Maximum execution timeout in seconds (default 300, max 86400).
    #[serde(default)]
    pub timeout_s: Option<Number<1, 86400>>,
    /// When true and exit_code == 0 with >5 stdout lines, spill full stdout (or combined stdout+stderr if stderr > 64 KiB) to `_out_N` and return only the last 5 lines + `spill_key`.
    #[serde(default)]
    pub quiet: bool,
    /// When true, preserve raw `\r` progress overwrites and ANSI SGR escape sequences.
    #[serde(default)]
    pub raw_ansi: bool,
});

args!(PatchArgs {
    /// Multi-file patch: `*** Begin Patch` ... `*** End Patch` OR standard Unified Diff (`--- a/<rel>`, `+++ b/<rel>`, `@@ ... @@`).
    pub patch: String,
    /// Required SHA-256 (8+ hex prefix or full 64-char) for every existing source file unless given inline via `@<hash>` or cached.
    #[serde(default)]
    pub expected_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

args!(Empty {});

args!(CancelArgs {
    /// Cell (`c_*`) or proc (`p_*`) ID.
    pub id: String,
});

args!(RecoverArgs {
    /// When true (or when `id` is omitted), target this principal's most recent journaled file commit.
    #[serde(default)]
    pub last: bool,
    /// Specific journaled file commit ID (UUID) to inspect or restore.
    #[serde(default)]
    pub id: Option<Uuid>,
    /// When false (default), inspect before-images; when true, restore files (guarded against unexpected external drift).
    #[serde(default)]
    pub restore: bool,
    #[serde(default)]
    pub preview: bool,
    pub cwd: Option<PathBuf>,
    pub operation_id: Option<Uuid>,
});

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

struct DefInliner<'a> {
    defs: &'a serde_json::Map<String, Value>,
    ref_counts: BTreeMap<String, usize>,
    visiting: std::collections::BTreeSet<String>,
    kept_refs: std::collections::BTreeSet<String>,
}

impl<'a> DefInliner<'a> {
    fn try_inline_ref(&mut self, node: &mut Value) -> bool {
        let Some(def_name) = node.as_object().and_then(def_ref_name).map(str::to_owned) else {
            return false;
        };
        let Some(target) = self.defs.get(&def_name) else {
            return false;
        };
        let single_use = self.ref_counts.get(&def_name).copied().unwrap_or(0) <= 1;
        if single_use && self.visiting.insert(def_name.clone()) {
            let mut resolved = target.clone();
            self.inline(&mut resolved);
            self.visiting.remove(&def_name);
            match (node, resolved) {
                (Value::Object(map), Value::Object(mut resolved_map)) => {
                    map.remove("$ref");
                    for (k, mut v) in std::mem::take(map) {
                        self.inline(&mut v);
                        resolved_map.insert(k, v);
                    }
                    *map = resolved_map;
                }
                (slot, resolved) => *slot = resolved,
            }
            true
        } else {
            self.kept_refs.insert(def_name);
            false
        }
    }

    fn inline(&mut self, node: &mut Value) {
        match node {
            Value::Object(_) => {
                if self.try_inline_ref(node) {
                    return;
                }
                if let Value::Object(map) = node {
                    for v in map.values_mut() {
                        self.inline(v);
                    }
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    self.inline(v);
                }
            }
            _ => {}
        }
    }
}

fn inline_and_prune_defs(
    root: &mut serde_json::Map<String, Value>,
    defs: serde_json::Map<String, Value>,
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
        visiting: std::collections::BTreeSet::new(),
        kept_refs: std::collections::BTreeSet::new(),
    };
    for v in root.values_mut() {
        inliner.inline(v);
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
            inliner.inline(&mut def_val);
            inliner.visiting.remove(&name);
            remaining.insert(name, def_val);
        }
    }
    if !remaining.is_empty() {
        root.insert("$defs".to_string(), Value::Object(remaining));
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
    if let Some(arr) = map.get("type").and_then(Value::as_array) {
        let non_null: Vec<Value> = arr
            .iter()
            .filter(|v| v.as_str() != Some("null"))
            .cloned()
            .collect();
        if non_null.len() == 1
            && arr.len() == 2
            && let Some(first) = non_null.into_iter().next()
        {
            map.insert("type".to_string(), first);
        }
    }
    if let Some(arr) = map.get("anyOf").and_then(Value::as_array) {
        let non_null: Vec<&Value> = arr
            .iter()
            .filter(|v| {
                !(v.as_object().is_some_and(|o| {
                    o.len() == 1 && o.get("type").and_then(Value::as_str) == Some("null")
                }))
            })
            .collect();
        if non_null.len() == 1
            && arr.len() == 2
            && let Some(inner_obj) = non_null[0].as_object().cloned()
        {
            map.remove("anyOf");
            for (k, v) in inner_obj {
                map.entry(k).or_insert(v);
            }
        }
    }
}

fn strip_redundant_schema_fields(node: &mut Value) {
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
                strip_redundant_schema_fields(v);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                strip_redundant_schema_fields(v);
            }
        }
        _ => {}
    }
}

fn clean_schema(schema: &mut Value) {
    if let Some(root) = schema.as_object_mut() {
        root.remove("$schema");
        root.remove("title");
        if let Some(Value::Object(defs)) = root.remove("$defs") {
            inline_and_prune_defs(root, defs);
        }
    }
    strip_redundant_schema_fields(schema);
}

pub fn typed_tool<T: JsonSchema>(
    name: &str,
    description: &str,
    read_only: bool,
    open_world: bool,
) -> rmcp::model::Tool {
    let mut schema = serde_json::to_value(schemars::schema_for!(T)).expect("generated schema");
    clean_schema(&mut schema);
    serde_json::from_value(json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": !read_only,
            "openWorldHint": open_world
        }
    }))
    .expect("generated tool")
}

macro_rules! operations {
    (direct {$( $(#[$meta:meta])* $name:ident($args:ty) => $js_name:literal, $scope:literal, $read_only:literal, $description:literal; )+}
     mutations {$( $mutation:ident($margs:ty) => $mjs_name:literal, $mdescription:literal $(,path=$field:ident)?; )+})=>{
        #[derive(Debug,Clone,Serialize)]
        #[serde(tag="operation",content="arguments")]pub enum Operation {$($name($args),)+$($mutation($margs)),+}
        #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq,Hash)]pub enum OperationKind {$($(#[$meta])* $name,)+$($mutation),+}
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
                matches!(self, Self::ApplyPatch | Self::Recover | Self::Info)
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
    }
    mutations {
        Write(WriteArgs) => "write", "Create, overwrite, or append a UTF-8 file (auto-creates parents; existing files require prior read or expected_sha256).", path=path;
        Edit(EditArgs) => "edit", "Edit one file (old_string, line range, symbol, or edits[]) or 1..25 files atomically via files[] with OCC and brace-language dedent fallback.";
        Delete(DeleteArgs) => "delete", "Delete one UTF-8 file (journaled) or one empty subdirectory (empty_dir:true).", path=path;
        Rename(RenameArgs) => "rename", "Rename or move one UTF-8 file (refuses overwriting existing targets; journaled).", path=from;
        ApplyPatch(PatchArgs) => "apply_patch", "Preview or apply a multi-file patch (*** Begin Patch or Unified Diff) with per-file OCC guards.";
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
            Self::Rename(a) => vec![a.from.as_str(), a.to.as_str()],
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
mod tests {
    use super::*;

    #[test]
    fn v2_operation_registry_has_14_ops_11_hot_3_cold() {
        assert_eq!(OperationKind::ALL.len(), 14);
        let cold: Vec<&str> = OperationKind::ALL
            .iter()
            .filter(|k| k.is_cold())
            .map(|k| k.js_name())
            .collect();
        assert_eq!(cold, vec!["recover", "info", "apply_patch"]);
        assert!(OperationKind::ProcRead.is_read_only());
        assert!(!OperationKind::Shell.is_read_only());
        assert_eq!(OperationKind::from_name("Sh"), Some(OperationKind::Shell));
        assert_eq!(OperationKind::from_name("sh"), Some(OperationKind::Shell));
    }

    #[test]
    fn decode_and_decode_str_include_serde_field_path_on_error() {
        let err_val = Operation::decode("Edit", json!({ "files": [{ "path": 123 }] })).unwrap_err();
        assert!(
            err_val.message.contains("files[0].path"),
            "expected nested field path in decode error, got: {}",
            err_val.message
        );

        let err_str =
            Operation::decode_str("Read", r#"{"path": "a.txt", "limit": "not_a_number"}"#)
                .unwrap_err();
        assert!(
            err_str.message.contains("limit"),
            "expected field path in decode_str error, got: {}",
            err_str.message
        );
    }
}
