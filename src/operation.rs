//! One registry owns operation names, scopes, descriptions and argument types.
use crate::error::{Failure, Result};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

pub use crate::types::{Limit, Number, Wait};
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Sequence<T, const MIN: usize, const MAX: usize>(Vec<T>);
impl<T, const MIN: usize, const MAX: usize> std::ops::Deref for Sequence<T, MIN, MAX> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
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
    /// Path to read (file, directory, or image). Files may append `:LINE`, `:START-END`, or `#SymbolName`.
    pub path: String,
    pub cwd: Option<PathBuf>,
    pub offset: Option<Number<1, 4294967295>>, pub limit: Option<Number<1, 2000>>,
    /// When true and no offset/range is given, read the last `limit` lines of the text file.
    #[serde(default)] pub tail: bool,
    /// Directory listing depth (1 = immediate children; 2..=4 = compact recursive tree skipping .git/node_modules/target).
    #[serde(default)] pub depth: Option<Number<1, 4>>,
    /// Conditional diff-read: pass a previously seen 8+ hex SHA-256 prefix; returns 1-line `unchanged` if identical, or a compact unified diff if changed and cached.
    #[serde(default)] pub since_sha256: Option<String>,
    /// Return a compact AST/structural symbol outline with line ranges (Rust/Python/TS/JS/Markdown/TOML) instead of full file contents.
    #[serde(default)] pub outline: bool,
    /// Extract a specific named symbol (e.g. `Hand::open` or `shell`) with its exact line range.
    #[serde(default)] pub symbol: Option<String>,
    /// Maximum pixel dimension for auto-resized images (default 1568). Ignored when `original_image: true`.
    #[serde(default)] pub max_image_dim: Option<Number<256, 4096>>,
    /// When true, return original unmodified image bytes (up to 8 MiB) without resizing/transcoding.
    #[serde(default)] pub original_image: bool,
    /// When true, stream-hash UTF-8 text files and return only metadata (`sha256`, `bytes`, `encoding`, `line_endings`, `total_lines`) without file text. Mutually exclusive with `since_sha256`, `outline`, and `symbol`/`#Symbol`.
    #[serde(default)] pub metadata_only: bool,
    /// When true, omit the `1: ` line-number prefix from returned `text` (useful for `JSON.parse` inside Code Mode). Strips line endings and joins lines with `\n` (does not preserve CRLF or trailing newline). Still bounded by the 2000-char/line and 48 KiB caps; check `long_lines_truncated` and `next_offset`.
    #[serde(default)] pub raw: bool,
});
args!(ReadManyArgs {
    /// Paths to read (up to 20 files/dirs/images, or up to 100 when `metadata_only: true`). Files may append `:LINE`, `:START-END`, or `#SymbolName`.
    pub paths: Sequence<String, 1, 100>,
    pub cwd: Option<PathBuf>,
    pub offset: Option<Number<1, 4294967295>>, pub limit: Option<Number<1, 2000>>,
    /// When true and no offset/range is given, read the last `limit` lines of each text file.
    #[serde(default)] pub tail: bool,
    /// Directory listing depth (1 = immediate children; 2..=4 = compact recursive tree skipping .git/node_modules/target).
    #[serde(default)] pub depth: Option<Number<1, 4>>,
    /// Conditional diff-read: pass a previously seen 8+ hex SHA-256 prefix; returns 1-line `unchanged` if identical, or a compact unified diff if changed and cached.
    #[serde(default)] pub since_sha256: Option<String>,
    /// Return a compact AST/structural symbol outline with line ranges (Rust/Python/TS/JS/Markdown/TOML) instead of full file contents.
    #[serde(default)] pub outline: bool,
    /// Extract a specific named symbol (e.g. `Hand::open` or `shell`) with its exact line range.
    #[serde(default)] pub symbol: Option<String>,
    /// Maximum pixel dimension for auto-resized images (default 1568). Ignored when `original_image: true`.
    #[serde(default)] pub max_image_dim: Option<Number<256, 4096>>,
    /// When true, return original unmodified image bytes (up to 8 MiB) without resizing/transcoding.
    #[serde(default)] pub original_image: bool,
    /// When true, stream-hash UTF-8 text files and return only metadata (`sha256`, `bytes`, `encoding`, `line_endings`, `total_lines`) without file text (ideal for batch SHA-256 fetches without exhausting the 48 KiB text budget). Mutually exclusive with `since_sha256`, `outline`, and `symbol`/`#Symbol`.
    #[serde(default)] pub metadata_only: bool,
    /// When true, omit the `1: ` line-number prefix from returned `text` (useful for `JSON.parse` inside Code Mode).
    #[serde(default)] pub raw: bool,
});
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    Create,
    Replace,
    Append,
}
args!(WriteArgs {
    pub path: String,
    pub content: String,
    /// Omit to infer (`create` without `expected_sha256`, `replace` with `expected_sha256`).
    #[serde(default)] pub mode: Option<WriteMode>,
    /// Required for `replace` and `append` (8+ hex prefix or full 64-char); forbidden for `create`.
    #[serde(default)] pub expected_sha256: Option<String>,
    #[serde(default)] pub preview: bool,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
});
args!(DeleteArgs {
    /// Path to a single existing UTF-8 text file (up to 16 MiB) to delete, or an empty directory when `empty_dir: true`. Symlinks and non-empty directories are rejected.
    pub path: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for regular files. Cannot be combined with `empty_dir: true`.
    #[serde(default)] pub expected_sha256: Option<String>,
    /// When true, delete a single empty subdirectory inside a workspace root (refuses regular files, non-empty directories, symlinks/junctions, and workspace roots; non-journaled, not tracked by Recover).
    #[serde(default)] pub empty_dir: bool,
    #[serde(default)] pub preview: bool,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
});
args!(RenameArgs {
    /// Existing source UTF-8 text file path (up to 16 MiB). Directories and symlinks are rejected.
    pub from: String,
    /// Destination file path (must not already exist; missing parent directories are created automatically).
    pub to: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for `from`.
    #[serde(default)] pub expected_sha256: Option<String>,
    #[serde(default)] pub preview: bool,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
});
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EditOp {
    /// Exact text to replace (omit when using `start_line`/`end_line` or `symbol`).
    #[serde(default)]
    pub old_string: Option<String>,
    /// 1-based inclusive start line to replace (guarded by `expected_sha256`; omit `old_string`).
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
args!(EditArgs {
    pub path: String,
    /// Single replacement source text (omit when using `edits`, `start_line`, or `symbol`).
    #[serde(default)] pub old_string: Option<String>,
    /// 1-based inclusive start line for range replacement (guarded by `expected_sha256`; omit `old_string`).
    #[serde(default)] pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line for range replacement (defaults to `start_line`).
    #[serde(default)] pub end_line: Option<Number<1, 4294967295>>,
    /// Replace a named symbol's line range (resolved via AST/structural outline).
    #[serde(default)] pub symbol: Option<String>,
    /// Single replacement text (omit when using `edits`).
    #[serde(default)] pub new_string: Option<String>,
    /// Multiple ordered replacements applied to the same file in one version-guarded step (non-overlapping line-range edits apply cleanly bottom-to-top using original line numbers).
    #[serde(default)] pub edits: Option<Sequence<EditOp, 1, 50>>,
    #[serde(default)] pub expected_sha256: Option<String>,
    #[serde(default)] pub replace_all: bool,
    #[serde(default)] pub preview: bool,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
});
args!(GlobArgs {
    pub pattern: String, pub path: Option<String>, pub cwd: Option<PathBuf>,
    #[serde(default)] pub include_ignored: bool,
    pub limit: Option<Number<1, 2000>>,
});
args!(GrepArgs {
    pub pattern: String, pub path: Option<String>, pub glob: Option<String>, pub cwd: Option<PathBuf>,
    #[serde(default)] pub fixed_strings: bool,
    #[serde(default)] pub case_insensitive: bool,
    #[serde(default)] pub files_only: bool,
    #[serde(default)] pub include_ignored: bool,
    /// Annotate each match with its enclosing symbol when supported by the outline extractor.
    #[serde(default)] pub include_symbols: bool,
    /// Number of context lines before and after each match (like `rg -C`).
    pub context: Option<Number<0, 25>>,
    /// Maximum matches returned from any single file.
    pub max_per_file: Option<Number<1, 500>>,
    pub limit: Option<Number<1, 1000>>,
});
args!(ShellArgs {
    /// Shell command string (interpreted by pwsh/powershell/cmd/bash). Provide either `command` or `argv`.
    #[serde(default)] pub command: Option<String>,
    /// Direct executable argv (e.g. `["git","status"]` or `["python","-"]`). Skips shell startup (~20ms) and avoids all shell quoting; mutually exclusive with `command`.
    #[serde(default)] pub argv: Option<Sequence<String, 1, 128>>,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
    /// Optional per-call shell override (pwsh, powershell, cmd, bash) when using `command`.
    #[serde(default)] pub shell: Option<crate::types::ShellKind>,
    /// Optional environment variables added/overridden for this command.
    #[serde(default)] pub env: BTreeMap<String, String>,
    /// Optional one-shot stdin text written immediately to the child process and closed (unless keep_stdin is true); ideal for multiline `python -` or `node -` scripts without shell quoting.
    #[serde(default)] pub stdin: Option<String>,
    #[serde(default)] pub keep_stdin: bool,
    pub wait_seconds: Option<Wait>, pub timeout_seconds: Option<Number<1, 86400>>,
});
args!(TasksArgs {
    pub cwd: Option<PathBuf>,
    /// Maximum tasks to return when listing (1..=200, default 5).
    pub limit: Option<Number<1, 200>>,
});
args!(TaskId { pub task_id: Uuid });
args!(PatchArgs {
    /// Multi-file patch: either `*** Begin Patch` ... `*** End Patch` (supporting `*** Add/Update/Delete File: <rel> [@<hash>]`, `@@ [anchor]`) OR standard Unified Diff (`--- a/<rel>`, `+++ b/<rel>`, `@@ ... @@`).
    pub patch: String,
    /// Required SHA-256 (8+ hex prefix or full 64-char) for every existing source file unless given inline via `@<hash>`. New paths must not exist.
    #[serde(default)] pub expected_sha256: BTreeMap<String, String>,
    #[serde(default)] pub preview: bool,
    pub cwd: Option<PathBuf>, pub operation_id: Option<Uuid>,
});
args!(PollArgs {
    pub task_id: Uuid, pub wait_seconds: Option<Wait>,
    #[serde(alias = "cursor")] pub stdout_offset: Option<u64>,
    pub stderr_offset: Option<u64>, pub limit: Option<Limit>,
    /// When true and an offset is omitted, read the trailing `limit` bytes of that stream.
    #[serde(default)] pub tail: bool,
    #[serde(default)] pub encoding: crate::types::OutputEncoding,
});
args!(InputArgs { pub task_id: Uuid, pub text: String, #[serde(default)] pub eof: bool });
args!(Empty {});
args!(OuterTasksArgs {
    /// Task ID to poll (omit to list).
    #[serde(default)]
    pub task_id: Option<Uuid>,
    /// Cwd filter (list only).
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Max tasks (1..=200) or bytes (4..=12000).
    #[serde(default)]
    pub limit: Option<Number<1, 12000>>,
    /// Stdout byte offset.
    #[serde(default, alias = "cursor")]
    pub stdout_offset: Option<u64>,
    /// Stderr byte offset.
    #[serde(default)]
    pub stderr_offset: Option<u64>,
    /// Read trailing bytes.
    #[serde(default)]
    pub tail: bool,
    /// Wait seconds (0..=300).
    #[serde(default)]
    pub wait_seconds: Option<Wait>,
    /// Output encoding.
    #[serde(default)]
    pub encoding: Option<crate::types::OutputEncoding>,
});
impl OuterTasksArgs {
    pub fn into_operation(self) -> Result<Operation> {
        match self.task_id {
            None => {
                if self.stdout_offset.is_some()
                    || self.stderr_offset.is_some()
                    || self.wait_seconds.is_some()
                    || self.tail
                    || self.encoding.is_some()
                {
                    return Err(Failure::invalid(
                        "stdout_offset, stderr_offset, tail, wait_seconds, and encoding require `task_id`",
                    ));
                }
                let limit = self
                    .limit
                    .map(|n| {
                        Number::<1, 200>::new(n.get()).ok_or_else(|| {
                            Failure::invalid(
                                "limit must be in 1..=200 when listing tasks (omit `task_id`)",
                            )
                        })
                    })
                    .transpose()?;
                Ok(Operation::Tasks(TasksArgs {
                    cwd: self.cwd,
                    limit,
                }))
            }
            Some(task_id) => {
                if self.cwd.is_some() {
                    return Err(Failure::invalid(
                        "cwd is only supported when listing tasks (omit `task_id`)",
                    ));
                }
                let limit = self
                    .limit
                    .map(|n| {
                        Limit::new(n.get()).ok_or_else(|| {
                            Failure::invalid(
                                "limit must be in 4..=12000 bytes when polling `task_id`",
                            )
                        })
                    })
                    .transpose()?;
                Ok(Operation::Poll(PollArgs {
                    task_id,
                    wait_seconds: self.wait_seconds,
                    stdout_offset: self.stdout_offset,
                    stderr_offset: self.stderr_offset,
                    limit,
                    tail: self.tail,
                    encoding: self.encoding.unwrap_or_default(),
                }))
            }
        }
    }
}
args!(OuterCancelArgs {
    /// Cell ID.
    #[serde(default)]
    pub cell_id: Option<String>,
    /// Task ID.
    #[serde(default)]
    pub task_id: Option<Uuid>,
});
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryAction {
    #[default]
    Inspect,
    Restore {
        versions: BTreeMap<PathBuf, crate::types::Version>,
    },
}
args!(RecoverArgs {
    pub source_task_id:Uuid,
    #[serde(default)]pub recovery:RecoveryAction,
    #[serde(default)]pub preview:bool,
    pub cwd:Option<PathBuf>,pub operation_id:Option<Uuid>,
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
    // Remove noisy `"default": false` and `"default": []` on optional properties.
    if let Some(def) = map.get("default") {
        let noisy = def.is_null()
            || def == &Value::Bool(false)
            || def.as_array().is_some_and(Vec::is_empty);
        if noisy {
            map.remove("default");
        }
    }
    // Fold `"type": ["T", "null"]` -> `"type": "T"`.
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
    // Fold `"anyOf": [X, {"type": "null"}]` -> merge `X` into the property map.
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
    (direct {$( $name:ident($args:ty) => $js_name:literal, $scope:literal, $read_only:literal, $description:literal; )+}
     mutations {$( $mutation:ident($margs:ty) => $mjs_name:literal, $mdescription:literal $(,path=$field:ident)?; )+})=>{
        #[derive(Debug,Clone,Serialize)]
        #[serde(tag="operation",content="arguments")]pub enum Operation {$($name($args),)+$($mutation($margs)),+}
        #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq,Hash)]pub enum OperationKind {$($name,)+$($mutation),+}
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
                matches!(self, Self::Recover | Self::Info | Self::Input)
            }
            pub const fn scope(self) -> &'static str {
                match self {$(Self::$name=>$scope,)+$(Self::$mutation=>"write"),+}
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
        Read(ReadArgs) => "read", "read", true, "Read one UTF-8 text file (supports path:start-end, #Symbol, metadata_only, raw without line numbers), image, or directory listing.";
        ReadMany(ReadManyArgs) => "read_many", "read", true, "Batch-read up to 20 files/dirs/images (100 with metadata_only) within a shared 48 KiB budget; per-file errors appear at files[i].error.";
        Glob(GlobArgs) => "glob", "read", true, "Find sorted relative paths, respecting ignore files and workspace roots.";
        Grep(GrepArgs) => "grep", "read", true, "Search UTF-8 files by regex or literal with optional context lines, respecting ignore files and workspace roots.";
        Shell(ShellArgs) => "shell", "exec", false, "Run a fresh command (prefer `argv` over `command` when no shell syntax is needed) with separate stdout/stderr and head+tail preview.";
        Tasks(TasksArgs) => "tasks", "tasks", true, "List recent durable tasks.";
        Cancel(TaskId) => "cancel", "tasks", false, "Cancel a running command (and its process tree) or queued task, and wait for its final state.";
        Poll(PollArgs) => "poll", "tasks", true, "Read stdout/stderr from a task by byte offset or tail.";
        Input(InputArgs) => "input", "exec", false, "Write pipe stdin to a command started with `keep_stdin` (not a PTY terminal).";
        Info(Empty) => "info", "", true, "Report runtime info, detected shells, and effective permissions.";
        TerminalOpen(crate::types::OpenArgs) => "terminal_open", "terminal", false, "Open a persistent PTY terminal and return `terminal_id` (cwd and env persist inside it; optional `operation_id` deduplicates retries).";
        TerminalRead(crate::types::ReadArgs) => "terminal_read", "terminal", true, "Read a PTY screen, scrollback, or raw stream (`wait_seconds` waits only while `since_screen` matches or cursor is at end).";
        TerminalInput(crate::types::InputArgs) => "terminal_input", "terminal", false, "Send text, named keys, or ctrl/alt combos to a PTY (optional `input_id` deduplicates retries).";
        TerminalResize(crate::types::ResizeArgs) => "terminal_resize", "terminal", false, "Resize a PTY and notify the running process.";
        TerminalClose(crate::types::Id) => "terminal_close", "terminal", false, "Close a PTY and its process tree (read until closed to confirm exit).";
        Terminals(Empty) => "terminals", "terminal", true, "List active/recent terminal IDs and status.";
        Recover(RecoverArgs) => "recover", "write", false, "Inspect an ended file task's before-images, or restore them using current per-path versions (runs as a new guarded task).";
    }
    mutations {
        Write(WriteArgs) => "write", "Create, replace, or append a UTF-8 file. Creates missing parent directories automatically; existing files require `expected_sha256`.",path=path;
        Edit(EditArgs) => "edit", "Replace exact text or line ranges (single or batch `edits`) with optional `expected_sha256` and CRLF preservation.",path=path;
        ApplyPatch(PatchArgs) => "apply_patch", "Preview or apply a multi-file patch (`*** Begin Patch` / `*** Add|Update|Delete File: <rel> [@<8+hex>]` / `@@ [anchor]` / `*** End Patch`, or unified diff `--- a/<rel>` / `+++ b/<rel>`) with per-file version guards.";
        Delete(DeleteArgs) => "delete", "Delete one regular UTF-8 file (up to 16 MiB; optional SHA-256 guard, backed up for Recover), or one empty subdirectory with `empty_dir: true` (never deletes non-empty dirs, symlinks, or workspace roots).",path=path;
        Rename(RenameArgs) => "rename", "Rename or move one regular UTF-8 file (up to 16 MiB; creates missing parent dirs, refuses overwriting existing files; optional SHA-256 guard, backed up for Recover).",path=from;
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
            other => other.target().into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_and_decode_str_include_serde_field_path_on_error() {
        let err_val = Operation::decode("ReadMany", json!({ "paths": [123] })).unwrap_err();
        assert!(
            err_val.message.contains("paths[0]"),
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
