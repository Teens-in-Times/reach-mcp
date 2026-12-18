//! One registry owns operation names, scopes, descriptions and argument types.
use crate::error::{Failure, Result};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

/// Schema and decoder enforce exactly the same bounds.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(transparent)]
pub struct Number<const MIN: u64, const MAX: u64>(u64);
impl<const MIN: u64, const MAX: u64> Number<MIN, MAX> {
    pub fn new(v: u64) -> Option<Self> {
        (MIN..=MAX).contains(&v).then_some(Self(v))
    }
    pub fn get(self) -> u64 {
        self.0
    }
}
impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for Number<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        if !(MIN..=MAX).contains(&n) {
            return Err(serde::de::Error::custom(format!(
                "expected integer in {MIN}..={MAX}, got {n}"
            )));
        }
        Ok(Self(n))
    }
}
impl<const MIN: u64, const MAX: u64> JsonSchema for Number<MIN, MAX> {
    fn schema_name() -> Cow<'static, str> {
        format!("Integer_{MIN}_{MAX}").into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json!({"type":"integer","minimum":MIN,"maximum":MAX})
            .try_into()
            .unwrap()
    }
}
pub type Wait = Number<0, 300>;
pub type Limit = Number<4, 12000>;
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
    /// Exact text to replace (omit when using `start_line`/`end_line`).
    #[serde(default)]
    pub old_string: Option<String>,
    /// 1-based inclusive start line to replace (guarded by `expected_sha256`; omit `old_string`).
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line to replace (defaults to `start_line`).
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    pub new_string: String,
    #[serde(default)]
    pub replace_all: bool,
}
args!(EditArgs {
    pub path: String,
    /// Single replacement source text (omit when using `edits` or `start_line`).
    #[serde(default)] pub old_string: Option<String>,
    /// 1-based inclusive start line for range replacement (guarded by `expected_sha256`; omit `old_string`).
    #[serde(default)] pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line for range replacement (defaults to `start_line`).
    #[serde(default)] pub end_line: Option<Number<1, 4294967295>>,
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
    #[serde(default)] pub shell: Option<crate::ShellKind>,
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
    #[serde(default)] pub encoding:crate::jobs::OutputEncoding,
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
    pub encoding: Option<crate::jobs::OutputEncoding>,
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
        versions: BTreeMap<PathBuf, crate::journal::Version>,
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

fn fmt_decode_err<E: std::fmt::Display>(
    op_name: &str,
    err: serde_path_to_error::Error<E>,
) -> Failure {
    let path = err.path().to_string();
    let inner = err.into_inner();
    let failure = if path.is_empty() || path == "." {
        Failure::invalid(inner.to_string())
    } else {
        Failure::invalid(format!("{path}: {inner}"))
    };
    crate::normalize::enrich_decode_failure(op_name, failure)
}

fn decode_value<T: serde::de::DeserializeOwned>(op_name: &str, args: Value) -> Result<T> {
    let args = crate::normalize::normalize_args(op_name, args)?;
    serde_path_to_error::deserialize(args).map_err(|e| fmt_decode_err(op_name, e))
}

fn decode_json_str<T: serde::de::DeserializeOwned>(op_name: &str, args: &str) -> Result<T> {
    let mut de = serde_json::Deserializer::from_str(args);
    let value = Value::deserialize(&mut de).map_err(|e| Failure::invalid(e.to_string()))?;
    de.end().map_err(|e| Failure::invalid(e.to_string()))?;
    decode_value(op_name, value)
}

macro_rules! operations {
    (direct {$( $name:ident($args:ty)->$output:ty => $handler:ident, $scope:literal, $read_only:literal, $description:literal $(,error=$failure:path)?; )+}
     mutations {$( $mutation:ident($margs:ty) => $planner:path, $mdescription:literal $(,path=$field:ident)?; )+})=>{
        #[derive(Debug,Clone,Serialize)]
        #[serde(tag="operation",content="arguments")]pub enum Operation {$($name($args),)+$($mutation($margs)),+}
        #[derive(Debug,Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]pub enum Kind {$($name,)+$($mutation),+}
        impl Kind {pub fn name(self)->&'static str {match self {$(Self::$name=>stringify!($name),)+$(Self::$mutation=>stringify!($mutation)),+}}}
        #[derive(Serialize)]#[serde(untagged)]pub enum Reply {$($name($output),)+$($mutation(crate::results::MutationReply)),+}
        #[derive(Debug,Clone,Serialize)]pub(crate) enum Mutation {$($mutation($margs)),+}
        impl Mutation {
            pub fn kind(&self)->Kind {match self {$(Self::$mutation(_)=>Kind::$mutation),+}}
            pub fn options(&mut self)->(Option<PathBuf>,Option<Uuid>,bool) {match self {$(Self::$mutation(a)=>(a.cwd.take(),a.operation_id.take(),a.preview)),+}}
            pub fn target(&self)->Option<&str> {match self {$(Self::$mutation(a)=>{let _=a;path_hint!(a $(,$field)?) }),+}}
            pub fn plan(&self,cwd:&std::path::Path,policy:&crate::policy::Policy)->Result<Vec<crate::changes::Change>> {match self {$(Self::$mutation(a)=>$planner(cwd,a,policy)),+}}
        }
        impl Operation {
            pub fn decode(name:&str,args:Value)->Result<Self> {match name {
                $(stringify!($name)=>decode_value(name,args).map(Self::$name),)+
                $(stringify!($mutation)=>decode_value(name,args).map(Self::$mutation),)+
                _=>Err(Failure::invalid("Unknown operation")),
            }}
            pub fn decode_str(name:&str,args:&str)->Result<Self> {match name {
                $(stringify!($name)=>decode_json_str(name,args).map(Self::$name),)+
                $(stringify!($mutation)=>decode_json_str(name,args).map(Self::$mutation),)+
                _=>Err(Failure::invalid("Unknown operation")),
            }}
            pub fn kind(&self)->Kind {match self {$(Self::$name(_)=>Kind::$name,)+$(Self::$mutation(_)=>Kind::$mutation),+}}
            pub fn name(&self)->&'static str {self.kind().name()}
            pub fn scope(name:&str)->Option<&'static str> {match name {$(stringify!($name)=>Some($scope),)+$(stringify!($mutation)=>Some("write"),)+_=>None}}
            pub fn definitions()->Vec<rmcp::model::Tool> {vec![
                $(crate::catalog::typed_tool::<$args>(stringify!($name),$description,$read_only,!$read_only && matches!($scope,"exec"|"terminal")),)+
                $(crate::catalog::typed_tool::<$margs>(stringify!($mutation),$mdescription,false,false)),+
            ]}
            pub(crate) async fn dispatch(self,ctx:crate::engine::Context<'_>)->Result<Reply> {match self {
                $(Self::$name(a)=>ctx.$handler(a).await.map(Reply::$name),)+
                $(Self::$mutation(a)=>ctx.mutation(Mutation::$mutation(a)).await.map(Reply::$mutation)),+
            }}
        }
        impl Reply {
            pub fn execution_failed(&self)->bool {match self {
                $(Self::$name(r)=>{let _=r;false $(||$failure(r))?},)+
                $(Self::$mutation(r)=>r.failed()),+
            }}
        }
    }
}
operations! {
    direct {
        Read(ReadArgs)->crate::files::ReadEntry => read, "read", true, "Read one UTF-8 text file (supports path:start-end, #Symbol, metadata_only, raw without line numbers), image, or directory listing.";
        ReadMany(ReadManyArgs)->crate::files::ReadBatch => read_many, "read", true, "Batch-read up to 20 files/dirs/images (100 with metadata_only) within a shared 48 KiB budget; per-file errors appear at files[i].error.";
        Glob(GlobArgs)->crate::files::SearchResult => glob, "read", true, "Find sorted relative paths, respecting ignore files and workspace roots.";
        Grep(GrepArgs)->crate::files::SearchResult => grep, "read", true, "Search UTF-8 files by regex or literal with optional context lines, respecting ignore files and workspace roots.";
        Shell(ShellArgs)->crate::results::ShellReply => shell, "exec", false, "Run a fresh command (prefer `argv` over `command` when no shell syntax is needed) with separate stdout/stderr and head+tail preview.",error=crate::results::shell_failed;
        Tasks(TasksArgs)->crate::results::TasksReply => tasks, "tasks", true, "List recent durable tasks.";
        Cancel(TaskId)->crate::results::CancelReply => cancel, "tasks", false, "Cancel a running command (and its process tree) or queued task, and wait for its final state.";
        Poll(PollArgs)->crate::jobs::PollReport => poll, "tasks", true, "Read stdout/stderr from a task by byte offset or tail.";
        Input(InputArgs)->crate::results::InputReceipt => input, "exec", false, "Write pipe stdin to a command started with `keep_stdin` (not a PTY terminal).";
        Info(Empty)->crate::results::Info => info, "", true, "Report runtime info, detected shells, and effective permissions.";
        TerminalOpen(crate::terminal::OpenArgs)->crate::terminal::Record => terminal_open, "terminal", false, "Open a persistent PTY terminal and return `terminal_id` (cwd and env persist inside it; optional `operation_id` deduplicates retries).",error=crate::results::terminal_failed;
        TerminalRead(crate::terminal::ReadArgs)->crate::terminal::ReadReceipt => terminal_read, "terminal", true, "Read a PTY screen, scrollback, or raw stream (`wait_seconds` waits only while `since_screen` matches or cursor is at end).";
        TerminalInput(crate::terminal::InputArgs)->crate::terminal::InputReceipt => terminal_input, "terminal", false, "Send text, named keys, or ctrl/alt combos to a PTY (optional `input_id` deduplicates retries).",error=crate::results::terminal_input_failed;
        TerminalResize(crate::terminal::ResizeArgs)->crate::terminal::Record => terminal_resize, "terminal", false, "Resize a PTY and notify the running process.";
        TerminalClose(crate::terminal::Id)->crate::terminal::Record => terminal_close, "terminal", false, "Close a PTY and its process tree (read until closed to confirm exit).",error=crate::results::terminal_failed;
        Terminals(Empty)->crate::results::TerminalList => terminals, "terminal", true, "List active/recent terminal IDs and status.";
        Recover(RecoverArgs)->crate::results::RecoveryReply => recover, "write", false, "Inspect an ended file task's before-images, or restore them using current per-path versions (runs as a new guarded task).",error=crate::results::recovery_failed;
    }
    mutations {
        Write(WriteArgs) => crate::files::plan_write, "Create, replace, or append a UTF-8 file. Creates missing parent directories automatically; existing files require `expected_sha256`.",path=path;
        Edit(EditArgs) => crate::files::plan_edit, "Replace exact text or line ranges (single or batch `edits`) with optional `expected_sha256` and CRLF preservation.",path=path;
        ApplyPatch(PatchArgs) => crate::patch::plan, "Preview or apply a multi-file patch (`*** Begin Patch` / `*** Add|Update|Delete File: <rel> [@<8+hex>]` / `@@ [anchor]` / `*** End Patch`, or unified diff `--- a/<rel>` / `+++ b/<rel>`) with per-file version guards.";
        Delete(DeleteArgs) => crate::files::plan_delete, "Delete one regular UTF-8 file (up to 16 MiB; optional SHA-256 guard, backed up for Recover), or one empty subdirectory with `empty_dir: true` (never deletes non-empty dirs, symlinks, or workspace roots).",path=path;
        Rename(RenameArgs) => crate::files::plan_rename, "Rename or move one regular UTF-8 file (up to 16 MiB; creates missing parent dirs, refuses overwriting existing files; optional SHA-256 guard, backed up for Recover).",path=from;
    }
}

impl Mutation {
    pub fn targets(&self) -> Vec<&str> {
        match self {
            Self::Rename(a) => vec![a.from.as_str(), a.to.as_str()],
            other => other.target().into_iter().collect(),
        }
    }
}

impl Reply {
    pub fn images(&self) -> Vec<&crate::image::Image> {
        match self {
            Self::Read(crate::files::ReadEntry::Image(i)) => vec![i],
            Self::ReadMany(batch) => batch
                .files
                .iter()
                .filter_map(|e| match e {
                    crate::files::ReadEntry::Image(i) => Some(i),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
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
