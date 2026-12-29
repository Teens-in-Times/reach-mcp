//! One registry owns operation names, scopes, descriptions and argument types.
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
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
    /// Path to read (file, directory, or image). Files may append `:LINE`, `:START-END`, `:R1,R2,...`, `:-N`, or `#SymbolName`.
    pub path: String,
    /// Optional working directory for resolving relative `path`.
    pub cwd: Option<PathBuf>,
    /// 1-based starting line number (text files) or entry index (directories).
    pub offset: Option<Number<1, 4294967295>>,
    /// Maximum lines, outline symbols, or directory entries to return (1..=2000).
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
    /// Optional regex filter applied to symbol kinds/names/signatures when `outline: true` (e.g. `"fn run_"`).
    #[serde(default, rename = "match", alias = "symbol_match")]
    #[schemars(rename = "match")]
    pub symbol_match: Option<String>,
    /// Extract a specific named symbol (e.g. `Hand::open` or `shell`) with its exact line range.
    #[serde(default)]
    pub symbol: Option<String>,
    /// Maximum pixel dimension for auto-resized images (default 1568). Ignored when `original_image: true`.
    #[serde(default)]
    pub max_image_dim: Option<Number<256, 4096>>,
    /// When true, return original unmodified image bytes (up to 8 MiB) without resizing/transcoding.
    #[serde(default)]
    pub original_image: bool,
    /// Fast path: hash text files and return sha256/bytes/total_lines/encoding/line_endings without file text (does not seed implicit OCC cache).
    #[serde(default)]
    pub metadata_only: bool,
    /// When true, omit the `1: ` line-number prefix from returned `text`.
    #[serde(default)]
    pub raw: bool,
    /// Explicit chunked base64 read mode for any file (`byte_offset`, `max_bytes`; legacy alias `encoding: "base64"`).
    #[serde(default)]
    pub binary: bool,
    /// Starting byte offset for chunked base64 reads (default 0).
    #[serde(default)]
    pub byte_offset: Option<u64>,
    /// Maximum bytes to read in chunked base64 mode (default 262144, max 2097152).
    #[serde(default)]
    pub max_bytes: Option<Number<1, 2097152>>,
    /// When true, emit a non-image binary/small video file (<= 8 MiB) via native MCP EmbeddedResource blob.
    #[serde(default)]
    pub emit_blob: bool,
    /// When true, attach a short-lived streaming download ticket (`/transfer/<ticket>`) for media/binary files.
    #[serde(default)]
    pub download_ticket: bool,
});

args!(WriteArgs {
    /// Target file path (missing parent directories are created automatically).
    pub path: String,
    /// UTF-8 text content to write (up to 16 MiB, no NUL bytes; non-UTF-8/binary targets fail closed — use `edit` to preserve existing BOM/encoding).
    pub content: String,
    /// When true, append `content` to an existing file (or create if absent) instead of replacing.
    #[serde(default)]
    pub append: bool,
    /// Optional explicit SHA-256 guard (8+ hex prefix or full 64-char). Overwriting an existing file requires either this or a prior read in this session.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// Dry-run mode: validate and return unified diff without modifying disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory for resolving relative `path`.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
    pub operation_id: Option<Uuid>,
});

args!(DeleteArgs {
    /// Path to an existing file (UTF-8 or binary, up to 16 MiB) to delete, or an empty directory when `empty_dir: true`.
    pub path: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for regular files.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// When true, delete a single empty subdirectory inside a workspace root.
    #[serde(default)]
    pub empty_dir: bool,
    /// When true, succeed with `not_found: true` (0 changes) instead of returning NotFound if the target does not exist.
    #[serde(default)]
    pub if_exists: bool,
    /// Dry-run mode: validate deletion without modifying disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory for resolving relative `path`.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
    pub operation_id: Option<Uuid>,
});

args!(RenameArgs {
    /// Existing source text file path (UTF-8 or lossless non-UTF-8, up to 16 MiB).
    pub from: String,
    /// Destination file path (must not already exist; missing parent directories are created automatically).
    pub to: String,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for `from`.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// Dry-run mode: validate rename without modifying disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory for resolving relative `from` and `to`.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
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
    /// Replacement text.
    pub new_string: String,
    /// When true, replace all non-overlapping occurrences of `old_string`.
    #[serde(default)]
    pub replace_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileEditSpec {
    /// Target file path within the multi-file edit transaction.
    pub path: String,
    /// Single replacement source text (omit when using `edits`, `start_line`, or `symbol`).
    #[serde(default)]
    pub old_string: Option<String>,
    /// 1-based inclusive start line to replace.
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    /// 1-based inclusive end line to replace (defaults to `start_line`).
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    /// Replace a named symbol's line range.
    #[serde(default)]
    pub symbol: Option<String>,
    /// Single replacement text (omit when using `edits`).
    #[serde(default)]
    pub new_string: Option<String>,
    /// Multiple ordered replacements applied to this file (1..=50).
    #[serde(default)]
    pub edits: Option<Sequence<EditOp, 1, 50>>,
    /// Optional SHA-256 guard (8+ hex prefix or full 64-char) for this file.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// When true, replace all non-overlapping occurrences of `old_string`.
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
    /// Resume a 5-minute TTL staged multi-hunk edit draft by ID (`ed_...`).
    #[serde(default)]
    pub draft_id: Option<String>,
    /// Patch only failed hunk indices for `draft_id`: object map `{ "<idx>": EditOp }` or array `[{ index, ...EditOp }]`.
    #[serde(default)]
    pub patch: Option<serde_json::Value>,
    /// Optional explicit SHA-256 guard (8+ hex prefix or full 64-char) when the file was not previously read/grepped in this session.
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// When true, replace all non-overlapping occurrences of `old_string`.
    #[serde(default)]
    pub replace_all: bool,
    /// Dry-run mode: validate edits and return unified diff without modifying disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory for resolving relative paths.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
    pub operation_id: Option<Uuid>,
});

args!(GlobArgs {
    /// Glob pattern matched against workspace-relative paths (e.g. `"src/**/*.rs"`, `"*.{ts,tsx}"`).
    pub pattern: String,
    /// Optional subdirectory or path scope (aliases: `dir`, `directory`, `root`); returned `m.path` stays relative to `cwd`.
    pub path: Option<String>,
    /// Optional working directory base for resolving `path` and formatting returned `m.path`.
    pub cwd: Option<PathBuf>,
    /// When true, include `.gitignore`-ignored and hidden files.
    #[serde(default)]
    pub include_ignored: bool,
    /// Maximum matched files to return (default 200, max 2000).
    pub limit: Option<Number<1, 2000>>,
});

args!(GrepArgs {
    /// Regular expression (or literal substring when `fixed_strings: true`) to search for.
    pub pattern: String,
    /// Optional file or subdirectory scope (aliases: `dir`, `directory`, `root`); returned `m.path` stays relative to `cwd`.
    pub path: Option<String>,
    /// Optional filename/path glob filter (e.g. `"*.rs"`, `"src/**/*.ts"`; or pass alias `type: "rust"|"ts"|"py"|...`).
    pub glob: Option<String>,
    /// Optional working directory base for resolving `path` and formatting returned `m.path`.
    pub cwd: Option<PathBuf>,
    /// Treat `pattern` as a literal substring instead of a regular expression (alias: `literal`).
    #[serde(default)]
    pub fixed_strings: bool,
    /// Case-insensitive matching (alias: `ignore_case`).
    #[serde(default)]
    pub case_insensitive: bool,
    /// Return only unique matching file paths without line text or snippets.
    #[serde(default)]
    pub files_only: bool,
    /// When true, search `.gitignore`-ignored and hidden files as well.
    #[serde(default)]
    pub include_ignored: bool,
    /// Annotate each match with its enclosing symbol when supported by the outline extractor.
    #[serde(default)]
    pub include_symbols: bool,
    /// Number of context lines before and after each match (like `rg -C`, 0..=25; seeds implicit OCC cache).
    pub context: Option<Number<0, 25>>,
    /// Optional AST node kind filter (`"def"`, `"call"`, `"import"`, `"comment"`, `"string"`).
    #[serde(default)]
    pub kind: Option<Sequence<String, 1, 6>>,
    /// Maximum matches returned from any single file (1..=500).
    pub max_per_file: Option<Number<1, 500>>,
    /// Maximum total matches to return across all files (default 100, max 1000).
    pub limit: Option<Number<1, 1000>>,
});

args!(ShellArgs {
    /// Shell command string (interpreted by pwsh/powershell/cmd/bash). Provide either `command` or `argv`.
    #[serde(default)]
    pub command: Option<String>,
    /// Direct executable argv (e.g. `["git","status"]`). Skips shell startup and avoids shell quoting.
    #[serde(default)]
    pub argv: Option<Sequence<String, 1, 128>>,
    /// Optional working directory for the child process.
    pub cwd: Option<PathBuf>,
    /// Extra environment variables merged into the sanitized child environment.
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
    /// Opt-in deterministic output compactor (`"auto"`). Spills lossless full output to `_out_N` when compacted.
    #[serde(default)]
    pub compact: Option<String>,
});

args!(PatchArgs {
    /// Multi-file patch: `*** Begin Patch` ... `*** End Patch` OR standard Unified Diff (`--- a/<rel>`, `+++ b/<rel>`, `@@ ... @@`).
    pub patch: String,
    /// Required SHA-256 (8+ hex prefix or full 64-char) for every existing source file unless given inline via `@<hash>` or cached.
    #[serde(default)]
    pub expected_sha256: BTreeMap<String, String>,
    /// Dry-run mode: validate patch and return diffs without modifying disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory for resolving relative patch file paths.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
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
    /// Specific journaled file commit ID (UUID or 6+ hex prefix) to inspect or restore.
    #[serde(default)]
    pub id: Option<String>,
    /// When false (default), inspect before-images; when true, restore files (guarded against unexpected external drift).
    #[serde(default)]
    pub restore: bool,
    /// Dry-run mode: validate restore without writing restored files to disk.
    #[serde(default)]
    pub preview: bool,
    /// Optional working directory scope.
    pub cwd: Option<PathBuf>,
    /// Optional caller-generated idempotency UUID.
    pub operation_id: Option<Uuid>,
});

args!(TransferArgs {
    /// Action: `"download_ticket"` | `"revoke"` (alias `"revoke_ticket"`) | `"upload_hint"`.
    pub action: String,
    /// Target file path (required for `download_ticket` and `upload_hint`).
    #[serde(default)]
    pub path: Option<String>,
    /// Ticket ID to revoke (required for `revoke` / `revoke_ticket`).
    #[serde(default)]
    pub ticket: Option<String>,
    /// Ticket lifetime in seconds for `download_ticket` (default 300, max 900).
    #[serde(default)]
    pub ttl_s: Option<Number<10, 900>>,
    /// Optional working directory for resolving relative `path`.
    pub cwd: Option<PathBuf>,
});

args!(GitArgs {
    /// Read-only git operation: `"status"` | `"diff"` | `"log"` | `"blame"`.
    pub op: String,
    /// Optional workspace-relative or absolute path filter (required for `blame`).
    #[serde(default)]
    pub path: Option<String>,
    /// For `diff`: show staged index changes (`--staged`).
    #[serde(default)]
    pub staged: bool,
    /// For `diff`: unified context lines (default 3, max 20).
    #[serde(default)]
    pub unified: Option<Number<0, 20>>,
    /// For `log`: max commits to return (default 20, max 100).
    #[serde(default)]
    pub limit: Option<Number<1, 100>>,
    /// For `blame`: 1-based inclusive start line.
    #[serde(default)]
    pub start_line: Option<Number<1, 4294967295>>,
    /// For `blame`: 1-based inclusive end line.
    #[serde(default)]
    pub end_line: Option<Number<1, 4294967295>>,
    /// Optional working directory inside the target git repository.
    pub cwd: Option<PathBuf>,
});
