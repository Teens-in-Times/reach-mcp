//! Fast structural / AST outline and symbol extraction for `Read(outline: true)` and
//! `Read(symbol: "...")` / `path#Symbol`. Uses `tree-sitter` for Rust, Python, TypeScript,
//! TSX, JavaScript, and JSX (when the `ast` feature is enabled), plus zero-dependency
//! heading/section outlines for Markdown and TOML.
use crate::{
    error::{Code, Failure, Result},
    types::OutlineSymbol,
};
#[cfg(feature = "ast")]
use std::cell::RefCell;
use std::path::Path;

const MAX_EXTRACTED_SYMBOLS: usize = 4096;
#[cfg(feature = "ast")]
const MAX_AST_DEPTH: usize = 64;
#[cfg(feature = "ast")]
const PARSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);

#[cfg(feature = "ast")]
thread_local! {
    static TS_PARSER: RefCell<tree_sitter::Parser> = RefCell::new(tree_sitter::Parser::new());
}

#[derive(Clone)]
pub struct ParsedOutline {
    pub language: &'static str,
    pub symbols: Vec<OutlineSymbol>,
    /// Qualified names parallel to `symbols` (e.g. `Hand::open`, `MyClass.render`).
    pub qualified: Vec<String>,
    pub truncated: bool,
}

impl ParsedOutline {
    pub fn mem_bytes(&self) -> usize {
        let sym_bytes: usize = self
            .symbols
            .iter()
            .map(|s| {
                std::mem::size_of::<OutlineSymbol>()
                    + s.kind.len()
                    + s.name.len()
                    + s.signature.len()
            })
            .sum();
        let qual_bytes: usize = self
            .qualified
            .iter()
            .map(|q| std::mem::size_of::<String>() + q.len())
            .sum();
        std::mem::size_of::<Self>() + sym_bytes + qual_bytes
    }
}

pub fn extract(path: &Path, source: &str) -> Result<ParsedOutline> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => return Ok(outline_markdown(source)),
        "toml" => return Ok(outline_toml(source)),
        _ => {}
    }
    #[cfg(feature = "ast")]
    {
        let ts_spec: Option<(&'static str, tree_sitter::Language, Lang)> = match ext.as_str() {
            "rs" => Some(("rust", tree_sitter_rust::LANGUAGE.into(), Lang::Rust)),
            "py" | "pyi" => Some(("python", tree_sitter_python::LANGUAGE.into(), Lang::Python)),
            "ts" | "mts" | "cts" => Some((
                "typescript",
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                Lang::TsJs,
            )),
            "tsx" => Some((
                "tsx",
                tree_sitter_typescript::LANGUAGE_TSX.into(),
                Lang::TsJs,
            )),
            "js" | "mjs" | "cjs" | "jsx" => Some((
                "javascript",
                tree_sitter_javascript::LANGUAGE.into(),
                Lang::TsJs,
            )),
            _ => None,
        };
        if let Some((name, ts_lang, lang)) = ts_spec {
            return outline_ts(name, ts_lang, source, lang);
        }
    }
    #[cfg(feature = "ast")]
    const SUPPORTED_EXTS: &str = "rs, py, ts, tsx, js, jsx, md, toml";
    #[cfg(not(feature = "ast"))]
    const SUPPORTED_EXTS: &str = "md, toml";
    Err(Failure::invalid(format!(
        "Outline/symbol extraction is not supported for `.{ext}` files (supported: {SUPPORTED_EXTS})"
    )))
}

/// Resolve a symbol query (e.g. `open`, `Hand::open`, `MyClass.run`) to a 1-based inclusive
/// `(start_line, end_line)` range, automatically including contiguous leading doc comments.
#[allow(dead_code)]
pub fn resolve_symbol(path: &Path, source: &str, query: &str) -> Result<(usize, usize)> {
    let q = query.trim();
    if q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    let parsed = extract(path, source)?;
    resolve_symbol_in(path, source, &parsed, q)
}

/// Return the qualified name of the innermost symbol covering 1-based `line`,
/// preferring the smallest line span and breaking ties by greatest nesting `depth`.
pub fn enclosing_symbol_at_line(parsed: &ParsedOutline, line: usize) -> Option<String> {
    if line == 0 {
        return None;
    }
    parsed
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, sym)| sym.start_line <= line && line <= sym.end_line)
        .min_by_key(|(_, sym)| (sym.end_line - sym.start_line, std::cmp::Reverse(sym.depth)))
        .and_then(|(i, _)| parsed.qualified.get(i).cloned())
}

pub fn resolve_symbol_in(
    path: &Path,
    source: &str,
    parsed: &ParsedOutline,
    query: &str,
) -> Result<(usize, usize)> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let raw_q = query.trim();
    if raw_q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    // Optional kind filter syntax: e.g. `struct:Hand`, `impl:Hand`, `fn:open`.
    // Never confuse Rust `::` qualified paths with a single-colon kind prefix.
    let (kind_filter, q) = match raw_q.split_once(':') {
        Some((k, rest))
            if !k.is_empty()
                && !rest.starts_with(':')
                && !rest.trim().is_empty()
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            (Some(k.to_ascii_lowercase()), rest.trim())
        }
        _ => (None, raw_q),
    };
    let q_norm = q.replace('.', "::");
    let q_lower = q_norm.to_ascii_lowercase();

    let kind_ok = |i: usize| -> bool {
        kind_filter
            .as_deref()
            .is_none_or(|k| parsed.symbols[i].kind.eq_ignore_ascii_case(k))
    };
    let match_indices = |pred: &dyn Fn(usize) -> bool| -> Vec<usize> {
        (0..parsed.symbols.len())
            .filter(|&i| kind_ok(i) && pred(i))
            .collect()
    };

    // Priority: exact qualified -> exact bare -> case-insensitive exact -> case-insensitive substring.
    // When no explicit kind filter is given and both a definition and `impl` block(s) match,
    // prefer the non-`impl` definition so `#Hand` resolves `struct Hand` cleanly instead of
    // colliding with `impl Hand`.
    let prefer_def = |list: Vec<usize>| -> Vec<usize> {
        if kind_filter.is_some() || list.len() <= 1 {
            return list;
        }
        let defs: Vec<usize> = list
            .iter()
            .copied()
            .filter(|&i| parsed.symbols[i].kind != "impl")
            .collect();
        if defs.len() == 1 { defs } else { list }
    };
    let tiers: [&dyn Fn(usize) -> bool; 4] = [
        &|i| parsed.qualified[i].replace('.', "::") == q_norm,
        &|i| parsed.symbols[i].name == q,
        &|i| {
            parsed.qualified[i].replace('.', "::").to_ascii_lowercase() == q_lower
                || parsed.symbols[i].name.to_ascii_lowercase() == q_lower
        },
        &|i| {
            parsed.qualified[i]
                .replace('.', "::")
                .to_ascii_lowercase()
                .contains(&q_lower)
        },
    ];
    let candidates = prefer_def(
        tiers
            .into_iter()
            .map(match_indices)
            .find(|m| !m.is_empty())
            .unwrap_or_default(),
    );

    match candidates.as_slice() {
        [] => Err(Failure::new(
            Code::NotFound,
            format!(
                "Symbol `{q}` not found in {} ({} symbols indexed)",
                crate::util::clean_path(path).display(),
                parsed.symbols.len()
            ),
            "Use Read with `outline: true` to list available symbols and line ranges.",
        )),
        [idx] => {
            let sym = &parsed.symbols[*idx];
            let start = expand_leading_docs(source, sym.start_line, parsed.language);
            Ok((start, sym.end_line))
        }
        many => {
            let listed: Vec<String> = many
                .iter()
                .take(10)
                .map(|&i| {
                    let s = &parsed.symbols[i];
                    format!("{} (L{}-{})", parsed.qualified[i], s.start_line, s.end_line)
                })
                .collect();
            Err(Failure::new(
                Code::AmbiguousMatch,
                format!("Multiple symbols matched `{q}`: {}", listed.join(", ")),
                "Pass a qualified symbol name (e.g. `Type::method`) or explicit `:start-end` range.",
            ))
        }
    }
}

fn expand_leading_docs(source: &str, start_line: usize, language: &str) -> usize {
    if start_line <= 1 || language == "markdown" {
        return start_line;
    }
    let bytes = source.as_bytes();
    let Some(mut pos) = memchr::memchr_iter(b'\n', bytes).nth(start_line - 2) else {
        return start_line;
    };
    let mut cur = start_line;
    let mut in_block_comment = false;
    let mut block_entry_cur = start_line;
    while cur > 1 {
        let line_start = memchr::memrchr(b'\n', &bytes[..pos]).map_or(0, |nl| nl + 1);
        let raw = &source[line_start..pos];
        let prev = raw.strip_suffix('\n').unwrap_or(raw).trim();
        let is_doc = match language {
            "rust" => {
                if in_block_comment {
                    if prev.contains("/*") {
                        if !prev.starts_with("/*") {
                            cur = block_entry_cur;
                            in_block_comment = false;
                            break;
                        }
                        in_block_comment = false;
                    }
                    true
                } else if prev.ends_with("*/") {
                    if prev.starts_with("/*") {
                        prev.find("*/") == Some(prev.len() - 2)
                    } else if !prev.contains("/*") {
                        in_block_comment = true;
                        block_entry_cur = cur;
                        true
                    } else {
                        false
                    }
                } else {
                    prev.starts_with("///")
                        || prev.starts_with("//!")
                        || prev.starts_with("//")
                        || prev.starts_with("#[")
                }
            }
            "python" => prev.starts_with('#') || prev.starts_with('@'),
            "typescript" | "tsx" | "javascript" => {
                if in_block_comment {
                    if prev.contains("/*") {
                        if !prev.starts_with("/*") {
                            cur = block_entry_cur;
                            in_block_comment = false;
                            break;
                        }
                        in_block_comment = false;
                    }
                    true
                } else if prev.ends_with("*/") {
                    if prev.starts_with("/*") {
                        prev.find("*/") == Some(prev.len() - 2)
                    } else if !prev.contains("/*") {
                        in_block_comment = true;
                        block_entry_cur = cur;
                        true
                    } else {
                        false
                    }
                } else {
                    prev.starts_with("///") || prev.starts_with("//") || prev.starts_with('@')
                }
            }
            "toml" => prev.starts_with('#'),
            _ => false,
        };
        if is_doc {
            cur -= 1;
            if line_start == 0 {
                break;
            }
            pos = line_start - 1;
        } else {
            break;
        }
    }
    if in_block_comment {
        cur = block_entry_cur;
    }
    cur
}

#[cfg(feature = "ast")]
fn clean_sig(raw: &str) -> String {
    let first_line = raw
        .lines()
        .take(3)
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");
    let cut = first_line
        .find('{')
        .map(|i| &first_line[..i])
        .unwrap_or(&first_line)
        .trim_end_matches(':')
        .trim();
    let (mut out, truncated) = crate::util::truncate_chars(cut, 140);
    if truncated {
        out.push_str("...");
    }
    out
}

fn outline_markdown(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, usize, String)> = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let bytes = trimmed.as_bytes();
        if let Some(&fc) = bytes.first()
            && (fc == b'`' || fc == b'~')
        {
            let flen = bytes.iter().take_while(|&&b| b == fc).count();
            if flen >= 3 {
                if let Some((open_ch, open_len)) = fence {
                    if fc == open_ch && flen >= open_len && trimmed[flen..].trim().is_empty() {
                        fence = None;
                    }
                    continue;
                } else if fc != b'`' || !trimmed[flen..].contains('`') {
                    fence = Some((fc, flen));
                    continue;
                }
            }
        }
        if fence.is_some() {
            continue;
        }
        let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
        if (1..=6).contains(&hashes) && bytes.get(hashes) == Some(&b' ') {
            let title = trimmed[hashes..].trim().to_owned();
            if !title.is_empty() {
                if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                    truncated = true;
                    break;
                }
                raw.push((idx + 1, hashes, title));
            }
        }
    }
    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, level, ref title) = raw[i];
        let end = raw[i + 1..]
            .iter()
            .find(|(_, l, _)| *l <= level)
            .map(|(next_start, _, _)| next_start.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: format!("h{level}"),
            name: title.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("{} {}", "#".repeat(level), title),
            depth: level.saturating_sub(1),
        });
        qualified.push(title.clone());
    }
    ParsedOutline {
        language: "markdown",
        symbols,
        qualified,
        truncated,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn update_toml_state(line: &str, in_multiline: &mut Option<u8>, bracket_depth: &mut usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        if let Some(delim) = *in_multiline {
            if delim == b'"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len()
                && bytes[i] == delim
                && bytes[i + 1] == delim
                && bytes[i + 2] == delim
            {
                *in_multiline = None;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            *in_multiline = Some(b);
            i += 3;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => *bracket_depth = bracket_depth.saturating_add(1),
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
}

fn outline_toml(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, String)> = Vec::new();
    let mut in_multiline: Option<u8> = None;
    let mut bracket_depth = 0usize;
    let mut truncated = false;
    for (idx, line) in lines.iter().enumerate() {
        if in_multiline.is_none() && bracket_depth == 0 {
            let t = strip_toml_comment(line).trim();
            if t.starts_with('[') && t.ends_with(']') {
                let name = t.trim_matches(['[', ']']).trim().to_owned();
                if !name.is_empty() {
                    if raw.len() >= MAX_EXTRACTED_SYMBOLS {
                        truncated = true;
                        break;
                    }
                    raw.push((idx + 1, name));
                }
                continue;
            }
        }
        update_toml_state(line, &mut in_multiline, &mut bracket_depth);
    }
    let mut symbols = Vec::with_capacity(raw.len());
    let mut qualified = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (start, ref name) = raw[i];
        let end = raw
            .get(i + 1)
            .map(|(ns, _)| ns.saturating_sub(1))
            .unwrap_or(total);
        symbols.push(OutlineSymbol {
            kind: "section".into(),
            name: name.clone(),
            start_line: start,
            end_line: end.max(start),
            signature: format!("[{name}]"),
            depth: usize::from(name.contains('.')),
        });
        qualified.push(name.clone());
    }
    ParsedOutline {
        language: "toml",
        symbols,
        qualified,
        truncated,
    }
}

#[cfg(feature = "ast")]
#[derive(Clone, Copy)]
enum Lang {
    Rust,
    Python,
    TsJs,
}

#[cfg(feature = "ast")]
impl Lang {
    fn sep(self) -> &'static str {
        match self {
            Self::Rust => "::",
            Self::Python | Self::TsJs => ".",
        }
    }
}

#[cfg(feature = "ast")]
struct WalkCtx<'a> {
    src: &'a [u8],
    lang: Lang,
    symbols: Vec<OutlineSymbol>,
    qualified: Vec<String>,
    truncated: bool,
}

#[cfg(feature = "ast")]
impl<'a> WalkCtx<'a> {
    fn new(src: &'a [u8], lang: Lang) -> Self {
        Self {
            src,
            lang,
            symbols: Vec::new(),
            qualified: Vec::new(),
            truncated: false,
        }
    }

    fn text(&self, node: tree_sitter::Node<'_>) -> &'a str {
        node_text(node, self.src)
    }

    fn child_name(&self, node: tree_sitter::Node<'_>) -> String {
        child_name(node, self.src)
    }

    fn push_symbol(
        &mut self,
        parent: Option<&str>,
        depth: usize,
        kind: &str,
        name: String,
        (start_line, end_line): (usize, usize),
        signature: String,
    ) -> bool {
        if self.symbols.len() >= MAX_EXTRACTED_SYMBOLS {
            self.truncated = true;
            return false;
        }
        let sep = self.lang.sep();
        let qname = match parent {
            Some(p) if !p.is_empty() && !name.is_empty() => format!("{p}{sep}{name}"),
            _ => name.clone(),
        };
        self.symbols.push(OutlineSymbol {
            kind: kind.to_owned(),
            name,
            start_line,
            end_line,
            signature,
            depth,
        });
        self.qualified.push(qname);
        true
    }
}

#[cfg(feature = "ast")]
fn outline_ts(
    language_name: &'static str,
    ts_lang: tree_sitter::Language,
    source: &str,
    lang: Lang,
) -> Result<ParsedOutline> {
    let tree = TS_PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        parser.set_language(&ts_lang).map_err(|e| {
            Failure::new(
                Code::Internal,
                format!("AST parser init failed: {e}"),
                "Read the file directly instead.",
            )
        })?;
        let deadline = std::time::Instant::now() + PARSE_TIMEOUT;
        let mut timed_out = false;
        let src_bytes = source.as_bytes();
        let mut input = |byte_offset: usize, _position: tree_sitter::Point| -> &[u8] {
            src_bytes.get(byte_offset..).unwrap_or(&[])
        };
        let parsed = {
            let mut progress = |_state: &tree_sitter::ParseState| -> bool {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    true
                } else {
                    false
                }
            };
            let opts = tree_sitter::ParseOptions::new().progress_callback(&mut progress);
            parser.parse_with_options(&mut input, None, Some(opts))
        };
        match parsed {
            Some(tree) => Ok(tree),
            None => {
                parser.reset();
                Err(Failure::new(
                    Code::Internal,
                    if timed_out {
                        "AST parse timed out"
                    } else {
                        "AST parse failed"
                    },
                    "Read the file directly instead.",
                ))
            }
        }
    })?;
    let mut ctx = WalkCtx::new(source.as_bytes(), lang);
    walk_node(tree.root_node(), None, 0, &mut ctx);
    Ok(ParsedOutline {
        language: language_name,
        symbols: ctx.symbols,
        qualified: ctx.qualified,
        truncated: ctx.truncated,
    })
}

#[cfg(feature = "ast")]
fn node_text<'a>(node: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

#[cfg(feature = "ast")]
fn child_name(node: tree_sitter::Node<'_>, src: &[u8]) -> String {
    if let Some(n) = node.child_by_field_name("name") {
        return node_text(n, src).trim().to_owned();
    }
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if matches!(
            ch.kind(),
            "identifier" | "type_identifier" | "property_identifier"
        ) {
            return node_text(ch, src).trim().to_owned();
        }
    }
    String::new()
}

#[cfg(feature = "ast")]
fn field_unqualified_type(node: tree_sitter::Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| {
            let text = node_text(n, src).trim();
            text.split('<').next().unwrap_or(text).trim().to_owned()
        })
        .filter(|t| !t.is_empty())
}

#[cfg(feature = "ast")]
fn walk_node(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
) {
    if depth >= MAX_AST_DEPTH {
        ctx.truncated = true;
        return;
    }
    if ctx.symbols.len() >= MAX_EXTRACTED_SYMBOLS {
        ctx.truncated = true;
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if ctx.symbols.len() >= MAX_EXTRACTED_SYMBOLS {
            ctx.truncated = true;
            break;
        }
        match ctx.lang {
            Lang::Rust => visit_rust(child, parent, depth, ctx),
            Lang::Python => visit_python(child, parent, depth, ctx),
            Lang::TsJs => visit_tsjs(child, parent, depth, ctx, None),
        }
    }
}

#[cfg(feature = "ast")]
fn visit_rust_impl(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    lines: (usize, usize),
    ctx: &mut WalkCtx<'_>,
) {
    let short_target = field_unqualified_type(node, "type", ctx.src).unwrap_or_default();
    let trait_name = field_unqualified_type(node, "trait", ctx.src);
    let impl_label = match trait_name {
        Some(tr) if !short_target.is_empty() => format!("impl {tr} for {short_target}"),
        _ if !short_target.is_empty() => format!("impl {short_target}"),
        _ => "impl".to_owned(),
    };
    let sig = clean_sig(ctx.text(node));
    let next_parent = match parent {
        Some(p) if !p.is_empty() && !short_target.is_empty() => {
            format!("{p}::{short_target}")
        }
        _ => short_target.clone(),
    };
    if !ctx.push_symbol(parent, depth, "impl", impl_label, lines, sig) {
        return;
    }
    if let Some(body) = node.child_by_field_name("body") {
        walk_node(body, Some(&next_parent), depth + 1, ctx);
    }
}

#[cfg(feature = "ast")]
fn visit_rust(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
) {
    if depth >= MAX_AST_DEPTH {
        ctx.truncated = true;
        return;
    }
    let lines = (node.start_position().row + 1, node.end_position().row + 1);
    match node.kind() {
        "struct_item" | "enum_item" | "union_item" | "type_item" | "const_item" | "static_item"
        | "macro_definition" => {
            let kind = node
                .kind()
                .trim_end_matches("_item")
                .trim_end_matches("_definition");
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            ctx.push_symbol(parent, depth, kind, name, lines, sig);
        }
        "function_item" | "function_signature_item" => {
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            ctx.push_symbol(parent, depth, "fn", name, lines, sig);
        }
        "trait_item" | "mod_item" => {
            let kind = node.kind().trim_end_matches("_item");
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}::{name}"),
                _ => name.clone(),
            };
            if !ctx.push_symbol(parent, depth, kind, name, lines, sig) {
                return;
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(body, Some(&next_parent), depth + 1, ctx);
            }
        }
        "impl_item" => visit_rust_impl(node, parent, depth, lines, ctx),
        _ => {}
    }
}

#[cfg(feature = "ast")]
fn visit_python(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
) {
    if depth >= MAX_AST_DEPTH {
        ctx.truncated = true;
        return;
    }
    let outer_start = node.start_position().row + 1;
    let target = if node.kind() == "decorated_definition" {
        match node.child_by_field_name("definition") {
            Some(def) => def,
            None => return,
        }
    } else {
        node
    };
    let lines = (outer_start, target.end_position().row + 1);
    match target.kind() {
        "class_definition" => {
            let name = ctx.child_name(target);
            let sig = clean_sig(ctx.text(target));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}.{name}"),
                _ => name.clone(),
            };
            if !ctx.push_symbol(parent, depth, "class", name, lines, sig) {
                return;
            }
            if let Some(body) = target.child_by_field_name("body") {
                walk_node(body, Some(&next_parent), depth + 1, ctx);
            }
        }
        "function_definition" => {
            let name = ctx.child_name(target);
            let sig = clean_sig(ctx.text(target));
            let kind = if parent.is_some() { "method" } else { "def" };
            ctx.push_symbol(parent, depth, kind, name, lines, sig);
        }
        _ => {}
    }
}

#[cfg(feature = "ast")]
fn visit_tsjs_var_decl(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    lines: (usize, usize),
    ctx: &mut WalkCtx<'_>,
) {
    let mut cursor = node.walk();
    for decl in node.named_children(&mut cursor) {
        if decl.kind() != "variable_declarator" {
            continue;
        }
        let Some(val) = decl.child_by_field_name("value") else {
            continue;
        };
        if !matches!(
            val.kind(),
            "arrow_function" | "function_expression" | "function"
        ) {
            continue;
        }
        let name = ctx.child_name(decl);
        if name.is_empty() {
            continue;
        }
        let sig = clean_sig(ctx.text(node));
        if !ctx.push_symbol(parent, depth, "fn", name, lines, sig) {
            break;
        }
    }
}

#[cfg(feature = "ast")]
fn visit_tsjs(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
    override_start: Option<usize>,
) {
    if depth >= MAX_AST_DEPTH {
        ctx.truncated = true;
        return;
    }
    let start = override_start.unwrap_or_else(|| node.start_position().row + 1);
    let lines = (start, node.end_position().row + 1);
    match node.kind() {
        "export_statement" => {
            if let Some(decl) = node.child_by_field_name("declaration")
                && decl.kind() != "export_statement"
            {
                visit_tsjs(decl, parent, depth, ctx, Some(start));
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}.{name}"),
                _ => name.clone(),
            };
            if !ctx.push_symbol(parent, depth, "class", name, lines, sig) {
                return;
            }
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(body, Some(&next_parent), depth + 1, ctx);
            }
        }
        "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
            let kind = node
                .kind()
                .trim_end_matches("_declaration")
                .trim_end_matches("_alias");
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            ctx.push_symbol(parent, depth, kind, name, lines, sig);
        }
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            let name = ctx.child_name(node);
            let sig = clean_sig(ctx.text(node));
            let kind = if node.kind() == "method_definition" {
                "method"
            } else {
                "function"
            };
            ctx.push_symbol(parent, depth, kind, name, lines, sig);
        }
        "lexical_declaration" | "variable_declaration" => {
            visit_tsjs_var_decl(node, parent, depth, lines, ctx);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_markdown_and_toml_outlines() {
        let md = "# Title\nintro\n## Section A\nbody a\n```md\n# Not A Heading\n```\n## Section B\nbody b\n";
        let out = extract(Path::new("README.md"), md).unwrap();
        assert_eq!(out.language, "markdown");
        assert!(!out.truncated);
        assert_eq!(out.symbols.len(), 3);
        assert_eq!(out.symbols[1].name, "Section A");
        assert_eq!(out.symbols[1].start_line, 3);
        assert_eq!(out.symbols[1].end_line, 7);

        let toml = "[package]\nname = \"reach\"\n\n[dependencies]\nserde = \"1\"\n";
        let tout = extract(Path::new("Cargo.toml"), toml).unwrap();
        assert_eq!(tout.language, "toml");
        assert!(!tout.truncated);
        assert_eq!(tout.symbols.len(), 2);
        assert_eq!(tout.symbols[0].name, "package");
        assert_eq!(tout.symbols[0].end_line, 3);
    }

    #[test]
    fn markdown_caps_symbols_tracks_fences_strips_bom_and_skips_doc_expansion() {
        let mut huge = String::with_capacity(20_000 * 4);
        for _ in 0..20_000 {
            huge.push_str("# h\n");
        }
        let capped = extract(Path::new("big.md"), &huge).unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.symbols.len(), MAX_EXTRACTED_SYMBOLS);

        let fenced = "\u{feff}# First\n## Second\n````md\n```\n# Inside Fence\n````\n### Third\n";
        let out = extract(Path::new("doc.md"), fenced).unwrap();
        let names: Vec<&str> = out.symbols.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["First", "Second", "Third"]);
        let (s, _) = resolve_symbol(Path::new("doc.md"), fenced, "Second").unwrap();
        assert_eq!(s, 2, "markdown must not expand into previous # heading");
    }

    #[test]
    fn toml_strips_trailing_comments_and_ignores_multiline_arrays() {
        let toml = "\u{feff}[package] # comment\nitems = [\n  [1, 2],\n  \"[not_a_section]\",\n]\n[[bin]] # binary target\nname = \"reach\"\n";
        let out = extract(Path::new("Cargo.toml"), toml).unwrap();
        let names: Vec<&str> = out.symbols.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["package", "bin"]);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn deeply_nested_rust_mods_do_not_crash() {
        let mut src = String::with_capacity(5000 * 8 + 5000);
        for _ in 0..5000 {
            src.push_str("mod a { ");
        }
        for _ in 0..5000 {
            src.push('}');
        }
        if let Ok(out) = extract(Path::new("deep.rs"), &src) {
            assert!(out.truncated);
            assert!(out.symbols.len() <= MAX_EXTRACTED_SYMBOLS);
        }
    }

    #[cfg(feature = "ast")]
    #[test]
    fn extracts_rust_python_and_ts_ast_outlines_and_resolves_symbols() {
        let rs = "\
/// Doc for Engine
pub struct Engine {
    x: i32,
}
impl Engine {
    /// Starts the engine
    pub fn start(&self) -> i32 {
        self.x
    }
}
";
        let out = extract(Path::new("engine.rs"), rs).unwrap();
        assert_eq!(out.language, "rust");
        assert!(out.qualified.contains(&"Engine".to_owned()));
        assert!(out.qualified.contains(&"Engine::start".to_owned()));
        let (s, e) = resolve_symbol(Path::new("engine.rs"), rs, "Engine::start").unwrap();
        assert_eq!(s, 6, "should include leading doc comment");
        assert_eq!(e, 9);

        let py = "\
class Worker:
    @staticmethod
    def run(x: int) -> int:
        return x + 1
";
        let pout = extract(Path::new("worker.py"), py).unwrap();
        assert_eq!(pout.language, "python");
        assert!(pout.qualified.contains(&"Worker.run".to_owned()));
        let (ps, pe) = resolve_symbol(Path::new("worker.py"), py, "Worker.run").unwrap();
        assert_eq!(ps, 2);
        assert_eq!(pe, 4);

        let ts = "\
export interface Config {
  port: number;
}
export class Server {
  listen() {
    return true;
  }
}
export const helper = (a: number) => a * 2;
";
        let tout = extract(Path::new("server.ts"), ts).unwrap();
        assert_eq!(tout.language, "typescript");
        assert!(tout.qualified.contains(&"Config".to_owned()));
        assert!(tout.qualified.contains(&"Server.listen".to_owned()));
        assert!(tout.qualified.contains(&"helper".to_owned()));
    }

    #[test]
    fn expand_leading_docs_does_not_absorb_deref_statement_but_keeps_block_docs() {
        let deref_src = "fn outer(ptr: *mut i32) {
    *ptr = 1;
    fn inner() {}
}
";
        assert_eq!(
            expand_leading_docs(deref_src, 3, "rust"),
            3,
            "`*ptr = 1;` must not be mistaken for a block doc comment line"
        );

        let block_doc_src = "/**
 * Line one
 * Line two
 */
pub fn documented() {}
";
        assert_eq!(expand_leading_docs(block_doc_src, 5, "rust"), 1);

        let trailing_comment_src = "let x = 1; /* trailing */
pub fn next_fn() {}
";
        assert_eq!(expand_leading_docs(trailing_comment_src, 2, "rust"), 2);

        let multiline_trailing_block_src = "let x = 1; /* start
 * trailing body
 */
pub fn after_multiline_trailing() {}
";
        assert_eq!(
            expand_leading_docs(multiline_trailing_block_src, 4, "rust"),
            4,
            "multi-line trailing block comment attached to code must not be absorbed"
        );
        assert_eq!(
            expand_leading_docs(multiline_trailing_block_src, 4, "typescript"),
            4,
            "multi-line trailing block comment in TS must not be absorbed"
        );

        let code_between_blocks_src = "/* a */ let x = 1; /* b */
pub fn after_code_between_blocks() {}
";
        assert_eq!(
            expand_leading_docs(code_between_blocks_src, 2, "rust"),
            2,
            "code sandwiched between two single-line block comments must not be absorbed"
        );
        assert_eq!(
            expand_leading_docs(code_between_blocks_src, 2, "typescript"),
            2,
            "code sandwiched between two single-line block comments in TS must not be absorbed"
        );
    }

    #[test]
    fn enclosing_symbol_at_line_picks_innermost_and_breaks_ties_by_depth() {
        let parsed = ParsedOutline {
            language: "rust",
            symbols: vec![
                OutlineSymbol {
                    kind: "impl".into(),
                    name: "impl Hand".into(),
                    start_line: 1,
                    end_line: 20,
                    signature: "impl Hand".into(),
                    depth: 0,
                },
                OutlineSymbol {
                    kind: "fn".into(),
                    name: "open".into(),
                    start_line: 3,
                    end_line: 10,
                    signature: "fn open()".into(),
                    depth: 1,
                },
                OutlineSymbol {
                    kind: "fn".into(),
                    name: "inner".into(),
                    start_line: 3,
                    end_line: 10,
                    signature: "fn inner()".into(),
                    depth: 2,
                },
            ],
            qualified: vec![
                "impl Hand".into(),
                "Hand::open".into(),
                "Hand::open::inner".into(),
            ],
            truncated: false,
        };
        assert_eq!(enclosing_symbol_at_line(&parsed, 0), None);
        assert_eq!(enclosing_symbol_at_line(&parsed, 25), None);
        assert_eq!(
            enclosing_symbol_at_line(&parsed, 2).as_deref(),
            Some("impl Hand")
        );
        assert_eq!(
            enclosing_symbol_at_line(&parsed, 5).as_deref(),
            Some("Hand::open::inner")
        );
        assert_eq!(
            enclosing_symbol_at_line(&parsed, 15).as_deref(),
            Some("impl Hand")
        );
    }
}
