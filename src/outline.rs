//! Fast structural / AST outline and symbol extraction for `Read(outline: true)` and
//! `Read(symbol: "...")` / `path#Symbol`. Uses `tree-sitter` for Rust, Python, TypeScript,
//! TSX, JavaScript, and JSX (when the `ast` feature is enabled), plus zero-dependency
//! heading/section outlines for Markdown and TOML.
use crate::{
    error::{Code, Failure, Result},
    files::OutlineSymbol,
};
#[cfg(feature = "ast")]
use std::cell::RefCell;
use std::path::Path;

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
}

pub fn extract(path: &Path, source: &str) -> Result<ParsedOutline> {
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
        match ext.as_str() {
            "rs" => {
                return outline_ts(
                    "rust",
                    tree_sitter_rust::LANGUAGE.into(),
                    source,
                    Lang::Rust,
                );
            }
            "py" | "pyi" => {
                return outline_ts(
                    "python",
                    tree_sitter_python::LANGUAGE.into(),
                    source,
                    Lang::Python,
                );
            }
            "ts" | "mts" | "cts" => {
                return outline_ts(
                    "typescript",
                    tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                    source,
                    Lang::TsJs,
                );
            }
            "tsx" => {
                return outline_ts(
                    "tsx",
                    tree_sitter_typescript::LANGUAGE_TSX.into(),
                    source,
                    Lang::TsJs,
                );
            }
            "js" | "mjs" | "cjs" | "jsx" => {
                return outline_ts(
                    "javascript",
                    tree_sitter_javascript::LANGUAGE.into(),
                    source,
                    Lang::TsJs,
                );
            }
            _ => {}
        }
    }
    Err(Failure::invalid(format!(
        "Outline/symbol extraction is not supported for `.{ext}` files (supported: rs, py, ts, tsx, js, jsx, md, toml)"
    )))
}

/// Resolve a symbol query (e.g. `open`, `Hand::open`, `MyClass.run`) to a 1-based inclusive
/// `(start_line, end_line)` range, automatically including contiguous leading doc comments.
pub fn resolve_symbol(path: &Path, source: &str, query: &str) -> Result<(usize, usize)> {
    let q = query.trim();
    if q.is_empty() {
        return Err(Failure::invalid("symbol must not be empty"));
    }
    let parsed = extract(path, source)?;
    resolve_symbol_in(path, source, &parsed, q)
}

pub fn resolve_symbol_in(
    path: &Path,
    source: &str,
    parsed: &ParsedOutline,
    query: &str,
) -> Result<(usize, usize)> {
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
    let candidates = prefer_def({
        let m = match_indices(&|i| parsed.qualified[i].replace('.', "::") == q_norm);
        if !m.is_empty() {
            m
        } else {
            let m = match_indices(&|i| parsed.symbols[i].name == q);
            if !m.is_empty() {
                m
            } else {
                let m = match_indices(&|i| {
                    parsed.qualified[i].replace('.', "::").to_ascii_lowercase() == q_lower
                        || parsed.symbols[i].name.to_ascii_lowercase() == q_lower
                });
                if !m.is_empty() {
                    m
                } else {
                    match_indices(&|i| {
                        parsed.qualified[i]
                            .replace('.', "::")
                            .to_ascii_lowercase()
                            .contains(&q_lower)
                    })
                }
            }
        }
    });

    match candidates.as_slice() {
        [] => Err(Failure::new(
            Code::NotFound,
            format!(
                "Symbol `{q}` not found in {} ({} symbols indexed)",
                crate::policy::clean_path(path).display(),
                parsed.symbols.len()
            ),
            "Use Read with `outline: true` to list available symbols and line ranges.",
        )),
        [idx] => {
            let sym = &parsed.symbols[*idx];
            let start = expand_leading_docs(source, sym.start_line);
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

fn expand_leading_docs(source: &str, start_line: usize) -> usize {
    if start_line <= 1 {
        return start_line;
    }
    let lines: Vec<&str> = source.lines().take(start_line).collect();
    let mut cur = start_line;
    while cur > 1 {
        let prev = lines.get(cur - 2).map(|s| s.trim()).unwrap_or("");
        if prev.starts_with("///")
            || prev.starts_with("#[")
            || prev.starts_with('@')
            || prev.starts_with('#')
            || prev.starts_with("/**")
            || prev.starts_with('*')
            || prev.starts_with("//")
        {
            cur -= 1;
        } else {
            break;
        }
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
    let mut in_fence = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            let title = trimmed[hashes..].trim().to_owned();
            if !title.is_empty() {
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
    }
}

fn outline_toml(source: &str) -> ParsedOutline {
    let lines: Vec<&str> = source.lines().collect();
    let total = lines.len().max(1);
    let mut raw: Vec<(usize, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') && !t.starts_with("#") {
            let name = t.trim_matches(['[', ']']).trim().to_owned();
            if !name.is_empty() {
                raw.push((idx + 1, name));
            }
        }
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
        parser.parse(source, None).ok_or_else(|| {
            Failure::new(
                Code::Internal,
                "AST parse failed",
                "Read the file directly instead.",
            )
        })
    })?;
    let mut symbols = Vec::new();
    let mut qualified = Vec::new();
    let src = source.as_bytes();
    walk_node(
        tree.root_node(),
        src,
        lang,
        None,
        0,
        &mut symbols,
        &mut qualified,
    );
    Ok(ParsedOutline {
        language: language_name,
        symbols,
        qualified,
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
#[allow(clippy::too_many_arguments)]
fn push_symbol(
    symbols: &mut Vec<OutlineSymbol>,
    qualified: &mut Vec<String>,
    parent: Option<&str>,
    sep: &str,
    kind: &str,
    name: String,
    start_line: usize,
    end_line: usize,
    signature: String,
    depth: usize,
) {
    let qname = match parent {
        Some(p) if !p.is_empty() && !name.is_empty() => format!("{p}{sep}{name}"),
        _ => name.clone(),
    };
    symbols.push(OutlineSymbol {
        kind: kind.to_owned(),
        name,
        start_line,
        end_line,
        signature,
        depth,
    });
    qualified.push(qname);
}

#[cfg(feature = "ast")]
fn walk_node(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    lang: Lang,
    parent: Option<&str>,
    depth: usize,
    symbols: &mut Vec<OutlineSymbol>,
    qualified: &mut Vec<String>,
) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match lang {
            Lang::Rust => visit_rust(child, src, parent, depth, symbols, qualified),
            Lang::Python => visit_python(child, src, parent, depth, symbols, qualified),
            Lang::TsJs => visit_tsjs(child, src, parent, depth, symbols, qualified, None),
        }
    }
}

#[cfg(feature = "ast")]
fn visit_rust(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    parent: Option<&str>,
    depth: usize,
    symbols: &mut Vec<OutlineSymbol>,
    qualified: &mut Vec<String>,
) {
    let start = node.start_position().row + 1;
    let end = node.end_position().row + 1;
    match node.kind() {
        "struct_item" | "enum_item" | "union_item" | "type_item" | "const_item" | "static_item"
        | "macro_definition" => {
            let kind = node
                .kind()
                .trim_end_matches("_item")
                .trim_end_matches("_definition");
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            push_symbol(
                symbols, qualified, parent, "::", kind, name, start, end, sig, depth,
            );
        }
        "function_item" | "function_signature_item" => {
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            push_symbol(
                symbols, qualified, parent, "::", "fn", name, start, end, sig, depth,
            );
        }
        "trait_item" | "mod_item" => {
            let kind = node.kind().trim_end_matches("_item");
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}::{name}"),
                _ => name.clone(),
            };
            push_symbol(
                symbols, qualified, parent, "::", kind, name, start, end, sig, depth,
            );
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(
                    body,
                    src,
                    Lang::Rust,
                    Some(&next_parent),
                    depth + 1,
                    symbols,
                    qualified,
                );
            }
        }
        "impl_item" => {
            let target_type = node
                .child_by_field_name("type")
                .map(|n| node_text(n, src).trim().to_owned())
                .unwrap_or_default();
            let short_target = target_type
                .split('<')
                .next()
                .unwrap_or(&target_type)
                .trim()
                .to_owned();
            let trait_name = node
                .child_by_field_name("trait")
                .map(|n| node_text(n, src).trim().to_owned())
                .map(|t| t.split('<').next().unwrap_or(&t).trim().to_owned())
                .filter(|t| !t.is_empty());
            let impl_label = match trait_name {
                Some(tr) if !short_target.is_empty() => format!("impl {tr} for {short_target}"),
                _ if !short_target.is_empty() => format!("impl {short_target}"),
                _ => "impl".to_owned(),
            };
            let sig = clean_sig(node_text(node, src));
            let next_parent = match parent {
                Some(p) if !p.is_empty() && !short_target.is_empty() => {
                    format!("{p}::{short_target}")
                }
                _ => short_target.clone(),
            };
            push_symbol(
                symbols, qualified, parent, "::", "impl", impl_label, start, end, sig, depth,
            );
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(
                    body,
                    src,
                    Lang::Rust,
                    Some(&next_parent),
                    depth + 1,
                    symbols,
                    qualified,
                );
            }
        }
        _ => {}
    }
}

#[cfg(feature = "ast")]
fn visit_python(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    parent: Option<&str>,
    depth: usize,
    symbols: &mut Vec<OutlineSymbol>,
    qualified: &mut Vec<String>,
) {
    let outer_start = node.start_position().row + 1;
    let target = if node.kind() == "decorated_definition" {
        match node.child_by_field_name("definition") {
            Some(def) => def,
            None => return,
        }
    } else {
        node
    };
    let end = target.end_position().row + 1;
    match target.kind() {
        "class_definition" => {
            let name = child_name(target, src);
            let sig = clean_sig(node_text(target, src));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}.{name}"),
                _ => name.clone(),
            };
            push_symbol(
                symbols,
                qualified,
                parent,
                ".",
                "class",
                name,
                outer_start,
                end,
                sig,
                depth,
            );
            if let Some(body) = target.child_by_field_name("body") {
                walk_node(
                    body,
                    src,
                    Lang::Python,
                    Some(&next_parent),
                    depth + 1,
                    symbols,
                    qualified,
                );
            }
        }
        "function_definition" => {
            let name = child_name(target, src);
            let sig = clean_sig(node_text(target, src));
            push_symbol(
                symbols,
                qualified,
                parent,
                ".",
                if parent.is_some() { "method" } else { "def" },
                name,
                outer_start,
                end,
                sig,
                depth,
            );
        }
        _ => {}
    }
}

#[cfg(feature = "ast")]
fn visit_tsjs(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    parent: Option<&str>,
    depth: usize,
    symbols: &mut Vec<OutlineSymbol>,
    qualified: &mut Vec<String>,
    override_start: Option<usize>,
) {
    let start = override_start.unwrap_or_else(|| node.start_position().row + 1);
    let end = node.end_position().row + 1;
    match node.kind() {
        "export_statement" => {
            if let Some(decl) = node.child_by_field_name("declaration") {
                visit_tsjs(decl, src, parent, depth, symbols, qualified, Some(start));
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}.{name}"),
                _ => name.clone(),
            };
            push_symbol(
                symbols, qualified, parent, ".", "class", name, start, end, sig, depth,
            );
            if let Some(body) = node.child_by_field_name("body") {
                walk_node(
                    body,
                    src,
                    Lang::TsJs,
                    Some(&next_parent),
                    depth + 1,
                    symbols,
                    qualified,
                );
            }
        }
        "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
            let kind = node
                .kind()
                .trim_end_matches("_declaration")
                .trim_end_matches("_alias");
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            push_symbol(
                symbols, qualified, parent, ".", kind, name, start, end, sig, depth,
            );
        }
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            let name = child_name(node, src);
            let sig = clean_sig(node_text(node, src));
            let kind = if node.kind() == "method_definition" {
                "method"
            } else {
                "function"
            };
            push_symbol(
                symbols, qualified, parent, ".", kind, name, start, end, sig, depth,
            );
        }
        "lexical_declaration" | "variable_declaration" => {
            let mut cursor = node.walk();
            for decl in node.named_children(&mut cursor) {
                if decl.kind() != "variable_declarator" {
                    continue;
                }
                let Some(val) = decl.child_by_field_name("value") else {
                    continue;
                };
                if matches!(
                    val.kind(),
                    "arrow_function" | "function_expression" | "function"
                ) {
                    let name = child_name(decl, src);
                    if !name.is_empty() {
                        let sig = clean_sig(node_text(node, src));
                        push_symbol(
                            symbols, qualified, parent, ".", "fn", name, start, end, sig, depth,
                        );
                    }
                }
            }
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
        assert_eq!(out.symbols.len(), 3);
        assert_eq!(out.symbols[1].name, "Section A");
        assert_eq!(out.symbols[1].start_line, 3);
        assert_eq!(out.symbols[1].end_line, 7);

        let toml = "[package]\nname = \"reach\"\n\n[dependencies]\nserde = \"1\"\n";
        let tout = extract(Path::new("Cargo.toml"), toml).unwrap();
        assert_eq!(tout.language, "toml");
        assert_eq!(tout.symbols.len(), 2);
        assert_eq!(tout.symbols[0].name, "package");
        assert_eq!(tout.symbols[0].end_line, 3);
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
}
