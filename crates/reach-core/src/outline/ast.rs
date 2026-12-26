use super::{MAX_EXTRACTED_SYMBOLS, ParsedOutline};
use crate::{
    error::{Code, Failure, Result},
    types::OutlineSymbol,
};
use std::cell::RefCell;

const MAX_AST_DEPTH: usize = 64;
const PARSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);

thread_local! {
    static TS_PARSER: RefCell<tree_sitter::Parser> = RefCell::new(tree_sitter::Parser::new());
}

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

#[derive(Clone, Copy)]
pub(super) enum Lang {
    Rust,
    Python,
    TsJs,
}

impl Lang {
    fn sep(self) -> &'static str {
        match self {
            Self::Rust => "::",
            Self::Python | Self::TsJs => ".",
        }
    }
}

struct WalkCtx<'a> {
    src: &'a [u8],
    lang: Lang,
    symbols: Vec<OutlineSymbol>,
    qualified: Vec<String>,
    def_lines: Vec<usize>,
    truncated: bool,
}

impl<'a> WalkCtx<'a> {
    fn new(src: &'a [u8], lang: Lang) -> Self {
        Self {
            src,
            lang,
            symbols: Vec::new(),
            qualified: Vec::new(),
            def_lines: Vec::new(),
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
        lines: (usize, usize),
        signature: String,
    ) -> bool {
        self.push_symbol_with_def_line(parent, depth, kind, name, lines, lines.0, signature)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_symbol_with_def_line(
        &mut self,
        parent: Option<&str>,
        depth: usize,
        kind: &str,
        name: String,
        (start_line, end_line): (usize, usize),
        def_line: usize,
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
        self.def_lines.push(def_line);
        true
    }
}

pub(super) fn outline_ts(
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
        def_lines: ctx.def_lines,
        truncated: ctx.truncated,
    })
}

fn node_text<'a>(node: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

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

fn field_unqualified_type(node: tree_sitter::Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| {
            let text = node_text(n, src).trim();
            text.split('<').next().unwrap_or(text).trim().to_owned()
        })
        .filter(|t| !t.is_empty())
}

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
    let def_line = target.start_position().row + 1;
    match target.kind() {
        "class_definition" => {
            let name = ctx.child_name(target);
            let sig = clean_sig(ctx.text(target));
            let next_parent = match parent {
                Some(p) if !p.is_empty() => format!("{p}.{name}"),
                _ => name.clone(),
            };
            if !ctx.push_symbol_with_def_line(parent, depth, "class", name, lines, def_line, sig) {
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
            ctx.push_symbol_with_def_line(parent, depth, kind, name, lines, def_line, sig);
        }
        _ => {}
    }
}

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
