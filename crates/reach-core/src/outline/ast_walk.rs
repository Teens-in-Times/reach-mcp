//! Language-specific `tree-sitter` AST visitors for Rust, Python, and TypeScript/JavaScript.

use super::ast::{Lang, MAX_AST_DEPTH, WalkCtx, clean_sig, format_qualified};

pub(super) fn walk_node(
    node: tree_sitter::Node<'_>,
    parent: Option<&str>,
    depth: usize,
    ctx: &mut WalkCtx<'_>,
) {
    if depth >= MAX_AST_DEPTH || !ctx.has_capacity() {
        ctx.truncated = true;
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if !ctx.has_capacity() {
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
    let short_target = ctx.field_unqualified_type(node, "type").unwrap_or("");
    let trait_name = ctx.field_unqualified_type(node, "trait");
    let impl_label = match trait_name {
        Some(tr) if !short_target.is_empty() => format!("impl {tr} for {short_target}"),
        _ if !short_target.is_empty() => format!("impl {short_target}"),
        _ => "impl".to_owned(),
    };
    let sig = clean_sig(ctx.text(node));
    if !ctx.push_symbol(parent, depth, "impl", &impl_label, lines, sig) {
        return;
    }
    if let Some(body) = node.child_by_field_name("body") {
        let next_parent = format_qualified(parent, "::", short_target);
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
            if !ctx.push_symbol(parent, depth, kind, name, lines, sig) {
                return;
            }
            if let Some(body) = node.child_by_field_name("body") {
                let next_parent = format_qualified(parent, "::", name);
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
            if !ctx.push_symbol_with_def_line(parent, depth, "class", name, lines, def_line, sig) {
                return;
            }
            if let Some(body) = target.child_by_field_name("body") {
                let next_parent = format_qualified(parent, ".", name);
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
            if !ctx.push_symbol(parent, depth, "class", name, lines, sig) {
                return;
            }
            if let Some(body) = node.child_by_field_name("body") {
                let next_parent = format_qualified(parent, ".", name);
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
