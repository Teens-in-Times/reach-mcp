//! Zero-offset TypeScript type-annotation stripping fallback for V8 Code Mode cells.
//!
//! Invoked ONLY when initial V8 JavaScript compilation fails with `SyntaxError`, so valid JS
//! pays zero runtime overhead. Replaces TS-only AST byte spans with equal-length ASCII spaces
//! (preserving `\n` and `\r`), maintaining exact 0-offset line and column numbers.

#[cfg(feature = "ast")]
fn blank_preserving_newlines(buf: &mut [u8], start: usize, end: usize) {
    let hi = end.min(buf.len());
    for b in &mut buf[start.min(hi)..hi] {
        if *b != b'\n' && *b != b'\r' {
            *b = b' ';
        }
    }
}

#[cfg(feature = "ast")]
fn collect_ts_strip_ranges(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    out: &mut Vec<(usize, usize)>,
) {
    let kind = node.kind();
    match kind {
        // Pure compile-time declarations & overload/abstract signatures: blank entire statement.
        "interface_declaration"
        | "type_alias_declaration"
        | "ambient_declaration"
        | "function_signature"
        | "method_signature"
        | "abstract_method_signature" => {
            out.push((node.start_byte(), node.end_byte()));
            return;
        }
        // `abstract class ...`: keep class body, blank `abstract` keyword token.
        "abstract_class_declaration" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "abstract" {
                    out.push((child.start_byte(), child.end_byte()));
                } else {
                    collect_ts_strip_ranges(child, source, out);
                }
            }
            return;
        }
        // `<Type>expr` angle-bracket type assertion: keep inner expression, blank `<Type>`.
        "type_assertion" => {
            if let Some(expr) = node.child(1) {
                out.push((node.start_byte(), expr.start_byte()));
                collect_ts_strip_ranges(expr, source, out);
                return;
            }
        }
        // `export interface ...`, `export type ...`, `export declare ...`, `export function f(): T;`
        "export_statement" => {
            if let Some(decl) = node.child_by_field_name("declaration")
                && matches!(
                    decl.kind(),
                    "interface_declaration"
                        | "type_alias_declaration"
                        | "ambient_declaration"
                        | "function_signature"
                )
            {
                out.push((node.start_byte(), node.end_byte()));
                return;
            }
        }
        // `import type { ... } from ...` has no runtime semantics in sandbox.
        "import_statement" => {
            if let Some(first_child) = node.child(1)
                && first_child.kind() == "type"
            {
                out.push((node.start_byte(), node.end_byte()));
                return;
            }
        }
        // Type annotations, generic params/args, modifiers, optional `?` on params/fields.
        "type_annotation"
        | "opting_type_annotation"
        | "omitting_type_annotation"
        | "asserts_annotation"
        | "type_predicate_annotation"
        | "type_parameters"
        | "type_arguments"
        | "accessibility_modifier"
        | "override_modifier"
        | "readonly"
        | "implements_clause" => {
            out.push((node.start_byte(), node.end_byte()));
            return;
        }
        // `expr as Type` / `expr satisfies Type`: keep left expression, blank `as Type` / `satisfies Type`.
        "as_expression" | "satisfies_expression" => {
            if let Some(left) = node.child(0) {
                collect_ts_strip_ranges(left, source, out);
                out.push((left.end_byte(), node.end_byte()));
                return;
            }
        }
        // `expr!` non-null assertion: keep inner expression, blank trailing `!`.
        "non_null_expression" => {
            if let Some(inner) = node.child(0) {
                collect_ts_strip_ranges(inner, source, out);
                out.push((inner.end_byte(), node.end_byte()));
                return;
            }
        }
        // Optional parameter marker `x?: number` -> blank `?` as well as `: number`.
        "optional_parameter" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "?" {
                    out.push((child.start_byte(), child.end_byte()));
                } else {
                    collect_ts_strip_ranges(child, source, out);
                }
            }
            return;
        }
        // Definite assignment assertion `let x!: number`, optional field `x?: number`, and `declare`/`abstract` modifiers.
        "variable_declarator" | "public_field_definition" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                let ck = child.kind();
                if (ck == "!" && source.get(child.start_byte()) == Some(&b'!'))
                    || (kind == "public_field_definition"
                        && ((ck == "?" && source.get(child.start_byte()) == Some(&b'?'))
                            || ck == "declare"
                            || ck == "abstract"))
                {
                    out.push((child.start_byte(), child.end_byte()));
                } else {
                    collect_ts_strip_ranges(child, source, out);
                }
            }
            return;
        }
        // Strip leading TypeScript `this: Ctx` pseudo-parameter (and its trailing comma if present).
        "formal_parameters" => {
            let mut cursor = node.walk();
            let children: Vec<tree_sitter::Node<'_>> = node.children(&mut cursor).collect();
            let mut idx = 0usize;
            while idx < children.len() {
                let child = children[idx];
                if child.kind() == "required_parameter"
                    && child.child(0).is_some_and(|c| c.kind() == "this")
                {
                    let mut end = child.end_byte();
                    if let Some(next) = children.get(idx + 1)
                        && next.kind() == ","
                    {
                        end = next.end_byte();
                        idx += 1;
                    }
                    out.push((child.start_byte(), end));
                } else {
                    collect_ts_strip_ranges(child, source, out);
                }
                idx += 1;
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_ts_strip_ranges(child, source, out);
    }
}

#[cfg(feature = "ast")]
fn has_constructor_param_properties(node: tree_sitter::Node<'_>, source: &[u8]) -> bool {
    if node.kind() == "method_definition"
        && let Some(name) = node.child_by_field_name("name")
        && source.get(name.start_byte()..name.end_byte()) == Some(b"constructor")
        && let Some(params) = node.child_by_field_name("parameters")
    {
        let mut pc = params.walk();
        for p in params.children(&mut pc) {
            if matches!(p.kind(), "required_parameter" | "optional_parameter") {
                let mut fc = p.walk();
                for sub in p.children(&mut fc) {
                    if matches!(sub.kind(), "accessibility_modifier" | "readonly") {
                        return true;
                    }
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if has_constructor_param_properties(child, source) {
            return true;
        }
    }
    false
}

/// Strip TypeScript type annotations from `source` in-place via equal-length space masking.
/// Returns `Some(stripped)` only when at least one TS-only span was stripped; returns `None`
/// if no TS annotations were found or when compiled without the `ast` feature.
#[cfg(feature = "ast")]
pub(crate) fn strip_typescript_annotations(source: &str) -> Option<String> {
    let mut parser = tree_sitter::Parser::new();
    let lang = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
    parser.set_language(&lang).ok()?;

    // Parse inside an async function wrapper so top-level `await` and `return` parse cleanly as TS!
    const PREFIX: &str = "async function __reach_ts__() {\n";
    const SUFFIX: &str = "\n}";
    let mut wrapped = String::with_capacity(PREFIX.len() + source.len() + SUFFIX.len());
    wrapped.push_str(PREFIX);
    wrapped.push_str(source);
    wrapped.push_str(SUFFIX);

    let tree = parser.parse(&wrapped, None)?;
    if has_constructor_param_properties(tree.root_node(), wrapped.as_bytes()) {
        return None;
    }
    let mut ranges = Vec::new();
    collect_ts_strip_ranges(tree.root_node(), wrapped.as_bytes(), &mut ranges);
    if ranges.is_empty() {
        return None;
    }

    let offset = PREFIX.len();
    let src_end = offset + source.len();
    let mut out_bytes = source.as_bytes().to_vec();
    let mut changed = false;
    for (s, e) in ranges {
        if e <= offset || s >= src_end {
            continue;
        }
        let rel_s = s.saturating_sub(offset);
        let rel_e = e.min(src_end).saturating_sub(offset);
        if rel_s < rel_e {
            blank_preserving_newlines(&mut out_bytes, rel_s, rel_e);
            changed = true;
        }
    }
    if !changed {
        return None;
    }
    String::from_utf8(out_bytes).ok()
}

#[cfg(not(feature = "ast"))]
pub(crate) fn strip_typescript_annotations(_source: &str) -> Option<String> {
    None
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;

    #[test]
    fn strips_ts_annotations_preserving_exact_line_count_and_js_logic() {
        let ts = "\
interface Row { id: number; name: string; }
type Summary = { count: number };
const rows: Row[] = await tools.read('a.json') as Row[];
function fmt(x: number, label?: string): string {
  return `${label ?? 'v'}:${x}`;
}
const out: Summary = { count: rows!.length };
out
";
        let stripped = strip_typescript_annotations(ts).expect("should strip TS annotations");
        assert_eq!(
            stripped.lines().count(),
            ts.lines().count(),
            "line count must stay strictly 0-offset identical"
        );
        assert!(!stripped.contains("interface Row"), "{stripped}");
        assert!(!stripped.contains("type Summary"), "{stripped}");
        assert!(!stripped.contains("as Row[]"), "{stripped}");
        assert!(stripped.contains("const rows"), "{stripped}");
        assert!(stripped.contains("function fmt(x"), "{stripped}");
        assert!(stripped.contains("rows .length"), "{stripped}");
    }

    #[test]
    fn plain_js_returns_none_without_touching_code() {
        let js = "const x = 1 + 2;\nreturn { x };";
        assert!(strip_typescript_annotations(js).is_none());
    }

    #[test]
    fn strips_optional_class_fields_and_bails_on_constructor_param_properties() {
        let cls = "class Box {\n  x?: number;\n  y!: string;\n}\nnew Box();";
        let stripped = strip_typescript_annotations(cls).expect("should strip class field TS");
        assert!(!stripped.contains('?'), "{stripped}");
        assert!(!stripped.contains('!'), "{stripped}");
        assert!(!stripped.contains("number"), "{stripped}");
        assert_eq!(stripped.lines().count(), cls.lines().count());

        // Constructor parameter properties have runtime assignment semantics -> do not silently strip.
        let param_prop = "class P { constructor(public x: number) {} }";
        assert!(strip_typescript_annotations(param_prop).is_none());

        // Overloads, `this` parameter, `abstract`, `declare`, and angle-bracket assertions strip cleanly.
        let adv = "\
function f(x: string): string;
function f(x: any) { return x; }
function g(this: { v: number }, n: number): number { return this.v + n; }
abstract class Base { abstract ping(): void; declare tag: string; }
export interface ExportedRow { id: number }
export type ExportedId = string;
const cast = <number>f('1');
";
        let s = strip_typescript_annotations(adv).expect("should strip advanced TS constructs");
        assert_eq!(s.lines().count(), adv.lines().count());
        assert!(!s.contains("abstract"), "{s}");
        assert!(!s.contains("declare"), "{s}");
        assert!(!s.contains("this:"), "{s}");
        assert!(!s.contains("<number>"), "{s}");
        assert!(!s.contains("export"), "{s}");
        assert!(s.contains("function g(") && !s.contains("(this"), "{s}");
    }
}
