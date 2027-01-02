//! Syntax-error circuit-breaking, overload-safe AST signature comparison for `edit` impact radar.
//!
//! Operates strictly in T0 (`outline`) with zero upward dependencies. When `feature = "ast"` is
//! disabled, provides a zero-warning no-op stub returning an empty `Vec`.

#[cfg(feature = "ast")]
use std::time::Duration;
use std::{path::Path, time::Instant};

/// Default parse + signature diff budget when caller does not supply a shared deadline.
#[cfg(feature = "ast")]
const DEFAULT_SIG_DIFF_BUDGET: Duration = Duration::from_millis(20);
/// Maximum source size (`512 KiB`) inspected for passive signature diffing.
#[cfg(feature = "ast")]
const MAX_SIG_DIFF_SOURCE_BYTES: usize = 512 * 1024;
/// Maximum changed symbols emitted per single-file `edit`.
#[cfg(feature = "ast")]
pub const MAX_CHANGED_SYMBOLS: usize = 3;
/// Maximum single-file symbol deletions treated as targeted rename/delete rather than bulk gutting.
#[cfg(feature = "ast")]
const MAX_SINGLE_FILE_REMOVALS: usize = 3;

#[cfg_attr(not(feature = "ast"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolChangeKind {
    SignatureChanged,
    Removed,
}

impl SymbolChangeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SignatureChanged => "sig changed",
            Self::Removed => "removed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedSymbol {
    /// Unqualified identifier used for cross-file callsite scanning (e.g. `parse_header`).
    pub name: String,
    /// Qualified symbol name for human context (e.g. `Parser::parse_header`).
    pub qualified_name: String,
    /// Short kind tag (`fn`, `method`, `struct`, `enum`, `trait`, `type`, `interface`, `class`, `def`).
    pub kind: String,
    pub change: SymbolChangeKind,
}

/// Detect substantive signature changes or targeted symbol removals between `before` and `after`.
/// Returns an empty `Vec` immediately if either side contains any `tree-sitter` syntax error.
#[allow(dead_code)]
pub fn detect_changed_signatures(path: &Path, before: &str, after: &str) -> Vec<ChangedSymbol> {
    #[cfg(feature = "ast")]
    {
        detect_changed_signatures_until(
            path,
            before,
            after,
            Instant::now() + DEFAULT_SIG_DIFF_BUDGET,
        )
    }
    #[cfg(not(feature = "ast"))]
    {
        let _ = (path, before, after);
        Vec::new()
    }
}

/// Like [`detect_changed_signatures`], sharing a caller-supplied hard `deadline`.
pub fn detect_changed_signatures_until(
    path: &Path,
    before: &str,
    after: &str,
    deadline: Instant,
) -> Vec<ChangedSymbol> {
    #[cfg(feature = "ast")]
    {
        imp::detect_until(path, before, after, deadline)
    }
    #[cfg(not(feature = "ast"))]
    {
        let _ = (path, before, after, deadline);
        Vec::new()
    }
}

#[cfg(feature = "ast")]
mod imp {
    use super::{
        ChangedSymbol, MAX_CHANGED_SYMBOLS, MAX_SIG_DIFF_SOURCE_BYTES, MAX_SINGLE_FILE_REMOVALS,
        SymbolChangeKind,
    };
    use crate::outline::{
        MAX_EXTRACTED_SYMBOLS,
        ast::{
            Lang, MAX_AST_DEPTH, child_name, format_qualified, node_text, parse_tree_with_deadline,
        },
    };
    use std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        path::Path,
        time::Instant,
    };

    struct SymbolBucket {
        bare_name: String,
        order: usize,
        sigs: Vec<String>,
    }

    struct ExtractCtx<'a> {
        src: &'a [u8],
        lang: Lang,
        ts_named_exports: BTreeMap<String, BTreeSet<String>>,
        buckets: HashMap<(String, &'static str), SymbolBucket>,
        next_order: usize,
        count: usize,
        truncated: bool,
    }

    impl<'a> ExtractCtx<'a> {
        fn new(src: &'a [u8], lang: Lang) -> Self {
            Self {
                src,
                lang,
                ts_named_exports: BTreeMap::new(),
                buckets: HashMap::new(),
                next_order: 0,
                count: 0,
                truncated: false,
            }
        }

        fn record(
            &mut self,
            parent: Option<&str>,
            kind: &'static str,
            bare_name: &str,
            sig: String,
        ) -> bool {
            let trimmed = bare_name.trim();
            if trimmed.is_empty() {
                return true;
            }
            if self.count >= MAX_EXTRACTED_SYMBOLS {
                self.truncated = true;
                return false;
            }
            self.count += 1;
            let qname = format_qualified(parent, self.lang.sep(), trimmed);
            self.record_qualified(qname, kind, trimmed, sig);
            true
        }

        fn record_qualified(
            &mut self,
            qname: String,
            kind: &'static str,
            bare_name: &str,
            sig: String,
        ) {
            let order = self.next_order;
            let entry = self.buckets.entry((qname, kind)).or_insert_with(|| {
                self.next_order += 1;
                SymbolBucket {
                    bare_name: bare_name.to_owned(),
                    order,
                    sigs: Vec::with_capacity(1),
                }
            });
            entry.sigs.push(sig);
        }
    }

    pub(super) fn detect_until(
        path: &Path,
        before: &str,
        after: &str,
        deadline: Instant,
    ) -> Vec<ChangedSymbol> {
        let before = before.strip_prefix('\u{feff}').unwrap_or(before);
        let after = after.strip_prefix('\u{feff}').unwrap_or(after);
        if before == after
            || before.len() > MAX_SIG_DIFF_SOURCE_BYTES
            || after.len() > MAX_SIG_DIFF_SOURCE_BYTES
            || Instant::now() >= deadline
        {
            return Vec::new();
        }

        let Some((ts_lang, lang)) = resolve_ts_lang(path) else {
            return Vec::new();
        };

        let Ok(before_tree) = parse_tree_with_deadline(&ts_lang, before, deadline) else {
            return Vec::new();
        };
        // Lock 1: Hard syntax-error circuit breaker — zero false positives during mid-refactor edits.
        if before_tree.root_node().has_error() || Instant::now() >= deadline {
            return Vec::new();
        }

        let Ok(after_tree) = parse_tree_with_deadline(&ts_lang, after, deadline) else {
            return Vec::new();
        };
        if after_tree.root_node().has_error() || Instant::now() >= deadline {
            return Vec::new();
        }

        let Some(mut before_map) = extract_symbols(&before_tree, before.as_bytes(), lang) else {
            return Vec::new();
        };
        if Instant::now() >= deadline {
            return Vec::new();
        }
        let Some(mut after_map) = extract_symbols(&after_tree, after.as_bytes(), lang) else {
            return Vec::new();
        };

        for bucket in before_map.values_mut() {
            bucket.sigs.sort_unstable();
        }
        for bucket in after_map.values_mut() {
            bucket.sigs.sort_unstable();
        }

        let mut before_entries: Vec<((String, &'static str), SymbolBucket)> =
            before_map.into_iter().collect();
        before_entries.sort_by_key(|(_, b)| b.order);

        let mut sig_changed: Vec<(usize, ChangedSymbol)> = Vec::new();
        let mut removed: Vec<(usize, ChangedSymbol)> = Vec::new();

        for ((qname, kind), b_bucket) in before_entries {
            match after_map.get(&(qname.clone(), kind)) {
                Some(a_bucket) => {
                    if b_bucket.sigs != a_bucket.sigs {
                        sig_changed.push((
                            b_bucket.order,
                            ChangedSymbol {
                                name: b_bucket.bare_name,
                                qualified_name: qname,
                                kind: kind.to_owned(),
                                change: SymbolChangeKind::SignatureChanged,
                            },
                        ));
                    }
                }
                None => {
                    removed.push((
                        b_bucket.order,
                        ChangedSymbol {
                            name: b_bucket.bare_name,
                            qualified_name: qname,
                            kind: kind.to_owned(),
                            change: SymbolChangeKind::Removed,
                        },
                    ));
                }
            }
        }

        let mut combined = sig_changed;
        if removed.len() <= MAX_SINGLE_FILE_REMOVALS {
            combined.extend(removed);
        }
        combined.sort_by_key(|(order, _)| *order);
        combined
            .into_iter()
            .take(MAX_CHANGED_SYMBOLS)
            .map(|(_, sym)| sym)
            .collect()
    }

    fn resolve_ts_lang(path: &Path) -> Option<(tree_sitter::Language, Lang)> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("rs") {
            Some((tree_sitter_rust::LANGUAGE.into(), Lang::Rust))
        } else if ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("pyi") {
            Some((tree_sitter_python::LANGUAGE.into(), Lang::Python))
        } else if ext.eq_ignore_ascii_case("ts")
            || ext.eq_ignore_ascii_case("mts")
            || ext.eq_ignore_ascii_case("cts")
        {
            Some((
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                Lang::TsJs,
            ))
        } else if ext.eq_ignore_ascii_case("tsx") {
            Some((tree_sitter_typescript::LANGUAGE_TSX.into(), Lang::TsJs))
        } else if ext.eq_ignore_ascii_case("js")
            || ext.eq_ignore_ascii_case("mjs")
            || ext.eq_ignore_ascii_case("cjs")
            || ext.eq_ignore_ascii_case("jsx")
        {
            Some((tree_sitter_javascript::LANGUAGE.into(), Lang::TsJs))
        } else {
            None
        }
    }

    fn extract_symbols(
        tree: &tree_sitter::Tree,
        src: &[u8],
        lang: Lang,
    ) -> Option<HashMap<(String, &'static str), SymbolBucket>> {
        let mut ctx = ExtractCtx::new(src, lang);
        let root = tree.root_node();
        if matches!(lang, Lang::TsJs) {
            collect_ts_named_exports(root, src, &mut ctx.ts_named_exports);
        }
        walk_children(root, None, None, 0, &mut ctx);
        if ctx.truncated {
            return None;
        }
        Some(ctx.buckets)
    }

    fn collect_ts_named_exports(
        root: tree_sitter::Node<'_>,
        src: &[u8],
        out: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        let mut cursor = root.walk();
        for child in root.named_children(&mut cursor) {
            if child.kind() != "export_statement" {
                continue;
            }
            // Ignore re-exports from other modules (`export { x } from "./other"`).
            if child.child_by_field_name("source").is_some() {
                continue;
            }
            // Capture standalone `export default localIdent;` statements.
            if child.child_by_field_name("declaration").is_none()
                && let Some(val) = child.child_by_field_name("value")
                && matches!(val.kind(), "identifier" | "type_identifier")
            {
                let raw = node_text(child, src);
                let is_default = raw
                    .trim_start()
                    .strip_prefix("export")
                    .is_some_and(|r| r.trim_start().starts_with("default"));
                if is_default {
                    let local_str = node_text(val, src).trim();
                    if !local_str.is_empty() {
                        out.entry(local_str.to_owned())
                            .or_default()
                            .insert("default".to_owned());
                    }
                }
            }
            let mut inner = child.walk();
            for sub in child.named_children(&mut inner) {
                if sub.kind() == "export_clause" {
                    let mut spec_cur = sub.walk();
                    for spec in sub.named_children(&mut spec_cur) {
                        if spec.kind() == "export_specifier"
                            && let Some(local) = spec.child_by_field_name("name")
                        {
                            let local_str = node_text(local, src).trim();
                            if !local_str.is_empty() {
                                let alias_part = spec
                                    .child_by_field_name("alias")
                                    .map(|a| node_text(a, src).trim())
                                    .unwrap_or("");
                                let tag = if alias_part.is_empty() || alias_part == local_str {
                                    "self".to_owned()
                                } else {
                                    format!("as:{alias_part}")
                                };
                                out.entry(local_str.to_owned()).or_default().insert(tag);
                            }
                        }
                    }
                }
            }
        }
    }

    fn ts_export_tag_for(name: &str, inline_export: Option<&str>, ctx: &ExtractCtx<'_>) -> String {
        let mut tags: BTreeSet<&str> = BTreeSet::new();
        if let Some(tag) = inline_export {
            tags.insert(tag);
        }
        if let Some(extra) = ctx.ts_named_exports.get(name) {
            for t in extra {
                tags.insert(t.as_str());
            }
        }
        if tags.is_empty() {
            String::new()
        } else {
            let joined: Vec<&str> = tags.into_iter().collect();
            format!("export[{}]", joined.join("|"))
        }
    }

    fn walk_children(
        node: tree_sitter::Node<'_>,
        parent: Option<&str>,
        impl_prefix: Option<&str>,
        depth: usize,
        ctx: &mut ExtractCtx<'_>,
    ) {
        if depth >= MAX_AST_DEPTH || ctx.truncated {
            ctx.truncated = true;
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if ctx.truncated {
                break;
            }
            match ctx.lang {
                Lang::Rust => visit_rust(child, parent, impl_prefix, depth, ctx),
                Lang::Python => visit_python(child, parent, depth, ctx, &[]),
                Lang::TsJs => visit_tsjs(child, parent, depth, ctx, None),
            }
        }
    }

    fn visit_rust(
        node: tree_sitter::Node<'_>,
        parent: Option<&str>,
        impl_prefix: Option<&str>,
        depth: usize,
        ctx: &mut ExtractCtx<'_>,
    ) {
        if depth >= MAX_AST_DEPTH {
            ctx.truncated = true;
            return;
        }
        match node.kind() {
            "function_item" | "function_signature_item" => {
                let name = child_name(node, ctx.src);
                if name.is_empty() {
                    return;
                }
                let sig = normalize_rust_fn_sig(node, ctx.src, impl_prefix);
                ctx.record(parent, "fn", name, sig);
            }
            "struct_item" | "enum_item" | "union_item" | "type_item" => {
                let kind = match node.kind() {
                    "struct_item" => "struct",
                    "enum_item" => "enum",
                    "union_item" => "union",
                    _ => "type",
                };
                let name = child_name(node, ctx.src);
                let mut sig = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    node.end_byte(),
                    true,
                );
                if let Some(ip) = impl_prefix {
                    sig = format!("[{ip}] {sig}");
                }
                ctx.record(parent, kind, name, sig);
            }
            "const_item" | "static_item" => {
                let kind = if node.kind() == "const_item" {
                    "const"
                } else {
                    "static"
                };
                let name = child_name(node, ctx.src);
                let end = node
                    .child_by_field_name("value")
                    .map_or(node.end_byte(), |v| v.start_byte());
                let mut sig = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    true,
                );
                if let Some(trimmed) = sig.trim_end().strip_suffix('=') {
                    sig = trimmed.trim_end().to_owned();
                }
                if let Some(ip) = impl_prefix {
                    sig = format!("[{ip}] {sig}");
                }
                ctx.record(parent, kind, name, sig);
            }
            "macro_definition" => {
                let name = child_name(node, ctx.src);
                let end = rust_macro_header_end(node);
                let sig = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    true,
                );
                ctx.record(parent, "macro", name, sig);
            }
            "trait_item" | "mod_item" => {
                let kind = if node.kind() == "trait_item" {
                    "trait"
                } else {
                    "mod"
                };
                let name = child_name(node, ctx.src);
                let body = node.child_by_field_name("body");
                let end = body.map_or(node.end_byte(), |b| b.start_byte());
                let sig = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    true,
                );
                if !ctx.record(parent, kind, name, sig) {
                    return;
                }
                if let Some(body_node) = body {
                    let next_parent = format_qualified(parent, "::", name);
                    walk_children(body_node, Some(&next_parent), None, depth + 1, ctx);
                }
            }
            "impl_item" => {
                let Some(body) = node.child_by_field_name("body") else {
                    return;
                };
                let short_target = rust_unqualified_impl_target(node, ctx.src);
                if short_target.is_empty() {
                    return;
                }
                let header = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    body.start_byte(),
                    true,
                );
                let next_parent = format_qualified(parent, "::", &short_target);
                walk_children(body, Some(&next_parent), Some(&header), depth + 1, ctx);
            }
            _ => {}
        }
    }

    fn rust_macro_header_end(node: tree_sitter::Node<'_>) -> usize {
        if let Some(body) = node.child_by_field_name("body") {
            return body.start_byte();
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if matches!(ch.kind(), "macro_rule" | "token_tree" | "{" | "(" | "[") {
                return ch.start_byte();
            }
        }
        node.end_byte()
    }

    /// Extract the unqualified target type label of a Rust `impl` block directly via AST nodes,
    /// handling `&'a mut Bar<T>`, `crate::path::Bar<T>`, and `<T as Trait>::Item` cleanly.
    fn rust_unqualified_impl_target(node: tree_sitter::Node<'_>, src: &[u8]) -> String {
        let Some(ty_node) = node.child_by_field_name("type") else {
            return String::new();
        };
        unwrap_rust_type_head(ty_node, src, 0)
    }

    fn unwrap_rust_type_head(node: tree_sitter::Node<'_>, src: &[u8], depth: usize) -> String {
        if depth > 16 {
            return normalize_span_without_comments_or_attrs(
                src,
                node,
                node.start_byte(),
                node.end_byte(),
                true,
            );
        }
        match node.kind() {
            "type_identifier" | "primitive_type" | "identifier" => {
                node_text(node, src).trim().to_owned()
            }
            "generic_type" | "reference_type" | "pointer_type" => node
                .child_by_field_name("type")
                .map(|inner| unwrap_rust_type_head(inner, src, depth + 1))
                .unwrap_or_default(),
            "scoped_type_identifier" => node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_owned())
                .unwrap_or_default(),
            "qualified_type" => {
                // e.g. `<T as Iterator>::Item` -> preserve normalized `<T as Iterator>::Item` so
                // methods inside the impl block are tracked accurately instead of dropped.
                normalize_span_without_comments_or_attrs(
                    src,
                    node,
                    node.start_byte(),
                    node.end_byte(),
                    true,
                )
            }
            _ => normalize_span_without_comments_or_attrs(
                src,
                node,
                node.start_byte(),
                node.end_byte(),
                true,
            ),
        }
    }

    fn normalize_rust_fn_sig(
        node: tree_sitter::Node<'_>,
        src: &[u8],
        impl_prefix: Option<&str>,
    ) -> String {
        let end = node
            .child_by_field_name("body")
            .map_or(node.end_byte(), |b| b.start_byte());
        let Some(params_node) = node.child_by_field_name("parameters") else {
            let raw =
                normalize_span_without_comments_or_attrs(src, node, node.start_byte(), end, true);
            return attach_impl_prefix(raw, impl_prefix);
        };

        let prefix = normalize_span_without_comments_or_attrs(
            src,
            node,
            node.start_byte(),
            params_node.start_byte(),
            true,
        );
        let params = normalize_rust_params(params_node, src);
        let suffix = if params_node.end_byte() < end {
            normalize_span_without_comments_or_attrs(src, node, params_node.end_byte(), end, true)
        } else {
            String::new()
        };
        let suffix_clean = suffix.trim_end_matches(';').trim();
        let combined = if suffix_clean.is_empty() {
            format!("{prefix}({params})")
        } else {
            format!("{prefix}({params}) {suffix_clean}")
        };
        attach_impl_prefix(combined, impl_prefix)
    }

    fn attach_impl_prefix(sig: String, impl_prefix: Option<&str>) -> String {
        match impl_prefix {
            Some(ip) if !ip.is_empty() => format!("[{ip}] {sig}"),
            _ => sig,
        }
    }

    fn normalize_rust_params(params_node: tree_sitter::Node<'_>, src: &[u8]) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut cursor = params_node.walk();
        for ch in params_node.named_children(&mut cursor) {
            match ch.kind() {
                "line_comment" | "block_comment" | "attribute_item" => {}
                "self_parameter" => {
                    let raw = normalize_span_without_comments_or_attrs(
                        src,
                        ch,
                        ch.start_byte(),
                        ch.end_byte(),
                        true,
                    );
                    // Owned `mut self` vs `self` is purely local binding mutability; `&mut self` is NOT.
                    let norm = raw.strip_prefix("mut ").unwrap_or(&raw).to_owned();
                    parts.push(norm);
                }
                "parameter" => {
                    if let Some(ty) = ch.child_by_field_name("type") {
                        parts.push(normalize_span_without_comments_or_attrs(
                            src,
                            ty,
                            ty.start_byte(),
                            ty.end_byte(),
                            true,
                        ));
                    } else {
                        parts.push(normalize_span_without_comments_or_attrs(
                            src,
                            ch,
                            ch.start_byte(),
                            ch.end_byte(),
                            true,
                        ));
                    }
                }
                "variadic_parameter" => parts.push("...".to_owned()),
                _ => {
                    let other = normalize_span_without_comments_or_attrs(
                        src,
                        ch,
                        ch.start_byte(),
                        ch.end_byte(),
                        true,
                    );
                    if !other.is_empty() {
                        parts.push(other);
                    }
                }
            }
        }
        parts.join(",")
    }

    fn visit_python(
        node: tree_sitter::Node<'_>,
        parent: Option<&str>,
        depth: usize,
        ctx: &mut ExtractCtx<'_>,
        decorators: &[String],
    ) {
        if depth >= MAX_AST_DEPTH {
            ctx.truncated = true;
            return;
        }
        if node.kind() == "decorated_definition" {
            let mut decs = Vec::new();
            let mut cursor = node.walk();
            for ch in node.named_children(&mut cursor) {
                if ch.kind() == "decorator" {
                    let d = normalize_span_without_comments_or_attrs(
                        ctx.src,
                        ch,
                        ch.start_byte(),
                        ch.end_byte(),
                        false,
                    );
                    if is_python_sig_decorator(&d) {
                        decs.push(d);
                    }
                }
            }
            if let Some(def) = node.child_by_field_name("definition") {
                visit_python(def, parent, depth, ctx, &decs);
            }
            return;
        }

        match node.kind() {
            "class_definition" => {
                let name = child_name(node, ctx.src);
                let body = node.child_by_field_name("body");
                let end = body.map_or(node.end_byte(), |b| b.start_byte());
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    false,
                );
                let hdr = hdr.trim_end_matches(':').trim().to_owned();
                if !ctx.record(parent, "class", name, hdr) {
                    return;
                }
                if let Some(body_node) = body {
                    let next_parent = format_qualified(parent, ".", name);
                    walk_children(body_node, Some(&next_parent), None, depth + 1, ctx);
                }
            }
            "function_definition" => {
                let name = child_name(node, ctx.src);
                if name.is_empty() {
                    return;
                }
                let end = node
                    .child_by_field_name("body")
                    .map_or(node.end_byte(), |b| b.start_byte());
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    false,
                );
                let hdr = hdr.trim_end_matches(':').trim();
                let sig = if decorators.is_empty() {
                    hdr.to_owned()
                } else {
                    format!("{} {hdr}", decorators.join(" "))
                };

                if let Some(cls_qname) = parent {
                    if name == "__init__" || name == "__new__" {
                        let cls_bare = cls_qname.rsplit('.').next().unwrap_or(cls_qname);
                        ctx.record_qualified(
                            cls_qname.to_owned(),
                            "class",
                            cls_bare,
                            format!("ctor:{sig}"),
                        );
                        return;
                    }
                    if name.starts_with("__") && name.ends_with("__") {
                        return;
                    }
                    ctx.record(parent, "method", name, sig);
                } else {
                    ctx.record(None, "def", name, sig);
                }
            }
            _ => {}
        }
    }

    fn is_python_sig_decorator(dec: &str) -> bool {
        let bare = dec.trim_start_matches('@');
        let head = bare.split('(').next().unwrap_or(bare).trim();
        matches!(
            head,
            "staticmethod"
                | "classmethod"
                | "property"
                | "cached_property"
                | "functools.cached_property"
                | "abstractmethod"
                | "abc.abstractmethod"
                | "overload"
                | "typing.overload"
        ) || head.ends_with(".setter")
            || head.ends_with(".deleter")
    }

    fn visit_tsjs(
        node: tree_sitter::Node<'_>,
        parent: Option<&str>,
        depth: usize,
        ctx: &mut ExtractCtx<'_>,
        inline_export: Option<&str>,
    ) {
        if depth >= MAX_AST_DEPTH {
            ctx.truncated = true;
            return;
        }
        match node.kind() {
            "export_statement" => {
                let raw = node_text(node, ctx.src);
                let is_default = raw
                    .trim_start()
                    .strip_prefix("export")
                    .is_some_and(|r| r.trim_start().starts_with("default"));
                let tag = if is_default {
                    "export default"
                } else {
                    "export"
                };
                if let Some(decl) = node.child_by_field_name("declaration")
                    && decl.kind() != "export_statement"
                {
                    visit_tsjs(decl, parent, depth, ctx, Some(tag));
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let name = child_name(node, ctx.src);
                let body = node.child_by_field_name("body");
                let end = body.map_or(node.end_byte(), |b| b.start_byte());
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    false,
                );
                let exp = ts_export_tag_for(name, inline_export, ctx);
                let sig = if exp.is_empty() {
                    hdr
                } else {
                    format!("{exp} {hdr}")
                };
                if !ctx.record(parent, "class", name, sig) {
                    return;
                }
                if let Some(body_node) = body {
                    let next_parent = format_qualified(parent, ".", name);
                    walk_children(body_node, Some(&next_parent), None, depth + 1, ctx);
                }
            }
            "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
                let kind = match node.kind() {
                    "interface_declaration" => "interface",
                    "type_alias_declaration" => "type",
                    _ => "enum",
                };
                let name = child_name(node, ctx.src);
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    node.end_byte(),
                    false,
                );
                let exp = ts_export_tag_for(name, inline_export, ctx);
                let sig = if exp.is_empty() {
                    hdr
                } else {
                    format!("{exp} {hdr}")
                };
                ctx.record(parent, kind, name, sig);
            }
            "function_declaration" | "function_signature" | "generator_function_declaration" => {
                let name = child_name(node, ctx.src);
                let end = node
                    .child_by_field_name("body")
                    .map_or(node.end_byte(), |b| b.start_byte());
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    false,
                );
                let hdr = hdr.trim_end_matches(';').trim();
                let exp = ts_export_tag_for(name, inline_export, ctx);
                let sig = if exp.is_empty() {
                    hdr.to_owned()
                } else {
                    format!("{exp} {hdr}")
                };
                ctx.record(parent, "fn", name, sig);
            }
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                let name = child_name(node, ctx.src);
                // ECMAScript `#private` methods cannot be invoked outside their declaring class.
                if name.starts_with('#') {
                    return;
                }
                let end = node
                    .child_by_field_name("body")
                    .map_or(node.end_byte(), |b| b.start_byte());
                let hdr = normalize_span_without_comments_or_attrs(
                    ctx.src,
                    node,
                    node.start_byte(),
                    end,
                    false,
                );
                let hdr = hdr.trim_end_matches(';').trim();
                if name == "constructor" {
                    if let Some(cls_qname) = parent {
                        let cls_bare = cls_qname.rsplit('.').next().unwrap_or(cls_qname);
                        ctx.record_qualified(
                            cls_qname.to_owned(),
                            "class",
                            cls_bare,
                            format!("ctor:{hdr}"),
                        );
                    }
                    return;
                }
                ctx.record(parent, "method", name, hdr.to_owned());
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
                    if !matches!(
                        val.kind(),
                        "arrow_function" | "function_expression" | "function"
                    ) {
                        continue;
                    }
                    let name = child_name(decl, ctx.src);
                    if name.is_empty() {
                        continue;
                    }
                    let decl_ty = decl
                        .child_by_field_name("type")
                        .map(|t| {
                            normalize_span_without_comments_or_attrs(
                                ctx.src,
                                t,
                                t.start_byte(),
                                t.end_byte(),
                                false,
                            )
                        })
                        .unwrap_or_default();
                    let val_end = val
                        .child_by_field_name("body")
                        .map_or(val.end_byte(), |b| b.start_byte());
                    let val_hdr = normalize_span_without_comments_or_attrs(
                        ctx.src,
                        val,
                        val.start_byte(),
                        val_end,
                        false,
                    );
                    let val_hdr = val_hdr.trim_end_matches("=>").trim();
                    let exp = ts_export_tag_for(name, inline_export, ctx);
                    let mut sig = String::new();
                    if !exp.is_empty() {
                        sig.push_str(&exp);
                        sig.push(' ');
                    }
                    sig.push_str("fn ");
                    sig.push_str(name);
                    if !decl_ty.is_empty() {
                        sig.push_str(&decl_ty);
                    }
                    sig.push(' ');
                    sig.push_str(val_hdr);
                    if !ctx.record(parent, "fn", name, sig) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    fn collect_skip_ranges(
        node: tree_sitter::Node<'_>,
        lo: usize,
        hi: usize,
        strip_rust_attrs: bool,
        out: &mut Vec<(usize, usize)>,
    ) {
        let s = node.start_byte();
        let e = node.end_byte();
        if e <= lo || s >= hi {
            return;
        }
        let kind = node.kind();
        if matches!(kind, "comment" | "line_comment" | "block_comment")
            || (strip_rust_attrs && matches!(kind, "attribute_item" | "inner_attribute_item"))
        {
            out.push((s.max(lo), e.min(hi)));
            return;
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            collect_skip_ranges(ch, lo, hi, strip_rust_attrs, out);
        }
    }

    fn normalize_span_without_comments_or_attrs(
        src: &[u8],
        root: tree_sitter::Node<'_>,
        lo: usize,
        hi: usize,
        strip_rust_attrs: bool,
    ) -> String {
        if lo >= hi || hi > src.len() {
            return String::new();
        }
        let mut skips = Vec::new();
        collect_skip_ranges(root, lo, hi, strip_rust_attrs, &mut skips);
        skips.sort_unstable_by_key(|r| r.0);

        let mut raw = String::with_capacity(hi - lo);
        let mut pos = lo;
        for (s, e) in skips {
            if s > pos
                && let Ok(seg) = std::str::from_utf8(&src[pos..s])
            {
                raw.push_str(seg);
                raw.push(' ');
            }
            pos = pos.max(e);
        }
        if pos < hi
            && let Ok(seg) = std::str::from_utf8(&src[pos..hi])
        {
            raw.push_str(seg);
        }
        collapse_signature_tokens(&raw)
    }

    /// Collapse arbitrary whitespace and normalize punctuation/generic spacing + trailing commas so
    /// formatter reflows (`cargo fmt`, `prettier`, `ruff format`) and inline comments inside
    /// generics (`fn f<T /* doc */>(x: Option< Vec<u8> >)`) never trigger false diffs.
    fn collapse_signature_tokens(s: &str) -> String {
        let mut compact = String::with_capacity(s.len());
        let mut pending_space = false;
        for ch in s.chars() {
            if ch.is_whitespace() {
                if !compact.is_empty() {
                    pending_space = true;
                }
                continue;
            }
            if pending_space {
                let prev = compact.chars().next_back().unwrap_or(' ');
                let tight_before = matches!(ch, '(' | ')' | '[' | ']' | ',' | ';' | ':')
                    || (ch == '>' && !matches!(prev, '-' | '='))
                    || (ch == '<' && (prev.is_alphanumeric() || matches!(prev, '_' | ':' | '>')));
                let tight_after = matches!(prev, '(' | '[' | ',' | '<');
                if !tight_before && !tight_after {
                    compact.push(' ');
                }
                pending_space = false;
            }
            if matches!(ch, ')' | ']' | '>') && compact.ends_with(',') {
                compact.pop();
            }
            compact.push(ch);
        }
        compact.trim().to_owned()
    }
}

#[cfg(all(test, feature = "ast"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn rust_syntax_error_bails_immediately_with_zero_false_positives() {
        let before = r#"
pub fn alpha(x: u32) -> u32 { x + 1 }
pub fn beta(y: &str) -> usize { y.len() }
pub fn gamma() -> bool { true }
"#;
        // Missing closing brace on `alpha` swallows subsequent functions in partial recovery.
        let broken_after = r#"
pub fn alpha(x: u32, extra: bool) -> u32 {
    if extra { x + 1 }
pub fn beta(y: &str) -> usize { y.len() }
pub fn gamma() -> bool { true }
"#;
        assert!(
            detect_changed_signatures(Path::new("src/lib.rs"), before, broken_after).is_empty(),
            "syntax error in `after` must circuit-break to empty set"
        );
        assert!(
            detect_changed_signatures(Path::new("src/lib.rs"), broken_after, before).is_empty(),
            "syntax error in `before` must circuit-break to empty set"
        );
    }

    #[test]
    fn rust_body_comments_attrs_and_reflow_do_not_trigger() {
        let before = r#"
/// Doc comment v1
#[inline]
pub fn compute_checksum(buf: &[u8], seed: u64) -> u64 {
    let mut acc = seed;
    for &b in buf {
        acc = acc.wrapping_add(u64::from(b));
    }
    acc
}
pub const LIMIT: usize = 16;
"#;
        let after = r#"
/// Completely rewritten docs!
#[inline(always)]
#[must_use]
pub fn compute_checksum(
    mut bytes: &[u8], // renamed local binding + trailing comma + inline comment
    seed: u64,
) -> u64 {
    bytes.iter().fold(seed, |a, &b| a.wrapping_mul(31).wrapping_add(u64::from(b)))
}
pub const LIMIT: usize = 64;
"#;
        let diff = detect_changed_signatures(Path::new("src/lib.rs"), before, after);
        assert!(
            diff.is_empty(),
            "body/comment/attr/binding-name/const-value changes must not trigger: {diff:?}"
        );
    }

    #[test]
    fn rust_detects_arity_type_visibility_return_and_multi_impl_changes() {
        let before = r#"
pub struct Frame {
    pub id: u32,
}
impl Frame {
    pub fn parse_header(&self, raw: &[u8]) -> Option<usize> {
        Some(raw.len())
    }
}
impl From<u32> for Frame {
    fn from(id: u32) -> Self { Self { id } }
}
impl From<u16> for Frame {
    fn from(id: u16) -> Self { Self { id: u32::from(id) } }
}
"#;
        // Reorder From impls (no-op) + narrow visibility & add param on parse_header.
        let after = r#"
pub struct Frame {
    pub id: u32,
}
impl From<u16> for Frame {
    fn from(id: u16) -> Self { Self { id: u32::from(id) } }
}
impl From<u32> for Frame {
    fn from(id: u32) -> Self { Self { id } }
}
impl Frame {
    pub(crate) fn parse_header(&self, raw: &[u8], strict: bool) -> Option<usize> {
        let _ = strict;
        Some(raw.len())
    }
}
"#;
        let diff = detect_changed_signatures(Path::new("src/frame.rs"), before, after);
        assert_eq!(diff.len(), 1, "{diff:?}");
        assert_eq!(diff[0].name, "parse_header");
        assert_eq!(diff[0].qualified_name, "Frame::parse_header");
        assert_eq!(diff[0].kind, "fn");
        assert_eq!(diff[0].change, SymbolChangeKind::SignatureChanged);
    }

    #[test]
    fn typescript_overloads_exports_arrow_expr_and_constructor_mapping() {
        let before = r#"
export function decodeToken(raw: string): Token;
export function decodeToken(raw: Uint8Array): Token;
export function decodeToken(raw: string | Uint8Array): Token {
    return { ok: Boolean(raw) };
}

const calcScore = (a: number, b: number): number => a + b;
function internalHelper(x: number): number { return x; }
export { calcScore, internalHelper };

export class SessionClient {
    constructor(endpoint: string) {}
    connect(): void {}
}
"#;
        // Reorder overloads + change arrow expression body (both no-ops),
        // remove `internalHelper` from export list (visibility change!),
        // and add required `timeoutMs` param to `SessionClient` constructor (maps to `SessionClient`!).
        let after = r#"
export function decodeToken(raw: Uint8Array): Token;
export function decodeToken(raw: string): Token;
export function decodeToken(raw: string | Uint8Array): Token {
    console.log("updated body");
    return { ok: true };
}

const calcScore = (a: number, b: number): number => a * b + 1;
function internalHelper(x: number): number { return x + 1; }
export { calcScore };

export class SessionClient {
    constructor(endpoint: string, timeoutMs: number) {}
    connect(): void { console.log("hi"); }
}
"#;
        let diff = detect_changed_signatures(Path::new("src/client.ts"), before, after);
        let names: Vec<(&str, &str)> = diff
            .iter()
            .map(|c| (c.name.as_str(), c.kind.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![("internalHelper", "fn"), ("SessionClient", "class")],
            "{diff:?}"
        );
    }

    #[test]
    fn python_multiline_init_maps_to_class_and_skips_dunders() {
        let before = r#"
class WorkerPool:
    def __init__(
        self,
        max_workers: int, # concurrency cap
    ) -> None:
        self.max_workers = max_workers

    def __repr__(self) -> str:
        return "WorkerPool"

    def dispatch_job(self, payload: bytes) -> bool:
        return len(payload) > 0
"#;
        let after = r#"
class WorkerPool:
    def __init__(self, max_workers: int, queue_limit: int) -> None:
        self.max_workers = max_workers
        self.queue_limit = queue_limit

    def __repr__(self, verbose: bool = False) -> str:
        return "WorkerPool()"

    def dispatch_job(self, payload: bytes) -> bool:
        # body-only edit
        return len(payload) > 1
"#;
        let diff = detect_changed_signatures(Path::new("pool.py"), before, after);
        assert_eq!(diff.len(), 1, "{diff:?}");
        assert_eq!(diff[0].name, "WorkerPool");
        assert_eq!(diff[0].kind, "class");
        assert_eq!(diff[0].change, SymbolChangeKind::SignatureChanged);
    }

    #[test]
    fn bulk_deletions_over_three_symbols_do_not_spam_removed() {
        let before = r#"
pub fn one_symbol() {}
pub fn two_symbol() {}
pub fn three_symbol() {}
pub fn four_symbol() {}
"#;
        let after = "pub fn replacement_only() {}\n";
        assert!(
            detect_changed_signatures(Path::new("src/lib.rs"), before, after).is_empty(),
            ">3 deleted symbols in a single file must suppress bulk-removal noise"
        );

        let targeted_after = r#"
pub fn one_symbol_renamed() {}
pub fn two_symbol() {}
pub fn three_symbol() {}
pub fn four_symbol() {}
"#;
        let diff = detect_changed_signatures(Path::new("src/lib.rs"), before, targeted_after);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].name, "one_symbol");
        assert_eq!(diff[0].change, SymbolChangeKind::Removed);
    }

    #[test]
    fn wave1_regressions_ts_multi_export_rust_ref_impl_macro_and_py_cached_property() {
        // 1. TS multiple export aliases + `export default ident` + `#private` skip.
        let ts_before = r#"
function coreHandler(req: Request): Response { return new Response(); }
export { coreHandler as handleA };
export { coreHandler as handleB };
export default coreHandler;
export class Vault {
    #rotateKey(seed: string): void {}
}
"#;
        let ts_after = r#"
function coreHandler(req: Request): Response { return new Response("ok"); }
export { coreHandler as handleA };
export { coreHandler as handleB };
export class Vault {
    #rotateKey(seed: string, force: boolean): void {}
}
"#;
        let ts_diff = detect_changed_signatures(Path::new("src/mod.ts"), ts_before, ts_after);
        assert_eq!(ts_diff.len(), 1, "{ts_diff:?}");
        assert_eq!(ts_diff[0].name, "coreHandler");

        // 2. Rust generic spacing (`Vec< u8 >` vs `Vec<u8>`) & macro body edit -> 0 false positives;
        //    `impl<'a> &'a Widget` method signature change -> tracked; `<T as Assoc>::Item` skipped.
        let rs_before = r#"
pub struct Widget;
impl<'a> &'a Widget {
    pub fn render_badge(&self, data: Vec< u8 >) -> usize { data.len() }
}
macro_rules! make_tag {
    ($x:expr) => { format!("v1:{}", $x) };
}
"#;
        let rs_body_only = r#"
pub struct Widget;
impl<'a> &'a Widget {
    pub fn render_badge(&self, data: Vec<u8>) -> usize { data.len() + 1 }
}
macro_rules! make_tag {
    ($x:expr) => { format!("v2:{}", $x) };
}
"#;
        assert!(
            detect_changed_signatures(Path::new("src/widget.rs"), rs_before, rs_body_only)
                .is_empty()
        );

        let rs_sig_changed = r#"
pub struct Widget;
impl<'a> &'a Widget {
    pub fn render_badge(&self, data: Vec<u8>, compact: bool) -> usize { let _ = compact; data.len() }
}
"#;
        let rs_diff =
            detect_changed_signatures(Path::new("src/widget.rs"), rs_before, rs_sig_changed);
        let rs_names: Vec<&str> = rs_diff.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(rs_names, vec!["render_badge", "make_tag"]);

        // 3. Python `@functools.cached_property` return annotation change.
        let py_before = r#"
import functools
class ConfigLoader:
    @functools.cached_property
    def parsed_schema(self) -> dict:
        return {}
"#;
        let py_after = r#"
import functools
class ConfigLoader:
    @functools.cached_property
    def parsed_schema(self) -> list:
        return []
"#;
        let py_diff = detect_changed_signatures(Path::new("loader.py"), py_before, py_after);
        assert_eq!(py_diff.len(), 1);
        assert_eq!(py_diff[0].name, "parsed_schema");
    }
}

#[cfg(all(test, not(feature = "ast")))]
mod no_ast_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn stub_returns_empty_without_ast_feature() {
        assert!(
            detect_changed_signatures(
                Path::new("src/lib.rs"),
                "pub fn foo(a: i32) {}",
                "pub fn foo(a: i32, b: i32) {}",
            )
            .is_empty()
        );
    }
}
