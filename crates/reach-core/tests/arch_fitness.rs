//! Architecture fitness tests enforcing Reach MCP v2.0.x invariants via `syn` AST & `toml`.
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use syn::punctuated::Punctuated;
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, Expr, File, Item, Meta, Stmt, Token};

const PROD_LINE_BUDGET: usize = 1800;
const LEGACY_LINE_WHITELIST: &[(&str, usize)] = &[];
const WINDOWS_PTY_FORBIDDEN_MODS: &[&str] = &["engine", "code_mode", "jobs", "http"];

/// Zero-tolerance ceiling for `.expect(` calls in non-test production Rust code across the workspace.
/// Production code must propagate errors via `Result` rather than introducing `.expect(`; never increase this ceiling.
const PROD_EXPECT_RATCHET: &[(&str, usize)] = &[
    ("crates/reach-core/src", 0),
    ("crates/reach-connect/src", 0),
];

fn src_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn workspace_crate_src_roots() -> Vec<(&'static str, PathBuf)> {
    let ws = workspace_root();
    vec![
        ("crates/reach-core/src", ws.join("crates/reach-core/src")),
        (
            "crates/reach-connect/src",
            ws.join("crates/reach-connect/src"),
        ),
    ]
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    collect_files_with_ext(dir, "rs", out);
}

fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("path must be under root")
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn is_excluded_from_scan(rel: &str) -> bool {
    if rel.ends_with("/tests.rs") || rel == "tests.rs" || rel.ends_with("_tests.rs") {
        return true;
    }
    let mut parts = rel.split('/');
    let _file = parts.next_back();
    parts.any(|dir| dir == "tests" || dir.ends_with("_tests"))
}

/// Computes the exact production line count of a Rust source file using `syn` AST token spans,
/// masking out lines covered by top-level `#[cfg(test)]` / `#[cfg(all(test, ...))]` items
/// regardless of attribute whitespace or whether a test module appears mid-file or at EOF.
fn prod_line_count(content: &str) -> usize {
    let total_lines = content.lines().count();
    if total_lines == 0 {
        return 0;
    }
    let ast: File = syn::parse_file(content).expect("valid Rust syntax in production file");
    let mut is_prod = vec![true; total_lines];
    for item in &ast.items {
        if !has_cfg_test_attr(item_attrs(item)) {
            continue;
        }
        let mut iter = item.to_token_stream().into_iter();
        let Some(first) = iter.next() else {
            continue;
        };
        let start_line = first.span().start().line;
        let end_line = iter
            .last()
            .map_or_else(|| first.span().end().line, |t| t.span().end().line);
        if start_line >= 1 && end_line >= start_line {
            let lo = start_line - 1;
            let hi = end_line.min(total_lines);
            for slot in &mut is_prod[lo..hi] {
                *slot = false;
            }
        }
    }
    is_prod.into_iter().filter(|&keep| keep).count()
}

fn meta_requires_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(p) => p.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|nested| nested.iter().any(meta_requires_test)),
        _ => false,
    }
}

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<Meta>()
                .is_ok_and(|meta| meta_requires_test(&meta))
    })
}

fn retain_punctuated<T, P: Default>(
    punct: &mut Punctuated<T, P>,
    mut keep: impl FnMut(&T) -> bool,
) {
    let old = std::mem::take(punct);
    for item in old {
        if keep(&item) {
            punct.push(item);
        }
    }
}

macro_rules! match_attrs {
    ($val:expr, $ty:ident :: { $($v:ident),+ }) => {
        match $val { $( $ty::$v(n) => &n.attrs, )+ _ => &[] }
    };
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match_attrs!(item, Item::{
        Const, Enum, ExternCrate, Fn, ForeignMod, Impl, Macro, Mod,
        Static, Struct, Trait, TraitAlias, Type, Union, Use
    })
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match_attrs!(expr, Expr::{
        Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const,
        Continue, Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match,
        MethodCall, Paren, Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try,
        TryBlock, Tuple, Unary, Unsafe, While, Yield
    })
}

fn stmt_has_cfg_test(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(l) => has_cfg_test_attr(&l.attrs),
        Stmt::Item(i) => has_cfg_test_attr(item_attrs(i)),
        Stmt::Expr(e, _) => has_cfg_test_attr(expr_attrs(e)),
        Stmt::Macro(m) => has_cfg_test_attr(&m.attrs),
    }
}

struct CfgTestStripper;

impl VisitMut for CfgTestStripper {
    fn visit_file_mut(&mut self, node: &mut File) {
        node.items.retain(|i| !has_cfg_test_attr(item_attrs(i)));
        visit_mut::visit_file_mut(self, node);
    }

    fn visit_item_mod_mut(&mut self, node: &mut syn::ItemMod) {
        if let Some((_, items)) = &mut node.content {
            items.retain(|i| !has_cfg_test_attr(item_attrs(i)));
        }
        visit_mut::visit_item_mod_mut(self, node);
    }

    fn visit_item_impl_mut(&mut self, node: &mut syn::ItemImpl) {
        node.items.retain(|item| {
            let attrs: &[Attribute] = match item {
                syn::ImplItem::Const(i) => &i.attrs,
                syn::ImplItem::Fn(i) => &i.attrs,
                syn::ImplItem::Type(i) => &i.attrs,
                syn::ImplItem::Macro(i) => &i.attrs,
                _ => &[],
            };
            !has_cfg_test_attr(attrs)
        });
        visit_mut::visit_item_impl_mut(self, node);
    }

    fn visit_item_trait_mut(&mut self, node: &mut syn::ItemTrait) {
        node.items.retain(|item| {
            let attrs: &[Attribute] = match item {
                syn::TraitItem::Const(i) => &i.attrs,
                syn::TraitItem::Fn(i) => &i.attrs,
                syn::TraitItem::Type(i) => &i.attrs,
                syn::TraitItem::Macro(i) => &i.attrs,
                _ => &[],
            };
            !has_cfg_test_attr(attrs)
        });
        visit_mut::visit_item_trait_mut(self, node);
    }

    fn visit_fields_named_mut(&mut self, node: &mut syn::FieldsNamed) {
        retain_punctuated(&mut node.named, |f| !has_cfg_test_attr(&f.attrs));
        visit_mut::visit_fields_named_mut(self, node);
    }

    fn visit_fields_unnamed_mut(&mut self, node: &mut syn::FieldsUnnamed) {
        retain_punctuated(&mut node.unnamed, |f| !has_cfg_test_attr(&f.attrs));
        visit_mut::visit_fields_unnamed_mut(self, node);
    }

    fn visit_item_enum_mut(&mut self, node: &mut syn::ItemEnum) {
        retain_punctuated(&mut node.variants, |v| !has_cfg_test_attr(&v.attrs));
        visit_mut::visit_item_enum_mut(self, node);
    }

    fn visit_expr_match_mut(&mut self, node: &mut syn::ExprMatch) {
        node.arms.retain(|a| !has_cfg_test_attr(&a.attrs));
        visit_mut::visit_expr_match_mut(self, node);
    }

    fn visit_block_mut(&mut self, node: &mut syn::Block) {
        node.stmts.retain(|s| !stmt_has_cfg_test(s));
        visit_mut::visit_block_mut(self, node);
    }

    fn visit_expr_mut(&mut self, node: &mut Expr) {
        if has_cfg_test_attr(expr_attrs(node)) {
            *node = syn::parse_quote!(());
            return;
        }
        visit_mut::visit_expr_mut(self, node);
    }
}

/// Parses `prod_src` into a `syn::File`, strips all `#[cfg(test)]` AST nodes, and returns the
/// pure-production `TokenStream` (comments and string literals already tokenized, spans preserved).
fn parse_non_test_prod_tokens(prod_src: &str) -> TokenStream {
    let mut ast: File = syn::parse_file(prod_src).expect("valid Rust syntax in production file");
    CfgTestStripper.visit_file_mut(&mut ast);
    ast.into_token_stream()
}

fn top_level_modules(root: &Path) -> BTreeSet<String> {
    let mut mods = BTreeSet::new();
    for entry in fs::read_dir(root).expect("failed to read src/") {
        let entry = entry.expect("failed to read dir entry");
        let path = entry.path();
        if path.is_dir() {
            if path.join("mod.rs").is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name != "tests"
                && !name.ends_with("_tests")
            {
                mods.insert(name.to_owned());
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && !matches!(stem, "lib" | "main" | "tests")
            && !stem.ends_with("_tests")
        {
            mods.insert(stem.to_owned());
        }
    }
    mods
}

fn top_mod_of(rel: &str) -> String {
    if let Some((dir, _)) = rel.split_once('/') {
        dir.to_owned()
    } else {
        rel.strip_suffix(".rs").unwrap_or(rel).to_owned()
    }
}

fn is_double_colon(tokens: &[TokenTree], idx: usize) -> bool {
    matches!(
        (tokens.get(idx), tokens.get(idx + 1)),
        (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
            if p1.as_char() == ':' && p2.as_char() == ':'
    )
}

fn record_crate_dep(
    name: String,
    known: &BTreeSet<String>,
    self_mod: &str,
    deps: &mut BTreeSet<String>,
) {
    if name != self_mod && known.contains(&name) {
        deps.insert(name);
    }
}

fn scan_tokens_for_crate_deps(
    stream: TokenStream,
    known: &BTreeSet<String>,
    self_mod: &str,
    deps: &mut BTreeSet<String>,
) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Ident(id) if id == "crate" && is_double_colon(&tokens, i + 1) => {
                match tokens.get(i + 3) {
                    Some(TokenTree::Ident(mod_id)) => {
                        record_crate_dep(mod_id.to_string(), known, self_mod, deps);
                        i += 4;
                        continue;
                    }
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                        let mut at_item_start = true;
                        for tt in g.stream() {
                            match tt {
                                TokenTree::Punct(p) if p.as_char() == ',' => at_item_start = true,
                                TokenTree::Ident(sub) if at_item_start => {
                                    record_crate_dep(sub.to_string(), known, self_mod, deps);
                                    at_item_start = false;
                                }
                                _ => at_item_start = false,
                            }
                        }
                        i += 4;
                        continue;
                    }
                    _ => {}
                }
            }
            TokenTree::Group(g) => scan_tokens_for_crate_deps(g.stream(), known, self_mod, deps),
            _ => {}
        }
        i += 1;
    }
}

fn extract_crate_deps(
    prod_src: &str,
    known: &BTreeSet<String>,
    self_mod: &str,
    deps: &mut BTreeSet<String>,
) {
    scan_tokens_for_crate_deps(parse_non_test_prod_tokens(prod_src), known, self_mod, deps);
}

fn tarjan_nontrivial_sccs(graph: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    struct State<'a> {
        graph: &'a BTreeMap<String, BTreeSet<String>>,
        index: usize,
        indices: BTreeMap<String, usize>,
        lowlink: BTreeMap<String, usize>,
        on_stack: BTreeSet<String>,
        stack: Vec<String>,
        sccs: Vec<Vec<String>>,
    }

    impl State<'_> {
        fn strongconnect(&mut self, v: &str) {
            let v_idx = self.index;
            self.index += 1;
            self.indices.insert(v.to_owned(), v_idx);
            self.lowlink.insert(v.to_owned(), v_idx);
            self.stack.push(v.to_owned());
            self.on_stack.insert(v.to_owned());

            if let Some(neighbors) = self.graph.get(v) {
                for w in neighbors {
                    if !self.indices.contains_key(w) {
                        self.strongconnect(w);
                        let w_low = self.lowlink[w];
                        let v_low = self.lowlink.get_mut(v).unwrap();
                        *v_low = (*v_low).min(w_low);
                    } else if self.on_stack.contains(w) {
                        let w_idx = self.indices[w];
                        let v_low = self.lowlink.get_mut(v).unwrap();
                        *v_low = (*v_low).min(w_idx);
                    }
                }
            }

            if self.lowlink[v] == v_idx {
                let mut scc = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack.remove(&w);
                    let done = w == v;
                    scc.push(w);
                    if done {
                        break;
                    }
                }
                if scc.len() > 1 {
                    scc.sort();
                    self.sccs.push(scc);
                }
            }
        }
    }

    let mut state = State {
        graph,
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        on_stack: BTreeSet::new(),
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for node in graph.keys() {
        if !state.indices.contains_key(node) {
            state.strongconnect(node);
        }
    }
    state.sccs.sort();
    state.sccs
}

#[test]
fn arch_module_dag_is_acyclic() {
    for (label, root) in workspace_crate_src_roots() {
        assert!(root.is_dir(), "expected crate src dir at {label}");
        let known = top_level_modules(&root);
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);

        let mut graph: BTreeMap<String, BTreeSet<String>> =
            known.iter().map(|m| (m.clone(), BTreeSet::new())).collect();

        for path in files {
            let rel = rel_posix(&root, &path);
            if is_excluded_from_scan(&rel) || rel == "lib.rs" || rel == "main.rs" {
                continue;
            }
            let self_mod = top_mod_of(&rel);
            if !known.contains(&self_mod) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let deps = graph.entry(self_mod.clone()).or_default();
            extract_crate_deps(&content, &known, &self_mod, deps);
        }

        let cycles = tarjan_nontrivial_sccs(&graph);
        assert!(
            cycles.is_empty(),
            "{label}: top-level module dependency cycles detected: {cycles:?}"
        );
    }
}

#[test]
fn arch_prod_file_line_budget() {
    let whitelist: BTreeMap<&str, usize> = LEGACY_LINE_WHITELIST.iter().copied().collect();
    let mut violations = Vec::new();

    for (label, root) in workspace_crate_src_roots() {
        assert!(root.is_dir(), "expected crate src dir at {label}");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);

        for path in files {
            let rel = rel_posix(&root, &path);
            if is_excluded_from_scan(&rel) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let line_count = prod_line_count(&content);
            let budget = whitelist
                .get(rel.as_str())
                .copied()
                .unwrap_or(PROD_LINE_BUDGET);
            if line_count > budget {
                violations.push(format!(
                    "{label}/{rel}: {line_count} prod lines (limit {budget})"
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "production file line budget violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn arch_js_helpers_no_hardcoded_mutating_list() {
    let path = src_root().join("code_mode/js/03_tools.js");
    assert!(
        path.is_file(),
        "expected modular JS helper file to exist at {}",
        path.display()
    );
    let content = fs::read_to_string(&path).expect("failed to read 03_tools.js");
    assert!(
        !content.contains("MUTATING_OR_EXEC_TOOLS = new Set([")
            && !content.contains("MUTATING_OR_EXEC_TOOLS = new NativeSet(["),
        "src/code_mode/js/03_tools.js must not hardcode MUTATING_OR_EXEC_TOOLS; inject from Rust OperationKind SSOT"
    );
    assert!(
        content.contains("function wrapTools(mutatingOrExecTools)"),
        "src/code_mode/js/03_tools.js must accept mutatingOrExecTools from Rust host"
    );
}

#[test]
fn arch_windows_pty_boundary_clean() {
    let wp_root = src_root().join("windows_pty");
    if !wp_root.is_dir() {
        return;
    }
    let mut files = Vec::new();
    collect_rs_files(&wp_root, &mut files);

    let known_mods = top_level_modules(&src_root());
    let mut violations = Vec::new();
    for path in files {
        let content = fs::read_to_string(&path).expect("failed to read windows_pty file");
        let mut deps = BTreeSet::new();
        extract_crate_deps(&content, &known_mods, "windows_pty", &mut deps);
        for forbidden in WINDOWS_PTY_FORBIDDEN_MODS {
            if deps.contains(*forbidden) {
                violations.push(format!(
                    "{}: references forbidden crate::{forbidden}",
                    path.display()
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "src/windows_pty boundary violations:\n{}",
        violations.join("\n")
    );
}

#[derive(Debug, Default)]
struct ProdPanicScan {
    forbidden: Vec<(usize, &'static str)>,
    expects: Vec<usize>,
}

fn skip_token_turbofish(tokens: &[TokenTree], idx: usize) -> usize {
    if is_double_colon(tokens, idx)
        && matches!(tokens.get(idx + 2), Some(TokenTree::Punct(p)) if p.as_char() == '<')
    {
        let mut depth = 1usize;
        let mut p = idx + 3;
        while p < tokens.len() && depth > 0 {
            if let TokenTree::Punct(punct) = &tokens[p] {
                match punct.as_char() {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => {}
                }
            }
            p += 1;
        }
        return p;
    }
    idx
}

fn scan_token_panics(stream: TokenStream, scan: &mut ProdPanicScan) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Punct(p) if p.as_char() == '.' => {
                if let Some(TokenTree::Ident(id)) = tokens.get(i + 1) {
                    let after = skip_token_turbofish(&tokens, i + 2);
                    if let Some(TokenTree::Group(g)) = tokens.get(after)
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let line = id.span().start().line;
                        match id.to_string().as_str() {
                            "unwrap" => scan.forbidden.push((line, ".unwrap()")),
                            "unwrap_unchecked" => scan.forbidden.push((line, ".unwrap_unchecked(")),
                            "expect" => scan.expects.push(line),
                            _ => {}
                        }
                        // Recurse into call arguments without re-triggering on `id`.
                        scan_token_panics(g.stream(), scan);
                        i = after + 1;
                        continue;
                    }
                }
            }
            TokenTree::Ident(id) => {
                let preceded_by_dot =
                    i > 0 && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == '.');
                if !preceded_by_dot {
                    let name = id.to_string();
                    let line = id.span().start().line;
                    if matches!(tokens.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                        && let Some(TokenTree::Group(g)) = tokens.get(i + 2)
                    {
                        let kind = match name.as_str() {
                            "panic" => Some("panic!"),
                            "todo" => Some("todo!"),
                            "unimplemented" => Some("unimplemented!"),
                            _ => None,
                        };
                        if let Some(k) = kind {
                            scan.forbidden.push((line, k));
                        }
                        scan_token_panics(g.stream(), scan);
                        i += 3;
                        continue;
                    } else if name == "panic_any" {
                        let after = skip_token_turbofish(&tokens, i + 1);
                        if let Some(TokenTree::Group(g)) = tokens.get(after)
                            && g.delimiter() == Delimiter::Parenthesis
                        {
                            scan.forbidden.push((line, "panic_any("));
                            scan_token_panics(g.stream(), scan);
                            i = after + 1;
                            continue;
                        }
                    }
                }
            }
            TokenTree::Group(g) => scan_token_panics(g.stream(), scan),
            _ => {}
        }
        i += 1;
    }
}

fn scan_prod_panics_and_expects(content: &str) -> ProdPanicScan {
    let tokens = parse_non_test_prod_tokens(content);
    let mut scan = ProdPanicScan::default();
    scan_token_panics(tokens, &mut scan);
    scan
}

#[test]
fn arch_no_prod_unwrap() {
    let ratchet: BTreeMap<&str, usize> = PROD_EXPECT_RATCHET.iter().copied().collect();
    let mut violations = Vec::new();
    let mut ratchet_violations = Vec::new();

    for (label, root) in workspace_crate_src_roots() {
        assert!(root.is_dir(), "expected crate src dir at {label}");
        let max_expects = *ratchet
            .get(label)
            .unwrap_or_else(|| panic!("missing PROD_EXPECT_RATCHET entry for {label}"));
        let mut crate_expects = Vec::new();

        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);

        for path in files {
            let rel = rel_posix(&root, &path);
            if is_excluded_from_scan(&rel) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let raw_lines: Vec<&str> = content.lines().collect();
            let scan = scan_prod_panics_and_expects(&content);
            for (line_no, kind) in scan.forbidden {
                let snippet = raw_lines
                    .get(line_no.saturating_sub(1))
                    .map(|s| s.trim())
                    .unwrap_or("");
                violations.push(format!("{label}/{rel}:{line_no} [{kind}]: {snippet}"));
            }
            for line_no in scan.expects {
                let snippet = raw_lines
                    .get(line_no.saturating_sub(1))
                    .map(|s| s.trim())
                    .unwrap_or("");
                crate_expects.push(format!("{label}/{rel}:{line_no}: {snippet}"));
            }
        }

        if crate_expects.len() > max_expects {
            ratchet_violations.push(format!(
                "{label}: {} production `.expect(` calls exceed ratchet ceiling {max_expects}:\n  {}",
                crate_expects.len(),
                crate_expects.join("\n  ")
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "production `.unwrap()` / `.unwrap_unchecked(` / `panic!` / `todo!` / `unimplemented!` calls are forbidden:\n{}",
        violations.join("\n")
    );
    assert!(
        ratchet_violations.is_empty(),
        "production `.expect(` ratchet exceeded (propagate via Result instead of adding `.expect(`):\n{}",
        ratchet_violations.join("\n")
    );

    // Self-check AST scanner catches multi-line, turbofish, panic_any, cr#"..."#, and same-line #[cfg(test)]!
    let synthetic = concat!(
        "fn ok() {\n",
        "    let _ = \"panic!(1) .unwrap() todo!() unimplemented!() .expect(1)\";\n",
        "    let _ = r#\"panic!(\"raw\")\"#;\n",
        "    let _ = cr#\"a \"panic!(1)\" b\"#;\n",
        "    // panic!(\"comment\") .unwrap()\n",
        "    let a = Some(1).unwrap_or(2);\n",
        "    my_panic!(a);\n",
        "}\n",
        "fn bad(x: Option<i32>) {\n",
        "    #[cfg(test)] let _ = Some(1).unwrap();\n",
        "    let _ = x\n",
        "        .unwrap\n",
        "        ();\n",
        "    #[cfg(test)] { panic!(\"same-line test block\"); }\n",
        "    let _ = x.unwrap::<i32>();\n",
        "    let _ = unsafe { x.unwrap_unchecked() };\n",
        "    std::panic![\"boom\"];\n",
        "    std::panic::panic_any(\"boom2\");\n",
        "    todo! ();\n",
        "    unimplemented! { \"later\" };\n",
        "    let _ = x.expect(\"legacy\");\n",
        "    let _ = x.expect::<&str>(\"legacy2\");\n",
        "}\n",
        "#[cfg(test)]\n",
        "fn helper_only_for_tests() { panic!(\"allowed in test item\"); }\n",
        "struct Holder {\n",
        "    #[cfg(test)]\n",
        "    field_a: Option<u64>,\n",
        "    #[cfg(test)]\n",
        "    field_b: Option<u64>\n",
        "}\n",
        "fn after_cfg_test_struct_fields(v: Option<i32>) { let _ = v.unwrap(); }\n",
        "#[cfg(test)]\n",
        "mod tests {\n",
        "    #[test] fn t() { Some(1).unwrap(); todo!(); }\n",
        "}\n",
    );
    let self_scan = scan_prod_panics_and_expects(synthetic);
    let kinds: Vec<&str> = self_scan.forbidden.iter().map(|(_, k)| *k).collect();
    assert_eq!(
        kinds,
        vec![
            ".unwrap()",
            ".unwrap()",
            ".unwrap_unchecked(",
            "panic!",
            "panic_any(",
            "todo!",
            "unimplemented!",
            ".unwrap()"
        ],
        "scanner self-check mismatch: {self_scan:?}"
    );
    assert_eq!(self_scan.expects, vec![21, 22]);
}

#[test]
fn arch_js_file_line_budget() {
    let ws = workspace_root();
    let targets = [
        ("crates/reach-core/src/code_mode/js", "js"),
        ("web/js", "js"),
        ("web/css", "css"),
    ];

    let mut violations = Vec::new();
    for (rel_dir, ext) in targets {
        let dir = ws.join(rel_dir);
        assert!(
            dir.is_dir(),
            "expected budgeted asset directory to exist at {rel_dir}"
        );
        let mut entries = Vec::new();
        collect_files_with_ext(&dir, ext, &mut entries);
        assert!(
            !entries.is_empty(),
            "expected at least one .{ext} file under {rel_dir}"
        );

        for path in entries {
            let rel = rel_posix(&ws, &path);
            let content = fs::read_to_string(&path).expect("failed to read JS/CSS file");
            let line_count = content.lines().count();
            if line_count > PROD_LINE_BUDGET {
                violations.push(format!(
                    "{rel}: {line_count} lines (limit {PROD_LINE_BUDGET})"
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "JS/CSS file line budget violations:\n{}",
        violations.join("\n")
    );
}

fn collect_dep_table(tbl: &toml::Table, deps: &mut BTreeSet<String>) {
    for (key, val) in tbl {
        deps.insert(key.clone());
        if let Some(pkg) = val
            .as_table()
            .and_then(|t| t.get("package"))
            .and_then(toml::Value::as_str)
        {
            deps.insert(pkg.to_owned());
        }
    }
}

fn parse_cargo_toml_dep_names(content: &str) -> BTreeSet<String> {
    let doc: toml::Table = content.parse().expect("valid Cargo.toml");
    let mut deps = BTreeSet::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(toml::Value::as_table) {
            collect_dep_table(tbl, &mut deps);
        }
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for target_cfg in targets.values().filter_map(toml::Value::as_table) {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(tbl) = target_cfg.get(section).and_then(toml::Value::as_table) {
                    collect_dep_table(tbl, &mut deps);
                }
            }
        }
    }
    deps
}

#[test]
fn arch_workspace_crates_decoupled() {
    let ws = workspace_root();
    let core_toml = fs::read_to_string(ws.join("crates/reach-core/Cargo.toml"))
        .expect("failed to read crates/reach-core/Cargo.toml");
    let connect_toml = fs::read_to_string(ws.join("crates/reach-connect/Cargo.toml"))
        .expect("failed to read crates/reach-connect/Cargo.toml");

    let core_deps = parse_cargo_toml_dep_names(&core_toml);
    let connect_deps = parse_cargo_toml_dep_names(&connect_toml);

    assert!(
        !core_deps.contains("reach-connect"),
        "reach-core must not depend on reach-connect; found deps: {core_deps:?}"
    );
    let forbidden_connect_deps = [
        "reach-core",
        "reach-mcp",
        "axum",
        "v8",
        "tree-sitter",
        "tree-sitter-rust",
        "tree-sitter-python",
        "tree-sitter-typescript",
        "tree-sitter-javascript",
        "portable-pty",
        "vt100",
        "rmcp",
        "aws-lc-rs",
        "aws-lc-sys",
        "native-tls",
        "rustls-pemfile",
        "ed25519-dalek",
        "hmac",
        "sha2",
        "sha1",
    ];
    for forbidden in forbidden_connect_deps {
        assert!(
            !connect_deps.contains(forbidden),
            "reach-connect must not depend on `{forbidden}`; found deps: {connect_deps:?}"
        );
    }

    // Self-check parser catches all TOML rename syntaxes: table, dotted-key, and inline table.
    let synthetic = concat!(
        "[dependencies.sneaky]\npackage = \"reach-core\"\npath = \"../reach-core\"\n",
        "[dependencies]\n",
        "dotted.package = \"reach-mcp\"\n",
        "inline = { path = \"../my-package\", version = \"1\", package = \"v8\" }\n",
    );
    let parsed = parse_cargo_toml_dep_names(synthetic);
    for expected in ["reach-core", "reach-mcp", "v8"] {
        assert!(
            parsed.contains(expected),
            "parser missed renamed dep `{expected}`: {parsed:?}"
        );
    }
}

#[test]
fn arch_mid_file_cfg_test_mod_does_not_hide_trailing_prod_code() {
    let synthetic = concat!(
        "pub fn head_ok() -> i32 { 1 }\n",
        "#[ cfg ( test ) ]\n",
        "mod mid_tests {\n",
        "    #[test]\n",
        "    fn allowed_test_unwrap() { let _ = Some(1).unwrap(); }\n",
        "}\n",
        "pub fn tail_prod_violation() -> i32 {\n",
        "    Some(2).unwrap()\n",
        "}\n",
    );
    let scan = scan_prod_panics_and_expects(synthetic);
    assert_eq!(
        scan.forbidden,
        vec![(8, ".unwrap()")],
        "AST scanner must ignore mid-file #[cfg(test)] mod while catching trailing prod .unwrap()"
    );
    // Total 9 lines minus 5 lines of #[ cfg ( test ) ] mod mid_tests = 4 prod lines.
    assert_eq!(prod_line_count(synthetic), 4);
}

fn discover_cargo_integration_test_binaries(tests_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(tests_dir) else {
        return Vec::new();
    };
    let mut bins = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            bins.push(format!("{stem}.rs"));
        } else if path.is_dir()
            && path.join("main.rs").is_file()
            && let Some(name) = path.file_name().and_then(|s| s.to_str())
        {
            bins.push(format!("{name}/main.rs"));
        }
    }
    bins.sort();
    bins
}

#[test]
fn arch_integration_test_binary_budget() {
    let ws = workspace_root();
    let budgets = [
        ("crates/reach-core/tests", 5usize),
        ("crates/reach-connect/tests", 2usize),
    ];
    for (rel_dir, max_bins) in budgets {
        let dir = ws.join(rel_dir);
        let bins = discover_cargo_integration_test_binaries(&dir);
        assert!(
            !bins.is_empty(),
            "expected integration test binaries under {rel_dir}"
        );
        assert!(
            bins.len() <= max_bins,
            "{rel_dir}: {} integration test binaries exceed budget {max_bins} (add submodules under existing consolidated suites instead of adding top-level binaries that re-link V8): {bins:?}",
            bins.len()
        );
    }
}

fn scan_tokens_for_env_temp_dir(stream: TokenStream, lines: &mut Vec<usize>) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Ident(id) if id == "temp_dir" => {
                let preceded_by_colon = i >= 2 && is_double_colon(&tokens, i - 2);
                let followed_by_call = matches!(
                    tokens.get(i + 1),
                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                );
                // Catch `std::env::temp_dir()`, `env::temp_dir()`, or imported `use std::env::temp_dir; temp_dir()`
                let preceded_by_dot =
                    i > 0 && matches!(&tokens[i - 1], TokenTree::Punct(p) if p.as_char() == '.');
                if followed_by_call && !preceded_by_dot {
                    let is_fn_def =
                        i > 0 && matches!(&tokens[i - 1], TokenTree::Ident(kw) if kw == "fn");
                    if preceded_by_colon || !is_fn_def {
                        // Distinguish zero-arg `temp_dir()` (`std::env::temp_dir()`) from local helpers `temp_dir("tag")`
                        if let Some(TokenTree::Group(g)) = tokens.get(i + 1)
                            && (preceded_by_colon || g.stream().is_empty())
                        {
                            lines.push(id.span().start().line);
                        }
                    }
                }
            }
            TokenTree::Group(g) => scan_tokens_for_env_temp_dir(g.stream(), lines),
            _ => {}
        }
        i += 1;
    }
}

fn extract_cfg_test_item_tokens(content: &str) -> TokenStream {
    let ast: File = syn::parse_file(content).expect("valid Rust syntax");
    let mut out = TokenStream::new();
    for item in &ast.items {
        if has_cfg_test_attr(item_attrs(item)) {
            item.to_tokens(&mut out);
        } else if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            for sub in inner {
                if has_cfg_test_attr(item_attrs(sub)) {
                    sub.to_tokens(&mut out);
                }
            }
        }
    }
    out
}

#[test]
fn arch_no_raw_env_temp_dir_in_tests() {
    let ws = workspace_root();
    let mut violations = Vec::new();

    // 1. Scan all integration test files under crates/*/tests/**
    for rel_tests in ["crates/reach-core/tests", "crates/reach-connect/tests"] {
        let dir = ws.join(rel_tests);
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);
        for path in files {
            let rel = rel_posix(&ws, &path);
            let content = fs::read_to_string(&path).expect("read integration test file");
            let ast: File = syn::parse_file(&content).expect("parse integration test file");
            let mut hits = Vec::new();
            scan_tokens_for_env_temp_dir(ast.into_token_stream(), &mut hits);
            for line_no in hits {
                violations.push(format!("{rel}:{line_no}"));
            }
        }
    }

    // 2. Scan all pure test files and inline #[cfg(test)] items under crates/*/src/**
    for (label, root) in workspace_crate_src_roots() {
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        for path in files {
            let rel = rel_posix(&root, &path);
            let content = fs::read_to_string(&path).expect("read crate source file");
            let tokens = if is_excluded_from_scan(&rel) {
                let ast: File = syn::parse_file(&content).expect("parse test source file");
                ast.into_token_stream()
            } else {
                extract_cfg_test_item_tokens(&content)
            };
            let mut hits = Vec::new();
            scan_tokens_for_env_temp_dir(tokens, &mut hits);
            for line_no in hits {
                violations.push(format!("{label}/{rel}:{line_no}"));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "raw `std::env::temp_dir()` in tests leaks directories into %TEMP% on panic; use `tempfile::tempdir()` instead:\n{}",
        violations.join("\n")
    );

    // Self-check AST scanner catches qualified & imported `temp_dir()` while ignoring comments/strings/fn temp_dir("tag")
    let synthetic: File = syn::parse_file(concat!(
        "fn temp_dir(_tag: &str) -> i32 { 0 }\n",
        "fn ok() { let _ = \"std::env::temp_dir()\"; let _ = temp_dir(\"x\"); }\n",
        "fn bad1() { let _ = std::env::temp_dir().join(\"leak\"); }\n",
        "fn bad2() { use std::env::temp_dir; let _ = temp_dir(); }\n",
    ))
    .expect("parse synthetic");
    let mut self_hits = Vec::new();
    scan_tokens_for_env_temp_dir(synthetic.into_token_stream(), &mut self_hits);
    assert_eq!(self_hits, vec![3, 4]);
}
