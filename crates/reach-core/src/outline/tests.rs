use super::*;

#[test]
fn extracts_markdown_and_toml_outlines() {
    let md =
        "# Title\nintro\n## Section A\nbody a\n```md\n# Not A Heading\n```\n## Section B\nbody b\n";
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
        def_lines: vec![],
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

#[cfg(feature = "ast")]
mod r3_fix_e_tests {
    use super::*;

    #[test]
    fn decorated_python_function_tags_def_line_not_decorator() {
        let src = "@app.route(\"/health\")\ndef health():\n    return True\n";
        let parsed = extract(Path::new("app.py"), src).expect("parse py");
        assert_eq!(enclosing_symbol_with_span(&parsed, 1), None);
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 2).as_deref(),
            Some("def fn health (L2-3)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 3).as_deref(),
            Some("fn health (L2-3)")
        );
    }

    #[test]
    fn multiline_decorated_python_function_preserves_outer_span_and_tags_def_line() {
        let src = "@app.route(\n    \"/health\",\n    methods=[\"GET\"],\n)\ndef health():\n    return True\n";
        let parsed = extract(Path::new("app.py"), src).expect("parse py");
        assert_eq!(parsed.symbols[0].start_line, 1);
        assert_eq!(parsed.symbols[0].end_line, 6);
        assert_eq!(parsed.def_lines[0], 5);
        assert_eq!(
            resolve_symbol_in(Path::new("app.py"), src, &parsed, "health").expect("resolve"),
            (1, 6)
        );
        assert_eq!(enclosing_symbol_with_span(&parsed, 1), None);
        assert_eq!(enclosing_symbol_with_span(&parsed, 4), None);
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 5).as_deref(),
            Some("def fn health (L5-6)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 6).as_deref(),
            Some("fn health (L5-6)")
        );
    }

    #[test]
    fn decorated_python_method_inside_class_falls_back_to_class_on_decorator() {
        let src = "class Foo:\n    @staticmethod\n    def bar():\n        return 1\n";
        let parsed = extract(Path::new("foo.py"), src).expect("parse py");
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 2).as_deref(),
            Some("class Foo (L1-4)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 3).as_deref(),
            Some("def method Foo.bar (L3-4)")
        );
        assert_eq!(
            enclosing_symbol_with_span(&parsed, 4).as_deref(),
            Some("method Foo.bar (L3-4)")
        );
    }
}
