use super::*;

#[test]
fn glob_subdir_paths_relative_to_cwd_and_feed_read_many() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src/sub")).unwrap();
    fs::write(d.path().join("src/admin.rs"), "pub fn admin() {}\n").unwrap();
    fs::write(d.path().join("src/sub/deep.rs"), "pub fn deep() {}\n").unwrap();
    fs::write(d.path().join("src/notes.txt"), "notes\n").unwrap();
    fs::write(d.path().join("other.rs"), "pub fn other() {}\n").unwrap();

    // 1. Recursive glob under subdir returns cwd-relative POSIX paths.
    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "src",
        "limit": 2000,
        "include_ignored": true
    }))
    .unwrap();
    let res = search(d.path(), Search::Glob(&glob_args), &policy).unwrap();
    let paths: Vec<String> = res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths, vec!["src/admin.rs", "src/sub/deep.rs"]);

    // Feeding glob matches directly to read_one hits 100% without prefixing.
    for (p, expected) in paths.iter().zip(["src/admin.rs", "src/sub/deep.rs"]) {
        let r_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": p,
            "metadata_only": true
        }))
        .unwrap();
        match read_one(d.path(), &r_args, &policy).unwrap() {
            ReadEntry::Metadata(m) => {
                assert_eq!(m.path.to_string_lossy(), expected);
            }
            other => panic!("expected metadata entry for {expected}, got {other:?}"),
        }
    }
    for p in ["src/admin.rs", "src/sub/deep.rs"] {
        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": p })).unwrap();
        let entry = read_one(d.path(), &r_args, &policy).unwrap();
        assert!(matches!(entry, ReadEntry::Text(_)), "expected text for {p}");
    }

    // 2. Glob pattern matching itself remains relative to `root` (`src`), not `cwd`.
    let sub_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sub/*.rs",
        "path": "src"
    }))
    .unwrap();
    let sub = search(d.path(), Search::Glob(&sub_args), &policy).unwrap();
    let sub_paths: Vec<String> = sub
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(sub_paths, vec!["src/sub/deep.rs"]);

    // 3. Formatted output does not duplicate the `src/` prefix.
    let rendered = crate::format::reply(&crate::results::Reply::Glob(res));
    assert!(rendered.contains("\nsrc/admin.rs  ("), "{rendered}");
    assert!(!rendered.contains("src/src/"), "{rendered}");
}

#[test]
fn grep_subdir_paths_and_file_hashes_feed_edit_directly() {
    let d = tempfile::tempdir().unwrap();
    let canon_cwd = fs::canonicalize(d.path()).unwrap();
    let policy = Policy::unrestricted_for_test(&canon_cwd);
    fs::create_dir_all(canon_cwd.join("src/sub")).unwrap();
    fs::write(
        canon_cwd.join("src/admin.rs"),
        "const TAG: &str = \"needle_a\";\n",
    )
    .unwrap();
    fs::write(
        canon_cwd.join("src/sub/foo.rs"),
        "const TAG: &str = \"needle_b\";\n",
    )
    .unwrap();
    fs::write(
        canon_cwd.join("root_only.rs"),
        "const TAG: &str = \"needle_root\";\n",
    )
    .unwrap();

    // Pass canonicalized cwd (which carries `\\?\` on Windows) to exercise verbatim-cwd joins.
    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "needle_",
        "path": "src"
    }))
    .unwrap();
    let res = search(&canon_cwd, Search::Grep(&grep_args), &policy).unwrap();
    let rendered = crate::format::reply(&crate::results::Reply::Grep(res.clone()));
    assert!(rendered.contains("=== src/admin.rs (v="), "{rendered}");
    assert!(!rendered.contains("src/src/"), "{rendered}");
    let paths: Vec<String> = res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(paths, vec!["src/admin.rs", "src/sub/foo.rs"]);

    for p in &paths {
        let h = res
            .file_hashes
            .get(p)
            .unwrap_or_else(|| panic!("missing file_hashes entry for {p}: {:?}", res.file_hashes));
        assert_eq!(h.len(), changes::WIRE_HASH_LEN);

        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": p })).unwrap();
        let ReadEntry::Text(tf) = read_one(d.path(), &r_args, &policy).unwrap() else {
            panic!("expected text for {p}");
        };
        assert_eq!(tf.sha256.len(), changes::WIRE_HASH_LEN);
        assert!(
            tf.sha256.starts_with(h.as_str()),
            "grep short hash {h} must be prefix of read wire hash {}",
            tf.sha256
        );

        let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": p,
            "old_string": "needle_",
            "new_string": "patched_",
            "expected_sha256": h
        }))
        .unwrap();
        let planned = plan_edit(d.path(), &edit_args, &policy).unwrap();
        let receipt = changes::execute(&planned, false).unwrap();
        assert_eq!(receipt.files.len(), 1);
    }

    // Grep's `glob` filter stays relative to `root` (`src`), while output paths stay relative to `cwd`.
    let sub_grep: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "glob": "sub/*.rs",
        "path": "src"
    }))
    .unwrap();
    let sub = search(d.path(), Search::Grep(&sub_grep), &policy).unwrap();
    let sub_paths: Vec<String> = sub
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(sub_paths, vec!["src/sub/foo.rs"]);
    assert!(sub.file_hashes.contains_key("src/sub/foo.rs"));

    // files_only and context modes both preserve cwd-relative paths and matching file_hashes.
    let fo_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "path": "src",
        "files_only": true
    }))
    .unwrap();
    let fo = search(&canon_cwd, Search::Grep(&fo_args), &policy).unwrap();
    let fo_paths: Vec<String> = fo
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(fo_paths, vec!["src/admin.rs", "src/sub/foo.rs"]);
    assert!(fo.file_hashes.contains_key("src/admin.rs"));
    assert!(fo.file_hashes.contains_key("src/sub/foo.rs"));

    let ctx_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "patched_",
        "path": "src",
        "context": 1
    }))
    .unwrap();
    let ctx = search(&canon_cwd, Search::Grep(&ctx_args), &policy).unwrap();
    assert_eq!(ctx.matches.len(), 2);
    assert!(ctx.matches.iter().all(|m| m.snippet.is_some()));
    assert!(ctx.file_hashes.contains_key("src/admin.rs"));
}

#[test]
fn grep_single_file_path_relative_to_cwd_and_hashes() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src/sub")).unwrap();
    fs::write(d.path().join("src/sub/foo.rs"), "fn target_fn() {}\n").unwrap();

    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_fn",
        "path": "src/sub/foo.rs"
    }))
    .unwrap();
    let res = search(d.path(), Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(res.matches.len(), 1);
    assert_eq!(res.matches[0].path.to_string_lossy(), "src/sub/foo.rs");
    let h = res
        .file_hashes
        .get("src/sub/foo.rs")
        .expect("file_hashes entry for single-file grep");
    let full = hash(b"fn target_fn() {}\n");
    assert_eq!(h.as_str(), changes::wire_hash(&full));

    // Single-file grep with `glob: "*.rs"` still matches against filename relative to `root`.
    let glob_filtered: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "target_fn",
        "glob": "*.rs",
        "path": "src/sub/foo.rs"
    }))
    .unwrap();
    let res2 = search(d.path(), Search::Grep(&glob_filtered), &policy).unwrap();
    assert_eq!(res2.matches.len(), 1);
    assert_eq!(res2.matches[0].path.to_string_lossy(), "src/sub/foo.rs");
}

#[test]
fn search_outside_cwd_sibling_dir_and_file_feed_read_and_hashes() {
    let parent = tempfile::tempdir().unwrap();
    let cwd = parent.path().join("ws");
    let sibling = parent.path().join("sibling");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(sibling.join("nested")).unwrap();
    fs::write(sibling.join("a.rs"), "const S: &str = \"sibling_hit_a\";\n").unwrap();
    fs::write(
        sibling.join("nested/b.rs"),
        "const S: &str = \"sibling_hit_b\";\n",
    )
    .unwrap();

    let policy = Policy::unrestricted_for_test(parent.path());

    // 1. Glob in sibling dir outside cwd returns usable paths for read_many.
    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "../sibling"
    }))
    .unwrap();
    let g_res = search(&cwd, Search::Glob(&glob_args), &policy).unwrap();
    assert_eq!(g_res.matches.len(), 2);
    let glob_paths: Vec<String> = g_res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    for p in &glob_paths {
        assert!(
            !p.starts_with(r"\\?\"),
            "must not leak verbatim prefix: {p}"
        );
        assert!(
            Path::new(p).is_absolute(),
            "outside-cwd path must be absolute: {p}"
        );
    }
    assert_eq!(glob_paths.len(), 2);
    for p in &glob_paths {
        let r_args: ReadArgs = serde_json::from_value(serde_json::json!({
            "path": p,
            "metadata_only": true
        }))
        .unwrap();
        let entry = read_one(&cwd, &r_args, &policy).unwrap();
        assert!(
            matches!(entry, ReadEntry::Metadata(_)),
            "all sibling glob paths must be readable: {entry:?}"
        );
    }

    // 2. Grep in sibling dir populates file_hashes and feeds read_one + plan_edit.
    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sibling_hit_",
        "path": "../sibling"
    }))
    .unwrap();
    let gr = search(&cwd, Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(gr.matches.len(), 2);
    assert_eq!(gr.file_hashes.len(), 2);
    for m in &gr.matches {
        let key = m.path.to_string_lossy();
        assert!(
            !key.contains('\\') || key.starts_with(r"\\?\"),
            "m.path must be normalized consistently: {key}"
        );
        let h = gr
            .file_hashes
            .get(key.as_ref())
            .unwrap_or_else(|| panic!("missing sibling file_hash for {key}: {:?}", gr.file_hashes));
        let r_args: crate::operation::ReadArgs =
            serde_json::from_value(serde_json::json!({ "path": key.as_ref() })).unwrap();
        let ReadEntry::Text(tf) = read_one(&cwd, &r_args, &policy).unwrap() else {
            panic!("expected text for {key}");
        };
        assert!(tf.sha256.starts_with(h.as_str()));

        let edit_args: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
            "path": key.as_ref(),
            "old_string": "sibling_hit_",
            "new_string": "sibling_ok_",
            "expected_sha256": h
        }))
        .unwrap();
        let planned = plan_edit(&cwd, &edit_args, &policy).unwrap();
        let preview = changes::execute(&planned, true).unwrap();
        assert_eq!(preview.files.len(), 1);
    }

    // 3. Single-file grep outside cwd also populates file_hashes.
    let single_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sibling_hit_b",
        "path": "../sibling/nested/b.rs"
    }))
    .unwrap();
    let sr = search(&cwd, Search::Grep(&single_args), &policy).unwrap();
    assert_eq!(sr.matches.len(), 1);
    let skey = sr.matches[0].path.to_string_lossy();
    assert!(Path::new(skey.as_ref()).is_absolute(), "{skey}");
    assert!(!skey.contains('\\') || skey.starts_with(r"\\?\"), "{skey}");
    assert!(
        sr.file_hashes.contains_key(skey.as_ref()),
        "{:?}",
        sr.file_hashes
    );
}

#[test]
fn search_default_path_omitted_preserves_cwd_relative_behavior() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::create_dir_all(d.path().join("src")).unwrap();
    fs::write(d.path().join("top.rs"), "fn mark() {}\n").unwrap();
    fs::write(d.path().join("src/inner.rs"), "fn mark() {}\n").unwrap();

    let glob_args: GlobArgs =
        serde_json::from_value(serde_json::json!({ "pattern": "**/*.rs" })).unwrap();
    let g_res = search(d.path(), Search::Glob(&glob_args), &policy).unwrap();
    let g_paths: Vec<String> = g_res
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(g_paths, vec!["src/inner.rs", "top.rs"]);

    let grep_args: GrepArgs =
        serde_json::from_value(serde_json::json!({ "pattern": "mark" })).unwrap();
    let gr = search(d.path(), Search::Grep(&grep_args), &policy).unwrap();
    let gr_paths: Vec<String> = gr
        .matches
        .iter()
        .map(|m| m.path.to_string_lossy().into_owned())
        .collect();
    assert_eq!(gr_paths, vec!["src/inner.rs", "top.rs"]);
    assert!(gr.file_hashes.contains_key("src/inner.rs"));
    assert!(gr.file_hashes.contains_key("top.rs"));
}

#[cfg(unix)]
#[test]
fn search_symlinked_cwd_returns_cwd_relative_paths_and_hashes() {
    let parent = tempfile::tempdir().unwrap();
    let real_ws = parent.path().join("real_ws");
    fs::create_dir_all(real_ws.join("src")).unwrap();
    fs::write(real_ws.join("src/mod.rs"), "pub fn sym_hit() {}\n").unwrap();

    let sym_ws = parent.path().join("sym_ws");
    std::os::unix::fs::symlink(&real_ws, &sym_ws).unwrap();
    let policy = Policy::unrestricted_for_test(parent.path());

    let glob_args: GlobArgs = serde_json::from_value(serde_json::json!({
        "pattern": "**/*.rs",
        "path": "src"
    }))
    .unwrap();
    let g_res = search(&sym_ws, Search::Glob(&glob_args), &policy).unwrap();
    assert_eq!(g_res.matches.len(), 1);
    assert_eq!(g_res.matches[0].path.to_string_lossy(), "src/mod.rs");

    let grep_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "sym_hit",
        "path": "src"
    }))
    .unwrap();
    let gr = search(&sym_ws, Search::Grep(&grep_args), &policy).unwrap();
    assert_eq!(gr.matches.len(), 1);
    assert_eq!(gr.matches[0].path.to_string_lossy(), "src/mod.rs");
    assert!(gr.file_hashes.contains_key("src/mod.rs"));
}

#[cfg(feature = "ast")]
#[test]
fn edit_symbol_rust_single_qualified_batch_and_leading_doc_comments() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let src = "\
/// Leading doc line 1
/// Leading doc line 2
pub fn helper() -> i32 {
    0
}

pub struct Foo;

impl Foo {
    pub fn bar(&self) -> i32 {
        1
    }

    pub fn baz(&self) -> i32 {
        2
    }
}
";
    let p = d.path().join("lib.rs");
    fs::write(&p, src).unwrap();

    // Single symbol replacement including contiguous leading `///` doc comments.
    let doc_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "symbol": "helper",
        "new_string": "/// Updated doc\npub fn helper() -> i32 {\n    42\n}",
        "expected_sha256": hash(src.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &doc_edit, &policy).unwrap(), false).unwrap();
    let after_doc = fs::read_to_string(&p).unwrap();
    assert!(!after_doc.contains("Leading doc line 1"), "{after_doc}");
    assert!(!after_doc.contains("Leading doc line 2"), "{after_doc}");
    assert!(
        after_doc.contains("/// Updated doc\npub fn helper() -> i32 {\n    42\n}"),
        "{after_doc}"
    );
    assert!(after_doc.contains("pub fn bar(&self) -> i32 {\n        1\n    }"));

    // Qualified impl method replacement (`Foo::bar`).
    let qual_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "symbol": "Foo::bar",
        "new_string": "    pub fn bar(&self) -> i32 {\n        10\n    }",
        "expected_sha256": hash(after_doc.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &qual_edit, &policy).unwrap(), false).unwrap();
    let after_qual = fs::read_to_string(&p).unwrap();
    assert!(
        after_qual.contains("pub fn bar(&self) -> i32 {\n        10\n    }"),
        "{after_qual}"
    );
    assert!(
        after_qual.contains("pub fn baz(&self) -> i32 {\n        2\n    }"),
        "{after_qual}"
    );

    // Multi-symbol batch edit in one atomic edit call.
    let batch_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "lib.rs",
        "expected_sha256": hash(after_qual.as_bytes()),
        "edits": [
            {
                "symbol": "Foo::bar",
                "new_string": "    pub fn bar(&self) -> i32 {\n        100\n    }"
            },
            {
                "symbol": "Foo::baz",
                "new_string": "    pub fn baz(&self) -> i32 {\n        200\n    }"
            }
        ]
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &batch_edit, &policy).unwrap(), false).unwrap();
    let after_batch = fs::read_to_string(&p).unwrap();
    assert!(after_batch.contains("100"), "{after_batch}");
    assert!(after_batch.contains("200"), "{after_batch}");
    assert!(after_batch.contains("/// Updated doc"), "{after_batch}");
}

#[cfg(feature = "ast")]
#[test]
fn edit_symbol_python_ts_js_markdown_and_toml() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());

    // Python class method `MyClass.render`
    let py = "class MyClass:\n    def render(self):\n        return 'old'\n\n    def other(self):\n        return 'keep'\n";
    fs::write(d.path().join("view.py"), py).unwrap();
    let py_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "view.py",
        "symbol": "MyClass.render",
        "new_string": "    def render(self):\n        return 'new'",
        "expected_sha256": hash(py.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &py_edit, &policy).unwrap(), false).unwrap();
    let py_after = fs::read_to_string(d.path().join("view.py")).unwrap();
    assert!(py_after.contains("return 'new'"), "{py_after}");
    assert!(py_after.contains("return 'keep'"), "{py_after}");

    // TypeScript class method + function
    let ts = "export function greet(): string {\n    return 'hi';\n}\n\nexport class Panel {\n    show(): string {\n        return 'old';\n    }\n}\n";
    fs::write(d.path().join("panel.ts"), ts).unwrap();
    let ts_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "panel.ts",
        "symbol": "Panel.show",
        "new_string": "    show(): string {\n        return 'shown';\n    }",
        "expected_sha256": hash(ts.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &ts_edit, &policy).unwrap(), false).unwrap();
    let ts_after = fs::read_to_string(d.path().join("panel.ts")).unwrap();
    assert!(ts_after.contains("return 'shown';"), "{ts_after}");
    assert!(ts_after.contains("return 'hi';"), "{ts_after}");

    // JavaScript function
    let js = "function compute(x) {\n    return x + 1;\n}\nfunction keep() {\n    return 0;\n}\n";
    fs::write(d.path().join("calc.js"), js).unwrap();
    let js_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "calc.js",
        "symbol": "compute",
        "new_string": "function compute(x) {\n    return x * 2;\n}",
        "expected_sha256": hash(js.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &js_edit, &policy).unwrap(), false).unwrap();
    let js_after = fs::read_to_string(d.path().join("calc.js")).unwrap();
    assert!(js_after.contains("return x * 2;"), "{js_after}");
    assert!(js_after.contains("return 0;"), "{js_after}");

    // Markdown heading section (`## Section` -> outline symbol name `Section`)
    let md = "# Title\n\n## Section\nold body\n\n## Next\nkeep body\n";
    fs::write(d.path().join("notes.md"), md).unwrap();
    let md_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "notes.md",
        "symbol": "Section",
        "new_string": "## Section\nnew body\n",
        "expected_sha256": hash(md.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &md_edit, &policy).unwrap(), false).unwrap();
    let md_after = fs::read_to_string(d.path().join("notes.md")).unwrap();
    assert!(md_after.contains("new body"), "{md_after}");
    assert!(!md_after.contains("old body"), "{md_after}");
    assert!(md_after.contains("## Next\nkeep body"), "{md_after}");

    // TOML table section (`[section]` -> outline symbol name `section`)
    let toml = "[package]\nname = \"demo\"\n\n[section]\nvalue = 1\n\n[other]\nkeep = true\n";
    fs::write(d.path().join("config.toml"), toml).unwrap();
    let toml_edit: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "config.toml",
        "symbol": "section",
        "new_string": "[section]\nvalue = 99\n",
        "expected_sha256": hash(toml.as_bytes())
    }))
    .unwrap();
    changes::execute(&plan_edit(d.path(), &toml_edit, &policy).unwrap(), false).unwrap();
    let toml_after = fs::read_to_string(d.path().join("config.toml")).unwrap();
    assert!(toml_after.contains("value = 99"), "{toml_after}");
    assert!(toml_after.contains("[other]\nkeep = true"), "{toml_after}");
}

#[cfg(feature = "ast")]
#[test]
fn edit_symbol_errors_and_mutual_exclusion() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    let src = "\
pub struct Alpha;
impl Alpha {
    pub fn render(&self) -> i32 { 1 }
}
pub struct Beta;
impl Beta {
    pub fn render(&self) -> i32 { 2 }
}
";
    fs::write(d.path().join("dup.rs"), src).unwrap();
    let sha = hash(src.as_bytes());

    // Ambiguous symbol name -> Code::AmbiguousMatch
    let ambig: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "symbol": "render",
        "new_string": "    pub fn render(&self) -> i32 { 9 }",
        "expected_sha256": sha
    }))
    .unwrap();
    let err = plan_edit(d.path(), &ambig, &policy).err().unwrap();
    assert_eq!(err.code, Code::AmbiguousMatch, "{err:?}");

    // Missing symbol -> Code::NotFound
    let missing: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "symbol": "does_not_exist",
        "new_string": "fn x() {}",
        "expected_sha256": sha
    }))
    .unwrap();
    let err = plan_edit(d.path(), &missing, &policy).err().unwrap();
    assert_eq!(err.code, Code::NotFound, "{err:?}");

    // Nested/overlapping symbol ranges in batch edit -> Code::InvalidArguments
    let overlap: crate::operation::EditArgs = serde_json::from_value(serde_json::json!({
        "path": "dup.rs",
        "expected_sha256": sha,
        "edits": [
            { "symbol": "impl:Alpha", "new_string": "impl Alpha {}" },
            { "symbol": "Alpha::render", "new_string": "pub fn render(&self) -> i32 { 3 }" }
        ]
    }))
    .unwrap();
    let err = plan_edit(d.path(), &overlap, &policy).err().unwrap();
    assert_eq!(err.code, Code::InvalidArguments, "{err:?}");
    assert!(
        err.message.to_ascii_lowercase().contains("overlap"),
        "{}",
        err.message
    );

    // Mutual exclusion & empty/whitespace symbol -> Code::InvalidArguments
    let invalid_cases = [
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "old_string": "render", "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "start_line": 1, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "end_line": 3, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "Alpha::render", "replace_all": true, "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "", "new_string": "x"
        }),
        serde_json::json!({
            "path": "dup.rs", "symbol": "   \t  ", "new_string": "x"
        }),
    ];
    for (i, payload) in invalid_cases.iter().enumerate() {
        let args: crate::operation::EditArgs = serde_json::from_value(payload.clone()).unwrap();
        let err = plan_edit(d.path(), &args, &policy).err().unwrap();
        assert_eq!(
            err.code,
            Code::InvalidArguments,
            "case {i} payload={payload}: {err:?}"
        );
    }
}

#[cfg(feature = "ast")]
#[test]
fn grep_include_symbols_multilang_default_and_unsupported() {
    let d = tempfile::tempdir().unwrap();
    let policy = Policy::unrestricted_for_test(d.path());
    fs::write(
        d.path().join("hand.rs"),
        "pub struct Hand;\nimpl Hand {\n    pub fn open(&self) {\n        let k = \"SYM_NEEDLE\";\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        d.path().join("view.py"),
        "class MyClass:\n    def render(self):\n        return \"SYM_NEEDLE\"\n",
    )
    .unwrap();
    fs::write(
        d.path().join("panel.ts"),
        "class Panel {\n    show() {\n        return \"SYM_NEEDLE\";\n    }\n}\n",
    )
    .unwrap();
    fs::write(
        d.path().join("readme.md"),
        "# Top\n\n## Section\nContains SYM_NEEDLE here.\n",
    )
    .unwrap();
    fs::write(d.path().join("plain.txt"), "just SYM_NEEDLE text\n").unwrap();
    fs::write(d.path().join("blob.unknown"), "raw SYM_NEEDLE data\n").unwrap();

    // include_symbols: true
    let with_sym: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "SYM_NEEDLE",
        "include_symbols": true
    }))
    .unwrap();
    let found = search(d.path(), Search::Grep(&with_sym), &policy).unwrap();
    assert_eq!(found.matches.len(), 6, "{:?}", found.matches);

    let sym_for = |name: &str| {
        found
            .matches
            .iter()
            .find(|m| m.path.to_string_lossy() == name)
            .unwrap_or_else(|| panic!("missing match for {name}"))
            .enclosing_symbol
            .as_deref()
    };
    assert_eq!(sym_for("hand.rs"), Some("Hand::open"));
    assert_eq!(sym_for("view.py"), Some("MyClass.render"));
    assert_eq!(sym_for("panel.ts"), Some("Panel.show"));
    assert_eq!(sym_for("readme.md"), Some("Section"));
    assert_eq!(sym_for("plain.txt"), None);
    assert_eq!(sym_for("blob.unknown"), None);

    // v0.4.2 passive AST roadmap: <= 20 matches auto-attach enclosing_symbol on supported languages
    // under the `ast` feature; unsupported files still omit enclosing_symbol from JSON.
    let default_args: GrepArgs = serde_json::from_value(serde_json::json!({
        "pattern": "SYM_NEEDLE"
    }))
    .unwrap();
    let default_found = search(d.path(), Search::Grep(&default_args), &policy).unwrap();
    assert_eq!(default_found.matches.len(), 6);
    let serialized = serde_json::to_value(&default_found).unwrap();
    for m in serialized["matches"].as_array().unwrap() {
        let path = m["path"].as_str().unwrap_or("");
        if path.ends_with("plain.txt") || path.ends_with("blob.unknown") {
            assert!(
                m.get("enclosing_symbol").is_none(),
                "enclosing_symbol must not be serialized when None: {m}"
            );
        }
    }
}
