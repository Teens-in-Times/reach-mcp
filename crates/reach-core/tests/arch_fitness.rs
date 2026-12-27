//! Pure-`std` architecture fitness tests enforcing Reach MCP v2.0.x invariants.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const PROD_LINE_BUDGET: usize = 1200;

/// Legacy files temporarily allowed above `PROD_LINE_BUDGET`.
/// Each entry stores `(path_relative_to_src, max_allowed_prod_lines)`.
const LEGACY_LINE_WHITELIST: &[(&str, usize)] = &[];

const WINDOWS_PTY_FORBIDDEN_MODS: &[&str] = &["engine", "code_mode", "jobs", "http"];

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

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("path must be under src/")
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn is_excluded_from_dag_scan(rel: &str) -> bool {
    if rel.ends_with("/tests.rs") || rel == "tests.rs" || rel.ends_with("_tests.rs") {
        return true;
    }
    let mut parts = rel.split('/');
    let _file = parts.next_back();
    parts.any(|dir| dir == "tests" || dir.ends_with("_tests"))
}

fn is_excluded_from_prod_scan(rel: &str) -> bool {
    is_excluded_from_dag_scan(rel)
}

fn is_inline_test_mod_header(lines: &[&str], idx: usize) -> bool {
    let line = lines[idx];
    if !(line.starts_with("#[cfg(test)]") || line.starts_with("#[cfg(all(test,")) {
        return false;
    }
    for next in lines.iter().skip(idx + 1) {
        let trimmed = next.trim();
        if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
            continue;
        }
        return trimmed.starts_with("mod ") && trimmed.contains('{');
    }
    false
}

/// Returns the production portion of a Rust source file (everything before the
/// first unindented `#[cfg(test)]` / `#[cfg(all(test,` that opens an inline test module).
fn prod_source(content: &str) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let mut end = lines.len();
    for (i, _) in lines.iter().enumerate() {
        if is_inline_test_mod_header(&lines, i) {
            end = i;
            break;
        }
    }
    lines[..end].join("\n")
}

/// Conservatively strips `//` line comments, nested `/* */` block comments,
/// quoted string literals `"..."`, and raw string literals `r#"..."#`.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // Line comment
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment (nested)
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"..." or r#"..."# (preceded by non-ident char)
        if bytes[i] == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                i = j + 1;
                while i < len {
                    if bytes[i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && i + 1 + matched < len
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            break;
                        }
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Quoted string literal
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        // Char literal (avoid confusing '"' with string start)
        if bytes[i] == b'\'' && i + 2 < len {
            if bytes[i + 1] == b'\\' && i + 3 < len && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            if bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }

        out.push(bytes[i] as char);
        i += 1;
    }

    out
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
            && stem != "lib"
            && stem != "main"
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

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_ident(bytes: &[u8], start: usize) -> (String, usize) {
    let mut end = start;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    let ident = String::from_utf8_lossy(&bytes[start..end]).into_owned();
    (ident, end)
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Parses a `crate::{ ... }` group, recording only top-level module identifiers.
fn collect_group_top_mods(
    bytes: &[u8],
    mut i: usize,
    known: &BTreeSet<String>,
    self_mod: &str,
    deps: &mut BTreeSet<String>,
) -> usize {
    let mut expect_top_ident = true;
    while i < bytes.len() {
        i = skip_ws(bytes, i);
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'}' => {
                i += 1;
                break;
            }
            b',' => {
                i += 1;
                expect_top_ident = true;
            }
            b'{' => {
                // Skip nested `{ ... }` groups belonging to an already-recorded top-level module.
                let mut depth = 1usize;
                i += 1;
                while i < bytes.len() && depth > 0 {
                    match bytes[i] {
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                expect_top_ident = false;
            }
            b if expect_top_ident && (b.is_ascii_alphabetic() || b == b'_') => {
                let (ident, next) = parse_ident(bytes, i);
                if ident != self_mod && known.contains(&ident) {
                    deps.insert(ident);
                }
                i = next;
                expect_top_ident = false;
            }
            _ => {
                i += 1;
            }
        }
    }
    i
}

fn extract_crate_deps(
    stripped: &str,
    known: &BTreeSet<String>,
    self_mod: &str,
    deps: &mut BTreeSet<String>,
) {
    let bytes = stripped.as_bytes();
    let needle = b"crate::";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle && (i == 0 || !is_ident_char(bytes[i - 1])) {
            let mut j = skip_ws(bytes, i + needle.len());
            if j < bytes.len() && bytes[j] == b'{' {
                i = collect_group_top_mods(bytes, j + 1, known, self_mod, deps);
                continue;
            }
            if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                let (ident, next) = parse_ident(bytes, j);
                if ident != self_mod && known.contains(&ident) {
                    deps.insert(ident);
                }
                j = next;
            }
            i = j;
            continue;
        }
        i += 1;
    }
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

    impl<'a> State<'a> {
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
                        if w_low < *v_low {
                            *v_low = w_low;
                        }
                    } else if self.on_stack.contains(w) {
                        let w_idx = self.indices[w];
                        let v_low = self.lowlink.get_mut(v).unwrap();
                        if w_idx < *v_low {
                            *v_low = w_idx;
                        }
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
            if is_excluded_from_dag_scan(&rel) || rel == "lib.rs" || rel == "main.rs" {
                continue;
            }
            let self_mod = top_mod_of(&rel);
            if !known.contains(&self_mod) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let prod = prod_source(&content);
            let stripped = strip_comments_and_strings(&prod);
            let deps = graph.entry(self_mod.clone()).or_default();
            extract_crate_deps(&stripped, &known, &self_mod, deps);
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
            if is_excluded_from_prod_scan(&rel) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let prod = prod_source(&content);
            let line_count = if prod.is_empty() {
                0
            } else {
                prod.lines().count()
            };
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
        let prod = prod_source(&content);
        let stripped = strip_comments_and_strings(&prod);
        let mut deps = BTreeSet::new();
        extract_crate_deps(&stripped, &known_mods, "windows_pty", &mut deps);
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

/// Strips individual `#[cfg(test)]` / `#[cfg(all(test, ...))]` items (functions,
/// impls, modules, statements) from comment/string-stripped production source while
/// preserving line numbers.
fn strip_cfg_test_items(stripped: &str) -> String {
    let lines: Vec<&str> = stripped.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(all(test,") {
            out.push("");
            i += 1;
            // Skip any chained attributes on the same item.
            while i < lines.len() {
                let t = lines[i].trim();
                if t.is_empty() || t.starts_with("#[") {
                    out.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            // Skip the item body: either brace-delimited `{ ... }` or terminated by `;`.
            let mut brace_depth = 0usize;
            let mut saw_brace = false;
            while i < lines.len() {
                let line = lines[i];
                out.push("");
                for b in line.bytes() {
                    if b == b'{' {
                        brace_depth += 1;
                        saw_brace = true;
                    } else if b == b'}' {
                        brace_depth = brace_depth.saturating_sub(1);
                    }
                }
                i += 1;
                if saw_brace && brace_depth == 0 {
                    break;
                }
                if !saw_brace && line.contains(';') {
                    break;
                }
            }
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

#[test]
fn arch_no_prod_unwrap() {
    let mut violations = Vec::new();
    for (label, root) in workspace_crate_src_roots() {
        assert!(root.is_dir(), "expected crate src dir at {label}");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);

        for path in files {
            let rel = rel_posix(&root, &path);
            if is_excluded_from_prod_scan(&rel) {
                continue;
            }
            let content = fs::read_to_string(&path).expect("failed to read source file");
            let prod = prod_source(&content);
            let stripped = strip_comments_and_strings(&prod);
            let non_test = strip_cfg_test_items(&stripped);
            for (idx, line) in non_test.lines().enumerate() {
                if line.contains(".unwrap()") || line.contains(".unwrap_unchecked(") {
                    violations.push(format!("{label}/{rel}:{}: {}", idx + 1, line.trim()));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "production `.unwrap()` / `.unwrap_unchecked(` calls are forbidden:\n{}",
        violations.join("\n")
    );
}

#[test]
fn arch_js_file_line_budget() {
    let js_dir = src_root().join("code_mode/js");
    if !js_dir.is_dir() {
        return;
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&js_dir)
        .expect("failed to read src/code_mode/js")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("js"))
        .collect();
    entries.sort();

    let mut violations = Vec::new();
    for path in entries {
        let rel = rel_posix(&src_root(), &path);
        let content = fs::read_to_string(&path).expect("failed to read JS runtime file");
        let line_count = content.lines().count();
        if line_count > PROD_LINE_BUDGET {
            violations.push(format!(
                "src/{rel}: {line_count} lines (limit {PROD_LINE_BUDGET})"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "JS runtime file line budget violations:\n{}",
        violations.join("\n")
    );
}

/// Extracts the `package = "..."` value from an inline TOML table `{ ... }` without being
/// fooled by `"package"` substrings inside quoted string values like `path = "../my-package"`.
fn extract_inline_table_package(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
        } else if ch == ',' {
            parts.push(&inner[start..idx]);
            start = idx + 1;
        }
    }
    parts.push(&inner[start..]);
    for entry in parts {
        if let Some((k, v)) = entry.split_once('=')
            && k.trim().trim_matches(['"', '\'']) == "package"
        {
            let pkg = v.trim().trim_matches(['"', '\'']).trim();
            if !pkg.is_empty() {
                return Some(pkg.to_owned());
            }
        }
    }
    None
}

/// Extracts dependency crate names declared in `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, and `[target.*.dependencies]` sections of a Cargo.toml file.
fn parse_cargo_toml_dep_names(content: &str) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut in_dep_section = false;
    let mut in_dep_table = false;
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1].trim();
            in_dep_section = *header == "dependencies"
                || *header == "dev-dependencies"
                || *header == "build-dependencies"
                || header.ends_with(".dependencies")
                || header.ends_with(".dev-dependencies")
                || header.ends_with(".build-dependencies");
            in_dep_table = false;
            // Also handle `[dependencies.foo]` / `[target.'...'.dependencies.foo]` table syntax.
            for marker in [
                ".dependencies.",
                ".dev-dependencies.",
                ".build-dependencies.",
            ] {
                if let Some((_, name)) = header.split_once(marker) {
                    let clean = name.trim_matches(['"', '\'', ' ']);
                    if !clean.is_empty() {
                        deps.insert(clean.to_owned());
                    }
                    in_dep_section = false;
                    in_dep_table = true;
                }
            }
            for prefix in ["dependencies.", "dev-dependencies.", "build-dependencies."] {
                if let Some(name) = header.strip_prefix(prefix) {
                    let clean = name.trim_matches(['"', '\'', ' ']);
                    if !clean.is_empty() {
                        deps.insert(clean.to_owned());
                    }
                    in_dep_section = false;
                    in_dep_table = true;
                }
            }
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim().trim_matches(['"', '\'']);
            if in_dep_section {
                if !key.is_empty() {
                    deps.insert(key.to_owned());
                }
                // Catch dotted-key renames like `alias.package = "reach-core"`.
                if let Some((_, last_seg)) = key.rsplit_once('.')
                    && last_seg.trim().trim_matches(['"', '\'']) == "package"
                {
                    let pkg = rhs.trim().trim_matches(['"', '\'']).trim();
                    if !pkg.is_empty() {
                        deps.insert(pkg.to_owned());
                    }
                }
                // Catch renamed packages in inline tables like `foo = { path = "../my-package", package = "reach-core" }`.
                if let Some(pkg) = extract_inline_table_package(rhs) {
                    deps.insert(pkg);
                }
            } else if in_dep_table && key == "package" {
                let pkg = rhs.trim().trim_matches(['"', '\'']).trim();
                if !pkg.is_empty() {
                    deps.insert(pkg.to_owned());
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
        "v8",
        "tree-sitter",
        "tree-sitter-rust",
        "tree-sitter-python",
        "tree-sitter-typescript",
        "tree-sitter-javascript",
        "portable-pty",
        "vt100",
        "axum",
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
