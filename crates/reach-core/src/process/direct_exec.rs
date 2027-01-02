//! Conservative Windows direct-executable fast path (`CreateProcessW` bypass) for simple,
//! metacharacter-free `.exe` command strings, plus CPython `-I`/`-E` isolated-mode `-X utf8`
//! injection (`v0.6.0` Pillar 1 §4.1–4.2).
#![cfg_attr(not(windows), allow(dead_code))]

use crate::config::ShellKind;
use std::collections::BTreeMap;
#[cfg(any(windows, test))]
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

/// Maximum command byte length considered for direct `.exe` bypass.
const MAX_DIRECT_CMD_BYTES: usize = 8_192;

/// Prepared direct-execution target (`CreateProcessW` without spawning `pwsh.exe`/`cmd.exe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectExecPlan {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
}

/// Optional Node `.cmd` shim resolution tuple `(node_exe_path, prefix_args)`.
#[cfg(any(windows, test))]
pub(crate) struct ResolvedNodeShim {
    pub(crate) node_exe: PathBuf,
    pub(crate) prefix_args: Vec<String>,
}

/// Returns `true` when `REACH_NO_DIRECT_EXEC` disables the string `.exe` fast path.
pub(crate) fn is_direct_exec_disabled(extra_env: &BTreeMap<String, String>) -> bool {
    let is_truthy = |v: &str| {
        let t = v.trim();
        t == "1"
            || t.eq_ignore_ascii_case("true")
            || t.eq_ignore_ascii_case("yes")
            || t.eq_ignore_ascii_case("on")
    };
    if let Some((_, val)) = extra_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("REACH_NO_DIRECT_EXEC"))
    {
        return is_truthy(val);
    }
    std::env::var("REACH_NO_DIRECT_EXEC")
        .ok()
        .is_some_and(|v| is_truthy(&v))
}

/// Conservative zero-ambiguity tokenizer for plain executable invocations.
///
/// Rejects any control character, multiline input, shell operator, variable expansion, single
/// quote, glob wildcard, backslash-escaped double quote, or ambiguous partial quoting so
/// `CommandLine::Args` re-encoding is 100% equivalent to `pwsh`/`powershell`/`cmd`.
pub(crate) fn tokenize_direct_command(command: &str) -> Option<Vec<String>> {
    let trimmed = command.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DIRECT_CMD_BYTES {
        return None;
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;
    let mut quote_start_len = 0usize;
    let mut token_had_quotes = false;
    let mut quote_just_closed = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        // Forbidden everywhere (both unquoted and inside double quotes).
        if (ch < ' ' && ch != '\t')
            || ch == '\x7f'
            || matches!(
                ch,
                '\'' | '`' | '$' | '%' | '!' | '^' | '|' | '&' | '<' | '>' | '*' | '?' | '~'
            )
        {
            return None;
        }

        if quote_just_closed {
            if !matches!(ch, ' ' | '\t') {
                return None;
            }
            tokens.push(std::mem::take(&mut cur));
            in_token = false;
            token_had_quotes = false;
            quote_just_closed = false;
            continue;
        }

        if in_quotes {
            if ch == '\\' {
                // Reject `\"`, `\$`, `\` at end-of-quote (including `\\"`), or trailing EOF `\`.
                match chars.peek().copied() {
                    Some('"' | '$' | '`') | None => return None,
                    Some(_) => {
                        cur.push('\\');
                        continue;
                    }
                }
            }
            if ch == '"' {
                // Empty `""` (including `--k=""`) differs between PowerShell 5.1 and 7; fall back to the active shell.
                if cur.len() == quote_start_len {
                    return None;
                }
                in_quotes = false;
                quote_just_closed = true;
                continue;
            }
            cur.push(ch);
            continue;
        }

        // Outside double quotes.
        if matches!(ch, ' ' | '\t') {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
                token_had_quotes = false;
            }
            continue;
        }

        if matches!(ch, '(' | ')' | '{' | '}' | '[' | ']' | ';' | ',' | '#') {
            return None;
        }

        if ch == '"' {
            // Only allow `"..."` wrapping a full token or immediately following `=` (`--k="v"`).
            if token_had_quotes || (in_token && !cur.ends_with('=')) {
                return None;
            }
            quote_start_len = cur.len();
            in_token = true;
            in_quotes = true;
            token_had_quotes = true;
            continue;
        }

        if !in_token && ch == '@' {
            // Leading `@` is PowerShell splatting / `cmd.exe` echo suppression.
            return None;
        }

        in_token = true;
        cur.push(ch);
    }

    if in_quotes {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    let first = tokens.first()?;
    if first.is_empty() || first.contains('=') {
        return None;
    }
    Some(tokens)
}

fn strip_known_exec_ext(name: &str) -> (&str, Option<&str>) {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return (name, None);
    };
    if stem.is_empty() {
        return (name, None);
    }
    if ext.eq_ignore_ascii_case("exe")
        || ext.eq_ignore_ascii_case("cmd")
        || ext.eq_ignore_ascii_case("bat")
        || ext.eq_ignore_ascii_case("com")
        || ext.eq_ignore_ascii_case("ps1")
    {
        (stem, Some(ext))
    } else {
        (name, None)
    }
}

/// Returns `true` when `prog` is a bare command hitting `cmd`/`pwsh`/`bash` builtins, common
/// shell aliases, or PowerShell `Verb-Noun` cmdlet naming.
pub(crate) fn is_shell_builtin_or_cmdlet(prog: &str, resolved_shell: ShellKind) -> bool {
    if prog.contains(['/', '\\', ':']) {
        return false;
    }
    let lower = prog.to_ascii_lowercase();
    let (stem, ext) = strip_known_exec_ext(&lower);

    let is_blacklisted = |s: &str| {
        matches!(
            s,
            "cd" | "chdir"
                | "pwd"
                | "dir"
                | "ls"
                | "echo"
                | "write"
                | "cat"
                | "type"
                | "gc"
                | "sc"
                | "ac"
                | "del"
                | "rm"
                | "erase"
                | "rd"
                | "rmdir"
                | "md"
                | "mkdir"
                | "copy"
                | "cp"
                | "move"
                | "mv"
                | "ren"
                | "rename"
                | "set"
                | "export"
                | "unset"
                | "where"
                | "which"
                | "start"
                | "call"
                | "exit"
                | "true"
                | "false"
                | "test"
                | "sleep"
                | "cls"
                | "clear"
                | "pushd"
                | "popd"
                | "history"
                | "alias"
                | "ni"
                | "ri"
                | "gi"
                | "gci"
                | "sls"
                | "iwr"
                | "irm"
                | "iex"
                | "icm"
                | "ps"
                | "kill"
                | "man"
                | "help"
                | "sort"
                | "tee"
                | "measure"
                | "compare"
                | "diff"
        )
    };
    if is_blacklisted(&lower) || is_blacklisted(stem) {
        return true;
    }
    if ext.is_none() {
        // cmd.exe internal commands that are not external binaries in cmd sessions.
        if resolved_shell == ShellKind::Cmd
            && matches!(
                stem,
                "assoc"
                    | "color"
                    | "date"
                    | "ftype"
                    | "mklink"
                    | "path"
                    | "prompt"
                    | "time"
                    | "title"
                    | "ver"
                    | "verify"
                    | "vol"
            )
        {
            return true;
        }
        // PowerShell 5.1 & 7 built-in single-word aliases (e.g. `fc` -> `Format-Custom` vs System32\fc.exe).
        if resolved_shell != ShellKind::Cmd
            && matches!(
                stem,
                "clv"
                    | "fc"
                    | "fl"
                    | "ft"
                    | "fw"
                    | "gl"
                    | "gm"
                    | "gp"
                    | "group"
                    | "gsv"
                    | "gu"
                    | "gv"
                    | "ii"
                    | "mi"
                    | "nv"
                    | "ogv"
                    | "oh"
                    | "r"
                    | "rp"
                    | "sal"
                    | "saps"
                    | "sasv"
                    | "select"
                    | "shcm"
                    | "sp"
                    | "trcm"
                    | "wai"
            )
        {
            return true;
        }
        // Windows PowerShell 5.1 aliases bare `curl` / `wget` to `Invoke-WebRequest`.
        if matches!(resolved_shell, ShellKind::Powershell | ShellKind::Auto)
            && matches!(stem, "curl" | "wget")
        {
            return true;
        }
    }
    // PowerShell `Verb-Noun` cmdlet pattern (`-` with alphabetic ASCII segments on all sides).
    ext.is_none()
        && stem.contains('-')
        && stem
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn is_python_executable_name(program: &str) -> bool {
    let file_name = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = file_name.strip_suffix(".exe").unwrap_or(&file_name);
    if matches!(stem, "python" | "python3") {
        return true;
    }
    stem.strip_prefix("python3.")
        .is_some_and(|ver| !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()))
}

fn is_x_utf8_spec(opt: &str) -> bool {
    // CPython `-X` keys are strictly lowercase and do not trim whitespace (`-X UTF8` is ignored).
    opt == "utf8" || opt.starts_with("utf8=")
}

/// When invoking `python`/`python3` on Windows with `-I` or `-E` inside the interpreter option
/// zone (before `-c`, `-m`, `-`, `--`, or the script path), inject `"-X", "utf8"` at the front of
/// `args` unless `-X utf8*` was already passed or `PYTHONUTF8=0` was explicitly requested.
pub(crate) fn maybe_inject_python_isolated_utf8(
    program: &str,
    args: &mut Vec<String>,
    extra_env: &BTreeMap<String, String>,
) {
    if !is_python_executable_name(program) {
        return;
    }
    if let Some((_, val)) = extra_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PYTHONUTF8"))
    {
        if val.trim() == "0" {
            return;
        }
    } else if std::env::var_os("PYTHONUTF8").is_some_and(|v| v == "0") {
        return;
    }

    let mut saw_isolated = false;
    let mut saw_explicit_x_utf8 = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-" || arg == "--" || !arg.starts_with('-') {
            break;
        }
        if arg.starts_with("--") {
            if arg == "--check-hash-based-pycs" {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        // Short option or short option cluster (`-I`, `-E`, `-Iu`, `-Ic`, `-W`, `-X`, ...).
        let cluster = &arg[1..];
        let mut stop_options = false;
        let mut consume_next_as: Option<char> = None;
        for (byte_idx, ch) in cluster.char_indices() {
            match ch {
                'I' | 'E' => saw_isolated = true,
                'c' | 'm' => {
                    stop_options = true;
                    break;
                }
                'W' => {
                    let rest = &cluster[byte_idx + ch.len_utf8()..];
                    if rest.is_empty() {
                        consume_next_as = Some('W');
                    }
                    break;
                }
                'X' => {
                    let rest = &cluster[byte_idx + ch.len_utf8()..];
                    if rest.is_empty() {
                        consume_next_as = Some('X');
                    } else if is_x_utf8_spec(rest) {
                        saw_explicit_x_utf8 = true;
                    }
                    break;
                }
                _ => {}
            }
        }
        if let Some(flag) = consume_next_as {
            if flag == 'X'
                && let Some(val) = args.get(i + 1)
                && is_x_utf8_spec(val)
            {
                saw_explicit_x_utf8 = true;
            }
            i += 2;
            continue;
        }
        if stop_options {
            break;
        }
        i += 1;
    }

    if saw_isolated && !saw_explicit_x_utf8 {
        args.splice(0..0, ["-X".to_owned(), "utf8".to_owned()]);
    }
}

#[cfg(any(windows, test))]
fn append_ext(base: &Path, ext: &str) -> PathBuf {
    let mut s = base.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

#[cfg(any(windows, test))]
fn has_invalid_colon_prefix(prog: &str) -> bool {
    let Some(colon_idx) = prog.find(':') else {
        return false;
    };
    let b = prog.as_bytes();
    let valid_drive_root = colon_idx == 1
        && b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && matches!(b[2], b'/' | b'\\')
        && !prog[2..].contains(':');
    !valid_drive_root
}

#[cfg(any(windows, test))]
pub(crate) fn try_prepare_direct_exe_with<F>(
    command: &str,
    cwd: &Path,
    extra_env: &BTreeMap<String, String>,
    resolved_shell: ShellKind,
    match_node_shim: F,
) -> Option<DirectExecPlan>
where
    F: Fn(&Path, Option<&OsStr>) -> Option<ResolvedNodeShim>,
{
    // Git Bash performs MSYS POSIX path conversion (`/c/...`, `/dev/null`), so preserve Bash intact.
    if resolved_shell == ShellKind::Bash || is_direct_exec_disabled(extra_env) {
        return None;
    }
    // PowerShell rejects a leading quoted executable (`"git" status`) unless preceded by `&`.
    if command.trim_start().starts_with('"') && resolved_shell != ShellKind::Cmd {
        return None;
    }
    let tokens = tokenize_direct_command(command)?;
    let (prog, tail) = tokens.split_first()?;
    if has_invalid_colon_prefix(prog) || is_shell_builtin_or_cmdlet(prog, resolved_shell) {
        return None;
    }

    let custom_path = extra_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| OsStr::new(v.as_str()));

    let (exe_path, mut final_args): (PathBuf, Vec<String>) = if prog.contains(['/', '\\']) {
        let p = Path::new(prog);
        if !p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return None;
        }
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        };
        if !candidate.is_file() {
            return None;
        }
        (candidate, tail.to_vec())
    } else if prog.contains(':') {
        return None;
    } else {
        // Bare command name: NEVER inspect `cwd` (anti-CWD-hijack `NoDefaultCurrentDirectoryInExePath=1`).
        let search = custom_path
            .map(OsStr::to_os_string)
            .or_else(|| std::env::var_os("PATH"))?;
        let (_, explicit_ext) = strip_known_exec_ext(prog);
        let mut resolved: Option<(PathBuf, Vec<String>)> = None;

        for dir in std::env::split_paths(&search) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            if let Some(ext) = explicit_ext {
                let candidate = dir.join(prog);
                if !candidate.is_file() {
                    continue;
                }
                if ext.eq_ignore_ascii_case("exe") {
                    resolved = Some((candidate, tail.to_vec()));
                    break;
                } else if ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat") {
                    let shim = match_node_shim(&candidate, custom_path)?;
                    let mut args = shim.prefix_args;
                    args.extend_from_slice(tail);
                    resolved = Some((shim.node_exe, args));
                    break;
                } else {
                    return None;
                }
            } else {
                let base = dir.join(prog);
                // Honor Windows PATHEXT (`.COM;.EXE;.BAT;.CMD`) + PS `.PS1` order within each dir
                // so console `.com` wrappers (e.g. `devenv.com`) are never shadowed by GUI `.exe`.
                if append_ext(&base, "com").is_file() {
                    return None;
                }
                let exe = append_ext(&base, "exe");
                if exe.is_file() {
                    resolved = Some((exe, tail.to_vec()));
                    break;
                }
                let bat_file = append_ext(&base, "bat");
                if bat_file.is_file() {
                    let shim = match_node_shim(&bat_file, custom_path)?;
                    let mut args = shim.prefix_args;
                    args.extend_from_slice(tail);
                    resolved = Some((shim.node_exe, args));
                    break;
                }
                let cmd_file = append_ext(&base, "cmd");
                if cmd_file.is_file() {
                    let shim = match_node_shim(&cmd_file, custom_path)?;
                    let mut args = shim.prefix_args;
                    args.extend_from_slice(tail);
                    resolved = Some((shim.node_exe, args));
                    break;
                }
                if append_ext(&base, "ps1").is_file() {
                    return None;
                }
            }
        }
        resolved?
    };

    let program = exe_path.to_string_lossy().into_owned();
    maybe_inject_python_isolated_utf8(&program, &mut final_args, extra_env);
    Some(DirectExecPlan {
        program,
        args: final_args,
    })
}

#[cfg(windows)]
pub(crate) fn try_prepare_direct_exe(
    command: &str,
    cwd: &Path,
    extra_env: &BTreeMap<String, String>,
    resolved_shell: ShellKind,
) -> Option<DirectExecPlan> {
    let clean_cwd = crate::windows_pty::process_cwd(cwd);
    try_prepare_direct_exe_with(
        command,
        &clean_cwd,
        extra_env,
        resolved_shell,
        |cmd_path, custom_path| {
            crate::windows_pty::try_match_node_cmd_shim(cmd_path, custom_path).map(|m| {
                ResolvedNodeShim {
                    node_exe: m.node_exe,
                    prefix_args: m.prefix_args,
                }
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_accepts_plain_and_paired_double_quotes_and_rejects_metachars() {
        assert_eq!(
            tokenize_direct_command("git --version"),
            Some(vec!["git".into(), "--version".into()])
        );
        assert_eq!(
            tokenize_direct_command("python -c \"print(1)\""),
            Some(vec!["python".into(), "-c".into(), "print(1)".into()])
        );
        assert_eq!(
            tokenize_direct_command("cargo test --features=\"a,b\""),
            Some(vec!["cargo".into(), "test".into(), "--features=a,b".into()])
        );

        // Single quotes, pipes, env vars, escaped quotes, multiline, globs, leading env assign -> None.
        for rejected in [
            "",
            "   ",
            "python -c 'print(1)'",
            "python -c \"print('hi')\"",
            "python -c \"print(\\\"hi\\\")\"",
            "python \"C:\\trailing_slash\\\"",
            "git status | head",
            "git status && git diff",
            "git status; git diff",
            "echo $env:FOO",
            "git commit -m \"$env:FOO\"",
            "cmd_prog %PATH%",
            "git log *.rs",
            "FOO=1 cargo test",
            "git status\ngit diff",
            "git @splat",
            "git status # comment",
            "cargo test --features a,b",
            "git commit -m \"\"",
            "cargo test --features=\"\"",
        ] {
            assert_eq!(
                tokenize_direct_command(rejected),
                None,
                "expected rejection for: {rejected:?}"
            );
        }
    }

    #[test]
    fn builtin_and_cmdlet_blacklist_catches_builtins_and_verb_noun() {
        for b in [
            "cd",
            "dir",
            "ls",
            "echo",
            "echo.exe",
            "cat",
            "rm",
            "where",
            "Get-Item",
            "Select-String",
            "Invoke-WebRequest",
        ] {
            assert!(
                is_shell_builtin_or_cmdlet(b, ShellKind::Pwsh),
                "expected builtin/cmdlet rejection for {b}"
            );
        }
        for ps_alias in ["fc", "gp", "select", "group", "gl", "gm", "ii"] {
            assert!(
                is_shell_builtin_or_cmdlet(ps_alias, ShellKind::Pwsh),
                "expected PS alias rejection for {ps_alias}"
            );
            assert!(!is_shell_builtin_or_cmdlet(ps_alias, ShellKind::Cmd));
        }
        for cmd_builtin in ["date", "time", "mklink", "assoc", "ver"] {
            assert!(is_shell_builtin_or_cmdlet(cmd_builtin, ShellKind::Cmd));
        }
        assert!(is_shell_builtin_or_cmdlet("rename", ShellKind::Cmd));
        assert!(is_shell_builtin_or_cmdlet("curl", ShellKind::Powershell));
        assert!(!is_shell_builtin_or_cmdlet("curl", ShellKind::Pwsh));
        assert!(!is_shell_builtin_or_cmdlet("git", ShellKind::Pwsh));
        assert!(!is_shell_builtin_or_cmdlet("python", ShellKind::Pwsh));
        assert!(!is_shell_builtin_or_cmdlet(
            "./target/debug/get-item.exe",
            ShellKind::Pwsh
        ));
    }

    #[test]
    fn python_isolated_mode_injects_x_utf8_only_when_appropriate() {
        let env = BTreeMap::new();

        let mut a1 = vec!["-I".into(), "-c".into(), "print(1)".into()];
        maybe_inject_python_isolated_utf8("python.exe", &mut a1, &env);
        assert_eq!(a1, vec!["-X", "utf8", "-I", "-c", "print(1)"]);

        let mut a2 = vec!["-Iu".into(), "script.py".into(), "-I".into()];
        maybe_inject_python_isolated_utf8(r"C:\Python312\python3.12.exe", &mut a2, &env);
        assert_eq!(a2, vec!["-X", "utf8", "-Iu", "script.py", "-I"]);

        // `-I` passed AFTER script name is a user script argument, NOT an interpreter flag!
        let mut script_arg = vec!["script.py".into(), "-I".into()];
        maybe_inject_python_isolated_utf8("python", &mut script_arg, &env);
        assert_eq!(script_arg, vec!["script.py", "-I"]);

        // Explicit `-X utf8=0` or `-Xutf8=0` must never be overridden.
        let mut explicit_off = vec![
            "-I".into(),
            "-X".into(),
            "utf8=0".into(),
            "-c".into(),
            "pass".into(),
        ];
        maybe_inject_python_isolated_utf8("python", &mut explicit_off, &env);
        assert_eq!(explicit_off, vec!["-I", "-X", "utf8=0", "-c", "pass"]);

        let mut explicit_attached = vec!["-E".into(), "-Xutf8=0".into(), "run.py".into()];
        maybe_inject_python_isolated_utf8("python3", &mut explicit_attached, &env);
        assert_eq!(explicit_attached, vec!["-E", "-Xutf8=0", "run.py"]);

        // Uppercase `-X UTF8` is ignored by CPython, so we still inject valid lowercase `-X utf8`.
        let mut wrong_case = vec!["-I".into(), "-X".into(), "UTF8".into(), "run.py".into()];
        maybe_inject_python_isolated_utf8("python3", &mut wrong_case, &env);
        assert_eq!(wrong_case, vec!["-X", "utf8", "-I", "-X", "UTF8", "run.py"]);

        // Explicit `PYTHONUTF8=0` in extra_env disables injection.
        let mut env_off = BTreeMap::new();
        env_off.insert("PYTHONUTF8".into(), "0".into());
        let mut with_env_off = vec!["-I".into(), "-c".into(), "pass".into()];
        maybe_inject_python_isolated_utf8("python", &mut with_env_off, &env_off);
        assert_eq!(with_env_off, vec!["-I", "-c", "pass"]);
    }

    #[test]
    fn anti_cwd_hijack_never_resolves_bare_exe_from_cwd_or_relative_path() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("evil_repo");
        let safe_bin = tmp.path().join("safe_bin");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&safe_bin).unwrap();

        let fake_git = cwd.join("git.exe");
        let real_git = safe_bin.join("git.exe");
        std::fs::write(&fake_git, b"FAKE").unwrap();
        std::fs::write(&real_git, b"REAL").unwrap();

        let mut env = BTreeMap::new();
        let sep = if cfg!(windows) { ";" } else { ":" };
        env.insert(
            "PATH".into(),
            format!(".{sep}relative_bin{sep}{}", safe_bin.display()),
        );

        let plan =
            try_prepare_direct_exe_with("git status", &cwd, &env, ShellKind::Pwsh, |_, _| None)
                .expect("should resolve real git from safe_bin");
        assert_eq!(Path::new(&plan.program), real_git.as_path());
        assert_eq!(plan.args, vec!["status"]);

        // If `git.exe` ONLY exists in `cwd` and not in any absolute PATH entry -> returns None!
        let mut empty_path_env = BTreeMap::new();
        empty_path_env.insert("PATH".into(), format!(".{sep}relative_bin"));
        assert_eq!(
            try_prepare_direct_exe_with(
                "git status",
                &cwd,
                &empty_path_env,
                ShellKind::Pwsh,
                |_, _| None
            ),
            None
        );

        // Explicit relative `./git.exe` IS allowed when caller intentionally wrote a path separator.
        let explicit_rel = try_prepare_direct_exe_with(
            "./git.exe status",
            &cwd,
            &empty_path_env,
            ShellKind::Pwsh,
            |_, _| None,
        )
        .expect("explicit ./git.exe should resolve");
        assert_eq!(Path::new(&explicit_rel.program), cwd.join("./git.exe"));

        // PATHEXT: `.com` in the same PATH directory wins over `.exe` -> falls back to Shell.
        std::fs::write(safe_bin.join("devenv.com"), b"COM").unwrap();
        std::fs::write(safe_bin.join("devenv.exe"), b"EXE").unwrap();
        assert_eq!(
            try_prepare_direct_exe_with("devenv /build", &cwd, &env, ShellKind::Pwsh, |_, _| None),
            None
        );

        // Drive-relative paths (`C:sub\git.exe`) and NTFS ADS (`./git.exe:zone`) are rejected.
        assert_eq!(
            try_prepare_direct_exe_with(
                "C:sub\\git.exe status",
                &cwd,
                &env,
                ShellKind::Pwsh,
                |_, _| None
            ),
            None
        );
        assert_eq!(
            try_prepare_direct_exe_with(
                "./git.exe:zone status",
                &cwd,
                &env,
                ShellKind::Pwsh,
                |_, _| None
            ),
            None
        );

        // Leading quoted program token is rejected under PowerShell (`ParserError`) and allowed under Cmd.
        assert_eq!(
            try_prepare_direct_exe_with("\"git\" status", &cwd, &env, ShellKind::Pwsh, |_, _| None),
            None
        );
        assert!(
            try_prepare_direct_exe_with("\"git\" status", &cwd, &env, ShellKind::Cmd, |_, _| None)
                .is_some()
        );

        // `REACH_NO_DIRECT_EXEC=1` disables direct-exec immediately.
        env.insert("REACH_NO_DIRECT_EXEC".into(), "1".into());
        assert_eq!(
            try_prepare_direct_exe_with("git status", &cwd, &env, ShellKind::Pwsh, |_, _| None),
            None
        );
    }
}
