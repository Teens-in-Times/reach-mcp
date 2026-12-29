  // Deterministic `tools` Proxy (positional shortcuts, v2.0 migration hints, Lean Layer 2 formatter) and cell-local `cd(dir)`.
  const WINDOWS_ABS_RE = /^[A-Za-z]:[\\/]/;
  const FILE_URI_RE = /^file:\/\//i;
  const MULTI_SLASH_RE = /\/{2,}/g;
  const CWD_TOOLS = new NativeSet([
    "read",
    "glob",
    "grep",
    "write",
    "edit",
    "apply_patch",
    "delete",
    "rename",
    "transfer",
    "git",
    "shell",
    "recover",
    "proc_open",
  ]);
  const REMOVED_V1_HINTS = setPrototypeOf(
    {
      read_many: "tools.read_many was removed in v2.0. Use Promise.all(paths.map(p => tools.read(p))).",
      poll: "tools.poll was removed in v2.0. tools.shell() awaits completion; for yielded cells or persistent procs use outer Wait({ id }) or tools.proc_read({ id }).",
      tasks: "tools.tasks was removed in v2.0. Use outer Wait({}) to list active cells and persistent procs.",
      cancel: "tools.cancel was removed in v2.0. Use outer Cancel({ id }) for yielded cells (c_*) or persistent procs (p_*).",
      input: "tools.input was removed in v2.0. Pass stdin to tools.shell({ command, stdin }) or use tools.proc_send({ id, text }) on a persistent proc.",
      terminal_open: "tools.terminal_open was removed in v2.0. Use tools.proc_open({ pty: true, ... }).",
      terminal_read: "tools.terminal_read was removed in v2.0. Use tools.proc_read({ id, ... }).",
      terminal_input: "tools.terminal_input was removed in v2.0. Use tools.proc_send({ id, text, key, wait_ms }).",
      terminal_resize: "tools.terminal_resize was removed in v2.0. Use tools.proc_send({ id, resize: { cols, rows } }).",
      terminal_close: "tools.terminal_close was removed in v2.0. Use tools.proc_send({ id, close: true }) or outer Cancel({ id }).",
      terminals: "tools.terminals was removed in v2.0. Use outer Wait({}) to list active cells and persistent procs.",
    },
    null,
  );
  const TOOL_ALIASES = setPrototypeOf(
    {
      ls: ["read", "glob"],
      dir: ["read", "glob"],
      list: ["read", "glob"],
      readdir: ["read", "glob"],
      cat: ["read"],
      open: ["read"],
      read_file: ["read"],
      readfile: ["read"],
      view: ["read"],
      rg: ["grep"],
      search: ["grep"],
      grep_files: ["grep"],
      grepfiles: ["grep"],
      ripgrep: ["grep"],
      find: ["glob"],
      find_files: ["glob"],
      findfiles: ["glob"],
      glob_files: ["glob"],
      globfiles: ["glob"],
      bash: ["shell"],
      exec: ["shell"],
      run: ["shell"],
      cmd: ["shell"],
      command: ["shell"],
      pwsh: ["shell"],
      powershell: ["shell"],
      rm: ["delete"],
      remove: ["delete"],
      unlink: ["delete"],
      del: ["delete"],
      mv: ["rename"],
      move: ["rename"],
      patch: ["apply_patch"],
      write_file: ["write"],
      writefile: ["write"],
      save: ["write"],
      edit_file: ["edit"],
      editfile: ["edit"],
      replace: ["edit"],
    },
    null,
  );
  const DIR_LIST_ALIASES = new NativeSet(["ls", "dir", "list", "readdir"]);
  const MKDIR_ALIASES = new NativeSet(["mkdir", "makedirs", "create_dir"]);
  const TOOL_EXAMPLES = setPrototypeOf(
    {
      read: 'await tools.read("src/main.rs:1-40,120-160") // or tools.read("src", { outline: true, match: "fn run_" }) / { path, diff: true }; return PNG/JPEG/GIF/WebP to render (auto-resized <=1568px by default; adjust via max_image_dim)',
      glob: 'await tools.glob("src/**/*.rs") // m.path is directly passable to tools.read(m.path)',
      grep: 'await tools.grep({ pattern: "fn main", path: "src", fixed_strings: true, context: 2 }) // m.path is directly passable to tools.read(m.path)',
      write: 'await tools.write({ path: "dir/file.txt", content: "hello\\n" }) // auto-creates parent dirs',
      edit: 'await tools.edit({ path: "a.rs", old_string: "old", new_string: "new" }) // or { files: [{ path, edits: [{ old_string, new_string }] }] }',
      delete: 'await tools.delete("tmp/old.txt") // or { path: "tmp/old.txt", if_exists: true } / { path: "tmp/empty", empty_dir: true }',
      rename: 'await tools.rename("old.txt", "sub/new.txt") // auto-creates parent dirs',
      shell: 'await tools.shell("cargo test") // or ["git", "status"]',
      proc_open: 'await tools.proc_open({ command: "python -i", pty: false }) // pty:true only for TUI',
      proc_read: 'await tools.proc_read({ id, wait_ms: 2000, wait_for: ">>>", view: "stream" })',
      proc_send: 'await tools.proc_send({ id, text: "help\\n", wait_ms: 2000, wait_for: ">>>" }) // or { id, close: true }',
      apply_patch: 'await tools.apply_patch(INPUTS.p) // or { patch: INPUTS.p, preview: true }',
      git: 'await tools.git("status") // or tools.git("diff", "src", { staged: true }) / { op: "log", limit: 10 }',
      transfer: 'await tools.transfer("download_ticket", "out.zip") // or tools.transfer("revoke", "rt_...") / { action: "upload_hint", path: "in.bin" }',
      recover: 'await tools.recover({ last: true }) // inspect first; add restore: true to revert, or tools.recover("id_prefix", { restore: true })',
      info: "await tools.info()",
    },
    null,
  );


  function isAbsPath(p) {
    return (
      apply(strStartsWith, p, ["/"]) ||
      apply(strStartsWith, p, ["\\"]) ||
      apply(regexTest, WINDOWS_ABS_RE, [p]) ||
      p === "~" ||
      apply(strStartsWith, p, ["~/"]) ||
      apply(strStartsWith, p, ["~\\"]) ||
      apply(regexTest, FILE_URI_RE, [p])
    );
  }

  function joinDir(base, sub) {
    if (isAbsPath(sub)) {
      return sub;
    }
    let s = sub;
    while (apply(strStartsWith, s, ["./"]) || apply(strStartsWith, s, [".\\"])) {
      s = apply(strSlice, s, [2]);
    }
    if (s === ".") {
      s = "";
    }
    s = apply(regexReplace, MULTI_SLASH_RE, [s, "/"]);
    if (base === "." || base === "./" || base === ".\\") {
      return s || ".";
    }
    if (!s) {
      return base;
    }
    let b = base;
    while (
      b.length > 1 &&
      (apply(strEndsWith, b, ["/"]) || apply(strEndsWith, b, ["\\"])) &&
      !(b.length === 3 && apply(regexTest, WINDOWS_ABS_RE, [b]))
    ) {
      b = apply(strSlice, b, [0, -1]);
    }
    const sep = apply(strEndsWith, b, ["/"]) || apply(strEndsWith, b, ["\\"]) ? "" : "/";
    return `${b}${sep}${s}`;
  }

    function assertObjectOrNullish(payload, toolName, expected) {
      if (payload === undefined || payload === null || isPlainOptsObject(payload)) {
        return;
      }
      throw new NativeTypeError(`tools.${toolName}() expects ${expected}`);
    }

  const EDIT_FIELD_ALIASES = setPrototypeOf(
    {
      old_string: setPrototypeOf(["old_text", "oldText", "oldString"], null),
      new_string: setPrototypeOf(["new_text", "newText", "newString"], null),
      start_line: setPrototypeOf(["startLine"], null),
      end_line: setPrototypeOf(["endLine"], null),
      replace_all: setPrototypeOf(["replaceAll"], null),
    },
    null,
  );
  const EDIT_CANONICAL_KEYS = setPrototypeOf(
    ["old_string", "new_string", "start_line", "end_line", "replace_all"],
    null,
  );

  function normalizeEditOpAliases(op, label) {
    if (!isPlainOptsObject(op)) return op;
    const out = setPrototypeOf({}, null);
    const keys = objectKeys(op);
    for (let i = 0; i < keys.length; i++) {
      const k = own(keys, i);
      out[k] = own(op, k);
    }
    for (let c = 0; c < EDIT_CANONICAL_KEYS.length; c++) {
      const canonical = own(EDIT_CANONICAL_KEYS, c);
      const aliases = own(EDIT_FIELD_ALIASES, canonical);
      const hasCanonical = apply(hasOwn, out, [canonical]);
      let foundAlias = null;
      for (let a = 0; a < aliases.length; a++) {
        const alias = own(aliases, a);
        if (apply(hasOwn, out, [alias])) {
          if (hasCanonical) {
            throw new NativeTypeError(
              `${label}: conflicting arguments: both '${canonical}' and '${alias}' were provided`,
            );
          }
          if (foundAlias !== null) {
            throw new NativeTypeError(
              `${label}: conflicting arguments: both '${foundAlias}' and '${alias}' normalize to '${canonical}'`,
            );
          }
          foundAlias = alias;
        }
      }
      if (foundAlias !== null) {
        out[canonical] = own(out, foundAlias);
        delete out[foundAlias];
      }
    }
    return out;
  }

  function normalizeEditPayload(payload) {
    if (!isPlainOptsObject(payload)) return payload;
    const norm = normalizeEditOpAliases(payload, "tools.edit()");
    if (apply(hasOwn, norm, ["edits"]) && isArray(own(norm, "edits"))) {
      const edits = own(norm, "edits");
      const nextEdits = setPrototypeOf([], null);
      for (let i = 0; i < edits.length; i++) {
        const item = apply(hasOwn, edits, [i]) ? own(edits, i) : undefined;
        nextEdits[i] = normalizeEditOpAliases(item, `tools.edit().edits[${i}]`);
      }
      norm.edits = nextEdits;
    }
    if (apply(hasOwn, norm, ["files"]) && isArray(own(norm, "files"))) {
      const files = own(norm, "files");
      const nextFiles = setPrototypeOf([], null);
      for (let i = 0; i < files.length; i++) {
        const f = apply(hasOwn, files, [i]) ? own(files, i) : undefined;
        if (isPlainOptsObject(f)) {
          const fCopy = normalizeEditOpAliases(f, `tools.edit().files[${i}]`);
          if (apply(hasOwn, fCopy, ["edits"]) && isArray(own(fCopy, "edits"))) {
            const fEdits = own(fCopy, "edits");
            const nextFEdits = setPrototypeOf([], null);
            for (let j = 0; j < fEdits.length; j++) {
              const item = apply(hasOwn, fEdits, [j]) ? own(fEdits, j) : undefined;
              nextFEdits[j] = normalizeEditOpAliases(item, `tools.edit().files[${i}].edits[${j}]`);
            }
            fCopy.edits = nextFEdits;
          }
          nextFiles[i] = fCopy;
        } else {
          nextFiles[i] = f;
        }
      }
      norm.files = nextFiles;
    }
    return norm;
  }

  function normalizeToolPayload(toolName, args) {
    let payload = args.length > 0 ? args[0] : undefined;
      if (toolName === "read") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { path: payload },
            args.length >= 2 ? args[1] : undefined,
            "read",
          );
        } else if (isArray(payload)) {
          throw new NativeTypeError(
            "tools.read(string[]) was removed in v2.0. Use Promise.all(paths.map(p => tools.read(p))).",
          );
        } else {
          assertObjectOrNullish(payload, "read", "a string path or plain object");
        }
      } else if (toolName === "glob") {
        if (typeof payload === "string") {
          if (args.length >= 2 && typeof args[1] === "string") {
            payload = mergePositionalOpts(
              { pattern: payload, path: args[1] },
              args.length >= 3 ? args[2] : undefined,
              "glob",
            );
          } else {
            payload = mergePositionalOpts(
              { pattern: payload },
              args.length >= 2 ? args[1] : undefined,
              "glob",
            );
          }
        } else {
          assertObjectOrNullish(payload, "glob", "a string pattern or plain object");
        }
      } else if (toolName === "grep") {
        if (typeof payload === "string") {
          if (args.length >= 2 && typeof args[1] === "string") {
            payload = mergePositionalOpts(
              { pattern: payload, path: args[1] },
              args.length >= 3 ? args[2] : undefined,
              "grep",
            );
          } else {
            payload = mergePositionalOpts(
              { pattern: payload },
              args.length >= 2 ? args[1] : undefined,
              "grep",
            );
          }
        } else {
          assertObjectOrNullish(payload, "grep", "a string pattern or plain object");
        }
      } else if (toolName === "shell") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { command: payload },
            args.length >= 2 ? args[1] : undefined,
            "shell",
          );
        } else if (isArray(payload)) {
          payload = mergePositionalOpts(
            { argv: payload },
            args.length >= 2 ? args[1] : undefined,
            "shell",
          );
        } else {
          assertObjectOrNullish(payload, "shell", "a string command, argv array, or plain object");
        }
      } else if (toolName === "delete") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { path: payload },
            args.length >= 2 ? args[1] : undefined,
            "delete",
          );
        } else {
          assertObjectOrNullish(payload, "delete", "a string path or plain object");
        }
      } else if (toolName === "rename") {
        if (args.length >= 2 && typeof args[0] === "string" && typeof args[1] === "string") {
          payload = mergePositionalOpts(
            { from: args[0], to: args[1] },
            args.length >= 3 ? args[2] : undefined,
            "rename",
          );
        } else {
          assertObjectOrNullish(payload, "rename", "(from, to) strings or a plain object");
        }
      } else if (toolName === "write") {
        if (typeof payload === "string") {
          if (args.length < 2 || typeof args[1] !== "string") {
            throw new NativeTypeError(
              "tools.write(path, content, opts?) requires a string content as the second argument",
            );
          }
          payload = mergePositionalOpts(
            { path: args[0], content: args[1] },
            args.length >= 3 ? args[2] : undefined,
            "write",
          );
        } else {
          assertObjectOrNullish(payload, "write", "(path, content) strings or a plain object");
        }
      } else if (toolName === "edit") {
        if (typeof payload === "string") {
          if (args.length >= 2 && isArray(args[1])) {
            payload = mergePositionalOpts(
              { path: args[0], edits: args[1] },
              args.length >= 3 ? args[2] : undefined,
              "edit",
            );
          } else if (args.length >= 2 && isPlainOptsObject(args[1])) {
            if (args.length > 2 && args[2] !== undefined) {
              throw new NativeTypeError(
                "tools.edit(path, spec) takes 2 arguments; put options like 'preview' inside spec",
              );
            }
            const spec = args[1];
            if (apply(hasOwn, spec, ["files"])) {
              throw new NativeTypeError(
                "tools.edit(path, spec) does not allow 'files' in spec; pass { files: [...] } instead",
              );
            }
            if (apply(hasOwn, spec, ["path"]) && own(spec, "path") !== args[0]) {
              throw new NativeTypeError(
                "tools.edit(path, spec) received conflicting 'path' values",
              );
            }
            payload = mergePositionalOpts({ path: args[0] }, spec, "edit");
          } else if (args.length >= 3 && typeof args[1] === "string" && typeof args[2] === "string") {
            payload = mergePositionalOpts(
              { path: args[0], old_string: args[1], new_string: args[2] },
              args.length >= 4 ? args[3] : undefined,
              "edit",
            );
          } else {
            throw new NativeTypeError(
              "tools.edit(path, old_string, new_string, opts?) or tools.edit(path, edits[] | spec, opts?) requires valid positional arguments",
            );
          }
        } else {
          assertObjectOrNullish(payload, "edit", "positional string arguments or a plain object");
        }
        if (isPlainOptsObject(payload)) {
          payload = normalizeEditPayload(payload);
        }
      } else if (toolName === "proc_open") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { command: payload },
            args.length >= 2 ? args[1] : undefined,
            "proc_open",
          );
        } else if (isArray(payload)) {
          payload = mergePositionalOpts(
            { argv: payload },
            args.length >= 2 ? args[1] : undefined,
            "proc_open",
          );
        } else {
          assertObjectOrNullish(payload, "proc_open", "a string command, argv array, or plain object");
        }
      } else if (toolName === "proc_read") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { id: payload },
            args.length >= 2 ? args[1] : undefined,
            "proc_read",
          );
        } else {
          assertObjectOrNullish(payload, "proc_read", "a string id or plain object");
        }
      } else if (toolName === "proc_send") {
        if (typeof payload === "string") {
          if (args.length >= 2 && typeof args[1] === "string") {
            payload = mergePositionalOpts(
              { id: args[0], text: args[1] },
              args.length >= 3 ? args[2] : undefined,
              "proc_send",
            );
          } else {
            payload = mergePositionalOpts(
              { id: args[0] },
              args.length >= 2 ? args[1] : undefined,
              "proc_send",
            );
          }
        } else {
          assertObjectOrNullish(payload, "proc_send", "a string id or plain object");
        }
      } else if (toolName === "git") {
        if (typeof payload === "string") {
          if (args.length >= 2 && typeof args[1] === "string") {
            payload = mergePositionalOpts(
              { op: payload, path: args[1] },
              args.length >= 3 ? args[2] : undefined,
              "git",
            );
          } else {
            payload = mergePositionalOpts(
              { op: payload },
              args.length >= 2 ? args[1] : undefined,
              "git",
            );
          }
        } else {
          assertObjectOrNullish(payload, "git", "a string op or plain object");
        }
      } else if (toolName === "apply_patch") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { patch: payload },
            args.length >= 2 ? args[1] : undefined,
            "apply_patch",
          );
        } else {
          assertObjectOrNullish(payload, "apply_patch", "a patch string or plain object");
        }
      } else if (toolName === "transfer") {
        if (typeof payload === "string") {
          if (args.length >= 2 && typeof args[1] === "string") {
            const act = apply(strToLowerCase, apply(strTrim, payload, []), []);
            const base =
              act === "revoke" || act === "revoke_ticket"
                ? { action: payload, ticket: args[1] }
                : { action: payload, path: args[1] };
            payload = mergePositionalOpts(
              base,
              args.length >= 3 ? args[2] : undefined,
              "transfer",
            );
          } else {
            payload = mergePositionalOpts(
              { action: payload },
              args.length >= 2 ? args[1] : undefined,
              "transfer",
            );
          }
        } else {
          assertObjectOrNullish(payload, "transfer", "a string action or plain object");
        }
      } else if (toolName === "recover") {
        if (typeof payload === "string") {
          payload = mergePositionalOpts(
            { id: payload },
            args.length >= 2 ? args[1] : undefined,
            "recover",
          );
        } else {
          assertObjectOrNullish(payload, "recover", "a string commit id or plain object");
        }
      }
    return payload;
  }
