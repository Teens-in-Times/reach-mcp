  // Deterministic `tools` Proxy (single-arg shortcuts, v2.0 migration hints, Lean Layer 2 formatter) and `inDir(dir)`.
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
      read: 'await tools.read("src/main.rs:1-80") // or { path, diff: true } / { path, outline: true }; return PNG/JPEG/GIF/WebP to render (auto-resized <=1568px by default; adjust via max_image_dim)',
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
      apply_patch: 'await tools.apply_patch({ patch: INPUTS.p })',
      recover: 'await tools.recover({ last: true, restore: true })',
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

  function validateDirArg(dir) {
    if (typeof dir !== "string" || apply(strTrim, dir, []).length === 0) {
      throw new NativeTypeError("inDir(dir) requires a non-empty string path");
    }
    return dir;
  }

  function wrapTools(mutatingOrExecTools) {
    const isUnifiedSurface = arguments[1] === "unified";
    const MUTATING_OR_EXEC_TOOLS = new NativeSet();
    if (isArray(mutatingOrExecTools)) {
      for (let i = 0; i < mutatingOrExecTools.length; i++) {
        apply(setAdd, MUTATING_OR_EXEC_TOOLS, [mutatingOrExecTools[i]]);
      }
    }
    const rawTools = globalThis.tools;
    const rawMap = setPrototypeOf({}, null);
    if (rawTools && typeof rawTools === "object") {
      for (const name of objectKeys(rawTools)) {
        const fn = rawTools[name];
        if (typeof fn === "function") {
          rawMap[name] = fn;
        }
      }
      freeze(rawTools);
    }
    freeze(rawMap);

    const availNames = objectKeys(rawMap);
    const availSummary = availNames.length > 0 ? apply(arrJoin, availNames, [", "]) : "(none)";

    let sigByName = null;
    function getSigByName() {
      if (sigByName === null) {
        sigByName = setPrototypeOf({}, null);
        const allToolsList = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
        for (let i = 0; i < allToolsList.length; i++) {
          const t = allToolsList[i];
          if (t && typeof t.name === "string" && typeof t.signature === "string" && t.signature) {
            sigByName[t.name] = t.signature;
          }
        }
      }
      return sigByName;
    }

    function formatSuggestedTool(name) {
      const sig = getSigByName()[name];
      return sig ? `tools.${sig}` : `tools.${name}`;
    }

    let readOnlyCell = null;
    function isReadOnlyCell() {
      if (readOnlyCell === null) {
        readOnlyCell = true;
        const allToolsList = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
        for (let i = 0; i < allToolsList.length; i++) {
          const t = allToolsList[i];
          if (t && t.read_only === false) {
            readOnlyCell = false;
            break;
          }
        }
      }
      return readOnlyCell;
    }

    function unknownToolError(prop) {
      const propStr = NativeString(prop);
      const lower = apply(strToLowerCase, propStr, []);
      if (REMOVED_V1_HINTS[lower]) {
        return new NativeTypeError(REMOVED_V1_HINTS[lower]);
      }
      if (apply(setHas, MKDIR_ALIASES, [lower])) {
        const hasWrite = apply(hasOwn, rawMap, ["write"]);
        const hasShell = apply(hasOwn, rawMap, ["shell"]);
        if (hasWrite && hasShell) {
          return new NativeTypeError(
            `Unknown tool tools.${propStr}. No mkdir tool is needed: tools.write automatically creates parent directories; to create an empty directory, use tools.shell.`,
          );
        }
        if (hasWrite) {
          return new NativeTypeError(
            `Unknown tool tools.${propStr}. No mkdir tool is needed: tools.write automatically creates parent directories.`,
          );
        }
        if (hasShell) {
          return new NativeTypeError(
            `Unknown tool tools.${propStr}. No mkdir tool is available; to create an empty directory, use tools.shell.`,
          );
        }
        if (isReadOnlyCell()) {
          return new NativeTypeError(
            isUnifiedSurface
              ? `Unknown tool tools.${propStr}. tools.write (auto-creates parent dirs) and tools.shell are not available in this read-only cell under current scopes. Available here: ${availSummary}`
              : `Unknown tool tools.${propStr}. tools.write (auto-creates parent dirs) and tools.shell are not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `Unknown tool tools.${propStr}. tools.write (auto-creates parent dirs) and tools.shell are not available under current scopes. Available here: ${availSummary}`,
        );
      }
      const targets = TOOL_ALIASES[lower];
      if (targets) {
        const available = [];
        for (let i = 0; i < targets.length; i++) {
          const name = targets[i];
          if (apply(hasOwn, rawMap, [name])) {
            apply(arrPush, available, [name]);
          }
        }
        if (available.length > 0) {
          if (
            apply(setHas, DIR_LIST_ALIASES, [lower]) &&
            available.length === 2 &&
            available[0] === "read" &&
            available[1] === "glob"
          ) {
            return new NativeTypeError(
              `Unknown tool tools.${propStr}. Use ${formatSuggestedTool("read")} (for directory listing) or ${formatSuggestedTool("glob")}.`,
            );
          }
          const formatted = apply(arrJoin, apply(arrMap, available, [formatSuggestedTool]), [" or "]);
          return new NativeTypeError(`Unknown tool tools.${propStr}. Use ${formatted}.`);
        }
        const targetList = apply(arrJoin, apply(arrMap, targets, [(n) => `tools.${n}`]), [" / "]);
        let hasRestrictedTarget = false;
        for (let i = 0; i < targets.length; i++) {
          if (apply(setHas, MUTATING_OR_EXEC_TOOLS, [targets[i]])) {
            hasRestrictedTarget = true;
            break;
          }
        }
        if (hasRestrictedTarget && isReadOnlyCell()) {
          return new NativeTypeError(
            isUnifiedSurface
              ? `Unknown tool tools.${propStr}. ${targetList} is not available in this read-only cell under current scopes. Available here: ${availSummary}`
              : `Unknown tool tools.${propStr}. ${targetList} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `Unknown tool tools.${propStr}. ${targetList} is not available in this cell. Available tools: ${availSummary}`,
        );
      }
      if (
        apply(setHas, MUTATING_OR_EXEC_TOOLS, [lower]) ||
        (lower === "sh" && apply(setHas, MUTATING_OR_EXEC_TOOLS, ["shell"]))
      ) {
        if (isReadOnlyCell()) {
          return new NativeTypeError(
            isUnifiedSurface
              ? `tools.${propStr} is not available in this read-only cell under current scopes. Available here: ${availSummary}`
              : `tools.${propStr} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `tools.${propStr} is not available under current scopes. Available here: ${availSummary}`,
        );
      }
      return new NativeTypeError(
        `Unknown tool tools.${propStr}. Available tools: ${availSummary}`,
      );
    }

    function invokeTool(toolName, args, scopedDir) {
      let targetName = toolName;
      let payload = args.length > 0 ? args[0] : undefined;

      if (toolName === "read") {
        if (typeof payload === "string") {
          const merged = setPrototypeOf({}, null);
          const opts = args.length >= 2 ? args[1] : undefined;
          if (opts !== null && typeof opts === "object" && !isArray(opts)) {
            const keys = objectKeys(opts);
            for (let i = 0; i < keys.length; i++) {
              const k = keys[i];
              merged[k] = opts[k];
            }
          }
          merged.path = payload;
          payload = merged;
        } else if (isArray(payload)) {
          throw new NativeTypeError(
            "tools.read(string[]) was removed in v2.0. Use Promise.all(paths.map(p => tools.read(p))).",
          );
        }
      } else if (toolName === "glob" && typeof payload === "string") {
        payload = { pattern: payload };
      } else if (toolName === "shell") {
        if (typeof payload === "string") {
          payload = { command: payload };
        } else if (isArray(payload)) {
          payload = { argv: payload };
        }
      } else if (toolName === "delete" && typeof payload === "string") {
        payload = { path: payload };
      } else if (
        toolName === "rename" &&
        args.length >= 2 &&
        typeof args[0] === "string" &&
        typeof args[1] === "string"
      ) {
        payload = { from: args[0], to: args[1] };
      }

      if (scopedDir !== null && apply(setHas, CWD_TOOLS, [targetName])) {
        if (payload === undefined || payload === null) {
          payload = { cwd: scopedDir };
        } else if (typeof payload === "object" && !isArray(payload)) {
          const copy = setPrototypeOf({}, null);
          const keys = objectKeys(payload);
          for (let i = 0; i < keys.length; i++) {
            const k = keys[i];
            copy[k] = payload[k];
          }
          const existingCwd = copy.cwd;
          const existingDir = copy.dir;
          if (
            (targetName === "glob" || targetName === "grep") &&
            typeof existingDir === "string"
          ) {
            const cwdEmpty =
              existingCwd === undefined ||
              existingCwd === null ||
              (typeof existingCwd === "string" && apply(strTrim, existingCwd, []) === "");
            if (cwdEmpty) {
              const trimmedDir = apply(strTrim, existingDir, []);
              copy.cwd = trimmedDir === "" ? scopedDir : joinDir(scopedDir, trimmedDir);
              delete copy.dir;
            } else if (typeof existingCwd === "string") {
              const trimmedCwd = apply(strTrim, existingCwd, []);
              copy.cwd = trimmedCwd === "" ? scopedDir : joinDir(scopedDir, trimmedCwd);
              delete copy.dir;
            }
          } else if (existingCwd === undefined || existingCwd === null) {
            copy.cwd = scopedDir;
          } else if (typeof existingCwd === "string") {
            const trimmedCwd = apply(strTrim, existingCwd, []);
            copy.cwd = trimmedCwd === "" ? scopedDir : joinDir(scopedDir, trimmedCwd);
          }
          payload = copy;
        }
      }

      const promise = apply(rawMap[targetName], undefined, payload === undefined ? [] : [payload]);
      return apply(promiseThen, apply(promiseResolve, NativePromise, [promise]), [
        (res) => {
          if (targetName === "shell" && res !== null && typeof res === "object") {
            try {
              if (!apply(hasOwn, res, ["stdout"]) || typeof res.stdout !== "string") {
                defineProperty(res, "stdout", {
                  value: "",
                  writable: true,
                  enumerable: true,
                  configurable: true,
                });
              }
              if (!apply(hasOwn, res, ["stderr"]) || typeof res.stderr !== "string") {
                defineProperty(res, "stderr", {
                  value: "",
                  writable: true,
                  enumerable: true,
                  configurable: true,
                });
              }
            } catch {
              // Non-extensible/frozen result object; leave untouched.
            }
          }
          return attachLeanFormatter(targetName, res);
        },
      ]);
    }

    let cellCwd = null;

    function createToolsView(scopedDir) {
      const wrappedTarget = {};
      for (const name of availNames) {
        wrappedTarget[name] = function (...args) {
          return invokeTool(name, args, scopedDir !== null ? scopedDir : cellCwd);
        };
      }
      freeze(wrappedTarget);

      const nestedInDir =
        scopedDir === null
          ? undefined
          : function inDir(sub) {
              return createToolsView(joinDir(scopedDir, validateDirArg(sub)));
            };

      return new Proxy(
        wrappedTarget,
        setPrototypeOf(
          {
            get(target, prop) {
              if (typeof prop === "symbol" || apply(hasOwn, target, [prop])) {
                return reflectGet(target, prop, target);
              }
              if (prop === "sh" && apply(hasOwn, target, ["shell"])) {
                return reflectGet(target, "shell", target);
              }
              if (prop === "help") {
                return helpImpl;
              }
              if (scopedDir !== null && prop === "inDir") {
                return nestedInDir;
              }
              if (
                prop === "then" ||
                prop === "toJSON" ||
                prop === "inspect" ||
                prop === "$$typeof"
              ) {
                return undefined;
              }
              if (prop === "valueOf" || prop === "toString" || prop === "constructor") {
                return reflectGet(target, prop, target);
              }
              throw unknownToolError(prop);
            },
            set() {
              return false;
            },
            defineProperty() {
              return false;
            },
            deleteProperty() {
              return false;
            },
          },
          null,
        ),
      );
    }

    const rootTools = createToolsView(null);
    defineProperty(globalThis, "tools", {
      value: rootTools,
      writable: false,
      enumerable: true,
      configurable: false,
    });
    defineProperty(globalThis, "inDir", {
      value: function inDir(dir) {
        const d = validateDirArg(dir);
        return createToolsView(cellCwd !== null && !isAbsPath(d) ? joinDir(cellCwd, d) : d);
      },
      writable: false,
      enumerable: true,
      configurable: false,
    });
    defineProperty(globalThis, "cd", {
      value: function cd(dir) {
        if (dir === undefined || dir === null) {
          return cellCwd || ".";
        }
        if (typeof dir !== "string" || apply(strTrim, dir, []).length === 0) {
          throw new NativeTypeError("cd(dir) requires a non-empty string path");
        }
        const trimmed = apply(strTrim, dir, []);
        if (trimmed === ".") {
          return cellCwd || ".";
        }
        cellCwd = cellCwd !== null && !isAbsPath(trimmed) ? joinDir(cellCwd, trimmed) : trimmed;
        return cellCwd;
      },
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }

  // Synchronous on-demand tool documentation helper backed by `ALL_TOOLS`.
  function formatToolDoc(t) {
    const sig = own(t, "signature");
    const desc = own(t, "description");
    const params = own(t, "params");
    const name = own(t, "name");
    let out = `tools.${sig}\n  ${desc}`;
    if (isArray(params) && params.length > 0) {
      out += "\n  Params:";
      for (let j = 0; j < params.length; j++) {
        const p = own(params, j);
        if (isArray(p) && p.length >= 2) {
          out += `\n    - ${own(p, 0)}: ${own(p, 1)}`;
        }
      }
    }
    const example = typeof name === "string" ? own(TOOL_EXAMPLES, name) : undefined;
    if (typeof example === "string") {
      out += `\n  Example: ${example}`;
    }
    if (name === "proc_send") {
      out += "\n  Note: close:true terminates the p_* process tree (mutually exclusive with input/resize/wait). Windows ConPTY: newlines (\\r\\n / \\n) are converted to \\r unless paste:true; supports settle_ms & wait_for.";
    }
    if (name === "read") {
      out += "\n  Note: Images are automatically resized to <=1568px by default (override via max_image_dim); no manual ffmpeg pre-resize needed.";
    }
    if (name === "glob" || name === "grep") {
      out += "\n  Note: m.path is directly passable to tools.read(m.path).";
    }
    if (name === "shell" || name === "proc_open") {
      out += "\n  Windows PowerShell: use -LiteralPath for paths with brackets/special chars; avoid cross-shell delete/edit; use Start-Process -WindowStyle Hidden for detached GUI/background commands.";
    }
    return out;
  }

  function helpImpl(nameOrPrefix) {
    const list = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : newArr();
    const raw =
      nameOrPrefix === undefined || nameOrPrefix === null
        ? ""
        : apply(strTrim, NativeString(nameOrPrefix), []);
    if (!raw) {
      const hot = newArr();
      const cold = newArr();
      for (let i = 0; i < list.length; i++) {
        const t = own(list, i);
        if (!t || typeof t !== "object") continue;
        const line = `  tools.${own(t, "name")}: ${own(t, "description")}`;
        if (own(t, "cold") === true) pushNull(cold, line);
        else pushNull(hot, line);
      }
      const sections = newArr();
      if (hot.length > 0) pushNull(sections, `Tools (call via tools.<name>):\n${apply(arrJoin, hot, ["\n"])}`);
      if (cold.length > 0) {
        pushNull(sections, `Additional (cold, call via tools.<name>):\n${apply(arrJoin, cold, ["\n"])}`);
      }
      pushNull(
        sections,
        'Call help("name") or help("prefix") for full TS signature and parameter docs.',
      );
      return apply(arrJoin, sections, ["\n\n"]);
    }
    const lowerRaw = apply(strToLowerCase, raw, []);
    let q = apply(strStartsWith, lowerRaw, ["tools."])
      ? apply(strSlice, lowerRaw, [6])
      : lowerRaw;
    if (q === "sh") q = "shell";
    const exact = newArr();
    const prefixed = newArr();
    const substr = newArr();
    const allNames = newArr();
    for (let i = 0; i < list.length; i++) {
      const t = own(list, i);
      if (!t || typeof t !== "object") continue;
      const rawName = own(t, "name");
      if (rawName === undefined || rawName === null) continue;
      const nameStr = NativeString(rawName);
      pushNull(allNames, nameStr);
      const lowerName = apply(strToLowerCase, nameStr, []);
      if (lowerName === q) pushNull(exact, t);
      else if (apply(strStartsWith, lowerName, [q])) pushNull(prefixed, t);
      else if (apply(strIncludes, lowerName, [q])) pushNull(substr, t);
    }
    const matches =
      exact.length > 0 ? exact : prefixed.length > 0 ? prefixed : substr;
    if (matches.length === 0) {
      const names = apply(arrJoin, allNames, [", "]);
      return `No tool matching ${jsonStringify(raw)}. Available: ${names}`;
    }
    const docs = newArr();
    for (let i = 0; i < matches.length; i++) {
      pushNull(docs, formatToolDoc(own(matches, i)));
    }
    return apply(arrJoin, docs, ["\n\n"]);
  }

  globalThis.help = helpImpl;
