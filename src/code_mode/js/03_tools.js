  // Deterministic `tools` Proxy (single-arg shortcuts + unknown-tool guidance) and `inDir(dir)`.
  const WINDOWS_ABS_RE = /^[A-Za-z]:[\\/]/;
  const FILE_URI_RE = /^file:\/\//i;
  const MULTI_SLASH_RE = /\/{2,}/g;
  const CWD_TOOLS = new NativeSet([
    "read",
    "read_many",
    "glob",
    "grep",
    "write",
    "edit",
    "apply_patch",
    "delete",
    "rename",
    "shell",
    "tasks",
    "recover",
    "terminal_open",
  ]);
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
      sh: ["shell"],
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
      if (apply(setHas, MUTATING_OR_EXEC_TOOLS, [lower])) {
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
          payload = { path: payload };
        } else if (isArray(payload)) {
          if (!apply(hasOwn, rawMap, ["read_many"])) {
            throw new NativeTypeError(
              "tools.read(string[]) requires tools.read_many, which is unavailable or not permitted in this cell",
            );
          }
          targetName = "read_many";
          payload = { paths: payload };
        }
      } else if (toolName === "glob" && typeof payload === "string") {
        payload = { pattern: payload };
      } else if (toolName === "shell" && typeof payload === "string") {
        payload = { command: payload };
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
          const existingCwd = apply(hasOwn, payload, ["cwd"]) ? payload.cwd : undefined;
          const existingDir = apply(hasOwn, payload, ["dir"]) ? payload.dir : undefined;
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
              const copy = objectAssign({}, payload, {
                cwd: trimmedDir === "" ? scopedDir : joinDir(scopedDir, trimmedDir),
              });
              delete copy.dir;
              payload = copy;
            }
          } else if (existingCwd === undefined || existingCwd === null) {
            payload = objectAssign({}, payload, { cwd: scopedDir });
          } else if (typeof existingCwd === "string") {
            const trimmedCwd = apply(strTrim, existingCwd, []);
            payload = objectAssign({}, payload, {
              cwd: trimmedCwd === "" ? scopedDir : joinDir(scopedDir, trimmedCwd),
            });
          }
        }
      }

      return apply(rawMap[targetName], undefined, payload === undefined ? [] : [payload]);
    }

    function createToolsView(scopedDir) {
      const wrappedTarget = {};
      for (const name of availNames) {
        wrappedTarget[name] = function (...args) {
          return invokeTool(name, args, scopedDir);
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
        return createToolsView(validateDirArg(dir));
      },
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }

  // Synchronous on-demand tool documentation helper backed by `ALL_TOOLS`.
  function formatToolDoc(t) {
    let out = `tools.${t.signature}\n  ${t.description}`;
    if (isArray(t.params) && t.params.length > 0) {
      out += "\n  Params:";
      for (const p of t.params) {
        if (isArray(p) && p.length >= 2) {
          out += `\n    - ${p[0]}: ${p[1]}`;
        }
      }
    }
    return out;
  }

  globalThis.help = function help(nameOrPrefix) {
    const list = isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
    const raw =
      nameOrPrefix === undefined || nameOrPrefix === null
        ? ""
        : apply(strTrim, NativeString(nameOrPrefix), []);
    if (!raw) {
      const hot = [];
      const cold = [];
      for (let i = 0; i < list.length; i++) {
        const t = list[i];
        const line = `  ${t.name}: ${t.description}`;
        if (t.cold) apply(arrPush, cold, [line]);
        else apply(arrPush, hot, [line]);
      }
      const sections = [];
      if (hot.length > 0) apply(arrPush, sections, [`Tools:\n${apply(arrJoin, hot, ["\n"])}`]);
      if (cold.length > 0) {
        apply(arrPush, sections, [`Additional (cold):\n${apply(arrJoin, cold, ["\n"])}`]);
      }
      apply(arrPush, sections, [
        'Call help("name") or help("prefix") for full TS signature and parameter docs.',
      ]);
      return apply(arrJoin, sections, ["\n\n"]);
    }
    const lowerRaw = apply(strToLowerCase, raw, []);
    const q = apply(strStartsWith, lowerRaw, ["tools."])
      ? apply(strSlice, lowerRaw, [6])
      : lowerRaw;
    let matches = apply(arrFilter, list, [
      (t) => apply(strToLowerCase, NativeString(t.name), []) === q,
    ]);
    if (matches.length === 0) {
      matches = apply(arrFilter, list, [
        (t) => apply(strStartsWith, apply(strToLowerCase, NativeString(t.name), []), [q]),
      ]);
    }
    if (matches.length === 0) {
      matches = apply(arrFilter, list, [
        (t) => apply(strIncludes, apply(strToLowerCase, NativeString(t.name), []), [q]),
      ]);
    }
    if (matches.length === 0) {
      const names = apply(arrJoin, apply(arrMap, list, [(t) => t.name]), [", "]);
      return `No tool matching ${jsonStringify(raw)}. Available: ${names}`;
    }
    return apply(arrJoin, apply(arrMap, matches, [formatToolDoc]), ["\n\n"]);
  };
