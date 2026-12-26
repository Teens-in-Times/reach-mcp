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
      let payload = normalizeToolPayload(toolName, args);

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

      const wasRawRead =
        targetName === "read" && payload !== null && typeof payload === "object" && own(payload, "raw") === true;
      const requestedReadOffset =
        targetName === "read" &&
        payload !== null &&
        typeof payload === "object" &&
        !own(payload, "tail")
          ? own(payload, "offset")
          : undefined;
      const promise = apply(rawMap[targetName], undefined, payload === undefined ? [] : [payload]);
      return apply(promiseThen, apply(promiseResolve, NativePromise, [promise]), [
        (res) => {
          if (targetName === "read") {
            attachReadHelpers(res, wasRawRead, requestedReadOffset);
          } else if (targetName === "shell" && res !== null && typeof res === "object") {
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
            attachShellHelpers(res);
          }
          attachCommonHelpers(res);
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
              if (
                typeof prop === "string" &&
                apply(strToLowerCase, prop, []) === "sh" &&
                apply(hasOwn, target, ["shell"])
              ) {
                return reflectGet(target, "shell", target);
              }
              if (typeof prop === "string") {
                const aliasTargets = own(TOOL_ALIASES, apply(strToLowerCase, prop, []));
                if (isArray(aliasTargets) && aliasTargets.length === 1) {
                  const mapped = own(aliasTargets, 0);
                  if (apply(hasOwn, target, [mapped])) {
                    return reflectGet(target, mapped, target);
                  }
                }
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
    if (apply(hasOwn, rawMap, ["info"])) {
      defineProperty(globalThis, "info", {
        value: function info(...args) {
          return apply(rootTools.info, rootTools, args);
        },
        writable: true,
        enumerable: false,
        configurable: true,
      });
    }
  }
