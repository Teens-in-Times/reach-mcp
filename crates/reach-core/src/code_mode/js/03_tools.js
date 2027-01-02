  function wrapTools(mutatingOrExecTools) {
    const isUnifiedSurface = arguments[1] === "unified";
    const MUTATING_OR_EXEC_TOOLS = new NativeSet();
    if (isArray(mutatingOrExecTools)) {
      for (let i = 0; i < mutatingOrExecTools.length; i++) {
        apply(setAdd, MUTATING_OR_EXEC_TOOLS, [mutatingOrExecTools[i]]);
      }
    }
    const markCallForm =
      typeof globalThis.__reach_mark_call_form === "function"
        ? globalThis.__reach_mark_call_form
        : null;
    if (markCallForm !== null) {
      try {
        delete globalThis.__reach_mark_call_form;
      } catch {
        // Non-configurable host test harness; ignore.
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


    let cellCwd = null;

    function invokeTool(toolName, args) {
      let targetName = toolName;
      let payload = normalizeToolPayload(toolName, args);

      if (cellCwd !== null && apply(setHas, CWD_TOOLS, [targetName])) {
        if (payload === undefined || payload === null) {
          payload = { cwd: cellCwd };
        } else if (typeof payload === "object" && !isArray(payload)) {
          const copy = setPrototypeOf({}, null);
          const keys = objectKeys(payload);
          for (let i = 0; i < keys.length; i++) {
            const k = keys[i];
            copy[k] = payload[k];
          }
          const existingCwd = copy.cwd;
          const existingPascalCwd = copy.Cwd;
          const existingWorkdir = copy.workdir;
          const existingPascalWorkdir = copy.Workdir;
          const hasCwd = existingCwd !== undefined && existingCwd !== null;
          const hasPascalCwd = existingPascalCwd !== undefined && existingPascalCwd !== null;
          const hasWorkdir = existingWorkdir !== undefined && existingWorkdir !== null;
          const hasPascalWorkdir = existingPascalWorkdir !== undefined && existingPascalWorkdir !== null;
          const workdirCount =
            (hasCwd ? 1 : 0) +
            (hasPascalCwd ? 1 : 0) +
            (hasWorkdir ? 1 : 0) +
            (hasPascalWorkdir ? 1 : 0);
          if (workdirCount === 0) {
            copy.cwd = cellCwd;
          } else if (workdirCount === 1) {
            if (hasWorkdir && typeof existingWorkdir === "string") {
              const trimmed = apply(strTrim, existingWorkdir, []);
              copy.workdir = trimmed === "" ? cellCwd : joinDir(cellCwd, trimmed);
            } else if (hasPascalWorkdir && typeof existingPascalWorkdir === "string") {
              const trimmed = apply(strTrim, existingPascalWorkdir, []);
              copy.Workdir = trimmed === "" ? cellCwd : joinDir(cellCwd, trimmed);
            } else if (hasPascalCwd && typeof existingPascalCwd === "string") {
              const trimmed = apply(strTrim, existingPascalCwd, []);
              copy.Cwd = trimmed === "" ? cellCwd : joinDir(cellCwd, trimmed);
            } else if (hasCwd && typeof existingCwd === "string") {
              const trimmed = apply(strTrim, existingCwd, []);
              copy.cwd = trimmed === "" ? cellCwd : joinDir(cellCwd, trimmed);
            }
          }
          payload = copy;
        }
      }

      const isReadObj = targetName === "read" && payload !== null && typeof payload === "object";
      const wasRawRead = isReadObj && own(payload, "raw") === true;
      let requestedReadOffset;
      if (isReadObj && !own(payload, "tail")) {
        const off0 = own(payload, "offset");
        const sl1 = own(payload, "start_line");
        const sl2 = own(payload, "StartLine");
        const sl3 = own(payload, "startLine");
        requestedReadOffset =
          off0 !== undefined && off0 !== null
            ? off0
            : sl1 !== undefined && sl1 !== null
              ? sl1
              : sl2 !== undefined && sl2 !== null
                ? sl2
                : sl3 !== undefined && sl3 !== null
                  ? sl3
                  : undefined;
      }
      const isPositional =
        args.length > 0 && (typeof own(args, 0) === "string" || isArray(own(args, 0)));
      let promise;
      if (markCallForm !== null) {
        markCallForm(isPositional);
      }
      try {
        promise = apply(rawMap[targetName], undefined, payload === undefined ? [] : [payload]);
      } finally {
        if (markCallForm !== null) {
          markCallForm(false);
        }
      }
      return apply(promiseThen, apply(promiseResolve, NativePromise, [promise]), [
        (res) => {
          if (targetName === "read") {
            attachReadHelpers(res, wasRawRead, requestedReadOffset);
            trackPendingNextSymbols(res);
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

    const wrappedTarget = {};
    for (const name of availNames) {
      wrappedTarget[name] = function (...args) {
        return invokeTool(name, args);
      };
    }
    freeze(wrappedTarget);

    const rootTools = new Proxy(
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
              const lowerProp = apply(strToLowerCase, prop, []);
              if (apply(setHas, DIR_LIST_ALIASES, [lowerProp]) && apply(hasOwn, target, ["read"])) {
                const hasGlob = apply(hasOwn, target, ["glob"]);
                return function (...args) {
                  const first = args.length > 0 ? own(args, 0) : undefined;
                  if (first === undefined || first === null) {
                    const obj = setPrototypeOf({ path: "." }, null);
                    return invokeTool("read", [obj]);
                  }
                  if (typeof first === "string") {
                    if (
                      hasGlob &&
                      (apply(strIncludes, first, ["*"]) ||
                        apply(strIncludes, first, ["?"]) ||
                        apply(strIncludes, first, ["["]))
                    ) {
                      return invokeTool("glob", args);
                    }
                    return invokeTool("read", args);
                  }
                  if (isPlainOptsObject(first)) {
                    if (hasGlob && typeof own(first, "pattern") === "string") {
                      return invokeTool("glob", args);
                    }
                    const cloned = setPrototypeOf({}, null);
                    const keys = objectKeys(first);
                    for (let i = 0; i < keys.length; i++) {
                      const k = own(keys, i);
                      cloned[k] = own(first, k);
                    }
                    const pathAliasKeys = [
                      "path",
                      "Path",
                      "file_path",
                      "filePath",
                      "FilePath",
                      "file",
                      "File",
                      "target_file",
                      "targetFile",
                      "TargetFile",
                      "absolute_path",
                      "absolutePath",
                      "AbsolutePath",
                    ];
                    let hasAnyPath = false;
                    for (let i = 0; i < pathAliasKeys.length; i++) {
                      const pk = pathAliasKeys[i];
                      if (
                        apply(hasOwn, cloned, [pk]) &&
                        own(cloned, pk) !== undefined &&
                        own(cloned, pk) !== null
                      ) {
                        hasAnyPath = true;
                        break;
                      }
                    }
                    if (!hasAnyPath) {
                      cloned.path = ".";
                    }
                    const nextArgs = setPrototypeOf([cloned], null);
                    for (let i = 1; i < args.length; i++) {
                      pushNull(nextArgs, own(args, i));
                    }
                    return invokeTool("read", nextArgs);
                  }
                  return invokeTool("read", args);
                };
              }
              const aliasTargets = own(TOOL_ALIASES, lowerProp);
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

    defineProperty(globalThis, "tools", {
      value: rootTools,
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
