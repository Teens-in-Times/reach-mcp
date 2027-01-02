  // v0.4.3 ergonomic helpers: positional+opts merging, non-enumerable read/shell properties, and help().
  const LINE_PREFIX_NUM_RE = /^(\d+):(?: |\r?$)/;
  const nativeLoad = typeof globalThis.load === "function" ? globalThis.load : null;

  function isPlainOptsObject(v) {
    if (typeof v !== "object" || v === null) return false;
    const proto = getPrototypeOf(v);
    if (proto === null || proto === ObjectPrototype) return true;
    return getPrototypeOf(proto) === null;
  }

  function mergePositionalOpts(base, optsArg, toolName) {
    const merged = setPrototypeOf({}, null);
    if (optsArg !== undefined && optsArg !== null) {
      if (!isPlainOptsObject(optsArg)) {
        throw new NativeTypeError(
          `tools.${toolName}() options argument must be a plain object`,
        );
      }
      const basePath = typeof own(base, "path") === "string" ? own(base, "path") : undefined;
      const baseCmd = typeof own(base, "command") === "string" ? own(base, "command") : undefined;
      const basePat = typeof own(base, "pattern") === "string" ? own(base, "pattern") : undefined;
      const baseContent = typeof own(base, "content") === "string" ? own(base, "content") : undefined;
      const optKeys = objectKeys(optsArg);
      for (let i = 0; i < optKeys.length; i++) {
        const k = own(optKeys, i);
        const v = own(optsArg, k);
        if (basePath !== undefined && (k === "path" || k === "Path")) {
          if (v !== undefined && v !== null && v !== basePath) {
            throw new NativeTypeError(
              `tools.${toolName}() received conflicting '${k}' in positional argument and options object`,
            );
          }
          continue;
        }
        if (baseCmd !== undefined && (k === "command" || k === "Command")) {
          if (v !== undefined && v !== null && v !== baseCmd) {
            throw new NativeTypeError(
              `tools.${toolName}() received conflicting '${k}' in positional argument and options object`,
            );
          }
          continue;
        }
        if (basePat !== undefined && (k === "pattern" || k === "Pattern")) {
          if (v !== undefined && v !== null && v !== basePat) {
            throw new NativeTypeError(
              `tools.${toolName}() received conflicting '${k}' in positional argument and options object`,
            );
          }
          continue;
        }
        if (baseContent !== undefined && (k === "content" || k === "Content")) {
          if (v !== undefined && v !== null && v !== baseContent) {
            throw new NativeTypeError(
              `tools.${toolName}() received conflicting '${k}' in positional argument and options object`,
            );
          }
          continue;
        }
        if (
          basePath !== undefined &&
          v === basePath &&
          (k === "file_path" ||
            k === "filePath" ||
            k === "FilePath" ||
            k === "file" ||
            k === "File" ||
            k === "target_file" ||
            k === "targetFile" ||
            k === "TargetFile" ||
            k === "absolute_path" ||
            k === "absolutePath" ||
            k === "AbsolutePath")
        ) {
          continue;
        }
        if (
          baseCmd !== undefined &&
          v === baseCmd &&
          (k === "cmd" ||
            k === "Cmd" ||
            k === "command_line" ||
            k === "commandLine" ||
            k === "CommandLine")
        ) {
          continue;
        }
        if (
          basePat !== undefined &&
          v === basePat &&
          ((toolName === "glob" && (k === "glob" || k === "Glob")) ||
            (toolName === "grep" &&
              (k === "query" || k === "Query" || k === "regex" || k === "Regex")))
        ) {
          continue;
        }
        if (
          baseContent !== undefined &&
          v === baseContent &&
          (k === "text" ||
            k === "Text" ||
            k === "code_content" ||
            k === "codeContent" ||
            k === "CodeContent")
        ) {
          continue;
        }
        merged[k] = v;
      }
    }
    const baseKeys = objectKeys(base);
    for (let i = 0; i < baseKeys.length; i++) {
      const k = own(baseKeys, i);
      const baseVal = own(base, k);
      if (apply(hasOwn, merged, [k])) {
        const existingVal = merged[k];
        if (existingVal !== undefined && existingVal !== null && existingVal !== baseVal) {
          throw new NativeTypeError(
            `tools.${toolName}() received conflicting '${k}' in positional argument and options object`,
          );
        }
      }
      const caseVariants =
        k === "path"
          ? ["Path"]
          : k === "command"
            ? ["Command"]
            : k === "pattern"
              ? ["Pattern"]
              : k === "content"
                ? ["Content"]
                : k === "id"
                  ? ["Id"]
                  : k === "text"
                    ? ["Text"]
                    : k === "old_string"
                      ? ["oldString", "OldString"]
                      : k === "new_string"
                        ? ["newString", "NewString"]
                        : null;
      if (caseVariants !== null) {
        for (let j = 0; j < caseVariants.length; j++) {
          const vk = caseVariants[j];
          if (apply(hasOwn, merged, [vk])) {
            const existingVariant = merged[vk];
            if (
              existingVariant !== undefined &&
              existingVariant !== null &&
              existingVariant !== baseVal
            ) {
              throw new NativeTypeError(
                `tools.${toolName}() received conflicting '${vk}' in positional argument and options object`,
              );
            }
            delete merged[vk];
          }
        }
      }
      merged[k] = baseVal;
    }
    return merged;
  }

  function stripLineNumbers(text, hintOffset) {
    if (text.length === 0) return "";
    const hasTrailingNl = apply(strEndsWith, text, ["\n"]);
    const lines = splitLiteral(text, "\n");
    const count = hasTrailingNl ? lines.length - 1 : lines.length;
    if (count === 0) return text;
    const firstLine = own(lines, 0);
    const m = apply(regexpExec, LINE_PREFIX_NUM_RE, [firstLine]);
    let lineNo = m ? NativeNumber(own(m, 1)) : 0;
    if (!numberIsFinite(lineNo) || lineNo < 1) {
      lineNo =
        typeof hintOffset === "number" && numberIsFinite(hintOffset) && hintOffset >= 1
          ? mathFloor(hintOffset)
          : 1;
    }
    const out = newArr();
    for (let i = 0; i < count; i++) {
      const line = own(lines, i);
      const prefixSp = `${lineNo}: `;
      const prefixExact = `${lineNo}:`;
      if (apply(strStartsWith, line, [prefixSp])) {
        pushNull(out, apply(strSlice, line, [prefixSp.length]));
      } else if (line === prefixExact || line === `${prefixExact}\r`) {
        pushNull(out, apply(strSlice, line, [prefixExact.length]));
      } else {
        pushNull(out, line);
      }
      lineNo++;
    }
    const joined = apply(arrJoin, out, ["\n"]);
    return hasTrailingNl ? `${joined}\n` : joined;
  }

  function attachReadHelpers(res, wasRaw, requestedOffset) {
    if (!res || typeof res !== "object") return;
    try {
      if (typeof own(res, "text") !== "string") return;
      function getRawText(self) {
        if (wasRaw) return own(self, "text");
        if (own(self, "long_lines_truncated") === true) {
          throw new NativeError(
            "Cannot derive raw_text because long lines (>2000 chars) were truncated; call tools.read({ path, raw: true }).",
          );
        }
        return stripLineNumbers(own(self, "text"), requestedOffset);
      }
      if (!apply(hasOwn, res, ["raw_text"])) {
        defineProperty(res, "raw_text", {
          get() {
            return getRawText(this);
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["content"])) {
        defineProperty(res, "content", {
          get() {
            return getRawText(this);
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["lines"])) {
        defineProperty(res, "lines", {
          get() {
            const raw = getRawText(this);
            if (raw.length === 0) return [];
            const trimmed = apply(strEndsWith, raw, ["\n"])
              ? apply(strSlice, raw, [0, -1])
              : raw;
            const parts = splitLiteral(trimmed, "\n");
            const out = [];
            for (let i = 0; i < parts.length; i++) {
              const line = own(parts, i);
              apply(arrPush, out, [
                apply(strEndsWith, line, ["\r"]) ? apply(strSlice, line, [0, -1]) : line,
              ]);
            }
            return out;
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["json"])) {
        defineProperty(res, "json", {
          value: function json() {
            const raw = getRawText(this);
            try {
              return jsonParse(raw);
            } catch (e) {
              if (own(this, "truncated") === true || own(this, "long_lines_truncated") === true) {
                const emsg = e && typeof e === "object" ? own(e, "message") : undefined;
                const msg = typeof emsg === "string" ? emsg : NativeString(e);
                throw new NativeSyntaxError(
                  `${msg} (file was truncated; call tools.read({ path, raw: true }) to read the complete JSON)`,
                );
              }
              throw e;
            }
          },
          writable: true,
          enumerable: false,
          configurable: true,
        });
      }
    } catch {
      // Non-extensible/frozen result object; leave untouched.
    }
  }

  function attachShellHelpers(res) {
    if (!res || typeof res !== "object") return;
    try {
      if (!apply(hasOwn, res, ["ok"])) {
        defineProperty(res, "ok", {
          get() {
            return own(this, "exit_code") === 0 && !own(this, "error");
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["exitCode"])) {
        defineProperty(res, "exitCode", {
          get() {
            return own(this, "exit_code");
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["code"])) {
        defineProperty(res, "code", {
          get() {
            return own(this, "exit_code");
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["json"])) {
        defineProperty(res, "json", {
          value: function json() {
            const rawSo = own(this, "stdout");
            if (typeof rawSo === "string" && rawSo.length > 0) {
              try {
                return jsonParse(rawSo);
              } catch {
                // Fall through to spill_key recovery if stdout was truncated.
              }
            }
            const loadFn =
              nativeLoad !== null
                ? nativeLoad
                : typeof globalThis.load === "function"
                  ? globalThis.load
                  : null;
            if (typeof own(this, "spill_key") === "string" && loadFn !== null) {
              const spilled = loadFn(own(this, "spill_key"));
              if (typeof spilled === "string") {
                const firstSep = apply(strIndexOf, spilled, ["\n--- stderr ---\n"]);
                const firstBody = firstSep >= 0 ? apply(strSlice, spilled, [0, firstSep]) : spilled;
                try {
                  return jsonParse(firstBody);
                } catch (err) {
                  const lastSep = apply(strLastIndexOf, spilled, ["\n--- stderr ---\n"]);
                  if (lastSep >= 0 && lastSep !== firstSep) {
                    return jsonParse(apply(strSlice, spilled, [0, lastSep]));
                  }
                  throw err;
                }
              }
            }
            return jsonParse(typeof rawSo === "string" ? rawSo : "");
          },
          writable: true,
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["raw_stdout"])) {
        defineProperty(res, "raw_stdout", {
          get() {
            const loadFn =
              nativeLoad !== null
                ? nativeLoad
                : typeof globalThis.load === "function"
                  ? globalThis.load
                  : null;
            const sk = own(this, "spill_key");
            if (typeof sk === "string" && sk.length > 0 && loadFn !== null) {
              const spilled = loadFn(sk);
              if (typeof spilled === "string") {
                const sep = apply(strLastIndexOf, spilled, ["\n--- stderr ---\n"]);
                return sep >= 0 ? apply(strSlice, spilled, [0, sep]) : spilled;
              }
            }
            const rawSo = own(this, "stdout");
            return typeof rawSo === "string" ? rawSo : "";
          },
          enumerable: false,
          configurable: true,
        });
      }
      if (!apply(hasOwn, res, ["output"])) {
        defineProperty(res, "output", {
          get() {
            const rawSo = own(this, "stdout");
            const so = typeof rawSo === "string" ? rawSo : "";
            const rawSe = own(this, "stderr");
            const se = typeof rawSe === "string" ? rawSe : "";
            if (so.length > 0 && se.length > 0) {
              return apply(strEndsWith, so, ["\n"]) ? `${so}${se}` : `${so}\n${se}`;
            }
            return so.length > 0 ? so : se;
          },
          enumerable: false,
          configurable: true,
        });
      }
    } catch {
      // Non-extensible/frozen result object; leave untouched.
    }
  }

  function attachCommonHelpers(res) {
    if (!res || typeof res !== "object") return;
    try {
      if (!apply(hasOwn, res, ["ok"])) {
        defineProperty(res, "ok", {
          get() {
            const ec = own(this, "exit_code");
            return own(this, "success") !== false && !own(this, "error") && (ec === undefined || ec === 0);
          },
          enumerable: false,
          configurable: true,
        });
      }
    } catch {
      // Non-extensible/frozen result object; leave untouched.
    }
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
    const specExample = own(t, "example");
    const example =
      typeof specExample === "string" && specExample.length > 0
        ? specExample
        : typeof name === "string"
          ? own(TOOL_EXAMPLES, name)
          : undefined;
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
    const HELP_KEYWORD_MAP = setPrototypeOf(
      {
        undo: "recover",
        revert: "recover",
        rollback: "recover",
        download: "transfer",
        upload: "transfer",
        status: "shell",
        diff: "read",
        log: "shell",
        blame: "shell",
      },
      null,
    );
    let matches =
      exact.length > 0 ? exact : prefixed.length > 0 ? prefixed : substr;
    if (matches.length === 0) {
      const kwTarget = own(HELP_KEYWORD_MAP, q);
      if (typeof kwTarget === "string") {
        const kwMatches = newArr();
        for (let i = 0; i < list.length; i++) {
          const t = own(list, i);
          if (!t || typeof t !== "object") continue;
          const rawName = own(t, "name");
          if (rawName !== undefined && rawName !== null && apply(strToLowerCase, NativeString(rawName), []) === kwTarget) {
            pushNull(kwMatches, t);
          }
        }
        if (kwMatches.length > 0) matches = kwMatches;
      }
    }
    if (matches.length === 0) {
      const descMatches = newArr();
      for (let i = 0; i < list.length; i++) {
        const t = own(list, i);
        if (!t || typeof t !== "object") continue;
        const rawDesc = own(t, "description");
        if (typeof rawDesc === "string" && apply(strIncludes, apply(strToLowerCase, rawDesc, []), [q])) {
          pushNull(descMatches, t);
        }
      }
      if (descMatches.length > 0) matches = descMatches;
    }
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
