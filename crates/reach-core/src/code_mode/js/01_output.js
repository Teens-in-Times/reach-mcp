  // Decouple explicit text output (`text`, `print`, `console.*`, `content({type:"text"})`)
  // from explicit media output (`image`, `content({type:"image"})`) so calling `text()` or
  // `console.log()` still suppresses plain text return values without silently swallowing
  // returned Image/Audio/Blob objects.
  let explicitTextCalled = false;
  let explicitMediaCalled = false;
  const pendingReadRoadmaps = setPrototypeOf([], null);
  const MAX_TRACKED_READ_ROADMAPS = 6;
  const MAX_AUTO_ROADMAP_FILES = 2;
  const MAX_AUTO_ROADMAP_LINE_CHARS = 400;

  function shortRoadmapLabel(rawPath) {
    if (typeof rawPath !== "string" || rawPath.length === 0) return "file";
    const i1 = apply(strLastIndexOf, rawPath, ["/"]);
    const i2 = apply(strLastIndexOf, rawPath, ["\\"]);
    const idx = i1 > i2 ? i1 : i2;
    return idx >= 0 && idx + 1 < rawPath.length ? apply(strSlice, rawPath, [idx + 1]) : rawPath;
  }

  function releaseRoadmapEntry(entry) {
    entry.rendered = true;
    entry.res = null;
    entry.text = "";
    entry.syms = null;
  }

  function trackPendingNextSymbols(res) {
    if (!res || typeof res !== "object") {
      return;
    }
    const rText = own(res, "text");
    const nextSyms = own(res, "next_symbols");
    if (
      typeof rText !== "string" ||
      rText.length < 32 ||
      !apply(strIncludes, rText, ["\n"]) ||
      !isArray(nextSyms) ||
      nextSyms.length === 0
    ) {
      return;
    }
    const symsClean = setPrototypeOf([], null);
    for (let i = 0; i < nextSyms.length; i++) {
      const s = own(nextSyms, i);
      if (typeof s === "string" && s.length > 0) {
        symsClean[symsClean.length] = s;
      }
    }
    if (symsClean.length === 0) return;
    const label = shortRoadmapLabel(own(res, "path"));
    let freeIdx = -1;
    for (let i = 0; i < pendingReadRoadmaps.length; i++) {
      const entry = own(pendingReadRoadmaps, i);
      if (!entry || entry.rendered) {
        if (freeIdx < 0) freeIdx = i;
        continue;
      }
      if (entry.label === label && entry.text === rText) {
        entry.res = res;
        entry.syms = symsClean;
        return;
      }
    }
    const slot = setPrototypeOf(
      {
        res,
        label,
        text: rText,
        syms: symsClean,
        rendered: false,
      },
      null,
    );
    if (freeIdx >= 0) {
      pendingReadRoadmaps[freeIdx] = slot;
    } else if (pendingReadRoadmaps.length < MAX_TRACKED_READ_ROADMAPS) {
      pendingReadRoadmaps[pendingReadRoadmaps.length] = slot;
    }
  }

  function markNextSymbolsRendered(res) {
    const renderedText = res && typeof res === "object" ? own(res, "text") : undefined;
    const renderedLabel =
      res && typeof res === "object" ? shortRoadmapLabel(own(res, "path")) : undefined;
    for (let i = 0; i < pendingReadRoadmaps.length; i++) {
      const entry = own(pendingReadRoadmaps, i);
      if (!entry || entry.rendered) continue;
      if (
        entry.res === res ||
        (typeof renderedText === "string" &&
          entry.label === renderedLabel &&
          entry.text === renderedText)
      ) {
        releaseRoadmapEntry(entry);
      }
    }
  }

  function appendUnrenderedNextSymbols(str) {
    if (pendingReadRoadmaps.length === 0 || typeof str !== "string" || str.length < 32) {
      return str;
    }
    if (!apply(strIncludes, str, ["\n"])) {
      return str;
    }
    const trimmed = apply(strTrim, str, []);
    if (
      (apply(strStartsWith, trimmed, ["{"]) && apply(strEndsWith, trimmed, ["}"])) ||
      (apply(strStartsWith, trimmed, ["["]) && apply(strEndsWith, trimmed, ["]"]))
    ) {
      return str;
    }
    const notes = setPrototypeOf([], null);
    for (let i = 0; i < pendingReadRoadmaps.length && notes.length < MAX_AUTO_ROADMAP_FILES; i++) {
      const entry = own(pendingReadRoadmaps, i);
      if (!entry || entry.rendered) continue;
      if (apply(strIncludes, str, [entry.text])) {
        let line = `[next symbols (${entry.label}): ${apply(arrJoin, entry.syms, [", "])}]`;
        if (line.length > MAX_AUTO_ROADMAP_LINE_CHARS) {
          let cut = MAX_AUTO_ROADMAP_LINE_CHARS - 2;
          const prevCode = apply(strCharCodeAt, line, [cut - 1]);
          if (prevCode >= 0xd800 && prevCode <= 0xdbff) {
            cut -= 1;
          }
          line = `${apply(strSlice, line, [0, cut])}…]`;
        }
        releaseRoadmapEntry(entry);
        notes[notes.length] = line;
      }
    }
    if (notes.length === 0) return str;
    const sep = apply(strEndsWith, str, ["\n"]) ? "" : "\n";
    return `${str}${sep}${apply(arrJoin, notes, ["\n"])}`;
  }

  function isImageBlock(val) {
    if (!val || typeof val !== "object") return false;
    try {
      return own(val, "type") === "image";
    } catch {
      return false;
    }
  }

  globalThis.content = function content(value) {
    const iterate =
      typeof value === "string" || value == null ? undefined : value[iteratorKey];
    if (typeof iterate !== "function") {
      const res = emitBlock(value);
      if (isImageBlock(value)) {
        explicitMediaCalled = true;
      } else {
        explicitTextCalled = true;
      }
      return res;
    }
    const iter = apply(iterate, value, []);
    const blocks = setPrototypeOf({ [iteratorKey]: () => iter }, null);
    let emittedAny = false;
    for (const block of blocks) {
      emitBlock(block);
      emittedAny = true;
      if (isImageBlock(block)) {
        explicitMediaCalled = true;
      } else {
        explicitTextCalled = true;
      }
    }
    if (!emittedAny) {
      explicitTextCalled = true;
    }
  };

  globalThis.image = function image(...args) {
    const res = apply(emitImage, undefined, args);
    explicitMediaCalled = true;
    return res;
  };

  const setDelete = NativeSet.prototype.delete;
  const MAX_FMT_DEPTH = 4;
  const MAX_FMT_NODES = 64;
  const MAX_TA_PREVIEW = 8;
  const MULTILINE_SECTION_MIN_LEN = 160;

  function safeObjectToString(v) {
    try {
      return apply(objectToString, v, []);
    } catch {
      return "[Object]";
    }
  }

  function formatTypedArraySummary(ta) {
    const tag = safeObjectToString(ta);
    const typeName =
      typeof tag === "string" && tag.length > 9 && apply(strSlice, tag, [0, 8]) === "[object "
        ? apply(strSlice, tag, [8, -1])
        : "TypedArray";
    let len = 0;
    try {
      len = typedArrayLengthGetter ? apply(typedArrayLengthGetter, ta, []) : 0;
    } catch {
      return `${typeName}(detached)`;
    }
    const previewCount = len < MAX_TA_PREVIEW ? len : MAX_TA_PREVIEW;
    const preview = setPrototypeOf([], null);
    for (let i = 0; i < previewCount; i++) {
      try {
        const item = reflectGet(ta, i, ta);
        preview[preview.length] = typeof item === "bigint" ? `${NativeString(item)}n` : NativeString(item);
      } catch {
        preview[preview.length] = "[Throws]";
      }
    }
    const suffix = len > MAX_TA_PREVIEW ? ", ..." : "";
    return `${typeName}(${len}) [${apply(arrJoin, preview, [", "])}${suffix}]`;
  }

  function safeFormatObject(root) {
    const seen = new NativeSet();
    let nodes = 0;
    function fmt(val, depth) {
      if (val === null || val === undefined) return NativeString(val);
      const t = typeof val;
      if (t === "string") return jsonStringify(val);
      if (t === "bigint") return `${NativeString(val)}n`;
      if (t !== "object") return NativeString(val);
      if (isArrayBufferView(val)) {
        if (isNativeDataView(val)) {
          try {
            return `DataView(${apply(dataViewByteLengthGetter, val, [])})`;
          } catch {
            return "DataView(detached)";
          }
        }
        return formatTypedArraySummary(val);
      }
      if (apply(setHas, seen, [val])) return "[Circular]";
      if (depth >= MAX_FMT_DEPTH) return safeObjectToString(val);
      if (++nodes > MAX_FMT_NODES) return "[...]";
      apply(setAdd, seen, [val]);
      try {
        if (isArray(val)) {
          const len = val.length;
          const limit = len < MAX_FMT_NODES ? len : MAX_FMT_NODES;
          const parts = setPrototypeOf([], null);
          for (let i = 0; i < limit; i++) {
            let elem;
            try {
              elem = reflectGet(val, i, val);
            } catch {
              parts[parts.length] = "[Throws]";
              continue;
            }
            parts[parts.length] = fmt(elem, depth + 1);
            if (nodes > MAX_FMT_NODES) break;
          }
          if (len > parts.length) parts[parts.length] = "...";
          return `[${apply(arrJoin, parts, [", "])}]`;
        }
        const keys = objectKeys(val);
        const parts = setPrototypeOf([], null);
        for (let i = 0; i < keys.length; i++) {
          if (i >= MAX_FMT_NODES || nodes > MAX_FMT_NODES) {
            parts[parts.length] = "...";
            break;
          }
          const k = keys[i];
          let propVal;
          try {
            propVal = reflectGet(val, k, val);
          } catch {
            parts[parts.length] = `${k}: [Throws]`;
            continue;
          }
          parts[parts.length] = `${k}: ${fmt(propVal, depth + 1)}`;
        }
        return `{ ${apply(arrJoin, parts, [", "])} }`;
      } finally {
        apply(setDelete, seen, [val]);
      }
    }
    try {
      return fmt(root, 0);
    } catch {
      return safeObjectToString(root);
    }
  }

  function formatArg(v) {
    return formatArgInner(v, null);
  }

  function formatArgInner(v, seen) {
    if (typeof v === "string") return v;
    if (v === null || v === undefined || typeof v !== "object") return NativeString(v);
    if (seen && apply(setHas, seen, [v])) return "[Circular]";
    if (isArrayBufferView(v) && !isNativeDataView(v)) {
      return formatTypedArraySummary(v);
    }
    const vFmt = apply(weakMapGet, leanFormatters, [v]);
    if (typeof vFmt === "function") {
      try {
        const lean = apply(vFmt, v, []);
        if (typeof lean === "string") return lean;
      } catch {
        // fall through to JSON.stringify
      }
    }
    if (isArray(v)) {
      let len = 0;
      try {
        len = v.length;
      } catch {
        len = 0;
      }
      if (len > 0 && len <= MAX_FMT_NODES) {
        let allLeanOrStr = true;
        let hasRich = false;
        const parts = setPrototypeOf([], null);
        for (let i = 0; i < len; i++) {
          let hasIdx = false;
          try {
            hasIdx = apply(hasOwn, v, [i]);
          } catch {
            allLeanOrStr = false;
            break;
          }
          if (!hasIdx) {
            allLeanOrStr = false;
            break;
          }
          let el;
          try {
            el = own(v, i);
          } catch {
            allLeanOrStr = false;
            break;
          }
          if (typeof el === "string") {
            if (!hasRich && el.length > MULTILINE_SECTION_MIN_LEN && apply(strIncludes, el, ["\n"])) {
              hasRich = true;
            }
            parts[parts.length] = el;
            continue;
          }
          const elFmt = el && typeof el === "object" ? apply(weakMapGet, leanFormatters, [el]) : undefined;
          if (typeof elFmt !== "function") {
            allLeanOrStr = false;
            break;
          }
          try {
            const lean = apply(elFmt, el, []);
            if (typeof lean !== "string") {
              allLeanOrStr = false;
              break;
            }
            hasRich = true;
            parts[parts.length] = lean;
          } catch {
            allLeanOrStr = false;
            break;
          }
        }
        if (allLeanOrStr && hasRich) return apply(arrJoin, parts, ["\n\n"]);
        let allSettled = true;
        let hasRichSettled = false;
        const settledMeta = setPrototypeOf([], null);
        for (let i = 0; i < len; i++) {
          let hasIdx = false;
          try {
            hasIdx = apply(hasOwn, v, [i]);
          } catch {
            allSettled = false;
            break;
          }
          if (!hasIdx) {
            allSettled = false;
            break;
          }
          let el;
          try {
            el = own(v, i);
          } catch {
            allSettled = false;
            break;
          }
          if (!el || typeof el !== "object") {
            allSettled = false;
            break;
          }
          let status;
          try {
            status = own(el, "status");
          } catch {
            allSettled = false;
            break;
          }
          if (status === "fulfilled") {
            let hasVal = false;
            let val;
            try {
              hasVal = apply(hasOwn, el, ["value"]);
              if (hasVal) val = own(el, "value");
            } catch {
              allSettled = false;
              break;
            }
            if (!hasVal) {
              allSettled = false;
              break;
            }
            if (!hasRichSettled) {
              if (typeof val === "string") {
                if (val.length > MULTILINE_SECTION_MIN_LEN && apply(strIncludes, val, ["\n"])) {
                  hasRichSettled = true;
                }
              } else if (val && typeof val === "object") {
                if (typeof apply(weakMapGet, leanFormatters, [val]) === "function") {
                  hasRichSettled = true;
                }
              }
            }
            settledMeta[settledMeta.length] = setPrototypeOf({ status: "fulfilled", value: val }, null);
          } else if (status === "rejected") {
            let hasReason = false;
            let reason;
            try {
              hasReason = apply(hasOwn, el, ["reason"]);
              if (hasReason) reason = own(el, "reason");
            } catch {
              allSettled = false;
              break;
            }
            if (!hasReason) {
              allSettled = false;
              break;
            }
            settledMeta[settledMeta.length] = setPrototypeOf({ status: "rejected", reason }, null);
          } else {
            allSettled = false;
            break;
          }
        }
        if (allSettled && hasRichSettled) {
          const nextSeen = seen || new NativeSet();
          apply(setAdd, nextSeen, [v]);
          try {
            const settledParts = setPrototypeOf([], null);
            for (let i = 0; i < settledMeta.length; i++) {
              const entry = own(settledMeta, i);
              if (entry.status === "fulfilled") {
                settledParts[settledParts.length] = formatArgInner(entry.value, nextSeen);
              } else {
                const reason = entry.reason;
                let errMsg;
                if (typeof reason === "string") {
                  errMsg = reason;
                } else if (reason && typeof reason === "object") {
                  try {
                    const msg = apply(hasOwn, reason, ["message"]) ? own(reason, "message") : undefined;
                    errMsg =
                      typeof msg === "string" && msg.length > 0
                        ? msg
                        : formatArgInner(reason, nextSeen);
                  } catch {
                    errMsg = formatArgInner(reason, nextSeen);
                  }
                } else {
                  errMsg = formatArgInner(reason, nextSeen);
                }
                settledParts[settledParts.length] = `[rejected] ${errMsg}`;
              }
            }
            return apply(arrJoin, settledParts, ["\n\n"]);
          } finally {
            apply(setDelete, nextSeen, [v]);
          }
        }
      }
    }
    try {
      const s = jsonStringify(v);
      if (s !== undefined) return s;
    } catch {
      // circular object, BigInt, or non-JSON-serializable value; prefer custom own toString if present
      if (apply(hasOwn, v, ["toString"])) {
        try {
          const toStr = reflectGet(v, "toString", v);
          if (typeof toStr === "function") {
            const custom = apply(toStr, v, []);
            if (typeof custom === "string") return custom;
          }
        } catch {
          // fall through to safeFormatObject
        }
      }
    }
    return safeFormatObject(v);
  }

  function formatArgs(args) {
    let out = "";
    for (let i = 0; i < args.length; i++) {
      if (i > 0) out += " ";
      out += formatArg(args[i]);
    }
    return out;
  }

  function emitSingleValue(v) {
    if (typeof v === "string") {
      return emitText(appendUnrenderedNextSymbols(v));
    }
    if (
      v === null ||
      v === undefined ||
      typeof v === "boolean" ||
      typeof v === "number" ||
      typeof v === "bigint"
    ) {
      return emitText(v);
    }
    return emitText(appendUnrenderedNextSymbols(formatArg(v)));
  }

  // Variadic text(...args): single-arg primitive keeps direct zero-overcopy native fast path;
  // objects/symbols/multi-arg use formatArg so text() and console.log() stay aligned.
  globalThis.text = function text(...args) {
    explicitTextCalled = true;
    if (args.length === 0) {
      return emitText(undefined);
    }
    if (args.length === 1) {
      return emitSingleValue(args[0]);
    }
    return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
  };

  // Silent defensive alias for models that reach for `print(...)`.
  globalThis.print = globalThis.text;

  // Route console methods to text() instead of host stdout.
  globalThis.console = freeze({
    log: (...args) => {
      explicitTextCalled = true;
      return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
    },
    info: (...args) => {
      explicitTextCalled = true;
      return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
    },
    warn: (...args) => {
      explicitTextCalled = true;
      return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
    },
    error: (...args) => {
      explicitTextCalled = true;
      return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
    },
    debug: (...args) => {
      explicitTextCalled = true;
      return emitText(appendUnrenderedNextSymbols(formatArgs(args)));
    },
  });
