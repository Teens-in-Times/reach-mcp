  // v0.4.4 zero-privilege V8 micro-stdlib: path, sleep, URL/URLSearchParams, read-only process, require().
  const rawPlatform = globalThis.__reach_platform;
  delete globalThis.__reach_platform;
  const HOST_PLATFORM = typeof rawPlatform === "string" && rawPlatform.length > 0 ? rawPlatform : "linux";
  const StdlibSetTimeout = globalThis.setTimeout;
  const StdlibEncodeURIComponent = globalThis.encodeURIComponent;
  const StdlibDecodeURIComponent = globalThis.decodeURIComponent;
  function isAsciiAlpha(code) {
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
  }

  function replaceAllLiteral(str, needle, replacement) {
    if (needle.length === 0) return str;
    let idx = apply(strIndexOf, str, [needle, 0]);
    if (idx < 0) return str;
    const out = newArr();
    const needleLen = needle.length;
    let start = 0;
    while (idx >= 0) {
      pushNull(out, apply(strSlice, str, [start, idx]));
      pushNull(out, replacement);
      start = idx + needleLen;
      idx = apply(strIndexOf, str, [needle, start]);
    }
    pushNull(out, apply(strSlice, str, [start]));
    return apply(arrJoin, out, [""]);
  }

  function pushSafeArray(arr, val) {
    defineProperty(arr, arr.length, {
      value: val,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  function stripTrailingSlash(s, rootLen) {
    let end = s.length;
    while (end > rootLen && s[end - 1] === "/") end--;
    return apply(strSlice, s, [0, end]);
  }

  // BUG-12: Separate pure-POSIX `path.posix` (where `\` is a literal filename char and `C:` / `//srv/share`
  // are never treated as Windows roots) from `win32` host `path` normalization.
  function makePathApi(winMode) {
    function normPathInput(p) {
      if (typeof p !== "string") {
        throw new NativeTypeError("Path must be a string");
      }
      return winMode ? replaceAllLiteral(p, "\\", "/") : p;
    }

    function splitRoot(p) {
      if (winMode) {
        if (
          p.length >= 2 &&
          apply(strCharCodeAt, p, [1]) === 58 &&
          isAsciiAlpha(apply(strCharCodeAt, p, [0]))
        ) {
          const prefix = apply(strSlice, p, [0, 2]);
          const rest = apply(strSlice, p, [2]);
          if (apply(strStartsWith, rest, ["/"])) {
            return { root: `${prefix}/`, rest: apply(strSlice, rest, [1]), isAbs: true };
          }
          return { root: prefix, rest, isAbs: false };
        }
        if (apply(strStartsWith, p, ["//"])) {
          const after = apply(strSlice, p, [2]);
          const parts = splitLiteral(after, "/");
          if (parts.length >= 2 && own(parts, 0).length > 0 && own(parts, 1).length > 0) {
            const unc = `//${own(parts, 0)}/${own(parts, 1)}`;
            const remParts = newArr();
            for (let i = 2; i < parts.length; i++) {
              pushNull(remParts, own(parts, i));
            }
            const rem = apply(arrJoin, remParts, ["/"]);
            return { root: `${unc}/`, rest: rem, isAbs: true };
          }
          return { root: "/", rest: after, isAbs: true };
        }
      }
      if (apply(strStartsWith, p, ["/"])) {
        let idx = 1;
        while (idx < p.length && p[idx] === "/") idx++;
        return { root: "/", rest: apply(strSlice, p, [idx]), isAbs: true };
      }
      return { root: "", rest: p, isAbs: false };
    }

    function normalizeImpl(raw) {
      const s = normPathInput(raw);
      if (s.length === 0) return ".";
      const trailingSlash = apply(strEndsWith, s, ["/"]) && s.length > 1;
      const { root, rest, isAbs } = splitRoot(s);
      const parts = splitLiteral(rest, "/");
      const stack = newArr();
      for (let i = 0; i < parts.length; i++) {
        const seg = own(parts, i);
        if (seg === "" || seg === ".") continue;
        if (seg === "..") {
          if (stack.length > 0 && own(stack, stack.length - 1) !== "..") {
            stack.length -= 1;
          } else if (!isAbs) {
            pushNull(stack, "..");
          }
        } else {
          pushNull(stack, seg);
        }
      }
      const body = apply(arrJoin, stack, ["/"]);
      if (isAbs) {
        if (body.length === 0) return root;
        return trailingSlash ? `${root}${body}/` : `${root}${body}`;
      }
      if (root.length > 0) {
        if (body.length === 0) return `${root}.`;
        return trailingSlash ? `${root}${body}/` : `${root}${body}`;
      }
      if (body.length === 0) return trailingSlash ? "./" : ".";
      return trailingSlash ? `${body}/` : body;
    }

    function joinImpl(...segments) {
      const parts = newArr();
      for (let i = 0; i < segments.length; i++) {
        const seg = own(segments, i);
        if (typeof seg !== "string") {
          throw new NativeTypeError("path.join arguments must be strings");
        }
        if (seg.length > 0) pushNull(parts, seg);
      }
      if (parts.length === 0) return ".";
      return normalizeImpl(apply(arrJoin, parts, ["/"]));
    }

    function isAbsoluteImpl(raw) {
      return splitRoot(normPathInput(raw)).isAbs;
    }

    function dirnameImpl(raw) {
      const s = normPathInput(raw);
      if (s.length === 0) return ".";
      const { root } = splitRoot(s);
      const trimmed = stripTrailingSlash(s, root.length);
      if (trimmed.length <= root.length) {
        return root.length > 0 ? root : ".";
      }
      let idx = trimmed.length - 1;
      while (idx >= root.length && trimmed[idx] !== "/") idx--;
      if (idx < root.length) {
        return root.length > 0 ? root : ".";
      }
      const dir = stripTrailingSlash(apply(strSlice, trimmed, [0, idx]), root.length);
      return dir.length === 0 ? (root.length > 0 ? root : ".") : dir;
    }

    function basenameImpl(raw, ext) {
      const s = normPathInput(raw);
      if (s.length === 0) return "";
      const { root } = splitRoot(s);
      const trimmed = stripTrailingSlash(s, root.length);
      if (trimmed.length <= root.length) return "";
      let idx = trimmed.length - 1;
      while (idx >= root.length && trimmed[idx] !== "/") idx--;
      let base = apply(strSlice, trimmed, [idx + 1]);
      if (typeof ext === "string" && ext.length > 0 && apply(strEndsWith, base, [ext])) {
        base = apply(strSlice, base, [0, base.length - ext.length]);
      }
      return base;
    }

    function extnameImpl(raw) {
      const base = basenameImpl(raw);
      if (base.length <= 1) return "";
      let dot = -1;
      for (let i = base.length - 1; i >= 1; i--) {
        if (base[i] === ".") {
          dot = i;
          break;
        }
      }
      return dot <= 0 ? "" : apply(strSlice, base, [dot]);
    }

    function resolveImpl(...segments) {
      let resolved = "";
      let isAbs = false;
      for (let i = segments.length - 1; i >= 0 && !isAbs; i--) {
        const seg = own(segments, i);
        if (typeof seg !== "string") throw new NativeTypeError("path.resolve arguments must be strings");
        if (seg.length === 0) continue;
        resolved = resolved.length > 0 ? `${seg}/${resolved}` : seg;
        isAbs = splitRoot(normPathInput(seg)).isAbs;
      }
      if (!isAbs) {
        const base = typeof globalThis.cd === "function" ? globalThis.cd() : ".";
        resolved = resolved.length > 0 ? `${base}/${resolved}` : base;
      }
      const norm = normalizeImpl(resolved);
      const { root } = splitRoot(norm);
      return norm.length > root.length ? stripTrailingSlash(norm, root.length) : norm;
    }

    function relativeImpl(from, to) {
      if (typeof from !== "string" || typeof to !== "string") {
        throw new NativeTypeError("path.relative arguments must be strings");
      }
      const absFrom = resolveImpl(from);
      const absTo = resolveImpl(to);
      const fromParts = splitRoot(absFrom);
      const toParts = splitRoot(absTo);
      const normRoot = (rt) => (winMode ? apply(strToLowerCase, rt, []) : rt);
      if (normRoot(fromParts.root) !== normRoot(toParts.root)) {
        return absTo;
      }
      const fromSegs = fromParts.rest.length > 0 ? splitLiteral(fromParts.rest, "/") : newArr();
      const toSegs = toParts.rest.length > 0 ? splitLiteral(toParts.rest, "/") : newArr();
      const minLen = fromSegs.length < toSegs.length ? fromSegs.length : toSegs.length;
      let common = 0;
      while (common < minLen) {
        const a = own(fromSegs, common);
        const b = own(toSegs, common);
        const eq = winMode
          ? apply(strToLowerCase, a, []) === apply(strToLowerCase, b, [])
          : a === b;
        if (!eq) break;
        common++;
      }
      const out = newArr();
      for (let i = common; i < fromSegs.length; i++) {
        pushNull(out, "..");
      }
      for (let i = common; i < toSegs.length; i++) {
        pushNull(out, own(toSegs, i));
      }
      return out.length === 0 ? "" : apply(arrJoin, out, ["/"]);
    }

    return setPrototypeOf(
      {
        sep: "/",
        join: joinImpl,
        resolve: resolveImpl,
        relative: relativeImpl,
        dirname: dirnameImpl,
        basename: basenameImpl,
        extname: extnameImpl,
        normalize: normalizeImpl,
        isAbsolute: isAbsoluteImpl,
      },
      null,
    );
  }

  const pathPosixObj = makePathApi(false);
  const pathWin32Obj = makePathApi(true);
  for (const target of [pathPosixObj, pathWin32Obj]) {
    defineProperty(target, "posix", {
      value: pathPosixObj,
      enumerable: true,
      writable: false,
      configurable: false,
    });
    defineProperty(target, "win32", {
      value: pathWin32Obj,
      enumerable: true,
      writable: false,
      configurable: false,
    });
    freeze(target);
  }

  const pathObj = HOST_PLATFORM === "win32" ? pathWin32Obj : pathPosixObj;
  // Preserved for 06_url_process.js relative URL resolution (`pathDirname(b.pathname || "/")`).
  const pathDirname = pathPosixObj.dirname;
  defineLocked(globalThis, "path", pathObj);

  function sleep(ms) {
    const n = NativeNumber(ms);
    const clamped = !numberIsFinite(n) || n <= 0 ? 0 : n > 600000 ? 600000 : mathFloor(n);
    return new NativePromise((resolve) => {
      StdlibSetTimeout(resolve, clamped);
    });
  }
  defineLocked(globalThis, "sleep", sleep);

  // Pure-JS URLSearchParams & URL (zero network capability).
  const USP_ENTRIES = new NativeWeakMap();

  function decodeQueryPart(s) {
    const sp = replaceAllLiteral(NativeString(s), "+", " ");
    try {
      return StdlibDecodeURIComponent(sp);
    } catch {
      return sp;
    }
  }

  function encodeQueryPart(s) {
    return replaceAllLiteral(StdlibEncodeURIComponent(NativeString(s)), "%20", "+");
  }

  function makePair(k, v) {
    return setPrototypeOf([k, v], null);
  }

  function URLSearchParams(init) {
    if (!new.target) throw new NativeTypeError("Constructor URLSearchParams requires 'new'");
    const list = newArr();
    if (typeof init === "string") {
      const q = apply(strStartsWith, init, ["?"]) ? apply(strSlice, init, [1]) : init;
      if (q.length > 0) {
        const parts = splitLiteral(q, "&");
        for (let i = 0; i < parts.length; i++) {
          const seg = own(parts, i);
          if (seg.length === 0) continue;
          const eq = apply(strIndexOf, seg, ["="]);
          if (eq < 0) pushNull(list, makePair(decodeQueryPart(seg), ""));
          else {
            pushNull(
              list,
              makePair(
                decodeQueryPart(apply(strSlice, seg, [0, eq])),
                decodeQueryPart(apply(strSlice, seg, [eq + 1])),
              ),
            );
          }
        }
      }
    } else if (isArray(init)) {
      const initLen = init.length;
      for (let i = 0; i < initLen; i++) {
        const pair = own(init, i);
        if (!isArray(pair) || pair.length !== 2) {
          throw new NativeTypeError("URLSearchParams sequence entry must be [key, value]");
        }
        pushNull(list, makePair(NativeString(own(pair, 0)), NativeString(own(pair, 1))));
      }
    } else if (init && typeof init === "object") {
      const existing = apply(weakMapGet, USP_ENTRIES, [init]);
      if (existing) {
        for (let i = 0; i < existing.length; i++) {
          const p = own(existing, i);
          pushNull(list, makePair(own(p, 0), own(p, 1)));
        }
      } else {
        const keys = objectKeys(init);
        for (let i = 0; i < keys.length; i++) {
          const k = own(keys, i);
          pushNull(list, makePair(k, NativeString(own(init, k))));
        }
      }
    }
    apply(weakMapSet, USP_ENTRIES, [this, list]);
  }

  function uspList(self) {
    const list = apply(weakMapGet, USP_ENTRIES, [self]);
    if (!list) throw new NativeTypeError("Illegal URLSearchParams invocation");
    return list;
  }

  defineLocked(URLSearchParams.prototype, "append", function append(k, v) {
    pushNull(uspList(this), makePair(NativeString(k), NativeString(v)));
  });
  defineLocked(URLSearchParams.prototype, "get", function get(k) {
    const key = NativeString(k);
    const list = uspList(this);
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      if (own(p, 0) === key) return own(p, 1);
    }
    return null;
  });
  defineLocked(URLSearchParams.prototype, "getAll", function getAll(k) {
    const key = NativeString(k);
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      if (own(p, 0) === key) pushSafeArray(out, own(p, 1));
    }
    return out;
  });
  defineLocked(URLSearchParams.prototype, "has", function has(k, v) {
    const key = NativeString(k);
    const hasVal = v !== undefined;
    const val = hasVal ? NativeString(v) : "";
    const list = uspList(this);
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      if (own(p, 0) === key && (!hasVal || own(p, 1) === val)) return true;
    }
    return false;
  });
  defineLocked(URLSearchParams.prototype, "set", function set(k, v) {
    const key = NativeString(k);
    const val = NativeString(v);
    const list = uspList(this);
    let replaced = false;
    const next = newArr();
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      if (own(p, 0) === key) {
        if (!replaced) {
          pushNull(next, makePair(key, val));
          replaced = true;
        }
      } else {
        pushNull(next, p);
      }
    }
    if (!replaced) pushNull(next, makePair(key, val));
    apply(weakMapSet, USP_ENTRIES, [this, next]);
  });
  defineLocked(URLSearchParams.prototype, "delete", function del(k, v) {
    const key = NativeString(k);
    const hasVal = v !== undefined;
    const val = hasVal ? NativeString(v) : "";
    const list = uspList(this);
    const next = newArr();
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      if (own(p, 0) !== key || (hasVal && own(p, 1) !== val)) pushNull(next, p);
    }
    apply(weakMapSet, USP_ENTRIES, [this, next]);
  });
  defineLocked(URLSearchParams.prototype, "entries", function entries() {
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      pushSafeArray(out, [own(p, 0), own(p, 1)]);
    }
    return apply(arrayIterator, out, []);
  });
  defineLocked(URLSearchParams.prototype, "keys", function keys() {
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      pushSafeArray(out, own(p, 0));
    }
    return apply(arrayIterator, out, []);
  });
  defineLocked(URLSearchParams.prototype, "values", function values() {
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      pushSafeArray(out, own(p, 1));
    }
    return apply(arrayIterator, out, []);
  });
  const arrSort = Array.prototype.sort;
  defineLocked(URLSearchParams.prototype, "forEach", function forEach(callback, thisArg) {
    if (typeof callback !== "function") {
      throw new NativeTypeError("URLSearchParams.forEach callback must be a function");
    }
    const list = uspList(this);
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      apply(callback, thisArg, [own(p, 1), own(p, 0), this]);
    }
  });
  defineLocked(URLSearchParams.prototype, "sort", function sort() {
    const list = uspList(this);
    const next = newArr();
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      pushNull(next, makePair(own(p, 0), own(p, 1)));
    }
    apply(arrSort, next, [(a, b) => (own(a, 0) < own(b, 0) ? -1 : own(a, 0) > own(b, 0) ? 1 : 0)]);
    apply(weakMapSet, USP_ENTRIES, [this, next]);
  });
  defineProperty(URLSearchParams.prototype, "size", {
    get() {
      return uspList(this).length;
    },
    enumerable: true,
    configurable: false,
  });
  defineLocked(URLSearchParams.prototype, "toString", function toString() {
    const list = uspList(this);
    const out = newArr();
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      pushNull(out, `${encodeQueryPart(own(p, 0))}=${encodeQueryPart(own(p, 1))}`);
    }
    return apply(arrJoin, out, ["&"]);
  });
  defineProperty(URLSearchParams.prototype, Symbol.iterator, {
    value: URLSearchParams.prototype.entries,
    writable: false,
    enumerable: false,
    configurable: false,
  });
  freeze(URLSearchParams.prototype);
  freeze(URLSearchParams);
  defineLocked(globalThis, "URLSearchParams", URLSearchParams);
