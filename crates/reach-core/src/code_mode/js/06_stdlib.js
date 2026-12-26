  // v0.4.4 zero-privilege V8 micro-stdlib: path, sleep, URL/URLSearchParams, read-only process, require().
  const rawPlatform = globalThis.__reach_platform;
  delete globalThis.__reach_platform;
  const HOST_PLATFORM = typeof rawPlatform === "string" && rawPlatform.length > 0 ? rawPlatform : "linux";
  const StdlibSetTimeout = globalThis.setTimeout;
  const StdlibEncodeURIComponent = globalThis.encodeURIComponent;
  const StdlibDecodeURIComponent = globalThis.decodeURIComponent;
  const arrSlice = Array.prototype.slice;
  const strIndexOf = NativeString.prototype.indexOf;
  const strLastIndexOf = NativeString.prototype.lastIndexOf;
  const WIN_DRIVE_PREFIX_RE = /^([A-Za-z]:)/;
  const BACKSLASH_RE = /\\/g;

  function toPosixSlashes(p) {
    if (typeof p !== "string") {
      throw new NativeTypeError("Path must be a string");
    }
    return apply(regexReplace, BACKSLASH_RE, [p, "/"]);
  }

  function splitRootPrefix(p) {
    const drive = apply(regexpExec, WIN_DRIVE_PREFIX_RE, [p]);
    if (drive) {
      const prefix = own(drive, 1);
      const rest = apply(strSlice, p, [prefix.length]);
      if (apply(strStartsWith, rest, ["/"])) {
        return { root: `${prefix}/`, rest: apply(strSlice, rest, [1]), isAbs: true };
      }
      return { root: prefix, rest, isAbs: false };
    }
    if (apply(strStartsWith, p, ["//"])) {
      const after = apply(strSlice, p, [2]);
      const parts = apply(strSplit, after, ["/"]);
      if (parts.length >= 2 && own(parts, 0).length > 0 && own(parts, 1).length > 0) {
        const unc = `//${own(parts, 0)}/${own(parts, 1)}`;
        const rem = apply(arrJoin, apply(arrSlice, parts, [2]), ["/"]);
        return { root: `${unc}/`, rest: rem, isAbs: true };
      }
      return { root: "/", rest: after, isAbs: true };
    }
    if (apply(strStartsWith, p, ["/"])) {
      return { root: "/", rest: apply(strSlice, p, [1]), isAbs: true };
    }
    return { root: "", rest: p, isAbs: false };
  }

  function pathNormalize(raw) {
    const s = toPosixSlashes(raw);
    if (s.length === 0) return ".";
    const trailingSlash = apply(strEndsWith, s, ["/"]) && s.length > 1;
    const { root, rest, isAbs } = splitRootPrefix(s);
    const parts = apply(strSplit, rest, ["/"]);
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

  function pathJoin(...segments) {
    const parts = newArr();
    for (let i = 0; i < segments.length; i++) {
      const seg = own(segments, i);
      if (typeof seg !== "string") {
        throw new NativeTypeError("path.join arguments must be strings");
      }
      if (seg.length > 0) pushNull(parts, seg);
    }
    if (parts.length === 0) return ".";
    return pathNormalize(apply(arrJoin, parts, ["/"]));
  }

  function pathIsAbsolute(raw) {
    return splitRootPrefix(toPosixSlashes(raw)).isAbs;
  }

  function stripTrailingSlash(s, rootLen) {
    let end = s.length;
    while (end > rootLen && s[end - 1] === "/") end--;
    return apply(strSlice, s, [0, end]);
  }

  function pathDirname(raw) {
    const s = toPosixSlashes(raw);
    if (s.length === 0) return ".";
    const { root } = splitRootPrefix(s);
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

  function pathBasename(raw, ext) {
    const s = toPosixSlashes(raw);
    if (s.length === 0) return "";
    const { root } = splitRootPrefix(s);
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

  function pathExtname(raw) {
    const base = pathBasename(raw);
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

  function pathResolve(...segments) {
    let resolved = "";
    let isAbs = false;
    for (let i = segments.length - 1; i >= 0 && !isAbs; i--) {
      const seg = own(segments, i);
      if (typeof seg !== "string") throw new NativeTypeError("path.resolve arguments must be strings");
      if (seg.length === 0) continue;
      resolved = resolved.length > 0 ? `${seg}/${resolved}` : seg;
      isAbs = splitRootPrefix(toPosixSlashes(seg)).isAbs;
    }
    if (!isAbs) {
      const base = typeof globalThis.cd === "function" ? globalThis.cd() : ".";
      resolved = resolved.length > 0 ? `${base}/${resolved}` : base;
    }
    const norm = pathNormalize(resolved);
    const { root } = splitRootPrefix(norm);
    return norm.length > root.length ? stripTrailingSlash(norm, root.length) : norm;
  }

  const pathObj = setPrototypeOf(
    { sep: "/", join: pathJoin, resolve: pathResolve, dirname: pathDirname, basename: pathBasename, extname: pathExtname, normalize: pathNormalize, isAbsolute: pathIsAbsolute },
    null,
  );
  defineProperty(pathObj, "posix", { value: pathObj, enumerable: true, writable: false, configurable: false });
  freeze(pathObj);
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
  const PLUS_RE = /\+/g;
  const PCT_SPACE_RE = /%20/g;

  function decodeQueryPart(s) {
    const sp = apply(regexReplace, PLUS_RE, [NativeString(s), " "]);
    try {
      return StdlibDecodeURIComponent(sp);
    } catch {
      return sp;
    }
  }

  function encodeQueryPart(s) {
    return apply(regexReplace, PCT_SPACE_RE, [StdlibEncodeURIComponent(NativeString(s)), "+"]);
  }

  function URLSearchParams(init) {
    if (!new.target) throw new NativeTypeError("Constructor URLSearchParams requires 'new'");
    const list = newArr();
    if (typeof init === "string") {
      const q = apply(strStartsWith, init, ["?"]) ? apply(strSlice, init, [1]) : init;
      if (q.length > 0) {
        const parts = apply(strSplit, q, ["&"]);
        for (let i = 0; i < parts.length; i++) {
          const seg = own(parts, i);
          if (seg.length === 0) continue;
          const eq = apply(strIndexOf, seg, ["="]);
          if (eq < 0) pushNull(list, [decodeQueryPart(seg), ""]);
          else pushNull(list, [decodeQueryPart(apply(strSlice, seg, [0, eq])), decodeQueryPart(apply(strSlice, seg, [eq + 1]))]);
        }
      }
    } else if (isArray(init)) {
      for (let i = 0; i < init.length; i++) {
        const pair = own(init, i);
        if (!isArray(pair) || pair.length !== 2) {
          throw new NativeTypeError("URLSearchParams sequence entry must be [key, value]");
        }
        pushNull(list, [NativeString(own(pair, 0)), NativeString(own(pair, 1))]);
      }
    } else if (init && typeof init === "object") {
      const existing = apply(weakMapGet, USP_ENTRIES, [init]);
      if (existing) {
        for (let i = 0; i < existing.length; i++) {
          const p = own(existing, i);
          pushNull(list, [own(p, 0), own(p, 1)]);
        }
      } else {
        const keys = objectKeys(init);
        for (let i = 0; i < keys.length; i++) {
          const k = own(keys, i);
          pushNull(list, [k, NativeString(own(init, k))]);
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
    pushNull(uspList(this), [NativeString(k), NativeString(v)]);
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
      if (own(p, 0) === key) apply(arrPush, out, [own(p, 1)]);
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
          pushNull(next, [key, val]);
          replaced = true;
        }
      } else {
        pushNull(next, p);
      }
    }
    if (!replaced) pushNull(next, [key, val]);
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
      apply(arrPush, out, [[own(p, 0), own(p, 1)]]);
    }
    return apply(arrayIterator, out, []);
  });
  defineLocked(URLSearchParams.prototype, "keys", function keys() {
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      apply(arrPush, out, [own(p, 0)]);
    }
    return apply(arrayIterator, out, []);
  });
  defineLocked(URLSearchParams.prototype, "values", function values() {
    const list = uspList(this);
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      apply(arrPush, out, [own(p, 1)]);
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
    const next = [];
    for (let i = 0; i < list.length; i++) {
      const p = own(list, i);
      apply(arrPush, next, [[own(p, 0), own(p, 1)]]);
    }
    apply(arrSort, next, [(a, b) => (own(a, 0) < own(b, 0) ? -1 : own(a, 0) > own(b, 0) ? 1 : 0)]);
    const stored = newArr();
    for (let i = 0; i < next.length; i++) {
      pushNull(stored, own(next, i));
    }
    apply(weakMapSet, USP_ENTRIES, [this, stored]);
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

  const URL_RE = /^([A-Za-z][A-Za-z0-9+.-]*:)(?:\/\/([^/?#]*))?([^?#]*)(\?[^#]*)?(#.*)?$/;

  function normalizeUrlPathname(rawPath) {
    const p = rawPath || "/";
    const trailing =
      apply(strEndsWith, p, ["/"]) ||
      apply(strEndsWith, p, ["/."]) ||
      apply(strEndsWith, p, ["/.."]) ||
      p === "." ||
      p === "..";
    let leadEnd = 0;
    while (leadEnd < p.length && p[leadEnd] === "/") leadEnd++;
    const lead = leadEnd > 0 ? apply(strSlice, p, [0, leadEnd]) : "/";
    const rest = apply(strSlice, p, [leadEnd]);
    const parts = apply(strSplit, rest, ["/"]);
    const stack = newArr();
    for (let i = 0; i < parts.length; i++) {
      const seg = own(parts, i);
      if (seg === "" || seg === ".") continue;
      if (seg === "..") {
        if (stack.length > 0) stack.length -= 1;
      } else {
        pushNull(stack, seg);
      }
    }
    const body = apply(arrJoin, stack, ["/"]);
    if (body.length === 0) return lead;
    return trailing ? `${lead}${body}/` : `${lead}${body}`;
  }

  function parseUrlParts(raw) {
    const m = apply(regexpExec, URL_RE, [raw]);
    if (!m) throw new NativeTypeError(`Invalid URL: ${raw}`);
    const protocol = apply(strToLowerCase, own(m, 1), []);
    let authority = own(m, 2) || "";
    let rawPath = own(m, 3) || (authority.length > 0 ? "/" : "");
    if (protocol === "file:" && apply(regexpExec, /^[A-Za-z]:$/, [authority])) {
      rawPath = `/${authority}${rawPath}`;
      authority = "";
    }
    const pathname =
      authority.length > 0 || protocol === "file:" ? normalizeUrlPathname(rawPath) : rawPath;
    const search = own(m, 4) || "";
    const hash = own(m, 5) || "";
    let userinfo = "";
    let host = authority;
    const at = apply(strLastIndexOf, host, ["@"]);
    if (at >= 0) {
      userinfo = apply(strSlice, host, [0, at + 1]);
      host = apply(strSlice, host, [at + 1]);
    }
    let hostname = host;
    let port = "";
    if (apply(strStartsWith, host, ["["])) {
      const close = apply(strIndexOf, host, ["]"]);
      if (close < 0) throw new NativeTypeError(`Invalid URL: ${raw}`);
      hostname = apply(strSlice, host, [0, close + 1]);
      if (host[close + 1] === ":") port = apply(strSlice, host, [close + 2]);
    } else {
      const colon = apply(strLastIndexOf, host, [":"]);
      if (colon >= 0) {
        hostname = apply(strSlice, host, [0, colon]);
        port = apply(strSlice, host, [colon + 1]);
      }
    }
    if (
      ((protocol === "http:" || protocol === "ws:") && port === "80") ||
      ((protocol === "https:" || protocol === "wss:") && port === "443")
    ) {
      port = "";
      host = hostname;
    }
    authority = `${userinfo}${host}`;
    const origin =
      protocol === "file:" || protocol === "mailto:" || host.length === 0
        ? "null"
        : `${protocol}//${host}`;
    return { protocol, authority, userinfo, host, hostname, port, origin, pathname, search, hash };
  }

  function URL(input, base) {
    if (!new.target) throw new NativeTypeError("Constructor URL requires 'new'");
    const raw = NativeString(input);
    let combined = raw;
    if (base !== undefined) {
      const b = parseUrlParts(NativeString(base));
      const basePrefix = b.protocol + (b.authority || b.protocol === "file:" ? `//${b.authority}` : "");
      if (!apply(regexpExec, /^[A-Za-z][A-Za-z0-9+.-]*:/, [raw])) {
        if (raw.length === 0) {
          combined = `${basePrefix}${b.pathname}${b.search}`;
        } else if (apply(strStartsWith, raw, ["//"])) {
          combined = `${b.protocol}${raw}`;
        } else if (apply(strStartsWith, raw, ["#"])) {
          combined = `${basePrefix}${b.pathname}${b.search}${raw}`;
        } else if (apply(strStartsWith, raw, ["?"])) {
          combined = `${basePrefix}${b.pathname}${raw}`;
        } else {
          const qIdx = apply(strIndexOf, raw, ["?"]);
          const hIdx = apply(strIndexOf, raw, ["#"]);
          let pathEnd = raw.length;
          if (qIdx >= 0 && qIdx < pathEnd) pathEnd = qIdx;
          if (hIdx >= 0 && hIdx < pathEnd) pathEnd = hIdx;
          const relPath = apply(strSlice, raw, [0, pathEnd]);
          const relTail = apply(strSlice, raw, [pathEnd]);
          const relHashIdx = apply(strIndexOf, relTail, ["#"]);
          const relQuery =
            relHashIdx >= 0 ? apply(strSlice, relTail, [0, relHashIdx]) : relTail;
          const relHash = relHashIdx >= 0 ? apply(strSlice, relTail, [relHashIdx]) : "";
          if (apply(strStartsWith, relPath, ["/"])) {
            combined = `${basePrefix}${normalizeUrlPathname(relPath)}${relQuery}${relHash}`;
          } else {
            const baseDir = apply(strEndsWith, b.pathname, ["/"])
              ? b.pathname
              : pathDirname(b.pathname || "/");
            const joined = normalizeUrlPathname(baseDir === "/" ? `/${relPath}` : `${baseDir}/${relPath}`);
            combined = `${basePrefix}${joined}${relQuery}${relHash}`;
          }
        }
      }
    }
    const p = parseUrlParts(combined);
    const params = new URLSearchParams(p.search);
    let userinfo = p.userinfo;
    let curProtocol = p.protocol;
    let curHostname = p.hostname;
    let curPort = p.port;
    let curPathname = p.pathname;
    let curHash = p.hash;
    const normPort = (rawPort) => {
      const s = NativeString(rawPort);
      if (s === "") return "";
      if (!apply(regexpExec, /^[0-9]+$/, [s])) return curPort;
      const n = NativeNumber(s);
      if (n < 0 || n > 65535) return curPort;
      const clean = NativeString(n);
      return ((curProtocol === "http:" || curProtocol === "ws:") && clean === "80") ||
        ((curProtocol === "https:" || curProtocol === "wss:") && clean === "443") ? "" : clean;
    };
    const isValidHostname = (h) => {
      if (h.length === 0) return false;
      if (apply(strStartsWith, h, ["["])) return apply(strEndsWith, h, ["]"]) && !apply(regexpExec, /[/?#]/, [h]);
      return !apply(regexpExec, /[:/?#]/, [h]);
    };
    defineProperty(this, "protocol", {
      get: () => curProtocol,
      set(v) {
        const s = NativeString(v);
        if (!apply(regexpExec, /^[A-Za-z][A-Za-z0-9+.-]*:?$/, [s])) return;
        curProtocol = apply(strToLowerCase, apply(strEndsWith, s, [":"]) ? s : `${s}:`, []);
        curPort = normPort(curPort);
      },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "hostname", {
      get: () => curHostname,
      set(v) { const next = NativeString(v); if (isValidHostname(next)) curHostname = next; },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "port", {
      get: () => curPort,
      set(v) { curPort = normPort(v); },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "host", {
      get: () => (curPort.length > 0 ? `${curHostname}:${curPort}` : curHostname),
      set(v) {
        const s = NativeString(v);
        if (s.length === 0) return;
        let nextHost = s;
        let nextPort = "";
        let hasPort = false;
        if (apply(strStartsWith, s, ["["])) {
          const close = apply(strIndexOf, s, ["]"]);
          if (close < 0) return;
          nextHost = apply(strSlice, s, [0, close + 1]);
          if (s[close + 1] === ":") { hasPort = true; nextPort = apply(strSlice, s, [close + 2]); }
        } else {
          const colon = apply(strLastIndexOf, s, [":"]);
          if (colon >= 0) { hasPort = true; nextHost = apply(strSlice, s, [0, colon]); nextPort = apply(strSlice, s, [colon + 1]); }
        }
        if (!isValidHostname(nextHost)) return;
        curHostname = nextHost;
        if (hasPort && nextPort.length > 0) curPort = normPort(nextPort);
      },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "origin", {
      get: () => (curProtocol === "file:" || curProtocol === "mailto:" || this.host.length === 0 ? "null" : `${curProtocol}//${this.host}`),
      enumerable: true, configurable: true,
    });
    defineProperty(this, "pathname", {
      get: () => curPathname,
      set(v) { const rawPath = NativeString(v); curPathname = this.host.length > 0 || curProtocol === "file:" ? normalizeUrlPathname(rawPath) : rawPath; },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "hash", {
      get: () => curHash,
      set(v) { const s = NativeString(v); curHash = s === "" || s === "#" ? "" : s[0] === "#" ? s : `#${s}`; },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "searchParams", { value: params, enumerable: true, writable: false, configurable: false });
    defineProperty(this, "search", {
      get() { const s = apply(URLSearchParams.prototype.toString, params, []); return s.length > 0 ? `?${s}` : ""; },
      set(v) { const next = new URLSearchParams(NativeString(v)); apply(weakMapSet, USP_ENTRIES, [params, uspList(next)]); },
      enumerable: true, configurable: true,
    });
    defineProperty(this, "href", {
      get() {
        const fullAuth = `${userinfo}${this.host}`;
        const auth = fullAuth || curProtocol === "file:" ? `//${fullAuth}` : "";
        return `${curProtocol}${auth}${this.pathname}${this.search}${curHash}`;
      },
      set(v) {
        const np = parseUrlParts(NativeString(v));
        curProtocol = np.protocol;
        userinfo = np.userinfo;
        curHostname = np.hostname;
        curPort = np.port;
        curPathname = np.pathname;
        apply(weakMapSet, USP_ENTRIES, [params, uspList(new URLSearchParams(np.search))]);
        curHash = np.hash;
      },
      enumerable: true, configurable: true,
    });
  }
  defineLocked(URL.prototype, "toString", function toString() {
    return this.href;
  });
  defineLocked(URL.prototype, "toJSON", function toJSON() {
    return this.href;
  });
  freeze(URL.prototype);
  freeze(URL);
  defineLocked(globalThis, "URL", URL);

  // Read-only minimal process view (zero host secret/env leak).
  const processObj = setPrototypeOf({}, null);
  defineProperty(processObj, "platform", { value: HOST_PLATFORM, enumerable: true, writable: false, configurable: false });
  defineProperty(processObj, "cwd", {
    value: function cwd() { return typeof globalThis.cd === "function" ? globalThis.cd() : "."; },
    enumerable: true, writable: false, configurable: false,
  });
  defineProperty(processObj, "env", {
    get() {
      throw new NativeError("process.env is unavailable in the V8 sandbox; inspect environment variables via `await tools.shell(...)`.");
    },
    enumerable: false, configurable: false,
  });
  defineProperty(processObj, "exit", {
    value: function processExit() {
      throw new NativeError("process.exit() is unavailable in the V8 sandbox; call `exit()` to end the cell cleanly.");
    },
    enumerable: false, writable: false, configurable: false,
  });
  freeze(processObj);
  defineLocked(globalThis, "process", processObj);

  const REQUIRE_HINTS = setPrototypeOf(
    {
      fs: "Use `tools.read`, `tools.write`, `tools.edit`, `tools.delete`, `tools.rename`, `tools.glob`, or `tools.grep` instead of `require('fs')`.",
      "fs/promises": "Use `tools.read`, `tools.write`, `tools.edit`, `tools.delete`, `tools.rename`, `tools.glob`, or `tools.grep` instead of `require('fs/promises')`.",
      child_process: "Use `tools.shell(...)` or `tools.proc_open(...)` instead of `require('child_process')`.",
      os: "Use `process.platform`, `await tools.info()`, or `await tools.shell(...)` instead of `require('os')`.",
      http: "Network modules are unavailable in the V8 sandbox; use `tools.shell(...)` for HTTP calls.",
      https: "Network modules are unavailable in the V8 sandbox; use `tools.shell(...)` for HTTPS calls.",
      crypto: "Use `tools.shell(...)` or `tools.read(...)` (returns sha256) instead of `require('crypto')`.",
    },
    null,
  );
  const BUFFER_MOD = freeze(setPrototypeOf({ Buffer }, null));
  const URL_MOD = freeze(setPrototypeOf({ URL, URLSearchParams }, null));

  function requireImpl(id) {
    if (typeof id !== "string") {
      throw new NativeTypeError("require(id) expects a module name string");
    }
    const clean = apply(strStartsWith, id, ["node:"]) ? apply(strSlice, id, [5]) : id;
    if (clean === "path" || clean === "path/posix") return pathObj;
    if (clean === "buffer") return BUFFER_MOD;
    if (clean === "url") return URL_MOD;
    const hint = own(REQUIRE_HINTS, clean);
    if (typeof hint === "string") {
      throw new NativeTypeError(`Module ${jsonStringify(id)} is not available in Reach sandbox. ${hint}`);
    }
    throw new NativeTypeError(
      `Module ${jsonStringify(id)} is not available in Reach sandbox (built-ins: path, buffer, url; use tools.* for host I/O).`,
    );
  }
  defineLocked(globalThis, "require", requireImpl);

  objectAssign(globalThis, { as_settled, stream_settled });
  return { installInputs, wrapTools, emitReturnValue };
})();
