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
    const parts = splitLiteral(rest, "/");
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

  function normalizeUrlPort(rawPort, protocol) {
    const s = NativeString(rawPort);
    if (s === "") return "";
    if (!apply(regexpExec, /^[0-9]+$/, [s])) return null;
    const n = NativeNumber(s);
    if (n < 0 || n > 65535) return null;
    const clean = NativeString(n);
    return ((protocol === "http:" || protocol === "ws:") && clean === "80") ||
      ((protocol === "https:" || protocol === "wss:") && clean === "443") ? "" : clean;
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
    if (port.length > 0) {
      const cleanPort = normalizeUrlPort(port, protocol);
      if (cleanPort === null) throw new NativeTypeError(`Invalid URL: ${raw}`);
      port = cleanPort;
      host = port.length > 0 ? `${hostname}:${port}` : hostname;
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
      const clean = normalizeUrlPort(rawPort, curProtocol);
      return clean === null ? curPort : clean;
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
    if (clean === "path") return pathObj;
    if (clean === "path/posix") return pathPosixObj;
    if (clean === "path/win32") return pathWin32Obj;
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
