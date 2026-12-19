// Built-in runtime helpers executed inside each fresh JS cell sandbox (QuickJS-NG & V8).
// Inspired by OpenAI Codex code-mode-runtime's settled/content helpers.
(() => {
  const emitBlock = globalThis.content;
  const emitText = globalThis.text;
  const emitImage = globalThis.image;
  const iteratorKey = Symbol.iterator;
  const apply = Reflect.apply;
  const construct = Reflect.construct;
  const reflectGet = Reflect.get;

  // Reject resizable ArrayBuffers (`maxByteLength`) and oversized single ArrayBuffer/TypedArray
  // allocations (> 64 MiB) with a clean catchable RangeError across both V8 and QuickJS-NG.
  const MAX_AB_BYTES = 64 * 1024 * 1024;
  const NativeArrayBuffer = globalThis.ArrayBuffer;
  const NativeDataView = globalThis.DataView;
  const NativeRangeError = globalThis.RangeError;
  const NativeTypeError = globalThis.TypeError;
  const NativeNumber = globalThis.Number;
  const NativeString = globalThis.String;
  const NativePromise = globalThis.Promise;
  const NativeMap = globalThis.Map;
  const isArray = Array.isArray;
  const arrayIterator = Array.prototype[iteratorKey];
  const isArrayBufferView = NativeArrayBuffer.isView;
  const mathFloor = Math.floor;
  const getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const getPrototypeOf = Object.getPrototypeOf;
  const typedArrayLengthGetter = (() => {
    const proto = globalThis.Uint8Array && getPrototypeOf(globalThis.Uint8Array.prototype);
    const desc = proto && getOwnPropertyDescriptor(proto, "length");
    return desc && desc.get;
  })();
  const objectToString = Object.prototype.toString;
  const defineProperty = Object.defineProperty;
  const setPrototypeOf = Object.setPrototypeOf;
  const freeze = Object.freeze;
  const objectAssign = Object.assign;
  const strStartsWith = NativeString.prototype.startsWith;
  const strEndsWith = NativeString.prototype.endsWith;
  const strSlice = NativeString.prototype.slice;
  const strTrim = NativeString.prototype.trim;
  const strToLowerCase = NativeString.prototype.toLowerCase;
  const strIncludes = NativeString.prototype.includes;
  const arrJoin = Array.prototype.join;
  const arrPush = Array.prototype.push;
  const arrMap = Array.prototype.map;
  const arrFilter = Array.prototype.filter;
  const regexTest = RegExp.prototype.test;
  const regexReplace = RegExp.prototype[Symbol.replace];
  const promiseResolve = NativePromise.resolve;
  const promiseThen = NativePromise.prototype.then;
  function assertMaxBytes(bytes) {
    if (bytes > MAX_AB_BYTES) {
      throw new NativeRangeError("Array buffer allocation failed");
    }
  }
  function defineLocked(obj, prop, value) {
    defineProperty(obj, prop, {
      value,
      writable: false,
      configurable: false,
    });
  }
  const GuardedArrayBuffer = new Proxy(
    NativeArrayBuffer,
    setPrototypeOf(
      {
        construct(target, args, newTarget) {
          if (args.length > 1 && args[1] != null) {
            const opts = args[1];
            if (
              (typeof opts === "object" || typeof opts === "function") &&
              opts.maxByteLength !== undefined
            ) {
              throw new NativeRangeError("Resizable ArrayBuffers are disabled in Code Mode");
            }
          }
          // Coerce `length` once to a primitive number to prevent `valueOf` TOCTOU or string bypass,
          // and forward only `length` so getters on `options` cannot switch `maxByteLength`.
          let fwd = [];
          if (args.length > 0 && args[0] !== undefined) {
            const len = +args[0];
            assertMaxBytes(len);
            fwd = [len];
          }
          return construct(target, fwd, newTarget === GuardedArrayBuffer ? target : newTarget);
        },
      },
      null,
    ),
  );
  defineLocked(NativeArrayBuffer.prototype, "constructor", GuardedArrayBuffer);
  if (typeof NativeArrayBuffer.prototype.resize === "function") {
    defineLocked(NativeArrayBuffer.prototype, "resize", function resize() {
      throw new NativeRangeError("Resizable ArrayBuffers are disabled in Code Mode");
    });
  }
  for (const methodName of ["transfer", "transferToFixedLength"]) {
    const nativeMethod = NativeArrayBuffer.prototype[methodName];
    if (typeof nativeMethod === "function") {
      defineLocked(NativeArrayBuffer.prototype, methodName, function (newByteLength) {
        if (arguments.length === 0 || newByteLength === undefined) {
          return apply(nativeMethod, this, []);
        }
        const len = +newByteLength;
        assertMaxBytes(len);
        return apply(nativeMethod, this, [len]);
      });
    }
  }
  defineLocked(globalThis, "ArrayBuffer", GuardedArrayBuffer);

  // Guard single-allocation TypedArrays (> 64 MiB) so QuickJS-NG surfaces a clean catchable
  // RangeError identical to V8's BoundedArrayBufferAllocator (cumulative allocations remain
  // enforced by the native C/V8 memory ceiling).
  function guardTypedArray(taName) {
    const NativeTA = globalThis[taName];
    if (typeof NativeTA !== "function") return;
    const bpe = NativeTA.BYTES_PER_ELEMENT || 1;
    const GuardedTA = new Proxy(
      NativeTA,
      setPrototypeOf(
        {
          construct(target, args, newTarget) {
            const resolvedTarget = newTarget === GuardedTA ? target : newTarget;
            if (args.length === 0) {
              return construct(target, args, resolvedTarget);
            }
            const first = args[0];
            if (first !== null && typeof first === "object") {
              if (first instanceof NativeArrayBuffer) {
                return construct(target, args, resolvedTarget);
              }
              if (isArrayBufferView(first) && !(first instanceof NativeDataView)) {
                if (typedArrayLengthGetter) {
                  const len = apply(typedArrayLengthGetter, first, []);
                  assertMaxBytes(len * bpe);
                }
                return construct(target, args, resolvedTarget);
              }
              const iterMethod = first[iteratorKey];
              if (isArray(first) && iterMethod === arrayIterator) {
                // O(1) pre-check; still fall through to wrappedIterable so a Proxy or
                // getter-backed Symbol.iterator cannot flip on the second lookup.
                assertMaxBytes(first.length * bpe);
              }
              if (iterMethod === undefined || iterMethod === null) {
                // Read `length` once and lock it behind a virtual Proxy over a null-prototype
                // target so frozen/non-configurable own properties on `first` never violate
                // ES Proxy [[Get]] invariants.
                const rawLen = first.length;
                const len = rawLen === undefined ? 0 : NativeNumber(rawLen);
                assertMaxBytes(len * bpe);
                const snapshot = new Proxy(
                  setPrototypeOf({}, null),
                  setPrototypeOf(
                    {
                      get(_t, prop) {
                        if (prop === "length") return len;
                        if (prop === iteratorKey) return undefined;
                        return reflectGet(first, prop, first);
                      },
                    },
                    null,
                  ),
                );
                return construct(target, [snapshot], resolvedTarget);
              }
              if (typeof iterMethod === "function") {
                const maxElements = mathFloor(MAX_AB_BYTES / bpe);
                // TypedArray(iterable) only invokes [Symbol.iterator](); passing a fresh
                // null-prototype wrapper avoids ES Proxy invariants on frozen objects with
                // non-configurable own iterators.
                const wrappedIterable = setPrototypeOf(
                  {
                    [iteratorKey]() {
                      const iter = apply(iterMethod, first, []);
                      if (
                        iter === null ||
                        (typeof iter !== "object" && typeof iter !== "function")
                      ) {
                        throw new NativeTypeError(
                          "Result of the Symbol.iterator method is not an object",
                        );
                      }
                      const nextFn = iter.next;
                      if (typeof nextFn !== "function") {
                        throw new NativeTypeError("Iterator next is not a function");
                      }
                      let count = 0;
                      return setPrototypeOf(
                        {
                          next() {
                            const step = apply(nextFn, iter, []);
                            if (
                              step === null ||
                              (typeof step !== "object" && typeof step !== "function")
                            ) {
                              return step;
                            }
                            const done = !!step.done;
                            if (!done) {
                              count++;
                              if (count > maxElements) {
                                const retFn = iter.return;
                                if (typeof retFn === "function") {
                                  try {
                                    apply(retFn, iter, []);
                                  } catch {
                                    // ignore cleanup error so the RangeError surfaces cleanly
                                  }
                                }
                                throw new NativeRangeError("Array buffer allocation failed");
                              }
                              return setPrototypeOf({ done: false, value: step.value }, null);
                            }
                            return setPrototypeOf({ done: true, value: undefined }, null);
                          },
                        },
                        null,
                      );
                    },
                  },
                  null,
                );
                return construct(target, [wrappedIterable], resolvedTarget);
              }
              const badIterSnapshot = setPrototypeOf({ [iteratorKey]: iterMethod }, null);
              return construct(target, [badIterSnapshot], resolvedTarget);
            }
            const len = first === undefined ? 0 : +first;
            assertMaxBytes(len * bpe);
            return construct(target, [len], resolvedTarget);
          },
        },
        null,
      ),
    );
    defineLocked(NativeTA.prototype, "constructor", GuardedTA);
    defineLocked(globalThis, taName, GuardedTA);
  }
  for (const taName of [
    "Int8Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "Int16Array",
    "Uint16Array",
    "Int32Array",
    "Uint32Array",
    "Float16Array",
    "Float32Array",
    "Float64Array",
    "BigInt64Array",
    "BigUint64Array",
  ]) {
    guardTypedArray(taName);
  }

  // Wrap the frozen null-prototype inputs map in a strict Proxy so missing keys fail fast with
  // the list of available keys instead of silently flowing `undefined` into `tools.*` calls.
  // Returned to Rust so warm-started isolates install `INPUTS` on Init with zero global leak.
  const NativeReferenceError = globalThis.ReferenceError;
  const hasOwn = Object.prototype.hasOwnProperty;
  const jsonStringify = JSON.stringify;
  const setHas = Set.prototype.has;
  const objectKeys = Object.keys;
  const ignoredInputKeys = new Set([
    "then",
    "toJSON",
    "valueOf",
    "toString",
    "constructor",
    "inspect",
    "$$typeof",
  ]);
  function installInputs(rawInputs) {
    freeze(rawInputs);
    const allInputKeys = objectKeys(rawInputs);
    let availSummary = "(none)";
    if (allInputKeys.length > 0) {
      let out = "";
      let shown = 0;
      for (const k of allInputKeys) {
        const piece = jsonStringify(k);
        if (shown >= 16 || (shown > 0 && out.length + 2 + piece.length > 512)) {
          break;
        }
        if (shown > 0) out += ", ";
        out += piece;
        shown++;
      }
      const rem = allInputKeys.length - shown;
      availSummary = rem > 0 ? `${out}, ... (+${rem} more)` : out;
    }
    const GuardedInputs = new Proxy(
      rawInputs,
      setPrototypeOf(
        {
          get(target, prop) {
            if (typeof prop === "symbol" || apply(hasOwn, target, [prop])) {
              return reflectGet(target, prop, target);
            }
            if (apply(setHas, ignoredInputKeys, [prop])) {
              return undefined;
            }
            throw new NativeReferenceError(
              `Unknown INPUTS key ${jsonStringify(prop)}. Available: ${availSummary}`,
            );
          },
        },
        null,
      ),
    );
    defineProperty(globalThis, "INPUTS", {
      value: GuardedInputs,
      writable: false,
      enumerable: true,
      configurable: false,
    });
  }

  // Track whether the cell explicitly invoked any output function (`text`, `print`, `console.*`,
  // `image`, `content`). Even an empty `text("")` or `content([])` counts as explicit output and
  // suppresses automatic return-value capture at cell completion.
  let explicitOutputCalled = false;

  globalThis.content = function content(value) {
    const iterate =
      typeof value === "string" || value == null ? undefined : value[iteratorKey];
    if (typeof iterate !== "function") {
      const res = emitBlock(value);
      explicitOutputCalled = true;
      return res;
    }
    const iter = apply(iterate, value, []);
    const blocks = { [iteratorKey]: () => iter };
    for (const block of blocks) {
      emitBlock(block);
      explicitOutputCalled = true;
    }
    explicitOutputCalled = true;
  };

  globalThis.image = function image(...args) {
    const res = apply(emitImage, undefined, args);
    explicitOutputCalled = true;
    return res;
  };

  function formatArg(v) {
    if (typeof v === "string") return v;
    if (v === null || v === undefined || typeof v !== "object") return NativeString(v);
    try {
      const s = jsonStringify(v);
      if (s !== undefined) return s;
    } catch {
      // circular object or non-JSON-serializable value; fall through to String coercion
    }
    try {
      return NativeString(v);
    } catch {
      return apply(objectToString, v, []);
    }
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
    if (
      v === null ||
      v === undefined ||
      typeof v === "string" ||
      typeof v === "boolean" ||
      typeof v === "number" ||
      typeof v === "bigint"
    ) {
      return emitText(v);
    }
    return emitText(formatArg(v));
  }

  // Variadic text(...args): single-arg primitive keeps direct zero-overcopy native fast path;
  // objects/symbols/multi-arg use formatArg so text() and console.log() stay aligned.
  globalThis.text = function text(...args) {
    explicitOutputCalled = true;
    if (args.length === 0) {
      return emitText(undefined);
    }
    if (args.length === 1) {
      return emitSingleValue(args[0]);
    }
    return emitText(formatArgs(args));
  };

  // Silent defensive alias for models that reach for `print(...)`.
  globalThis.print = globalThis.text;

  // Route console methods to text() instead of host stdout.
  globalThis.console = freeze({
    log: (...args) => {
      explicitOutputCalled = true;
      return emitText(formatArgs(args));
    },
    info: (...args) => {
      explicitOutputCalled = true;
      return emitText(formatArgs(args));
    },
    warn: (...args) => {
      explicitOutputCalled = true;
      return emitText(formatArgs(args));
    },
    error: (...args) => {
      explicitOutputCalled = true;
      return emitText(formatArgs(args));
    },
    debug: (...args) => {
      explicitOutputCalled = true;
      return emitText(formatArgs(args));
    },
  });

  function emitReturnValue(value) {
    if (explicitOutputCalled || value === undefined) {
      return;
    }
    return emitSingleValue(value);
  }

  // Deterministic `tools` Proxy (single-arg shortcuts + unknown-tool guidance) and `inDir(dir)`.
  const WINDOWS_ABS_RE = /^[A-Za-z]:[\\/]/;
  const FILE_URI_RE = /^file:\/\//i;
  const MULTI_SLASH_RE = /\/{2,}/g;
  const CWD_TOOLS = new Set([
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
  const DIR_LIST_ALIASES = new Set(["ls", "dir", "list", "readdir"]);
  const MUTATING_OR_EXEC_TOOLS = new Set([
    "shell",
    "write",
    "edit",
    "apply_patch",
    "delete",
    "rename",
    "input",
    "cancel",
    "recover",
    "terminal_open",
    "terminal_input",
    "terminal_resize",
    "terminal_close",
  ]);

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

  function wrapTools() {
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
            `Unknown tool tools.${propStr}. ${targetList} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
          );
        }
        return new NativeTypeError(
          `Unknown tool tools.${propStr}. ${targetList} is not available in this cell. Available tools: ${availSummary}`,
        );
      }
      if (apply(setHas, MUTATING_OR_EXEC_TOOLS, [lower])) {
        if (isReadOnlyCell()) {
          return new NativeTypeError(
            `tools.${propStr} is not available in this read-only Explore cell; use the Exec tool if permitted. Available here: ${availSummary}`,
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

  function as_settled(promises) {
    let ready = [];
    let pending = 0;
    let wake;
    let closed = false;

    function settle(result) {
      pending--;
      if (closed) return;
      apply(arrPush, ready, [result]);
      if (wake) {
        const resolve = wake;
        wake = undefined;
        resolve();
      }
    }

    const keyed = promises instanceof NativeMap;
    let position = 0;
    try {
      for (const entry of promises) {
        const [index, promise] = keyed ? entry : [position++, entry];
        pending++;
        const resolved = apply(promiseResolve, NativePromise, [promise]);
        apply(promiseThen, resolved, [
          (value) => settle({ index, status: "fulfilled", value }),
          (reason) => settle({ index, status: "rejected", reason }),
        ]);
      }
    } catch (error) {
      closed = true;
      throw error;
    }

    return (async function* () {
      try {
        while (pending > 0 || ready.length > 0) {
          if (ready.length === 0) {
            await new NativePromise((resolve) => {
              wake = resolve;
            });
          }
          const batch = ready;
          ready = [];
          for (let i = 0; i < batch.length; i++) {
            yield batch[i];
          }
        }
      } finally {
        closed = true;
        ready = [];
      }
    })();
  }

  async function stream_settled(promises, emit) {
    if (typeof emit !== "function") {
      throw new NativeTypeError("stream_settled requires a callback");
    }
    for await (const result of as_settled(promises)) {
      await emit(result);
    }
  }

  const strCharCodeAt = NativeString.prototype.charCodeAt;
  const strFromCharCode = NativeString.fromCharCode;
  const MAX_B64_BYTES = 16 * 1024 * 1024;
  const MAX_B64_CHARS = 22_369_624; // ceil(16 MiB * 4 / 3)
  const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_ENC = setPrototypeOf({}, null);
  const B64_DEC = setPrototypeOf({}, null);
  for (let i = 0; i < 64; i++) {
    const ch = B64_ALPHABET[i];
    B64_ENC[i] = ch;
    B64_DEC[apply(strCharCodeAt, ch, [0])] = i;
  }
  const LATIN1_CHAR = setPrototypeOf({}, null);
  for (let i = 0; i < 256; i++) {
    LATIN1_CHAR[i] = apply(strFromCharCode, NativeString, [i]);
  }

  const B64_CHUNK_CHARS = 4096;

  function btoa(input) {
    if (arguments.length < 1) {
      throw new NativeTypeError("btoa requires 1 argument");
    }
    const s = NativeString(input);
    const len = s.length;
    if (len > MAX_B64_BYTES) {
      throw new NativeRangeError("btoa input exceeds maximum length");
    }
    const chunks = setPrototypeOf([], null);
    let chunkIdx = 0;
    let buf = "";
    let i = 0;
    while (i < len) {
      const a = apply(strCharCodeAt, s, [i++]);
      if (a > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      if (i === len) {
        buf += B64_ENC[a >> 2] + B64_ENC[(a & 3) << 4] + "==";
        break;
      }
      const b = apply(strCharCodeAt, s, [i++]);
      if (b > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      if (i === len) {
        buf +=
          B64_ENC[a >> 2] + B64_ENC[((a & 3) << 4) | (b >> 4)] + B64_ENC[(b & 15) << 2] + "=";
        break;
      }
      const c = apply(strCharCodeAt, s, [i++]);
      if (c > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      buf +=
        B64_ENC[a >> 2] +
        B64_ENC[((a & 3) << 4) | (b >> 4)] +
        B64_ENC[((b & 15) << 2) | (c >> 6)] +
        B64_ENC[c & 63];
      if (buf.length >= B64_CHUNK_CHARS) {
        chunks[chunkIdx++] = buf;
        buf = "";
      }
    }
    if (chunkIdx === 0) {
      return buf;
    }
    if (buf.length > 0) {
      chunks[chunkIdx++] = buf;
    }
    return apply(arrJoin, chunks, [""]);
  }

  function atob(input) {
    if (arguments.length < 1) {
      throw new NativeTypeError("atob requires 1 argument");
    }
    const raw = NativeString(input);
    const rawLen = raw.length;
    if (rawLen > MAX_AB_BYTES) {
      throw new NativeRangeError("atob input exceeds maximum length");
    }
    const chunks = setPrototypeOf([], null);
    let chunkIdx = 0;
    let buf = "";
    let q0 = 0;
    let q1 = 0;
    let q2 = 0;
    let q3 = 0;
    let qLen = 0;
    let padCount = 0;
    let totalNonWs = 0;
    let outBytes = 0;
    for (let i = 0; i < rawLen; i++) {
      const code = apply(strCharCodeAt, raw, [i]);
      // Strip ASCII whitespace only: \t (0x09), \n (0x0A), \f (0x0C), \r (0x0D), space (0x20).
      if (code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d || code === 0x20) {
        continue;
      }
      totalNonWs++;
      if (totalNonWs > MAX_B64_CHARS) {
        throw new NativeRangeError("atob input exceeds maximum length");
      }
      if (code === 0x3d) {
        padCount++;
        if (padCount > 2) {
          throw new NativeRangeError(
            "InvalidCharacterError: The string to be decoded is not correctly encoded",
          );
        }
        continue;
      }
      if (padCount > 0) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
      const val = B64_DEC[code];
      if (val === undefined) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
      if (qLen === 0) {
        q0 = val;
        qLen = 1;
      } else if (qLen === 1) {
        q1 = val;
        qLen = 2;
      } else if (qLen === 2) {
        q2 = val;
        qLen = 3;
      } else {
        q3 = val;
        outBytes += 3;
        if (outBytes > MAX_B64_BYTES) {
          throw new NativeRangeError("atob output exceeds maximum length");
        }
        buf +=
          LATIN1_CHAR[(q0 << 2) | (q1 >> 4)] +
          LATIN1_CHAR[((q1 & 15) << 4) | (q2 >> 2)] +
          LATIN1_CHAR[((q2 & 3) << 6) | q3];
        qLen = 0;
        if (buf.length >= B64_CHUNK_CHARS) {
          chunks[chunkIdx++] = buf;
          buf = "";
        }
      }
    }
    if (padCount > 0) {
      if (totalNonWs % 4 !== 0 || qLen < 2) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
    } else if (qLen === 1) {
      throw new NativeRangeError(
        "InvalidCharacterError: The string to be decoded is not correctly encoded",
      );
    }
    if (qLen === 2) {
      outBytes += 1;
      if (outBytes > MAX_B64_BYTES) {
        throw new NativeRangeError("atob output exceeds maximum length");
      }
      buf += LATIN1_CHAR[(q0 << 2) | (q1 >> 4)];
    } else if (qLen === 3) {
      outBytes += 2;
      if (outBytes > MAX_B64_BYTES) {
        throw new NativeRangeError("atob output exceeds maximum length");
      }
      buf += LATIN1_CHAR[(q0 << 2) | (q1 >> 4)] + LATIN1_CHAR[((q1 & 15) << 4) | (q2 >> 2)];
    }
    if (chunkIdx === 0) {
      return buf;
    }
    if (buf.length > 0) {
      chunks[chunkIdx++] = buf;
    }
    return apply(arrJoin, chunks, [""]);
  }

  defineLocked(globalThis, "btoa", btoa);
  defineLocked(globalThis, "atob", atob);
  objectAssign(globalThis, { as_settled, stream_settled });
  return { installInputs, wrapTools, emitReturnValue };
})();
