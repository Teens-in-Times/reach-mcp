// Built-in runtime helpers executed inside each fresh JS cell sandbox (V8).
// Inspired by OpenAI Codex code-mode-runtime's settled/content helpers.
(() => {
  const emitBlock = globalThis.content;
  const emitText = globalThis.text;
  const emitImage = globalThis.image;
  const emitAudio = globalThis.__reach_emit_audio;
  const emitBlob = globalThis.__reach_emit_blob;
  delete globalThis.__reach_emit_audio;
  delete globalThis.__reach_emit_blob;
  const iteratorKey = Symbol.iterator;
  const apply = Reflect.apply;
  const construct = Reflect.construct;
  const reflectGet = Reflect.get;

  // Reject resizable ArrayBuffers (`maxByteLength`) and oversized single ArrayBuffer/TypedArray
  // allocations (> 64 MiB) with a clean catchable RangeError in V8.
  const MAX_AB_BYTES = 64 * 1024 * 1024;
  const NativeArrayBuffer = globalThis.ArrayBuffer;
  const NativeDataView = globalThis.DataView;
  const NativeError = globalThis.Error;
  const NativeSyntaxError = globalThis.SyntaxError;
  const NativeRangeError = globalThis.RangeError;
  const NativeTypeError = globalThis.TypeError;
  const NativeReferenceError = globalThis.ReferenceError;
  const NativeNumber = globalThis.Number;
  const numberIsFinite = NativeNumber.isFinite;
  const numberIsInteger = NativeNumber.isInteger;
  const NativeString = globalThis.String;
  const NativePromise = globalThis.Promise;
  const NativeMap = globalThis.Map;
  const NativeSet = globalThis.Set;
  const NativeWeakMap = globalThis.WeakMap;
  const leanFormatters = new NativeWeakMap();
  const weakMapGet = NativeWeakMap.prototype.get;
  const weakMapSet = NativeWeakMap.prototype.set;
  const isArray = Array.isArray;
  const arrayIterator = Array.prototype[iteratorKey];
  const isArrayBufferView = NativeArrayBuffer.isView;
  const mathFloor = Math.floor;
  const getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const getPrototypeOf = Object.getPrototypeOf;
  function getNativeGetter(proto, prop) {
    const desc = proto && getOwnPropertyDescriptor(proto, prop);
    return desc && desc.get;
  }
  const typedArrayProto = globalThis.Uint8Array && getPrototypeOf(globalThis.Uint8Array.prototype);
  const arrayBufferByteLengthGetter = getNativeGetter(NativeArrayBuffer.prototype, "byteLength");
  const dataViewBufferGetter = getNativeGetter(NativeDataView && NativeDataView.prototype, "buffer");
  const dataViewByteOffsetGetter = getNativeGetter(NativeDataView && NativeDataView.prototype, "byteOffset");
  const dataViewByteLengthGetter = getNativeGetter(NativeDataView && NativeDataView.prototype, "byteLength");
  const typedArrayBufferGetter = getNativeGetter(typedArrayProto, "buffer");
  const typedArrayByteOffsetGetter = getNativeGetter(typedArrayProto, "byteOffset");
  const typedArrayByteLengthGetter = getNativeGetter(typedArrayProto, "byteLength");
  const typedArrayLengthGetter = getNativeGetter(typedArrayProto, "length");
  function isNativeArrayBuffer(v) {
    if (!arrayBufferByteLengthGetter) return false;
    try {
      apply(arrayBufferByteLengthGetter, v, []);
      return true;
    } catch {
      return false;
    }
  }
  function isNativeDataView(v) {
    if (!dataViewByteLengthGetter) return false;
    try {
      apply(dataViewByteLengthGetter, v, []);
      return true;
    } catch {
      return false;
    }
  }
  const ObjectPrototype = Object.prototype;
  const NativeEncodeURIComponent = globalThis.encodeURIComponent;
  const objectToString = Object.prototype.toString;
  const defineProperty = Object.defineProperty;
  const setPrototypeOf = Object.setPrototypeOf;
  const freeze = Object.freeze;
  const objectAssign = Object.assign;
  const objectKeys = Object.keys;
  const hasOwn = Object.prototype.hasOwnProperty;
  const jsonStringify = JSON.stringify;
  const jsonParse = JSON.parse;
  const setHas = NativeSet.prototype.has;
  const setAdd = NativeSet.prototype.add;
  const strStartsWith = NativeString.prototype.startsWith;
  const strEndsWith = NativeString.prototype.endsWith;
  const strSlice = NativeString.prototype.slice;
  const strTrim = NativeString.prototype.trim;
  const strToLowerCase = NativeString.prototype.toLowerCase;
  const strIncludes = NativeString.prototype.includes;
  const strSplit = NativeString.prototype.split;
  const arrJoin = Array.prototype.join;
  const arrPush = Array.prototype.push;
  const arrMap = Array.prototype.map;
  const arrFilter = Array.prototype.filter;
  const regexTest = RegExp.prototype.test;
  const regexpExec = RegExp.prototype.exec;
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

  // Guard single-allocation TypedArrays (> 64 MiB) so V8 surfaces a clean catchable
  // RangeError before hitting the BoundedArrayBufferAllocator memory ceiling.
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
              if (isNativeArrayBuffer(first)) {
                return construct(target, args, resolvedTarget);
              }
              if (isArrayBufferView(first) && !isNativeDataView(first)) {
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

  // Decouple explicit text output (`text`, `print`, `console.*`, `content({type:"text"})`)
  // from explicit media output (`image`, `content({type:"image"})`) so calling `text()` or
  // `console.log()` still suppresses plain text return values without silently swallowing
  // returned Image/Audio/Blob objects.
  let explicitTextCalled = false;
  let explicitMediaCalled = false;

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
    if (typeof v === "string") return v;
    if (v === null || v === undefined || typeof v !== "object") return NativeString(v);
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
        let allLean = true;
        const parts = setPrototypeOf([], null);
        for (let i = 0; i < len; i++) {
        let hasIdx = false;
        try {
          hasIdx = apply(hasOwn, v, [i]);
        } catch {
          allLean = false;
          break;
        }
        if (!hasIdx) {
          allLean = false;
          break;
        }
        let el;
        try {
          el = own(v, i);
        } catch {
          allLean = false;
          break;
        }
        const elFmt = el && typeof el === "object" ? apply(weakMapGet, leanFormatters, [el]) : undefined;
        if (typeof elFmt !== "function") {
          allLean = false;
          break;
        }
        try {
          const lean = apply(elFmt, el, []);
          if (typeof lean !== "string") {
            allLean = false;
            break;
          }
          parts[parts.length] = lean;
        } catch {
          allLean = false;
          break;
        }
      }
      if (allLean) return apply(arrJoin, parts, ["\n\n"]);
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
    explicitTextCalled = true;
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
      explicitTextCalled = true;
      return emitText(formatArgs(args));
    },
    info: (...args) => {
      explicitTextCalled = true;
      return emitText(formatArgs(args));
    },
    warn: (...args) => {
      explicitTextCalled = true;
      return emitText(formatArgs(args));
    },
    error: (...args) => {
      explicitTextCalled = true;
      return emitText(formatArgs(args));
    },
    debug: (...args) => {
      explicitTextCalled = true;
      return emitText(formatArgs(args));
    },
  });
