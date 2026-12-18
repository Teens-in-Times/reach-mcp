// Built-in runtime helpers executed inside each fresh JS cell sandbox (QuickJS-NG & V8).
// Inspired by OpenAI Codex code-mode-runtime's settled/content helpers.
(() => {
  const emitBlock = globalThis.content;
  const emitText = globalThis.text;
  const iteratorKey = Symbol.iterator;
  const apply = Reflect.apply;
  const construct = Reflect.construct;

  // Reject resizable ArrayBuffers (`maxByteLength`) and oversized single ArrayBuffer/TypedArray
  // allocations (> 64 MiB) with a clean catchable RangeError across both V8 and QuickJS-NG.
  const MAX_AB_BYTES = 64 * 1024 * 1024;
  const NativeArrayBuffer = globalThis.ArrayBuffer;
  const NativeRangeError = globalThis.RangeError;
  const NativeNumber = globalThis.Number;
  const NativeString = globalThis.String;
  const objectToString = Object.prototype.toString;
  const defineProperty = Object.defineProperty;
  const setPrototypeOf = Object.setPrototypeOf;
  const freeze = Object.freeze;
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
            if (len > MAX_AB_BYTES) {
              throw new NativeRangeError("Array buffer allocation failed");
            }
            fwd = [len];
          }
          return construct(target, fwd, newTarget === GuardedArrayBuffer ? target : newTarget);
        },
      },
      null,
    ),
  );
  defineProperty(NativeArrayBuffer.prototype, "constructor", {
    value: GuardedArrayBuffer,
    writable: false,
    configurable: false,
  });
  if (typeof NativeArrayBuffer.prototype.resize === "function") {
    defineProperty(NativeArrayBuffer.prototype, "resize", {
      value: function resize() {
        throw new NativeRangeError("Resizable ArrayBuffers are disabled in Code Mode");
      },
      writable: false,
      configurable: false,
    });
  }
  for (const methodName of ["transfer", "transferToFixedLength"]) {
    const nativeMethod = NativeArrayBuffer.prototype[methodName];
    if (typeof nativeMethod === "function") {
      defineProperty(NativeArrayBuffer.prototype, methodName, {
        value: function (newByteLength) {
          if (arguments.length === 0 || newByteLength === undefined) {
            return apply(nativeMethod, this, []);
          }
          const len = +newByteLength;
          if (len > MAX_AB_BYTES) {
            throw new NativeRangeError("Array buffer allocation failed");
          }
          return apply(nativeMethod, this, [len]);
        },
        writable: false,
        configurable: false,
      });
    }
  }
  defineProperty(globalThis, "ArrayBuffer", {
    value: GuardedArrayBuffer,
    writable: false,
    configurable: false,
  });

  // Guard single-allocation TypedArrays (> 64 MiB) so QuickJS-NG surfaces a clean catchable
  // RangeError identical to V8's BoundedArrayBufferAllocator (cumulative allocations remain
  // enforced by the native C/V8 memory ceiling).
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
    const NativeTA = globalThis[taName];
    if (typeof NativeTA !== "function") continue;
    const bpe = NativeTA.BYTES_PER_ELEMENT || 1;
    const GuardedTA = new Proxy(
      NativeTA,
      setPrototypeOf(
        {
          construct(target, args, newTarget) {
            if (args.length > 0) {
              const first = args[0];
              if (first !== null && typeof first === "object") {
                if (!(first instanceof NativeArrayBuffer)) {
                  const rawLen = first.length;
                  if (rawLen !== undefined) {
                    const len = NativeNumber(rawLen);
                    if (len * bpe > MAX_AB_BYTES) {
                      throw new NativeRangeError("Array buffer allocation failed");
                    }
                  }
                }
                return construct(target, args, newTarget === GuardedTA ? target : newTarget);
              }
              const len = first === undefined ? 0 : +first;
              if (len * bpe > MAX_AB_BYTES) {
                throw new NativeRangeError("Array buffer allocation failed");
              }
              return construct(target, [len], newTarget === GuardedTA ? target : newTarget);
            }
            return construct(target, args, newTarget === GuardedTA ? target : newTarget);
          },
        },
        null,
      ),
    );
    defineProperty(NativeTA.prototype, "constructor", {
      value: GuardedTA,
      writable: false,
      configurable: false,
    });
    defineProperty(globalThis, taName, {
      value: GuardedTA,
      writable: false,
      configurable: false,
    });
  }

  // Wrap the frozen null-prototype inputs map in a strict Proxy so missing keys fail fast with
  // the list of available keys instead of silently flowing `undefined` into `tools.*` calls.
  // Returned to Rust so warm-started isolates install `INPUTS` on Init with zero global leak.
  const NativeReferenceError = globalThis.ReferenceError;
  const hasOwn = Object.prototype.hasOwnProperty;
  const reflectGet = Reflect.get;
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

  globalThis.content = function content(value) {
    const iterate =
      typeof value === "string" || value == null ? undefined : value[iteratorKey];
    if (typeof iterate !== "function") {
      return emitBlock(value);
    }
    const blocks = { [iteratorKey]: () => apply(iterate, value, []) };
    for (const block of blocks) {
      emitBlock(block);
    }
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

  // Variadic text(...args): single-arg primitive keeps direct zero-overcopy native fast path;
  // objects/symbols/multi-arg use formatArg so text() and console.log() stay aligned.
  globalThis.text = function text(...args) {
    if (args.length === 0) {
      return emitText(undefined);
    }
    if (args.length === 1) {
      const v = args[0];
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
    return emitText(formatArgs(args));
  };

  // Silent defensive alias for models that reach for `print(...)`.
  globalThis.print = globalThis.text;

  // Route console methods to text() instead of host stdout.
  globalThis.console = freeze({
    log: (...args) => emitText(formatArgs(args)),
    info: (...args) => emitText(formatArgs(args)),
    warn: (...args) => emitText(formatArgs(args)),
    error: (...args) => emitText(formatArgs(args)),
    debug: (...args) => emitText(formatArgs(args)),
  });

  // Synchronous on-demand tool documentation helper backed by `ALL_TOOLS`.
  function formatToolDoc(t) {
    let out = `tools.${t.signature}\n  ${t.description}`;
    if (Array.isArray(t.params) && t.params.length > 0) {
      out += "\n  Params:";
      for (const p of t.params) {
        if (Array.isArray(p) && p.length >= 2) {
          out += `\n    - ${p[0]}: ${p[1]}`;
        }
      }
    }
    return out;
  }

  globalThis.help = function help(nameOrPrefix) {
    const list = Array.isArray(globalThis.ALL_TOOLS) ? globalThis.ALL_TOOLS : [];
    const raw = nameOrPrefix === undefined || nameOrPrefix === null ? "" : NativeString(nameOrPrefix).trim();
    if (!raw) {
      const hot = [];
      const cold = [];
      for (const t of list) {
        const line = `  ${t.name}: ${t.description}`;
        if (t.cold) cold.push(line);
        else hot.push(line);
      }
      const sections = [];
      if (hot.length > 0) sections.push(`Tools:\n${hot.join("\n")}`);
      if (cold.length > 0) sections.push(`Additional (cold):\n${cold.join("\n")}`);
      sections.push('Call help("name") or help("prefix") for full TS signature and parameter docs.');
      return sections.join("\n\n");
    }
    const q = raw.toLowerCase().replace(/^tools\./, "");
    let matches = list.filter((t) => NativeString(t.name).toLowerCase() === q);
    if (matches.length === 0) {
      matches = list.filter((t) => NativeString(t.name).toLowerCase().startsWith(q));
    }
    if (matches.length === 0) {
      matches = list.filter((t) => NativeString(t.name).toLowerCase().includes(q));
    }
    if (matches.length === 0) {
      const names = list.map((t) => t.name).join(", ");
      return `No tool matching ${jsonStringify(raw)}. Available: ${names}`;
    }
    return matches.map(formatToolDoc).join("\n\n");
  };

  function as_settled(promises) {
    let ready = [];
    let pending = 0;
    let wake;
    let closed = false;

    function settle(result) {
      pending--;
      if (closed) return;
      ready.push(result);
      if (wake) {
        const resolve = wake;
        wake = undefined;
        resolve();
      }
    }

    const keyed = promises instanceof Map;
    let position = 0;
    try {
      for (const entry of promises) {
        const [index, promise] = keyed ? entry : [position++, entry];
        pending++;
        Promise.resolve(promise).then(
          (value) => settle({ index, status: "fulfilled", value }),
          (reason) => settle({ index, status: "rejected", reason }),
        );
      }
    } catch (error) {
      closed = true;
      throw error;
    }

    return (async function* () {
      try {
        while (pending > 0 || ready.length > 0) {
          if (ready.length === 0) {
            await new Promise((resolve) => {
              wake = resolve;
            });
          }
          const batch = ready;
          ready = [];
          yield* batch;
        }
      } finally {
        closed = true;
        ready = [];
      }
    })();
  }

  async function stream_settled(promises, emit) {
    if (typeof emit !== "function") {
      throw new TypeError("stream_settled requires a callback");
    }
    for await (const result of as_settled(promises)) {
      await emit(result);
    }
  }

  Object.assign(globalThis, { as_settled, stream_settled });
  return installInputs;
})();
