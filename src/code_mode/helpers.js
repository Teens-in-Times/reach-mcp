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
          // Forward only `length` so getters on `options` cannot switch `maxByteLength` on a second read.
          if (args.length > 0 && typeof args[0] === "number" && args[0] > MAX_AB_BYTES) {
            throw new NativeRangeError("Array buffer allocation failed");
          }
          const fwd = args.length > 0 ? [args[0]] : [];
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
            if (args.length === 1 && typeof args[0] === "number" && args[0] * bpe > MAX_AB_BYTES) {
              throw new NativeRangeError("Array buffer allocation failed");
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

  function formatArgs(args) {
    return args
      .map((v) => {
        if (typeof v === "string") return v;
        if (v === null || v === undefined || typeof v !== "object") return String(v);
        try {
          return JSON.stringify(v);
        } catch {
          return String(v);
        }
      })
      .join(" ");
  }

  // Variadic text(...args): single-arg keeps direct zero-overcopy native fast path; multi-arg joins with spaces.
  globalThis.text = function text(...args) {
    if (args.length <= 1) {
      return emitText(args.length === 0 ? undefined : args[0]);
    }
    return emitText(formatArgs(args));
  };

  // Route console methods to text() instead of host stdout.
  globalThis.console = freeze({
    log: (...args) => emitText(formatArgs(args)),
    info: (...args) => emitText(formatArgs(args)),
    warn: (...args) => emitText(formatArgs(args)),
    error: (...args) => emitText(formatArgs(args)),
    debug: (...args) => emitText(formatArgs(args)),
  });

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
