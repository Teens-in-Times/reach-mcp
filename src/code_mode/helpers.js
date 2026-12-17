// Built-in runtime helpers executed inside each fresh V8 cell isolate.
// Inspired by OpenAI Codex code-mode-runtime's settled/content helpers.
(() => {
  const emitBlock = globalThis.content;
  const emitText = globalThis.text;
  const iteratorKey = Symbol.iterator;
  const apply = Reflect.apply;
  const construct = Reflect.construct;

  // Reject resizable ArrayBuffers (`maxByteLength`): in non-sandboxed V8 builds, RAB allocations
  // use the platform page allocator and bypass `BoundedArrayBufferAllocator` (the worker Job Object
  // also enforces an OS-level memory ceiling).
  const NativeArrayBuffer = globalThis.ArrayBuffer;
  const NativeRangeError = globalThis.RangeError;
  const defineProperty = Object.defineProperty;
  const setPrototypeOf = Object.setPrototypeOf;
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

  // Route console methods to text() instead of host stdout.
  globalThis.console = Object.freeze({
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
