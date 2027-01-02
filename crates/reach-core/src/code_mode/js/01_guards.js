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
  const numberToFixed = NativeNumber.prototype.toFixed;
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
  const dateNow = Date.now;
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
  const strIndexOf = NativeString.prototype.indexOf;
  const strLastIndexOf = NativeString.prototype.lastIndexOf;
  const strCharCodeAt = NativeString.prototype.charCodeAt;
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

