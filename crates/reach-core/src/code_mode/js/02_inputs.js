  // Wrap the frozen null-prototype inputs map in a strict Proxy so missing keys fail fast with
  // the list of available keys instead of silently flowing `undefined` into `tools.*` calls.
  // Returned to Rust so warm-started isolates install `INPUTS` on Init with zero global leak.
  const ignoredInputKeys = new NativeSet([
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
    // Lowercase convenience alias matching the outer JSON `inputs` parameter name;
    // non-enumerable and writable so scripts may still shadow `inputs` locally.
    defineProperty(globalThis, "inputs", {
      value: GuardedInputs,
      writable: true,
      enumerable: false,
      configurable: true,
    });
  }
