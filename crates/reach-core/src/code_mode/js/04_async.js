  function formatPlainObjectSections(obj, origObj, hadMedia) {
    let keys;
    try {
      keys = objectKeys(obj);
    } catch {
      return undefined;
    }
    if (keys.length === 0 || keys.length > MAX_PLAIN_SECTION_KEYS) {
      return undefined;
    }
    const entries = newArr();
    let hasRich = false;
    for (let i = 0; i < keys.length; i++) {
      const k = own(keys, i);
      let val;
      try {
        val = own(obj, k);
      } catch {
        return undefined;
      }
      if (!hasRich) {
        if (val && typeof val === "object" && typeof apply(weakMapGet, leanFormatters, [val]) === "function") {
          hasRich = true;
        } else if (typeof val === "string" && val.length > MULTILINE_SECTION_MIN_LEN && apply(strIncludes, val, ["\n"])) {
          hasRich = true;
        } else if (hadMedia && origObj && origObj !== obj) {
          let origVal;
          try {
            origVal = own(origObj, k);
          } catch {
            origVal = undefined;
          }
          if (origVal && typeof origVal === "object" && snapshotAutoImage(origVal) !== null) {
            hasRich = true;
          }
        }
      }
      pushNull(entries, setPrototypeOf({ k, val }, null));
    }
    if (!hasRich) {
      return undefined;
    }
    const sections = newArr();
    for (let i = 0; i < entries.length; i++) {
      const entry = own(entries, i);
      const safeKey = apply(regexReplace, SECTION_KEY_NL_RE, [own(entry, "k"), " "]);
      const val = own(entry, "val");
      const rawBody = typeof val === "string" ? val : formatArg(val);
      const body = appendUnrenderedNextSymbols(rawBody);
      pushNull(sections, `=== ${safeKey} ===\n${body}`);
    }
    return apply(arrJoin, sections, ["\n\n"]);
  }

  function emitReturnValue(value) {
    if (value === undefined) {
      return;
    }
    if (explicitMediaCalled) {
      return;
    }
    if (explicitTextCalled) {
      const imgs = newArr();
      const state = { imgs, nodes: 0, visiting: new NativeSet() };
      scanMediaTree(value, 0, state);
      if (imgs.length === 0) {
        return;
      }
      const lines = newArr();
      for (let i = 0; i < imgs.length; i++) {
        pushNull(lines, formatSingleReturnImage(own(imgs, i)));
      }
      return emitCollectedMedia(imgs, apply(arrJoin, lines, ["\n"]));
    }
    const imgs = newArr();
    const isArrVal = isArray(value);
    if (isArrVal) {
      let len;
      try {
        len = value.length;
      } catch {
        return emitSingleValue(value);
      }
      if (len > MAX_AUTO_IMAGE_SCAN_LEN) {
        return emitSingleValue(value);
      }
      const summaryParts = newArr();
      const state = { imgs, nodes: 0, visiting: new NativeSet() };
      apply(setAdd, state.visiting, [value]);
      for (let i = 0; i < len; i++) {
        let hasIdx = false;
        let el;
        try {
          hasIdx = apply(hasOwn, value, [i]);
          if (!hasIdx) continue;
          el = own(value, i);
        } catch {
          return emitSingleValue(value);
        }
        const snap = snapshotAutoImage(el);
        if (snap !== null) {
          pushNull(imgs, snap);
          pushNull(summaryParts, formatSingleReturnImage(snap));
        } else {
          state.nodes++;
          const sanitized = scanMediaTree(el, 1, state);
          pushNull(summaryParts, appendUnrenderedNextSymbols(formatArg(sanitized)));
        }
      }
      if (imgs.length === 0) {
        return emitSingleValue(value);
      }
      return emitCollectedMedia(imgs, apply(arrJoin, summaryParts, ["\n\n"]));
    }
    const topSnap = snapshotAutoImage(value);
    if (topSnap !== null) {
      pushNull(imgs, topSnap);
      return emitCollectedMedia(imgs, formatSingleReturnImage(topSnap));
    }
    if (isPlainObject(value)) {
      const state = { imgs, nodes: 0, visiting: new NativeSet() };
      const sanitized = scanMediaTree(value, 0, state);
      const sectioned = formatPlainObjectSections(sanitized, value, imgs.length > 0);
      if (imgs.length > 0) {
        return emitCollectedMedia(
          imgs,
          sectioned !== undefined ? sectioned : appendUnrenderedNextSymbols(formatArg(sanitized)),
        );
      }
      if (sectioned !== undefined) {
        return emitText(sectioned);
      }
    }
    return emitSingleValue(value);
  }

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
