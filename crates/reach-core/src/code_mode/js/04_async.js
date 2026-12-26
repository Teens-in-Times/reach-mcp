  const MAX_AUTO_IMAGES = 8;
  const MAX_AUTO_IMAGE_SCAN_LEN = 4096;
  const MAX_AUTO_MEDIA_DEPTH = 4;
  const MAX_AUTO_MEDIA_NODES = 1024;
  const MAX_PLAIN_SECTION_KEYS = 256;
  const MULTILINE_SECTION_MIN_LEN = 160;
  const SECTION_KEY_NL_RE = /[\r\n]+/g;
  const NativeTypeErrorProto = NativeTypeError.prototype;
  const WINDOWS_DRIVE_URI_RE = /^[A-Za-z]:[\\/]/;
  const BACKSLASH_GLOBAL_RE = /\\/g;

  function isNativeTypeErrorInstance(e) {
    if (!e || typeof e !== "object") return false;
    try {
      let proto = getPrototypeOf(e);
      let depth = 0;
      while (proto !== null && depth < 16) {
        if (proto === NativeTypeErrorProto) return true;
        proto = getPrototypeOf(proto);
        depth++;
      }
    } catch {
      return false;
    }
    return false;
  }

  function isPlainObject(v) {
    if (!v || typeof v !== "object" || isArray(v)) return false;
    try {
      const proto = getPrototypeOf(v);
      return proto === null || proto === ObjectPrototype;
    } catch {
      return false;
    }
  }

  function encodeUriSegments(normalized) {
    const parts = newArr();
    let start = 0;
    const len = normalized.length;
    for (let i = 0; i <= len; i++) {
      if (i === len || normalized[i] === "/") {
        const seg = apply(strSlice, normalized, [start, i]);
        let enc = seg;
        try {
          enc = NativeEncodeURIComponent(seg);
        } catch {
          enc = seg;
        }
        pushNull(parts, enc);
        start = i + 1;
      }
    }
    return apply(arrJoin, parts, ["/"]);
  }

  function pathToFileUri(rawPath) {
    if (typeof rawPath !== "string" || rawPath.length === 0) return "reach://blob";
    let p = rawPath;
    if (apply(strStartsWith, p, ["\\\\?\\UNC\\"])) {
      p = "\\\\" + apply(strSlice, p, [8]);
    } else if (apply(strStartsWith, p, ["\\\\?\\"])) {
      p = apply(strSlice, p, [4]);
    }
    const slash = apply(regexReplace, BACKSLASH_GLOBAL_RE, [p, "/"]);
    if (apply(strStartsWith, slash, ["//"])) {
      const rest = apply(strSlice, slash, [2]);
      const idx = rest.indexOf("/");
      if (idx > 0) {
        const host = apply(strSlice, rest, [0, idx]);
        const tail = apply(strSlice, rest, [idx + 1]);
        return `file://${host}/${encodeUriSegments(tail)}`;
      }
      return `file://${rest}`;
    }
    if (apply(regexTest, WINDOWS_DRIVE_URI_RE, [slash])) {
      const drive = apply(strSlice, slash, [0, 2]);
      const tail = apply(strSlice, slash, [3]);
      return `file:///${drive}/${encodeUriSegments(tail)}`;
    }
    if (apply(strStartsWith, slash, ["/"])) {
      return `file:///${encodeUriSegments(apply(strSlice, slash, [1]))}`;
    }
    return `file:///${encodeUriSegments(slash)}`;
  }

  function isSupportedImageMime(mime) {
    return (
      mime === "image/png" ||
      mime === "image/jpeg" ||
      mime === "image/gif" ||
      mime === "image/webp"
    );
  }

  function isSupportedAudioMime(mime) {
    return (
      mime === "audio/mpeg" ||
      mime === "audio/wav" ||
      mime === "audio/ogg" ||
      mime === "audio/flac" ||
      mime === "audio/mp4" ||
      mime === "audio/aac" ||
      mime === "audio/webm"
    );
  }

  function snapshotAutoImage(v) {
    if (!v || typeof v !== "object") return null;
    try {
      if (own(v, "data_omitted") === true) return null;
      const rawMime = own(v, "mime_type");
      if (typeof rawMime !== "string") return null;
      const mime = apply(strToLowerCase, apply(strTrim, rawMime, []), []);
      const rawData = own(v, "data");
      if (typeof rawData !== "string" || apply(strTrim, rawData, []).length === 0) return null;
      const rawPath = own(v, "path");
      const path = typeof rawPath === "string" && rawPath.length > 0 ? rawPath : "";
      const rawBytes = own(v, "bytes");
      const bytes = typeof rawBytes === "number" && rawBytes >= 0 ? rawBytes : -1;
      const rawW = own(v, "width");
      const width = typeof rawW === "number" && rawW > 0 ? rawW : -1;
      const rawH = own(v, "height");
      const height = typeof rawH === "number" && rawH > 0 ? rawH : -1;
      const rawSha = own(v, "sha256");
      const sha8 = typeof rawSha === "string" && rawSha.length > 0 ? apply(strSlice, rawSha, [0, 8]) : "";
      const rawKind = own(v, "kind");
      if (rawKind === "blob") {
        const rawUri = own(v, "uri");
        const uri = typeof rawUri === "string" && rawUri.length > 0 ? rawUri : pathToFileUri(path);
        return setPrototypeOf({ el: v, media_kind: "blob", data: rawData, mime_type: mime, path, uri, bytes, width, height, sha8 }, null);
      }
      if (isSupportedImageMime(mime)) {
        return setPrototypeOf({ el: v, media_kind: "image", data: rawData, mime_type: mime, path, uri: "", bytes, width, height, sha8 }, null);
      }
      if (rawKind === "audio" && isSupportedAudioMime(mime)) {
        return setPrototypeOf({ el: v, media_kind: "audio", data: rawData, mime_type: mime, path, uri: "", bytes, width, height, sha8 }, null);
      }
      return null;
    } catch {
      return null;
    }
  }

  function formatSingleReturnImage(snap) {
    const el = own(snap, "el");
    const elFmt = el && typeof el === "object" ? apply(weakMapGet, leanFormatters, [el]) : undefined;
    if (typeof elFmt === "function") {
      try {
        const lean = apply(elFmt, el, []);
        if (typeof lean === "string") return lean;
      } catch {
        // fall through to concise placeholder
      }
    }
    const path = own(snap, "path");
    const mime = own(snap, "mime_type");
    const mk = own(snap, "media_kind") || "image";
    const bytes = own(snap, "bytes");
    const width = own(snap, "width");
    const height = own(snap, "height");
    const sha8 = own(snap, "sha8");
    const parts = newArr();
    pushNull(parts, `${mk} ${mime}`);
    if (typeof width === "number" && width > 0 && typeof height === "number" && height > 0) {
      pushNull(parts, `${width}x${height}`);
    }
    if (typeof bytes === "number" && bytes >= 0) pushNull(parts, `${bytes}B`);
    if (typeof sha8 === "string" && sha8.length > 0) pushNull(parts, `sha256:${sha8}`);
    return (path.length > 0 ? path + " " : "") + `[${apply(arrJoin, parts, [", "])}]`;
  }

  function scanMediaTree(node, depth, state) {
    if (!node || typeof node !== "object") return node;
    const snap = snapshotAutoImage(node);
    if (snap !== null) {
      pushNull(state.imgs, snap);
      return formatSingleReturnImage(snap);
    }
    if (depth >= MAX_AUTO_MEDIA_DEPTH || state.nodes >= MAX_AUTO_MEDIA_NODES) {
      return node;
    }
    if (apply(setHas, state.visiting, [node])) {
      return "[Circular]";
    }
    if (isArray(node)) {
      let len;
      try {
        len = node.length;
      } catch {
        return node;
      }
      if (len > MAX_AUTO_IMAGE_SCAN_LEN) return node;
      apply(setAdd, state.visiting, [node]);
      const cloned = [];
      let changed = false;
      for (let i = 0; i < len; i++) {
        if (state.nodes >= MAX_AUTO_MEDIA_NODES) {
          apply(arrPush, cloned, [own(node, i)]);
          continue;
        }
        let hasIdx = false;
        let el;
        try {
          hasIdx = apply(hasOwn, node, [i]);
          if (!hasIdx) {
            apply(arrPush, cloned, [undefined]);
            continue;
          }
          el = own(node, i);
        } catch {
          apply(setDelete, state.visiting, [node]);
          return node;
        }
        state.nodes++;
        const next = scanMediaTree(el, depth + 1, state);
        if (next !== el) changed = true;
        apply(arrPush, cloned, [next]);
      }
      apply(setDelete, state.visiting, [node]);
      return changed ? cloned : node;
    }
    if (isPlainObject(node)) {
      let keys;
      try {
        keys = objectKeys(node);
      } catch {
        return node;
      }
      if (keys.length > MAX_AUTO_IMAGE_SCAN_LEN) return node;
      apply(setAdd, state.visiting, [node]);
      const cloned = setPrototypeOf({}, null);
      let changed = false;
      for (let i = 0; i < keys.length; i++) {
        const k = own(keys, i);
        let val;
        try {
          val = own(node, k);
        } catch {
          apply(setDelete, state.visiting, [node]);
          return node;
        }
        if (state.nodes >= MAX_AUTO_MEDIA_NODES) {
          defineProperty(cloned, k, { value: val, enumerable: true, configurable: true, writable: true });
          continue;
        }
        state.nodes++;
        const next = scanMediaTree(val, depth + 1, state);
        if (next !== val) changed = true;
        defineProperty(cloned, k, { value: next, enumerable: true, configurable: true, writable: true });
      }
      apply(setDelete, state.visiting, [node]);
      return changed ? cloned : node;
    }
    return node;
  }

  function emitCollectedMedia(imgs, summary) {
    let emitted = 0;
    let omittedByCap = 0;
    let skippedInvalid = 0;
    let stoppedMsg = "";
    let stopped = false;
    for (let i = 0; i < imgs.length; i++) {
      if (stopped || emitted >= MAX_AUTO_IMAGES) {
        omittedByCap++;
        continue;
      }
      const snap = own(imgs, i);
      const mk = own(snap, "media_kind");
      const payload = mk === "blob"
        ? setPrototypeOf({ uri: own(snap, "uri"), data: own(snap, "data"), mime_type: own(snap, "mime_type") }, null)
        : setPrototypeOf({ data: own(snap, "data"), mime_type: own(snap, "mime_type") }, null);
      const emitter = mk === "audio" ? emitAudio : (mk === "blob" ? emitBlob : emitImage);
      try {
        apply(emitter, undefined, [payload]);
        emitted++;
      } catch (e) {
        let msg = "limit reached";
        try {
          const em = e && typeof e === "object" ? own(e, "message") : undefined;
          msg = typeof em === "string" ? em : NativeString(e);
        } catch {
          msg = "limit reached";
        }
        if (isNativeTypeErrorInstance(e)) {
          skippedInvalid++;
          continue;
        }
        stopped = true;
        omittedByCap++;
        stoppedMsg = msg;
      }
    }
    let out = summary;
    if (skippedInvalid > 0) {
      out += `\n[${skippedInvalid} invalid image(s) skipped during auto-emit]`;
    }
    if (stopped) {
      out += `\n[auto-image stopped after ${emitted}/${imgs.length}: ${stoppedMsg}]`;
    } else if (omittedByCap > 0) {
      out += `\n[${omittedByCap} additional image(s) omitted; auto-emit cap is ${MAX_AUTO_IMAGES} per return]`;
    }
    return emitText(out);
  }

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
      const body = typeof val === "string" ? val : formatArg(val);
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
          pushNull(summaryParts, formatArg(sanitized));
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
        return emitCollectedMedia(imgs, sectioned !== undefined ? sectioned : formatArg(sanitized));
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
