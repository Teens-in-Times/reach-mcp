  const MAX_AUTO_IMAGES = 8;
  const MAX_AUTO_IMAGE_SCAN_LEN = 4096;
  const NativeTypeErrorProto = NativeTypeError.prototype;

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
      const rawSha = own(v, "sha256");
      const sha8 = typeof rawSha === "string" && rawSha.length > 0 ? apply(strSlice, rawSha, [0, 8]) : "";
      const rawKind = own(v, "kind");
      if (rawKind === "blob") {
        const rawUri = own(v, "uri");
        const uri = typeof rawUri === "string" && rawUri.length > 0 ? rawUri : (path ? `file://${path}` : "reach://blob");
        return setPrototypeOf({ el: v, media_kind: "blob", data: rawData, mime_type: mime, path, uri, bytes, sha8 }, null);
      }
      if (isSupportedImageMime(mime)) {
        return setPrototypeOf({ el: v, media_kind: "image", data: rawData, mime_type: mime, path, uri: "", bytes, sha8 }, null);
      }
      if (rawKind === "audio" && isSupportedAudioMime(mime)) {
        return setPrototypeOf({ el: v, media_kind: "audio", data: rawData, mime_type: mime, path, uri: "", bytes, sha8 }, null);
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
    const sha8 = own(snap, "sha8");
    const parts = newArr();
    pushNull(parts, `${mk} ${mime}`);
    if (typeof bytes === "number" && bytes >= 0) pushNull(parts, `${bytes}B`);
    if (typeof sha8 === "string" && sha8.length > 0) pushNull(parts, `sha256:${sha8}`);
    return (path.length > 0 ? path + " " : "") + `[${apply(arrJoin, parts, [", "])}]`;
  }

  function emitReturnValue(value) {
    if (explicitOutputCalled || value === undefined) {
      return;
    }
    const imgs = newArr();
    const summaryParts = newArr();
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
          pushNull(summaryParts, formatArg(el));
        }
      }
    } else {
      const snap = snapshotAutoImage(value);
      if (snap !== null) {
        pushNull(imgs, snap);
        pushNull(summaryParts, formatSingleReturnImage(snap));
      }
    }
    if (imgs.length === 0) {
      return emitSingleValue(value);
    }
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
    let summary = isArrVal
      ? apply(arrJoin, summaryParts, ["\n\n"])
      : own(summaryParts, 0);
    if (skippedInvalid > 0) {
      summary += `\n[${skippedInvalid} invalid image(s) skipped during auto-emit]`;
    }
    if (stopped) {
      summary += `\n[auto-image stopped after ${emitted}/${imgs.length}: ${stoppedMsg}]`;
    } else if (omittedByCap > 0) {
      summary += `\n[${omittedByCap} additional image(s) omitted; auto-emit cap is ${MAX_AUTO_IMAGES} per return]`;
    }
    return emitText(summary);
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
