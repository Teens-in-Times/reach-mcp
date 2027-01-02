  const MAX_BUFFER_BYTES = 64 * 1024 * 1024;
  const NativeUint8Array = globalThis.Uint8Array;
  const NativeArrayBufferIsView = NativeArrayBuffer.isView;
  const typedArrayTagGetter = getNativeGetter(typedArrayProto, Symbol.toStringTag);
  const NativeWeakSet = globalThis.WeakSet;
  const weakSetAdd = NativeWeakSet.prototype.add;
  const weakSetHas = NativeWeakSet.prototype.has;
  const objectCreate = Object.create;
  // BUG-09: Capture native base64 codecs at IIFE init time so runtime global overrides cannot hijack Buffer.
  const nativeAtob = globalThis.atob;
  const nativeBtoa = globalThis.btoa;
  const HEX_CHARS = "0123456789abcdef";

  function u8Len(u8) {
    return apply(typedArrayByteLengthGetter, u8, []);
  }

  // BUG-11: Exact WHATWG Windows-1252 mapping table for 0x80..=0x9F (all 256 bytes match WHATWG TextDecoder).
  const CP1252_80_9F_CHARS = freeze(
    setPrototypeOf(
      [
        "\u20ac", "\u0081", "\u201a", "\u0192", "\u201e", "\u2026", "\u2020", "\u2021",
        "\u02c6", "\u2030", "\u0160", "\u2039", "\u0152", "\u008d", "\u017d", "\u008f",
        "\u0090", "\u2018", "\u2019", "\u201c", "\u201d", "\u2022", "\u2013", "\u2014",
        "\u02dc", "\u2122", "\u0161", "\u203a", "\u0153", "\u009d", "\u017e", "\u0178",
      ],
      null,
    ),
  );

  function normalizeEncoding(enc) {
    if (enc === undefined || enc === null) return "utf8";
    const s = apply(strToLowerCase, NativeString(enc), []);
    if (s === "utf8" || s === "utf-8") return "utf8";
    if (s === "base64" || s === "base64url") return s;
    if (s === "hex") return "hex";
    if (s === "latin1" || s === "binary") return "latin1";
    if (s === "ascii") return "ascii";
    throw new NativeTypeError(`Unknown Buffer encoding: ${s}`);
  }

  function utf8EncodeBytes(str) {
    const len = str.length;
    let byteLen = 0;
    for (let i = 0; i < len; i++) {
      const c = apply(strCharCodeAt, str, [i]);
      if (c < 0x80) {
        byteLen += 1;
      } else if (c < 0x800) {
        byteLen += 2;
      } else if (c >= 0xd800 && c <= 0xdbff) {
        const next = i + 1 < len ? apply(strCharCodeAt, str, [i + 1]) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          i++;
          byteLen += 4;
        } else {
          byteLen += 3;
        }
      } else {
        byteLen += 3;
      }
      if (byteLen > MAX_BUFFER_BYTES) {
        throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      }
    }
    const out = new NativeUint8Array(byteLen);
    let pos = 0;
    for (let i = 0; i < len; i++) {
      const c = apply(strCharCodeAt, str, [i]);
      if (c < 0x80) {
        out[pos++] = c;
      } else if (c < 0x800) {
        out[pos++] = 0xc0 | (c >> 6);
        out[pos++] = 0x80 | (c & 0x3f);
      } else if (c >= 0xd800 && c <= 0xdbff) {
        const next = i + 1 < len ? apply(strCharCodeAt, str, [i + 1]) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          i++;
          const cp = 0x10000 + ((c - 0xd800) << 10) + (next - 0xdc00);
          out[pos++] = 0xf0 | (cp >> 18);
          out[pos++] = 0x80 | ((cp >> 12) & 0x3f);
          out[pos++] = 0x80 | ((cp >> 6) & 0x3f);
          out[pos++] = 0x80 | (cp & 0x3f);
        } else {
          out[pos++] = 0xef;
          out[pos++] = 0xbf;
          out[pos++] = 0xbd;
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        out[pos++] = 0xef;
        out[pos++] = 0xbf;
        out[pos++] = 0xbd;
      } else {
        out[pos++] = 0xe0 | (c >> 12);
        out[pos++] = 0x80 | ((c >> 6) & 0x3f);
        out[pos++] = 0x80 | (c & 0x3f);
      }
    }
    return out;
  }

  function utf8DecodeBytes(u8) {
    const len = u8Len(u8);
    const chunks = newArr();
    let s = "";
    let i = 0;
    while (i < len) {
      const b0 = u8[i++];
      if (b0 < 0x80) {
        s += LATIN1_CHAR[b0];
      } else if ((b0 & 0xe0) === 0xc0 && i < len) {
        const b1 = u8[i];
        if ((b1 & 0xc0) === 0x80) {
          i++;
          const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
          s += cp >= 0x80 ? apply(strFromCharCode, NativeString, [cp]) : "\ufffd";
        } else {
          s += "\ufffd";
        }
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
        const b1 = u8[i];
        const b2 = u8[i + 1];
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
          i += 2;
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          s +=
            cp >= 0x800 && (cp < 0xd800 || cp > 0xdfff)
              ? apply(strFromCharCode, NativeString, [cp])
              : "\ufffd";
        } else {
          s += "\ufffd";
        }
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < len) {
        const b1 = u8[i];
        const b2 = u8[i + 1];
        const b3 = u8[i + 2];
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
          i += 3;
          const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
          if (cp >= 0x10000 && cp <= 0x10ffff) {
            const adj = cp - 0x10000;
            s += apply(strFromCharCode, NativeString, [0xd800 | (adj >> 10), 0xdc00 | (adj & 0x3ff)]);
          } else {
            s += "\ufffd";
          }
        } else {
          s += "\ufffd";
        }
      } else {
        s += "\ufffd";
      }
      if (s.length >= B64_CHUNK_CHARS) {
        pushNull(chunks, s);
        s = "";
      }
    }
    if (chunks.length === 0) return s;
    if (s.length > 0) pushNull(chunks, s);
    return apply(arrJoin, chunks, [""]);
  }

  function windows1252DecodeBytes(u8) {
    const len = u8Len(u8);
    const chunks = newArr();
    let s = "";
    for (let i = 0; i < len; i++) {
      const b = u8[i];
      s += b >= 0x80 && b <= 0x9f ? CP1252_80_9F_CHARS[b - 0x80] : LATIN1_CHAR[b];
      if (s.length >= B64_CHUNK_CHARS) {
        pushNull(chunks, s);
        s = "";
      }
    }
    if (chunks.length === 0) return s;
    if (s.length > 0) pushNull(chunks, s);
    return apply(arrJoin, chunks, [""]);
  }

  function hexVal(code) {
    if (code >= 48 && code <= 57) return code - 48;
    if (code >= 65 && code <= 70) return code - 55;
    if (code >= 97 && code <= 102) return code - 87;
    return -1;
  }

  function bytesFromString(str, encoding) {
    const enc = normalizeEncoding(encoding);
    if (enc === "utf8") return utf8EncodeBytes(str);
    if (enc === "latin1" || enc === "ascii") {
      if (str.length > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      const out = new NativeUint8Array(str.length);
      for (let i = 0; i < str.length; i++) {
        out[i] = apply(strCharCodeAt, str, [i]) & (enc === "ascii" ? 0x7f : 0xff);
      }
      return out;
    }
    if (enc === "hex") {
      const pairs = mathFloor(str.length / 2);
      if (pairs > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      const out = new NativeUint8Array(pairs);
      let n = 0;
      for (let i = 0; i + 1 < str.length; i += 2) {
        const hi = hexVal(apply(strCharCodeAt, str, [i]));
        const lo = hexVal(apply(strCharCodeAt, str, [i + 1]));
        if (hi < 0 || lo < 0) break;
        out[n++] = (hi << 4) | lo;
      }
      if (n === pairs) return out;
      const trimmed = new NativeUint8Array(n);
      for (let i = 0; i < n; i++) trimmed[i] = out[i];
      return trimmed;
    }
    let norm = str;
    if (enc === "base64url") {
      norm = "";
      for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        norm += ch === "-" ? "+" : ch === "_" ? "/" : ch;
      }
      while (norm.length % 4 !== 0) norm += "=";
    }
    const bin = apply(nativeAtob, null, [norm]);
    const out = new NativeUint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = apply(strCharCodeAt, bin, [i]);
    }
    return out;
  }

  function bytesToString(u8, encoding) {
    const enc = normalizeEncoding(encoding);
    if (enc === "utf8") return utf8DecodeBytes(u8);
    const len = u8Len(u8);
    if (enc === "hex") {
      const chunks = newArr();
      let s = "";
      for (let i = 0; i < len; i++) {
        const b = u8[i];
        s += HEX_CHARS[b >> 4] + HEX_CHARS[b & 0x0f];
        if (s.length >= B64_CHUNK_CHARS) {
          pushNull(chunks, s);
          s = "";
        }
      }
      if (chunks.length === 0) return s;
      if (s.length > 0) pushNull(chunks, s);
      return apply(arrJoin, chunks, [""]);
    }
    if (enc === "latin1" || enc === "ascii") {
      const chunks = newArr();
      let s = "";
      for (let i = 0; i < len; i++) {
        s += LATIN1_CHAR[u8[i] & (enc === "ascii" ? 0x7f : 0xff)];
        if (s.length >= B64_CHUNK_CHARS) {
          pushNull(chunks, s);
          s = "";
        }
      }
      if (chunks.length === 0) return s;
      if (s.length > 0) pushNull(chunks, s);
      return apply(arrJoin, chunks, [""]);
    }
    const chunks = newArr();
    let bin = "";
    for (let i = 0; i < len; i++) {
      bin += LATIN1_CHAR[u8[i]];
      if (bin.length >= B64_CHUNK_CHARS) {
        pushNull(chunks, bin);
        bin = "";
      }
    }
    const joined = chunks.length === 0 ? bin : (bin.length > 0 && pushNull(chunks, bin), apply(arrJoin, chunks, [""]));
    const b64 = apply(nativeBtoa, null, [joined]);
    if (enc === "base64") return b64;
    let url = "";
    for (let i = 0; i < b64.length; i++) {
      const ch = b64[i];
      if (ch === "=") break;
      url += ch === "+" ? "-" : ch === "/" ? "_" : ch;
    }
    return url;
  }

  function readViewInfo(view) {
    if (isNativeDataView(view)) {
      return {
        buffer: apply(dataViewBufferGetter, view, []),
        byteOffset: apply(dataViewByteOffsetGetter, view, []),
        byteLength: apply(dataViewByteLengthGetter, view, []),
      };
    }
    return {
      buffer: apply(typedArrayBufferGetter, view, []),
      byteOffset: apply(typedArrayByteOffsetGetter, view, []),
      byteLength: apply(typedArrayByteLengthGetter, view, []),
    };
  }

  // BUG-10: Frozen BufferProto inheriting from NativeUint8Array.prototype + NativeWeakSet brand check.
  const BUFFER_INSTANCES = new NativeWeakSet();

  function isRealBuffer(obj) {
    return obj !== null && typeof obj === "object" && apply(weakSetHas, BUFFER_INSTANCES, [obj]);
  }

  function isRealUint8Array(obj) {
    return (
      obj !== null &&
      typeof obj === "object" &&
      typedArrayTagGetter !== undefined &&
      apply(typedArrayTagGetter, obj, []) === "Uint8Array"
    );
  }

  function assertRealBuffer(self, method) {
    if (!isRealBuffer(self)) {
      throw new NativeTypeError(`Buffer.prototype.${method} called on incompatible receiver`);
    }
    return {
      buffer: apply(typedArrayBufferGetter, self, []),
      byteOffset: apply(typedArrayByteOffsetGetter, self, []),
      byteLength: apply(typedArrayByteLengthGetter, self, []),
    };
  }

  function clampRelativeOffset(idx, len, defaultVal) {
    if (idx === undefined) return defaultVal;
    const n = NativeNumber(idx);
    if (n !== n || n === 0) return 0;
    if (n === Infinity) return len;
    if (n === -Infinity) return 0;
    const trunc = n < 0 ? -mathFloor(-n) : mathFloor(n);
    const rel = trunc < 0 ? len + trunc : trunc;
    return rel < 0 ? 0 : rel > len ? len : rel;
  }

  function clampToStringOffset(idx, len, defaultVal) {
    if (idx === undefined) return defaultVal;
    const n = NativeNumber(idx);
    if (n !== n || n <= 0) return 0;
    if (n >= len) return len;
    return mathFloor(n);
  }

  const BufferProto = objectCreate(NativeUint8Array.prototype);

  function wrapBuffer(u8) {
    setPrototypeOf(u8, BufferProto);
    apply(weakSetAdd, BUFFER_INSTANCES, [u8]);
    return u8;
  }

  function bufferSubView(self, method, start, end) {
    const info = assertRealBuffer(self, method);
    const s = clampRelativeOffset(start, info.byteLength, 0);
    const e = clampRelativeOffset(end, info.byteLength, info.byteLength);
    const viewLen = e > s ? e - s : 0;
    return wrapBuffer(new NativeUint8Array(info.buffer, info.byteOffset + s, viewLen));
  }

  defineProperty(BufferProto, "toString", {
    value: function toString(encoding, start, end) {
      const info = assertRealBuffer(this, "toString");
      const s = clampToStringOffset(start, info.byteLength, 0);
      const e = clampToStringOffset(end, info.byteLength, info.byteLength);
      if (e <= s) return "";
      const view = new NativeUint8Array(info.buffer, info.byteOffset + s, e - s);
      return bytesToString(view, encoding);
    },
    writable: false,
    enumerable: false,
    configurable: false,
  });
  defineProperty(BufferProto, "subarray", {
    value: function subarray(start, end) {
      return bufferSubView(this, "subarray", start, end);
    },
    writable: false,
    enumerable: false,
    configurable: false,
  });
  defineProperty(BufferProto, "slice", {
    value: function slice(start, end) {
      return bufferSubView(this, "slice", start, end);
    },
    writable: false,
    enumerable: false,
    configurable: false,
  });
  defineProperty(BufferProto, "equals", {
    value: function equals(other) {
      const info = assertRealBuffer(this, "equals");
      if (!isRealUint8Array(other)) {
        throw new NativeTypeError(
          'The "otherBuffer" argument must be an instance of Buffer or Uint8Array',
        );
      }
      const otherLen = apply(typedArrayByteLengthGetter, other, []);
      if (info.byteLength !== otherLen) return false;
      if (info.byteLength === 0 || this === other) return true;
      const otherBuf = apply(typedArrayBufferGetter, other, []);
      const otherOff = apply(typedArrayByteOffsetGetter, other, []);
      const a = new NativeUint8Array(info.buffer, info.byteOffset, info.byteLength);
      const b = new NativeUint8Array(otherBuf, otherOff, otherLen);
      for (let i = 0; i < info.byteLength; i++) {
        if (a[i] !== b[i]) return false;
      }
      return true;
    },
    writable: false,
    enumerable: false,
    configurable: false,
  });

  const BufferShim = setPrototypeOf(
    {
      prototype: BufferProto,
      from(input, encodingOrOffset, length) {
        if (typeof input === "string") {
          return wrapBuffer(bytesFromString(input, encodingOrOffset));
        }
        if (isNativeArrayBuffer(input)) {
          const abLen = apply(arrayBufferByteLengthGetter, input, []);
          const off = typeof encodingOrOffset === "number" ? encodingOrOffset : 0;
          const len = typeof length === "number" ? length : abLen - off;
          if (len < 0 || len > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
          return wrapBuffer(new NativeUint8Array(input, off, len));
        }
        if (NativeArrayBufferIsView(input)) {
          const info = readViewInfo(input);
          if (info.byteLength > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
          const view = new NativeUint8Array(info.buffer, info.byteOffset, info.byteLength);
          const copy = new NativeUint8Array(info.byteLength);
          for (let i = 0; i < info.byteLength; i++) copy[i] = view[i];
          return wrapBuffer(copy);
        }
        if (isArray(input)) {
          const arrLen = input.length;
          if (arrLen > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
          const out = new NativeUint8Array(arrLen);
          for (let i = 0; i < arrLen; i++) out[i] = NativeNumber(own(input, i)) & 0xff;
          return wrapBuffer(out);
        }
        throw new NativeTypeError("Buffer.from expects a string, Array, ArrayBuffer, or TypedArray");
      },
      alloc(size, fill, encoding) {
        if (typeof size !== "number") {
          throw new NativeTypeError("Buffer.alloc size must be a number");
        }
        if (!numberIsFinite(size) || !numberIsInteger(size) || size < 0 || size > MAX_BUFFER_BYTES) {
          throw new NativeRangeError("Buffer.alloc size must be an integer between 0 and 64 MiB");
        }
        const out = new NativeUint8Array(size);
        if (fill !== undefined && size > 0) {
          if (typeof fill === "number") {
            const b = fill & 0xff;
            for (let i = 0; i < size; i++) out[i] = b;
          } else if (typeof fill === "string") {
            const pat = bytesFromString(fill, encoding);
            const patLen = u8Len(pat);
            if (patLen > 0) {
              for (let i = 0; i < size; i++) out[i] = pat[i % patLen];
            }
          } else if (NativeArrayBufferIsView(fill)) {
            const info = readViewInfo(fill);
            const pat = new NativeUint8Array(info.buffer, info.byteOffset, info.byteLength);
            if (info.byteLength > 0) {
              for (let i = 0; i < size; i++) out[i] = pat[i % info.byteLength];
            }
          }
        }
        return wrapBuffer(out);
      },
      allocUnsafe(size) {
        if (typeof size !== "number") {
          throw new NativeTypeError("Buffer.allocUnsafe size must be a number");
        }
        if (!numberIsFinite(size) || !numberIsInteger(size) || size < 0 || size > MAX_BUFFER_BYTES) {
          throw new NativeRangeError("Buffer.allocUnsafe size must be an integer between 0 and 64 MiB");
        }
        // Always zero-initialized in the sandbox to prevent cross-allocation memory disclosure.
        return wrapBuffer(new NativeUint8Array(size));
      },
      isBuffer(obj) {
        return isRealBuffer(obj);
      },
      byteLength(input, encoding) {
        if (typeof input === "string") return u8Len(bytesFromString(input, encoding));
        if (NativeArrayBufferIsView(input)) return readViewInfo(input).byteLength;
        if (isNativeArrayBuffer(input)) return apply(arrayBufferByteLengthGetter, input, []);
        throw new NativeTypeError("Buffer.byteLength expects a string or ArrayBufferView");
      },
      concat(list, totalLength) {
        if (!isArray(list)) throw new NativeTypeError("Buffer.concat expects an array of buffers");
        const infos = newArr();
        let total = 0;
        const listLen = list.length;
        for (let i = 0; i < listLen; i++) {
          const item = own(list, i);
          if (!NativeArrayBufferIsView(item)) throw new NativeTypeError("Buffer.concat elements must be Uint8Array/Buffer");
          const info = readViewInfo(item);
          pushNull(infos, info);
          total += info.byteLength;
          if (total > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
        }
        let finalLen = total;
        if (totalLength !== undefined) {
          if (typeof totalLength !== "number" || !numberIsFinite(totalLength) || !numberIsInteger(totalLength) || totalLength < 0 || totalLength > MAX_BUFFER_BYTES) {
            throw new NativeRangeError("Invalid totalLength");
          }
          finalLen = totalLength;
        }
        const out = new NativeUint8Array(finalLen);
        let pos = 0;
        for (let i = 0; i < infos.length && pos < finalLen; i++) {
          const info = own(infos, i);
          const src = new NativeUint8Array(info.buffer, info.byteOffset, info.byteLength);
          const rem = finalLen - pos;
          const take = info.byteLength < rem ? info.byteLength : rem;
          for (let j = 0; j < take; j++) out[pos + j] = src[j];
          pos += take;
        }
        return wrapBuffer(out);
      },
    },
    null,
  );
  defineProperty(BufferProto, "constructor", {
    value: BufferShim,
    writable: false,
    enumerable: false,
    configurable: false,
  });
  freeze(BufferProto);
  freeze(BufferShim);
  defineLocked(globalThis, "Buffer", BufferShim);

  function TextEncoder() {
    if (!new.target) {
      throw new NativeTypeError("Constructor TextEncoder requires 'new'");
    }
  }
  defineLocked(TextEncoder.prototype, "encoding", "utf-8");
  defineLocked(TextEncoder.prototype, "encode", function encode(input) {
    return utf8EncodeBytes(input === undefined ? "" : NativeString(input));
  });
  freeze(TextEncoder.prototype);
  freeze(TextEncoder);
  defineLocked(globalThis, "TextEncoder", TextEncoder);

  function normalizeTextDecoderLabel(label) {
    if (label === undefined) return "utf-8";
    const s = apply(strToLowerCase, apply(strTrim, NativeString(label), []), []);
    if (s === "utf-8" || s === "utf8" || s === "unicode-1-1-utf-8") return "utf-8";
    if (
      s === "ansi_x3.4-1968" ||
      s === "ascii" ||
      s === "cp1252" ||
      s === "cp819" ||
      s === "csisolatin1" ||
      s === "ibm819" ||
      s === "iso-8859-1" ||
      s === "iso-ir-100" ||
      s === "iso8859-1" ||
      s === "iso88591" ||
      s === "iso_8859-1" ||
      s === "iso_8859-1:1987" ||
      s === "l1" ||
      s === "latin1" ||
      s === "us-ascii" ||
      s === "windows-1252" ||
      s === "x-cp1252"
    ) {
      return "windows-1252";
    }
    throw new NativeRangeError(`Unsupported TextDecoder encoding: ${s}`);
  }
  const TEXT_DECODER_ENC = new NativeWeakMap();
  function TextDecoder(label) {
    if (!new.target) {
      throw new NativeTypeError("Constructor TextDecoder requires 'new'");
    }
    const enc = normalizeTextDecoderLabel(label);
    apply(weakMapSet, TEXT_DECODER_ENC, [this, enc]);
    defineLocked(this, "encoding", enc);
  }
  defineLocked(TextDecoder.prototype, "decode", function decode(input) {
    const enc = apply(weakMapGet, TEXT_DECODER_ENC, [this]);
    if (typeof enc !== "string") {
      throw new NativeTypeError("Illegal TextDecoder invocation");
    }
    if (input === undefined) return "";
    let u8;
    if (isNativeArrayBuffer(input)) {
      const abLen = apply(arrayBufferByteLengthGetter, input, []);
      if (abLen > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      u8 = new NativeUint8Array(input);
    } else if (NativeArrayBufferIsView(input)) {
      const info = readViewInfo(input);
      if (info.byteLength > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      u8 = new NativeUint8Array(info.buffer, info.byteOffset, info.byteLength);
    } else {
      throw new NativeTypeError("TextDecoder.decode expects an ArrayBuffer or ArrayBufferView");
    }
    if (enc === "utf-8") return utf8DecodeBytes(u8);
    return windows1252DecodeBytes(u8);
  });
  freeze(TextDecoder.prototype);
  freeze(TextDecoder);
  defineLocked(globalThis, "TextDecoder", TextDecoder);

  // Continued in 06_stdlib.js
