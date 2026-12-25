  const strCharCodeAt = NativeString.prototype.charCodeAt;
  const strFromCharCode = NativeString.fromCharCode;
  const MAX_B64_BYTES = 16 * 1024 * 1024;
  const MAX_B64_CHARS = 22_369_624; // ceil(16 MiB * 4 / 3)
  const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const B64_ENC = setPrototypeOf({}, null);
  const B64_DEC = setPrototypeOf({}, null);
  for (let i = 0; i < 64; i++) {
    const ch = B64_ALPHABET[i];
    B64_ENC[i] = ch;
    B64_DEC[apply(strCharCodeAt, ch, [0])] = i;
  }
  const LATIN1_CHAR = setPrototypeOf({}, null);
  for (let i = 0; i < 256; i++) {
    LATIN1_CHAR[i] = apply(strFromCharCode, NativeString, [i]);
  }

  const B64_CHUNK_CHARS = 4096;

  function btoa(input) {
    if (arguments.length < 1) {
      throw new NativeTypeError("btoa requires 1 argument");
    }
    const s = NativeString(input);
    const len = s.length;
    if (len > MAX_B64_BYTES) {
      throw new NativeRangeError("btoa input exceeds maximum length");
    }
    const chunks = setPrototypeOf([], null);
    let chunkIdx = 0;
    let buf = "";
    let i = 0;
    while (i < len) {
      const a = apply(strCharCodeAt, s, [i++]);
      if (a > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      if (i === len) {
        buf += B64_ENC[a >> 2] + B64_ENC[(a & 3) << 4] + "==";
        break;
      }
      const b = apply(strCharCodeAt, s, [i++]);
      if (b > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      if (i === len) {
        buf +=
          B64_ENC[a >> 2] + B64_ENC[((a & 3) << 4) | (b >> 4)] + B64_ENC[(b & 15) << 2] + "=";
        break;
      }
      const c = apply(strCharCodeAt, s, [i++]);
      if (c > 0xff) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be encoded contains characters outside of the Latin1 range",
        );
      }
      buf +=
        B64_ENC[a >> 2] +
        B64_ENC[((a & 3) << 4) | (b >> 4)] +
        B64_ENC[((b & 15) << 2) | (c >> 6)] +
        B64_ENC[c & 63];
      if (buf.length >= B64_CHUNK_CHARS) {
        chunks[chunkIdx++] = buf;
        buf = "";
      }
    }
    if (chunkIdx === 0) {
      return buf;
    }
    if (buf.length > 0) {
      chunks[chunkIdx++] = buf;
    }
    return apply(arrJoin, chunks, [""]);
  }

  function atob(input) {
    if (arguments.length < 1) {
      throw new NativeTypeError("atob requires 1 argument");
    }
    const raw = NativeString(input);
    const rawLen = raw.length;
    if (rawLen > MAX_AB_BYTES) {
      throw new NativeRangeError("atob input exceeds maximum length");
    }
    const chunks = setPrototypeOf([], null);
    let chunkIdx = 0;
    let buf = "";
    let q0 = 0;
    let q1 = 0;
    let q2 = 0;
    let q3 = 0;
    let qLen = 0;
    let padCount = 0;
    let totalNonWs = 0;
    let outBytes = 0;
    for (let i = 0; i < rawLen; i++) {
      const code = apply(strCharCodeAt, raw, [i]);
      // Strip ASCII whitespace only: \t (0x09), \n (0x0A), \f (0x0C), \r (0x0D), space (0x20).
      if (code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d || code === 0x20) {
        continue;
      }
      totalNonWs++;
      if (totalNonWs > MAX_B64_CHARS) {
        throw new NativeRangeError("atob input exceeds maximum length");
      }
      if (code === 0x3d) {
        padCount++;
        if (padCount > 2) {
          throw new NativeRangeError(
            "InvalidCharacterError: The string to be decoded is not correctly encoded",
          );
        }
        continue;
      }
      if (padCount > 0) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
      const val = B64_DEC[code];
      if (val === undefined) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
      if (qLen === 0) {
        q0 = val;
        qLen = 1;
      } else if (qLen === 1) {
        q1 = val;
        qLen = 2;
      } else if (qLen === 2) {
        q2 = val;
        qLen = 3;
      } else {
        q3 = val;
        outBytes += 3;
        if (outBytes > MAX_B64_BYTES) {
          throw new NativeRangeError("atob output exceeds maximum length");
        }
        buf +=
          LATIN1_CHAR[(q0 << 2) | (q1 >> 4)] +
          LATIN1_CHAR[((q1 & 15) << 4) | (q2 >> 2)] +
          LATIN1_CHAR[((q2 & 3) << 6) | q3];
        qLen = 0;
        if (buf.length >= B64_CHUNK_CHARS) {
          chunks[chunkIdx++] = buf;
          buf = "";
        }
      }
    }
    if (padCount > 0) {
      if (totalNonWs % 4 !== 0 || qLen < 2) {
        throw new NativeRangeError(
          "InvalidCharacterError: The string to be decoded is not correctly encoded",
        );
      }
    } else if (qLen === 1) {
      throw new NativeRangeError(
        "InvalidCharacterError: The string to be decoded is not correctly encoded",
      );
    }
    if (qLen === 2) {
      outBytes += 1;
      if (outBytes > MAX_B64_BYTES) {
        throw new NativeRangeError("atob output exceeds maximum length");
      }
      buf += LATIN1_CHAR[(q0 << 2) | (q1 >> 4)];
    } else if (qLen === 3) {
      outBytes += 2;
      if (outBytes > MAX_B64_BYTES) {
        throw new NativeRangeError("atob output exceeds maximum length");
      }
      buf += LATIN1_CHAR[(q0 << 2) | (q1 >> 4)] + LATIN1_CHAR[((q1 & 15) << 4) | (q2 >> 2)];
    }
    if (chunkIdx === 0) {
      return buf;
    }
    if (buf.length > 0) {
      chunks[chunkIdx++] = buf;
    }
    return apply(arrJoin, chunks, [""]);
  }

  defineLocked(globalThis, "btoa", btoa);
  defineLocked(globalThis, "atob", atob);
  const MAX_BUFFER_BYTES = 64 * 1024 * 1024;
  const NativeUint8Array = globalThis.Uint8Array;
  const NativeArrayBufferIsView = NativeArrayBuffer.isView;
  const HEX_CHARS = "0123456789abcdef";

  function normalizeEncoding(enc) {
    if (enc === undefined || enc === null) return "utf8";
    const s = apply(strToLowerCase, NativeString(enc), []);
    if (s === "utf8" || s === "utf-8") return "utf8";
    if (s === "base64" || s === "base64url") return s;
    if (s === "hex") return "hex";
    if (s === "latin1" || s === "binary") return "latin1";
    if (s === "ascii") return "ascii";
    throw new NativeTypeError(`Unknown Buffer encoding: ${enc}`);
  }

  function utf8EncodeBytes(str) {
    const len = str.length;
    const out = newArr();
    for (let i = 0; i < len; i++) {
      let c = apply(strCharCodeAt, str, [i]);
      if (c < 0x80) {
        pushNull(out, c);
      } else if (c < 0x800) {
        pushNull(out, 0xc0 | (c >> 6));
        pushNull(out, 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff) {
        const next = i + 1 < len ? apply(strCharCodeAt, str, [i + 1]) : 0;
        if (next >= 0xdc00 && next <= 0xdfff) {
          i++;
          const cp = 0x10000 + ((c - 0xd800) << 10) + (next - 0xdc00);
          pushNull(out, 0xf0 | (cp >> 18));
          pushNull(out, 0x80 | ((cp >> 12) & 0x3f));
          pushNull(out, 0x80 | ((cp >> 6) & 0x3f));
          pushNull(out, 0x80 | (cp & 0x3f));
        } else {
          pushNull(out, 0xef);
          pushNull(out, 0xbf);
          pushNull(out, 0xbd);
        }
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        pushNull(out, 0xef);
        pushNull(out, 0xbf);
        pushNull(out, 0xbd);
      } else {
        pushNull(out, 0xe0 | (c >> 12));
        pushNull(out, 0x80 | ((c >> 6) & 0x3f));
        pushNull(out, 0x80 | (c & 0x3f));
      }
      if (out.length > MAX_BUFFER_BYTES) {
        throw new NativeRangeError("Buffer exceeds 64 MiB limit");
      }
    }
    return new NativeUint8Array(out);
  }

  function utf8DecodeBytes(u8) {
    const len = u8.length;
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
    // base64 / base64url
    let norm = str;
    if (enc === "base64url") {
      norm = "";
      for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        norm += ch === "-" ? "+" : ch === "_" ? "/" : ch;
      }
      while (norm.length % 4 !== 0) norm += "=";
    }
    const bin = atob(norm);
    const out = new NativeUint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = apply(strCharCodeAt, bin, [i]);
    }
    return out;
  }

  function bytesToString(u8, encoding) {
    const enc = normalizeEncoding(encoding);
    if (enc === "utf8") return utf8DecodeBytes(u8);
    if (enc === "hex") {
      const chunks = newArr();
      let s = "";
      for (let i = 0; i < u8.length; i++) {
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
      for (let i = 0; i < u8.length; i++) {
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
    // base64 / base64url
    const chunks = newArr();
    let bin = "";
    for (let i = 0; i < u8.length; i++) {
      bin += LATIN1_CHAR[u8[i]];
      if (bin.length >= B64_CHUNK_CHARS) {
        pushNull(chunks, bin);
        bin = "";
      }
    }
    const joined = chunks.length === 0 ? bin : (bin.length > 0 && pushNull(chunks, bin), apply(arrJoin, chunks, [""]));
    const b64 = btoa(joined);
    if (enc === "base64") return b64;
    let url = "";
    for (let i = 0; i < b64.length; i++) {
      const ch = b64[i];
      if (ch === "=") break;
      url += ch === "+" ? "-" : ch === "/" ? "_" : ch;
    }
    return url;
  }

  const BUFFER_TAG = Symbol("reach.Buffer");
  function wrapBuffer(u8) {
    defineProperty(u8, BUFFER_TAG, { value: true, writable: false, enumerable: false, configurable: false });
    defineProperty(u8, "toString", {
      value: function toString(encoding) {
        return bytesToString(this, encoding);
      },
      writable: false,
      enumerable: false,
      configurable: false,
    });
    return u8;
  }

  const BufferShim = freeze(
    setPrototypeOf(
      {
        from(input, encodingOrOffset, length) {
          if (typeof input === "string") {
            return wrapBuffer(bytesFromString(input, encodingOrOffset));
          }
          if (input instanceof NativeArrayBuffer) {
            const off = typeof encodingOrOffset === "number" ? encodingOrOffset : 0;
            const len = typeof length === "number" ? length : input.byteLength - off;
            if (len < 0 || len > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
            return wrapBuffer(new NativeUint8Array(input, off, len));
          }
          if (NativeArrayBufferIsView(input)) {
            if (input.byteLength > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
            const view = new NativeUint8Array(input.buffer, input.byteOffset, input.byteLength);
            const copy = new NativeUint8Array(view.length);
            for (let i = 0; i < view.length; i++) copy[i] = view[i];
            return wrapBuffer(copy);
          }
          if (isArray(input)) {
            if (input.length > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
            const out = new NativeUint8Array(input.length);
            for (let i = 0; i < input.length; i++) out[i] = NativeNumber(input[i]) & 0xff;
            return wrapBuffer(out);
          }
          throw new NativeTypeError("Buffer.from expects a string, Array, ArrayBuffer, or TypedArray");
        },
        isBuffer(obj) {
          return obj !== null && typeof obj === "object" && own(obj, BUFFER_TAG) === true;
        },
        byteLength(input, encoding) {
          if (typeof input === "string") return bytesFromString(input, encoding).byteLength;
          if (NativeArrayBufferIsView(input) || input instanceof NativeArrayBuffer) return input.byteLength;
          throw new NativeTypeError("Buffer.byteLength expects a string or ArrayBufferView");
        },
        concat(list, totalLength) {
          if (!isArray(list)) throw new NativeTypeError("Buffer.concat expects an array of buffers");
          let total = 0;
          for (let i = 0; i < list.length; i++) {
            const item = list[i];
            if (!NativeArrayBufferIsView(item)) throw new NativeTypeError("Buffer.concat elements must be Uint8Array/Buffer");
            total += item.byteLength;
            if (total > MAX_BUFFER_BYTES) throw new NativeRangeError("Buffer exceeds 64 MiB limit");
          }
          const finalLen =
            typeof totalLength === "number"
              ? totalLength < MAX_BUFFER_BYTES
                ? totalLength
                : MAX_BUFFER_BYTES
              : total;
          if (finalLen < 0) throw new NativeRangeError("Invalid totalLength");
          const out = new NativeUint8Array(finalLen);
          let pos = 0;
          for (let i = 0; i < list.length && pos < finalLen; i++) {
            const src = new NativeUint8Array(list[i].buffer, list[i].byteOffset, list[i].byteLength);
            const rem = finalLen - pos;
            const take = src.length < rem ? src.length : rem;
            for (let j = 0; j < take; j++) out[pos + j] = src[j];
            pos += take;
          }
          return wrapBuffer(out);
        },
      },
      null,
    ),
  );
  defineLocked(globalThis, "Buffer", BufferShim);

  objectAssign(globalThis, { as_settled, stream_settled });
  return { installInputs, wrapTools, emitReturnValue };
})();
