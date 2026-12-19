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
  objectAssign(globalThis, { as_settled, stream_settled });
  return { installInputs, wrapTools, emitReturnValue };
})();
