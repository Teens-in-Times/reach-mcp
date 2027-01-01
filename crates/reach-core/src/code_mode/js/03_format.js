  function own(obj, key) {
    return obj && typeof obj === "object" && apply(hasOwn, obj, [key]) ? obj[key] : undefined;
  }

  function newArr() {
    return setPrototypeOf([], null);
  }

  function pushNull(arr, val) {
    arr[arr.length] = val;
  }

  function splitLiteral(str, sep) {
    const out = newArr();
    const sepLen = sep.length;
    if (sepLen === 0) {
      for (let i = 0; i < str.length; i++) pushNull(out, str[i]);
      return out;
    }
    let start = 0;
    while (true) {
      const idx = apply(strIndexOf, str, [sep, start]);
      if (idx < 0) {
        pushNull(out, apply(strSlice, str, [start]));
        return out;
      }
      pushNull(out, apply(strSlice, str, [start, idx]));
      start = idx + sepLen;
    }
  }

  function decodeBase64Utf8(b64) {
    if (!b64) return "";
    let bin;
    try {
      bin = atob(b64);
    } catch (e) {
      if (
        e &&
        e.name === "RangeError" &&
        typeof e.message === "string" &&
        apply(strIncludes, e.message, ["exceeds maximum length"])
      ) {
        return "[stream too large to decode]";
      }
      return b64;
    }
    const len = bin.length;
    const chunks = newArr();
    let buf = "";
    let i = 0;
    while (i < len) {
      const b0 = apply(strCharCodeAt, bin, [i++]);
      if (b0 < 0x80) {
        buf += apply(strFromCharCode, NativeString, [b0]);
      } else if ((b0 & 0xe0) === 0xc0 && i < len) {
        const b1 = apply(strCharCodeAt, bin, [i]);
        if ((b1 & 0xc0) === 0x80) {
          i++;
          const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
          buf += cp >= 0x80 ? apply(strFromCharCode, NativeString, [cp]) : "\uFFFD";
        } else {
          buf += "\uFFFD";
        }
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
        const b1 = apply(strCharCodeAt, bin, [i]);
        const b2 = apply(strCharCodeAt, bin, [i + 1]);
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
          i += 2;
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          buf += cp >= 0x800 && (cp < 0xd800 || cp > 0xdfff)
            ? apply(strFromCharCode, NativeString, [cp])
            : "\uFFFD";
        } else {
          buf += "\uFFFD";
        }
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < len) {
        const b1 = apply(strCharCodeAt, bin, [i]);
        const b2 = apply(strCharCodeAt, bin, [i + 1]);
        const b3 = apply(strCharCodeAt, bin, [i + 2]);
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
          i += 3;
          const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
          if (cp >= 0x10000 && cp <= 0x10ffff) {
            const u = cp - 0x10000;
            buf += apply(strFromCharCode, NativeString, [0xd800 | (u >> 10), 0xdc00 | (u & 0x3ff)]);
          } else {
            buf += "\uFFFD";
          }
        } else {
          buf += "\uFFFD";
        }
      } else {
        buf += "\uFFFD";
      }
      if (buf.length >= 4096) {
        pushNull(chunks, buf);
        buf = "";
      }
    }
    if (chunks.length === 0) return buf;
    if (buf.length > 0) pushNull(chunks, buf);
    return apply(arrJoin, chunks, [""]);
  }

  function formatSpillHint(r, label) {
    const spillKey = own(r, "spill_key");
    const tag = label || "spill";
    return typeof spillKey === "string" && spillKey.length > 0
      ? `[${tag}: load(${jsonStringify(spillKey)})]`
      : undefined;
  }


  function formatShellResult(r) {
      const flags = newArr();
      const exitCode = own(r, "exit_code");
      if (exitCode !== undefined && exitCode !== null) pushNull(flags, `exit ${exitCode}`);
      if (own(r, "truncated") === true) pushNull(flags, "truncated");
      let out = `[shell ${apply(arrJoin, flags, [" "])}]`;
      const stdout = own(r, "stdout");
      if (typeof stdout === "string" && stdout.length > 0) out += `\n${stdout}`;
      const stderr = own(r, "stderr");
      if (typeof stderr === "string" && stderr.length > 0) out += `\n[stderr]\n${stderr}`;
      const errCtx = own(r, "error_context");
      if (isArray(errCtx) && errCtx.length > 0) {
        for (let i = 0; i < errCtx.length; i++) {
          const ctx = own(errCtx, i);
          if (ctx && typeof ctx === "object") {
            const cPath = own(ctx, "path") || "";
            const cLine = own(ctx, "line") || "";
            const cSha = own(ctx, "sha256");
            out += `\n[context ${cPath}:${cLine}${cSha ? ` (${cSha})` : ""}]`;
            const cSnip = own(ctx, "snippet");
            if (typeof cSnip === "string" && cSnip.length > 0) out += `\n${cSnip}`;
          }
        }
      }
      const hint = own(r, "hint");
      if (typeof hint === "string" && hint.length > 0) out += `\n[hint] ${hint}`;
      const err = own(r, "error");
      const errMsg = own(err, "message");
      if (typeof errMsg === "string" && errMsg.length > 0) out += `\n[error] ${errMsg}`;
      const spillHint = formatSpillHint(r, "shell spill");
      if (spillHint) {
        const spillKey = own(r, "spill_key");
        const compactTag =
          typeof spillKey === "string" && spillKey.length > 0
            ? `[compacted; full output: load(${jsonStringify(spillKey)})]`
            : "";
        const alreadyMentioned =
          compactTag.length > 0 &&
          ((typeof stdout === "string" && apply(strIncludes, stdout, [compactTag])) ||
            (typeof stderr === "string" && apply(strIncludes, stderr, [compactTag])));
        if (!alreadyMentioned) {
          out += `\n${spillHint}`;
        }
      }
      return out;
  }

  function formatReadResult(r) {
      const rPath = own(r, "path") || "";
      const rSha = own(r, "sha256");
      const rText = own(r, "text");
      if (typeof rText === "string") {
        const meta = newArr();
        if (rSha) pushNull(meta, rSha);
        const isEof = own(r, "eof") === true;
        if (isEof) {
          pushNull(meta, "eof");
          const totalLines = own(r, "total_lines");
          if (typeof totalLines === "number") pushNull(meta, `total_lines=${totalLines}`);
        }
        const nextOff = own(r, "next_offset");
        if (typeof nextOff === "number") pushNull(meta, `next_offset=${nextOff}`);
        if (own(r, "long_lines_truncated") === true) pushNull(meta, "long_lines_truncated");
        if (own(r, "encoding") === "utf8_bom") pushNull(meta, "utf8_bom");
        const le = own(r, "line_endings");
        if (typeof le === "string" && le.length > 0 && le !== "lf") pushNull(meta, le);
        if (own(r, "truncated") === true) pushNull(meta, "truncated");
        const hdr = `${rPath}${meta.length > 0 ? ` (${apply(arrJoin, meta, [", "])})` : ""}`;
        const nextSyms = own(r, "next_symbols");
        let body = isEof && rText.length === 0 ? hdr : `${hdr}\n${rText}`;
        if (isArray(nextSyms) && nextSyms.length > 0) {
          const symsClean = newArr();
          for (let i = 0; i < nextSyms.length; i++) {
            const s = own(nextSyms, i);
            if (typeof s === "string" && s.length > 0) pushNull(symsClean, s);
          }
          if (symsClean.length > 0) {
            markNextSymbolsRendered(r);
            body += `\n[next symbols: ${apply(arrJoin, symsClean, [", "])}]`;
          }
        }
        return body;
      }
      const rDiff = own(r, "diff");
      if (typeof rDiff === "string") {
        return `${rPath} [diff${rSha ? ` ${rSha}` : ""}]\n${rDiff}`;
      }
      if (own(r, "unchanged") === true) {
        return `${rPath} [unchanged${rSha ? ` ${rSha}` : ""}; pass since_sha256 to diff against an earlier version]`;
      }
      if (own(r, "metadata_only") === true) {
        const meta = newArr();
        if (rSha) pushNull(meta, rSha);
        const bytes = own(r, "bytes");
        if (typeof bytes === "number") pushNull(meta, `${bytes}B`);
        const totalLines = own(r, "total_lines");
        if (typeof totalLines === "number") pushNull(meta, `${totalLines}L`);
        const enc = own(r, "encoding");
        if (enc) pushNull(meta, enc);
        const le = own(r, "line_endings");
        if (le) pushNull(meta, le);
        return `${rPath} [metadata${meta.length > 0 ? ` ${apply(arrJoin, meta, [" "])}` : ""}]`;
      }
      const mimeType = own(r, "mime_type");
      if (typeof mimeType === "string") {
        const kind = own(r, "kind");
        const shaShort = typeof rSha === "string" && rSha.length > 0 ? apply(strSlice, rSha, [0, 8]) : "";
        const shaPref = own(r, "sha256_prefix");
        const shaTag = shaShort || (typeof shaPref === "string" && shaPref.length > 0 ? apply(strSlice, shaPref, [0, 8]) : "");
        const bytes = own(r, "bytes");
        const totalBytes = own(r, "total_bytes");
        if (kind === "audio" && typeof own(r, "data") === "string") {
          const meta = newArr();
          pushNull(meta, mimeType);
          if (typeof bytes === "number") pushNull(meta, `${bytes}B`);
          if (shaTag) pushNull(meta, `sha256:${shaTag}`);
          return `${rPath} [audio ${apply(arrJoin, meta, [", "])}]`;
        }
        if (kind === "blob" && typeof own(r, "data") === "string") {
          const meta = newArr();
          pushNull(meta, mimeType);
          if (typeof bytes === "number") pushNull(meta, `${bytes}B`);
          if (shaTag) pushNull(meta, `sha256:${shaTag}`);
          return `${rPath} [blob ${apply(arrJoin, meta, [", "])}]`;
        }
        if (typeof own(r, "data_base64") === "string") {
          const meta = newArr();
          pushNull(meta, mimeType);
          const off = own(r, "byte_offset");
          if (typeof off === "number" && typeof bytes === "number") pushNull(meta, `${off}+${bytes}/${totalBytes}B`);
          if (own(r, "eof") === true) pushNull(meta, "eof");
          if (shaTag) pushNull(meta, `sha256:${shaTag}`);
          return `${rPath} [binary_chunk ${apply(arrJoin, meta, [", "])}]`;
        }
        if (kind === "audio" || kind === "video" || kind === "binary") {
          const meta = newArr();
          pushNull(meta, mimeType);
          if (typeof totalBytes === "number") pushNull(meta, `${totalBytes}B`);
          if (shaTag) pushNull(meta, `sha256:${shaTag}`);
          const hint = own(r, "hint");
          const base = `${rPath} [${kind} ${apply(arrJoin, meta, [", "])}]`;
          return typeof hint === "string" && hint.length > 0 ? `${base}
${hint}` : base;
        }
        const meta = newArr();
        pushNull(meta, mimeType);
        const w = own(r, "width");
        const h = own(r, "height");
        if (typeof w === "number" && typeof h === "number") pushNull(meta, `${w}x${h}`);
        if (typeof bytes === "number") pushNull(meta, `${bytes}B`);
        if (rSha) pushNull(meta, rSha);
        if (own(r, "data_omitted") === true) pushNull(meta, "data_omitted");
        return `${rPath} [image ${apply(arrJoin, meta, [" "])}]`;
      }
      const entries = own(r, "entries");
      if (isArray(entries)) {
        const lines = newArr();
        pushNull(lines, `${rPath || "."} [dir: ${entries.length} entries${own(r, "truncated") === true ? ", truncated" : ""}]`);
        for (let i = 0; i < entries.length; i++) {
          const e = own(entries, i);
          if (own(e, "directory")) {
            pushNull(lines, `${own(e, "name")}/`);
          } else {
            const eb = own(e, "bytes");
            pushNull(lines, `${own(e, "name")}${typeof eb === "number" ? ` (${eb}B)` : ""}`);
          }
        }
        return apply(arrJoin, lines, ["\n"]);
      }
      const files = own(r, "files");
      if (isArray(files)) {
        const lines = newArr();
        pushNull(lines, `${rPath || "."} [dir_outline: ${files.length} files${own(r, "truncated") === true ? ", truncated" : ""}]`);
        for (let i = 0; i < files.length; i++) {
          const f = own(files, i);
          const fLang = own(f, "language");
          pushNull(lines, `${own(f, "path")}${fLang ? ` (${fLang})` : ""}`);
          const fSyms = own(f, "symbols");
          if (isArray(fSyms)) {
            for (let j = 0; j < fSyms.length; j++) {
              const sym = own(fSyms, j);
              const sig = own(sym, "signature");
              const sl = own(sym, "start_line");
              const el = own(sym, "end_line");
              const span = typeof el === "number" && el !== sl ? `L${sl}-${el}` : `L${sl}`;
              const depth = typeof own(sym, "depth") === "number" ? own(sym, "depth") : 0;
              let pad = "  ";
              for (let d = 0; d < depth && d < 6; d++) pad += "  ";
              pushNull(lines, `${pad}${span} ${own(sym, "kind")} ${own(sym, "name")}${sig ? `: ${sig}` : ""}`);
            }
          }
        }
        const rem = own(r, "remaining_files");
        if (isArray(rem) && rem.length > 0) {
          pushNull(lines, `remaining (${rem.length}): ${apply(arrJoin, rem, [", "])}`);
        }
        return apply(arrJoin, lines, ["\n"]);
      }
      const symbols = own(r, "symbols");
      if (isArray(symbols)) {
        const lines = newArr();
        pushNull(lines, `${rPath} [outline${rSha ? ` ${rSha}` : ""}${own(r, "truncated") === true ? ", truncated" : ""}]`);
        for (let i = 0; i < symbols.length; i++) {
          const sym = own(symbols, i);
          const sig = own(sym, "signature");
          const sl = own(sym, "start_line");
          const el = own(sym, "end_line");
          const span = typeof el === "number" && el !== sl ? `L${sl}-${el}` : `L${sl}`;
          const depth = typeof own(sym, "depth") === "number" ? own(sym, "depth") : 0;
          let pad = "";
          for (let d = 0; d < depth && d < 6; d++) pad += "  ";
          pushNull(lines, `${pad}${span} ${own(sym, "kind")} ${own(sym, "name")}${sig ? `: ${sig}` : ""}`);
        }
        return apply(arrJoin, lines, ["\n"]);
      }
      return undefined;
  }
